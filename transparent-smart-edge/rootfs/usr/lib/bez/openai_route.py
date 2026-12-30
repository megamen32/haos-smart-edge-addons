"""Observe OpenAI routes and apply bounded intents from the shared Rust engine."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

BLOCK = "openai-us-blocked"
SERVICE = "https://chatgpt.com/robots.txt"
GEO = "https://www.cloudflare.com/cdn-cgi/trace"
MAX_INPUT = 4 * 1024 * 1024
IO_ERRORS = (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError)


def curl(*args):
    command = [os.environ.get("CURL_BIN", "curl"), "-q", "-s", *args]
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=9, text=True, check=False)


def check(port):
    try:
        result = curl("--noproxy", "", "-x", f"http://127.0.0.1:{port}", "-m", "6",
                      "-o", "/dev/null", "-w", "%{http_code} %{time_total}", SERVICE)
    except (OSError, subprocess.SubprocessError):
        return {"ok": None, "latency_ms": None}
    parts = result.stdout.split()
    if result.returncode or len(parts) != 2:
        return {"ok": False, "latency_ms": None}
    try:
        code, seconds = int(parts[0]), float(parts[1])
    except ValueError:
        return {"ok": None, "latency_ms": None}
    if 200 <= code < 300 and math.isfinite(seconds) and seconds > 0:
        return {"ok": True, "latency_ms": max(1, round(1000 * seconds))}
    return {"ok": None if code == 429 or 500 <= code < 600 else False, "latency_ms": None}


def country(port):
    try:
        result = curl("--noproxy", "", "-x", f"http://127.0.0.1:{port}", "-f", "-m", "4",
                      "--max-filesize", "8192", GEO)
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    codes = [line[4:] for line in result.stdout.splitlines() if line.startswith("loc=")]
    if (result.returncode == 0 and len(codes) == 1 and re.fullmatch("[A-Z]{2}", codes[0])
            and codes[0] not in {"XX", "ZZ"}):
        return codes[0]
    return "unknown"


def selector(url, target=None):
    args = ["--noproxy", "*", "-f", "-m", "3"]
    if target is not None:
        args += ["-X", "PUT", "-H", "Content-Type: application/json", "-d",
                 json.dumps({"name": target})]
    result = curl(*args, url + "/proxies/openai-us-route")
    if result.returncode:
        raise RuntimeError("Clash selector unavailable")
    return json.loads(result.stdout)["now"] if target is None else None


def regular_state(path):
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISREG(mode):
        raise RuntimeError("planner state path is not a regular file")


def write_state(path, data):
    regular_state(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as temp:
        try:
            json.dump(data, temp, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            temp.flush()
            os.fsync(temp.fileno())
            regular_state(path)
            os.replace(temp.name, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            Path(temp.name).unlink(missing_ok=True)


def read_state(path):
    regular_state(path)
    try:
        with path.open("rb") as saved:
            raw = saved.read(MAX_INPUT + 1)
    except FileNotFoundError:
        return {}
    if len(raw) > MAX_INPUT:
        raise RuntimeError("planner state exceeds bound")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise RuntimeError("invalid saved planner state")
    return data


def generation(path):
    info = path.stat()
    return info.st_ino, info.st_mtime_ns, info.st_size


def planner(request, ports):
    encoded = json.dumps(request, allow_nan=False, separators=(",", ":")).encode()
    if len(encoded) > MAX_INPUT:
        raise RuntimeError("planner request exceeds bound")
    deadline = float(os.environ.get("BEZ_PLAN_TIMEOUT", "3"))
    if not math.isfinite(deadline) or not 1 <= deadline <= 10:
        raise ValueError("invalid planner deadline")
    result = subprocess.run([os.environ.get("BEZ_PLAN_BIN", "/usr/bin/bez-plan"),
                             "openai-plan", "--json"], input=encoded,
                            capture_output=True, timeout=deadline, check=False)
    if result.returncode or len(result.stdout) > 2 * MAX_INPUT:
        raise RuntimeError("shared OpenAI planner failed")
    data = json.loads(result.stdout)
    if (not isinstance(data, dict) or data.get("schema_version") != 1
            or data.get("family") != "openai_route"
            or data.get("action") not in {"hold", "select", "rollback"}
            or not isinstance(data.get("state"), dict)
            or not isinstance(data.get("report"), dict)):
        raise RuntimeError("invalid shared OpenAI plan")
    target = data.get("target")
    if ((data["action"] == "hold" and target is not None)
            or (data["action"] != "hold" and target not in {*ports, BLOCK})):
        raise RuntimeError("unexpected shared OpenAI effect")
    return data


def apply_effect(args, ports, runtime, expected_current, target):
    """Apply one allowlisted intent; every result, including uncertainty, is data."""
    actual, ok, confirmed, matched = None, None, False, False
    try:
        actual = selector(args.clash)
        matched = actual == expected_current and generation(args.config) == runtime
        if matched:
            selector(args.clash, target)
            actual = selector(args.clash)
            if actual == target:
                ok = check(ports[target])["ok"] if target in ports else True
                if ok is False:
                    ok = check(ports[target])["ok"]
                    confirmed = ok is False
            matched = generation(args.config) == runtime
    except IO_ERRORS:
        try:
            actual = selector(args.clash)
            matched = generation(args.config) == runtime
        except IO_ERRORS:
            actual, matched = None, False
    return {"target": target, "actual": actual, "generation_matches": matched,
            "ok": ok, "confirmed": confirmed, "checked_at_ms": int(time.time() * 1000)}


def run(args):
    ports = {}
    for spec in args.lanes:
        tag, raw_port = spec.rsplit(":", 1)
        port = int(raw_port)
        if (not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", tag) or tag in ports
                or port in ports.values() or not 18100 < port < 65536 or tag == BLOCK):
            raise ValueError("invalid Smart Edge probe topology")
        ports[tag] = port
    if len(ports) > 32 or (not args.invalid_topology and not ports):
        raise ValueError("invalid number of Smart Edge probe endpoints")
    if args.invalid_topology and ports:
        raise ValueError("invalid topology cannot supply probe endpoints")

    runtime = generation(args.config)
    digest = hashlib.sha256(args.config.read_bytes()).hexdigest()
    if generation(args.config) != runtime or (args.expected_digest and digest != args.expected_digest):
        raise RuntimeError("probe topology no longer matches the runtime")
    old = read_state(args.state)
    active = selector(args.clash)
    history_path = args.state.with_suffix(".bez-history.json")
    corpus = read_state(history_path)
    history = corpus.get("history", {}) if corpus.get("runtime") == digest else {}
    previous = old.get("lanes", {}) if old.get("runtime", digest) == digest else {}
    if not isinstance(history, dict) or not isinstance(previous, dict):
        raise RuntimeError("invalid saved OpenAI evidence")
    # One-time wire-format import. From this point the state is opaque Rust data.
    if "lanes" not in history:
        history = dict(history, lanes=previous, all_fail_rounds=old.get("all_fail_rounds", 0))

    def observe(tag):
        observation = check(ports[tag])
        confirmed = False
        if tag == active and observation["ok"] is False:
            observation = check(ports[tag])
            confirmed = observation["ok"] is False
        checked_at = int(time.time() * 1000)
        prev = previous.get(tag, {})
        geo, geo_at = prev.get("country", "unknown"), prev.get("country_checked_at", 0)
        if not isinstance(geo, str) or not re.fullmatch(r"unknown|[A-Z]{2}", geo):
            geo = "unknown"
        if type(geo_at) is not int or geo_at < 0:
            geo_at = 0
        if observation["ok"] is True and checked_at // 1000 - geo_at > 21600:
            geo, geo_at = country(ports[tag]), int(time.time())
        return {"id": tag, "ok": observation["ok"], "latency_ms": observation["latency_ms"],
                "checked_at_ms": checked_at, "confirmed": confirmed,
                "country": geo, "country_checked_at_ms": geo_at * 1000 if geo_at else None}

    jobs = max(1, min(4, int(os.environ.get("ROUTE_HEALTH_PROBE_JOBS", 4))))
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        candidates = list(pool.map(observe, ports))
    request = {"family": "openai_route", "schema_version": 1, "now_ms": int(time.time() * 1000),
               "context": digest, "current": active, "candidates": candidates,
               "topology_valid": not args.invalid_topology, "state": history, "effect_result": None}
    decision = planner(request, ports)
    if args.observe_only:
        print(json.dumps({"active": active, "proposed": decision["target"] or active,
                          "action": decision["action"], "reason": decision["reason"],
                          "probes": {row["id"]: row["ok"] for row in candidates}}))
        return

    write_state(history_path, {"runtime": digest, "history": decision["state"]})
    # At most the selected promotion and a typed rollback. Persist every opaque
    # reservation before the corresponding effect, never synthesize a decision.
    expected_current = active
    for _ in range(2):
        if decision["action"] == "hold":
            break
        result = apply_effect(args, ports, runtime, expected_current, decision["target"])
        expected_current = result["actual"]
        request = dict(request, now_ms=int(time.time() * 1000), current=expected_current,
                       state=decision["state"], effect_result=result)
        decision = planner(request, ports)
        write_state(history_path, {"runtime": digest, "history": decision["state"]})
    if decision["action"] != "hold":
        raise RuntimeError("shared OpenAI effect sequence exceeded bound")
    # Publish only the settled report; a pending promotion must not transiently
    # tell the concurrent Codex worker that a still-valid parent is unavailable.
    write_state(args.state, decision["report"])
    report = decision["report"]
    print(f"OpenAI shared engine {report['action']}: {active} -> {report['chosen']}, "
          f"verified={report['selection_verified']}, available={report['available']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--clash", required=True)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--expected-digest")
    parser.add_argument("--observe-only", action="store_true")
    parser.add_argument("--invalid-topology", action="store_true")
    parser.add_argument("lanes", nargs="*")
    run(parser.parse_args())

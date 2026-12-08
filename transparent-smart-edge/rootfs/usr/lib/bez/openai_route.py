"""Run one Moscow Smart Edge observation and apply the shared Bez decision."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import hashlib
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from route_health_core import decide_route, route_observation_stats

BLOCK = "openai-us-blocked"
SERVICE = "https://chatgpt.com/robots.txt"
GEO = "https://www.cloudflare.com/cdn-cgi/trace"


def curl(*args):
    command = [os.environ.get("CURL_BIN", "curl"), "-q", "-s", *args]
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=9, text=True, check=False)


def check(port):
    result = curl("--noproxy", "", "-x", f"http://127.0.0.1:{port}", "-m", "6",
                  "-o", "/dev/null", "-w", "%{http_code} %{time_total}", SERVICE)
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
    result = curl("--noproxy", "", "-x", f"http://127.0.0.1:{port}", "-f", "-m", "4",
                  "--max-filesize", "8192", GEO)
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


def write_state(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as temp:
        try:
            json.dump(data, temp, ensure_ascii=False, allow_nan=False)
            temp.flush()
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)


def read_state(path):
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (ValueError, FileNotFoundError):
        return {}


def generation(path):
    stat = path.stat()
    return stat.st_ino, stat.st_mtime_ns, stat.st_size


def run(args):
    ports = {}
    for spec in args.lanes:
        tag, raw_port = spec.rsplit(":", 1)
        port = int(raw_port)
        if (not re.fullmatch(r"[a-zA-Z0-9_.-]+", tag) or tag in ports or port in ports.values()
                or not 18100 < port < 65536 or tag == BLOCK):
            raise ValueError("invalid Smart Edge probe topology")
        ports[tag] = port
    if not 1 <= len(ports) <= 32:
        raise ValueError("invalid number of Smart Edge probe endpoints")

    runtime = generation(args.config)
    digest = hashlib.sha256(args.config.read_bytes()).hexdigest()
    if args.expected_digest and digest != args.expected_digest:
        raise RuntimeError("probe topology no longer matches the runtime")
    old = read_state(args.state)
    active = selector(args.clash)
    history_path = args.state.with_suffix(".bez-history.json")
    corpus = read_state(history_path)
    history = corpus.get("history", {}) if corpus.get("runtime") == digest else {}
    previous = old.get("lanes", {}) if old.get("runtime", digest) == digest else {}
    now = int(time.time())
    observations, lanes = {}, {}
    def observe(tag):
        obs = check(ports[tag])
        if tag == active and obs["ok"] is False:
            obs = check(ports[tag])
            obs["confirmed"] = obs["ok"] is False
        prev = previous.get(tag, {})
        geo = prev.get("country", "unknown")
        geo_at = prev.get("country_checked_at", 0)
        if obs["ok"] is True and now - geo_at > 21600:
            geo, geo_at = country(ports[tag]), now
        latency = obs["latency_ms"]
        ewma = prev.get("ewma_ms") or latency or 30000
        last_ok = now if obs["ok"] is True else prev.get("last_ok", 0)
        confirmed_recently = obs["ok"] is None and 0 <= now - last_ok < 180
        lane = {"country": geo, "country_checked_at": geo_at, "last_ok": last_ok,
                "ok_streak": prev.get("ok_streak", 0) + 1 if obs["ok"] is True else
                             prev.get("ok_streak", 0) if confirmed_recently else 0,
                "err_streak": prev.get("err_streak", 0) + 1 if obs["ok"] is False else 0,
                "ewma_ms": round((ewma * 7 + latency * 3) / 10) if latency else ewma,
                "observation": "pass" if obs["ok"] else "unknown" if obs["ok"] is None else "failed"}
        return tag, obs, lane
    jobs = max(1, min(4, int(os.environ.get("ROUTE_HEALTH_PROBE_JOBS", 4))))
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for tag, obs, lane in pool.map(observe, ports):
            observations[tag], lanes[tag] = obs, lane

    decision = decide_route(active if active in ports else None, observations,
                            history, now, policy="stability")
    # The upload worker consumes the established integer field. Give it the
    # same history score as the shared selector when ranking qualified standbys.
    series = {("ai", tag): data for tag, data in decision["state"].get("rows", {}).items()}
    scores = route_observation_stats(series, now).get("ai", {})
    for tag, lane in lanes.items():
        score = scores.get(tag, {}).get("ping", {}).get("score")
        if isinstance(score, (int, float)) and math.isfinite(score) and score > 0:
            lane["ewma_ms"] = max(1, round(score))
    chosen = decision["selected"]
    if chosen is not None and chosen not in ports:
        raise RuntimeError("unexpected route decision")
    uncertain = any(o["ok"] is None for o in observations.values())
    if not chosen or decision["action"] == "unavailable":
        chosen = active if uncertain and active in ports else BLOCK
    if runtime != generation(args.config) or selector(args.clash) != active:
        raise RuntimeError("topology or selector changed during measurement")
    if args.observe_only:
        print(json.dumps({"active": active, "proposed": chosen, "action": decision["action"],
                          "probes": {tag: row["observation"] for tag, row in lanes.items()}}))
        return
    verified = False
    actual = active
    action = decision["action"]
    try:
        if chosen != active:
            selector(args.clash, chosen)
            actual = selector(args.clash)
            if actual != chosen:
                raise RuntimeError("selector update not confirmed")
            post = check(ports[chosen])["ok"] if chosen in ports else True
            if post is False:
                post = check(ports[chosen])["ok"]
            if post is False:
                if generation(args.config) == runtime and selector(args.clash) == chosen:
                    rollback = active if active in ports and observations[active]["ok"] is True else None
                    if rollback:
                        selector(args.clash, rollback)
                        actual = selector(args.clash)
                        verified = actual == rollback
                    lanes[chosen]["ok_streak"] = 0
                    lanes[chosen]["observation"] = "failed"
                action = "rollback" if verified else "recheck"
            else:
                # The selector readback and pre-promotion service probe succeeded.
                # Capacity after promotion supplies no evidence against this route.
                verified = True
                if post is None:
                    action = "switched-awaiting-service"
        else:
            verified = actual == BLOCK or lanes[actual]["ok_streak"] > 0
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError):
        action = "selector-error"
        try:
            actual = selector(args.clash)
        except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError):
            actual = None
    available = verified and actual in ports and lanes[actual]["ok_streak"] > 0
    state = {"chosen": actual, "available": available, "selection_verified": verified,
             "country": lanes.get(actual, {}).get("country", "unknown"), "preference": "stability",
             "fallback": None, "lanes": lanes, "checked_at": now, "action": action,
             "reason": decision["reason"], "runtime": digest,
             "preserve_leaf": {tag: True for tag, row in observations.items()
                               if not available and uncertain and actual in ports and row["ok"] is not False},
             "all_fail_rounds": old.get("all_fail_rounds", 0) + 1 if not any(
                 s["ok"] is True for s in observations.values()) else 0}
    # The Go upload worker reads a bounded light report. Keep long-term
    # observations separate so a full day of evidence cannot starve it.
    write_state(args.state, state)
    write_state(history_path, {"runtime": digest, "history": decision["state"]})
    print(f"OpenAI Bez {action}: {active} -> {actual}, verified={verified}, available={available}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--clash", required=True)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--expected-digest")
    parser.add_argument("--observe-only", action="store_true")
    parser.add_argument("lanes", nargs="+")
    run(parser.parse_args())

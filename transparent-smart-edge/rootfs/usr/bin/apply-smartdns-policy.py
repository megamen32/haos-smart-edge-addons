#!/usr/bin/env python3
"""Apply policy without replacing a gateway's network topology or credentials."""
import argparse
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request

REVISION = re.compile(r"^[0-9a-f]{64}$")
POLICY_KEYS = ("rules", "policyRevision", "defaultRoute", "localDefaultRoute", "sync")


def project_policy(target, source):
    if not isinstance(source.get("rules"), list) or not REVISION.fullmatch(str(source.get("policyRevision", ""))):
        raise ValueError("policy requires an array of rules and a canonical revision")
    result = copy.deepcopy(target)
    for key in POLICY_KEYS:
        if key in source:
            result[key] = copy.deepcopy(source[key])
    # A projected target owns its sync settings and its DNS serving pool.
    # Older standalone targets without a projection keep their legacy policy API.
    if "lanDnsPeers" in target:
        if "sync" in target:
            result["sync"] = copy.deepcopy(target["sync"])
        else:
            result.pop("sync", None)
    peers = target.get("lanDnsPeers", [])
    for key in ("directDns", "fallbackDns"):
        if key == "fallbackDns" and not result.get("fallbackEnabled", False):
            continue
        host = str(result.get(key, {}).get("host", ""))
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError(f"{key} requires a public IP literal without hostname bootstrap") from None
        if str(address) in peers or not address.is_global or address.is_multicast or address.is_reserved:
            raise ValueError(f"{key} must have an independent upstream outside the LAN serving pool")
    return result


def atomic_write(path, data, expected):
    """Use a unique candidate and refuse to replace a file changed since read."""
    path = Path(path)
    fd, candidate = tempfile.mkstemp(prefix=f".{path.name}.candidate.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if path.read_bytes() != expected:
            raise RuntimeError("policy target changed while the candidate was prepared")
        os.replace(candidate, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(candidate):
            os.unlink(candidate)


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()


def read_status(runtime):
    token = runtime.get("edgeAuth", {}).get("token", "")
    port = runtime.get("dohListen", {}).get("port")
    if not token or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("authenticated local resolver status is not configured")
    request = urllib.request.Request(f"http://127.0.0.1:{port}/status", headers={"x-edge-auth-token": token})
    # Never use an inherited HTTP proxy for a loopback status request.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=2) as response:
        status = json.loads(response.read(65536))
    if status.get("ok") is not True:
        raise RuntimeError("resolver status was not successful")
    return status


def resolver_pid(explicit):
    if explicit is not None:
        return explicit
    found = subprocess.check_output(["pidof", "smartdns"], text=True).split()
    if len(found) != 1:
        raise RuntimeError("exactly one SmartDNS process is required")
    return int(found[0])


def apply(args, payload):
    revision = payload.get("policyRevision", "")
    if args.expected_revision and revision != args.expected_revision:
        raise RuntimeError("candidate does not match the requested policy revision")
    lock_path = args.config.parent / ".smartdns-config.lock"
    with lock_path.open("a+b") as lock:
        os.chmod(lock_path, 0o600)
        lock_deadline = time.monotonic() + 10
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= lock_deadline:
                    raise RuntimeError("another target configuration writer holds the lock") from None
                time.sleep(0.1)
        original = {args.config: args.config.read_bytes()}
        target = json.loads(original[args.config])
        projected = project_policy(target, payload)
        if args.bootstrap_identity:
            # Bootstrap is an explicit installation action, never normal policy apply.
            for key in ("defaultClientId", "clients", "edgeAuth", "edgeProfiles", "staticA", "staticASuffix", "staticAExclude"):
                if key in payload:
                    projected[key] = copy.deepcopy(payload[key])
            if "sync" in payload and "lanDnsPeers" in target:
                # The bootstrap may bring a token, not a destination.
                url = target.get("sync", {}).get("url")
                if not url:
                    raise ValueError("missing add-on option smartdns_sync_url for the SmartDNS sync bootstrap")
                projected["sync"] = {**copy.deepcopy(payload["sync"]), "url": url}
        candidates = {args.config: encoded(projected)}
        pid = None
        runtime = None
        if not args.project_only:
            original[args.runtime] = args.runtime.read_bytes()
            runtime = project_policy(json.loads(original[args.runtime]), payload)
            # Check status availability before changing durable data.
            before = read_status(runtime)
            before_generation = before.get("policyReloadGeneration")
            if not isinstance(before_generation, int) or isinstance(before_generation, bool) or before_generation < 0:
                raise RuntimeError("resolver does not support successful policy reload acknowledgements")
            if args.previous_revision is not None and before.get("appliedPolicyRevision", "") not in (args.previous_revision, revision):
                raise RuntimeError("resolver has applied another revision; candidate is stale")
            candidates[args.runtime] = encoded(runtime)
            pid = resolver_pid(args.pid)
            os.kill(pid, 0)
        changed = []
        try:
            for path, data in candidates.items():
                atomic_write(path, data, original[path])
                changed.append(path)
            if args.project_only:
                return {"storedPolicyRevision": revision, "applied": False}
            os.kill(pid, signal.SIGHUP)
            deadline = time.monotonic() + args.timeout
            expected_fingerprint = hashlib.sha256(candidates[args.runtime]).hexdigest()
            while time.monotonic() < deadline:
                try:
                    status = read_status(runtime)
                    if (status.get("appliedPolicyRevision") == revision
                            and status.get("policyReloadGeneration", -1) > before_generation
                            and status.get("policyConfigurationFingerprint") == expected_fingerprint):
                        return status
                except (OSError, ValueError, RuntimeError):
                    pass
                time.sleep(0.2)
            raise RuntimeError("resolver did not acknowledge the requested policy revision")
        except BaseException:
            # Never restore over a newer writer. The outer caller reports failure
            # and retries only the newest canonical policy after its revision fence.
            for path in reversed(changed):
                if path.read_bytes() == candidates[path]:
                    atomic_write(path, original[path], candidates[path])
            if pid is not None:
                try:
                    os.kill(pid, signal.SIGHUP)
                except ProcessLookupError:
                    pass
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("/data/config.json"))
    parser.add_argument("--runtime", type=Path, default=Path("/data/runtime-config.json"))
    parser.add_argument("--expected-revision")
    parser.add_argument("--previous-revision")
    parser.add_argument("--project-only", action="store_true")
    parser.add_argument("--bootstrap-identity", action="store_true")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--timeout", type=float, default=15)
    parser.add_argument("--pid", type=int)
    args = parser.parse_args()
    if args.bootstrap_identity and not args.project_only:
        parser.error("identity bootstrap requires a separate installation projection")
    if not 0 < args.timeout <= 60 or (args.pid is not None and args.pid <= 1):
        parser.error("invalid timeout or process ID")
    try:
        result = read_status(json.loads(args.runtime.read_bytes())) if args.status else apply(args, json.load(sys.stdin))
        print(json.dumps(result, separators=(",", ":")))
    except Exception as error:
        print(f"policy apply failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

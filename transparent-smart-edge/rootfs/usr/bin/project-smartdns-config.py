#!/usr/bin/env python3
"""Project HAOS/standby edge network settings separately from panel-owned policy."""
import argparse
import copy
import datetime
import fcntl
import ipaddress
import json
import os
import re
from pathlib import Path
import tempfile
import uuid


def integer(options, name, default, low=1, high=65535):
    value = options.get(name, default)
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer")
    value = int(value)
    if not low <= value <= high:
        raise ValueError(f"{name} outside {low}..{high}")
    return value


def boolean(options, name, default=False):
    value = options.get(name, default)
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def upstream(options, prefix, host, port, timeout):
    value = str(options.get(prefix + "_host", host)).strip()
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"{prefix}_host must be a public IP literal; hostnames need DNS to bootstrap") from exc
    if not address.is_global:
        raise ValueError(f"{prefix}_host must not point to this host, a LAN router, or a synthetic/private address")
    return {
        "host": str(address),
        "port": integer(options, prefix + "_port", port),
        "timeoutMs": integer(options, prefix + "_timeout_ms", timeout, 100, 30000),
    }


# This projector belongs to the HAOS/standby add-on role. Standalone server-100
# starts its protected config directly and must retain its loopback DNS listener.
# The historical publicDohListen alias is also accepted by Go's JSON decoder;
# retire it here so it cannot bypass the target's public_dns_enabled option.
RETIRED_EDGE_LISTENERS = ("loopbackDnsListen", "publicDohListen")


def private_dns_suffixes(values):
    """Match the Go resolver's normalization without exposing rejected values."""
    if not isinstance(values, list):
        raise ValueError("privateDnsSuffixes must be an array of DNS suffixes")
    result = []
    for value in values:
        if not isinstance(value, str):
            raise ValueError("privateDnsSuffixes entries must be DNS suffixes")
        value = value.strip().removeprefix(".").removesuffix(".").lower()
        labels = value.split(".")
        if not value or len(value) > 253 or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels
        ):
            raise ValueError("privateDnsSuffixes entries must be DNS suffixes")
        try:
            ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            raise ValueError("privateDnsSuffixes cannot contain literal IP addresses")
        if value not in result:
            result.append(value)
    return result


def shared_private_dns_suffixes(config, infrastructure):
    values = config.get("privateDnsSuffixes", [])
    if infrastructure is not None:
        if not isinstance(infrastructure, dict) or type(infrastructure.get("version")) is not int or infrastructure["version"] != 1:
            raise ValueError("infrastructure version must be 1")
        routing = infrastructure.get("routing", {})
        if not isinstance(routing, dict):
            raise ValueError("infrastructure routing must be an object")
        if "privateDnsSuffixes" in routing:
            values = routing["privateDnsSuffixes"]
    return private_dns_suffixes(values)


def read_infrastructure(path):
    if path is None and "VPN_PANEL_INFRA_CONFIG" in os.environ:
        raw = os.environ["VPN_PANEL_INFRA_CONFIG"].strip()
        if not raw:
            raise ValueError("VPN_PANEL_INFRA_CONFIG must name a file")
        path = Path(raw).expanduser()
    if path is None:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ValueError("cannot read valid shared infrastructure JSON") from None
    if not isinstance(data, dict):
        raise ValueError("shared infrastructure JSON must be an object")
    return data


def project(config, options, infrastructure=None):
    base = copy.deepcopy(config)
    base["privateDnsSuffixes"] = shared_private_dns_suffixes(config, infrastructure)
    for key in RETIRED_EDGE_LISTENERS:
        base.pop(key, None)
    base["directDns"] = upstream(options, "direct_dns", "9.9.9.11", 53, 2000)
    base["fallbackEnabled"] = boolean(options, "fallback_dns_enabled", True)
    base["fallbackDns"] = upstream(options, "fallback_dns", "1.1.1.1", 853, 3000)
    if base["fallbackEnabled"] and base["directDns"]["host"] == base["fallbackDns"]["host"]:
        raise ValueError("primary and fallback DNS must have independent addresses")
    runtime = copy.deepcopy(base)
    host = str(options.get("dns_listen_host", "0.0.0.0"))
    runtime["udpListen"] = {"host": host, "port": integer(options, "dns_port", 1053), "profile": "local"}
    public = boolean(options, "public_dns_enabled")
    runtime["dohListen"] = {
        "host": host if public else "127.0.0.1",
        "port": integer(options, "doh_port", 18053),
        "profile": "local",
    }
    for key in ("dohTls", "proxyProtocol"):
        runtime.pop(key, None)
    if public:
        for key, option, default in (
            ("publicDoHListen", "public_doh_port", 18054),
            ("dotListen", "public_dot_port", 18853),
            ("publicDnsListen", "public_plain_port", 5354),
        ):
            runtime[key] = {"host": host, "port": integer(options, option, default), "profile": "public"}
        cert = options.get("public_tls_cert_file", "")
        key = options.get("public_tls_key_file", "")
        if cert and key:
            runtime["tls"] = {"certFile": cert, "keyFile": key}
    else:
        for key in ("publicDoHListen", "dotListen", "tls", "publicDnsListen"):
            runtime.pop(key, None)
    if isinstance(runtime.get("sync"), dict):
        runtime["sync"]["url"] = options.get(
            "smartdns_sync_url", "http://192.168.2.100:30130/api/internal/smart-dns/clients"
        )
    runtime["httpProxy"] = {
        "host": "127.0.0.1",
        "port": integer(options, "singbox_internal_port", 23128),
        "timeoutMs": 5000,
    }
    runtime.setdefault("edgeProfiles", {})["local"] = {
        "enabled": True, "ipv4": options.get("edge_ipv4", "192.168.2.1"), "ttl": 60,
    }
    return base, runtime


def atomic_json(path, value):
    path = Path(path)
    fd, candidate = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(value, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(candidate, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(candidate):
            os.unlink(candidate)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("options", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--infrastructure", type=Path, help="shared JSON containing routing.privateDnsSuffixes; otherwise VPN_PANEL_INFRA_CONFIG")
    parser.add_argument("--check", action="store_true", help="validate and show safe network projection without writing")
    args = parser.parse_args()
    infrastructure = read_infrastructure(args.infrastructure)
    with (args.config.parent / ".smartdns-config.lock").open("a+") as lock:
        os.chmod(lock.name, 0o600)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        original = json.loads(args.config.read_text())
        options = json.loads(args.options.read_text())
        base, runtime = project(original, options, infrastructure)
        keys = ("directDns", "fallbackEnabled", "fallbackDns")
        upstream_changed = any(base.get(key) != original.get(key) for key in keys)
        removed_listeners = [key for key in RETIRED_EDGE_LISTENERS if key in original]
        # Persist role migrations even when upstreams were already correct.
        changed = base != original
        backup = None
        if not args.check:
            if changed:
                stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                backup = args.config.with_name(args.config.name + ".before-upstream-" + stamp + "-" + uuid.uuid4().hex[:8])
                atomic_json(backup, original)
                atomic_json(args.config, base)
            atomic_json(args.runtime, runtime)
        print(json.dumps({
            "checkOnly": args.check,
            "privateDnsSuffixCount": len(runtime["privateDnsSuffixes"]),
            "upstreamMigration": upstream_changed,
            "listenerMigration": bool(removed_listeners),
            "removedListenerFields": removed_listeners,
            "backup": str(backup) if backup else None,
            "directDns": runtime["directDns"],
            "fallbackEnabled": runtime["fallbackEnabled"],
            "fallbackDns": runtime["fallbackDns"],
        }))

if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError) as exc:
        raise SystemExit("invalid SmartDNS runtime projection: " + str(exc))

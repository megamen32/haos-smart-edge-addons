#!/usr/bin/env bash
set -euo pipefail
port="${1:?usage: telegram-tproxy-policy.sh PORT [--apply|--rollback|--check|--present]}"
mode="${2:---check}"
[[ "$port" =~ ^[0-9]+$ ]] && (( port >= 1 && port <= 65535 )) || exit 2

# Generated address field: scripts/render-telegram-lan-policy.py
policy_rules() {
  cat <<EOF
table inet telegram_transparent {
  set telegram_v4 { type ipv4_addr; flags interval; elements = { 91.108.56.0/22, 91.108.4.0/22, 91.108.8.0/22, 91.108.16.0/22, 91.108.12.0/22, 149.154.160.0/20, 91.105.192.0/23, 91.108.20.0/22, 185.76.151.0/24, 194.221.250.50/32, 95.161.64.100/32 } }
  chain prerouting { type filter hook prerouting priority mangle; policy accept; ip daddr @telegram_v4 counter meta l4proto { tcp, udp } tproxy ip to :$port meta mark set 0x1 accept; }
}
EOF
}

# The generated field above is the only expected address list. Compare network
# coverage, not nft formatting/order: /32 hosts, prefixes and merged intervals
# can all represent the same policy.
policy_state() {
  python3 - "$1" "$port" "$(policy_rules)" <<'PY'
import ipaddress
import json
import re
import subprocess
import sys

mode, port, template = sys.argv[1:]
field = re.search(r"elements = \{ ([^}\n]*) \}", template)
required = [ipaddress.IPv4Network(x.strip()) for x in field[1].split(",")]
result = subprocess.run(
    ["nft", "-j", "list", "table", "inet", "telegram_transparent"],
    text=True, capture_output=True,
)
items = json.loads(result.stdout)["nftables"] if result.returncode == 0 else []
sets = [x["set"] for x in items if x.get("set", {}).get("name") == "telegram_v4"]
actual = []
if sets:
    if sets[0]["type"] != "ipv4_addr" or "interval" not in sets[0].get("flags", []):
        raise SystemExit("telegram_v4 has an incompatible type")
    for item in sets[0].get("elem", []):
        if isinstance(item, dict) and "elem" in item:
            item = item["elem"]["val"]
        if isinstance(item, str):
            actual.append(ipaddress.IPv4Network(item))
        elif "prefix" in item:
            actual.append(ipaddress.IPv4Network(
                f'{item["prefix"]["addr"]}/{item["prefix"]["len"]}'
            ))
        elif "range" in item:
            actual.extend(ipaddress.summarize_address_range(
                ipaddress.IPv4Address(item["range"][0]),
                ipaddress.IPv4Address(item["range"][1]),
            ))
        else:
            raise SystemExit("unrecognized telegram_v4 element; preserve existing policy")
actual = list(ipaddress.collapse_addresses(actual))
if mode == "present":
    if not all(any(net.subnet_of(current) for current in actual) for net in required):
        raise SystemExit(1)
    chains = [x["chain"] for x in items if x.get("chain", {}).get("name") == "prerouting"]
    if not any(all(chain.get(k) == v for k, v in {
        "type": "filter", "hook": "prerouting", "prio": -150, "policy": "accept",
    }.items()) for chain in chains):
        raise SystemExit(1)
    expected = [
        {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "@telegram_v4"}},
        {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": {"set": ["tcp", "udp"]}}},
        {"tproxy": {"family": "ip", "port": int(port)}},
        {"mangle": {"key": {"meta": {"key": "mark"}}, "value": 1}},
        {"accept": None},
    ]
    rules = [x["rule"] for x in items if x.get("rule", {}).get("chain") == "prerouting"]
    expressions = [[x for x in rule["expr"] if "counter" not in x] for rule in rules]
    raise SystemExit(0 if expressions == [expected] else 1)

# Preserve additional runtime addresses while repairing required ones. Rebuild
# the owned set/chain in one nft transaction, so neither flush exposes a gap.
networks = ipaddress.collapse_addresses(required + actual)
elements = ", ".join(str(net) for net in networks)
template = template[:field.start(1)] + elements + template[field.end(1):]
print("add table inet telegram_transparent")
print("add set inet telegram_transparent telegram_v4 { type ipv4_addr; flags interval; }")
print("flush set inet telegram_transparent telegram_v4")
print("add chain inet telegram_transparent prerouting")
print("flush chain inet telegram_transparent prerouting")
print("delete chain inet telegram_transparent prerouting")
print(template)
PY
}

routing_present() {
  ip rule show | grep -q '^1000:.*fwmark 0x1/0xff.*lookup 100' || return 1
  ip route show table 100 | awk '
    $1 == "local" && ($2 == "default" || $2 == "0.0.0.0/0") {
      for (i = 1; i < NF; i++) if ($i == "dev" && $(i + 1) == "lo") found = 1
    }
    END { exit !found }
  '
}

apply() {
  local rules
  rules="$(policy_state render)"
  printf '%s\n' "$rules" | nft -c -f -
  if ! ip rule show | grep -q '^1000:.*fwmark 0x1/0xff.*lookup 100'; then
    ip rule del priority 1000 fwmark 0x1/0xff table 100 2>/dev/null || true
    ip rule add priority 1000 fwmark 0x1/0xff table 100
  fi
  ip route replace local 0.0.0.0/0 dev lo table 100
  printf '%s\n' "$rules" | nft -f -
}
rollback() { nft delete table inet telegram_transparent 2>/dev/null || true; ip rule del priority 1000 fwmark 0x1/0xff table 100 2>/dev/null || true; ip route flush table 100 2>/dev/null || true; }
case "$mode" in
  --apply) apply;;
  --rollback) rollback;;
  --check) policy_state render | nft -c -f -;;
  --present) routing_present && policy_state present;;
  *) exit 2;;
esac

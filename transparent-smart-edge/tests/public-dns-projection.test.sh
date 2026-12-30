#!/usr/bin/env bash

# The public DNS profile of the add-on is optional. While it is off, the
# runtime config must stay exactly as it was before: the DoH listener on the
# loopback with the LAN profile and no public listener at all.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

fixture="$workdir/config.json"
cat >"$fixture" <<'JSON'
{
  "edgeProfiles": {
    "public": {"enabled": true, "ipv4": "192.0.2.10", "ttl": 60},
    "local": {"enabled": true, "ipv4": "203.0.113.1", "ttl": 60}
  },
  "udpListen": {"host": "10.77.0.11", "port": 53, "profile": "local"},
  "dohListen": {"host": "127.0.0.1", "port": 8053, "profile": "public"},
  "dotListen": {"host": "127.0.0.1", "port": 8853, "profile": "public"},
  "publicDnsListen": {"host": "10.77.0.11", "port": 5354, "profile": "public"},
  "tls": {"certFile": "/old/cert.pem", "keyFile": "/old/key.pem"},
  "sync": {"url": "http://old"}
}
JSON

# Exercise the projector run.sh actually calls, not a copied filter.
project() {
  local enabled="$1" cert="$2" key="$3"
  jq -n \
    --argjson enabled "$enabled" \
    --arg cert "$cert" \
    --arg key "$key" \
    '{edge_ipv4:"203.0.113.1", lan_dns_peers:[], dns_port:53,
      smartdns_sync_url:"http://10.77.0.11:30130/api/internal/smart-dns/clients",
      public_dns_enabled:$enabled, public_tls_cert_file:$cert, public_tls_key_file:$key}' \
    >"$workdir/options.json"
  cp "$fixture" "$workdir/base.json"
  python3 "$root/rootfs/usr/bin/project-smartdns-config.py" \
    "$workdir/base.json" "$workdir/options.json" "$workdir/runtime.json" >/dev/null
  cat "$workdir/runtime.json"
}

off="$(project false "" "")"
[[ "$(jq -r '.dohListen.host' <<<"$off")" == "127.0.0.1" ]]
[[ "$(jq -r '.dohListen.port' <<<"$off")" == "18053" ]]
[[ "$(jq -r '.dohListen.profile' <<<"$off")" == "local" ]]
[[ "$(jq -r '.publicDoHListen' <<<"$off")" == "null" ]]
[[ "$(jq -r '.dotListen' <<<"$off")" == "null" ]]
[[ "$(jq -r '.publicDnsListen' <<<"$off")" == "null" ]]
[[ "$(jq -r '.tls' <<<"$off")" == "null" ]]
[[ "$(jq -r '.dohTls' <<<"$off")" == "null" ]]
[[ "$(jq -r '.proxyProtocol' <<<"$off")" == "null" ]]
[[ "$(jq -r '.udpListen.profile' <<<"$off")" == "local" ]]

on="$(project true /data/certs/dns.pem /data/certs/dns.key)"
# The local listener keeps the LAN profile and the panel API; the public edge
# is a second listener with its own port and the public profile.
[[ "$(jq -r '.dohListen.host' <<<"$on")" == "0.0.0.0" ]]
[[ "$(jq -r '.dohListen.port' <<<"$on")" == "18053" ]]
[[ "$(jq -r '.dohListen.profile' <<<"$on")" == "local" ]]
[[ "$(jq -r '.publicDoHListen.host' <<<"$on")" == "0.0.0.0" ]]
[[ "$(jq -r '.publicDoHListen.port' <<<"$on")" == "18054" ]]
[[ "$(jq -r '.publicDoHListen.profile' <<<"$on")" == "public" ]]
[[ "$(jq -r '.dotListen.port' <<<"$on")" == "18853" ]]
[[ "$(jq -r '.dotListen.profile' <<<"$on")" == "public" ]]
[[ "$(jq -r '.publicDnsListen.port' <<<"$on")" == "5354" ]]
[[ "$(jq -r '.publicDnsListen.profile' <<<"$on")" == "public" ]]
[[ "$(jq -r '.tls.certFile' <<<"$on")" == "/data/certs/dns.pem" ]]
# The public listener always terminates TLS and speaks the PROXY protocol on
# its own, so the local listener must not carry those switches.
[[ "$(jq -r '.dohTls' <<<"$on")" == "null" ]]
[[ "$(jq -r '.proxyProtocol' <<<"$on")" == "null" ]]
[[ "$(jq -r '.udpListen.profile' <<<"$on")" == "local" ]]
[[ "$(jq -r '.edgeProfiles.public.ipv4' <<<"$on")" == "192.0.2.10" ]]
[[ "$(jq -r '.edgeProfiles.local.ipv4' <<<"$on")" == "203.0.113.1" ]]
[[ "$(jq -r '.sync.url' <<<"$on")" == "http://10.77.0.11:30130/api/internal/smart-dns/clients" ]]

printf "public DNS projection: ok\n"

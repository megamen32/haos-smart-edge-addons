#!/usr/bin/env bash

set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work_dir="$repo_dir/.test-tmp/transport-config"
importer="$repo_dir/rootfs/usr/bin/prepare-singbox-config.sh"
validator="$repo_dir/rootfs/usr/bin/validate-singbox-config.sh"
runtime_configurer="$repo_dir/rootfs/usr/bin/configure-runtime-inbounds.sh"

rm -rf "$work_dir"
mkdir -p "$work_dir"
if [[ ${KEEP_TEST_TMP:-0} != 1 ]]; then trap 'rm -rf "$work_dir"' EXIT INT TERM; fi

cat >"$work_dir/source.json" <<'JSON'
{
  "outbounds": [
    {"type":"direct","tag":"direct"},
    {"type":"vless","tag":"de-direct","server":"de.example","server_port":443,"uuid":"de-direct-uuid","tls":{"enabled":true,"utls":{"enabled":true},"reality":{"enabled":true,"public_key":"key","short_id":"id"}}},
    {"type":"vless","tag":"de-cdn","server":"de-cdn.example","server_port":443,"uuid":"de-cdn-uuid","tls":{"enabled":true,"utls":{"enabled":true}},"transport":{"type":"ws","path":"/de"}},
    {"type":"urltest","tag":"de-regional","outbounds":["de-direct","de-cdn"],"url":"https://www.gstatic.com/generate_204","interval":"10s"},
    {"type":"vless","tag":"us-reality","server":"us.example","server_port":443,"uuid":"us-reality-uuid","tls":{"enabled":true,"utls":{"enabled":true},"reality":{"enabled":true,"public_key":"key","short_id":"id"}}},
    {"type":"vless","tag":"us-cdn","server":"us-cdn.example","server_port":443,"uuid":"us-cdn-uuid","tls":{"enabled":true,"utls":{"enabled":true}},"transport":{"type":"ws","path":"/us"}},
    {"type":"urltest","tag":"us-regional","outbounds":["us-reality","us-cdn"],"url":"https://www.gstatic.com/generate_204","interval":"10s"},
    {"type":"vless","tag":"fi-helsinki","server":"fi.example","server_port":443,"uuid":"fi-uuid","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"www.google.com","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"key","short_id":"id"}}}
  ]
}
JSON

cat >"$work_dir/sing-box" <<'SH'
#!/bin/sh
[ "$1" = check ] && [ "$2" = -c ]
SH
chmod 0700 "$work_dir/sing-box"

SING_BOX_BIN="$work_dir/sing-box" VALIDATOR_BIN="$validator" \
  bash "$importer" "$work_dir/source.json" de-regional "$work_dir/generated.json" 23128 us-regional

jq -e '
  ([.outbounds[].tag] | sort) == (["de-cdn","de-direct","de-regional","us-cdn","us-reality","us-regional"] | sort)
  and .route.final == "de-regional"
  and ([.outbounds[] | select(.tag == "de-regional" and .type == "urltest" and (.outbounds | length) == 2)] | length) == 1
  and ([.outbounds[] | select(.tag == "us-regional" and .type == "urltest" and (.outbounds | length) == 2)] | length) == 1
' "$work_dir/generated.json" >/dev/null

# The importer bootstraps only the primary and Telegram groups; the panel
# renders the full source with every regional outbound. Add the Finland leaf
# from the source fixture so the runtime stage exercises the fi lane too.
jq --slurpfile src "$work_dir/source.json" \
  '.outbounds += ([$src[0].outbounds[] | select(.tag == "fi-helsinki" or .tag == "direct")])
   | .outbounds += [{type:"urltest",tag:"world-auto",outbounds:["de-direct","us-reality","fi-helsinki"],url:"https://www.gstatic.com/generate_204",interval:"30s"}]' \
  "$work_dir/generated.json" >"$work_dir/generated-full.json"
mv "$work_dir/generated-full.json" "$work_dir/generated.json"

printf '%s\n' '{"users":[{"username":"test-user","password":"test-password"}]}' >"$work_dir/proxy-users.json"

bash "$runtime_configurer" "$work_dir/generated.json" "$work_dir/runtime.json" true 12555 us-regional true 3127 us-regional true 3128 de-regional true 3126 fi-helsinki true 3130 direct true 3125 world-auto "$work_dir/proxy-users.json" true

SING_BOX_BIN="$work_dir/sing-box" \
  bash "$validator" "$work_dir/runtime.json" 23128 de-regional us-regional true 3127 us-regional true 3128 de-regional true 3126 fi-helsinki true 3130 direct true 3125 world-auto true

# The panel adds the authenticated QUIC leaf after the VLESS importer.
# Startup validation and OpenAI expansion must both accept that real transport.
jq '.outbounds += [{type:"hysteria2",tag:"us-hysteria2",server:"us.example",server_port:24443,password:"test-private-auth",tls:{enabled:true,server_name:"us.example",alpn:["h3"]}}]
    | .outbounds |= map(if .tag == "us-regional" then .outbounds += ["us-hysteria2"] else . end)'   "$work_dir/generated.json" >"$work_dir/generated-hy2.json"
bash "$runtime_configurer" "$work_dir/generated-hy2.json" "$work_dir/runtime-hy2.json" true 12555 us-regional true 3127 us-regional true 3128 de-regional true 3126 fi-helsinki true 3130 direct true 3125 world-auto "$work_dir/proxy-users.json" true
validate_hy2_runtime() {
  SING_BOX_BIN="$work_dir/sing-box" bash "$validator" "$1" 23128 de-regional us-regional true 3127 us-regional true 3128 de-regional true 3126 fi-helsinki true 3130 direct true 3125 world-auto true
}
validate_hy2_runtime "$work_dir/runtime-hy2.json"
jq -e '(.outbounds[] | select(.tag == "openai-us-route") | .outbounds | index("us-hysteria2")) != null' "$work_dir/runtime-hy2.json" >/dev/null
for mutation in '.password = ""' '.tls.enabled = false' '.tls.insecure = true' '.tls.server_name = ""'; do
  jq ".outbounds |= map(if .tag == \"us-hysteria2\" then $mutation else . end)" "$work_dir/runtime-hy2.json" >"$work_dir/runtime-hy2-invalid.json"
  if validate_hy2_runtime "$work_dir/runtime-hy2-invalid.json" >"$work_dir/invalid-check.log" 2>&1; then
    printf 'validator accepted unsafe Hysteria 2 configuration: %s\n' "$mutation" >&2
    exit 1
  fi
done

jq -e '
  ([.inbounds[] | select(.type == "http" and .tag == "lan-us-http" and .listen == "0.0.0.0" and .listen_port == 3127 and ((.users // []) | length) == 0)] | length) == 1
  and ([.route.rules[] | select(.outbound == "us-regional" and ((.inbound // []) | index("lan-us-http")))] | length) == 1
  and ([.inbounds[] | select(.type == "http" and .tag == "wan-us-http" and .listen_port == 13127 and (.users | length) == 1)] | length) == 1
  and ([.route.rules[] | select(.outbound == "us-regional" and ((.inbound // []) | index("wan-us-http")))] | length) == 1
  and ([.inbounds[] | select(.type == "http" and .tag == "lan-de-http" and .listen == "0.0.0.0" and .listen_port == 3128 and ((.users // []) | length) == 0)] | length) == 1
  and ([.route.rules[] | select(.outbound == "de-regional" and ((.inbound // []) | index("lan-de-http")))] | length) == 1
  and ([.inbounds[] | select(.type == "http" and .tag == "wan-de-http" and .listen_port == 13128 and (.users | length) == 1)] | length) == 1
  and ([.route.rules[] | select(.outbound == "de-regional" and ((.inbound // []) | index("wan-de-http")))] | length) == 1
  and ([.inbounds[] | select(.type == "http" and .tag == "lan-fi-http" and .listen == "0.0.0.0" and .listen_port == 3126 and ((.users // []) | length) == 0)] | length) == 1
  and ([.route.rules[] | select(.outbound == "fi-helsinki" and ((.inbound // []) | index("lan-fi-http")))] | length) == 1
  and ([.inbounds[] | select(.type == "http" and .tag == "wan-fi-http" and .listen_port == 13126 and (.users | length) == 1)] | length) == 1
  and ([.route.rules[] | select(.outbound == "fi-helsinki" and ((.inbound // []) | index("wan-fi-http")))] | length) == 1
  and ([.inbounds[] | select(.type == "http" and .tag == "lan-world-http" and .listen == "0.0.0.0" and .listen_port == 3125 and ((.users // []) | length) == 0)] | length) == 1
  and ([.route.rules[] | select(.outbound == "world-auto" and ((.inbound // []) | index("lan-world-http")))] | length) == 1
  and ([.inbounds[] | select(.type == "http" and .tag == "wan-world-http" and .listen_port == 13125 and (.users | length) == 1)] | length) == 1
  and ([.route.rules[] | select(.outbound == "world-auto" and ((.inbound // []) | index("wan-world-http")))] | length) == 1
  and ([.inbounds[] | select(.type == "http" and .tag == "lan-ru-http" and .listen == "0.0.0.0" and .listen_port == 3130 and ((.users // []) | length) == 0)] | length) == 1
  and ([.route.rules[] | select(.outbound == "direct" and ((.inbound // []) | index("lan-ru-http")))] | length) == 1
  and ([.inbounds[] | select(.type == "http" and .tag == "wan-ru-http" and .listen_port == 13130 and (.users | length) == 1)] | length) == 1
  and ([.route.rules[] | select(.outbound == "direct" and ((.inbound // []) | index("wan-ru-http")))] | length) == 1
' "$work_dir/runtime.json" >/dev/null


jq -e '
  (.outbounds[] | select(.tag == "ai-route")) as $sel
  | $sel.type == "selector"
  and ($sel.outbounds == ["ai-blocked","fi-helsinki","de-regional"])
  and ($sel.default == "ai-blocked")
  and (.experimental.clash_api.external_controller == "127.0.0.1:9095")
  and ((([.outbounds[].tag] as $tags | [$sel.outbounds[] | select(. as $m | ($tags | index($m)) == null)] | length)) == 0)
' "$work_dir/runtime.json" >/dev/null

jq -e '
  (.route.rules | to_entries | map(select(.value.outbound == "ai-route" and .value.inbound == null)) | first | .key) as $ai
  | (.route.rules | to_entries | map(select(((.value.inbound // []) | index("lan-ru-http")) or ((.value.inbound // []) | index("wan-ru-http")))) | map(.key) | max) as $lane_max
  | (.route.rules | to_entries | map(select((.value.inbound // []) | index("telegram-tproxy"))) | first | .key) as $tg
  | $ai > $lane_max and $ai < $tg
' "$work_dir/runtime.json" >/dev/null

# A lane that a person chose stays that lane; the same lane asked by this
# host's own TLS edge obeys the country guard.
jq -e '
  (.route.rules | to_entries | map(select(.value.outbound == "ai-route" and .value.inbound != null))) as $own
  | ($own | length) == 1
  and $own[0].value.source_ip_cidr == ["127.0.0.0/8","::1/128"]
  and ($own[0].value.inbound | sort) == ["lan-de-http","lan-fi-http","lan-us-http","lan-world-http"]
  and ($own[0].value.domain_suffix | index("claudeusercontent.com")) != null
  and $own[0].key < (.route.rules | to_entries | map(select(.value.inbound == ["lan-fi-http"])) | first | .key)
' "$work_dir/runtime.json" >/dev/null

# Rendering an already rendered config changes nothing.
bash "$runtime_configurer" "$work_dir/runtime.json" "$work_dir/runtime-again.json" true 12555 us-regional true 3127 us-regional true 3128 de-regional true 3126 fi-helsinki true 3130 direct true 3125 world-auto "$work_dir/proxy-users.json" true
cmp <(jq -S . "$work_dir/runtime.json") <(jq -S . "$work_dir/runtime-again.json")

for mutation in '.outbounds |= map(if .tag == "ai-route" then .default = "fi-helsinki" else . end)' \
  '.route.rules |= map(select(.inbound != ["ai-block-in"]))' '.inbounds |= map(select(.tag != "ai-block-in"))'; do
  jq "$mutation" "$work_dir/runtime.json" >"$work_dir/runtime-open.json"
  if SING_BOX_BIN="$work_dir/sing-box" bash "$validator" "$work_dir/runtime-open.json" 23128 de-regional us-regional true 3127 us-regional true 3128 de-regional true 3126 fi-helsinki true 3130 direct true 3125 world-auto true >/dev/null 2>&1; then
    printf 'validator accepted an AI route without its guard: %s\n' "$mutation" >&2
    exit 1
  fi
done

jq -e '([.route.rules[] | select(.outbound == "ai-route" and .inbound == null and ((.domain_suffix // []) | index("openai.com")) and ((.domain_suffix // []) | index("anthropic.com")))] | length) == 1' "$work_dir/runtime.json" >/dev/null

bash "$runtime_configurer" "$work_dir/generated.json" "$work_dir/runtime-noai.json" true 12555 us-regional true 3127 us-regional true 3128 de-regional true 3126 fi-helsinki true 3130 direct true 3125 world-auto "$work_dir/proxy-users.json" false

jq -e '
  ([.outbounds[] | select(.tag == "ai-route")] | length) == 0
  and (.experimental.clash_api.external_controller == "127.0.0.1:9095")
  and ([.outbounds[] | select(.tag == "telegram-route" and .interrupt_exist_connections == false)] | length) == 1
  and ([.route.rules[] | select(.outbound == "ai-route")] | length) == 0
  and ([.inbounds[], .outbounds[] | select(.tag | startswith("ai-block"))] | length) == 0
' "$work_dir/runtime-noai.json" >/dev/null

printf 'transport auto-selection contract: PASS (ai-route selector, clash api, rule order, disabled path)\n'

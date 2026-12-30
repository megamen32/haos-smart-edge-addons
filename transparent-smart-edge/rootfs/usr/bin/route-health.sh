#!/usr/bin/env bash
# route-health.sh — automatic best-route selection and self-healing for the
# ai-route selector. Every round it probes each regional lane through the
# add-on's own LAN HTTP proxy inbounds (a real end-to-end request to the AI
# network, which also tells the country the lane really leaves from), and
# switches the selector via the local clash API when the shared planner says so:
#   * the currently selected lane starts erroring (heal),
#   * another proven lane is three times faster for two consecutive rounds, by
#     the same rule as the client on a computer, or
#   * the lane leaves from a denied or unknown country. Without an admitted
#     lane the AI group goes to an outbound that lets nothing out.
# The same controller also verifies native Telegram and steers its selector.
# Upstream failure never restarts the healthy DNS/TLS stack.

set -uo pipefail

OPTIONS_PATH="${OPTIONS_PATH:-/data/options.json}"
# shellcheck source=/dev/null
source /usr/lib/transparent-smart-edge-options.sh 2>/dev/null || true
if ! declare -F option >/dev/null 2>&1; then
    option() { printf '%s' "$2"; }
fi

CLASH_API="${ROUTE_HEALTH_CLASH_API:-http://127.0.0.1:9095}"
SELECTOR="${ROUTE_HEALTH_SELECTOR:-ai-route}"
STATE_PATH="${ROUTE_HEALTH_STATE:-/data/route-health-state.json}"
INTERVAL="${ROUTE_HEALTH_INTERVAL:-45}"
PROBE_URL="${ROUTE_HEALTH_PROBE_URL:-https://www.cloudflare.com/cdn-cgi/trace}"
CURL="${CURL_BIN:-curl}"
# Empty means the rule of the planner: a kept address moves for a big gain only.
SWITCH_GAIN="${ROUTE_HEALTH_SWITCH_GAIN_PERCENT:-}"
AI_DENY_COUNTRIES="${ROUTE_HEALTH_AI_DENY_COUNTRIES:-RU}"
AI_BLOCKED=ai-blocked
ONCE="${ROUTE_HEALTH_ONCE:-false}"
TELEGRAM_PROBE="${ROUTE_HEALTH_TELEGRAM_PROBE:-/usr/bin/route-probe}"
TELEGRAM_ENABLED="${ROUTE_HEALTH_TELEGRAM_ENABLED:-$(option telegram_tproxy_enabled false)}"
TELEGRAM_STATE="${ROUTE_HEALTH_TELEGRAM_STATE:-/data/telegram-route-health-state.json}"
AI_ENABLED="${ROUTE_HEALTH_AI_ENABLED:-$(option ai_route_enabled true)}"
PROBE_KIND=ai
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BEZ_PLAN_ADAPTER="${BEZ_PLAN_ADAPTER:-/usr/lib/bez/plan-adapter.sh}"
[[ -r "$BEZ_PLAN_ADAPTER" ]] || { printf "shared planner adapter unavailable\n" >&2; exit 1; }
source "$BEZ_PLAN_ADAPTER"
OPENAI_POLICY="${OPENAI_US_POLICY_PATH:-$SCRIPT_DIR/../../etc/transparent-smart-edge/openai-us-policy.json}"
OPENAI_CONFIG="${ROUTE_HEALTH_OPENAI_CONFIG:-/data/singbox-runtime.json}"
OPENAI_STATE="${ROUTE_HEALTH_OPENAI_STATE:-/data/openai-route-health-state.json}"


lanes_default="$(option lan_fi_proxy_outbound_tag fi-helsinki):$(option lan_fi_proxy_port 3126) $(option lan_de_proxy_outbound_tag de-regional):$(option lan_de_proxy_port 3128)"
LANES="${ROUTE_HEALTH_LANES:-$lanes_default}"

log() { printf 'route-health: %s\n' "$*"; }

state_write() {
    jq '.' <<<"$1" >/dev/null 2>&1 || return 1
    printf '%s' "$1" >"${STATE_PATH}.tmp" && mv -f "${STATE_PATH}.tmp" "$STATE_PATH"
}

probe_lane() { # port -> "ok <seconds> [country]" | "unknown" | "err"
    local out code seconds country
    if [[ "$PROBE_KIND" == telegram ]]; then
        "$TELEGRAM_PROBE" -proxy "127.0.0.1:$1" -timeout 3s 2>/dev/null || printf 'err'
        return
    fi
    out="$("$CURL" -s --max-filesize 4096 -w '\n%{http_code} %{time_total}' --noproxy '' -x "http://127.0.0.1:$1" -m 6 "$PROBE_URL" 2>/dev/null)" || { printf 'err'; return; }
    country="$(sed -n 's/^loc=\([A-Z][A-Z]\)$/\1/p' <<<"$out")"
    out="${out##*$'\n'}"
    code="${out%% *}"
    seconds="${out##* }"
    if [[ "$code" =~ ^2[0-9][0-9]$ && "$seconds" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
        printf 'ok %s %s' "$seconds" "$country"
    elif [[ "$code" == 429 || "$code" =~ ^5[0-9][0-9]$ ]]; then
        printf 'unknown'
    else printf 'err'; fi
}

clash_get_now() {
    "$CURL" --noproxy '*' -fsS -m 3 "$CLASH_API/proxies/$SELECTOR" 2>/dev/null | jq -r '.now // empty' 2>/dev/null
}

clash_select() { # tag
    "$CURL" --noproxy '*' -fsS -m 3 -X PUT -H 'Content-Type: application/json' \
        -d "{\"name\":\"$1\"}" "$CLASH_API/proxies/$SELECTOR" >/dev/null 2>&1
}

wait_for_clash() {
    local i
    for i in $(seq 1 30); do
        [[ -n "$(clash_get_now)" ]] && return 0
        sleep 1
    done
    return 1
}

round() {
    local current observed spec tag port result ok latency country checked now_ms guard=null
    local candidates='[]' snapshot response plan_state context before after target_allowed=false
    # The number is the layout of the state: an older or newer planner starts
    # its own file instead of refusing this one.
    local engine_state="${STATE_PATH}.bez-plan-2.json"
    before="$(sha256sum "$OPENAI_CONFIG" 2>/dev/null)" || before=unavailable
    context="$(printf '%s\n%s\n%s' "$SELECTOR" "$LANES" "$before" | sha256sum)"
    context="${context%% *}"
    current="$(clash_get_now)" || current=
    observed="$current"
    if [[ "$PROBE_KIND" == ai ]]; then
        guard="$(jq -cn --arg deny "$AI_DENY_COUNTRIES" --arg blocked "$AI_BLOCKED" \
            '{deny_countries:($deny | split(",")),blocked:$blocked}')" || return 1
    fi
    for spec in $LANES; do
        tag="${spec%%:*}"; port="${spec##*:}"
        result="$(probe_lane "$port")"
        checked=$(( $(date +%s) * 1000 ))
        ok=false; latency=null; country=
        if [[ "$result" == 'ok '* ]]; then
            read -r _ latency country <<<"$result"
            latency="$(awk -v t="$latency" 'BEGIN { if (t > 0) printf "%.0f", t * 1000; else printf "null" }')"
            [[ "$latency" != null && "$latency" != 0 ]] && ok=true || ok=null
        elif [[ "$result" == unknown ]]; then
            ok=null
        fi
        candidates="$(jq -cn --argjson previous "$candidates" --arg id "$tag" \
            --argjson ok "$ok" --argjson at "$checked" --argjson ms "$latency" --arg country "$country" \
            '$previous + [{id:$id,ok:$ok,checked_at_ms:$at,latency_ms:$ms,
              country:(if $country == "" then null else $country end)}]')" || return 1
    done
    now_ms=$(( $(date +%s) * 1000 ))
    snapshot="$(jq -cn --arg context "$context" --arg current "$current" \
        --argjson now "$now_ms" --argjson state "$(bez_plan_state "$engine_state")" \
        --argjson candidates "$candidates" --argjson guard "$guard" \
        --argjson gain "${SWITCH_GAIN:-null}" \
        '{schema_version:1,family:"regional",now_ms:$now,context:$context,
          current:(if $current == "" then null else $current end),state:$state,candidates:$candidates,
          policy:{sticky:true,switch_gain_percent:$gain,min_success_streak:1,failure_streak_to_switch:1,
            improvement_success_streak:2,max_observation_age_ms:180000,guard:$guard}}')" || return 1
    if ! bez_plan_call regional "$snapshot" "$engine_state"; then
        log "$SELECTOR: shared planner unavailable; retaining selectors and streams"
        return 1
    fi
    case "$BEZ_PLAN_ACTION" in
        hold) ;;
        select)
            for spec in $LANES; do [[ "${spec%%:*}" != "$BEZ_PLAN_TARGET" ]] || target_allowed=true; done
            [[ "$guard" == null || "$BEZ_PLAN_TARGET" != "$AI_BLOCKED" ]] || target_allowed=true
            [[ "$target_allowed" == true ]] || { log 'planner target outside observed lanes'; return 1; }
            after="$(sha256sum "$OPENAI_CONFIG" 2>/dev/null)" || after=unavailable
            # A plan cannot replace another writer's selection or newer topology.
            if [[ "$after" != "$before" || -z "$current" || "$(clash_get_now)" != "$current" ]]; then
                log "$SELECTOR: effect precondition changed; plan withheld"
                return 1
            fi
            if clash_select "$BEZ_PLAN_TARGET"; then
                observed="$(clash_get_now)" || observed=
                if [[ "$observed" != "$BEZ_PLAN_TARGET" ]]; then
                    log "$SELECTOR: selector write not confirmed"
                    return 1
                fi
                log "SWITCH ${SELECTOR} -> ${BEZ_PLAN_TARGET} (from ${current}) | ${BEZ_PLAN_REASON}"
            else
                log "$SELECTOR: selector write failed; retaining observed state"
                return 1
            fi
            ;;
        *) log 'unexpected regional effect'; return 1 ;;
    esac
    # Keep the existing light status path. Decision history remains opaque in
    # its separate file, and only a verified readback is called chosen.
    response="$(jq -cn --arg chosen "$observed" --arg reason "$BEZ_PLAN_REASON" \
        --arg action "$BEZ_PLAN_ACTION" --arg selector "$SELECTOR" \
        --argjson checked "$((now_ms / 1000))" --argjson observations "$candidates" \
        '{chosen:(if $chosen == "" then null else $chosen end),engine:"bez-plan",selector:$selector,
          reason:$reason,action:$action,checked_at:$checked,observations:$observations}')" || return 1
    state_write "$response" || return 1
    log "$SELECTOR: $BEZ_PLAN_ACTION ($BEZ_PLAN_REASON); existing streams retained"
}

# The expensive checks have a separate process and never delay Telegram or the regional probes.
codex_lanes=""
codex_generation=""
codex_pid=""
codex_light_ready=false
codex_round() {
    [[ -x /usr/bin/codex-route-health && "$ONCE" != true ]] || return 0
    local snapshot
    snapshot="$(mktemp /run/.openai-codex-probes.XXXXXX)" || return 1
    if ! printf '%s\n%s\n' "$codex_generation" "$codex_lanes" >"$snapshot" || ! mv -f "$snapshot" /run/openai-codex-probes; then
        rm -f "$snapshot"
        return 1
    fi
    # Even an empty snapshot is an observation for the shared Codex policy.
    # The worker owns readback and effects; this supervisor never selects a leaf.
    if [[ -z "$codex_pid" ]] || ! kill -0 "$codex_pid" 2>/dev/null; then
        /usr/bin/codex-route-health &
        codex_pid=$!
    fi
}

openai_round() {
    codex_light_ready=false
    codex_lanes=""
    codex_generation=""
    local SELECTOR=openai-us-route STATE_PATH="$OPENAI_STATE" PROBE_KIND=openai
    local LANES PROBE_URL OPENAI_COUNTRY_URL runtime_digest
    [[ -s "$OPENAI_CONFIG" ]] || return 0
    codex_generation="$(stat -c '%Y:%i:%s' "$OPENAI_CONFIG")" || return 1
    runtime_digest="$(sha256sum "$OPENAI_CONFIG")" || return 1
    runtime_digest="${runtime_digest%% *}"
    # Read only nonsecret tags/ports. Probes bypass the selector itself.
    LANES="$(jq -er '
      . as $r
      | [.outbounds[]? | select(.tag == "openai-us-route" and .type == "selector")] as $groups
      | if ($groups | length) == 0 then "" else
        if ($groups | length) != 1 then error("duplicate OpenAI selector") else . end
        | [$groups[0].outbounds[] | select(. != "openai-us-blocked")] as $wanted
        | [.inbounds[]? | select((.tag | test("^openai-us-probe-[0-9]+$")) and .listen == "127.0.0.1")
          | . as $i
          | [$r.route.rules[]? | select(.inbound == [$i.tag]) | .outbound] as $route
          | if ($route | length) == 1 and ($route[0] | test("^[A-Za-z0-9_.-]+$"))
              and ($wanted | index($route[0])) != null
              and ([$r.outbounds[]? | select(.tag == $route[0])
                | select(.type as $kind | ["vless","vmess","trojan","shadowsocks","hysteria2","tuic","wireguard"] | index($kind) != null)] | length) == 1
              and ($i.listen_port | type) == "number"
              and $i.listen_port > 18100 and $i.listen_port < 65536
            then {tag:$route[0],port:$i.listen_port}
            else error("unverified OpenAI health inbound") end] as $pairs
        | if ($pairs | length) != ($wanted | length) or ($pairs | length) == 0
            or ($pairs | map(.tag) | unique | length) != ($wanted | length)
            or ($pairs | map(.port) | unique | length) != ($wanted | length)
          then error("incomplete OpenAI health topology")
          else [$pairs[] | .tag + ":" + (.port | tostring)] | join(" ") end
        end' "$OPENAI_CONFIG" 2>/dev/null)" || {
          python3 "$SCRIPT_DIR/../lib/bez/openai_route.py" --clash "$CLASH_API" \
              --expected-digest "$runtime_digest" --config "$OPENAI_CONFIG" --state "$OPENAI_STATE" \
              --invalid-topology || return 1
          log 'OpenAI health topology invalid; refusing an unverified exit'
          return 1
        }
    [[ -n "$LANES" ]] || return 0
    PROBE_URL="$(jq -er '.probeUrl' "$OPENAI_POLICY" 2>/dev/null)" || return 1
    OPENAI_COUNTRY_URL="$(jq -er '.countryProbeUrl' "$OPENAI_POLICY" 2>/dev/null)" || return 1
    [[ "$PROBE_URL" == https://chatgpt.com/robots.txt && "$OPENAI_COUNTRY_URL" == https://www.cloudflare.com/cdn-cgi/trace ]] || {
        python3 "$SCRIPT_DIR/../lib/bez/openai_route.py" --clash "$CLASH_API" \
            --expected-digest "$runtime_digest" --config "$OPENAI_CONFIG" --state "$OPENAI_STATE" \
            --invalid-topology || return 1
        log 'OpenAI health URL policy invalid; no arbitrary probes'
        return 1
    }
    local -a validated_lanes
    read -r -a validated_lanes <<<"$LANES"
    codex_lanes="$LANES"
    python3 "$SCRIPT_DIR/../lib/bez/openai_route.py" --clash "$CLASH_API" \
        --expected-digest "$runtime_digest" --config "$OPENAI_CONFIG" --state "$OPENAI_STATE" "${validated_lanes[@]}" || return 1
    codex_light_ready=true
}

telegram_round() {
    local SELECTOR=telegram-route STATE_PATH="$TELEGRAM_STATE" PROBE_KIND=telegram
    if [[ ! -x "$TELEGRAM_PROBE" ]]; then
        log "native Telegram probe unavailable; selection is not verified"
        return 1
    fi
    round
}

main() {
    log "started: lanes=[${LANES// /, }] probe=${PROBE_URL} every ${INTERVAL}s"
    if ! wait_for_clash; then
        log "clash API not reachable at ${CLASH_API}; selector control unavailable this start"
    fi
    # Saved selections are evidence only; the Rust plan owns restoration.
    while true; do
        if [[ "$AI_ENABLED" == true ]]; then round; fi
        openai_round
        codex_round
        if [[ "$TELEGRAM_ENABLED" == true ]]; then telegram_round; fi
        [[ "$ONCE" == true ]] && break
        sleep "$INTERVAL"
    done
}

main "$@"

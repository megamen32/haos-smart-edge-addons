#!/usr/bin/env bash
# The boot-time TPROXY policy apply in run.sh is one-shot. If an interface
# race or an external flush removes the nft table or the marked route, every
# listener health check stays green while the Telegram lane silently dies
# (2026-09-06 incident). This watchdog re-applies the idempotent policy from
# telegram-tproxy-policy.sh until the transparent path exists again.
set -euo pipefail

POLICY_BIN="${POLICY_BIN:-/usr/bin/telegram-tproxy-policy.sh}"
BEZ_PLAN_ADAPTER="${BEZ_PLAN_ADAPTER:-/usr/lib/bez/plan-adapter.sh}"
PLAN_STATE="${TELEGRAM_TPROXY_PLAN_STATE:-/data/telegram-tproxy-policy.bez-plan.json}"
adapter_ready=0
if [[ -r "$BEZ_PLAN_ADAPTER" ]] && source "$BEZ_PLAN_ADAPTER"; then
    adapter_ready=1
else
    printf 'telegram tproxy shared planner adapter unavailable; effects withheld\n' >&2
fi

usage() {
    printf 'usage: telegram-tproxy-watchdog.sh PORT [interval-seconds] [--once]\n' >&2
    exit 2
}

[[ $# -ge 1 ]] || usage
port=""
interval=""
once=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --once)
            once=1
            ;;
        *)
            if [[ -z "$port" ]]; then
                port="$1"
            elif [[ -z "$interval" ]]; then
                interval="$1"
            else
                usage
            fi
            ;;
    esac
    shift
done
[[ "$port" =~ ^[0-9]+$ ]] || usage
[[ -z "$interval" || "$interval" =~ ^[0-9]+$ ]] || usage
interval="${interval:-15}"
(( port > 0 && port < 65536 && interval > 0 && interval <= 3600 )) || usage

policy_present() {
    "$POLICY_BIN" "$port" --present >/dev/null 2>&1
}

round() {
    (( adapter_ready )) || return 1
    local rc=0 local_ok=null prerequisite=null now saved request
    if [[ -x "$POLICY_BIN" ]]; then
        prerequisite=true
        policy_present || rc=$?
        case "$rc" in 0) local_ok=true ;; 1) local_ok=false ;; *) local_ok=null ;; esac
    fi
    now=$(( $(date +%s) * 1000 ))
    saved="$(bez_plan_state "$PLAN_STATE")" || return 1
    request="$(jq -cn --argjson state "$saved" --argjson now "$now" --arg port "$port" \
        --argjson prerequisite "$prerequisite" --argjson local "$local_ok" \
        '{schema_version:1,family:"local_repair",now_ms:$now,context:("haos-tproxy-policy:"+$port),
          state:$state,target:"haos_tproxy_policy",desired_enabled:true,
          prerequisite:{ok:$prerequisite,checked_at_ms:$now},local:{ok:$local,checked_at_ms:$now},upstream:null}')" || return 1
    bez_plan_call local_repair "$request" "$PLAN_STATE" || return 1
    case "$BEZ_PLAN_ACTION:$BEZ_PLAN_TARGET" in
        hold:haos_tproxy_policy) ;;
        repair:haos_tproxy_policy)
            printf 'telegram tproxy policy repair requested by shared engine (%s)\n' "$BEZ_PLAN_REASON"
            "$POLICY_BIN" "$port" --apply || printf 'telegram tproxy re-apply failed\n'
            ;;
        *) printf 'unexpected tproxy shared planner effect; withheld\n' >&2; return 1 ;;
    esac
}

while true; do
    # The watchdog is a service-critical child. Planner uncertainty keeps the
    # loop alive; it must never turn into a whole-app restart via wait -n.
    round || printf 'telegram tproxy planner unavailable; retaining local policy\n' >&2
    if [[ "$once" == 1 ]]; then
        exit 0
    fi
    sleep "$interval"
done

#!/usr/bin/env bash
# The historical entry point now exercises the shared executable, not shell
# selection state. Missing build dependencies fail the gate explicitly.
set -euo pipefail

app_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo_dir="$(cd "$app_dir/../../.." && pwd)"
if [[ -z "${BEZ_PLAN_BIN:-}" ]]; then
    build_log="$(mktemp "${TMPDIR:-/tmp}/bez-route-health-build.XXXXXX")"
    trap 'rm -f "$build_log"' EXIT INT TERM
    timeout 180 cargo +1.82.0 build --manifest-path "$repo_dir/rust/bez-autoheal/Cargo.toml" \
        -p bez-plan --locked --jobs 1 --message-format=json >"$build_log"
    BEZ_PLAN_BIN="$(python3 - "$build_log" <<'PY'
import json, sys
path = None
for line in open(sys.argv[1]):
    event = json.loads(line)
    if event.get('reason') == 'compiler-artifact' and event.get('target', {}).get('name') == 'bez-plan':
        path = event.get('executable') or path
if not path:
    raise SystemExit('real shared planner executable missing from Cargo output')
print(path)
PY
    )"
    export BEZ_PLAN_BIN
fi
[[ -x "$BEZ_PLAN_BIN" ]] || { printf 'real shared planner unavailable\n' >&2; exit 1; }
cd "$repo_dir/tests"
python3 -m unittest -v \
    test_haos_shared_engine.HaosEngineFixture.test_regional_and_telegram_failover_then_external_outage_hold \
    test_haos_shared_engine.HaosEngineFixture.test_regional_improvement_requires_second_round \
    test_haos_shared_engine.HaosEngineFixture.test_ai_route_leaves_a_denied_country_and_blocks_without_an_admitted_one \
    test_haos_shared_engine.HaosEngineFixture.test_ai_route_opens_only_after_a_country_was_seen

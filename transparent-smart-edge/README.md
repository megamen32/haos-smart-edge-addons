# Transparent Smart Edge add-on

The release source is the exact reviewed commit in public `megamen32/vpn-panel`.
Build `scripts/build-haos-addon-image.sh --save <archive>` on an ARM64 development
host, then publish the versioned image with `skopeo` using authorized registry
credentials. Do not run `render-operator.py` on the build context or copy app data
into it. The public Store repository owns the metadata and compatibility snapshot;
advance it only after the image is checked and its registry digest is recorded.

### Configure before updating

In Home Assistant, back up the add-on (including its data and options), then
prepare and save the target's own options before starting the new version:

- `edge_ipv4`: the synthetic IPv4 answer your LAN routes to the TLS edge.
  Keep your current working value; `203.0.113.1` is an example.
- `smartdns_sync_url`: the reachable panel sync URL if the installation uses
  panel sync. Keep the token in private `/data/config.json`. Standalone installs
  without a `sync` block can leave the option empty.
- `lan_dns_peers`: the IP literals of the LAN router, this gateway, its partner
  resolver and any other serving-pool addresses. Use `[]` only when there are
  no such peers. Neither upstream may point to a peer or a private IP.

Do not change the router's DNS pool or the transport configuration. On a
working install, obtain approval before updating. Afterwards check Supervisor
health and logs, ordinary DNS and UDP/TCP answers for a selected site, HTTPS
for selected sites and Claude from a LAN client. On failure, restore the prior
version and its app-data/options backup and repeat the same checks.

This local HAOS add-on runs the existing VPN Panel `smartdns-go` resolver,
Smart Edge, and a pinned statically linked sing-box `1.13.14` together.
SmartDNS selects configured domains and synthesizes the configured synthetic address;
the TCP edge reads TLS SNI and opens an HTTP `CONNECT` tunnel through the
add-on's loopback-only sing-box listener.

Route and repair decisions use the shared Rust `bez-domain` core through
`bez-plan`. Go, Python and shell retain their existing measurement and effect
boundaries; no additional healing daemon is introduced. The image build stages
the Rust workspace and shared adapter from one exact Git commit with
`scripts/stage-infrastructure-planner.py`, then builds the planner with pinned
Rust 1.82. The generated `shared-autoheal` directory is build input, not a
second source tree to edit. See the
[owner matrix](../../../rust/bez-autoheal/docs/shared-autoheal-owners.md) for
the distinct regional, OpenAI, Codex and local-repair contours.

The AI and Telegram lanes follow the rule of the desktop client
(`bez-domain/src/gain.rs`): a healthy lane is left only for one that is three
times faster in two rounds in a row, a failed lane at once. The AI route also
has a country guard. Each round asks through every lane which country the
Internet sees; a lane from a denied country (`RU`) or an unknown one is not
used, and without an admitted lane the selector stands on `ai-blocked`, which
rejects. After a start the route is therefore closed until the first round.

`/data/config.json` is the durable, panel-rendered SmartDNS policy. On first
boot only, a direct-only safe default is created there. Each start writes
listener and proxy overrides to `/data/runtime-config.json` and persists the
target's network settings without replacing its routing rules.

After an atomic policy update, send `SIGHUP` to `smartdns` to reload its routing
rules without restarting the add-on or interrupting the TLS edge, sing-box, or
active consumer sessions. Only the policy-owned routing fields are refreshed;
listener addresses, upstream transports, and transient edge authorizations stay
with the running runtime. A running add-on exposes `/run/smartdns-policy-reload`;
deployment tooling must require that marker before sending the signal.

The transport is intentionally not bundled: `/data/singbox.json` contains the
real VLESS leaves plus the `de-regional` and `us-regional` sing-box `urltest`
groups. Each group probes its members and automatically selects a reachable,
low-latency transport. To import both complete groups from the upstream gateway
config without printing credentials:

```bash
/usr/bin/prepare-singbox-config.sh /data/upstream-source.json de-regional /data/singbox.json 23128 us-regional
```

The importer writes mode `0600` and runs `sing-box check` before replacing the
destination. With the default staging ports, an absent file produces an
explicit `staging-no-transport` health state while DNS/edge listeners remain
testable. `require_singbox_config: true`, DNS port `53`, or edge port `443`
turns absence into a startup/health failure.

LAN proxy lanes (memorable ports, WAN twin = port + 10000):

| lane | LAN port | WAN port | outbound |
| --- | --- | --- | --- |
| world-auto | 3125 | 13125 | `world-auto` (urltest over DE/FI/US) |
| fin | 3126 | 13126 | `fi-helsinki` |
| us | 3127 | 13127 | `us-regional` |
| de | 3128 | 13128 | `de-regional` |
| ru | 3130 | 13130 | `direct` |

The sing-box internal port (23128) and the transparent edge port are unchanged.

Deploy order matters: update the add-on first, then re-apply the router
firewall. The router preflight requires the new lanes to be listening on HAOS
(`3125`, `3126`, `13125`, `13126`), so it aborts without touching the router
while the add-on still serves the old map. The lane map itself is applied by
running the router script in its `--apply` mode:

```bash
ssh root@10.77.0.10 "sh -s -- '--apply' '10.77.0.12' '10.77.0.10' '10.77.0.0/24' '203.0.113.1' ''" \
  < deploy/router/transparent-smart-edge/apply.sh
```

Normal Smart Edge traffic uses `world-auto`, a 30-second health-checked group
flattened from all VPN2/DE, Finland, and VUSA/US transports. The transparent
Telegram TPROXY inbound uses the same members through `telegram-auto`, with a
Telegram-specific `t.me/s/telegram` probe; the validator rejects a
TPROXY-enabled runtime that lacks that explicit route. Telegram web domains
arriving through `transparent-edge-http` use the same group, so `t.me/s` does
not remain pinned to the normal DE default route.

The shipped options use staging ports `1053` and `10443`. The default
`edge_ipv4` remains `10.77.0.10`, so clients keep connecting to the router.
After AdGuard and
Nginx Proxy Manager release their listeners, change `dns_port` to `53` and
`edge_port` to `443`. The router can then keep advertising `10.77.0.10` for
DNS and statically forward DNS/TCP edge traffic to `10.77.0.12`.

For the active Store app `00000000_bezrabotnyi_transparent_smart_edge`, follow
the [image update and recovery procedure](../../../docs/operations/20261213-haos-shared-autoheal-image-update.md).
Publish and verify the image before changing Store metadata, capture an
app-scoped backup, and use the normal Supervisor app update. Verify the actual
image, embedded planner revision and readiness afterward. Keep existing
options, policy and transport data; a new YAML default is not an instruction
to overwrite installed options.

`scripts/deploy-haos-transparent-smart-edge.sh --update-live` remains a broader
legacy transport/config migration. It re-applies options, policy and transport
and must not be used as a binary-only image refresh. Its local-source rollback
does not establish an image downgrade for the current Store app. `--staging`
is for a not-yet-cut-over installation, not the existing Store app.

## SmartDNS cache improvements

The HAOS SmartDNS cache holds up to 50,000 entries and 64 MiB of stored DNS
payload/key data. Individual replies over 8 KiB bypass the cache. LRU eviction,
in-flight request coalescing, RFC 2308 SOA-bounded negative caching, and
refresh-ahead for frequently used entries are enabled. Statistics (`entries`,
`bytes`, `hits`, `misses`, `coalesced`, `refreshes`, `evictions`) are logged every
five minutes without query names. Cache snapshots are written atomically to
`/data/smartdns-cache-v1.json` with `0600` permissions; records and their
remaining TTLs survive restarts only when the complete config fingerprint
matches. Policy reloads invalidate the in-memory cache, and responses from an
earlier policy generation cannot refill it.

The snapshot location is configurable through `SMARTDNS_CACHE_FILE`; the
config path itself remains configurable through `SMART_DNS_CONFIG`.

## DoH upstream circuit breaker

After three consecutive DoH transport failures, the failed upstream is bypassed
for 30 seconds. Queries continue through the backup DoH resolver and then the
direct UDP fallback; one retry after the cooldown checks for recovery. This
reduces repeated delays caused by upstream transport errors such as unexpected
EOF.

## Building on a plain machine

Go checks validate the resolver and network adapters; shared policy checks
also require Rust. The following commands run from this add-on directory and
do not require HAOS or change the default Rust toolchain:

```bash
(cd ../../../rust/bez-autoheal && cargo +1.82.0 test --locked -p bez-domain -p bez-plan)
(cd smartdns && go vet ./... && go test -race ./...)
(cd smartedge && RUSTUP_TOOLCHAIN=1.82.0 go test -race ./...)
(cd smartdns && gofmt -l .)
./tests/options-false.test.sh
```

The Codex adapter fixtures use the real planner. `BEZ_PLAN_TEST_BIN` may point
to an already built matching native executable; otherwise the fixture builds
it from the shared workspace. A missing dependency is a failed check.

`Dockerfile` remains the release build, using pinned Rust and Go builder
stages. From the repository root,
`scripts/build-haos-addon-image.sh` can create a local validation image from
`BEZ_SOURCE_REVISION=<exact-commit>` and stage its matching shared core. The
public manual workflow is the publishing entrypoint. Record both the private
source/export receipt and the public build commit; the planner's embedded
source revision must match the commit actually staged for that image.

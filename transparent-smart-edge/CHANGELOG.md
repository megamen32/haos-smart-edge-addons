## 0.1.43

- Build the public image from public source without substituting installation addresses.
- Configure the synthetic DNS answer, panel sync URL and LAN DNS peers in add-on options before updating. Missing required settings are named in the startup log.

## 0.1.42

- Choose the regional AI and Telegram lanes by the same Rust rule as the client on a computer: a healthy lane stays until another one is three times faster, and by at least 50 ms, in two rounds in a row. `ROUTE_HEALTH_SWITCH_GAIN_PERCENT` sets another gain. The 30 percent rule and its smoothed latency are gone.
- Guard the AI route by the country that the Internet sees. A lane that leaves from Russia, or whose country is unknown for three minutes, carries no Claude traffic. Without an admitted lane, and until the first measurement after a start, the route is closed instead of open.
- Apply the guard to the TLS edge's own attempts through the other lanes as well. A lane that a person on the LAN chose by hand stays that lane.
- Add `claudeusercontent.com` to the default AI domains.
- Keep the new planner state in its own file, so an older version can be started again without cleaning up.

## 0.1.41

- Use one shared Rust decision core for regional Telegram/AI selection, OpenAI stability and rollback, Codex upload selection, and local TPROXY repair.
- Keep observations and effects in the existing owners; preserve selector readback checks, runtime generation checks, and established connections.
- Recover from a freshly confirmed OpenAI outage even when the previous route has a long healthy history. Unknown or stale observations retain the current route.
- Reserve repair cooldowns and route effects before applying them. Missing planner or unwritable state withholds effects while the local policy watchdog remains alive.
- Build the compact planner and shared adapter from the exact tracked source revision and include their provenance in the persistent app image.

## 0.1.40

- Migrate copied standalone loopback DNS listeners and legacy public DoH aliases out of the edge target base before generating runtime configuration.
- Persist and back up listener-only migrations even when independent upstream settings already match; keep native standalone DNS listeners unchanged.
- Correct the first-start conflict exposed when 0.1.39 loaded a legacy HAOS base copied from the standalone resolver.
- Preserve the validated policy revision, dual-target delivery and resolver/TLS fixes from 0.1.39.

## 0.1.39

- Preserve explicitly configured standalone loopback DNS listeners over both UDP and TCP ; inherited edge configurations require the 0.1.40 target migration.
- Build the standby from immutable archived source without inheriting unrelated checkout VCS metadata.
- Retain the independent upstreams, policy delivery acknowledgements and resolver/TLS fixes from the recovery candidates.
- The 0.1.38 recovery candidate did not advance the public HAOS Store metadata; use this complete release for the fleet.

## 0.1.38

- Preserve Quad9 ECS-aware primary resolution for direct CDN geography, with independent verified Cloudflare DoT fallback.
- MiniMax AI receives an ordinary editable edge-routing default after the Mac canary proved some public CDN addresses TCP-unreachable while the edge path succeeded.
- Supersedes the unpublished 0.1.37 candidate; all resolver, persistence, lifecycle and deployment fixes below are included.

## 0.1.37

- Separate target-owned public DNS upstreams from panel policy; reject recursive LAN upstreams and persist the validated startup projection.
- Use verified direct DNS fallback, TCP retry for truncated UDP, bounded requests, and correct negative/cache/DNSSEC/EDNS behavior.
- Keep a durable last-good policy, expose authenticated applied revision/status, and apply sync reconfiguration with stale-response fencing.
- Handle fragmented TLS ClientHello while preserving original TLS records and a bounded read deadline.
- Make policy deployment confirm the successful reload generation and revision on both DNS targets; preserve target transport and network settings.
- Allow standby listeners to bind to their LAN address with matching local liveness checks.


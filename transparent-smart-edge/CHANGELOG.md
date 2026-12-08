## 0.1.39

- Preserve explicitly configured standalone loopback DNS listeners over both UDP and TCP without adding a conflicting HAOS listener.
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


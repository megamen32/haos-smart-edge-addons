# Changelog

## 0.1.40

- Migrate copied standalone loopback DNS listeners and legacy public DoH aliases out of the edge target base before generating runtime configuration.
- Persist and back up listener-only migrations even when independent upstream settings already match; keep native standalone DNS listeners unchanged.
- Correct the first-start conflict exposed when 0.1.39 loaded a legacy HAOS base copied from server-100.
- Preserve the validated policy revision, dual-target delivery and resolver/TLS fixes from 0.1.39.

## 0.1.39

- Persist independent direct DNS and verified encrypted fallback settings; reject recursive LAN bootstrap paths.
- Confirm canonical policy revisions and consumed configuration after reload; retain accepted policy across restart.
- Correct DNS truncation retry, negative TTL, DNSSEC/EDNS cache identity, synthetic replies and SVCB/HTTPS handling.
- Use standard DoT length framing, including root-zone queries, and accept fragmented TLS ClientHello records.
- Bound resolver concurrency and reject ambiguous public UDP target mappings.
- Preserve the configured optional standalone loopback listener; copied edge configurations require the 0.1.40 target migration.
- Keep existing Telegram, proxy lanes, private transport data and target-owned options.
- Publish from one canonical VPN Panel source and record verified image provenance in SOURCE.json.

## 0.1.36

- Persist reviewed exact Telegram LAN endpoints in the canonical generated address policy.
- Detect and repair missing set members and routing rules, including after app restart.
- Rebuild the owned nft policy atomically and retain additional existing addresses.
- Keep existing app options, ports, and private transport data during upgrade.
- Use the private VPN Panel image publisher; this repository supplies Store metadata and the matching source snapshot.

## 0.1.31

- Build sing-box with QUIC support for the authenticated VUSA Hysteria 2 exit.
- Accept verified TLS Hysteria 2 leaves in regional startup validation.
- Synchronize the canonical VPN Panel runtime, including health-checked US-first OpenAI routing with healthy tunnel fallback.
- Keep transport credentials private in the app data volume.

## 0.1.28

- Add the optional public DNS profile. While `public_dns_enabled` is off the
  add-on behaves exactly as before; when it is on the edge serves the public
  profile itself: DoH over TLS, DoT over TLS and plain DNS.
- Serve the DoH listener with the certificate and negotiate HTTP/2 through
  ALPN, which RFC 8484 requires from a DoH server.
- Read the PROXY protocol header on the DoH listener, so the resolver sees
  the real client address behind the SNI router instead of the router itself.
  Without it the edge authorization would be granted to the wrong address.

## 0.1.27

- Historical change: added unframed DNS compatibility to the DoT listener.
  Correction recorded in 0.1.39: RFC 7858 requires the two-octet length prefix;
  unframed messages are not standard DoT.
- Accept the per-client DoH host form. The client identity is now taken from
  the `Host` header when the request path carries none, exactly the way the
  DoT listener reads it from SNI.

## 0.1.26

- Add the `smartdns_sync_url` option (default
  `http://192.168.2.100:30130/api/internal/smart-dns/clients`): the add-on
  keeps its own `.sync` block instead of dropping it, so the edge pulls the
  canonical client policy from the VPN Panel control plane on its own.
- Adopt the SmartDNS P0 fixes from the VPN Panel source of truth: the edge
  API fails closed when no token is configured, and the DoT client identity
  accepts only the base name or a known `<client_id>.<base>` suffix.
- Build and publish this image from THIS repository
  (`.github/workflows/build-haos-addon.yaml`); the add-on build no longer
  depends on a private pipeline.

## 0.1.25

- Add the `world` LAN proxy lane on port `3125` through the new options
  `lan_world_proxy_enabled`, `lan_world_proxy_port`, and
  `lan_world_proxy_outbound_tag` (default outbound tag `world-auto`).
- Move the `fi` LAN proxy lane from port `3129` to `3126`, so the lane map
  is world `3125`, fi `3126`, us `3127`, de `3128`, ru `3130`.
- The sing-box internal listener stays on `23128`; the image stays untagged
  and is published by the VPN Panel repository workflow.
- The default `telegram_outbound_tag` is now `us-reality`, matching the value
  the production deployment sets; `telegram-auto` stays available as the
  health-selected group for the Telegram lane itself.

## 0.1.24

- One existing route-health controller verifies Discord HTTPS and native Telegram resPQ, and selects working routes automatically.
- Preserve established connections across selector changes; upstream-only outages no longer restart the healthy local stack.
- Keep native Telegram on its healthy route until a real probe fails, with bounded two-DC checks.

## 0.1.22

- Add the `ai-route` selector (fi-helsinki, de-regional, us-regional) with an
  AI domain rule so transparent DLP traffic to OpenAI/Anthropic stops landing
  on randomly picked slow US exits.
- Add `route-health.sh`: per-lane end-to-end probes scored by EWMA latency
  and error streaks, automatic selector healing, switching after a sustained
  30% improvement, and a sing-box restart when every lane fails repeatedly.
- Build sing-box with `with_clash_api`; controller bound to `127.0.0.1:9095`
  inside the add-on only.
- New option `ai_route_enabled` (default true).
- Align default `singbox_outbound_tag`/`telegram_outbound_tag` with the
  deployed `world-auto`/`telegram-auto` values.

## 0.1.9

- Add a Telegram TPROXY policy watchdog that re-applies the idempotent nft
  table and marked route when they disappear after a boot-time interface race
  or an external flush; the 2026-09-06 lane incident showed the one-shot
  boot apply leaves every health check green while the lane is dead.

## 0.1.0

- Initial standalone Home Assistant repository release.
- Bundle SmartDNS, transparent TLS edge, and sing-box `1.13.14`.
- Publish a pre-built `aarch64` image to GitHub Container Registry.
# 0.1.6

- Restore automatic DE/US transport selection with complete `urltest` groups.
- Route the Telegram TPROXY inbound through the independent US transport group.


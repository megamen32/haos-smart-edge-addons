# Transparent Smart Edge

This app combines the VPN Panel SmartDNS resolver, transparent TLS edge, and a
pinned sing-box `1.13.14` binary in one Home Assistant OS container.

The repository and published image contain no transport credentials. Before
switching from staging ports to final ports, place a validated sing-box config
at `/data/singbox.json`. The supplied importer and validator keep that file at
mode `0600` and require the configured VLESS outbound tag.

The default options use staging ports `1053` and `10443`. Do not select
final ports until the old listeners are stopped and `/data/singbox.json`
validates. Keep your router, HAOS and peer addresses in the add-on settings.

For 0.1.43, follow [Configure before updating](README.md#configure-before-updating).
A missing required `edge_ipv4` or missing sync URL for a previously configured
panel sync is a startup error, not a fallback to an installation address.

## LAN proxy lanes

The add-on publishes one HTTP proxy per outbound lane on the LAN side. Each
lane has an enable flag, a port, and an outbound tag:

| Lane | Options | Port | Outbound tag |
| --- | --- | --- | --- |
| World | `lan_world_proxy_*` | 3125 | `world-auto` |
| Finland | `lan_fi_proxy_*` | 3126 | `fi-helsinki` |
| United States | `lan_us_proxy_*` | 3127 | `us-regional` |
| Germany | `lan_de_proxy_*` | 3128 | `de-regional` |
| Russia | `lan_ru_proxy_*` | 3130 | `direct` |

A lane is published only while its `*_proxy_enabled` option is true. The
sing-box internal listener stays on `23128` and is not a LAN lane.

Runtime policy and credentials remain in the app data volume and are included
in app backups; they are never downloaded from GitHub.


## Independent DNS and durable policy

The HAOS resolver uses its own public literal-IP upstream: Quad9 ECS
`9.9.9.11:53`, with an enabled, certificate-verified Cloudflare DoT fallback
at `1.1.1.1:853`. Configure these through `direct_dns_*` and
`fallback_dns_*` app options. A LAN router, peer resolver or DNS hostname
is not a valid bootstrap endpoint. Restart the app after changing network
options; startup validates and persists the projection.

VPN Panel owns domain rules and their canonical revision. Policy delivery
preserves this target's ports, upstreams, transport and credentials, and
requires an authenticated acknowledgement of the consumed revision. The
resolver retains the last accepted policy privately across restarts.

The release is built from the public VPN Panel commit without an operator render.
`SOURCE.json` records its exact source and image digests. The public
Store repository retains documentation and a matching runtime source snapshot;
it does not publish a second image or use a local hotfix Dockerfile.


## Upgrade from copied standalone configurations

Version 0.1.40 removes the standalone-only `loopbackDnsListen` and legacy
`publicDohListen` alias from an edge target before opening listeners. A prior
HAOS base copied from the standalone resolver can otherwise request both wildcard DNS and
a separate loopback listener on port 53. The migration is saved in the app
data volume with a private backup, including when upstreams were already
correct. Option-driven public listeners and the native standalone
resolver retain their own roles. Preserve app data and use the native Store
update; copying the standalone server configuration into the edge is not a
supported policy-delivery mechanism.

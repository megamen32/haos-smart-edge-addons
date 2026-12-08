# Bezrabotnyi HAOS Apps

Home Assistant app repository for the transparent SmartDNS and sing-box edge
used by the Bezrabotnyi network.

[![Add app repository to Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fmegamen32%2Fhaos-smart-edge-addons)

Manual repository URL:

```text
https://github.com/megamen32/haos-smart-edge-addons
```

## Apps

### Transparent Smart Edge

Runs SmartDNS, a transparent TLS edge, and a pinned sing-box transport in one
Supervisor-managed container. Runtime transport credentials are not stored in
this repository or its container image.

The image is built from the canonical VPN Panel repository
(`megamen32/vpn-panel-private`, `deploy/haos/transparent-smart-edge-addon`)
and published as `ghcr.io/megamen32/vpn-panel-haos-smart-edge`. This public
repository owns the HAOS Store metadata and retains a matching compatibility
source snapshot. Supervisor pulls the verified image by the app version.

The legacy image workflow in this public repository is disabled. Keep exactly
one publisher: verify the private image build and digest before advancing Store
metadata. Do not re-enable this workflow while the private publisher is active.
Runtime policy and transport credentials remain in private app data.


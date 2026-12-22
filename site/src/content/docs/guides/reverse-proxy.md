---
title: Reverse Proxy
description: Host reverse proxy to namespace services
---

This is a common deployment pattern:

- reverse proxy stays on host networking
- app service runs in VPN confinement namespace
- host reaches app over `publishToHost.tcp`

## Pattern

```nix
services.vpnConfinement.namespaces.vpnapps = {
  # dns and wireguard settings as in Common Deployments
  publishToHost.tcp = [ 8080 ];
};

systemd.services.my-app.vpn.enable = true;
```

Then use:

- `services.vpnConfinement.namespaces.vpnapps.derived.hostLink.nsAddressIPv4`

as the upstream target from your host reverse proxy.

## Binding guidance

- Inside namespace, bind the app to the namespace-visible address/port it
  expects.
- From host, proxy to the derived namespace-side host-link address and published
  port.
- Run the proxy on the host itself. Traffic forwarded through the host from
  containers or VMs is dropped before it reaches the namespace.

## When to pin `hostLink.subnetIPv4`

- Leave `null` for most setups (deterministic auto-allocation).
- Pin subnet only when external host policies need a fixed CIDR.

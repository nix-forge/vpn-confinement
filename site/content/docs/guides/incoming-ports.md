---
title: Accept incoming connections
description: Open a port that your VPN provider forwards to you.
---

Some providers forward a port on their server to your tunnel, which lets
torrent peers connect to you. Open that port on the tunnel side of the
namespace, and set the same port in the application:

```nix
services.vpnConfinement.namespaces.vpn.ingress.fromTunnel = {
  tcp = [ 51413 ];
  udp = [ 51413 ];
};
```

Everything else arriving through the tunnel stays blocked.

- **Request the port from your provider first.** The module opens its own
  firewall, but cannot create the mapping on the provider's side.
- **Leases are not renewed.** If your provider assigns temporary ports, for
  example over NAT-PMP, you need something else to renew them. An expired lease
  only stops incoming connections. Nothing leaks.
- **Turn off UPnP and NAT-PMP** in the application. They are meant for home
  routers and do nothing useful here.
- **Do not open the port in `networking.firewall`.** That is the host's
  firewall, and this traffic never passes through it.

To reach a [web UI](./web-ui.md) from the host or your LAN, use the
`publishTo…` options instead.

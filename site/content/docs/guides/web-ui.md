---
title: Open a web UI
description: Reach a confined service from the host, your LAN or another computer.
---

A confined service is not reachable from the host by default, not even on
`localhost`. Publish the port, then put a reverse proxy in front of it.

## Publish the port to the host

```nix
services.vpnConfinement.namespaces.vpn.publishToHost.tcp = [ 8080 ];
```

This adds a private link between the host and the namespace. Programs on the
host can now connect to the service at the namespace's address, which
`sudo vpn-confinement-doctor` prints as `host link`.

The service must listen on that address or on `0.0.0.0`. If it listens on
`127.0.0.1`, that is the namespace's own loopback, and the host cannot reach it.

## Add a reverse proxy

Read the address from the configuration instead of copying it:

```nix
{ config, ... }:
let
  link = config.services.vpnConfinement.namespaces.vpn.derived.hostLink;
in
{
  services.vpnConfinement.namespaces.vpn.publishToHost.tcp = [ 8080 ];

  services.nginx = {
    enable = true;
    virtualHosts."app.example.org".locations."/".proxyPass =
      "http://${link.nsAddressIPv4}:8080";
  };
}
```

nginx runs on the host, so you decide who can reach it. To serve your LAN, open
the port in `networking.firewall`, and use authentication and TLS.

To keep the UI on `localhost` only, set the virtual host's `listen` address to
`127.0.0.1`, as both [recipes](../recipes/qbittorrent.mdx) do. Then use SSH from
another computer:

```bash
ssh -L 8080:127.0.0.1:8080 you@your-nixos-host
```

## Who can connect

| From | Published port | Through the proxy |
| --- | --- | --- |
| Programs on the host | Yes | Yes |
| Your LAN | No | If you allow it |
| Containers and VMs on the host | No | If you allow it |
| The VPN side | No | No |

The service can answer these connections, but cannot open its own to the host
or LAN. To allow that, see [Reach host services](./host-services.md).

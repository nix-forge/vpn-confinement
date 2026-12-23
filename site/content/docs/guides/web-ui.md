---
title: Open a web UI
description: Reach a confined service from the host, your LAN or another computer.
---

A confined service is not reachable from the host by default, not even on
`localhost`. Publish the port to the place you want to open it from:

| Open it from | Setting | Address |
| --- | --- | --- |
| The host | `publishToLocalhost.tcp` | `http://localhost:8080` |
| The host and your LAN | `publishToLan.tcp` | `http://<the host's address>:8080` |
| Another computer, over SSH | `publishToLocalhost.tcp` | `http://localhost:8080` |
| A domain name, with TLS | `publishToLocalhost.tcp` and a [reverse proxy](#use-a-reverse-proxy) | `https://app.example.org` |

The service can answer these connections, but cannot open its own to the host
or the LAN. To allow that, see [Reach host and LAN services](./host-services.md).

## On the host

```nix
services.vpnConfinement.namespaces.vpn.publishToLocalhost.tcp = [ 8080 ];
```

The service must listen on `127.0.0.1` or on every address (`0.0.0.0`), which most
do. If the port is taken on the host, pick another one there:

```nix
services.vpnConfinement.namespaces.vpn.publishToLocalhost.tcp = [
  { port = 8080; hostPort = 8081; }
];
```

To open it from another computer, forward the port over SSH:

```bash
ssh -L 8080:localhost:8080 you@your-nixos-host
```

## On your LAN

```nix
services.vpnConfinement.namespaces.vpn.publishToLan.tcp = [ 8080 ];
```

This also opens the port in `networking.firewall`. Only private addresses can
connect, so the port stays closed to the Internet even if the host has a public
address. To allow fewer clients, list them:

```nix
services.vpnConfinement.namespaces.vpn.publishToLan.allowedCidrs = [ "192.168.1.0/24" ];
```

> **Keep the login on.** Connections reach the service from `127.0.0.1`, both
> here and with `publishToLocalhost`. Some applications skip the login for
> local clients: turn that option off, or everyone on the LAN gets in.

The connection is not encrypted. For TLS, use a reverse proxy.

### Announce it on the network

Other machines can find the page by name if the host announces it over mDNS:

```nix
services.vpnConfinement.namespaces.vpn.publishToLan.tcp = [
  { port = 8080; mdns.name = "qBittorrent on %h"; }
];

services.avahi = {
  enable = true;
  settings.publish = {
    disable-publishing = false;
    publish-addresses = true;
  };
};
```

The announcement comes from the host's Avahi and names the host's own port. Avahi
announces on all networks of the host, unless you list some in
`services.avahi.settings.server.allow-interfaces`. The service itself still cannot
send or see mDNS. For something other than a web page, set `mdns.type`, for
example to `"_ipp._tcp"`.

## Use a reverse proxy

Publish the port to localhost and let the proxy on the host decide who can
connect:

```nix
services.vpnConfinement.namespaces.vpn.publishToLocalhost.tcp = [ 8080 ];

services.nginx = {
  enable = true;
  virtualHosts."app.example.org".locations."/".proxyPass = "http://127.0.0.1:8080";
};
```

## When the service must see a real address

With `publishToHost`, programs on the host connect to the namespace's own
address, without a proxy between them. The service sees the host's address
instead of `127.0.0.1`. This is also the way to publish UDP:

```nix
services.vpnConfinement.namespaces.vpn.publishToHost = {
  tcp = [ 8080 ];
  udp = [ 5353 ];
};
```

`sudo vpn-confinement-doctor` prints the address as `host link`, and Nix code
can read it from `namespaces.vpn.derived.hostLink.nsAddressIPv4`. The service
must listen on that address or on `0.0.0.0`. Containers, VMs and the LAN cannot
use it.

---
title: Reach host and LAN services
description: Let a confined service use a database, a media manager or another service on the host or your LAN.
---

A confined service cannot open connections to the host, your LAN or another
namespace. Allow single services by port or by socket.

> Whatever that service does for the confined one happens on your normal
> network. Never connect to a proxy, or to anything that fetches URLs on
> request: that traffic would leave outside the tunnel.

## Use a TCP port

`connectToHost.tcp` makes a port on the host's loopback available at the same
port on the namespace's loopback. For example, Prowlarr in the namespace can
send indexers to Sonarr on the host:

```nix
services.vpnConfinement.namespaces.vpn = {
  publishToLocalhost.tcp = [ 9696 ]; # the host reaches Prowlarr
  connectToHost.tcp = [ 8989 ]; # Prowlarr reaches Sonarr
};
systemd.services.prowlarr.vpn.enable = true;
```

- In Prowlarr, add Sonarr as `http://127.0.0.1:8989`.
- In Sonarr, add Prowlarr as `http://127.0.0.1:9696`.

The host service sees these connections come from `127.0.0.1`. If it skips the
login for local clients, it skips it here too, so keep authentication on.

A port in the namespace has one use. A port of `connectToHost` or `connectToLan`
cannot also be a published or `ingress.fromTunnel` TCP port. Ports 53 and 853 are
[rejected](../reference/security-exceptions.md#connections-to-the-host-and-the-lan).

## Use another machine on your LAN

`connectToLan.tcp` does the same for one port of another machine. Here, a
database server at `192.168.1.20` appears at `127.0.0.1:5432` in the namespace:

```nix
services.vpnConfinement.namespaces.vpn.connectToLan.tcp = [
  { address = "192.168.1.20"; port = 5432; }
];
```

- If the port is taken in the namespace, add `localPort = 15432;` and connect to
  that one.
- Only private addresses are possible, such as `192.168.…` or `10.…`. A connection
  to the Internet belongs in the tunnel.
- The rest of the LAN stays out of reach. For files on a NAS, mount the share on
  the host, and the service sees it as a directory.
- The other machine sees the host's address, not the service's.

## Use a Unix socket

Services such as PostgreSQL listen on a socket under `/run`, which confined
services do not see. Bind its directory, and start your service after it:

```nix
systemd.services.my-service = {
  vpn.enable = true;
  vpn.hostRuntimePaths = [ "/run/postgresql" ];
  after = [ "postgresql.service" ];
  bindsTo = [ "postgresql.service" ];
};
```

`bindsTo` matters: PostgreSQL replaces the directory when it restarts, and your
service would keep the old, empty one.
[Host runtime paths](../reference/security-exceptions.md#host-runtime-paths)
lists the paths that are never allowed.

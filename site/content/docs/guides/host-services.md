---
title: Reach host services
description: Let a confined service use a database, a media manager or another service on the host.
---

A confined service cannot open connections to the host, your LAN or another
namespace. Allow single host services by port or by socket.

> Whatever the host service does for the confined one happens on your normal
> network. Never connect to a proxy, or to anything that fetches URLs on
> request: that traffic would leave outside the tunnel.

## Use a TCP port

`connectToHost.tcp` makes a port on the host's loopback available at the same
port on the namespace's loopback. For example, Prowlarr in the namespace can
send indexers to Sonarr on the host:

```nix
services.vpnConfinement.namespaces.vpn = {
  publishToHost.tcp = [ 9696 ]; # the host reaches Prowlarr
  connectToHost.tcp = [ 8989 ]; # Prowlarr reaches Sonarr
};
systemd.services.prowlarr.vpn.enable = true;
```

- In Prowlarr, add Sonarr as `http://127.0.0.1:8989`.
- In Sonarr, add Prowlarr as `http://<namespace address>:9696`. The doctor
  prints the address.

The host service sees these connections come from `127.0.0.1`. If it skips the
login for local clients, it skips it here too, so keep authentication on.

A port cannot be in `connectToHost` and also in `publishToHost` or
`ingress.fromTunnel` of the same namespace.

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

---
title: Confine any service
description: Choose the user, attach helper units, and tighten the sandbox.
---

Set one option on the unit:

```nix
systemd.services.my-service.vpn.enable = true;
```

This moves the service into the namespace, points it at the tunnel's DNS, and
applies a systemd sandbox. The service starts after the tunnel and stops with
it.

## Pick the right user

Confined services must run as a non-root user, because root could step around
the namespace through host files and sockets. Most NixOS modules already set
one. For your own units, use a dynamic user:

```nix
systemd.services.my-service = {
  wantedBy = [ "multi-user.target" ];
  vpn.enable = true;
  serviceConfig = {
    DynamicUser = true;
    StateDirectory = "my-service";
    ExecStart = "${pkgs.my-package}/bin/my-program";
  };
};
```

Do not reuse your login account or an account that also runs an unconfined
service. Both sides could then change the same files.
[Root and privileges](../reference/security-exceptions.md#root-and-privileges)
explains what evaluation checks.

## Confine helper units too

Setup jobs, bridges and timers that talk to the Internet need their own
`vpn.enable = true`. Do not set `NetworkNamespacePath` yourself: a unit attached
by hand gets none of the DNS files, sandboxing or checks. Evaluation warns when
it finds one.

If systemd listens on a socket for the service, confine both units:

```nix
systemd.sockets.my-service.vpn.enable = true;
systemd.services.my-service.vpn.enable = true;
```

## If the service fails to start

Confined services see an almost empty `/run`, so they cannot reach host daemons
through their sockets. These are the usual causes:

| Symptom | Fix |
| --- | --- |
| A file or socket under `/run` is missing | [Allow that path](./host-services.md#use-a-unix-socket) if its daemon makes no outbound connections |
| Stopping takes 90 seconds | The program ignores `SIGTERM` as PID 1. Run it under `tini`, or see [Troubleshooting](../help/troubleshooting.md) |
| Evaluation warns about `+` or `!` commands | The NixOS module runs setup as root. Review it, then set `vpn.allowPrivilegedCommands = true` |

## Tighten the sandbox

`strict` adds kernel, device and system-call restrictions. Try it, and go back
to the default if the program breaks:

```nix
systemd.services.my-service.vpn = {
  enable = true;
  hardeningProfile = "strict";
  restrictBind = true; # listen only on ports declared in the namespace
};
```

For a service that talks to a few known servers, you can also limit where it
may connect:

```nix
services.vpnConfinement.namespaces.vpn.egress = {
  mode = "allowList";
  allowedCidrs = [ "203.0.113.10/32" ];
  allowedTcpPorts = [ 443 ];
};
```

[Choosing profiles](../concepts/profiles.md) compares the presets.

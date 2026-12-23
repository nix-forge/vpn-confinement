---
title: Upgrading
description: Changed defaults, renamed options and new checks
---

This page lists changes that can alter or break an existing configuration,
newest first. Rebuild with `nixos-rebuild build` and read every evaluation
warning before switching.

## Private `/run` (after commit `a043ebf`)

- Confined services and `connectToHost` proxies get an empty read-only `/run`
  instead of an empty `/run/systemd` and a list of masked host sockets. The
  masks did not survive a host daemon that deletes and recreates its socket
  directory: after `systemctl restart nscd`, a running confined service could
  resolve names through the host resolver. The service still sees its own
  `RuntimeDirectory`, its credentials, the journal and notify sockets,
  `/run/current-system` and `/run/opengl-driver`.
- A service that uses a host socket or file under `/run`, such as
  `/run/postgresql` or a secret under `/run/secrets`, now fails at the point
  of use. List it in `systemd.services.<name>.vpn.hostRuntimePaths`; it is
  bound read-only, and a missing path fails the start. Evaluation warns, with
  the line to add, when a service names a `/run` path in its environment,
  commands, `PIDFile`, `WorkingDirectory` or `ReadWritePaths` that it will
  not see. A path bound there keeps the directory the host had when the
  service started; restart the service if the host recreates it.
- `BindPaths` or `BindReadOnlyPaths` with a source under `/run` count as
  [host sockets](../security-exceptions/#host-sockets); use
  `vpn.hostRuntimePaths`. A bind of `/run` onto itself, as the nixpkgs
  Transmission module adds, replaces the private `/run`; the
  [example](../transmission/) removes it.
- `vpn.hostRuntimePaths` rejects `/run/systemd`, `/run/nscd` and `/run/dbus`;
  `dns.allowHostResolverIPC` binds the resolver sockets instead.

## Hardening rework (after commit `107eeb7`)

### Defaults that changed

- `namespaces.<name>.enable` defaults to `true`. A declared namespace that was
  left disabled now starts; set `enable = false` to keep it inactive.
- `services.vpnConfinement.enable` defaults to true when any namespace is
  declared.
- `defaultNamespace` (and so each unit's `vpn.namespace`) defaults to the only
  enabled namespace when exactly one is enabled.
- `wireguard.endpointPinning.enable` defaults to `true` unless
  `wireguard.allowHostnameEndpoints` is set. Every peer needs a literal IP
  endpoint; set `endpointPinning.enable = false` for peers without one.
- `dns.mode = "compat"` no longer gives the service the host's resolver. Both
  modes now bind generated resolver files and block host resolver IPC; `compat`
  only relaxes the DNS port rules on the tunnel. Use
  `dns.allowHostResolverIPC = true` if you relied on the host resolver.
- The baseline hardening has a priority below `mkDefault`, so a service module's
  own settings, including nixpkgs `mkDefault` values, win without conflicts.
- The module's address families are merged with the service module's own
  `RestrictAddressFamilies` instead of being replaced by it; add families there.
- Setting an `allow*` exception silences its evaluation warning. The doctor
  lists active exceptions.

### Checks that can now fail evaluation

- Confined services must be non-root in every profile, not only
  `highAssurance`. Set `DynamicUser = true` or a dedicated `User`, or set
  `vpn.allowRoot = true`.
- Under `highAssurance`, capabilities other than `CAP_NET_BIND_SERVICE` need
  `vpn.allowUnsafeCapabilities`; `servicePolicy = "enforced"` allows none.
  `balanced` warns about dangerous capabilities.
- The effective `RestrictAddressFamilies` is checked, including values set by
  the service's own module. Under `highAssurance` and `enforced`, unrestricted
  families or `AF_PACKET`, `AF_VSOCK` and `AF_BLUETOOTH` fail evaluation;
  `balanced` warns.
- `+` and `!` command prefixes: `balanced` warns unless
  `vpn.allowPrivilegedCommands` is set, `highAssurance` requires it, `enforced`
  rejects them.
- Under `highAssurance` and `enforced`, overriding the module's own sandbox
  entries (for example with `mkForce`) fails evaluation; `balanced` warns.
- Under `highAssurance` and `enforced`, these fail evaluation and `balanced`
  warns: a login user, or a user shared with an unconfined unit while
  `PrivatePIDs` is off, as the service user; the groups `root`, `wheel`,
  `docker`, `podman`, `libvirtd`, `lxd`, `incus-admin` or `kvm`;
  `PermissionsStartOnly` (`balanced` now warns too); and [host
  sockets](../security-exceptions/#host-sockets), which now include `OpenFile=`,
  file-backed standard streams, bind mounts of masked host paths, paths with
  quotes, escapes or specifiers, and `RootDirectory` or `RootImage`.
- Under `highAssurance` and `enforced`, these also fail evaluation and
  `balanced` warns: a numeric `User`, which the account checks cannot verify;
  and `ProtectProc` other than `invisible`, `ptraceable` or `noaccess` while
  `PrivatePIDs` is off.
- A namespace cannot be named `init`.
- The `wireguard.peer` shorthand cannot be combined with `privateKeyFile`,
  `ips` or `peers` set directly on the same `networking.wireguard.interfaces`
  entry.
- IPv6 values in `wireguard.addresses`, `dns.servers`, `egress.allowedCidrs`
  or a peer's `allowedIPs` fail while `ipv6.mode = "disable"`.
- Two namespaces cannot share a WireGuard interface name; set a distinct
  `wireguard.interface` on each.
- `privateKeyFile` and `presharedKeyFile` must be quoted absolute paths;
  relative strings and Nix path literals fail.

### Runtime changes

- Under `/run/systemd`, confined services see only the journal and notify
  sockets, the `DynamicUser` user database, the `sd_booted()` marker and the
  resolver files. Login sessions, time-sync state, hostnamed, machined and the
  other systemd varlink services are hidden. `/run/user`, the Nix daemon,
  container engine sockets, Avahi, Tailscale, NetworkManager and dhcpcd, plus
  the system bus and nscd unless `dns.allowHostResolverIPC` is set, are
  inaccessible. A service that used one of them fails at the point of use.
- Confined services run with `PrivatePIDs` unless they have a dynamic user
  whose name no static account or other unit uses, or are
  `Type = "forking"`. A main process that ignores `SIGTERM` as PID 1 now stops
  only after `TimeoutStopSec`; set `PrivatePIDs = false` for it, which
  evaluation then flags if another unit shares the account.
- `PAMName` on a confined service is flagged like a login user.
- `connectToHost.tcp` ports 53 and 853 fail evaluation unless
  `dns.allowHostResolverIPC` is set.
- `dns.allowHostResolverIPC` unmasks the whole system bus, not only name
  resolution: NetworkManager, systemd-networkd and Avahi become reachable.
- `networking.wireguard.useNetworkd = true` fails evaluation while a namespace
  is enabled; the module needs the scripted WireGuard backend.
- Confined services (not sockets) start after `wireguard-<interface>.target`,
  so peers and routes are in place.
- The firewall tables no longer need Linux 6.3 or later.

### Renamed and removed options

| Old | New |
| --- | --- |
| `vpn.allowRootInHighAssurance` | `vpn.allowRoot` (now applies in every profile; warns) |
| `ingress.fromHost.tcp` | `publishToHost.tcp` (ports still apply; warns) |
| `hostLink.hostIf`, `hostLink.nsIf` | Removed and fail evaluation; read the derived names from `derived.hostLink` |
| `egress.allowEssentialIcmp` | Removed; related ICMP errors are always accepted (warns) |
| `vpn.extraAddressFamilies` | `serviceConfig.RestrictAddressFamilies` (values still apply; warns) |

New options: the `wireguard.peer`, `privateKeyFile`, `addresses` and `mtu`
shorthand (it re-resolves a hostname endpoint every 300 seconds),
[`connectToHost.tcp`](../common-deployments/#reach-a-host-service), and the
read-only `derived.hostLink.enable`, `hostInterface` and `nsInterface`.

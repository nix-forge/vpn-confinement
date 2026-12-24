---
title: Upgrading
description: Changed defaults, renamed options and new checks.
---

This page lists changes that can alter or break an existing configuration,
newest first. Rebuild with `nixos-rebuild build` and read every evaluation
warning before switching.

## New names

Everything that was named `vpn-confinement` is now named `wyrmhole`:

- The flake address is `github:nix-forge/wyrmhole`.
- The options are under `services.wyrmhole`. The old `services.vpnConfinement`
  still works, with an evaluation warning. `systemd.services.<name>.vpn` keeps its
  name.
- The commands are `wyrmhole-doctor` and `wyrmhole-run`.
- Units, host firewall tables and directories under `/run` start with `wyrmhole`.
  The table in each namespace is `inet wyrmhole` instead of `inet vpnc`. Adjust
  units and scripts that name them.
- `wyrmhole-run --desktop` keeps homes in `/var/lib/wyrmhole-desktop`. To take yours
  along, run
  `sudo mv /var/lib/vpn-confinement-desktop /var/lib/wyrmhole-desktop` while no such
  program runs.

Files that you put in `/var/lib/vpn-confinement` can stay there, as long as your
configuration names that path. The switch restarts the tunnels and the services in
them.

## Provider files, published ports and in-place changes (after commit `1409fc4`)

New, and nothing to change for existing configurations:

- `wireguard.configFile` reads the tunnel from your provider's file, including
  endpoints that are host names.
- [`publishToLocalhost.tcp` and `publishToLan.tcp`](../guides/web-ui.md) replace
  most reverse proxies, and `publishToHost.udp` publishes UDP.
- [`wyrmhole-run`](../guides/run-a-command.md) runs one command in a
  namespace.
- [`portForwarding`](../guides/incoming-ports.md#a-port-that-the-provider-assigns)
  requests and renews a port over NAT-PMP, as Proton VPN offers it, and gives it to
  a service.
- [`connectToLan.tcp`](../guides/host-services.md#use-another-machine-on-your-lan)
  reaches single ports of other machines on the LAN.
- [Podman containers](../guides/containers.md) can use a namespace.
- `publishToLan` ports can be
  [announced over mDNS](../guides/web-ui.md#announce-it-on-the-network).
- `wyrmhole-run --desktop` runs
  [desktop apps](../guides/run-a-command.md#run-a-desktop-app).
- Programs in a namespace can use `ping` without privileges, if the host allows
  it.
- NixOS 26.11 is supported and tested.

Changed behavior:

- A new port or egress policy is loaded into the running namespace. Before, it
  restarted the tunnel and every service in it. On open connections that the
  new policy forbids, the service can no longer send. The first or last `publishToHost` port still
  restarts the tunnel, because it adds or removes the host link.

- Tunnels with an IP address as endpoint no longer wait for
  `network-online.target`. Confined services start sooner at boot, possibly
  before the network is up. A service that gives up when it has no connection
  needs `Restart = "on-failure"`.

- The unit and socket of a `connectToHost` port are now named
  `wyrmhole-connect-host@<name>-<port>` instead of
  `vpn-confinement-host@<name>-<port>`. Adjust units that are ordered against
  the old name.

- The module's nftables tables on the host are now named
  `wyrmhole-endpoint-pinning-<name>` and `wyrmhole-host-link-<name>`
  instead of `vpnc_endpoint_pin_<hash>` and `vpnc_host_link_<hash>`. Adjust
  scripts that list them.

- The doctor prints the ports of `publishToHost` on their own line,
  `published to host: TCP 8080, UDP 53`, and the service policy only when it is
  `enforced`. The problem `host forward-drop table … is missing` is now
  `host-link table … is missing`. Scripts should match its code, `hostlink`, in
  the JSON, which is the same as before.

- The doctor's JSON changed. In `configured`:
  - `publishedPorts` was a list of TCP port numbers. Now each port is an object
    with `to`, `protocol`, `port`, `hostPort` and `socket`.
  - `hostLink` replaces `host` and `hostLinkInterface`, and is null without a host
    link. `host.interface` is now `hostLink.hostInterface`, and
    `hostLinkInterface` is `hostLink.nsInterface`.
  - Each entry of `tables` was the path of a ruleset. Now it is an object with
    `name` and `file`. `tables.endpoint` is now `tables.endpointPinning`. The
    names were in `endpointTable` and `host.forwardTable`.
  - `socketNamespace` is null for the host's namespace, also when the option is
    `"init"`.
  - `units`, with the name of each unit, and `configFile` are new.
  - `containers` and `forwardedPortsSet` are new.

  Outside `configured`, `forwardedPort` is new, `units` can list three more units,
  and problems can have the new codes `publish`, `endpoint` and `forwarding`.

- The first build compiles one more small Rust program each if you use
  `wireguard.configFile` or `portForwarding`.

## Doctor in Rust (after commit `1409fc4`)

- `wyrmhole-doctor` is now a Rust program instead of a Python script. Its
  arguments are the same, the changes to its text and JSON are listed above, and
  the module no longer installs Python. Your system compiles it, so the first build, and each one
  after a nixpkgs update, takes about half a minute more and may download the
  Rust compiler.
- The flake package `options-doc-markdown` is replaced by `options-doc-json`.
  `doctor`, `doctor-fuzz`, `config-file` and `port-forwarding` are new.

## Private `/run` (after commit `a043ebf`)

- Confined services and `connectToHost` proxies get an empty read-only `/run`
  instead of an empty `/run/systemd` and a list of masked host sockets. The
  masks did not survive a host daemon that deletes and recreates its socket
  directory: after `systemctl restart nscd`, a running confined service could
  resolve names through the host resolver. The service still sees its own
  `RuntimeDirectory`, its credentials, the journal and notify sockets,
  `/run/current-system` and `/run/opengl-driver`. The last two are captured
  when the service starts; restart it after a switch that changes them, such
  as a GPU driver update.
- A service that uses a host socket or file under `/run`, such as
  `/run/postgresql` or a secret under `/run/secrets`, now fails at the point
  of use. List it in `systemd.services.<name>.vpn.hostRuntimePaths`; it is
  bound read-only, and a missing path fails the start. Evaluation warns, with
  the line to add, when a service names a `/run` path in its environment,
  commands, `PIDFile`, `WorkingDirectory` or `ReadWritePaths` that it will
  not see. A path bound there keeps the directory the host had when the
  service started; order the service after the unit that provides it, with
  `bindsTo` or `partOf`, so it restarts when the host recreates it.
- `BindPaths` and `BindReadOnlyPaths` sources under `/run` keep working, such
  as staging directories or `/run/secrets` files. A source that is `/run`
  itself or overlaps host IPC (the paths `vpn.hostRuntimePaths` rejects)
  counts as a [host socket](../reference/security-exceptions.md#host-sockets). A bind
  source repeated in `ReadWritePaths` or `ReadOnlyPaths` no longer exists in
  the service's `/run`; evaluation warns, and the entry can go, since the bind
  already sets the access mode.
- Breaking: evaluation fails, in every profile and without an exception, when
  `BindPaths`, `BindReadOnlyPaths`, `ReadWritePaths`, `ReadOnlyPaths`,
  `ExecPaths`, `NoExecPaths` or `InaccessiblePaths` of a confined unit mounts
  something at `/run` itself: systemd would drop the private `/run` and expose
  the host's. The nixpkgs Transmission module binds `/run`, so a confined
  `services.transmission` fails until its `BindPaths` is replaced; copy the
  override from the [example](../recipes/transmission.mdx).
- `vpn.hostRuntimePaths` rejects resolver, service manager, session, container
  engine, network manager and namespace paths (`/run/systemd`, `/run/nscd`,
  `/run/dbus`, `/run/user`, `/run/docker.sock` and others);
  `dns.allowHostResolverIPC` binds the resolver sockets instead.

## Hardening rework (after commit `107eeb7`)

### Defaults that changed

- `namespaces.<name>.enable` defaults to `true`. A declared namespace that was
  left disabled now starts; set `enable = false` to keep it inactive.
- `services.wyrmhole.enable` defaults to true when any namespace is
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
  sockets](../reference/security-exceptions.md#host-sockets), which now include `OpenFile=`,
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
shorthand (it resolves a host name again every 300 seconds),
[`connectToHost.tcp`](../guides/host-services.md), and the
read-only `derived.hostLink.enable`, `hostInterface` and `nsInterface`.

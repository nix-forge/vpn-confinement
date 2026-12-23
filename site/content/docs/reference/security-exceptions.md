---
title: Security exceptions
description: Options that weaken a guarantee, and when to use them.
---

These options weaken a default guarantee. Prefer fixing the application. When
you need one, set it on the narrowest scope. Setting an `allow*` option
acknowledges the risk: evaluation stops warning about it, and
`vpn-confinement-doctor` lists every active exception. Risky settings without an
acknowledgement keep warning in `balanced`.

## DNS

- `dns.mode = "compat"` removes the tunnel-side DNS port rules, so the service
  may query other resolvers through the tunnel, subject to egress policy;
  `dns.servers` stay reachable. Resolver files and host resolver blocking stay in
  place.
- `dns.allowHostResolverIPC = true` gives the service access to nscd,
  systemd-resolved and the whole system bus. Lookups then reach the host
  resolver, which queries on the host network outside the tunnel, when nscd runs
  or when the application calls systemd-resolved directly. glibc otherwise still
  uses the generated resolver files. Any other system bus service is reachable
  too: NetworkManager and systemd-networkd expose the host's links and
  addresses, and Avahi browses and resolves mDNS on the host LAN.
  `highAssurance` rejects it.

## Endpoints

With [`wireguard.configFile`](../guides/secrets.md), host names need no
exception. The host looks them up outside the tunnel, so your ISP can see the
provider's host name, and pinning limits the encrypted traffic to the addresses
found. If that matters to you, replace the name in the file with an IP address.

With Nix options, use the provider's IP address in `peer.endpoint`; resolve a
host name once with `getent ahostsv4 <host>`.

`wireguard.allowHostnameEndpoints = true` accepts a host name. The NixOS peer
units resolve it inside the confinement namespace but with the host's `/run`, so
a running nscd resolves it through the host resolver and the ISP sees the
provider's host name. Without nscd, the lookup fails and the tunnel never connects.
The `peer` shorthand resolves the name again every 300 seconds; a manually
defined interface needs `dynamicEndpointRefreshSeconds`. Endpoint pinning is off
by default with this option and cannot cover such peers. `highAssurance`
rejects it.

## Root and privileges

Confined services must run as non-root in every profile: root without
capabilities still owns host files and sockets, such as the systemd manager
socket. Anything else running as the service user is outside the namespace, so
evaluation also flags:

- a login user (`isNormalUser`, `linger`, or a UID of 1000 or more with a login
  shell) has unconfined sessions and a user manager;
- an account that a unit outside the namespace also runs as, when `PrivatePIDs`
  is off, can reach that unit's processes. The account is the static `User`, or
  the name `DynamicUser` derives from the unit, which template instances such as
  `name@a` and `name@b` share;
- a numeric `User`, such as `User = "1000"`: the checks above look accounts up
  by name, so they cannot verify it. Use a named account or `DynamicUser`;
- `PAMName` opens a login session for the service user, which can start that
  user's manager outside the namespace;
- `ProtectProc` other than `invisible`, `ptraceable` or `noaccess` while
  `PrivatePIDs` is off: the service then reads other users' entries in the
  host's `/proc`, including `/proc/<pid>/net` with the host's addresses and
  connections;
- the groups `root`, `wheel`, `docker`, `podman`, `libvirtd`, `lxd`,
  `incus-admin` and `kvm`, as `Group`, in `SupplementaryGroups` or among the
  user's groups, can control the host.

`balanced` warns, and `highAssurance` and `enforced` reject; there is no
exception. Use `DynamicUser = true` or a dedicated system user. The module turns
`PrivatePIDs` on unless the service has a dynamic user whose name no static
account or other unit uses, or is `Type = "forking"`. Units are all the check
sees: a dynamic name must also be unique across packaged units and NixOS
containers, and a forking service's static user must not be used by cron jobs,
`su` or `sudo -u` sessions or SSH logins. A shared account with `PrivatePIDs` on
passes, but both sides still share files: an unconfined process that loads
configuration, plugins or scripts the confined service can write runs them with
the host network.

| Per-unit exception | Accepts | `balanced` | `highAssurance` | `servicePolicy = "enforced"` |
| --- | --- | --- | --- | --- |
| `vpn.allowRoot` | root user | required for root | required for root | rejected |
| `vpn.allowUnsafeCapabilities` | capabilities other than `CAP_NET_BIND_SERVICE` | dangerous ones warn unless set | required | rejected (no capabilities) |
| `vpn.allowPrivilegedCommands` | `+`, `!`, `!!` commands, unverifiable syntax, `PermissionsStartOnly` | warns unless set | required | rejected |
| `vpn.allowHostSockets` | [host sockets](#host-sockets) | warns unless set | required | rejected |

The dangerous capabilities are `CAP_BPF`, `CAP_DAC_OVERRIDE`,
`CAP_DAC_READ_SEARCH`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_PERFMON`,
`CAP_SETGID`, `CAP_SETUID`, `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`,
`CAP_SYS_PTRACE` and `CAP_SYS_RAWIO`. Prefer a separate trusted unit for
privileged setup: privilege-prefixed commands skip the mount sandbox.

### Host sockets

These hand the service a host connection that the namespace does not control:

- activation or inherited sockets that are not confined to the same namespace;
- `OpenFile=` entries, and `StandardInput`, `StandardOutput` or
  `StandardError` set to `file:`, `append:` or `truncate:` outside `/var/log`
  and `/var/lib`: systemd opens them before the sandbox applies, and the path
  can be a host Unix socket. Targets under those two are
  not checked further, though one in a directory the service can write could
  be replaced with a link to a socket;
- `BindPaths` or `BindReadOnlyPaths` whose source is `/run` itself, overlaps
  host IPC under it (the paths [`vpn.hostRuntimePaths`](#host-runtime-paths)
  rejects; `/var/run` counts as `/run`), lies under another path that the
  sandbox hides (the Nix daemon socket, or the state of Incus, LXD,
  NetworkManager or dhcpcd), contains such a path and is mounted elsewhere
  (`/var/lib:/data`), or lies under `/proc` or `/dev/fd`, whose paths can lead
  back to host files. Other sources under `/run`, such as staging
  directories or secrets, are fine. Any mount whose destination is `/run`
  itself fails evaluation in every profile;
- any of the paths above written with quotes, C escapes such as `\x2f`,
  specifiers such as `%t`, or `//`, `.` and `..` parts: systemd decodes these,
  and the check does not;
- `RootDirectory` and `RootImage`: under another root the module's masks name
  paths that do not exist, and the new root may hold host sockets.

### Host runtime paths

`vpn.hostRuntimePaths` binds host paths under `/run` read-only into the
service's private `/run`, for example a database socket directory:

```nix
systemd.services.myapp.vpn.hostRuntimePaths = [ "/run/postgresql" ];
```

Unix sockets in these paths stay connectable, and the daemon behind them acts
outside the namespace: list only what the service needs, and only daemons that
make no outbound connections for it. Prefer a directory to a socket file. The
bind keeps the directory or file the host had when the service started. A
daemon that recreates its directory on restart, as PostgreSQL, MySQL and Redis
do with `RuntimeDirectory`, leaves the service on the old, empty one until it
restarts, and a missing path fails the start. Order the service after the unit
that provides the path, with `bindsTo` or `partOf`:

```nix
systemd.services.myapp = {
  after = [ "postgresql.service" ];
  bindsTo = [ "postgresql.service" ];
};
```

Evaluation rejects paths that overlap host resolvers, service and session
managers, container engines, network managers and namespaces: `/run/systemd`,
`/run/nscd`, `/run/dbus`, `/run/user`, `/run/avahi-daemon`, `/run/docker`,
`/run/docker.sock`, `/run/containerd`, `/run/podman`, `/run/libvirt`,
`/run/incus`, `/run/lxd`, `/run/tailscale`, `/run/netns`,
`/run/wpa_supplicant`, `/run/NetworkManager`, `/run/dhcpcd` and
`/run/resolvconf`. The doctor lists every entry as an exception.

### What `servicePolicy = "enforced"` checks

Enforced mode validates service privileges independently of egress mode. It
requires:

- a non-root user that passes the checks above, given as a literal `User` (no
  whitespace or `%` specifiers) or `DynamicUser`;
- `NoNewPrivileges = true`;
- empty `CapabilityBoundingSet` and `AmbientCapabilities`. Set
  `CapabilityBoundingSet = ""`; an empty Nix list omits the directive and is
  rejected;
- verifiable commands in every lifecycle phase: absolute paths, optionally
  quoted, with no privilege prefix, escapes, standalone `;` or line breaks;
- no [host sockets](#host-sockets);
- the module's own sandbox entries still present in the effective unit, so a
  `mkForce` cannot silently remove them (also under `highAssurance`; `balanced`
  warns).

It does not choose DNS, egress or filesystem presets, and cannot inspect runtime
unit changes or what an application does with a reachable Unix socket.

## Connections to the host and the LAN

[`connectToHost.tcp`](../guides/host-services.md) lets the
service connect to host loopback ports. It needs no `allow*` option, and every
profile accepts it, but `vpn-confinement-doctor` lists each port as an
exception. Whatever the host application does for the service happens on the
host network: a SOCKS or HTTP proxy, or any service that fetches URLs, carries
the service's traffic outside the tunnel and its egress policy. Connect only to
applications that do not make network requests on a client's behalf.

[`connectToLan.tcp`](../guides/host-services.md#use-another-machine-on-your-lan)
does the same for one port of one private address, and the same applies to what
the other machine does. A router with a proxy, for example, leads around the
tunnel.

Ports 53 and 853 fail evaluation: a resolver there would resolve names
outside the tunnel and bypass `dns.mode = "strict"`. Outside `highAssurance`,
`dns.allowHostResolverIPC = true` accepts them, with the same consequence.

## Containers

A [container](../guides/containers.md) in a namespace is isolated by Podman, not
by the module's sandbox, and its processes may be root there. Evaluation rejects
the common settings that open the container to the host, and there is no option to
accept them. It does not judge every one: check `devices` and `volumes` yourself.
`highAssurance` and `servicePolicy = "enforced"` reject containers.

## Desktop programs

[`vpn-confinement-run --desktop`](../guides/run-a-command.md#run-a-desktop-app)
connects a program to your Wayland compositor and your sound server, which run
outside the namespace. Both act on requests: a hostile program could, for example,
ask PulseAudio or PipeWire to load a module that connects to the network. The
program runs as you, without your home directory. Files and sockets of yours in
other places, except `/run`, stay within its reach.
`highAssurance` namespaces reject it.

## Address families

The module checks the effective `RestrictAddressFamilies`, including values a
service module sets itself; add families there. `AF_VSOCK` and `AF_BLUETOOTH`
ignore network namespaces, and `AF_PACKET` exposes raw packets. These, or no
restriction at all, fail evaluation under `highAssurance` and `enforced` and
produce a warning under `balanced`. `AF_NETLINK` is allowed: it sees only the
service's own namespace, and changing network configuration needs
`CAP_NET_ADMIN`.

## Units outside the module

A unit that sets `NetworkNamespacePath = "/run/netns/<name>"` for a managed
namespace without `vpn.enable` receives no checks, hardening, DNS files or
restart binding. Evaluation warns and names the unit. Use `vpn.enable` and
`vpn.namespace` instead.

Checks read the unit as NixOS defines it. When a confined service's `ExecStart`
comes from a unit file shipped by a package (`systemd.packages`), its commands
and sockets are invisible to the checks, and evaluation warns. Review the
shipped unit, then set `vpn.allowPrivilegedCommands` to acknowledge it, or
define the commands in Nix.

## Key material

Inline and store-backed WireGuard keys are rejected by default. A legacy
`balanced` deployment can set `wireguard.allowInsecureKeyMaterial`;
`highAssurance` rejects it.

## Composing filesystem defaults

The baseline preset and the strict preset's non-filesystem settings use
priority 1200, below nixpkgs `mkDefault` (1000). The strict `ProtectSystem` and
`ProtectHome` use priority 900. An adapter that needs a stronger `ProtectSystem`
or `ProtectHome` can assign it at a priority between them, such as 950, to win
over a native application default while keeping the strict preset. Keep
writable paths narrow and test the generated unit.

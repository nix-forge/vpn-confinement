---
title: Architecture
description: How namespace policy, WireGuard, and service lifecycle fit together
---

Each namespace is a shared network trust domain. Its services share DNS and
firewall policy. Use separate namespaces for mutually untrusted applications.

## Traffic path

The module uses `networking.wireguard.interfaces`. NixOS creates the WireGuard
interface in its socket birthplace namespace (the host by default) and moves it
into `/run/netns/<name>`. The encrypted UDP socket stays in the birthplace. A
confined service creates ordinary sockets inside the confinement namespace.

The `wireguard.peer` shorthand writes that interface for a single peer, with
`allowedIPs` derived from `ipv6.mode`. Values are defaults, so a manual
`networking.wireguard.interfaces.<if>` definition can extend or override them.

Without a host link, the namespace contains loopback and WireGuard. Namespace
nftables uses default-drop input, output and forward chains. Internet traffic is
accepted only through the WireGuard interface, subject to DNS and egress policy.
Connection state is honoured only on that interface, so an established
connection cannot move to another interface when a route changes.

## Host link

`publishToHost.tcp` or `hostLink.enable` adds a veth pair. The pair is created
with its namespace end already inside the namespace, after IPv6 is disabled
there. Namespace input accepts only the host address on published TCP ports, and
output carries only replies on those connections. The confined side cannot open
connections to the host or the LAN.

A small nftables table in the host namespace drops forwarded traffic to and from
the host end of the veth. Only processes on the host itself can reach published
ports; containers, VMs or tailnet peers routed or NATed through the host cannot.
The table is created by the namespace unit and removed when it stops.

Host-link subnets are deterministic `/30` blocks in `169.254.0.0/16`, skipping
`169.254.0.0/24` and `169.254.255.0/24`. Effective addresses and interface names
are exported read-only under `namespaces.<name>.derived.hostLink`. Host network
managers are told to leave both veth ends unmanaged.

## Service attachment

Services and sockets opt in with `vpn.enable`. The module sets
`NetworkNamespacePath`, binds the unit to the namespace and WireGuard units, and
rejects conflicting manual namespace settings. A unit that sets
`NetworkNamespacePath` to a managed namespace without `vpn.enable` gets an
evaluation warning: it receives none of the module's checks, hardening or
restart binding.

Every confined service must run as a non-root user unless the unit sets
`vpn.allowRoot`. Root with an empty capability set still owns root-owned host
sockets and files, which is enough to start processes outside the namespace.

The baseline sandbox for every confined service:

- drops all capabilities and sets `NoNewPrivileges`, `PrivateTmp` and read-only
  system and home directories;
- sets `ProtectProc = "invisible"`, hiding other users' processes and their
  `/proc/<pid>/net` views of host addresses;
- makes the systemd manager sockets, the system bus, networkd, NetworkManager
  and dhcpcd state inaccessible, so the service cannot read host addresses or
  ask a host daemon to act for it;
- limits address families to `AF_UNIX`, `AF_INET` and, when IPv6 is tunnelled,
  `AF_INET6`.

`vpn.hardeningProfile = "strict"` adds kernel, device, namespace and system-call
restrictions. The module does not set `RestrictNetworkInterfaces`: systemd
resolves those names in the manager's namespace, where the moved WireGuard
interface is absent. Namespace nftables is the network enforcement mechanism.

## DNS

In both DNS modes each service gets a generated `/etc/resolv.conf` and
`/etc/nsswitch.conf`, and nscd, systemd-resolved IPC and the system bus are
inaccessible. Name resolution therefore uses the namespace's configured servers
through the tunnel.

- `dns.mode = "strict"` (default) allows port 53 only to `dns.servers` and drops
  other DNS ports (53, 853, 5353, 5355) on the tunnel.
- `dns.mode = "compat"` removes that tunnel-side restriction, so an application
  may query other resolvers through the tunnel.
- `dns.allowHostResolverIPC = true` restores access to the host resolver. Lookups
  then leave through the host network outside the tunnel, and evaluation emits a
  warning.

Encrypted DNS to an allowed tunnel destination is a resolver-choice limitation,
not plaintext DNS leakage to the ISP.

## Lifecycle

`vpn-confinement-netns@<name>.service` prepares the namespace. It deletes any
existing namespace of the same name, creates a fresh one, loads the nftables
policy in one transaction, and only then adds the host link. If any step fails,
the namespace is deleted and the unit fails. WireGuard starts after it; confined
services and sockets use `After` and `BindsTo` on both units, and `PartOf`
propagates a WireGuard restart to them. Unit names are stable and safe to order
against.

A configuration change that alters the policy restarts the namespace unit. That
stops WireGuard and every confined unit, deletes the namespace, and builds a new
one with the new policy and empty connection tracking before they restart. Rules
are never edited in place on a live namespace.

A remote outage differs from a stopped unit. WireGuard can stay active while its
peer is unreachable; applications keep running with traffic stalled, never
falling back to host networking. Deleting the namespace name outside systemd
also differs: a running process keeps the namespace and its firewall.

Socket units use explicit shutdown ordering instead of the usual early
`sockets.target` ordering, avoiding a cycle while waiting for the namespace. A
separate stop followed by a start does not revive every stopped application.

## Endpoints and pinning

Endpoint pinning is on by default unless `wireguard.allowHostnameEndpoints` is
set. It restricts the marked, encrypted WireGuard UDP traffic in the birthplace
namespace to the literal configured endpoints. The pinning unit runs after
`nftables.service` and is restarted with it. A host ruleset flush on reload would
still remove the pinning table, so evaluation warns when
`networking.nftables.flushRuleset` is enabled alongside pinning. Pinning does not
hide the endpoint or traffic patterns and is no defense against host root.

With `wireguard.allowHostnameEndpoints`, the NixOS peer units resolve the
hostname inside the confinement namespace but with the host's `/run`. If nscd is
running, the lookup goes through the host resolver outside the tunnel, so the
ISP can see the provider hostname. Without nscd, the lookup fails before the
tunnel exists and WireGuard does not come up.

With a custom `wireguard.socketNamespace` that is another managed namespace,
WireGuard is ordered after and bound to that namespace's unit.

## Module layout

Under `modules/vpn-confinement/`: `options.nix` declares options and `derived.*`
values, `types.nix` holds option types, `lib.nix` pure address and rendering
helpers, `namespace.nix` the namespace, pinning and WireGuard units,
`nftables.nix` the rendered policy, `units.nix` the service and socket
integration, `service-audit.nix` command, capability and socket analysis,
`assertions.nix` cross-option checks, and `doctor.nix` with `doctor.py` the
diagnostic command.

## Validation

VM checks cover real non-root service traffic, outage and recovery, host-link
packet capture with a positive control, IPv6, socket activation, custom
birthplace lifecycle and the Transmission example. They run on x86_64 Linux;
aarch64 checks evaluate configuration only. See
[Diagnostics](../guides/diagnostics/) and [Performance](../guides/performance/).

---
title: Architecture
description: How the namespace, firewall, tunnel and services fit together.
---

A confined service runs in a Linux network namespace whose only way out is a
WireGuard interface. Four parts enforce that:

1. **The namespace** has its own interfaces and routes. The host's network cards
   are not in it.
2. **The firewall** inside it drops everything except traffic through the
   WireGuard interface.
3. **The service sandbox** hides host daemons that could make connections on the
   service's behalf, such as the host's DNS resolver.
4. **systemd dependencies** start services after the tunnel and stop them with
   it.

Services in the same namespace share DNS and firewall policy and can talk to
each other. Use separate namespaces for applications that do not trust each
other.

The rest of this page describes each part in detail. You do not need it to use
the module.

## Traffic path

The WireGuard interface is created in its socket birthplace namespace (the host
by default) and moved into `/run/netns/<name>`. NixOS does this for tunnels
declared with Nix options, and the module does it for a
[provider file](#provider-files). The encrypted UDP socket stays in the birthplace. A
confined service creates ordinary sockets inside the confinement namespace.

Without a host link, the namespace contains loopback and WireGuard. Namespace
nftables uses default-drop input, output and forward chains. Internet traffic is
accepted only through the WireGuard interface, subject to DNS and egress policy.
Connection state is honoured only on that interface, so an established
connection cannot move to another interface when a route changes.

## Provider files

With `wireguard.configFile`, `vpn-confinement-config@<name>.service` reads the
file each time the tunnel starts. It is a small Rust program in
`packages/tunnel/` that runs without privileges or a network. systemd hands it
the file's contents, and it writes a few files for the units after it: resolvers
for the namespace, addresses and routes for the interface, and the endpoints
that pinning allows. Unknown settings stop the tunnel with the line number.
Commands such as `PostUp` are skipped and noted in the log.

An endpoint that is a host name is looked up by
`vpn-confinement-endpoints@<name>.service` in the host's namespace. Nothing
waits for it: the tunnel and the services start without a network, and connect
once the name resolves. Pinning admits an address before WireGuard uses it. When
a peer stops answering, the unit looks the name up again and tries the next
address.

## Host link

`publishToHost.tcp`, `publishToHost.udp` or `hostLink.enable` adds a veth pair.
The pair is created with its namespace end already inside the namespace, after
IPv6 is disabled there. Namespace input accepts only the host address on
published ports, each for its own protocol, and output carries only replies on
those connections. The confined side cannot open connections to the host or the
LAN; for a host TCP service it needs, use
[`connectToHost`](#forwarded-ports).

UDP has no connections, so a reply there is a datagram from the published port
back to the host address and port that last sent to it. Connection tracking
forgets that pair after a period without traffic (two minutes or less by
default), and datagrams from either side extend it. Until then the service can
keep sending to that one host port, even after the client closed it. It can
reach no other port: with a UDP port published, the namespace drops the host's
address as a source anywhere but on the host link, so neither a service with
`CAP_NET_RAW` nor a tunnel peer can forge a flow from the host.

A small nftables table in the host namespace drops forwarded traffic to and from
the host end of the veth. Only processes on the host itself can reach published
ports; containers, VMs or tailnet peers routed or NATed through the host cannot.
The table is created by the namespace unit and removed when it stops.

Host-link subnets are deterministic `/30` blocks in `169.254.0.0/16`, skipping
`169.254.0.0/24` and `169.254.255.0/24`. Interface names are derived from the
namespace name. Effective addresses and names are exported read-only under
`namespaces.<name>.derived.hostLink`. Host network managers are told to leave
both veth ends unmanaged.

## Forwarded ports

`connectToHost`, `publishToLocalhost` and `publishToLan` carry single TCP ports
between the host and the namespace without a network path between them. A systemd
socket listens on one side and hands each connection to `systemd-socket-proxyd`
on the other, which connects to `127.0.0.1` there:

| Option | Listens on | Connects to |
| --- | --- | --- |
| `connectToHost.tcp` | `127.0.0.1` in the namespace | `127.0.0.1` on the host |
| `publishToLocalhost.tcp` | `127.0.0.1` and `::1` on the host | `127.0.0.1` in the namespace |
| `publishToLan.tcp` | every address of the host | `127.0.0.1` in the namespace |

Each proxy runs as its own dynamic user without capabilities, may reach only
loopback addresses, and gets the confined services' private `/run` and host IPC
masks. The namespace firewall and the host's routes stay as they are, and the
host needs no IP forwarding. `publishToLan` opens its ports in
`networking.firewall`, and the kernel drops packets from clients outside
`publishToLan.sources` before the proxy sees them.

What a host application does for `connectToHost` is outside the module; see
[Connections to the host](../reference/security-exceptions.md#connections-to-the-host).

## Service attachment

Services and sockets opt in with `vpn.enable`. The module sets
`NetworkNamespacePath`, binds the unit to the namespace and WireGuard units, and
rejects conflicting manual namespace settings. A unit that sets
`NetworkNamespacePath` to a managed namespace without `vpn.enable` gets an
evaluation warning: it receives none of the module's checks, hardening or
restart binding.

Every confined service must run as a non-root user; see
[Root and privileges](../reference/security-exceptions.md#root-and-privileges).

The baseline sandbox for every confined service:

- drops all capabilities and sets `NoNewPrivileges`, `PrivateTmp` and read-only
  system and home directories;
- [hides other processes](#processes);
- [replaces `/run`](#private-run) with an almost empty directory;
- makes the Nix daemon socket, the Incus and LXD state directories and the
  NetworkManager and dhcpcd state inaccessible;
- adds `AF_UNIX`, `AF_INET` and, when IPv6 is tunnelled, `AF_INET6` to
  `RestrictAddressFamilies`. Families the service module lists itself are merged
  in, and the result is
  [checked](../reference/security-exceptions.md#address-families).

Host Unix sockets outside `/run` remain reachable through the filesystem; see
the [threat model](./threat-model.md#host-ipc). The remaining baseline settings use a
priority below `mkDefault`, so a service module's own values win.
`vpn.hardeningProfile = "strict"` adds kernel, device, namespace and system-call
restrictions.

The module does not set `RestrictNetworkInterfaces`: systemd resolves those names
in the manager's namespace, where the moved WireGuard interface is absent.
Namespace nftables is the network enforcement mechanism.

### Processes

`ProtectProc = "invisible"` hides other users' processes. `PrivatePIDs` also
hides processes of the same user, whose `/proc/<pid>` would show the host's
addresses and files.

`PrivatePIDs` is left off in two cases: `Type = "forking"` services, and
services with a dynamic user whose name no static account or other unit uses,
either as `User` or as a `DynamicUser` name derived from a unit name.

With `PrivatePIDs`, the main process is PID 1 and must handle `SIGTERM`.
Otherwise stopping waits for `TimeoutStopSec`. Set `PrivatePIDs = false` for
programs that cannot.

### Private /run

Host daemons listen on sockets under `/run`, and a network namespace does not
isolate those. The service gets an empty, read-only `/run` instead, with only
these bound back:

- the journal and notify sockets, the `DynamicUser` user database and the
  `sd_booted()` marker;
- the namespace's resolver files;
- `/run/current-system` and the `/run/opengl-driver` links;
- the paths in `vpn.hostRuntimePaths`;
- the service's own `RuntimeDirectory` and credentials, which systemd adds.

This keeps the service manager, the system bus, nscd, user sessions, container
engines (Docker, Podman, containerd, libvirt), Avahi, Tailscale, NetworkManager
and dhcpcd out of reach, also when a daemon starts after the service or
recreates its socket. `dns.allowHostResolverIPC` binds the system bus, nscd and
the systemd-resolved socket back.

`/run/current-system` and `/run/opengl-driver` are captured when the service
starts. Restart it after a switch that changes them, such as a GPU driver
update.

systemd keeps one mount per path, so a mount at `/run` itself would replace the
private one. Evaluation rejects this in every profile, for `BindPaths`,
`BindReadOnlyPaths`, `ReadWritePaths`, `ReadOnlyPaths`, `ExecPaths`,
`NoExecPaths` and `InaccessiblePaths`.

## DNS

In both DNS modes each service gets a generated `/etc/resolv.conf` and
`/etc/nsswitch.conf`, and nscd, systemd-resolved IPC and the system bus are
absent from its `/run`. Name resolution therefore uses the namespace's configured servers
through the tunnel.

On hosts where `/etc/resolv.conf` is a regular file that resolvconf replaces by
rename, the kernel drops the bind mount over it in running services, which then
read the host's file. This is not a leak: strict mode drops DNS to servers
other than `dns.servers`, compat mode sends it through the tunnel, and a
loopback resolver has no listener in the namespace. Lookups fail until the
service restarts. With systemd-resolved, `/etc/resolv.conf` links
into the private `/run` and is unaffected.

`dns.mode = "strict"` (default) allows DNS only to `dns.servers` on port 53 and
drops other DNS ports (53, 853, 5353, 5355) on the tunnel. For `compat` and
`allowHostResolverIPC`, see [Security exceptions](../reference/security-exceptions.md#dns).
Encrypted DNS to an allowed tunnel destination is a resolver-choice limitation,
not plaintext DNS leakage to the ISP.

## Lifecycle

`vpn-confinement-netns@<name>.service` prepares the namespace. It deletes any
existing namespace of the same name, creates a fresh one, loads the nftables
policy in one transaction, and only then adds the host link. If any step fails,
the namespace is deleted and the unit fails. WireGuard starts after it; confined
services and sockets use `After` and `BindsTo` on both units, so stopping or
restarting either one stops or restarts them too. Services also start after
`wireguard-<interface>.target`, so peers and routes are in place. Unit names are
stable and safe to order against.

A configuration change that alters only the firewall policy, such as a new port,
is loaded into the running namespace. The tunnel and the services keep running,
except services with `vpn.restrictBind`, whose own unit lists the ports.
The kernel replaces the whole table in one transaction, so there is no moment
without rules, and a policy that fails to load leaves the old one in place.
Connection tracking is emptied afterwards, so every open connection is judged by
the new rules: allowed ones continue, others stop.

Other changes, such as adding a host link or turning IPv6 on, restart the
namespace unit. That stops WireGuard and every confined unit, deletes the
namespace and builds a new one.

A remote outage differs from a stopped unit. WireGuard can stay active while its
peer is unreachable; applications keep running with traffic stalled, never
falling back to host networking. The tunnel does not wait for the network at
boot either: services start with their traffic stalled, and connect when the
network is up. This does not cover tunnels with
`wireguard.allowHostnameEndpoints`, which need name resolution to start.

Deleting the namespace name outside systemd
also differs: a running process keeps the namespace and its firewall.

Socket units use explicit shutdown ordering instead of the usual early
`sockets.target` ordering, avoiding a cycle while waiting for the namespace. A
separate stop followed by a start does not revive every stopped application.

## Endpoints and pinning

Endpoint pinning is on by default unless `wireguard.allowHostnameEndpoints` is
set. Tunnels in Nix options need a literal IP endpoint on every peer; with a
provider file, pinning follows the names it resolves. It restricts the marked,
encrypted WireGuard UDP traffic in the birthplace namespace to the configured
endpoints. Pinning does not hide the endpoint or traffic patterns and is no
defense against host root.

The pinning table and the host-link forward table live in the host ruleset and
are loaded after `nftables.service`. A host firewall restart leaves them and the
confined services alone, but a full ruleset flush removes them, so evaluation
warns when `networking.nftables.flushRuleset` is enabled alongside either one
and the doctor reports a missing table.

Hostname endpoints are resolved by the host resolver, outside the tunnel; see
[Security exceptions](../reference/security-exceptions.md#endpoints). With a
`wireguard.socketNamespace` that is another managed namespace, WireGuard is
ordered after and bound to that namespace's unit.

## Module layout

Under `modules/vpn-confinement/`: `options.nix` declares options and `derived.*`
values, `types.nix` holds option types, `lib.nix` pure address and rendering
helpers, `namespace.nix` the namespace, pinning and WireGuard units,
`config-file.nix` tunnels from a provider file, `proxies.nix` the forwarded
ports, `run.nix` the `vpn-confinement-run` command,
`nftables.nix` the rendered policy, `units.nix` the service and socket
integration, `service-audit.nix` command, capability and socket analysis,
`assertions.nix` cross-option checks, and `doctor.nix` the configuration of the
diagnostic command, a Rust program in `packages/doctor/`. The test layout is described in [Contributing](../project/contributing.md#test-layout).

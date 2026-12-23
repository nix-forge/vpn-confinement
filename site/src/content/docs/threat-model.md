---
title: Threat model
description: Privacy guarantees, trust boundaries, and explicit exceptions
---

The project aims to prevent selected services' Internet traffic and DNS from
leaving outside their configured VPN, and to keep the host's real addresses out
of those services' reach. Host root, the kernel, the NixOS configuration, and
the WireGuard implementation are trusted.

An ISP can observe the VPN endpoint, timing, and traffic volume. WireGuard does
not disguise its protocol. This module does not promise anonymity or prevent
activity inference. The VPN operator and application-level tracking remain
separate trust concerns. See [WireGuard limitations](https://www.wireguard.com/known-limitations/).

## Boundaries and controls

| Property | Control | Limit |
| --- | --- | --- |
| Service traffic uses the tunnel | Network namespace with WireGuard and default-drop nftables | Host Unix sockets and privileged host helpers are separate paths |
| No fallback during outage or restart | Namespace routing, interface-scoped policy, `BindsTo` and `PartOf` | Reachability is not the same as systemd unit state |
| DNS stays in the tunnel | Generated resolver files, blocked host resolver IPC, DNS port rules | Encrypted DNS through allowed tunnel egress can bypass resolver choice |
| No IPv6 leak | IPv6 disabled by default via sysctls, nftables and address families | Tunnelled IPv6 needs a provider address and routes |
| Host addresses stay hidden | `ProtectProc`, `PrivatePIDs` unless the service has a dynamic user whose name nothing else uses or is `Type = "forking"`, blocked network-manager and systemd sockets | Hostname, `/etc/machine-id` and static configuration in `/etc` and the Nix store, such as hosts entries, static addresses and saved network names, remain readable |
| Host ingress is explicit | Optional veth, host-source rules, forward drop in the host namespace | Replies to permitted connections can carry application data |
| A compromised service has few privileges | Non-root, unshared service user, no capabilities, systemd sandbox, private read-only `/run` with an allowlist | Upstream modules and user overrides can change effective settings |

One namespace is one network trust domain. Services in the same namespace can
communicate with one another. Use distinct service users and restricted
filesystem access as well.

## Host IPC

Network namespaces do not isolate filesystem Unix sockets. Confined services
get a private, empty, read-only `/run`: host sockets there (systemd daemons,
user session buses, container engines, the system bus, resolvers and network
managers; see [Architecture](../architecture/#service-attachment)) are absent
rather than masked one by one. A mask on a host path would not hold: when the
host deletes a masked file or directory, as nscd does on every restart, the
kernel removes the mask from every mount namespace and the recreated socket
becomes reachable. Only an allowlist of systemd sockets and Nix store links is
bound back, plus the paths a service lists in `vpn.hostRuntimePaths`; each of
those is a path around the tunnel if what listens there acts for the service,
such as a proxy that makes outbound connections. Outside `/run`, the module
masks the Nix daemon socket and container and network manager state; review
other sockets, such as ones under `/var/lib`, that a confined service user can
open. Descriptors that systemd opens before the
sandbox applies are checked as
[host sockets](../guides/security-exceptions/#host-sockets).

The service user is part of the boundary. Anything that runs unconfined as the
same user, such as a login session or another service, can read and write the
same files and act on what the confined service leaves there. Evaluation flags
login users, `PAMName`, privileged groups and, without `PrivatePIDs`, accounts
shared with units outside the namespace; see
[Root and privileges](../guides/security-exceptions/#root-and-privileges).

## Profiles

`securityProfile`, `servicePolicy` and `vpn.hardeningProfile` are independent;
see [Choosing profiles](../guides/security-profile-decision-matrix/). A broad
allowlist such as `0.0.0.0/0` under `highAssurance` is not an exfiltration
defense.

## Explicit exceptions

Each [security exception](../guides/security-exceptions/) weakens a guarantee
and is off by default. `connectToHost.tcp` also lets the service open
connections to chosen host loopback ports, where the host application acts for
it with whatever trust it gives local clients. Whatever that application sends
onward, such as a host proxy's connections, leaves on the host network outside
the tunnel and the egress policy; see
[Connections to the host](../guides/security-exceptions/#connections-to-the-host).
Answering a host connection is not a claim that every byte the application
produces passes through WireGuard: keep host-facing administration local, or
protect it with authentication and TLS.

## Failure semantics

Stopping or restarting a managed WireGuard or namespace unit stops or restarts
its confined services; a remote outage leaves them running with traffic
stalled. Nothing switches to host networking. A policy change rebuilds the
namespace instead of editing rules in place, and a failed policy load leaves no
namespace for services to start in. See
[Lifecycle](../architecture/#lifecycle).

## Evidence and non-goals

Runtime tests exercise these cases in NixOS VMs with traffic from real confined
services. They cannot establish the absence of every kernel vulnerability, host
IPC path, application bug, or administrator override.

The module does not provide HTTPS inspection, a full application sandbox,
protection against compromised host root, provider port-forwarding leases, or
OpenVPN or container backends. Its supported backend is the scripted
`networking.wireguard.interfaces` on NixOS unstable; the networkd backend
(`networking.wireguard.useNetworkd`) fails evaluation.

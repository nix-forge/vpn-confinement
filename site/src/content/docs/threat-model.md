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
| Host addresses stay hidden | `ProtectProc = "invisible"`, blocked network-manager and systemd sockets | Hostname, `/etc/machine-id` and same-UID host processes remain visible |
| Host ingress is explicit | Optional veth, host-source rules, forward drop in the host namespace | Replies to permitted connections can carry application data |
| A compromised service has few privileges | Non-root required, no capabilities, systemd sandbox, `/run/systemd` allowlist | Upstream modules and user overrides can change effective settings |

One namespace is one network trust domain. Services in the same namespace can
communicate with one another. Use distinct service users and restricted
filesystem access as well.

## Host IPC

Network namespaces do not isolate filesystem Unix sockets. The module blocks the
ones known to act on the host's behalf (systemd daemons, the Nix daemon, the
system bus, resolvers and network managers; see
[Architecture](../architecture/#service-attachment)). Any other reachable host
socket, such as a container engine, libvirt, a database or a proxy that makes
outbound connections, is a path around the tunnel. Review sockets under `/run`
and `/var/run` that a confined service user can open.

## Profiles

`securityProfile`, `servicePolicy` and `vpn.hardeningProfile` are independent;
see [Choosing profiles](../guides/security-profile-decision-matrix/). A broad
allowlist such as `0.0.0.0/0` under `highAssurance` is not an exfiltration
defense.

## Explicit exceptions

Each of these weakens a guarantee and is off by default; see
[Security exceptions](../guides/security-exceptions/).

- `dns.allowHostResolverIPC` can send name lookups through the host resolver,
  outside the tunnel. Evaluation warns.
- `dns.mode = "compat"` lets the service query other DNS servers through the
  tunnel, subject to egress policy. It does not give access to the host resolver.
- `wireguard.allowHostnameEndpoints` can reveal the provider hostname to the ISP
  and disables endpoint pinning by default.
- `vpn.allowRoot`, `vpn.allowUnsafeCapabilities`, `vpn.allowPrivilegedCommands`
  and `vpn.allowHostSockets` accept settings that can act outside the namespace.
- A host activation socket passed to a service remains a host-network socket.

A permission to answer a host connection is not a claim that every byte the
application produces passes through WireGuard. Keep host-facing administration
local or protect it with authentication and TLS.

## Failure semantics

Stopping a managed WireGuard or namespace unit stops its dependent services.
Restarting WireGuard restarts previously active consumers. A remote outage can
leave units active with traffic stalled; nothing switches to host networking.

A policy change does not edit rules in place. It restarts the namespace unit,
which stops its consumers and builds a fresh namespace with the new policy before
they start again. A failed policy load leaves no namespace, so consumers cannot
start.

Deleting a namespace name does not destroy the namespace while a process still
holds it; the firewall stays attached. Do not use it as a substitute for managed
teardown.

## Evidence and non-goals

Runtime tests exercise these cases in NixOS VMs with traffic from real confined
services. They cannot establish the absence of every kernel vulnerability, host
IPC path, application bug, or administrator override.

The module does not provide HTTPS inspection, a full application sandbox,
protection against compromised host root, provider port-forwarding leases, or
OpenVPN or container backends. Its supported backend is
`networking.wireguard.interfaces` on NixOS unstable.

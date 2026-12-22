---
title: Security Exceptions
description: Weaker paths and when to use them
---

These options weaken a default guarantee. Prefer fixing the application. When
you need one, set it on the narrowest scope and keep it visible:
`vpn-confinement-doctor` reports active exceptions.

## DNS

- `dns.mode = "compat"` removes the tunnel-side DNS port rules, so the service
  may query other resolvers through the tunnel, subject to egress policy;
  `dns.servers` stay reachable. Resolver files and host resolver blocking stay in
  place.
- `dns.allowHostResolverIPC = true` gives the service access to nscd,
  systemd-resolved and the system bus. Lookups then reach the host resolver,
  which queries on the host network outside the tunnel, when nscd runs or when
  the application calls systemd-resolved directly. glibc otherwise still uses the
  generated resolver files. Evaluation warns, and `highAssurance` rejects it.

## Endpoints

Use the provider's IP address in `peer.endpoint`; resolve a hostname once with
`getent ahostsv4 <host>`.

`wireguard.allowHostnameEndpoints = true` accepts a hostname. The NixOS peer
units resolve it inside the confinement namespace but with the host's `/run`, so
a running nscd resolves it through the host resolver and the ISP sees the
provider hostname. Without nscd, the lookup fails and the tunnel does not start.
The `peer` shorthand re-resolves the hostname every 300 seconds; a manually
defined interface needs `dynamicEndpointRefreshSeconds`. Endpoint pinning is off
by default with this option and cannot cover hostname peers. `highAssurance`
rejects it.

## Root and privileges

Confined services must run as non-root in every profile. Root with no
capabilities still owns root-owned files and sockets, such as the systemd
manager socket, which can start processes outside the namespace.

| Per-unit exception | Accepts | `balanced` | `highAssurance` | `servicePolicy = "enforced"` |
| --- | --- | --- | --- | --- |
| `vpn.allowRoot` | root user | required for root | required for root | rejected |
| `vpn.allowUnsafeCapabilities` | capabilities other than `CAP_NET_BIND_SERVICE` | not needed; dangerous ones warn | required | rejected (no capabilities) |
| `vpn.allowPrivilegedCommands` | `+`, `!`, `!!` commands, unverifiable syntax, `PermissionsStartOnly` | warns unless set | required | rejected |
| `vpn.allowHostSockets` | activation or inherited sockets not in the same namespace | not needed; warns | required | rejected |

The dangerous capabilities are `CAP_BPF`, `CAP_DAC_OVERRIDE`,
`CAP_DAC_READ_SEARCH`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_PERFMON`,
`CAP_SETGID`, `CAP_SETUID`, `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`,
`CAP_SYS_PTRACE` and `CAP_SYS_RAWIO`. Capability and host-socket warnings stay
while the setting is present; `vpn.allowPrivilegedCommands` silences its warning.

Move privileged setup into a separate trusted unit instead of adding an
exception. Raw packet access can bypass the namespace firewall on a host link,
and privilege-prefixed commands skip the mount sandbox.

### What `servicePolicy = "enforced"` checks

Enforced mode validates service privileges independently of egress mode, so it
suits `balanced` namespaces with changing peers. It requires:

- a non-root user. Explicit `User` values must be literal (no whitespace or `%`
  specifiers); known UID 0 accounts and numeric spellings such as `00` count as
  root, including a static root account reused by `DynamicUser`;
- `NoNewPrivileges = true`;
- empty `CapabilityBoundingSet` and `AmbientCapabilities`. Set
  `CapabilityBoundingSet = ""`; an empty Nix list omits the directive and is
  rejected;
- verifiable commands in every lifecycle phase (`ExecCondition`, start, stop,
  reload hooks): absolute paths, optionally quoted, with no privilege prefix,
  escapes, standalone `;` or embedded line breaks. This is not systemd's full
  parser;
- activation and inherited sockets attached to the same namespace;
- the module's own sandbox entries still present in the effective unit, so a
  `mkForce` cannot silently remove them (also under `highAssurance`).

It does not choose DNS, egress or filesystem presets, and cannot inspect runtime
unit changes, raw `systemd.units`, or what an application does with a reachable
Unix socket.

## Address families

The module checks the effective `RestrictAddressFamilies`, including values a
service module sets itself. `vpn.extraAddressFamilies` adds `AF_*` names to it.
`AF_VSOCK` and `AF_BLUETOOTH` ignore network namespaces, and `AF_PACKET` exposes
raw packets. These, or no restriction at all, fail evaluation under
`highAssurance` and `enforced` and produce a warning under `balanced`.
`AF_NETLINK` is allowed: it sees only the service's own namespace, and changing
network configuration needs `CAP_NET_ADMIN`.

## Units outside the module

A unit that sets `NetworkNamespacePath = "/run/netns/<name>"` for a managed
namespace without `vpn.enable` receives no checks, hardening, DNS files or
restart binding. Evaluation warns and names the unit. Use `vpn.enable` and
`vpn.namespace` instead.

## Key material

Inline and store-backed WireGuard keys are rejected by default. A legacy
`balanced` deployment can set `wireguard.allowInsecureKeyMaterial`;
`highAssurance` rejects it.

## Composing filesystem defaults

The baseline preset has the lowest priority, below nixpkgs `mkDefault`. The
strict preset uses `mkDefault`, and strict filesystem settings use priority 900.
An adapter that needs a stronger `ProtectSystem` or `ProtectHome` can assign it
at a priority between them, such as 950, to win over a native application
default while keeping the strict preset. Keep writable paths narrow and test the
generated unit.

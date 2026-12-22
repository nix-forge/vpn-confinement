---
title: Security Exceptions
description: Weaker paths and when to use them
---

These options weaken a default guarantee. Prefer fixing the application. When
you need one, set it on the narrowest scope and keep it visible:
`vpn-confinement-doctor` reports active exceptions.

## DNS

- `dns.mode = "compat"` removes the tunnel-side DNS rules, so the service may
  query any resolver through the tunnel. Resolver files and host resolver
  blocking stay in place; lookups still leave through the tunnel.
- `dns.allowHostResolverIPC = true` gives the service access to nscd,
  systemd-resolved and the system bus. glibc then resolves names through the
  host, on the host network, outside the tunnel. Evaluation emits a warning, and
  `highAssurance` rejects it.

## Endpoints

`wireguard.allowHostnameEndpoints = true` accepts a hostname peer endpoint. The
NixOS peer units resolve it inside the confinement namespace but with the host's
`/run`, so a running nscd resolves it through the host resolver; the ISP sees the
provider hostname. Without nscd the lookup fails and the tunnel does not start.
Endpoint pinning is off by default with this option and cannot be combined with
it. `highAssurance` rejects it.

## Host ingress

`publishToHost.tcp` and `hostLink.enable` create a host-to-namespace path for
admin UIs and reverse proxies. Only processes on the host can use it: forwarded
or NATed traffic from containers, VMs or tailnets is dropped in the host
namespace. Raw `hostLink.*` settings are for advanced deployments.

## Root and privileges

Confined services must run as non-root in every profile. Root with no
capabilities still owns root-owned files and sockets, such as the systemd
manager socket, which can start processes outside the namespace.

| Per-unit exception | Accepts | `balanced` | `highAssurance` | `servicePolicy = "enforced"` |
| --- | --- | --- | --- | --- |
| `vpn.allowRoot` | root user | required for root | required for root | rejected |
| `vpn.allowUnsafeCapabilities` | `CAP_NET_RAW`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN` | warning without it | required | rejected |
| `vpn.allowPrivilegedCommands` | `+`, `!`, `!!` commands, unverifiable syntax, `PermissionsStartOnly` | warning without it | required | rejected |
| `vpn.allowHostSockets` | activation or inherited sockets not in the same namespace | warning without it | required | rejected |

`vpn.allowRootInHighAssurance` is a deprecated alias of `vpn.allowRoot`.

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
- activation and inherited sockets attached to the same namespace.

It does not choose DNS, egress or filesystem presets, and cannot inspect runtime
unit changes, raw `systemd.units`, or what an application does with a reachable
Unix socket.

## Address families

`vpn.extraAddressFamilies` takes `AF_*` names. `AF_VSOCK` and `AF_BLUETOOTH`
ignore network namespaces, `AF_PACKET` exposes raw packets, and `AF_NETLINK`
exposes kernel network configuration. They are rejected under `highAssurance`
and `enforced` and produce a warning under `balanced`.

## Units outside the module

A unit that sets `NetworkNamespacePath = "/run/netns/<name>"` for a managed
namespace without `vpn.enable` receives no checks, hardening, DNS files or
restart binding. Evaluation warns and names the unit. Use `vpn.enable` and
`vpn.namespace` instead.

## Key material

Inline and store-backed WireGuard keys are rejected by default. A legacy
`balanced` deployment can set `wireguard.allowInsecureKeyMaterial`;
`highAssurance` rejects it. Use quoted string paths: a Nix path literal copies
the key into the world-readable store.

## Composing filesystem defaults

The baseline and strict presets use `mkDefault`; strict filesystem settings use
priority 900. An adapter that needs a stronger `ProtectSystem` or `ProtectHome`
can assign it at a priority between them, such as 950, to win over a native
application default while keeping the strict preset. Do not lower all upstream
hardening priorities. Keep writable paths narrow and test the generated unit.

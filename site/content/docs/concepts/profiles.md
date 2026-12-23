---
title: Choosing profiles
description: Three settings that control how strict a namespace and its services are.
---

**Start with the defaults.** They already block leaks, and they suit most
applications. The settings below add restrictions for services that can live
with them.

Three independent settings control strictness.

| Setting | Scope | Values | Controls |
| --- | --- | --- | --- |
| `securityProfile` | namespace | `balanced` (default), `highAssurance` | Network policy. `highAssurance` sets `egress.mode = "allowList"` by default and requires at least one CIDR, strict DNS, literal endpoints, file-based keys and installed peer routes. It rejects `wireguard.configFile` and host resolver access, and per-unit risks need an explicit exception instead of a warning. Containers and `vpn-confinement-run --desktop` are rejected. |
| `servicePolicy` | namespace | `profile` (default), `enforced` | Service privilege validation. `enforced` requires `NoNewPrivileges`, no capabilities, verifiable commands and confined sockets, and rejects every per-unit exception and containers. `profile` leaves these checks to the security profile. |
| `vpn.hardeningProfile` | unit | `baseline` (default), `strict` | systemd sandbox preset. `strict` is the default under `highAssurance`. It does not change network policy. |

Non-root execution is required in every combination; see
[Security exceptions](../reference/security-exceptions.md#root-and-privileges).

## Choosing

| Workload | `securityProfile` | `servicePolicy` | `hardeningProfile` |
| --- | --- | --- | --- |
| Torrent clients, browsers, general outbound apps | `balanced` | `enforced` if the app runs without privileged setup | `strict` if the app tolerates it |
| Private APIs, fixed backup or webhook targets | `highAssurance` | `enforced` | `strict` (default) |
| Unclear requirements | `balanced` | `profile` | `baseline`, then tighten |

If you cannot maintain a narrow destination allowlist, use `balanced`. A broad
allowlist such as `0.0.0.0/0` gains nothing from `highAssurance`. Endpoint
pinning and published ports are independent of all three
settings.

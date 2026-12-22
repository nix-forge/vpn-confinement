---
title: Choosing profiles
description: What securityProfile, servicePolicy and hardeningProfile each control
---

Three independent settings control strictness. Each covers a different axis.

| Setting | Scope | Values | Controls |
| --- | --- | --- | --- |
| `securityProfile` | namespace | `balanced` (default), `highAssurance` | Network policy. `highAssurance` requires a destination allowlist (`egress.mode = "allowList"`), literal endpoints, file-based keys and installed peer routes, and rejects host resolver access and hostname endpoints. |
| `servicePolicy` | namespace | `profile` (default), `enforced` | Service privilege validation. `enforced` requires `NoNewPrivileges`, no capabilities, verifiable commands and confined sockets, and rejects every per-unit exception. `profile` leaves these checks to the security profile. |
| `vpn.hardeningProfile` | unit | `baseline` (default), `strict` | systemd sandbox preset. `strict` is the default under `highAssurance`. It does not change network policy. |

Non-root execution is required in every combination; see
[Security exceptions](../security-exceptions/#root-and-privileges).

## Choosing

| Workload | `securityProfile` | `servicePolicy` | `hardeningProfile` |
| --- | --- | --- | --- |
| Torrent clients, browsers, general outbound apps | `balanced` | `enforced` if the app runs without privileged setup | `strict` if the app tolerates it |
| Private APIs, fixed backup or webhook targets | `highAssurance` | `enforced` | `strict` (default) |
| Unclear requirements | `balanced` | `profile` | `baseline`, then tighten |

If you cannot maintain a narrow destination allowlist, use `balanced`. A broad
allowlist such as `0.0.0.0/0` gains nothing from `highAssurance`.

Endpoint pinning (`wireguard.endpointPinning.enable`) is on by default with
literal endpoints and complements either profile. Host ingress
(`publishToHost.tcp`) is independent of all three settings.

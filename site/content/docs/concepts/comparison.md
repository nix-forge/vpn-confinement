---
title: Comparison
description: How this module differs from other ways to put a service behind a VPN.
---

## At a glance

| | Scope | Best for |
| --- | --- | --- |
| **This module** | Selected systemd services | Strict isolation, checked when you build |
| [Maroka-chan/VPN-Confinement](https://github.com/Maroka-chan/VPN-Confinement) | Selected systemd services and commands | Quick setup from a provider file, LAN access, desktop apps |
| [gluetun](https://github.com/qdm12/gluetun) | Containers | Docker or Podman stacks, OpenVPN, many providers built in |
| Host-wide VPN with a kill switch | The whole machine | Laptops and single-purpose machines |

## Maroka-chan/VPN-Confinement

The two projects have nearly the same name and are not related. Both put systemd
services in a network namespace with a WireGuard tunnel, both block traffic when
the tunnel is down, and both restrict plain DNS to the provider's resolver.
Theirs is older and more widely used.

This table describes its
[December 2026 version](https://github.com/Maroka-chan/VPN-Confinement/tree/73836e4c0ea2d6bab55f985bf0b4d699b28fb8df):

| | This module | Maroka-chan |
| --- | --- | --- |
| Tunnel settings | Nix options, plus a key file | The provider's file, used as it is |
| Reach a web UI | From the host. The LAN needs a reverse proxy | From the host, or the LAN through port mappings |
| Reach the host | Single loopback ports or sockets | Any address or subnet you allow |
| Run a desktop app or shell command | No | Yes, with `vpntunnel` |
| Announce services over mDNS | No | Yes |
| Endpoint host names | Needs an exception | Yes, with retries |
| Policy changes | Rebuild the namespace and restart its services | Applied in place |
| Root services | Rejected without an exception | Allowed |
| Service sandbox | Private `/run`, no capabilities, hidden processes | Hides the host's DNS services |
| Destination allowlist inside the tunnel | Yes | No |
| Outer WireGuard traffic limited to the VPN server | Yes, by default | No |
| Diagnostics | `vpn-confinement-doctor` | `systemctl` and `wg show` |

Choose theirs for desktop apps, simple LAN access, or to use a provider file
directly. Choose this one if you want the service cut off from host daemons as
well as from the network, and mistakes caught when you build.

## gluetun

gluetun is a VPN client in a container, and other containers share its network.
It supports OpenVPN, knows many providers, and can request forwarded ports from
some of them. If your services already run in containers, it is the better fit.
This module is for services that NixOS runs directly.

## Host-wide VPN

Sending everything through the VPN is simpler to reason about, but it also moves
SSH, backups and local services onto the tunnel, and you lose remote access when
it fails. Confinement limits the tunnel to the services that need it.

## Writing it yourself

NixOS can already move a WireGuard interface into a namespace with
`networking.wireguard.interfaces.<name>.interfaceNamespace`, and systemd can start
a service there with `NetworkNamespacePath`. That covers routing. This module
adds the parts that are easy to miss: DNS through host sockets, IPv6, firewall
rules, startup order, restarts, and
[access to host daemons](./threat-model.md#host-ipc).

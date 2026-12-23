---
title: Comparison
description: How this module differs from other ways to put a service behind a VPN.
---

## At a glance

| | Scope | Best for |
| --- | --- | --- |
| **This module** | Selected systemd services, Podman containers and programs | Strict isolation, checked when you build |
| [gluetun](https://github.com/qdm12/gluetun) | Containers | Docker stacks, OpenVPN, many providers built in |
| Host-wide VPN with a kill switch | The whole machine | Laptops and single-purpose machines |

## gluetun

gluetun is a VPN client in a container, and other containers share its network. It
supports OpenVPN and WireGuard, knows many providers, and can request forwarded
ports from several of them, each in its own way. If your services run in Docker,
or not on NixOS, it is the better fit.

This module confines services that NixOS runs directly, and
[Podman containers](../guides/containers.md) that NixOS declares. It works with any
provider that gives you a WireGuard file, and requests forwarded ports over
NAT-PMP.

## Why no OpenVPN

WireGuard runs in the kernel: the module creates the interface on the host, moves
it into the namespace, and no program has to handle your traffic. OpenVPN is a
program that would need a place in both networks and many privileges, with
different rules for every guarantee here. Most providers offer WireGuard. If yours
does not, use gluetun.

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

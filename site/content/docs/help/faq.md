---
title: FAQ
description: Short answers to common questions.
---

## Does this make me anonymous?

No. It prevents traffic from bypassing the VPN. Your VPN provider still sees
your traffic, and your ISP still sees that you use a VPN. See the
[threat model](../concepts/threat-model.md).

## Which VPN providers work?

Any provider that gives you a standard WireGuard configuration file, and your
own WireGuard server. Providers that work only through their own app do not.

## Does it work on stable NixOS?

Only NixOS unstable is supported and tested.

## Can I use OpenVPN or Tailscale?

No. The module supports WireGuard through `networking.wireguard.interfaces`.

## Can I keep using systemd-networkd?

Yes, for the rest of the host. Only the WireGuard part must use the scripted
backend, so keep `networking.wireguard.useNetworkd = false`.

## Can I confine a desktop app or a command?

Not directly. The module confines systemd services and sockets. See the
[comparison](../concepts/comparison.md) for a project that does this.

## Why does it reject my endpoint's host name?

Looking it up would use your normal network and show your ISP which VPN you use.
Look up the address once with `getent ahostsv4 vpn.example.net` and use that. You can also
[accept the trade-off](../reference/security-exceptions.md#endpoints).

## Why can't my LAN reach the web UI?

Published ports are open to programs on the host only. Add a
[reverse proxy](../guides/web-ui.md#add-a-reverse-proxy).

## Does it slow down my connection?

In a [local benchmark](../reference/performance.md), the firewall made no
difference beyond normal variation. The limits are WireGuard's encryption and
your provider.

## How do I know it works?

Run the check in the [quick start](../quick-start.mdx#switch-and-check), then
`sudo vpn-confinement-doctor`. The project's own tests also
[watch from outside](https://github.com/nix-forge/vpn-confinement/blob/main/tests/vm/leaks.nix):
a second virtual machine records everything the host sends, from boot onward,
and the test fails if anything other than WireGuard traffic leaves.

## How is this different from Maroka-chan/VPN-Confinement?

They are separate projects with similar names. See the
[comparison](../concepts/comparison.md#maroka-chanvpn-confinement).

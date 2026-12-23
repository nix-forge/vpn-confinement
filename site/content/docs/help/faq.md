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

Yes. NixOS unstable and the current stable release, 26.11, are supported, and the
same tests run on both. Support for a stable release ends when the next one is
out.

## Can I use OpenVPN or Tailscale?

No, only WireGuard.

## Can I keep using systemd-networkd?

Yes, for the rest of the host. Only the WireGuard part must use the scripted
backend, so keep `networking.wireguard.useNetworkd = false`.

## Can I run a single command through the VPN?

Yes, with [`vpn-confinement-run`](../guides/run-a-command.md). Desktop apps do
not work. See the [comparison](../concepts/comparison.md) for a project that runs
them.

## Why does it reject my endpoint's host name?

Nix options need an IP address, so that the endpoint is fixed when you build.
Look it up once with `getent ahostsv4 vpn.example.net`, or use
`wireguard.configFile`, which accepts host names. The host then looks up the name
outside the tunnel, which shows your ISP
[which VPN you use](../reference/security-exceptions.md#endpoints).

## Why can't my LAN reach the web UI?

`publishToHost` and `publishToLocalhost` are open to programs on the host only.
Use [`publishToLan`](../guides/web-ui.md#on-your-lan).

## Do changes interrupt running downloads?

Changing ports or the egress policy does not: the new rules are loaded while the
service runs. Changing the tunnel itself restarts it. Two port changes also
restart: the first or last `publishToHost` port restarts the tunnel and its
services, and any port change restarts services with `vpn.restrictBind`.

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

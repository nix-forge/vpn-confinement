---
title: Common Deployments
description: Recommended defaults for day-1 setups
---

For a complete first setup, use the [Transmission recipe](../transmission/).
This page covers configuring other services.

## Recommended baseline

The defaults are the recommended baseline: strict DNS, IPv6 disabled, literal
endpoints with endpoint pinning, and `securityProfile = "balanced"`. Change them
only for a concrete reason.

- Use one namespace per trust domain.
- With several namespaces, set `vpn.namespace` on each confined unit. With
  exactly one, it is the default.
- Enable `ipv6.mode = "tunnel"` only when the provider gives you an IPv6 address.
- Run every confined service as a dedicated non-root user.

## Minimal namespace

```nix
services.vpnConfinement.namespaces.vpnapps = {
  dns.servers = [ "10.64.0.1" ];
  wireguard = {
    privateKeyFile = "/var/lib/vpn-confinement/wg.key";
    addresses = [ "10.0.0.2/32" ];
    peer = {
      publicKey = "<provider public key>";
      endpoint = "192.0.2.1:51820";
      # Optional: presharedKeyFile, persistentKeepalive. Also wireguard.mtu.
    };
  };
};

systemd.services.my-app.vpn.enable = true;
```

Declaring a namespace enables it and the module; set `enable = false` to keep a
namespace declared but inactive. The `peer` shorthand writes
`networking.wireguard.interfaces.<wireguard.interface>` (default `wg0`) with
`allowedIPs` covering IPv4, plus IPv6 when `ipv6.mode = "tunnel"`. For several
peers or other backend options, define that interface yourself; your values
merge with or override the shorthand.

## Publish app ports to the host

```nix
services.vpnConfinement.namespaces.vpnapps.publishToHost.tcp = [ 8080 ];
```

This creates the host link and accepts those ports from the host's end of it.
Only processes on the host can connect: forwarded traffic from containers or VMs
is dropped. It does not create a localhost listener or a provider port forward.
Connect to the derived namespace address, or configure a host
[reverse proxy](../reverse-proxy/). `ingress.fromHost.tcp` is a compatibility
alias.

The module exports the effective addresses for use in other configuration:

- `services.vpnConfinement.namespaces.<name>.derived.hostLink.subnetIPv4`
- `services.vpnConfinement.namespaces.<name>.derived.hostLink.hostAddressIPv4`
- `services.vpnConfinement.namespaces.<name>.derived.hostLink.nsAddressIPv4`

## Helper units in the namespace

Give helper units (bootstrap jobs, bridges) `vpn.enable = true` as well, rather
than setting `NetworkNamespacePath` by hand. Hand-attached units miss the DNS
files, hardening, checks and restart binding, and evaluation warns about them.

## Endpoint pinning

Pinning is on by default when endpoints are literal. It runs in the WireGuard
socket birthplace namespace (the host, or `wireguard.socketNamespace`) and allows
encrypted WireGuard traffic only to the configured endpoints. If the host
firewall uses `networking.nftables.flushRuleset`, a host firewall reload removes
the pinning table; evaluation warns about that combination.

## High assurance

Use `securityProfile = "highAssurance"` for services with a known, narrow set of
destinations. It requires `egress.mode = "allowList"` with explicit CIDRs and
ports, rejects inline keys and hostname endpoints, and defaults services to
`vpn.hardeningProfile = "strict"`. See
[Choosing profiles](../security-profile-decision-matrix/).

## Read next

- [Reverse Proxy](../reverse-proxy/)
- [Advanced Tuning](../advanced-tuning/)
- [Security Exceptions](../security-exceptions/)

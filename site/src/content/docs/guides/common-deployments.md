---
title: Set up a namespace
description: From a provider WireGuard file to confined services, published ports and a reverse proxy
---

This is the main setup guide. For a complete worked example, see the
[Transmission recipe](../transmission/).

## Translate the provider configuration

Providers ship a wg-quick file. Each line maps to one option:

```nix
services.vpnConfinement.namespaces.vpn = {
  dns.servers = [ "10.64.0.1" ];                 # DNS
  wireguard = {
    privateKeyFile = "/var/lib/vpn-confinement/secrets/vpn.key"; # PrivateKey, in a file
    addresses = [ "10.64.0.2/32" ];              # Address
    # mtu = 1380;                                # MTU
    peer = {
      publicKey = "<provider public key>";       # [Peer] PublicKey
      endpoint = "192.0.2.1:51820";              # Endpoint, as IP:port
      # presharedKeyFile = "/var/lib/vpn-confinement/secrets/vpn.psk"; # PresharedKey
      # persistentKeepalive = 25;                # PersistentKeepalive
    };
  };
};

systemd.services.my-app.vpn.enable = true;
```

- Leave out IPv6 entries in `Address` and `DNS`: IPv6 is disabled unless you set
  `ipv6.mode = "tunnel"`, and evaluation rejects IPv6 values while it is off.
- Ignore `AllowedIPs`. The `peer` shorthand routes all IPv4 (and IPv6 in
  `tunnel` mode) through the interface.
- If `Endpoint` is a hostname, resolve it once and use the address, for example
  `getent ahostsv4 vpn.example.net`. If the provider later moves the server, the
  tunnel stops instead of leaking; update the address. Keeping a hostname is a
  [security exception](../security-exceptions/#endpoints).

Install the private key as a root-only file, outside your repository and the Nix
store. Paste the `PrivateKey` value into the editor:

```bash
sudo install -d -m 0700 /var/lib/vpn-confinement/secrets
sudo install -m 0600 /dev/null /var/lib/vpn-confinement/secrets/vpn.key
sudoedit /var/lib/vpn-confinement/secrets/vpn.key
```

Write key paths as quoted absolute strings. A Nix path literal such as
`./vpn.key` would copy the key into the world-readable store, so evaluation
rejects it. If the file is
missing, `wireguard-wg0` fails and the confined services stay stopped.

## Select services

Declaring a namespace enables it and the module; set `enable = false` to keep a
declared namespace inactive. Set `vpn.enable = true` on each service or socket.
Confined services must run as a non-root user: use `DynamicUser = true` or a
dedicated `User`.

With several namespaces, give each one its own `wireguard.interface` (the default
is `wg0`) and set `vpn.namespace` on every confined unit. With exactly one
namespace, `vpn.namespace` defaults to it.

The `peer` shorthand writes `networking.wireguard.interfaces.<interface>`. For
several peers or other backend options, define that interface yourself; your
values merge with or override the shorthand.

Give helper units (bootstrap jobs, bridges) `vpn.enable = true` as well, rather
than setting `NetworkNamespacePath` by hand. A hand-attached unit misses the DNS
files, hardening, checks and restart binding, and evaluation warns about it.

## Publish ports to the host

```nix
services.vpnConfinement.namespaces.vpn.publishToHost.tcp = [ 8080 ];
```

This creates a veth [host link](../../architecture/#host-link). Processes on the
host can connect to the published ports at the namespace address; nothing else
can, including containers or VMs routed through the host. It creates no
localhost listener and no provider port forward.

The application must listen on the namespace address or `0.0.0.0`. Its
`127.0.0.1` is the namespace's own loopback, which the host cannot reach. The
addresses are exported read-only, and `vpn-confinement-doctor` prints them:

- `services.vpnConfinement.namespaces.<name>.derived.hostLink.nsAddressIPv4`
- `services.vpnConfinement.namespaces.<name>.derived.hostLink.hostAddressIPv4`

A reverse proxy on the host forwards to the namespace address:

```nix
{ config, ... }:
let
  link = config.services.vpnConfinement.namespaces.vpn.derived.hostLink;
in
{
  services.nginx.virtualHosts."app.example.org".locations."/".proxyPass =
    "http://${link.nsAddressIPv4}:8080";
}
```

The host link uses a stable `/30` derived from the namespace name. Set
`hostLink.subnetIPv4` only when external host policy needs a fixed subnet.

## Endpoint pinning and high assurance

Endpoint pinning is on by default and needs a literal IP endpoint on every peer.
See [Architecture](../../architecture/#endpoints-and-pinning).

`securityProfile = "highAssurance"` suits services with a known, narrow set of
destinations. It requires `egress.mode = "allowList"` with at least one
`egress.allowedCidrs` entry; `allowedTcpPorts` and `allowedUdpPorts` narrow it
further. See [Choosing profiles](../security-profile-decision-matrix/).

## Rarely needed

`wireguard.socketNamespace` creates the WireGuard UDP socket in another
namespace instead of the host. Endpoint pinning then applies there, and when it
is another managed namespace, WireGuard is ordered after and bound to that
namespace's unit. Leave it unset unless the encrypted traffic itself must leave
through another namespace.

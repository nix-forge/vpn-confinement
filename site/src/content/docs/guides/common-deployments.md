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
declared namespace inactive. The name `init` is reserved for the host namespace.
Set `vpn.enable = true` on each service or socket. Confined services must run as
a non-root user: use `DynamicUser = true` or a dedicated system `User`. Do not
reuse a login user, or a user that also runs an unconfined service; see [Root
and privileges](../security-exceptions/#root-and-privileges).

With several namespaces, give each one its own `wireguard.interface` (the default
is `wg0`) and set `vpn.namespace` on every confined unit. With exactly one
namespace, `vpn.namespace` defaults to it.

The `peer` shorthand writes `networking.wireguard.interfaces.<interface>`. Other
backend options set there merge with it. For several peers, leave out the
shorthand and set the interface's `privateKeyFile`, `ips` and `peers` yourself;
evaluation rejects a mix of both.

Give helper units (bootstrap jobs, bridges) `vpn.enable = true` as well, rather
than setting `NetworkNamespacePath` by hand. A hand-attached unit misses the DNS
files, hardening, checks and restart binding, and evaluation warns about it.

## Publish ports to the host

```nix
services.vpnConfinement.namespaces.vpn.publishToHost.tcp = [ 8080 ];
```

`publishToHost.udp` does the same for UDP. The two lists are independent, so
publish a port in both when its protocol uses both, as DNS does.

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

### Confined DNS server

A DNS forwarder on the host, such as Blocky, can use a resolver in the
namespace, such as Unbound, so that the host's lookups also leave through the
tunnel. Plain DNS needs port 53 over both protocols; with only TCP published,
forwarders that try UDP first time out.

```nix
{ config, lib, ... }:
let
  link = config.services.vpnConfinement.namespaces.vpn.derived.hostLink;
in
{
  services.vpnConfinement.namespaces.vpn = {
    dns.servers = [ "10.64.0.1" ];
    publishToHost = {
      tcp = [ 53 ];
      udp = [ 53 ];
    };
  };

  systemd.services.unbound = {
    vpn.enable = true;
    # The NixOS unit reloads with a signal sent as root.
    vpn.allowPrivilegedCommands = true;
    # It also grants CAP_NET_RAW, which only ip-transparent needs.
    serviceConfig = {
      AmbientCapabilities = lib.mkForce [ "CAP_NET_BIND_SERVICE" ];
      CapabilityBoundingSet = lib.mkForce [ "CAP_NET_BIND_SERVICE" ];
    };
  };
  services.unbound = {
    enable = true;
    resolveLocalQueries = false; # the host asks Blocky, not Unbound
    settings = {
      server = {
        interface = [ link.nsAddressIPv4 ];
        access-control = [ "${link.hostAddressIPv4}/32 allow" ];
      };
      forward-zone = [
        {
          name = ".";
          forward-addr = "10.64.0.1"; # the same resolver as dns.servers
        }
      ];
    };
  };

  services.blocky = {
    enable = true;
    settings.upstreams.groups.default = [ link.nsAddressIPv4 ];
  };
  networking.nameservers = [ "127.0.0.1" ];
}
```

The default `dns.mode = "strict"` lets Unbound reach only `dns.servers`, so it
must forward there. To let it query authoritative servers itself, set
[`dns.mode = "compat"`](../security-exceptions/#dns), which gives that access to
every service in the namespace: keep the resolver in a namespace of its own.
Use a literal IP for the WireGuard endpoint. A hostname could not be resolved
before the tunnel that carries the host's DNS is up.

### Host link subnet

The host link uses a stable `/30` derived from the namespace name. Set
`hostLink.subnetIPv4` only when external host policy needs a fixed subnet.

## Reach a host service

A confined service cannot open connections to the host, the LAN or another
namespace. To let it reach a TCP service that listens on the host's loopback,
list the port in `connectToHost.tcp`; the service then connects to
`127.0.0.1:<port>` inside the namespace. For example, an indexer manager in the
namespace that pushes indexers to a host media manager:

```nix
services.vpnConfinement.namespaces.vpn = {
  publishToHost.tcp = [ 9696 ]; # the host reaches Prowlarr
  connectToHost.tcp = [ 8989 ]; # Prowlarr reaches Sonarr on the host
};
systemd.services.prowlarr.vpn.enable = true;
```

In Prowlarr, add Sonarr at `http://127.0.0.1:8989`; in Sonarr, use Prowlarr at
`http://<nsAddressIPv4>:9696`. The host application sees these connections come
from `127.0.0.1`. Anything it grants to local clients, such as skipping login
for local addresses, it grants to the confined service: keep authentication on
and use API keys. A `connectToHost` port cannot also be a `publishToHost` or
`ingress.fromTunnel` TCP port of the same namespace.

A host service on a Unix socket under `/run`, such as PostgreSQL, needs no
port: list its directory in
[`vpn.hostRuntimePaths`](../security-exceptions/#host-runtime-paths), for
example `systemd.services.myapp.vpn.hostRuntimePaths = [ "/run/postgresql" ];`.
Confined services otherwise see an empty `/run`.

## High assurance

`securityProfile = "highAssurance"` suits services with a known, narrow set of
destinations: it sets `egress.mode = "allowList"` and requires at least one
`egress.allowedCidrs` entry. See
[Choosing profiles](../security-profile-decision-matrix/).

## Rarely needed

`wireguard.socketNamespace` creates the WireGuard UDP socket in another
namespace instead of the host. Endpoint pinning then applies there, and when it
is another managed namespace, WireGuard is ordered after and bound to that
namespace's unit. Leave it unset unless the encrypted traffic itself must leave
through another namespace.

`vpn.restrictBind = true` on a service lets it listen only on the namespace's
`publishToHost` and `ingress.fromTunnel` ports.

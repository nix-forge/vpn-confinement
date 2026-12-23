---
title: DNS resolver
description: Send the host's own DNS lookups through the VPN with Unbound and Blocky.
---

Blocky runs on the host and answers its lookups. It forwards them to Unbound in
the VPN namespace, so they leave through the tunnel. DNS uses port 53 over both
protocols, so publish both. With only TCP, a forwarder that tries UDP first
gets no answer.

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
    # Also set the tunnel, with an IP address as its endpoint.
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

## Good to know

- **Use an IP address as the WireGuard endpoint.** The host could not look up a
  name before the tunnel that carries its DNS is up.
- **Unbound must forward to `dns.servers`.** The default `dns.mode = "strict"`
  blocks every other DNS server. To let it query authoritative servers itself,
  set [`dns.mode = "compat"`](../reference/security-exceptions.md#dns). That
  gives every service in the namespace the same access, so keep the resolver in
  a namespace of its own.
- **If the tunnel stops, the host cannot look up names** until it is back.

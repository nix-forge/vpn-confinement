---
title: Use several tunnels
description: Separate services by provider, location or trust.
---

Services in one namespace share a tunnel and can talk to each other. Use a
second namespace for another provider or location, or for applications that
should not reach each other.

Give each namespace its own WireGuard interface name, and tell every service
which one to use:

```nix
services.vpnConfinement.namespaces = {
  downloads = {
    dns.servers = [ "10.64.0.1" ];
    wireguard = {
      interface = "wg-downloads";
      privateKeyFile = "/var/lib/vpn-confinement/secrets/downloads.key";
      addresses = [ "10.64.0.2/32" ];
      peer = {
        publicKey = "<first provider public key>";
        endpoint = "192.0.2.1:51820";
      };
    };
  };
  scraping = {
    dns.servers = [ "10.2.0.1" ];
    wireguard = {
      interface = "wg-scraping";
      privateKeyFile = "/var/lib/vpn-confinement/secrets/scraping.key";
      addresses = [ "10.2.0.2/32" ];
      peer = {
        publicKey = "<second provider public key>";
        endpoint = "198.51.100.1:51820";
      };
    };
  };
};

systemd.services.qbittorrent.vpn = {
  enable = true;
  namespace = "downloads";
};
systemd.services.my-scraper.vpn = {
  enable = true;
  namespace = "scraping";
};
```

With a single namespace you can leave `vpn.namespace` out. With several, set it
on every unit, or choose a default with `services.vpnConfinement.defaultNamespace`.

## Several peers on one tunnel

`wireguard.peer` covers one peer. For more, leave it out and define the
interface with the regular NixOS options:

```nix
services.vpnConfinement.namespaces.vpn = {
  dns.servers = [ "10.64.0.1" ];
  wireguard.interface = "wg0";
};

networking.wireguard.interfaces.wg0 = {
  privateKeyFile = "/var/lib/vpn-confinement/secrets/vpn.key";
  ips = [ "10.64.0.2/32" ];
  peers = [
    {
      publicKey = "<exit server public key>";
      endpoint = "192.0.2.1:51820";
      allowedIPs = [ "0.0.0.0/0" ];
    }
    {
      publicKey = "<private network public key>";
      endpoint = "192.0.2.2:51820";
      allowedIPs = [ "10.20.0.0/16" ];
    }
  ];
};
```

Evaluation rejects a mix of both styles on one interface.

## Tunnel inside a tunnel

`wireguard.socketNamespace` sends one namespace's encrypted traffic through
another namespace instead of the host. Leave it unset unless you need that.

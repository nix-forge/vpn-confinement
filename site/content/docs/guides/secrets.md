---
title: Manage keys
description: Provide the provider's file or the WireGuard key with a plain file, sops-nix or agenix.
---

`wireguard.configFile`, `privateKeyFile` and `presharedKeyFile` take a path to a
file that exists at run time. The file should be owned by root with mode `0600`
or `0400`.

Never put a key in a Nix expression. Everything in the Nix store is readable by
every user on the machine, so the module rejects inline keys and Nix path
literals.

The examples below use `configFile`. The other two options work the same way,
with a file that contains only the key.

## Plain file

```bash
sudo install -d -m 0700 /var/lib/vpn-confinement
sudo install -m 0600 /dev/null /var/lib/vpn-confinement/vpn.conf
sudoedit /var/lib/vpn-confinement/vpn.conf
```

If `/var/lib` does not survive reboots, use a directory on persistent storage.

## sops-nix

```nix
{ config, ... }:
{
  sops.secrets."vpn/config" = { };

  services.vpnConfinement.namespaces.vpn.wireguard.configFile =
    config.sops.secrets."vpn/config".path;
}
```

## agenix

```nix
{ config, ... }:
{
  age.secrets.vpn-config.file = ./secrets/vpn-config.age;

  services.vpnConfinement.namespaces.vpn.wireguard.configFile =
    config.age.secrets.vpn-config.path;
}
```

Both tools create files that only root can read by default, which is what the
module expects. The confined service never needs access to the file.

## Replace a file

Update the file, then restart the tunnel and your service:

```bash
sudo systemctl restart wireguard-wg0
sudo vpn-confinement-doctor
```

If the file is missing, WireGuard does not start and the confined services stay
stopped. The doctor reports missing files and unsafe permissions without
reading the key.

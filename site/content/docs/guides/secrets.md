---
title: Manage keys
description: Provide the WireGuard key with a plain file, sops-nix or agenix.
---

`privateKeyFile` and `presharedKeyFile` take a path to a file that exists at run
time. The file should be owned by root with mode `0600` or `0400`.

Never put a key in a Nix expression. Everything in the Nix store is readable by
every user on the machine, so the module rejects inline keys and Nix path
literals.

## Plain file

```bash
sudo install -d -m 0700 /var/lib/vpn-confinement/secrets
sudo install -m 0600 /dev/null /var/lib/vpn-confinement/secrets/vpn.key
sudoedit /var/lib/vpn-confinement/secrets/vpn.key
```

If `/var/lib` does not survive reboots, use a directory on persistent storage.

## sops-nix

```nix
{ config, ... }:
{
  sops.secrets."vpn/private-key" = { };

  services.vpnConfinement.namespaces.vpn.wireguard.privateKeyFile =
    config.sops.secrets."vpn/private-key".path;
}
```

## agenix

```nix
{ config, ... }:
{
  age.secrets.vpn-key.file = ./secrets/vpn-key.age;

  services.vpnConfinement.namespaces.vpn.wireguard.privateKeyFile =
    config.age.secrets.vpn-key.path;
}
```

Both tools create files that only root can read by default, which is what the
module expects. WireGuard reads the key on the host, so the confined service
never needs access to it.

## Replace a key

Update the file, then restart the tunnel and your service:

```bash
sudo systemctl restart wireguard-wg0
sudo vpn-confinement-doctor
```

If the file is missing, WireGuard does not start and the confined services stay
stopped. The doctor reports missing files and unsafe permissions without
reading the key.

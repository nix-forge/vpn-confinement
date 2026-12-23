---
title: Troubleshooting
description: Find the cause of a problem and fix it.
---

Start with the doctor. It reports the root cause and prints a `fix:` command:

```bash
sudo vpn-confinement-doctor
```

If a unit failed to start, read its log. Use your namespace and interface names:

```bash
journalctl -b -u vpn-confinement-netns@vpn -u wireguard-wg0
```

> Do not move a service to the host network to get it working. That is the leak
> this module prevents.

## Tunnel

### The tunnel fails to start

`wireguard-wg0` failed and the confined services are stopped. The key file is
missing, unreadable or not a WireGuard key. Install it as in the
[quick start](../quick-start.mdx#store-the-private-key), then restart
`wireguard-wg0`.

### The service runs but has no connection

The tunnel is up locally but the server does not answer, so traffic is held
back. Check the handshake age in the doctor's output. If there is no handshake,
compare the endpoint, public key and key file with your provider's file. The
provider may have moved the server to a new address.

### Names do not resolve

`dns.servers` is not your provider's resolver, or it is not reachable through
the tunnel. Copy the `DNS` line from the provider's file.

### The doctor reports a missing pinning or forward table

A host firewall reload with `networking.nftables.flushRuleset` removed it. The
tunnel still works, but its outer traffic is no longer limited to the VPN
server. Set `flushRuleset = false`, then run the doctor's fix, which reloads
only that table.

## Web UI and host access

### The host cannot open the web UI

Either the port is not in `publishToHost.tcp`, or the application listens on
`127.0.0.1`. It must listen on the namespace address or `0.0.0.0`. See
[Open a web UI](../guides/web-ui.md).

### The LAN, a container or a VM cannot open the web UI

This is intended. Only programs on the host can use the published port. Run a
[reverse proxy](../guides/web-ui.md#add-a-reverse-proxy) on the host.

### The service cannot reach a host service

This is intended too. Add the port to
[`connectToHost.tcp`](../guides/host-services.md).

### A file or socket under /run is missing

Confined services get an almost empty `/run`, so that host daemons cannot make
connections for them. If the daemon makes no outbound connections, add the path
to [`vpn.hostRuntimePaths`](../reference/security-exceptions.md#host-runtime-paths).
Otherwise, move that work to a separate unit that is not confined.

## Evaluation errors

### The endpoint is rejected

`endpoint` is a host name. Use its address, from
`getent ahostsv4 vpn.example.net`.

### `networking.wireguard.useNetworkd` must be false

The networkd backend cannot move WireGuard interfaces into a namespace. Set it
to `false`. The rest of your network can stay on systemd-networkd.

### `connectToHost.tcp` rejects port 53 or 853

A resolver on the host would look up names outside the tunnel. Use your
provider's resolver in `dns.servers`.

### The service user is rejected or causes a warning

The service runs as root, a login user, a numeric `User`, a member of a
privileged group, or an account that an unconfined unit also uses. `PAMName`
has the same effect. Set `DynamicUser = true` or a dedicated system user. See
[Root and privileges](../reference/security-exceptions.md#root-and-privileges).

### `ProtectProc` is flagged

`PrivatePIDs` is off and the service could see other processes. Set
`ProtectProc = "invisible"`, or leave `PrivatePIDs` on.

### Privileged command prefixes cause a warning

A command starts with `+` or `!`, so it runs with extra privileges outside the
sandbox. NixOS modules use this for setup. Review the commands, then set
`vpn.allowPrivilegedCommands = true`.

### Something is mounted at /run

The NixOS module for the service binds the host's `/run`, which would undo the
private one. Override its `BindPaths`, as the
[Transmission recipe](../recipes/transmission.mdx) does.

## Stopping a service takes 90 seconds

With `PrivatePIDs`, the program is PID 1 and ignores `SIGTERM` unless it handles
it. Shell scripts and `python -m http.server` are typical examples. Run it under
`tini`:

```nix
serviceConfig.ExecStart = "${pkgs.tini}/bin/tini -- ${pkgs.my-package}/bin/my-program";
```

You can also set `PrivatePIDs = false` if no other unit uses the same account.

## Still stuck?

[Open an issue](https://github.com/nix-forge/vpn-confinement/issues/new/choose)
with your namespace configuration, the doctor's output and the failing log
lines. Remove keys, addresses and account names first. Report security problems
[privately](../project/security.md).

After an update, [Upgrading](./upgrading.md) lists changed defaults.

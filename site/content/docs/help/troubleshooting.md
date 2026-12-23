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

The tunnel and the confined services are stopped. The provider's file
or the key file is missing, unreadable or has a mistake in it. For a provider
file, the log names the line:

```bash
journalctl -b -u vpn-confinement-config-file@vpn
```

Correct the file as in the
[quick start](../quick-start.mdx#save-the-providers-file). Then run the doctor's
`fix:` command, which starts the tunnel and the services.

### The service runs but has no connection

The tunnel is up locally but the server does not answer, so traffic is held
back. Check the handshake age in the doctor's output. If there is no handshake,
compare the endpoint, public key and key file with your provider's file. The
provider may have moved the server to a new address. If the endpoint is a host
name, the doctor reports whether the host could look it up.

### Names do not resolve

The resolver is not your provider's, or it is not reachable through the tunnel.
With Nix options, copy the `DNS` line from the provider's file into
`dns.servers`. With a provider file, remove `dns.servers`, which replaces that
line.

### The doctor reports a missing pinning or host-link table

A host firewall reload with `networking.nftables.flushRuleset` removed it. The
tunnel still works, but its encrypted traffic is no longer limited to the VPN
server. Without the host-link table, containers and other
machines may reach the `publishToHost` ports through the host.
Set `flushRuleset = false`, then run the doctor's fix, which reloads
only that table.

### The provider forwards no port

Check that your plan includes port forwarding, that it was on when you created the
WireGuard file, and that the server supports it. If your provider is not Proton
VPN, set `portForwarding.gateway` to its address. Then read the log:

```bash
journalctl -b -u vpn-confinement-port-forwarding@vpn
```

## Web UI and host access

### The host cannot open the web UI

The port is not published. Add it to
[`publishToLocalhost.tcp`](../guides/web-ui.md#on-the-host). If you use
`publishToHost.tcp`, open the namespace's address instead of `localhost`, and
make the application listen on that address or `0.0.0.0`.

### The LAN cannot open the web UI

Add the port to [`publishToLan.tcp`](../guides/web-ui.md#on-your-lan). If it is
there, the client's address is not in `publishToLan.allowedCidrs`, which holds
the private address ranges by default.

### The web UI rejects every host name or client

Some applications check the client's address or the `Host` header. Clients of
`publishToLocalhost` and `publishToLan` arrive from `127.0.0.1`: allow that
address, and add the name you type in the browser to the application's list of
allowed hosts.

### A DNS forwarder on the host times out

Port 53 is published for TCP only, and most forwarders try UDP first. List it in
`publishToHost.udp` as well, as in the
[DNS resolver recipe](../recipes/dns-resolver.md).

### The service cannot reach a host service

This is intended. Add the port to
[`connectToHost.tcp`](../guides/host-services.md). For another machine on your
LAN, use `connectToLan.tcp`.

### A file or socket under /run is missing

Confined services get an almost empty `/run`, so that host daemons cannot make
connections for them. If the daemon makes no outbound connections, add the path
to [`vpn.hostRuntimePaths`](../reference/security-exceptions.md#host-runtime-paths).
Otherwise, move that work to a separate unit that is not confined.

## Evaluation errors

### The endpoint is rejected

`endpoint` is a host name. Use its address, from
`getent ahostsv4 vpn.example.net`, or use `wireguard.configFile`, which accepts
host names.

### `networking.wireguard.useNetworkd` must be false

The networkd backend cannot move WireGuard interfaces into a namespace. Set it
to `false`. The rest of your network can stay on systemd-networkd.

### `connectToHost.tcp` or `connectToLan.tcp` rejects port 53 or 853

A resolver on the host or the LAN would look up names outside the tunnel. Use your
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

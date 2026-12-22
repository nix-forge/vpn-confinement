---
title: Troubleshooting
description: Common symptoms, their causes and fixes
---

Start with `sudo vpn-confinement-doctor`; it reports the root cause and prints
a `fix:` line that you can run as printed. See [Diagnostics](../diagnostics/) for its output.
Read the startup failure in the journal:

```bash
journalctl -b -u vpn-confinement-netns@vpn -u wireguard-wg0
```

Never move a service to host networking as a fix: that is the leak the module
prevents.

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `wireguard-wg0` failed, confined services stopped | Key file missing, unreadable or not a WireGuard key | Install it as in [Set up a namespace](../common-deployments/#translate-the-provider-configuration), then restart `wireguard-wg0` |
| Evaluation rejects the endpoint | `Endpoint` is a hostname | Use its IP address (`getent ahostsv4 <host>`) |
| No handshake, traffic stalls | Wrong endpoint, public key or key file; the provider moved the server | Compare with the provider file; update the endpoint address |
| Doctor reports the pinning or host forward table missing | A host firewall reload with `networking.nftables.flushRuleset` removed it (evaluation warns); the tunnel keeps working unpinned | Set `flushRuleset = false`, then run the doctor's `nft -f` fix; it reloads only that table and restarts nothing |
| Names do not resolve | `dns.servers` is not the provider's resolver, or it is unreachable through the tunnel | Copy the `DNS` line from the provider file |
| Web UI unreachable from the host | The app listens on `127.0.0.1`, or the port is not in `publishToHost.tcp` | Listen on the namespace address or `0.0.0.0`; publish the port |
| Web UI unreachable from the LAN, a container or a VM | By design: only host processes can use the host link | Run a reverse proxy on the host |
| Confined app cannot reach a host service | By design: the confined side cannot open connections to the host | Add the port to [`connectToHost.tcp`](../common-deployments/#reach-a-host-service) |
| Service fails to open a host socket or file under `/run` | Host IPC is blocked to keep the service from acting outside the namespace | Move that work into a separate, unconfined unit |
| Evaluation rejects the service user | Root, a login user, a user shared with an unconfined unit, or a privileged group | Set `DynamicUser = true` or a dedicated system `User` |
| Evaluation warns about `+` or `!` command prefixes | The upstream module runs privileged setup commands | Review them, then set `vpn.allowPrivilegedCommands = true` |

A service that is active but cannot reach anything usually means the tunnel is
down at the provider: the module keeps traffic blocked rather than letting it
fall back. Check the handshake age in the doctor output.

After an upgrade, read [Upgrading](../upgrading/) for changed defaults.

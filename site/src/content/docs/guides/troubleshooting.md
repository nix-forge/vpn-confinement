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
| Evaluation asks for `networking.wireguard.useNetworkd = false` | The networkd WireGuard backend cannot move interfaces into a namespace | Set it to `false`; host networking can stay on systemd-networkd |
| No handshake, traffic stalls | Wrong endpoint, public key or key file; the provider moved the server | Compare with the provider file; update the endpoint address |
| Doctor reports the pinning or host forward table missing | A host firewall reload with `networking.nftables.flushRuleset` removed it (evaluation warns); the tunnel keeps working unpinned | Set `flushRuleset = false`, then run the doctor's `nft -f` fix; it reloads only that table and restarts nothing |
| Names do not resolve | `dns.servers` is not the provider's resolver, or it is unreachable through the tunnel | Copy the `DNS` line from the provider file |
| Web UI unreachable from the host | The app listens on `127.0.0.1`, or the port is not in `publishToHost.tcp` | Listen on the namespace address or `0.0.0.0`; publish the port |
| Host DNS forwarder times out on a confined resolver | Port 53 is published for TCP only; most forwarders try UDP first | List 53 in [`publishToHost.udp`](../common-deployments/#confined-dns-server) as well |
| Web UI unreachable from the LAN, a container or a VM | By design: only host processes can use the host link | Run a reverse proxy on the host |
| Confined app cannot reach a host service | By design: the confined side cannot open connections to the host | Add the port to [`connectToHost.tcp`](../common-deployments/#reach-a-host-service) |
| Evaluation rejects `connectToHost.tcp` port 53 or 853 | A host resolver reached there resolves names outside the tunnel | Use the provider's resolver in `dns.servers` |
| Service fails to open a host socket or file under `/run` | Confined services get an empty `/run`, so host daemons cannot act for them outside the namespace; evaluation warns about paths it can see in the unit | Add the path to [`vpn.hostRuntimePaths`](../security-exceptions/#host-runtime-paths) if its daemon makes no outbound connections; otherwise move that work into a separate, unconfined unit |
| Evaluation rejects or warns about the service user | Root, a login user, a numeric `User`, `PAMName`, a privileged group, or an account shared with units outside the namespace while `PrivatePIDs` is off; `balanced` warns where `highAssurance` and `enforced` reject | Set `DynamicUser = true` or a named system `User`; remove `PAMName` |
| Evaluation flags `ProtectProc` | `PrivatePIDs` is off and `ProtectProc` is not `invisible`, `ptraceable` or `noaccess`, so the host's `/proc` shows other processes | Set `ProtectProc = "invisible"`, or leave `PrivatePIDs` on |
| Stopping a service takes 90 seconds | With `PrivatePIDs` the main process is PID 1, which ignores `SIGTERM` without a handler (shell scripts, `python -m http.server`, some daemons); systemd waits for `TimeoutStopSec` | Run the program under a handler, for example `ExecStart = "${pkgs.tini}/bin/tini -- <command>"`, or set `PrivatePIDs = false` if no other unit shares the account |
| Evaluation warns about `+` or `!` command prefixes | The upstream module runs privileged setup commands | Review them, then set `vpn.allowPrivilegedCommands = true` |

A service that is active but cannot reach anything usually means the tunnel is
down at the provider: the module keeps traffic blocked rather than letting it
fall back. Check the handshake age in the doctor output.

After an upgrade, read [Upgrading](../upgrading/) for changed defaults.

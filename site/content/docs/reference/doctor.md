---
title: vpn-confinement-doctor
description: Check a running deployment without exposing keys or sending traffic.
---

Enabling the module installs `vpn-confinement-doctor`:

```bash
sudo vpn-confinement-doctor          # every namespace
sudo vpn-confinement-doctor vpn      # one namespace
sudo vpn-confinement-doctor vpn --json
```

It prints one verdict per namespace, then each problem with a `fix:` line that
you can paste into a root shell as printed. A `note:` line before it, if any,
says what the command affects:

```text
vpn: 1 problem, 1 critical
  wg0; balanced profile; DNS strict; IPv6 disable
  host link: namespace 169.254.51.190, host 169.254.51.189
  published to host: TCP 8080
  critical: namespace firewall differs from the configuration: traffic may not be filtered
    note: This replaces only this table.
    fix: ip netns exec vpn /nix/store/…/nft -f /nix/store/…-namespace.nft
  exception: my-app: vpn.allowPrivilegedCommands
  service my-app: active, in namespace
  handshakes: 42 s ago
```

A `critical` problem means that traffic may bypass the tunnel or its filters, or
that a key is exposed. Other problems mean something is stopped, which fails closed.
Exit status `0` means no problems, `1` problems found, and `2` invalid arguments
or no root access. `exception:` lines list the
[security exceptions](./security-exceptions.md) that are set, including each
`connectToHost.tcp` and `connectToLan.tcp` port, which reaches a service outside
the tunnel and egress policy; they do not change the exit status. `--help` lists the JSON fields.

## What it checks

The checks run in root-cause order and stop at the first cause that explains
the rest, so one failure gives one problem:

1. units changing state: rerun in a few seconds;
2. the provider's file or the WireGuard key files: present, owned by root and
   not readable by others. They are checked with `stat` and never opened;
3. the namespace, provider-file, WireGuard and pinning units are active. A stopped tunnel is
   one problem whose fix starts it and the confined services;
4. `/run/netns/<name>` exists. If it was deleted outside systemd, running
   services keep the old namespace, and the fix rebuilds it;
5. the namespace firewall, the endpoint-pinning table and the host-link
   table each match the configured ruleset, loaded for comparison
   into a throwaway network namespace. The fix reloads only that table and
   restarts nothing;
6. only expected interfaces exist, with the expected kind, IPv6 is disabled on
   each when `ipv6.mode = "disable"`, no default route avoids WireGuard, and the
   installed peers match the Nix options. Peers from a provider file are not
   compared, because the doctor does not open it;
7. each confined service is running unless nothing wants it, its process is in
   the namespace and sees the namespace `resolv.conf` (compared by inode,
   without reading either file). The same applies to containers;
8. activation sockets and those of `connectToHost` and `connectToLan` listen in the namespace and
   are not failed or stopped, and the host sockets of `publishToLocalhost` and
   `publishToLan` are active;
9. endpoints that are host names have been resolved, and the unit that keeps
   them up to date is not failing;
10. with `portForwarding`, the firewall has exactly one forwarded port.

The command never reads private or preshared keys, sends no network traffic,
changes no rule and restarts no unit. Its output contains local network
configuration and service names; review it before sharing it.

## Interpret results

An old handshake is not a failure: WireGuard is quiet when idle. The doctor
does not probe reachability. Test a destination you control from the
application itself; a root `ip netns exec` probe does not reproduce the
application's user, resolver mounts, sandbox or sockets.

For symptoms that the doctor does not catch, see
[Troubleshooting](../help/troubleshooting.md).

These checks are not a security certification. A matching firewall shows that
the installed rules are the generated ones, not that the generated policy is
correct, and nothing here protects against a compromised host administrator.

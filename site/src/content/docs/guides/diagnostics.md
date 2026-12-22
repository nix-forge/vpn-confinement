---
title: Diagnose a confined service
description: Inspect effective VPN confinement without exposing keys or sending external probes
---

Enabling the module installs `vpn-confinement-doctor`:

```bash
sudo vpn-confinement-doctor          # every namespace
sudo vpn-confinement-doctor vpn      # one namespace
sudo vpn-confinement-doctor vpn --json
```

It prints one verdict per namespace, then each problem with a `fix:` line:

```text
vpn: 1 problem
  wg0; balanced profile; service policy enforced; DNS strict; IPv6 disable
  host link: namespace 169.254.18.2, host 169.254.18.1; published TCP 8080
  problem: installed firewall differs from the applied configuration or its snapshot is missing
    fix: systemctl restart vpn-confinement-netns@vpn (this also restarts its services)
  warning: my-app: privileged command exception enabled
  service my-app: active, in namespace
  handshakes: 42 s ago
```

Exit status `0` means no problems, `1` problems found, and `2` invalid arguments
or no root access. Warnings, such as an intentional exception, do not change the
exit status. `--help` lists the JSON fields.

## What it checks

- the namespace, WireGuard and pinning units are active and the namespace exists;
- the namespace firewall matches the snapshot recorded when it was loaded,
  ignoring handles and counters but not rule order, sets, hooks or verdicts. The
  snapshot name includes the policy digest, so an old snapshot cannot match a new
  configuration. The endpoint-pinning table gets the same comparison;
- the host-link forward-drop table exists in the host namespace;
- only expected interfaces exist, with the expected kind and MTU, and IPv6 is
  disabled on each when `ipv6.mode = "disable"`;
- routes use the WireGuard interface, and installed peers, allowed IPs and the
  pinning fwmark match the configuration;
- each running service process is in the namespace and, where the module binds
  a resolver file, sees the configured DNS servers;
- activation sockets are in the namespace, and capability and address-family
  settings plus named exceptions are reported as warnings.

The command never reads private or preshared keys, sends no network traffic,
changes no rule and restarts no unit. Its output contains local network
configuration and service names; review it before sharing it.

## Interpret results

An old handshake is not a failure: WireGuard is quiet when idle. The JSON report
says `"reachability": "not probed"` because no application connection was
attempted. Test a destination you control from the application itself; a root
`ip netns exec` probe does not reproduce the application's user, resolver mounts,
sandbox or sockets.

| Report | Likely cause | Next step |
| --- | --- | --- |
| Unit not active, namespace missing | Namespace or WireGuard unit failed | `journalctl -b -u vpn-confinement-netns@<name> -u wireguard-<interface>` |
| Firewall or host forward-drop table differs or is missing | Rules changed or flushed outside the module | Restart the namespace unit; this rebuilds it and restarts its services |
| Peers or routes missing | WireGuard or a peer unit failed | `systemctl restart wireguard-<interface>` |
| Process in wrong namespace | Unit started outside the module's wiring | Check `vpn.enable` and `NetworkNamespacePath` on the unit |

For symptoms that the doctor does not catch, see
[Troubleshooting](../troubleshooting/).

These checks are not a security certification. A matching snapshot shows that
the installed rules are the ones loaded at start, not that the generated policy
is correct, and nothing here protects against a compromised host administrator.
Resolver inspection uses Linux `openat2` (5.6 or newer) to stay inside the
application's root and reads the file as root.

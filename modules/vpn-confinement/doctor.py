"""Check VPN confinement namespaces on this host. Read-only and local."""

import argparse
import ctypes
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

MANIFEST = "@manifest@"
IP, NFT, WG, SYSTEMCTL, CAT = "@ip@", "@nft@", "@wg@", "@systemctl@", "@cat@"
PROPERTIES = tuple(
    "ActiveState SubState MainPID NetworkNamespacePath User DynamicUser"
    " CapabilityBoundingSet AmbientCapabilities NoNewPrivileges"
    " RestrictNetworkInterfaces RestrictAddressFamilies TriggeredBy Sockets".split()
)
# The kernel creates these down fallback devices in every new namespace while
# the matching tunnel module is loaded. They carry no traffic unless brought up.
FALLBACK_TUNNELS = frozenset("tunl0 gre0 gretap0 erspan0 ip_vti0 ip6_vti0 sit0 ip6tnl0 ip6gre0".split())
EPILOG = """\
Every check is local and read-only. The command sends no network traffic, never
reads private or preshared keys (it uses only `wg show` fields without secrets),
never prints command error output, and changes no firewall rule or unit. It
does not probe reachability, and an idle WireGuard handshake is not a failure.
Passing checks do not prove the absence of every alternate host communication
path; review host sockets and privileged helpers separately.

Exit status: 0 no problems, 1 problems found, 2 invalid arguments or not root.

--json prints one object per namespace:
  namespace, configured (build-time manifest), verdict ("ok" or "problems"),
  problems [{code, message, hint}], issues (problem messages), warnings,
  namespaceExists, units {unit: ActiveState}, defaultDropChainsPresent,
  policyMatchesConfiguration, interfaces {name: {kind, mtu, up}},
  ipv6Disabled (null unless ipv6 mode is disable), routesIPv4, routesIPv6,
  installedPeerCount, handshakeAgesSeconds, wireguardFwMark,
  hostForwardGuardPresent (null without a host link or namespace),
  endpointPinningTablePresent, endpointPolicyMatchesConfiguration,
  services {name: {unit, processAttached, resolvers}}, sockets, reachability.
"""


def command(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    # Errors can contain paths or arbitrary provider output. Do not print them.
    return result.stdout.strip() if result.returncode == 0 else None


def json_command(args):
    output = command(args)
    try:
        return json.loads(output) if output is not None else None
    except ValueError:
        return None


def properties(unit):
    value = command([SYSTEMCTL, "show", unit, "--no-pager", "--property=" + ",".join(PROPERTIES)])
    return {
        k: v
        for line in (value or "").splitlines()
        if "=" in line
        for k, v in [line.split("=", 1)]
        if k in PROPERTIES
    }


def read_fd(fd, limit):
    """Read a borrowed descriptor; its opener remains responsible for closing it."""
    try:
        with os.fdopen(fd, "r", closefd=False) as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None
            value = stream.read(limit + 1)
            return value if len(value) <= limit else None
    except (OSError, UnicodeError):
        return None


def read_text(path, limit=65536):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            return read_fd(fd, limit)
        finally:
            os.close(fd)
    except OSError:
        return None


class OpenHow(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in ("flags", "mode", "resolve")]


def read_rooted(root, path, limit=65536):
    """Resolve absolute symlinks inside a process root, never back on the host."""
    # openat2 is syscall 437 on the supported x86_64 and aarch64 Linux ABIs.
    # Do not fall back to an ordinary open: that would use the caller's root
    # for absolute symlinks. Require Linux >= 5.6 and reject magic links.
    if sys.platform != "linux" or os.uname().machine not in ("x86_64", "aarch64") or "\0" in path:
        return None
    try:
        root_fd = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            how = OpenHow(os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC, 0, 0x10 | 0x02)
            libc = ctypes.CDLL(None, use_errno=True)
            libc.syscall.restype = ctypes.c_long
            # Concurrent renames can make the kernel decline a safe ".." walk.
            # Retry EAGAIN with the same containment flags, then fail closed.
            for _ in range(3):
                fd = libc.syscall(
                    ctypes.c_long(437),
                    ctypes.c_int(root_fd),
                    ctypes.c_char_p(os.fsencode(path)),
                    ctypes.byref(how),
                    ctypes.c_size_t(ctypes.sizeof(how)),
                )
                if fd >= 0 or ctypes.get_errno() != errno.EAGAIN:
                    break
        finally:
            os.close(root_fd)
        if fd < 0:
            return None
        try:
            return read_fd(fd, limit)
        finally:
            os.close(fd)
    except OSError:
        return None


def normalized_policy(table):
    """Ignore nft bookkeeping while retaining rule order and every expression."""
    if not isinstance(table, dict) or not isinstance(table.get("nftables"), list):
        return None

    def clean(value):
        if isinstance(value, dict):
            return {
                k: (None if k == "counter" else clean(v))
                for k, v in value.items()
                if k != "handle"
            }
        if isinstance(value, list):
            return [clean(v) for v in value]
        return value

    try:
        objects, rules = [], {}
        for item in table["nftables"]:
            if not isinstance(item, dict):
                return None
            if "metainfo" in item:
                continue
            item = clean(item)
            if "rule" in item:
                rule = item["rule"]
                if not isinstance(rule, dict) or not isinstance(rule.get("chain", ""), str):
                    return None
                rules.setdefault(rule.get("chain", ""), []).append(item)
            else:
                if "set" in item:
                    if not isinstance(item["set"], dict):
                        return None
                    if isinstance(item["set"].get("elem"), list):
                        item["set"]["elem"].sort(key=lambda x: json.dumps(x, sort_keys=True))
                objects.append(item)
        return {
            "objects": sorted(objects, key=lambda x: json.dumps(x, sort_keys=True)),
            "rules": rules,
        }
    except (RecursionError, TypeError, ValueError):
        # Malformed nft JSON is unavailable policy evidence, never a diagnosis.
        return None


def policy_matches(table, snapshot):
    text = read_text(snapshot, limit=2 * 1024 * 1024) if snapshot else None
    try:
        trusted = normalized_policy(json.loads(text)) if text is not None else None
    except (ValueError, TypeError):
        return False
    return trusted is not None and trusted == normalized_policy(table)


def same_mark(installed, configured):
    try:
        return int(str(installed), 0) == int(str(configured), 0)
    except ValueError:
        return False


def drops_forwarding(table, ifname):
    """Whether a forward-hook chain drops traffic entering and leaving ifname."""
    items = [e for e in (table or {}).get("nftables", []) if isinstance(e, dict)]
    hooked = any(isinstance(e.get("chain"), dict) and e["chain"].get("hook") == "forward" for e in items)
    rules = [e["rule"].get("expr") for e in items if isinstance(e.get("rule"), dict)]
    return hooked and all(
        [{"match": {"op": "==", "left": {"meta": {"key": k}}, "right": ifname}}, {"drop": None}] in rules
        for k in ("iifname", "oifname"))


def networks(values):
    return sorted(str(ipaddress.ip_network(v, strict=False)) for v in values if v != "(none)")


def inspect(name, expected):
    problems, warnings = [], list(expected.get("namespaceWarnings", []))
    iface = expected["interface"]
    netns_unit, wg_unit = f"vpn-confinement-netns@{name}", f"wireguard-{iface}"
    rebuild = f"systemctl restart {netns_unit} (this also restarts its services)"
    wg_restart = f"systemctl restart {wg_unit}"

    def problem(code, message, hint):
        if message not in (p["message"] for p in problems):
            problems.append({"code": code, "message": message, "hint": hint})

    ns_path = Path("/run/netns") / name
    exists = ns_path.exists()

    def inside(*args, parse=json_command):
        return parse([IP, "netns", "exec", name, *args]) if exists else None

    unit_names = [netns_unit, wg_unit]
    if expected["endpointPinning"]:
        unit_names.append(f"vpn-confinement-endpoint-pinning@{name}")
    units = {u: properties(u + ".service").get("ActiveState", "unknown") for u in unit_names}
    for unit, state in units.items():
        if state != "active":
            problem("unit", f"{unit}.service is {state}",
                    f"systemctl status {unit}; journalctl -b -u {unit}")
    if not exists:
        problem("namespace", "namespace missing", f"systemctl status {netns_unit}")

    table = inside(NFT, "--json", "--stateless", "list", "table", "inet", "vpnc")
    chains = {
        entry["chain"].get("name"): entry["chain"]
        for entry in (table or {}).get("nftables", [])
        if isinstance(entry, dict) and isinstance(entry.get("chain"), dict)
    }
    drop_chains = all(
        {k: chains.get(c, {}).get(k) for k in ("type", "hook", "policy")}
        == {"type": "filter", "hook": c, "policy": "drop"} for c in ("input", "output", "forward")
    )
    policy_match = policy_matches(table, expected.get("policySnapshot"))
    links = inside(IP, "-j", "-d", "link", "show")
    interfaces = {
        link["ifname"]: {
            "kind": (link.get("linkinfo") or {}).get("info_kind"),
            "mtu": link.get("mtu"),
            "up": "UP" in link.get("flags", []),
        }
        for link in links or []
        if isinstance(link, dict) and isinstance(link.get("ifname"), str)
    }
    kinds = {"lo": None, iface: expected.get("interfaceKind", "wireguard")}
    if expected.get("hostLinkInterface"):
        kinds[expected["hostLinkInterface"]] = "veth"
    routes = inside(IP, "-j", "route", "show", "table", "all")
    routes6 = inside(IP, "-6", "-j", "route", "show", "table", "all")
    handshakes = inside(WG, "show", iface, "latest-handshakes", parse=command)
    ages, peer_hashes, ipv6_disabled, fwmark = [], [], None, None
    if exists:
        if not drop_chains:
            problem("firewall", "cannot verify installed default-drop chains", rebuild)
        elif not policy_match:
            problem("firewall", "installed firewall differs from the applied "
                    "configuration or its snapshot is missing", rebuild)
        if links is None:
            problem("interfaces", "cannot list namespace interfaces", f"ip -n {name} -d link show")
        unexpected = sorted(
            n for n, i in interfaces.items()
            if n not in kinds and not (n in FALLBACK_TUNNELS and not i["up"])
        )
        if unexpected:
            problem("interfaces", "unexpected interfaces in namespace: "
                    + ", ".join(n if n.isprintable() else repr(n) for n in unexpected),
                    f"inspect with ip -n {name} -d link show; {rebuild}")
        for link, kind in kinds.items():
            found = interfaces.get(link, {}).get("kind", kind)
            if links is not None and link not in interfaces and link != iface:
                problem("interfaces", f"interface {link} is missing", rebuild)
            elif found != kind:
                problem("interfaces", f"interface {link} has kind {found or 'none'}, "
                        f"expected {kind or 'none'}", f"ip -n {name} -d link show {link}; {rebuild}")
        mtu = interfaces.get(iface, {}).get("mtu")
        if mtu is not None and expected.get("mtu") not in (None, mtu):
            problem("mtu", f"{iface} MTU is {mtu}, configured {expected['mtu']}", wg_restart)
        elif mtu is not None and mtu < 1280 and expected["ipv6"] == "tunnel":
            problem("mtu", f"{iface} MTU {mtu} is below the IPv6 minimum of 1280",
                    f"set networking.wireguard.interfaces.{iface}.mtu to 1280 or more")
        # A kernel booted with ipv6.disable=1 has no IPv6 sysctls in any namespace.
        if expected["ipv6"] == "disable" and os.path.isdir("/proc/sys/net/ipv6"):
            names = ["all", "default", *(n for n in kinds if n in interfaces)]
            values = inside(CAT, *(f"/proc/sys/net/ipv6/conf/{n}/disable_ipv6" for n in names),
                            parse=command)
            ipv6_disabled = (values or "").split() == ["1"] * len(names)
            if not ipv6_disabled:
                problem("ipv6", "IPv6 is not disabled on every namespace interface", rebuild)
        route_hint = f"{wg_restart}; check networking.wireguard.interfaces.{iface}.peers.*.allowedIPs"
        all_routes = (routes or []) + (routes6 or [])
        if routes is None or routes6 is None:
            problem("routes", "cannot inspect routes", f"ip -n {name} route show table all")
        if any(r.get("dst") == "default" and r.get("dev") != iface for r in all_routes):
            problem("routes", "default route does not use the configured WireGuard interface", route_hint)
        if not any(r.get("dev") == iface and r.get("type", "unicast") == "unicast" for r in all_routes):
            problem("routes", "no usable route through the configured WireGuard interface", route_hint)
        if handshakes is None:
            problem("wireguard", "WireGuard interface missing or unreadable", f"systemctl status {wg_unit}")
    for line in (handshakes or "").splitlines():
        columns = line.split()
        if len(columns) == 2 and columns[1].isdigit():
            peer_hashes.append(hashlib.sha256(columns[0].encode()).hexdigest())
            stamp = int(columns[1])
            ages.append(max(0, int(time.time()) - stamp) if stamp else None)
    if handshakes is not None:
        if not peer_hashes:
            problem("peers", "no WireGuard peers installed", wg_restart)
        if sorted(peer_hashes) != sorted(p["keyHash"] for p in expected["peers"]):
            problem("peers", "installed WireGuard peers do not match configuration", wg_restart)
        allowed = inside(WG, "show", iface, "allowed-ips", parse=command)
        try:
            installed = {
                hashlib.sha256(key.encode()).hexdigest(): networks(cidrs)
                for key, *cidrs in (line.split() for line in (allowed or "").splitlines())
            }
            configured = {p["keyHash"]: networks(p["allowedIPs"]) for p in expected["peers"]}
            if allowed is None or installed != configured:
                problem("peers", "installed WireGuard allowed IPs do not match configuration", wg_restart)
        except ValueError:
            problem("peers", "cannot verify WireGuard allowed IPs", wg_restart)
        if expected.get("fwMark") is not None:
            fwmark = inside(WG, "show", iface, "fwmark", parse=command)
            if not same_mark(fwmark, expected["fwMark"]):
                problem("fwmark", f"{iface} fwmark is {fwmark or 'unreadable'}, endpoint "
                        f"pinning expects {hex(int(str(expected['fwMark']), 0))}",
                        f"leave networking.wireguard.interfaces.{iface}.fwMark unset; {wg_restart}")
    host, forward_guard = expected.get("host") or {}, None
    if exists and host.get("forwardTable"):
        forward_guard = drops_forwarding(json_command(
            [NFT, "--json", "--stateless", "list", "table", "inet", host["forwardTable"]]), host["interface"])
        if not forward_guard:
            problem("hostlink", f"host forward-drop table {host['forwardTable']} is missing or "
                    f"does not drop forwarding on {host['interface']}", rebuild)
    pin_installed = pin_match = None
    if expected["endpointPinning"]:
        birthplace = expected["socketNamespace"]
        outer = [] if birthplace in (None, "init") else [IP, "netns", "exec", birthplace]
        pin_table = json_command(outer + [NFT, "--json", "--stateless", "list", "table", "inet",
                                          expected["endpointTable"]])
        pin_installed = pin_table is not None
        pin_match = policy_matches(pin_table, expected.get("endpointSnapshot"))
        pin_hint = f"systemctl restart vpn-confinement-endpoint-pinning@{name}"
        if not pin_installed:
            problem("pinning", "endpoint-pinning table missing or unreadable", pin_hint)
        elif not pin_match:
            problem("pinning", "endpoint-pinning policy differs from the applied "
                    "configuration or its snapshot is missing", pin_hint)
    services, inherited_sockets = {}, set()
    for service in expected["services"]:
        unit = properties(service + ".service")
        inherited_sockets.update(s for field in ("TriggeredBy", "Sockets")
                                 for s in unit.get(field, "").split() if s.endswith(".socket"))
        pid = unit.get("MainPID", "0")
        attached = resolvers = None
        if pid.isdigit() and int(pid) > 0:
            try:
                attached = os.stat(f"/proc/{pid}/ns/net").st_ino == ns_path.stat().st_ino
                text = read_rooted(f"/proc/{pid}/root", "/etc/resolv.conf") or ""
                resolvers = [
                    line.split()[1]
                    for line in text.splitlines()
                    if line.startswith("nameserver ") and len(line.split()) > 1
                ]
            except (OSError, UnicodeError):
                pass  # Unknown state is reported by the checks below.
            if attached is not True:
                problem("service", f"{service}: cannot verify process namespace attachment",
                        f"systemctl restart {service}")
            if (service in expected.get("resolverServices", [])
                    and resolvers != expected["dns"]["servers"]):
                problem("service", f"{service}: resolver configuration missing or unexpected",
                        f"systemctl restart {service}; check services.vpnConfinement."
                        f"namespaces.{name}.dns")
        if not unit:
            problem("service", f"{service}: cannot inspect unit", f"systemctl status {service}")
        elif unit.get("NetworkNamespacePath") != str(ns_path):
            problem("service", f"{service}: unexpected unit namespace path",
                    f"check systemd.services.{service}.vpn and run: systemctl daemon-reload")
        for warning in expected.get("serviceWarnings", {}).get(service, []):
            warnings.append(f"{service}: {warning}")
        caps = " ".join(unit.get(k, "") for k in ("CapabilityBoundingSet", "AmbientCapabilities"))
        if {"CAP_NET_ADMIN", "CAP_SYS_ADMIN", "CAP_NET_RAW"} & set(caps.upper().split()):
            warnings.append(f"{service}: effective capabilities can bypass confinement")
        services[service] = {"unit": unit, "processAttached": attached, "resolvers": resolvers}
    socket_names = set(expected["sockets"]) | {s.removesuffix(".socket") for s in inherited_sockets}
    sockets = {s: properties(s + ".socket") for s in sorted(socket_names)}
    for socket, unit in sockets.items():
        if unit.get("NetworkNamespacePath") != str(ns_path):
            problem("socket", f"{socket}.socket: unexpected or unreadable namespace path",
                    f"set systemd.sockets.{socket}.vpn.enable or stop using this socket")
    dns = expected.get("dns", {})
    if dns.get("mode") == "compat" or dns.get("allowHostResolverIPC"):
        warnings.append("DNS compatibility or host resolver access is enabled")
    return {
        "namespace": name,
        "configured": expected,
        "verdict": "problems" if problems else "ok",
        "problems": problems,
        "issues": sorted({p["message"] for p in problems}),
        "warnings": sorted(set(warnings)),
        "namespaceExists": exists,
        "units": units,
        "defaultDropChainsPresent": drop_chains,
        "policyMatchesConfiguration": policy_match,
        "interfaces": interfaces,
        "ipv6Disabled": ipv6_disabled,
        "routesIPv4": routes,
        "routesIPv6": routes6,
        "installedPeerCount": len(peer_hashes),
        "handshakeAgesSeconds": ages,
        "wireguardFwMark": fwmark,
        "hostForwardGuardPresent": forward_guard,
        "endpointPinningTablePresent": pin_installed,
        "endpointPolicyMatchesConfiguration": pin_match,
        "services": services,
        "sockets": sockets,
        "reachability": "not probed",
    }


def render(item):
    c, problems = item["configured"], item["problems"]
    verdict = f"{len(problems)} problem{'s' * (len(problems) != 1)}" if problems else "OK"
    facts = [
        c["interface"],
        f"{c.get('securityProfile', 'balanced')} profile",
        f"service policy {c.get('servicePolicy', 'profile')}",
        f"DNS {c['dns']['mode']}",
        f"IPv6 {c['ipv6']}",
    ]
    lines = [f"{item['namespace']}: {verdict}", "  " + "; ".join(facts)]
    host = c.get("host") or {}
    if host.get("nsAddressIPv4"):
        ports = ", ".join(map(str, c.get("hostPorts") or [])) or "none"
        lines.append(f"  host link: namespace {host['nsAddressIPv4']}, host {host['hostAddressIPv4']}; "
                     f"published TCP {ports}")
    for p in problems:
        lines += [f"  problem: {p['message']}", f"    fix: {p['hint']}"]
    lines += [f"  warning: {w}" for w in item["warnings"]]
    for name, service in item["services"].items():
        attached = {True: "in namespace", False: "OUTSIDE namespace"}.get(
            service["processAttached"],
            "no process" if service["unit"].get("MainPID", "0") == "0" else "attachment unknown",
        )
        lines.append(f"  service {name}: {service['unit'].get('ActiveState', 'unknown')}, {attached}")

    def ago(age):
        return "never" if age is None else next(
            f"{age // unit} {name} ago" for unit, name in ((86400, "d"), (3600, "h"), (60, "min"), (1, "s"))
            if age >= unit or unit == 1)

    if item["handshakeAgesSeconds"]:
        lines.append("  handshakes: " + ", ".join(map(ago, item["handshakeAgesSeconds"])))
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("namespace", nargs="?", help="configured namespace; default: all")
    parser.add_argument("--json", action="store_true", help="print a machine-readable report")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(2, "Run with sudo to inspect namespaces and confined process mounts.\n")
    configured = json.loads(Path(MANIFEST).read_text())["namespaces"]
    if args.namespace and args.namespace not in configured:
        parser.error("unknown namespace; choose one of: " + (", ".join(sorted(configured)) or "none"))
    selected = [args.namespace] if args.namespace else sorted(configured)
    report = [inspect(name, configured[name]) for name in selected]
    print(json.dumps(report, indent=2) if args.json else "\n".join(map(render, report)))
    return 1 if any(item["problems"] for item in report) else 0


if __name__ == "__main__":
    sys.exit(main())

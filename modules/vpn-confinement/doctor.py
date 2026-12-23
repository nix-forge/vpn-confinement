"""Check VPN confinement namespaces on this host. Read-only and local."""

import argparse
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
UNSHARE, SH = "@unshare@", "@sh@"
PROC, NETNS = "/proc", "/run/netns"
PROPERTIES = tuple(
    "ActiveState SubState Type MainPID NetworkNamespacePath WantedBy RequiredBy TriggeredBy Sockets".split()
)
CHANGING = {"activating", "deactivating", "reloading", "refreshing"}
# The kernel creates these down fallback devices in every new namespace while
# the matching tunnel module is loaded. They carry no traffic unless brought up.
FALLBACK_TUNNELS = frozenset("tunl0 gre0 gretap0 erspan0 ip_vti0 ip6_vti0 sit0 ip6tnl0 ip6gre0".split())
EPILOG = """\
Every check is local and read-only: no network traffic, no unit or firewall
change, no command error output. Key files are checked for owner and mode but
never opened, and `wg show` is used only for fields without secrets. Firewall
tables are compared with the configured ruleset loaded into a throwaway network
namespace. Reachability is not probed; an idle handshake is not a failure.
Passing checks do not rule out every host communication path; review host
sockets and privileged helpers separately.

A "critical" problem means traffic may bypass the tunnel or its filters, or a
key is exposed; other problems mean something is down, which fails closed.
When the tunnel is down or units are changing state, only that is reported.

Exit status: 0 no problems, 1 problems found, 2 invalid arguments or not root.

--json prints one object per namespace: namespace, configured (build-time
manifest), verdict ("ok" or "problems"), problems [{code, severity ("critical"
or "degraded"), message, hint (one command line), note (prose or null)}], exceptions, namespaceExists, units
{unit: ActiveState}, firewall, hostForwardGuard, endpointPinning ("match",
"differs", "missing" or "unknown"; null if not checked), interfaces
{name: {kind, mtu, up}}, ipv6Disabled, routesIPv4, routesIPv6,
installedPeerCount, handshakeAgesSeconds, services
{name: {state, mainPID, processAttached, resolvConfBound}}, sockets
{name: {state, namespacePath}}.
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


def table_state(prefix, ruleset, table):
    """Compare a live nft table with its ruleset loaded in a throwaway namespace.

    Both listings come from the same nft and kernel, so equal text means equal
    rules, sets, hooks and policies. --stateless drops counters.
    """
    live = command(prefix + [NFT, "--stateless", "list", "table", "inet", table])
    if live is None:
        return "missing"
    script = '"$0" -f "$1" && "$0" --stateless list table inet "$2"'
    expected = command([UNSHARE, "--net", SH, "-c", script, NFT, ruleset, table])
    return "unknown" if expected is None else "match" if live == expected else "differs"


def rooted_stat(root, path):
    """stat() a path in a process root, resolving every symlink inside that root."""
    todo, done, links = path.split("/"), "", 0
    while todo:
        part = todo.pop(0)
        if part == "..":
            done = done.rpartition("/")[0]
        elif part not in ("", "."):
            try:
                if not stat.S_ISLNK(os.lstat(root + done + "/" + part).st_mode):
                    done += "/" + part
                    continue
                target = os.readlink(root + done + "/" + part)
            except OSError:
                return None
            links += 1
            if links > 8:
                return None
            done = "" if target.startswith("/") else done
            todo[:0] = target.split("/")
    return stat_or_none(root + done)


def same_file(a, b):
    return a is not None and b is not None and (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def stat_or_none(path):
    try:
        return os.stat(path)
    except OSError:
        return None


def key_issue(path, check_mode):
    """Inspect key file metadata without opening the file."""
    info = stat_or_none(path)
    if info is None or not stat.S_ISREG(info.st_mode):
        return "missing"
    # Owner root; readable by the root group at most.
    group_access = info.st_mode & 0o070 and info.st_gid != os.getegid()
    if check_mode and (info.st_uid != os.geteuid() or info.st_mode & 0o007 or group_access):
        return "exposed"
    return None


def networks(values):
    return sorted(str(ipaddress.ip_network(v, strict=False)) for v in values if v != "(none)")


def wanted(unit):
    """A long-running unit that should run now, not one started on demand."""
    wanted_by = unit.get("WantedBy") or unit.get("RequiredBy")
    return bool(wanted_by and not unit.get("TriggeredBy") and unit.get("Type") != "oneshot")


def inspect(name, c):
    problems = []

    # hint is one command line that can be pasted as is; note holds any prose.
    def problem(code, severity, message, hint, note=None):
        problems.append({"code": code, "severity": severity, "message": message, "hint": hint, "note": note})

    iface, tables = c["interface"], c["tables"]
    netns_unit, wg_unit = f"vpn-confinement-netns@{name}", f"wireguard-{iface}"
    tunnel = [netns_unit, wg_unit]
    if tables["endpoint"]:
        tunnel.append(f"vpn-confinement-endpoint-pinning@{name}")
    members = c["services"] + [s + ".socket" for s in c["sockets"]]
    start = " ".join(["systemctl start", wg_unit, *members])
    state = {u: properties(u if u.endswith(".socket") else u + ".service") for u in tunnel + members}
    active = {u: p.get("ActiveState", "unknown") for u, p in state.items()}
    ns_path = Path(NETNS) / name
    exists = ns_path.exists()
    report = {
        "namespace": name, "configured": c, "verdict": "ok", "problems": problems,
        "exceptions": c["exceptions"], "namespaceExists": exists,
        "units": {u: active[u] for u in tunnel}, "firewall": None, "hostForwardGuard": None,
        "endpointPinning": None, "interfaces": None, "ipv6Disabled": None, "routesIPv4": None,
        "routesIPv6": None, "installedPeerCount": None, "handshakeAgesSeconds": [],
        "sockets": {},
        "services": {
            s: {
                "state": active[s], "mainPID": int(state[s].get("MainPID", "0") or 0),
                "processAttached": None, "resolvConfBound": None,
            }
            for s in c["services"]
        },
    }

    def finish():
        problems.sort(key=lambda p: p["severity"] != "critical")
        report["verdict"] = "problems" if problems else "ok"
        return report

    # Root causes first. Everything below depends on them.
    changing = [
        u for u in tunnel + members
        if active[u] in CHANGING and state[u].get("SubState") != "auto-restart"
        and (u in tunnel or state[u].get("Type") != "oneshot" or active[u] != "activating")
    ]
    if changing:
        problem(
            "changing", "degraded", "units are changing state: " + ", ".join(changing),
            "systemctl status " + " ".join(changing),
            "Rerun vpn-confinement-doctor in a few seconds; if this persists, check the units' status.")
        return finish()
    down = [u for u in tunnel if active[u] != "active"]
    for path in c["keyFiles"]:
        issue = key_issue(path, not c["allowInsecureKeyMaterial"])
        if issue == "exposed":
            problem(
                "key", "critical", f"WireGuard key file {path} is not private to root",
                f"chown root:root {path} && chmod 0600 {path}")
        elif issue and down:
            problem(
                "key", "degraded", f"WireGuard key file {path} is missing, so {wg_unit} cannot start",
                start, f"Install the key at {path} (owner root, mode 0600), then start the tunnel.")
        elif issue:
            problem(
                "key", "degraded",
                f"WireGuard key file {path} is missing; the running tunnel keeps working but will not start again",
                f"chown root:root {path} && chmod 0600 {path}",
                f"Restore {path} (owner root, mode 0600) before {wg_unit} restarts.")
    if down and not any(p["code"] == "key" and p["severity"] == "degraded" for p in problems):
        # Name the failed unit: the others stopped because they depend on it.
        cause = next((u for u in down if active[u] == "failed"), wg_unit if wg_unit in down else down[0])
        # systemctl start fails when the unit does, which prints its journal.
        hint = start + (f" || journalctl -b -u {cause}" if active[cause] == "failed" else "")
        problem("tunnel", "degraded", f"tunnel is down: {cause} is {active[cause]}", hint)
    elif not down and not exists:
        problem(
            "namespace", "degraded",
            f"{ns_path} was removed outside systemd; running services keep the old namespace, "
            "but nothing in it can be checked or started",
            f"systemctl restart {netns_unit} && {start}", "This restarts WireGuard and every confined service.")
    if down or not exists:
        return finish()

    inside = [IP, "netns", "exec", name]

    def reload(netns, ruleset):
        command = f"{NFT} -f {ruleset}"
        return f"ip netns exec {netns} {command}" if netns else command

    replaces_table = "This replaces only this table."

    firewall = report["firewall"] = table_state(inside, tables["namespace"], "vpnc")
    if firewall == "unknown":
        problem(
            "firewall", "degraded", "cannot compare the namespace firewall with the configuration",
            f"ip netns exec {name} {NFT} list table inet vpnc")
    elif firewall != "match":
        problem("firewall", "critical", {
            "missing": "namespace firewall is missing: traffic is not filtered",
            "differs": "namespace firewall differs from the configuration: traffic may not be filtered",
        }[firewall], reload(name, tables["namespace"]), replaces_table)

    links = json_command(inside + [IP, "-j", "-d", "link", "show"])
    interfaces = report["interfaces"] = {
        link["ifname"]: {
            "kind": (link.get("linkinfo") or {}).get("info_kind"),
            "mtu": link.get("mtu"),
            "up": "UP" in link.get("flags", []),
        }
        for link in links or []
        if isinstance(link, dict) and isinstance(link.get("ifname"), str)
    }
    kinds = {"lo": None, iface: c["interfaceKind"]}
    if c["hostLinkInterface"]:
        kinds[c["hostLinkInterface"]] = "veth"
    rebuild = f"systemctl restart {netns_unit} && {start}"
    rebuild_note = "This restarts WireGuard and every confined service."
    restart_wg = f"systemctl restart {wg_unit} && {start}"
    restart_wg_note = "This restarts every confined service."
    tunnel_up = links is not None and iface in interfaces
    if links is None:
        problem("interfaces", "degraded", "cannot list namespace interfaces", f"ip -n {name} -d link show")
    elif iface not in interfaces:
        problem(
            "wireguard", "degraded", f"WireGuard interface {iface} is missing from the namespace", restart_wg,
            restart_wg_note)
    unexpected = sorted(
        n for n, i in interfaces.items() if n not in kinds and not (n in FALLBACK_TUNNELS and not i["up"]))
    if unexpected:
        shown = ", ".join(n if n.isprintable() else repr(n) for n in unexpected)
        problem("interfaces", "critical", "unexpected interfaces in namespace: " + shown, rebuild, rebuild_note)
    for link, kind in kinds.items():
        if link not in interfaces:
            if links is not None and link != iface:
                problem("interfaces", "degraded", f"interface {link} is missing", rebuild, rebuild_note)
        elif interfaces[link]["kind"] != kind:
            actual = interfaces[link]["kind"] or "none"
            problem(
                "interfaces", "critical", f"interface {link} has kind {actual}, expected {kind or 'none'}", rebuild,
                rebuild_note)
    # A kernel booted with ipv6.disable=1 has no IPv6 sysctls in any namespace.
    if c["ipv6"] == "disable" and os.path.isdir(f"{PROC}/sys/net/ipv6"):
        names = ["all", "default", *(n for n in kinds if n in interfaces)]
        values = command(inside + [CAT, *(f"{PROC}/sys/net/ipv6/conf/{n}/disable_ipv6" for n in names)])
        report["ipv6Disabled"] = (values or "").split() == ["1"] * len(names)
        if not report["ipv6Disabled"]:
            problem("ipv6", "critical", "IPv6 is not disabled on every namespace interface", rebuild, rebuild_note)

    if tunnel_up:
        routes = report["routesIPv4"] = json_command(inside + [IP, "-j", "route", "show", "table", "all"])
        routes6 = report["routesIPv6"] = json_command(inside + [IP, "-6", "-j", "route", "show", "table", "all"])
        all_routes = (routes or []) + (routes6 or [])
        route_note = f"Check networking.wireguard.interfaces.{iface}.peers.*.allowedIPs. {restart_wg_note}"
        if routes is None or routes6 is None:
            problem("routes", "degraded", "cannot inspect routes", f"ip -n {name} route show table all")
        if any(r.get("dst") == "default" and r.get("dev") != iface for r in all_routes):
            problem(
                "routes", "critical", "default route does not use the configured WireGuard interface", restart_wg,
                route_note)
        if not any(r.get("dev") == iface and r.get("type", "unicast") == "unicast" for r in all_routes):
            problem(
                "routes", "degraded", "no usable route through the configured WireGuard interface", restart_wg,
                route_note)
        # One `wg show` field lists every peer with its allowed IPs; keys are hashed at once.
        allowed = command(inside + [WG, "show", iface, "allowed-ips"])
        try:
            installed = {
                hashlib.sha256(key.encode()).hexdigest(): networks(cidrs)
                for key, *cidrs in (line.split() for line in (allowed or "").splitlines())
            }
        except ValueError:
            installed = None
        report["installedPeerCount"] = len(installed or {})
        if allowed is None:
            problem("wireguard", "degraded", f"cannot read WireGuard interface {iface}", restart_wg, restart_wg_note)
        elif installed != {p["keyHash"]: networks(p["allowedIPs"]) for p in c["peers"]}:
            problem(
                "peers", "degraded", "installed WireGuard peers or allowed IPs do not match configuration", restart_wg,
                restart_wg_note)
        for line in (command(inside + [WG, "show", iface, "latest-handshakes"]) or "").splitlines():
            columns = line.split()
            if len(columns) == 2 and columns[1].isdigit():
                stamp = int(columns[1])
                report["handshakeAgesSeconds"].append(max(0, int(time.time()) - stamp) if stamp else None)

    host = c["host"]
    if host.get("forwardTable"):
        guard = report["hostForwardGuard"] = table_state([], tables["hostLink"], host["forwardTable"])
        if guard != "match":
            problem(
                "hostlink", "critical",
                f"host forward-drop table {host['forwardTable']} is {guard}: "
                f"the host may forward traffic through {host['interface']}",
                reload(None, tables["hostLink"]), replaces_table)
    if tables["endpoint"]:
        outer = None if c["socketNamespace"] in (None, "init") else c["socketNamespace"]
        pin = report["endpointPinning"] = table_state(
            [IP, "netns", "exec", outer] if outer else [], tables["endpoint"], c["endpointTable"])
        if pin != "match":
            problem(
                "pinning", "critical",
                f"endpoint-pinning table {c['endpointTable']} is {pin}: "
                "WireGuard is not pinned to the configured endpoints",
                reload(outer, tables["endpoint"]), replaces_table)

    ns_id, resolv_conf = stat_or_none(ns_path), stat_or_none(c["resolvConf"])
    sockets = set(c["sockets"]) | set(c["helperSockets"])
    for svc in c["services"]:
        unit, entry = state[svc], report["services"][svc]
        sockets.update(
            s.removesuffix(".socket") for field in ("TriggeredBy", "Sockets")
            for s in unit.get(field, "").split() if s.endswith(".socket"))
        if active[svc] == "failed" or unit.get("SubState") == "auto-restart":
            what = "failed" if active[svc] == "failed" else "keeps failing and restarting"
            problem(
                "service", "degraded", f"{svc} {what}", f"journalctl -b -u {svc}",
                f"Fix the cause the journal shows, then: systemctl restart {svc}")
        elif active[svc] == "inactive" and wanted(unit):
            problem("service", "degraded", f"{svc} is stopped", f"systemctl start {svc}")
        if entry["mainPID"] > 0:
            root = f"{PROC}/{entry['mainPID']}"
            entry["processAttached"] = same_file(stat_or_none(f"{root}/ns/net"), ns_id)
            if not entry["processAttached"]:
                problem(
                    "service", "critical", f"{svc} runs outside the namespace",
                    f"systemctl restart {svc}", f"Check that systemd.services.{svc}.vpn.enable is true.")
            entry["resolvConfBound"] = same_file(rooted_stat(f"{root}/root", "/etc/resolv.conf"), resolv_conf)
            if not entry["resolvConfBound"]:
                problem("dns", "critical", f"{svc} does not see the namespace resolv.conf", f"systemctl restart {svc}")
    for socket in sorted(sockets):
        unit = properties(socket + ".socket")
        path = unit.get("NetworkNamespacePath", "")
        report["sockets"][socket] = {"state": unit.get("ActiveState", "unknown"), "namespacePath": path}
        if path != str(ns_path):
            problem(
                "socket", "critical", f"{socket}.socket listens outside the namespace",
                f"systemctl stop {socket}.socket",
                f"Set systemd.sockets.{socket}.vpn.enable = true, or stop using this socket.")
        elif unit.get("ActiveState") == "failed":
            problem(
                "socket", "degraded", f"{socket}.socket failed",
                f"journalctl -b -u {socket}.socket",
                f"Fix the cause the journal shows, then: systemctl restart {socket}.socket")
        elif unit.get("ActiveState") == "inactive" and wanted(unit):
            problem("socket", "degraded", f"{socket}.socket is stopped", f"systemctl start {socket}.socket")
    return finish()


def render(item):
    c, problems = item["configured"], item["problems"]
    critical = sum(p["severity"] == "critical" for p in problems)
    verdict = "OK"
    if problems:
        verdict = f"{len(problems)} problem" + ("s" if len(problems) != 1 else "")
        verdict += f", {critical} critical" if critical else ""
    facts = [
        c["interface"], f"{c['securityProfile']} profile", f"service policy {c['servicePolicy']}",
        f"DNS {c['dns']}", f"IPv6 {c['ipv6']}",
    ]
    lines = [f"{item['namespace']}: {verdict}", "  " + "; ".join(facts)]
    host = c["host"]
    if host.get("nsAddressIPv4"):
        ports = ", ".join(f"{p.upper()} {port}" for p in ("tcp", "udp") for port in c["publishedPorts"][p]) or "none"
        lines.append(
            f"  host link: namespace {host['nsAddressIPv4']}, host {host['hostAddressIPv4']}; published {ports}")
    for p in problems:
        label = "critical" if p["severity"] == "critical" else "problem"
        lines.append(f"  {label}: {p['message']}")
        if p.get("note"):
            lines.append(f"    note: {p['note']}")
        lines.append(f"    fix: {p['hint']}")
    lines += [f"  exception: {e}" for e in item["exceptions"]]
    for name, service in item["services"].items():
        attached = {True: "in namespace", False: "OUTSIDE namespace"}.get(
            service["processAttached"], "not checked" if service["mainPID"] else "no process")
        lines.append(f"  service {name}: {service['state']}, {attached}")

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

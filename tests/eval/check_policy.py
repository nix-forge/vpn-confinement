"""Check rendered namespace firewalls against the confinement promise.

Input: a JSON manifest with one entry per namespace of the option matrix.
Run inside a throwaway user and network namespace: each policy is loaded
into the kernel and the checks read the kernel's own JSON view of it, so a
respelled rule cannot slip past a text match. Each policy must replace a
modified copy of itself, drop by default in every chain, and accept output
only to loopback, the tunnel or established host-link replies. Simulated
packets then check DNS, allow-list and IPv6 behavior by first match. The
namespace unit must load the policy before the host link exists, and load
the host forward guard.
"""

import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

STORE_PATH = re.compile(r"/nix/store/[a-z0-9]{32}-[^\s'\";]+")
RESOLVER_PORTS = {"53", "853", "5353", "5355"}
PROTOCOLS = {"6": "tcp", "17": "udp"}


def store_files(texts):
    """Text files the unit names, such as the rulesets its script loads."""
    files = {path: path.read_bytes() for path in {Path(p) for t in texts for p in STORE_PATH.findall(t)} if path.is_file()}
    return {path: data.decode(errors="replace") for path, data in files.items() if b"\0" not in data}


def nft(*args):
    result = subprocess.run(["nft", *args], capture_output=True, text=True)
    if result.returncode:
        raise ValueError(f"nft {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout


def ruleset():
    objects = json.loads(nft("-j", "list", "ruleset"))["nftables"]
    for item in objects:
        for value in item.values():
            value.pop("handle", None)
    return [item for item in objects if "metainfo" not in item]


def load(path):
    """Load a file twice, with a stray accept in every chain in between."""
    nft("flush", "ruleset")
    nft("-f", str(path))
    loaded = ruleset()
    for item in loaded:
        if "chain" in item:
            nft("insert", "rule", "inet", item["chain"]["table"], item["chain"]["name"], "accept")
    nft("-f", str(path))
    return loaded, ruleset() == loaded


def elements(right, sets):
    if isinstance(right, str) and right.startswith("@"):
        right = sets.get(right[1:], [])
    elif isinstance(right, dict) and "set" in right:
        right = right["set"]
    items = right if isinstance(right, list) else [right]
    show = lambda v: f"{v['prefix']['addr']}/{v['prefix']['len']}" if isinstance(v, dict) and "prefix" in v else str(v)
    return {show(v) for v in items}


def view(rule, sets):
    """A rule as {match key: values} and its verdict. Anything else is 'unknown'."""
    matches, verdict = {}, None
    for expr in rule["expr"]:
        if "match" in expr:
            left = expr["match"]["left"]
            kind = next(iter(left))
            key = {
                "meta": lambda v: v["key"],
                "ct": lambda v: f"ct {v['key']}",
                "payload": lambda v: f"{v['protocol']} {v['field']}",
            }.get(kind, json.dumps)(left[kind])
            if expr["match"]["op"] not in ("==", "in"):
                key += " " + expr["match"]["op"]
            # Without /etc/protocols (the build sandbox) nft prints protocol numbers.
            matches[key] = {PROTOCOLS.get(v, v) for v in elements(expr["match"]["right"], sets)}
        elif "accept" in expr or "drop" in expr:
            verdict = next(iter(expr))
        elif not {"counter", "log"} & expr.keys():
            verdict = "unknown"
    return matches, verdict


def covers(values, value):
    for v in values if value is not None else ():
        try:
            if ipaddress.ip_address(value) in ipaddress.ip_network(v, strict=False):
                return True
        except ValueError:
            if v == value:
                return True
    return False


def verdict(rules, packet, unknown):
    """The first verdict for a new packet. Match keys the packet lacks count as `unknown`."""
    for matches, result in rules:
        if all(covers(v, packet[k]) if k in packet else unknown for k, v in matches.items()):
            return result if result in ("accept", "drop") else "unknown"
    return "drop"


def packet(interface, address, protocol="udp", port=53, inbound=False):
    """A new packet; None marks fields of the other family or protocol, which never match."""
    family, field = ("ip6" if ":" in address else "ip"), ("saddr" if inbound else "daddr")
    return {
        f"{f} {d}": None for f in ("ip", "ip6") for d in ("saddr", "daddr")
    } | {f"{p} {d}": None for p in ("tcp", "udp") for d in ("sport", "dport")} | {
        "iifname" if inbound else "oifname": interface,
        f"{family} {field}": address,
        "nfproto": "ipv6" if family == "ip6" else "ipv4",
        "l4proto": protocol, "th dport": str(port), f"{protocol} dport": str(port), "ct state": "new",
    }


def check(entry, objects):
    errors = []
    wg, ns_if = entry["interface"], entry["nsInterface"]
    tables = [o["table"]["name"] for o in objects if "table" in o]
    if len(tables) != 1:
        errors.append(f"defines tables {tables}, expected one")
    sets = {o["set"]["name"]: o["set"].get("elem", []) for o in objects if "set" in o}
    found = {o["chain"]["name"]: o["chain"] for o in objects if "chain" in o}
    for name in ("input", "forward", "output"):
        if found.get(name, {}).get("hook") != name or found[name].get("policy") != "drop":
            errors.append(f"{name} chain does not drop by default")
    if errors:
        return errors
    chain = lambda name: [view(o["rule"], sets) for o in objects if o.get("rule", {}).get("chain") == name]
    inputs, output = chain("input"), chain("output")
    if any(v != "drop" for _, v in chain("forward")):
        errors.append("forward chain accepts traffic")

    # Rule shapes: output only to loopback, the tunnel or host-link replies;
    # input only from loopback, the tunnel or the host to published ports.
    for m, result in output + inputs:
        if result not in ("accept", "drop"):
            errors.append(f"rule not understood: {m}")
    published = {p: {str(port) for port in ports} for p, ports in entry["publishToHost"].items() if ports}
    for m, _ in filter(lambda r: r[1] == "accept", output):
        reply = {"oifname": {ns_if}, "ip daddr": {entry["hostAddress"]}, "ct direction": {"reply"}, "ct state": {"established"}}
        if m.get("oifname") not in ({"lo"}, {wg}) and m not in [reply | {f"{p} sport": ports} for p, ports in published.items()]:
            errors.append(f"output accepts beyond loopback, tunnel and host replies: {m}")
    for m, _ in filter(lambda r: r[1] == "accept", inputs):
        if m.get("iifname") == {ns_if}:
            host = {"iifname": {ns_if}, "ip saddr": {entry["hostAddress"]}}
            if m not in [host | {f"{p} dport": ports} for p, ports in published.items()]:
                errors.append(f"host ingress not limited to the host address and published ports: {m}")
        elif m.get("iifname") not in ({"lo"}, {wg}):
            errors.append(f"input accepts from an unexpected interface: {m}")

    # Packets with known fates. "Must drop" assumes unknown matches match.
    expect = []
    for server in entry["dnsServers"]:
        expect += [("accept", f"DNS to {server}/{p}", output, packet(wg, server, p)) for p in ("udp", "tcp")]
    if entry["dns"] == "strict":
        expect += [
            ("drop", f"{p} port {port} to another resolver", output, packet(wg, other, p, port))
            for other in ("10.64.0.99", "2001:db8::53") for p in ("udp", "tcp") for port in RESOLVER_PORTS
        ]
    # Each published port opens for its own protocol only, and only for replies.
    host = entry["hostAddress"]
    if published and host is None:
        return errors + ["publishes ports without a host link"]
    for p, port in [(p, port) for p in ("tcp", "udp") for port in ("53", "8080")] if published else ():
        fate = "accept" if port in published.get(p, ()) else "drop"
        sent = packet(ns_if, host, p, 40000) | {f"{p} sport": port}
        expect += [
            (fate, f"host connection to {p} port {port}", inputs, packet(ns_if, host, p, port, inbound=True)),
            ("drop", f"{p} port {port} from an address beyond the host", inputs, packet(ns_if, "192.0.2.9", p, port, inbound=True)),
            (fate, f"reply from {p} port {port}", output, sent | {"ct state": "established", "ct direction": "reply"}),
            ("drop", f"new flow to the host from {p} port {port}", output, sent),
        ]
    # A forged datagram from the host would make later UDP to any host port a reply.
    if "udp" in published:
        port = entry["fromTunnel"]["udp"][0]
        expect += [
            ("drop", "forged host source on loopback", output, packet("lo", "192.0.2.1") | {"ip saddr": host}),
            ("drop", "forged host source received on loopback", inputs, packet("lo", host, inbound=True)),
            ("drop", "forged host source from the tunnel", inputs, packet(wg, host, "udp", port, inbound=True)),
        ]
    if entry["egress"] == "allowList":
        expect.append(("drop", "tunnel traffic outside the allow list", output, packet(wg, "198.51.100.1", "tcp", 80)))
    if entry["ipv6"] == "disable":
        expect += [
            ("drop", f"IPv6 {direction}", rules, packet(wg, "2001:db8::1", "tcp", 443, inbound))
            for direction, rules, inbound in (("output", output, False), ("input", inputs, True))
        ]
    for wanted, what, rules, item in expect:
        got = verdict(rules, item, wanted == "drop")
        if got != wanted:
            errors.append(f"{what}: {got}, expected {wanted}")

    if entry["egress"] == "allowAllTunnel" and any(name.startswith("allowed_") for name in sets):
        errors.append("allowAllTunnel renders inactive allowList sets")
    return errors


def check_unit(entry, policy, files):
    """The netns unit loads the policy before the veth exists and loads the host forward guard."""
    if not any(entry["publishToHost"].values()):
        return []
    errors = []
    texts = entry["unitText"] + list(files.values())
    script = next((t for t in texts if "type veth" in t), "")
    if not 0 <= script.find(str(policy)) < script.find("type veth"):
        errors.append("the policy is not loaded before the host link is created")
    guards = [p for p, t in files.items() if p != policy and "hook forward" in t]
    host_if = entry["hostInterface"]
    for path in guards:
        objects, _ = load(path)
        rules = [view(o["rule"], {}) for o in objects if "rule" in o]
        hooked = any(o.get("chain", {}).get("hook") == "forward" for o in objects)
        if hooked and ({"iifname": {host_if}}, "drop") in rules and ({"oifname": {host_if}}, "drop") in rules:
            return errors
    return errors + [f"no host forward guard drops {host_if} traffic"]


def main():
    manifest = json.loads(Path(sys.argv[1]).read_text())
    failures = 0
    for entry in manifest:
        label = f"{entry['name']} ({entry['dns']}, ipv6 {entry['ipv6']}, {entry['egress']}, publish {entry['publishToHost']})"
        try:
            files = store_files(entry["unitText"])
            policies = [p for p, t in files.items() if "hook output" in t]
            if len(policies) != 1:
                raise ValueError(f"expected one rendered policy, found {policies}")
            objects, replaces = load(policies[0])
            errors = check(entry, objects) + check_unit(entry, policies[0], files)
            errors += [] if replaces else ["reloading the policy does not replace a modified copy"]
            # Kernels before 6.3 reject `destroy`; replace with add-then-delete.
            errors += [f"{path.name} uses destroy" for path, text in files.items() if re.search(r"^\s*destroy ", text, re.M)]
        except (OSError, ValueError) as error:
            errors = [str(error)]
        for error in errors:
            print(f"FAIL: policy {label}: {error}")
        failures += len(errors)
    print(f"policy matrix: {len(manifest)} namespaces, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

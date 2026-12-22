"""Check rendered namespace firewalls against the confinement promise.

Input: a JSON manifest with one entry per namespace of the option matrix.
Each rule set must be atomic, drop by default in every chain, accept output
only to loopback, the tunnel or established host-link replies, and keep DNS
and IPv6 restrictions ahead of any broader accept. The kernel then checks
each file in a throwaway user and network namespace.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

STORE_PATH = re.compile(r"/nix/store/[a-z0-9]{32}-[^\s'\";]+")


def referenced_files(texts):
    """Store files named in the unit, and in scripts those files name."""
    seen, queue = [], [p for t in texts for p in STORE_PATH.findall(t)]
    while queue:
        path = Path(queue.pop(0))
        if path in seen or not path.is_file() or len(seen) > 50:
            continue
        seen.append(path)
        text = path.read_text(errors="replace")
        if "hook output" not in text:
            queue.extend(STORE_PATH.findall(text))
    return seen


def policy_file(entry):
    files = [
        f for f in referenced_files(entry["unitText"]) if "hook output" in f.read_text(errors="replace")
    ]
    names = sorted({str(f) for f in files})
    if len(names) != 1:
        raise ValueError(f"expected one rendered policy, found {names}")
    return Path(names[0])


RESOLVER_PORTS = {"53", "853", "5353", "5355"}


def field(rule, key):
    """The operand after a keyword: an inline set, a named set or one token."""
    match = re.search(rf"\b{key} (\{{[^}}]*\}}|@\w+|\S+)", rule)
    return match.group(1) if match else None


def values(text, operand):
    """Elements of an operand, resolving named sets from the ruleset text."""
    if operand is None:
        return set()
    if operand.startswith("@"):
        definition = re.search(
            rf"set {operand[1:]} \{{[^}}]*?elements = (\{{[^}}]*\}})", text, re.S
        )
        operand = definition.group(1) if definition else "{}"
    return {v.strip() for v in operand.strip("{}").split(",") if v.strip()}


def protocols(rule):
    l4 = field(rule, "meta l4proto")
    if l4:
        return values("", l4)
    found = {p for p in ("tcp", "udp") if f"{p} dport" in rule}
    return found or ({"tcp", "udp"} if "th dport" in rule else set())


def chains(text):
    """Map chain name to its rule lines, using brace matching."""
    result = {}
    for match in re.finditer(r"\bchain (\w+) \{", text):
        depth, i = 1, match.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        body = text[match.end() : i - 1]
        result[match.group(1)] = [line.strip() for line in body.splitlines() if line.strip()]
    return result


def check(entry, text):
    errors = []
    wg = f'"{entry["interface"]}"'
    ns_if = f'"{entry["nsInterface"]}"'
    tables = re.findall(r"^\s*table inet (\w+) \{", text, re.M)
    if len(tables) != 1:
        errors.append(f"defines {len(tables)} tables, expected one")
    elif not re.search(rf"^\s*(destroy|delete|flush) table inet {tables[0]}\b", text, re.M):
        errors.append("does not replace its table in the same transaction")
    if text.find(f"table inet {tables[0] if tables else ''} {{") < text.find("destroy table"):
        errors.append("replaces its table after defining it")

    found = chains(text)
    for name in ("input", "forward", "output"):
        if name not in found:
            errors.append(f"has no {name} chain")
        elif not any(f"hook {name}" in r and "policy drop" in r for r in found[name]):
            errors.append(f"{name} chain does not drop by default")
    if errors:
        return errors

    def is_accept(rule):
        return rule.split()[-1] == "accept" and "hook" not in rule

    output = [r for r in found["output"] if "hook output" not in r]
    inputs = [r for r in found["input"] if "hook input" not in r]

    if any(is_accept(r) for r in found["forward"]):
        errors.append("forward chain accepts traffic")

    dns_servers = set(entry["dnsServers"])

    def is_dns_accept(rule):
        ports = values(text, field(rule, "dport"))
        return is_accept(rule) and "53" in ports

    for rule in filter(is_accept, output):
        to_tunnel = rule.startswith(f"oifname {wg}")
        reply = (
            rule.startswith(f"oifname {ns_if}")
            and "ct direction reply" in rule
            and "ct state established" in rule
        )
        if not (rule.startswith('oifname "lo"') or to_tunnel or reply):
            errors.append(f"output accepts beyond loopback, tunnel and host replies: {rule}")
        if entry["egress"] == "allowList" and rule == f"oifname {wg} accept":
            errors.append("allowList accepts all tunnel traffic")
        if entry["dns"] == "strict" and is_dns_accept(rule):
            servers = values(text, field(rule, "daddr"))
            if not servers or not servers <= dns_servers:
                errors.append(f"strict DNS accepts port 53 beyond the configured servers: {rule}")

    for rule in filter(is_accept, inputs):
        from_host = rule.startswith(f"iifname {ns_if}")
        if from_host:
            ports = entry["publishToHost"]
            if not ports or f"ip saddr {entry['hostAddress']}" not in rule or "tcp dport" not in rule:
                errors.append(f"host ingress not limited to the host address and published ports: {rule}")
            elif any(str(p) not in rule for p in ports):
                errors.append(f"host ingress misses a published port: {rule}")
        elif not (rule.startswith('iifname "lo"') or rule.startswith(f"iifname {wg}")):
            errors.append(f"input accepts from an unexpected interface: {rule}")

    def first(rules, predicate):
        return next((i for i, r in enumerate(rules) if predicate(r)), len(rules))

    def broad_accept(rule):
        return is_accept(rule) and not rule.startswith('oifname "lo"') and not rule.startswith('iifname "lo"')

    if entry["ipv6"] == "disable":
        for name, rules in (("input", inputs), ("output", output)):
            drop = first(rules, lambda r: r == "meta nfproto ipv6 drop")
            if drop >= first(rules, broad_accept):
                errors.append(f"{name} does not drop IPv6 before accepting traffic")

    if entry["dns"] == "strict":
        generic = first(
            output, lambda r: broad_accept(r) and not is_dns_accept(r) and "ct state" not in r
        )
        for proto in ("udp", "tcp"):
            blocked = first(
                output,
                lambda r: r.startswith(f"oifname {wg}")
                and r.split()[-1] == "drop"
                and proto in protocols(r)
                and RESOLVER_PORTS <= values(text, field(r, "dport")),
            )
            if blocked > generic:
                errors.append(f"strict DNS does not drop {proto} resolver ports before tunnel accepts")

    if entry["egress"] == "allowAllTunnel" and "@allowed_" in text:
        errors.append("allowAllTunnel renders inactive allowList sets")

    return errors


def kernel_check(path):
    result = subprocess.run(
        ["unshare", "--user", "--map-root-user", "--net", "nft", "--check", "-f", str(path)],
        capture_output=True,
        text=True,
    )
    return [] if result.returncode == 0 else [f"kernel rejected the policy: {result.stderr.strip()}"]


def main():
    manifest = json.loads(Path(sys.argv[1]).read_text())
    failures = 0
    for entry in manifest:
        label = f"{entry['name']} ({entry['dns']}, ipv6 {entry['ipv6']}, {entry['egress']}, publish {entry['publishToHost']})"
        try:
            path = policy_file(entry)
            text = path.read_text()
            errors = check(entry, text) + kernel_check(path)
        except (OSError, ValueError) as error:
            errors = [str(error)]
        for error in errors:
            print(f"FAIL: policy {label}: {error}")
        failures += len(errors)
    print(f"policy matrix: {len(manifest)} namespaces, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

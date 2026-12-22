"""Exercise diagnostic failures and the boundary around command output."""
import importlib.util
import contextlib
import io
import copy
import errno
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

source = pathlib.Path(__file__).parents[2] / "modules/vpn-confinement/doctor.py"
spec = importlib.util.spec_from_file_location("doctor", source)
doctor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(doctor)


class DoctorTests(unittest.TestCase):
    def test_malformed_nft_objects_are_unavailable_policy_evidence(self):
        for item in ({"rule": []}, {"rule": {"chain": []}}, {"set": None}):
            with self.subTest(item=item):
                self.assertIsNone(doctor.normalized_policy({"nftables": [item]}))

    def test_policy_comparison_ignores_handles_and_counters_but_not_verdicts(self):
        original = {"nftables": [
            {"metainfo": {"version": "1"}},
            {"chain": {"family": "inet", "table": "vpnc", "name": "output",
                        "type": "filter", "hook": "output", "policy": "drop", "handle": 1}},
            {"rule": {"chain": "output", "handle": 2,
                        "expr": [{"counter": {"packets": 5, "bytes": 300}}, {"drop": None}]}}
        ]}
        changed = copy.deepcopy(original)
        changed["nftables"][0]["metainfo"]["version"] = "2"
        changed["nftables"][1]["chain"]["handle"] = 20
        changed["nftables"][2]["rule"]["expr"][0]["counter"]["packets"] = 50
        self.assertEqual(doctor.normalized_policy(original), doctor.normalized_policy(changed))
        changed["nftables"][2]["rule"]["expr"][1] = {"accept": None}
        self.assertNotEqual(doctor.normalized_policy(original), doctor.normalized_policy(changed))
        with tempfile.TemporaryDirectory() as directory:
            snapshot = pathlib.Path(directory) / "policy.json"
            snapshot.write_text(json.dumps(original))
            self.assertTrue(doctor.policy_matches(original, snapshot))
            self.assertFalse(doctor.policy_matches(changed, snapshot))

    def test_policy_rule_order_is_significant(self):
        first = {"nftables": [{"rule": {"chain": "output", "expr": [{verdict: None}]}}
                                for verdict in ("drop", "accept")]}
        second = {"nftables": list(reversed(first["nftables"]))}
        self.assertNotEqual(doctor.normalized_policy(first), doctor.normalized_policy(second))

    def test_absolute_resolver_symlinks_stay_inside_process_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory) / "root"
            (root / "etc").mkdir(parents=True)
            (root / "run").mkdir()
            (root / "run/resolver").write_text("nameserver 10.0.0.1\n")
            (root / "etc/resolv.conf").symlink_to("/run/resolver")
            self.assertEqual(doctor.read_rooted(root, "/etc/resolv.conf"), "nameserver 10.0.0.1\n")
            (root / "etc/resolv.conf").unlink()
            (root / "etc/resolv.conf").symlink_to("../../outside")
            (root / "outside").write_text("inside")
            (pathlib.Path(directory) / "outside").write_text("outside")
            self.assertEqual(doctor.read_rooted(root, "/etc/resolv.conf"), "inside")

    def test_rooted_reads_retry_only_transient_containment_races(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "resolver"
            path.write_text("inside")
            real_libc = doctor.ctypes.CDLL(None, use_errno=True)
            real_libc.syscall.restype = doctor.ctypes.c_long
            for failures, expected, calls in (
                ([errno.EAGAIN], "inside", 2),
                ([errno.EAGAIN, errno.EAGAIN], "inside", 3),
                ([errno.EAGAIN] * 3, None, 3),
                ([errno.EXDEV], None, 1),
                ([errno.ELOOP], None, 1),
                ([errno.ENOENT], None, 1),
            ):
                with self.subTest(failures=failures):
                    errors = iter(failures)
                    def syscall(*args):
                        error = next(errors, None)
                        if error is not None:
                            doctor.ctypes.set_errno(error)
                            return -1
                        return real_libc.syscall(*args)
                    with patch.object(doctor.ctypes, "CDLL") as library:
                        library.return_value.syscall.side_effect = syscall
                        self.assertEqual(doctor.read_rooted(directory, "/resolver"), expected)
                        self.assertEqual(library.return_value.syscall.call_count, calls)

    def test_process_root_reads_reject_magic_links_and_fifos(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "fifo"
            doctor.os.mkfifo(path)
            self.assertIsNone(doctor.read_rooted(directory, "fifo"))
            with tempfile.TemporaryFile() as stream:
                self.assertIsNone(doctor.read_rooted("/", f"/proc/self/fd/{stream.fileno()}"))

    def test_service_file_reads_are_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "resolv.conf"
            path.write_text("x" * 100)
            self.assertIsNone(doctor.read_text(path, limit=10))
            self.assertEqual(doctor.read_text(path, limit=100), "x" * 100)

    def test_rejected_service_files_do_not_leak_descriptors(self):
        def open_descriptors():
            # listdir closes its own directory descriptor before we inspect the entries.
            return {name for name in os.listdir("/proc/self/fd")
                    if os.path.islink(f"/proc/self/fd/{name}")}

        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "directory").mkdir()
            (root / "invalid-utf8").write_bytes(b"\xff")
            (root / "oversized").write_text("x" * 100)
            os.mkfifo(root / "fifo")
            for name in ("directory", "invalid-utf8", "oversized", "fifo"):
                for rooted in (False, True):
                    with self.subTest(name=name, rooted=rooted):
                        before = open_descriptors()
                        try:
                            if rooted:
                                result = doctor.read_rooted(root, name, limit=10)
                            else:
                                result = doctor.read_text(root / name, limit=10)
                            self.assertIsNone(result)
                            self.assertEqual(open_descriptors(), before)
                        finally:
                            # Release leaks from a failing implementation so later cases stay independent.
                            for descriptor in open_descriptors() - before:
                                os.close(int(descriptor))

    def test_failed_command_does_not_return_stderr(self):
        result = subprocess.CompletedProcess([], 1, stdout="secret", stderr="private-key=secret")
        with patch.object(doctor.subprocess, "run", return_value=result):
            self.assertIsNone(doctor.command(["tool"]))

    def test_only_allowlisted_systemd_properties_are_returned(self):
        with patch.object(doctor, "command", return_value="User=app\nEnvironment=TOKEN=secret\nMainPID=0"):
            self.assertEqual(doctor.properties("app.service"), {"User": "app", "MainPID": "0"})


PEER = "peer-public-key="
CHAINS = {"nftables": [{"chain": {"family": "inet", "table": "vpnc", "name": c, "type": "filter",
                                  "hook": c, "policy": "drop"}} for c in ("input", "output", "forward")]}


def link(name, kind=None, mtu=1420, up=True):
    item = {"ifname": name, "mtu": mtu, "flags": ["UP"] if up else []}
    return item | ({"linkinfo": {"info_kind": kind}} if kind else {})


class InspectTests(unittest.TestCase):
    """Run inspect() against a fake host. Keys match substrings of the joined command."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        snapshot = pathlib.Path(directory.name) / "policy.json"
        snapshot.write_text(json.dumps(CHAINS))
        self.expected = {
            "interface": "wg0", "interfaceKind": "wireguard", "mtu": None, "hostLinkInterface": "vn-test",
            "dns": {"mode": "strict", "servers": ["10.0.0.1"]}, "ipv6": "disable", "hostPorts": [8080],
            "securityProfile": "balanced", "servicePolicy": "enforced", "endpointPinning": False,
            "fwMark": None, "policySnapshot": str(snapshot), "services": [], "resolverServices": [],
            "sockets": [], "peers": [{"keyHash": doctor.hashlib.sha256(PEER.encode()).hexdigest(),
                                      "allowedIPs": ["0.0.0.0/0"]}],
        }
        self.host = {
            "@systemctl@ show": "ActiveState=active",
            "inet vpnc": json.dumps(CHAINS),
            "-d link show": json.dumps([link("lo"), link("wg0", "wireguard"), link("vn-test", "veth")]),
            "-6 -j route": "[]",
            "-j route": json.dumps([{"dst": "default", "dev": "wg0"}]),
            "@cat@": "1\n1\n1\n1\n1",
            "latest-handshakes": f"{PEER} 0",
            "allowed-ips": f"{PEER} 0.0.0.0/0",
            "fwmark": "0x10",
        }

    def inspect(self, exists=True):
        def command(args):
            joined = " ".join(args)
            return next((v for k, v in self.host.items() if k in joined), None)
        with (
            patch.object(doctor.Path, "exists", return_value=exists),
            patch.object(doctor.os.path, "isdir", return_value=True),
            patch.object(doctor, "command", side_effect=command) as calls,
        ):
            report = doctor.inspect("test", self.expected)
        self.commands = [" ".join(call.args[0]) for call in calls.call_args_list]
        return report

    def test_healthy_namespace_has_ok_verdict_and_readable_text(self):
        report = self.inspect()
        self.assertEqual(report["problems"], [])
        self.assertEqual(report["verdict"], "ok")
        self.assertTrue(report["ipv6Disabled"])
        text = doctor.render(report)
        self.assertTrue(text.startswith("test: OK\n"))
        self.assertIn("service policy enforced", text)
        self.assertIn("host TCP 8080", text)
        self.assertIn("handshakes: never", text)
        for raw in ("True", "False", "None", "["):
            self.assertNotIn(raw, text)

    def test_problems_carry_a_remediation_hint_in_text(self):
        self.host["inet vpnc"] = json.dumps({"nftables": CHAINS["nftables"] + [
            {"rule": {"chain": "output", "expr": [{"accept": None}]}}]})
        report = self.inspect()
        self.assertEqual([p["code"] for p in report["problems"]], ["firewall"])
        self.assertEqual(report["issues"], [report["problems"][0]["message"]])
        text = doctor.render(report)
        self.assertTrue(text.startswith("test: 1 problem\n"))
        self.assertIn("    fix: systemctl restart vpn-confinement-netns@test", text)

    def test_missing_namespace_does_not_cascade(self):
        self.host["@systemctl@ show"] = "ActiveState=failed"
        report = self.inspect(exists=False)
        self.assertFalse(report["defaultDropChainsPresent"])
        self.assertEqual(report["reachability"], "not probed")
        self.assertEqual(sorted(p["code"] for p in report["problems"]), ["namespace", "unit", "unit"])
        self.assertFalse(any("netns exec" in c for c in self.commands))

    def test_unexpected_interfaces_and_kinds_are_reported(self):
        self.host["-d link show"] = json.dumps([
            link("lo"), link("wg0", "dummy"), link("vn-test", "veth"), link("eth9", "veth"),
            link("sit0", "sit", up=False), link("gre0", "gre"), link("bad\x1b[2J", "dummy"),
        ])
        report = self.inspect()
        messages = report["issues"]
        self.assertIn("unexpected interfaces in namespace: 'bad\\x1b[2J', eth9, gre0", messages)
        self.assertIn("interface wg0 has kind dummy, expected wireguard", messages)
        self.host["-d link show"] = json.dumps([link("lo"), link("wg0", "wireguard")])
        self.assertIn("interface vn-test is missing", self.inspect()["issues"])

    def test_enabled_ipv6_sysctl_is_reported(self):
        self.host["@cat@"] = "1\n0\n1\n1\n1"
        report = self.inspect()
        self.assertFalse(report["ipv6Disabled"])
        self.assertIn("IPv6 is not disabled on every namespace interface", report["issues"])
        cat = next(c for c in self.commands if "@cat@" in c)
        for name in ("all", "default", "lo", "wg0", "vn-test"):
            self.assertIn(f"/proc/sys/net/ipv6/conf/{name}/disable_ipv6", cat)
        self.expected["ipv6"] = "tunnel"
        self.assertIsNone(self.inspect()["ipv6Disabled"])

    def test_fwmark_must_match_the_pinning_mark(self):
        self.expected["fwMark"] = 16
        self.assertEqual(self.inspect()["problems"], [])
        for installed in ("off", "0x11", None):
            with self.subTest(installed=installed):
                self.host["fwmark"] = installed
                self.assertIn("fwmark", [p["code"] for p in self.inspect()["problems"]])

    def test_mtu_is_checked_against_configuration_and_ipv6_minimum(self):
        self.expected["mtu"] = 1380
        self.assertIn("wg0 MTU is 1420, configured 1380", self.inspect()["issues"])
        self.expected |= {"mtu": None, "ipv6": "tunnel"}
        self.host["-d link show"] = json.dumps([link("lo"), link("wg0", "wireguard", 1200),
                                                link("vn-test", "veth")])
        self.assertIn("wg0 MTU 1200 is below the IPv6 minimum of 1280", self.inspect()["issues"])

    def test_missing_peers_and_routes_are_reported(self):
        self.host |= {"-j route": "[]", "latest-handshakes": "", "allowed-ips": ""}
        issues = self.inspect()["issues"]
        self.assertIn("no WireGuard peers installed", issues)
        self.assertIn("no usable route through the configured WireGuard interface", issues)

    def test_changed_allowed_ips_are_reported(self):
        self.host["allowed-ips"] = f"{PEER} 10.0.0.0/8"
        issues = self.inspect()["issues"]
        self.assertIn("installed WireGuard allowed IPs do not match configuration", issues)
        self.assertNotIn("installed WireGuard peers do not match configuration", issues)

    def test_unexpected_route_is_reported_without_exposing_keys(self):
        self.host["-j route"] = json.dumps([{"dst": "default", "dev": "eth0"}, {"dst": "default", "dev": "wg0"}])
        report = self.inspect()
        self.assertIn("default route does not use the configured WireGuard interface", report["issues"])
        self.assertEqual(report["handshakeAgesSeconds"], [None])
        self.assertNotIn(PEER, json.dumps(report) + doctor.render(report))
        wg_queries = {c.split()[-1] for c in self.commands if " @wg@ " in c}
        self.assertEqual(wg_queries, {"latest-handshakes", "allowed-ips"})

    def test_missing_wireguard_interface_skips_peer_checks(self):
        self.host |= {"latest-handshakes": None}
        codes = [p["code"] for p in self.inspect()["problems"]]
        self.assertIn("wireguard", codes)
        self.assertNotIn("peers", codes)

    def test_loaded_host_activation_socket_is_reported(self):
        self.expected["services"] = ["app"]
        self.host = {"@systemctl@ show app.service": "NetworkNamespacePath=/run/netns/test\n"
                     "TriggeredBy=packaged.socket",
                     "@systemctl@ show packaged.socket": "NetworkNamespacePath="} | self.host
        self.assertIn("packaged.socket: unexpected or unreadable namespace path", self.inspect()["issues"])

    def test_resolvers_are_checked_where_the_module_binds_resolv_conf(self):
        self.expected["services"] = ["bound", "unbound"]
        self.host = {"@systemctl@ show bound.service": f"MainPID={os.getpid()}\nNetworkNamespacePath=/run/netns/test",
                     "@systemctl@ show unbound.service": f"MainPID={os.getpid()}\nNetworkNamespacePath=/run/netns/test",
                     } | self.host
        own = os.stat("/proc/self/ns/net")
        with (
            patch.object(doctor.Path, "stat", return_value=own),
            patch.object(doctor, "read_rooted", return_value="nameserver 192.0.2.1\n"),
        ):
            self.assertEqual(self.inspect()["issues"], [])
            self.expected["resolverServices"] = ["bound"]
            self.assertEqual(self.inspect()["issues"], ["bound: resolver configuration missing or unexpected"])

    def test_main_prints_one_verdict_per_namespace_and_sets_status(self):
        report = self.inspect()
        broken = report | {"namespace": "other", "problems": [{"code": "x", "message": "m", "hint": "h"}]}
        output = io.StringIO()
        manifest = json.dumps({"namespaces": {"test": self.expected, "other": self.expected}})
        with (
            patch.object(doctor.sys, "argv", ["vpn-confinement-doctor"]),
            patch.object(doctor.os, "geteuid", return_value=0),
            patch.object(doctor.Path, "read_text", return_value=manifest),
            patch.object(doctor, "inspect", side_effect=[broken, report]),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(doctor.main(), 1)
        lines = output.getvalue().splitlines()
        self.assertEqual([line for line in lines if not line.startswith(" ")], ["other: 1 problem", "test: OK"])
        self.assertNotIn("Reachability", output.getvalue())


if __name__ == "__main__":
    unittest.main()

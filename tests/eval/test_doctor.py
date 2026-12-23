"""Exercise doctor verdicts, root-cause grouping and the boundary around command output."""
import contextlib
import importlib.util
import io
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

PEER = "peer-public-key="
TABLE = "table inet vpnc {\n\tchain output {\n\t\ttype filter hook output priority filter; policy drop;\n\t}\n}"
GUARD = "table inet vpnc_host_link_test {\n\tchain forward {\n\t\tiifname \"vh-test\" drop\n\t}\n}"
PIN = "table inet vpnc_pin_test {\n\tchain output {\n\t}\n}"


def link(name, kind=None, up=True):
    info = {"linkinfo": {"info_kind": kind}} if kind else {}
    return {"ifname": name, "mtu": 1420, "flags": ["UP"] if up else []} | info


class BoundaryTests(unittest.TestCase):
    def test_failed_command_does_not_return_stderr(self):
        result = subprocess.CompletedProcess([], 1, stdout="secret", stderr="private-key=secret")
        with patch.object(doctor.subprocess, "run", return_value=result):
            self.assertIsNone(doctor.command(["tool"]))

    def test_only_allowlisted_systemd_properties_are_returned(self):
        with patch.object(doctor, "command", return_value="User=app\nEnvironment=TOKEN=secret\nMainPID=0"):
            self.assertEqual(doctor.properties("app.service"), {"MainPID": "0"})

    def test_rooted_stat_resolves_absolute_symlinks_inside_the_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "etc").mkdir()
            (root / "run").mkdir()
            (root / "run/resolver").write_text("nameserver 10.0.0.1\n")
            (root / "etc/resolv.conf").symlink_to("/run/resolver")
            found = doctor.rooted_stat(str(root), "/etc/resolv.conf")
            self.assertTrue(doctor.same_file(found, os.stat(root / "run/resolver")))
            (root / "etc/resolv.conf").unlink()
            (root / "etc/resolv.conf").symlink_to("../../../../resolver")
            self.assertIsNone(doctor.rooted_stat(str(root), "/etc/resolv.conf"))
            (root / "resolver").write_text("inside")
            found = doctor.rooted_stat(str(root), "/etc/resolv.conf")
            self.assertTrue(doctor.same_file(found, os.stat(root / "resolver")))


class InspectTests(unittest.TestCase):
    """Run inspect() against a fake host. Keys match substrings of the joined command."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        for path in ("netns", "proc/sys/net/ipv6", "proc/1/root/etc", "proc/1/root/run"):
            (self.root / path).mkdir(parents=True)
        (self.root / "netns/test").symlink_to("/proc/self/ns/net")
        (self.root / "proc/1/ns").mkdir()
        (self.root / "proc/1/ns/net").symlink_to("/proc/self/ns/net")
        self.resolv = self.root / "proc/1/root/run/resolv.conf"
        self.resolv.write_text("nameserver 10.0.0.1\n")
        (self.root / "proc/1/root/etc/resolv.conf").symlink_to("/run/resolv.conf")
        self.key = self.root / "wg.key"
        self.key.touch(mode=0o600)
        for name, value in (("PROC", self.root / "proc"), ("NETNS", self.root / "netns")):
            patcher = patch.object(doctor, name, str(value))
            patcher.start()
            self.addCleanup(patcher.stop)
        self.expected = {
            "interface": "wg0", "interfaceKind": "wireguard", "hostLinkInterface": "vn-test",
            "dns": "strict", "ipv6": "disable", "publishedPorts": {"tcp": [8080], "udp": [53]},
            "securityProfile": "balanced", "servicePolicy": "enforced",
            "tables": {"namespace": "/ns.nft", "endpoint": None, "hostLink": "/host.nft"},
            "endpointTable": "vpnc_pin_test", "socketNamespace": None,
            "keyFiles": [str(self.key)], "allowInsecureKeyMaterial": False,
            "host": {
                "nsAddressIPv4": "169.254.1.2", "hostAddressIPv4": "169.254.1.1",
                "interface": "vh-test", "forwardTable": "vpnc_host_link_test",
            },
            "services": [], "resolvConf": str(self.resolv), "sockets": [], "helperSockets": [], "exceptions": [],
            "peers": [{"keyHash": doctor.hashlib.sha256(PEER.encode()).hexdigest(), "allowedIPs": ["0.0.0.0/0"]}],
        }
        # Ordered: the first matching key answers. The expected tables are the
        # ruleset files loaded under unshare; the live ones are listed by name.
        self.host = {
            "/ns.nft": TABLE, "/host.nft": GUARD, "/pin.nft": PIN,
            "inet vpnc_host_link_test": GUARD, "inet vpnc_pin_test": PIN, "inet vpnc": TABLE,
            "@systemctl@ show": "ActiveState=active",
            "-d link show": json.dumps([link("lo"), link("wg0", "wireguard"), link("vn-test", "veth")]),
            "-6 -j route": "[]",
            "-j route": json.dumps([{"dst": "default", "dev": "wg0"}]),
            "@cat@": "1\n1\n1\n1\n1",
            "latest-handshakes": f"{PEER} 0",
            "allowed-ips": f"{PEER} 0.0.0.0/0",
        }

    def answer(self, key, value):
        """Answer commands containing key before every other rule."""
        self.host = {key: value} | {k: v for k, v in self.host.items() if k != key}

    def service(self, name, properties):
        self.expected["services"] = sorted({*self.expected["services"], name})
        self.answer(f"show {name}.service", properties)

    def inspect(self):
        def command(args):
            joined = " ".join(map(str, args))
            return next((v for k, v in self.host.items() if k in joined), None)
        with patch.object(doctor, "command", side_effect=command) as calls:
            report = doctor.inspect("test", self.expected)
        self.commands = [" ".join(map(str, call.args[0])) for call in calls.call_args_list]
        return report

    def problems(self):
        return [(p["code"], p["severity"], p["message"], p["hint"]) for p in self.inspect()["problems"]]

    def notes(self):
        return [p["note"] for p in self.inspect()["problems"]]

    def test_healthy_namespace_has_ok_verdict_and_readable_text(self):
        self.service("app", "ActiveState=active\nMainPID=1")
        self.expected["exceptions"] = ["app: vpn.allowRoot", "connectToHost.tcp 8989: reaches the host"]
        report = self.inspect()
        self.assertEqual(report["problems"], [])
        self.assertEqual((report["firewall"], report["hostForwardGuard"]), ("match", "match"))
        self.assertTrue(report["ipv6Disabled"])
        self.assertEqual(report["services"]["app"]["resolvConfBound"], True)
        text = doctor.render(report)
        self.assertTrue(text.startswith("test: OK\n"))
        for line in (
            "host link: namespace 169.254.1.2, host 169.254.1.1; published TCP 8080, UDP 53",
            "exception: connectToHost.tcp 8989", "exception: app: vpn.allowRoot",
            "service app: active, in namespace", "handshakes: never",
        ):
            self.assertIn(line, text)
        for raw in ("True", "False", "None", "["):
            self.assertNotIn(raw, text)
        self.assertIn("@unshare@ --net", " ".join(self.commands))

    def test_flushed_or_changed_firewall_is_critical_with_a_table_reload(self):
        for live, word in ((None, "missing: traffic is not filtered"), (TABLE.replace("drop", "accept"), "differs")):
            with self.subTest(word=word):
                self.host["inet vpnc"] = live
                [(code, severity, message, hint)] = self.problems()
                self.assertEqual((code, severity), ("firewall", "critical"))
                self.assertIn(word, message)
                self.assertEqual(hint, "ip netns exec test @nft@ -f /ns.nft")
        text = doctor.render(self.inspect())
        self.assertTrue(text.startswith("test: 1 problem, 1 critical\n  "))
        # Prose stays off the fix line, so the line can be pasted into a shell.
        self.assertIn("\n    note: This replaces only this table.\n    fix: ip netns exec test @nft@ -f /ns.nft", text)

    def test_stopped_tunnel_is_one_problem_that_starts_everything(self):
        self.service("app", "ActiveState=inactive\nWantedBy=multi-user.target")
        self.expected["sockets"] = ["web"]
        (self.root / "netns/test").unlink()
        self.answer("show wireguard-wg0", "ActiveState=failed")
        self.answer("show vpn-confinement-netns", "ActiveState=inactive")
        self.answer("show web.socket", "ActiveState=inactive")
        [(code, _, message, hint)] = self.problems()
        self.assertEqual(code, "tunnel")
        self.assertEqual(message, "tunnel is down: wireguard-wg0 is failed")
        self.assertEqual(
            hint, "systemctl start wireguard-wg0 app web.socket || journalctl -b -u wireguard-wg0")
        self.assertFalse(any("netns exec" in c for c in self.commands))

    def test_missing_key_replaces_the_tunnel_problem(self):
        self.key.unlink()
        self.answer("show wireguard-wg0", "ActiveState=failed")
        [(code, _, message, hint)] = self.problems()
        self.assertEqual(code, "key")
        self.assertIn("is missing, so wireguard-wg0 cannot start", message)
        self.assertEqual(hint, "systemctl start wireguard-wg0")

    def test_exposed_key_is_critical_unless_acknowledged(self):
        self.key.chmod(0o644)
        self.assertEqual([p[:2] for p in self.problems()], [("key", "critical")])
        self.expected["allowInsecureKeyMaterial"] = True
        self.assertEqual(self.problems(), [])

    def test_namespace_removed_outside_systemd_never_restarts_only_a_service(self):
        self.service("app", "ActiveState=active\nMainPID=1")
        (self.root / "netns/test").unlink()
        [(code, _, _, hint)] = self.problems()
        self.assertEqual(code, "namespace")
        self.assertEqual(hint, "systemctl restart vpn-confinement-netns@test && systemctl start wireguard-wg0 app")
        self.assertEqual(self.notes(), ["This restarts WireGuard and every confined service."])

    def test_changing_units_suppress_every_other_check(self):
        self.service("job", "ActiveState=activating\nType=oneshot")
        self.assertEqual(self.problems(), [])
        self.answer("show vpn-confinement-netns", "ActiveState=activating")
        self.key.unlink()
        [(code, _, message, _)] = self.problems()
        self.assertEqual((code, message), ("changing", "units are changing state: vpn-confinement-netns@test"))
        self.assertEqual(len(self.commands), 3)

    def test_service_state_counts_toward_the_verdict(self):
        cases = {
            "ActiveState=failed": ("app failed", "journalctl -b -u app"),
            "ActiveState=activating\nSubState=auto-restart": ("app keeps failing and restarting", None),
            "ActiveState=inactive\nWantedBy=multi-user.target": ("app is stopped", "systemctl start app"),
            "ActiveState=inactive\nWantedBy=multi-user.target\nTriggeredBy=app.socket": None,
            "ActiveState=inactive\nWantedBy=multi-user.target\nType=oneshot": None,
            "ActiveState=inactive": None,
        }
        for properties, expected in cases.items():
            with self.subTest(properties=properties):
                self.answer("show app.socket", f"NetworkNamespacePath={self.root}/netns/test")
                self.service("app", properties)
                problems = [p for p in self.problems() if p[0] == "service"]
                self.assertEqual([p[2] for p in problems], [expected[0]] if expected else [])
                if expected and expected[1]:
                    self.assertEqual(problems[0][3], expected[1])

    def test_process_outside_namespace_and_wrong_resolver_are_critical(self):
        (self.root / "proc/1/ns/net").unlink()
        (self.root / "proc/1/ns/net").symlink_to("/proc/self/ns/user")
        self.service("app", "ActiveState=active\nMainPID=1")
        self.expected["resolvConf"] = str(self.key)
        self.assertEqual([p[:3] for p in self.problems()], [
            ("service", "critical", "app runs outside the namespace"),
            ("dns", "critical", "app does not see the namespace resolv.conf")])

    def test_unexpected_interfaces_and_kinds_are_reported(self):
        self.expected["ipv6"] = "tunnel"
        self.host["-d link show"] = json.dumps([
            link("lo"), link("wg0", "dummy"), link("vn-test", "veth"), link("eth9", "veth"),
            link("sit0", "sit", up=False), link("gre0", "gre"), link("bad\x1b[2J", "dummy"),
        ])
        messages = [p[2] for p in self.problems()]
        self.assertIn("unexpected interfaces in namespace: 'bad\\x1b[2J', eth9, gre0", messages)
        self.assertIn("interface wg0 has kind dummy, expected wireguard", messages)
        self.host["-d link show"] = json.dumps([link("lo"), link("wg0", "wireguard")])
        self.assertEqual([p[2] for p in self.problems()], ["interface vn-test is missing"])

    def test_missing_wireguard_interface_suppresses_route_and_peer_checks(self):
        self.expected["ipv6"] = "tunnel"
        self.host["-d link show"] = json.dumps([link("lo"), link("vn-test", "veth")])
        [(code, _, _, hint)] = self.problems()
        self.assertEqual(code, "wireguard")
        self.assertEqual(hint, "systemctl restart wireguard-wg0 && systemctl start wireguard-wg0")
        self.assertEqual(self.notes(), ["This restarts every confined service."])
        self.assertFalse(any("@wg@" in c or "route" in c for c in self.commands))

    def test_host_forward_guard_and_pinning_tables_are_compared(self):
        self.expected["tables"]["endpoint"], self.expected["socketNamespace"] = "/pin.nft", "outer"
        self.assertEqual(self.problems(), [])
        self.assertIn("@ip@ netns exec outer @nft@ --stateless list table inet vpnc_pin_test", self.commands)
        self.host |= {"inet vpnc_host_link_test": None, "inet vpnc_pin_test": PIN + " "}
        self.assertEqual([(p[0], p[1], p[3]) for p in self.problems()], [
            ("hostlink", "critical", "@nft@ -f /host.nft"),
            ("pinning", "critical", "ip netns exec outer @nft@ -f /pin.nft")])

    def test_enabled_ipv6_sysctl_is_reported(self):
        self.host["@cat@"] = "1\n0\n1\n1\n1"
        self.assertEqual([p[2] for p in self.problems()], ["IPv6 is not disabled on every namespace interface"])
        cat = next(c for c in self.commands if "@cat@" in c)
        for name in ("all", "default", "lo", "wg0", "vn-test"):
            self.assertIn(f"/sys/net/ipv6/conf/{name}/disable_ipv6", cat)
        self.expected["ipv6"] = "tunnel"
        self.assertIsNone(self.inspect()["ipv6Disabled"])

    def test_wireguard_state_must_match_configuration(self):
        cases = {
            "peers": ({"latest-handshakes": "", "allowed-ips": "", "-j route": "[]"}, "peers"),
            "allowed IPs": ({"allowed-ips": f"{PEER} 10.0.0.0/8"}, "peers"),
            "route": (
                {"-j route": json.dumps([{"dst": "default", "dev": "eth0"}, {"dst": "default", "dev": "wg0"}])},
                "routes",
            ),
        }
        self.assertEqual(self.problems(), [])
        for name, (changes, code) in cases.items():
            with self.subTest(name=name):
                saved = dict(self.host)
                self.host |= changes
                report = self.inspect()
                self.assertIn(code, [p["code"] for p in report["problems"]])
                self.assertNotIn(PEER, json.dumps(report) + doctor.render(report))
                self.host = saved
        wg_queries = {c.split()[-1] for c in self.commands if " @wg@ " in c}
        self.assertEqual(wg_queries, {"latest-handshakes", "allowed-ips"})

    def test_activation_socket_outside_namespace_is_reported(self):
        self.service("app", "ActiveState=active\nTriggeredBy=packaged.socket")
        self.answer("show packaged.socket", "NetworkNamespacePath=")
        self.assertEqual([p[2] for p in self.problems()], ["packaged.socket listens outside the namespace"])
        # connectToHost listeners are wanted by the WireGuard unit and must be active.
        host = "vpn-confinement-host@test-8989"
        self.expected["helperSockets"] = [host]
        properties = f"ActiveState=inactive\nWantedBy=wireguard-wg0.service\nNetworkNamespacePath={self.root}/netns/test"
        self.answer(f"show {host}.socket", properties)
        stopped = ("socket", "degraded", f"{host}.socket is stopped", f"systemctl start {host}.socket")
        self.assertIn(stopped, self.problems())

    def test_main_prints_one_verdict_per_namespace_and_sets_status(self):
        report = self.inspect()
        broken = report | {"namespace": "other", "problems": [
            {"code": "x", "severity": "degraded", "message": "m", "hint": "h"}]}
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
        self.assertIn("  problem: m", lines)


if __name__ == "__main__":
    unittest.main()

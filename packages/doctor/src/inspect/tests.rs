//! Verdicts, root-cause grouping and the boundary around command output,
//! against a fake host.

use std::cell::RefCell;
use std::fs::{self, File, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::json;

use super::*;
use crate::host;
use crate::manifest::{PublishedPort, Tools};
use crate::report::to_json;

const PEER: &str = "peer-public-key=";
const TABLE: &str = "table inet wyrmhole {\n\tchain output {\n\t\ttype filter hook output priority filter; policy drop;\n\t}\n}";
const GUARD: &str =
    "table inet host-link-test {\n\tchain forward {\n\t\tiifname \"vh-test\" drop\n\t}\n}";
const PIN: &str = "table inet pinning-test {\n\tchain output {\n\t}\n}";

/// A directory that is removed when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let count = COUNT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("vpn-doctor-{}-{count}", process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn link(name: &str, kind: Option<&str>, up: bool) -> Value {
    json!({
        "ifname": name,
        "mtu": 1420,
        "flags": if up { vec!["UP"] } else { vec![] },
        "linkinfo": kind.map(|kind| json!({ "info_kind": kind })),
    })
}

struct Fake {
    dir: TempDir,
    config: Namespace,
    /// Ordered: the first key that a command contains answers it.
    answers: Vec<(String, Option<String>)>,
    commands: RefCell<Vec<String>>,
}

/// The parts of a problem that tests compare.
type Summary = (&'static str, Severity, String, String);

impl Fake {
    fn new() -> Self {
        let dir = TempDir::new();
        let root = &dir.0;
        for path in [
            "netns",
            "proc/sys/net/ipv6",
            "proc/1/ns",
            "proc/1/root/etc",
            "proc/1/root/run",
        ] {
            fs::create_dir_all(root.join(path)).unwrap();
        }
        symlink("/proc/self/ns/net", root.join("netns/test")).unwrap();
        symlink("/proc/self/ns/net", root.join("proc/1/ns/net")).unwrap();
        let resolv_conf = root.join("proc/1/root/run/resolv.conf");
        fs::write(&resolv_conf, "nameserver 10.0.0.1\n").unwrap();
        symlink("/run/resolv.conf", root.join("proc/1/root/etc/resolv.conf")).unwrap();
        let key = root.join("wg.key");
        File::create(&key).unwrap();
        fs::set_permissions(&key, Permissions::from_mode(0o600)).unwrap();

        let config = serde_json::from_value(json!({
            "allowInsecureKeyMaterial": false,
            "configFile": null,
            "containers": [],
            "dns": "strict",
            "exceptions": [],
            "forwardedPortsSet": null,
            "helperSockets": [],
            "hostLink": {
                "hostAddressIPv4": "169.254.1.1",
                "hostInterface": "vh-test",
                "nsAddressIPv4": "169.254.1.2",
                "nsInterface": "vn-test",
            },
            "interface": "wg0",
            "interfaceKind": "wireguard",
            "ipv6": "disable",
            "keyFiles": [key],
            "peers": [{ "allowedIPs": ["0.0.0.0/0"], "keyHash": key_hash(PEER) }],
            "publishedPorts": [
                { "to": "host", "protocol": "tcp", "port": 8080, "hostPort": null, "socket": null },
                { "to": "host", "protocol": "udp", "port": 53, "hostPort": null, "socket": null },
            ],
            "resolvConf": resolv_conf,
            "securityProfile": "balanced",
            "servicePolicy": "enforced",
            "services": [],
            "socketNamespace": null,
            "sockets": [],
            "tables": {
                "endpointPinning": null,
                "hostLink": { "name": "host-link-test", "file": "/host.nft" },
                "namespace": { "name": "wyrmhole", "file": "/ns.nft" },
            },
            "units": {
                "configFile": null,
                "endpointPinning": null,
                "endpointResolver": null,
                "portForwarding": null,
                "netns": "netns@test",
                "wireguard": "wireguard-wg0",
            },
        }))
        .unwrap();
        let mut fake = Self {
            dir,
            config,
            answers: Vec::new(),
            commands: RefCell::default(),
        };
        // The expected tables are the ruleset files loaded under unshare; the
        // live ones are listed by name.
        for (key, answer) in [
            ("/ns.nft", TABLE.into()),
            ("/host.nft", GUARD.into()),
            ("/pin.nft", PIN.into()),
            ("inet host-link-test", GUARD.into()),
            ("inet pinning-test", PIN.into()),
            ("inet wyrmhole", TABLE.into()),
            ("@systemctl@ show", "ActiveState=active".into()),
            ("-6 -j route", "[]".to_owned()),
            (
                "-j route",
                json!([{ "dst": "default", "dev": "wg0" }]).to_string(),
            ),
            ("@cat@", "1\n1\n1\n1\n1".into()),
            ("latest-handshakes", format!("{PEER}\t0")),
            ("allowed-ips", format!("{PEER}\t0.0.0.0/0")),
        ] {
            fake.answers.push((key.into(), Some(answer)));
        }
        fake.links(&[
            link("lo", None, true),
            link("wg0", Some("wireguard"), true),
            link("vn-test", Some("veth"), true),
        ]);
        fake
    }

    fn path(&self, path: &str) -> PathBuf {
        self.dir.0.join(path)
    }

    /// Answers commands containing `key` before every other rule.
    fn answer<'a>(&mut self, key: &str, value: impl Into<Option<&'a str>>) {
        self.answers.retain(|(known, _)| known != key);
        self.answers
            .insert(0, (key.into(), value.into().map(Into::into)));
    }

    /// Changes an answer without changing its rank.
    fn replace<'a>(&mut self, key: &str, value: impl Into<Option<&'a str>>) {
        let answer = self.answers.iter_mut().find(|(known, _)| known == key);
        answer.unwrap().1 = value.into().map(Into::into);
    }

    fn links(&mut self, links: &[Value]) {
        self.answer("-d link show", &*json!(links).to_string());
    }

    fn service(&mut self, name: &str, properties: &str) {
        if !self.config.services.iter().any(|known| known == name) {
            self.config.services.push(name.into());
        }
        self.answer(&format!("show {name}.service"), properties);
    }

    fn inspect<T>(&self, check: impl FnOnce(&Report) -> T) -> T {
        self.commands.borrow_mut().clear();
        let run = |argv: &[&str]| {
            let command = argv.join(" ");
            let answer = self.answers.iter().find(|(key, _)| command.contains(key));
            let answer = answer.and_then(|(_, answer)| answer.clone());
            self.commands.borrow_mut().push(command);
            answer
        };
        let host = Host {
            tools: Tools {
                cat: "@cat@".into(),
                ip: "@ip@".into(),
                nft: "@nft@".into(),
                sh: "@sh@".into(),
                systemctl: "@systemctl@".into(),
                unshare: "@unshare@".into(),
                wg: "@wg@".into(),
            },
            run: &run,
            proc: self.path("proc"),
            netns: self.path("netns"),
        };
        check(&inspect(&host, "test", &self.config))
    }

    fn problems(&self) -> Vec<Summary> {
        let summary = |p: &Problem| (p.code, p.severity, p.message.clone(), p.hint.clone());
        self.inspect(|report| report.problems.iter().map(summary).collect())
    }

    /// The only problem.
    fn problem(&self) -> Summary {
        let mut problems = self.problems();
        assert_eq!(problems.len(), 1, "{problems:#?}");
        problems.remove(0)
    }

    fn messages(&self) -> Vec<String> {
        self.problems().into_iter().map(|p| p.2).collect()
    }

    fn notes(&self) -> Vec<Option<String>> {
        self.inspect(|report| report.problems.iter().map(|p| p.note.clone()).collect())
    }

    fn ran(&self, part: &str) -> bool {
        self.commands.borrow().iter().any(|c| c.contains(part))
    }
}

#[test]
fn failed_commands_return_nothing() {
    let sh = |script| host::run(&["sh", "-c", script]);
    assert_eq!(sh("echo ' ok '; echo secret >&2").as_deref(), Some("ok"));
    assert_eq!(sh("echo secret; echo private-key=secret >&2; exit 1"), None);
    assert_eq!(sh(r"printf '\377'"), None);
    assert_eq!(host::run(&["/nonexistent"]), None);
}

#[test]
fn only_known_systemd_properties_are_kept() {
    let unit = Unit::parse("User=app\nEnvironment=TOKEN=secret\nMainPID=7\nWantedBy=");
    let expected = Unit {
        active: "unknown".into(),
        main_pid: 7,
        ..Unit::default()
    };
    assert_eq!(unit, expected);
}

#[test]
fn paths_resolve_inside_the_process_root() {
    let dir = TempDir::new();
    let root = dir.0.join("root");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("run")).unwrap();
    // The same names exist outside the root, so an escape would find a file.
    fs::write(dir.0.join("resolver"), "outside").unwrap();
    fs::write(root.join("run/resolver"), "inside").unwrap();
    let conf = root.join("etc/resolv.conf");
    let resolve = || file_id_in_root(&root, "/etc/resolv.conf");

    symlink("/run/resolver", &conf).unwrap();
    assert_eq!(resolve(), file_id(&root.join("run/resolver")));

    fs::remove_file(&conf).unwrap();
    symlink("../../../../resolver", &conf).unwrap();
    assert_eq!(resolve(), None);
    fs::write(root.join("resolver"), "inside").unwrap();
    assert_eq!(resolve(), file_id(&root.join("resolver")));

    fs::remove_file(&conf).unwrap();
    symlink("resolv.conf", &conf).unwrap();
    assert_eq!(resolve(), None);
}

#[test]
fn networks_are_compared_by_value() {
    let parse = |values: &[&str]| networks(values.iter().copied());
    assert_eq!(
        parse(&["10.1.2.3/8", "::/0", "fd00::1"]),
        parse(&["fd00::1/128", "10.0.0.0/8", "::1/0"])
    );
    assert_ne!(parse(&["10.0.0.0/8"]), parse(&["10.0.0.0/9"]));
    assert_eq!(parse(&["(none)"]), Some(vec![]));
    for invalid in ["10.0.0.0/33", "::/129", "10.0.0.0/", "wg0", ""] {
        assert_eq!(parse(&[invalid]), None, "{invalid}");
    }
}

#[test]
fn healthy_namespace_has_ok_verdict_and_readable_text() {
    let mut fake = Fake::new();
    fake.service("app", "ActiveState=active\nMainPID=1");
    fake.config.exceptions = vec![
        "app: vpn.allowRoot".into(),
        "connectToHost.tcp 8989: reaches the host".into(),
    ];
    fake.inspect(|report| {
        assert!(report.problems.is_empty(), "{:#?}", report.problems);
        assert_eq!(report.verdict, Verdict::Ok);
        assert_eq!(report.firewall, Some(TableState::Match));
        assert_eq!(report.host_forward_guard, Some(TableState::Match));
        assert_eq!(report.ipv6_disabled, Some(true));
        assert_eq!(report.services["app"].resolv_conf_bound, Some(true));
        assert_eq!(
            report.to_string(),
            "test: OK\n  \
             wg0; balanced profile; service policy enforced; DNS strict; IPv6 disable\n  \
             host link: namespace 169.254.1.2, host 169.254.1.1\n  \
             published to host: TCP 8080, UDP 53\n  \
             exception: app: vpn.allowRoot\n  \
             exception: connectToHost.tcp 8989: reaches the host\n  \
             service app: active, in namespace\n  \
             handshakes: never"
        );
    });
    assert!(fake.ran("@unshare@ --net"));
}

#[test]
fn flushed_or_changed_firewall_is_critical_with_a_table_reload() {
    let mut fake = Fake::new();
    let reload = "ip netns exec test @nft@ -f /ns.nft";
    let accept = TABLE.replace("drop", "accept");
    for (live, word) in [
        (None, "missing: traffic is not filtered"),
        (Some(&*accept), "differs"),
    ] {
        fake.replace("inet wyrmhole", live);
        let (code, severity, message, hint) = fake.problem();
        assert_eq!((code, severity), ("firewall", Critical));
        assert!(message.contains(word), "{message}");
        assert_eq!(hint, reload);
    }
    let text = fake.inspect(|report| report.to_string());
    assert!(text.starts_with("test: 1 problem, 1 critical\n  "));
    // Prose stays off the fix line, so the line can be pasted into a shell.
    assert!(text.contains(&format!(
        "\n    note: This replaces only this table.\n    fix: {reload}"
    )));
}

#[test]
fn stopped_tunnel_is_one_problem_that_starts_everything() {
    let mut fake = Fake::new();
    fake.service("app", "ActiveState=inactive\nWantedBy=multi-user.target");
    fake.config.sockets = vec!["web".into()];
    fs::remove_file(fake.path("netns/test")).unwrap();
    fake.answer("show wireguard-wg0", "ActiveState=failed");
    fake.answer("show netns", "ActiveState=inactive");
    fake.answer("show web.socket", "ActiveState=inactive");
    let (code, _, message, hint) = fake.problem();
    assert_eq!(code, "tunnel");
    assert_eq!(message, "tunnel is down: wireguard-wg0 is failed");
    assert_eq!(
        hint,
        "systemctl start wireguard-wg0 app web.socket || journalctl -b -u wireguard-wg0"
    );
    assert!(!fake.ran("netns exec"));
}

#[test]
fn missing_key_replaces_the_tunnel_problem() {
    let mut fake = Fake::new();
    fs::remove_file(fake.path("wg.key")).unwrap();
    fake.answer("show wireguard-wg0", "ActiveState=failed");
    let (code, _, message, hint) = fake.problem();
    assert_eq!(code, "key");
    assert!(message.contains("is missing, so wireguard-wg0 cannot start"));
    assert_eq!(hint, "systemctl start wireguard-wg0");
}

#[test]
fn exposed_key_is_critical_unless_acknowledged() {
    let mut fake = Fake::new();
    fs::set_permissions(fake.path("wg.key"), Permissions::from_mode(0o644)).unwrap();
    let (code, severity, ..) = fake.problem();
    assert_eq!((code, severity), ("key", Critical));
    fake.config.allow_insecure_key_material = true;
    assert_eq!(fake.problems(), []);
}

#[test]
fn namespace_removed_outside_systemd_never_restarts_only_a_service() {
    let mut fake = Fake::new();
    fake.service("app", "ActiveState=active\nMainPID=1");
    fs::remove_file(fake.path("netns/test")).unwrap();
    let (code, _, _, hint) = fake.problem();
    assert_eq!(code, "namespace");
    assert_eq!(
        hint,
        "systemctl restart netns@test && systemctl start wireguard-wg0 app"
    );
    assert_eq!(fake.notes(), [Some(RESTARTS_ALL.into())]);
}

#[test]
fn changing_units_suppress_every_other_check() {
    let mut fake = Fake::new();
    fake.service("job", "ActiveState=activating\nType=oneshot");
    assert_eq!(fake.problems(), []);
    fake.answer("show netns", "ActiveState=activating");
    fs::remove_file(fake.path("wg.key")).unwrap();
    let (code, _, message, _) = fake.problem();
    assert_eq!(code, "changing");
    assert_eq!(message, "units are changing state: netns@test");
    assert_eq!(fake.commands.borrow().len(), 3);
}

#[test]
fn service_state_counts_toward_the_verdict() {
    let mut fake = Fake::new();
    let netns = format!("NetworkNamespacePath={}", fake.path("netns/test").display());
    fake.answer("show app.socket", &*netns);
    let wanted = "ActiveState=inactive\nWantedBy=multi-user.target";
    for (properties, expected) in [
        (
            "ActiveState=failed",
            Some(("app failed", "journalctl -b -u app")),
        ),
        (
            "ActiveState=activating\nSubState=auto-restart",
            Some(("app keeps failing and restarting", "journalctl -b -u app")),
        ),
        (wanted, Some(("app is stopped", "systemctl start app"))),
        (&*format!("{wanted}\nTriggeredBy=app.socket"), None),
        (&*format!("{wanted}\nType=oneshot"), None),
        ("ActiveState=inactive", None),
    ] {
        fake.service("app", properties);
        let problems = fake.problems();
        let service: Vec<_> = problems
            .iter()
            .filter(|(code, ..)| *code == "service")
            .map(|(_, _, message, hint)| (&**message, &**hint))
            .collect();
        assert_eq!(service, Vec::from_iter(expected), "{properties}");
    }
}

#[test]
fn process_outside_namespace_and_wrong_resolver_are_critical() {
    let mut fake = Fake::new();
    let ns = fake.path("proc/1/ns/net");
    fs::remove_file(&ns).unwrap();
    symlink("/proc/self/ns/user", ns).unwrap();
    fake.service("app", "ActiveState=active\nMainPID=1");
    fake.config.resolv_conf = fake.config.key_files[0].clone();
    let problems = fake.problems();
    let summary: Vec<_> = problems.iter().map(|p| (p.0, p.1, &*p.2)).collect();
    assert_eq!(
        summary,
        [
            ("service", Critical, "app runs outside the namespace"),
            (
                "dns",
                Critical,
                "app does not see the namespace resolv.conf"
            ),
        ]
    );
}

#[test]
fn unexpected_interfaces_and_kinds_are_reported() {
    let mut fake = Fake::new();
    fake.config.ipv6 = "tunnel".into();
    fake.links(&[
        json!({}),
        link("lo", None, true),
        link("wg0", Some("dummy"), true),
        link("vn-test", Some("veth"), true),
        link("eth9", Some("veth"), true),
        link("sit0", Some("sit"), false),
        link("gre0", Some("gre"), true),
        link("bad\x1b[2J", Some("dummy"), true),
        link("é\u{9b}", Some("dummy"), true),
    ]);
    let messages = fake.messages();
    let unexpected = r#"unexpected interfaces in namespace: "bad\u{1b}[2J", eth9, gre0, "é\u{9b}""#;
    assert!(messages.iter().any(|m| m == unexpected), "{messages:#?}");
    let kind = "interface wg0 has kind dummy, expected wireguard";
    assert!(messages.iter().any(|m| m == kind), "{messages:#?}");
    let json = fake.inspect(|report| to_json(std::slice::from_ref(report)).unwrap());
    assert!(json.is_ascii() && !json.contains('\x1b'));
    assert!(serde_json::from_str::<Value>(&json).unwrap()[0]["interfaces"]["é\u{9b}"].is_object());

    fake.links(&[link("lo", None, true), link("wg0", Some("wireguard"), true)]);
    assert_eq!(fake.messages(), ["interface vn-test is missing"]);
}

#[test]
fn missing_wireguard_interface_suppresses_route_and_peer_checks() {
    let mut fake = Fake::new();
    fake.config.ipv6 = "tunnel".into();
    fake.links(&[link("lo", None, true), link("vn-test", Some("veth"), true)]);
    let (code, _, _, hint) = fake.problem();
    assert_eq!(code, "wireguard");
    assert_eq!(
        hint,
        "systemctl restart wireguard-wg0 && systemctl start wireguard-wg0"
    );
    assert_eq!(fake.notes(), [Some(RESTARTS_SERVICES.into())]);
    assert!(!fake.ran("@wg@") && !fake.ran("route"));
}

#[test]
fn host_forward_guard_and_pinning_tables_are_compared() {
    let mut fake = Fake::new();
    fake.config.tables.endpoint_pinning = Some(Table {
        name: "pinning-test".into(),
        file: "/pin.nft".into(),
    });
    fake.config.units.endpoint_pinning = Some("pinning@test".into());
    fake.config.socket_namespace = Some("outer".into());
    assert_eq!(fake.problems(), []);
    assert!(fake.ran("@ip@ netns exec outer @nft@ --stateless list table inet pinning-test"));
    fake.replace("inet host-link-test", None);
    fake.replace("inet pinning-test", &*format!("{PIN} "));
    let problems = fake.problems();
    let summary: Vec<_> = problems.iter().map(|p| (p.0, p.1, &*p.3)).collect();
    assert_eq!(
        summary,
        [
            ("hostlink", Critical, "@nft@ -f /host.nft"),
            ("pinning", Critical, "ip netns exec outer @nft@ -f /pin.nft"),
        ]
    );
}

#[test]
fn the_forwarded_port_is_shown_and_does_not_count_as_tampering() {
    let table = |set: &str, end: &str| {
        let set =
            format!("set forwarded_ports {{\n\t\ttype inet_service\n\t\tflags timeout\n{set}\t}}");
        format!("table inet wyrmhole {{\n\t{set}\n\tchain output {{\n\t}}\n}}{end}")
    };
    let mut fake = Fake::new();
    fake.config.forwarded_ports_set = Some("forwarded_ports".into());
    fake.config.units.port_forwarding = Some("port@test".into());
    let live = |fake: &mut Fake, elements: &str, end: &str| {
        let listing = table(elements, end);
        fake.replace("/ns.nft", &*table("", ""));
        fake.replace("inet wyrmhole", &*listing);
    };
    live(&mut fake, "\t\telements = { 53186 timeout 1m }\n", "");
    assert_eq!(fake.problems(), []);
    fake.inspect(|report| {
        assert_eq!(report.forwarded_port, Some(53186));
        assert!(
            report
                .to_string()
                .contains("forwarded by the provider: port 53186")
        );
        assert_eq!(report.units["port@test"], "active");
    });
    let codes = |fake: &Fake| -> Vec<_> { fake.problems().iter().map(|p| (p.0, p.1)).collect() };
    live(&mut fake, "", "");
    assert_eq!(codes(&fake), [("forwarding", Degraded)]);
    live(
        &mut fake,
        "\t\telements = { 22 timeout 1m,\n\t\t\t     53186 timeout 1m }\n",
        "",
    );
    assert_eq!(codes(&fake), [("forwarding", Critical)]);
    live(
        &mut fake,
        "\t\telements = { 53186 timeout 1m }\n",
        " accept",
    );
    assert_eq!(codes(&fake), [("firewall", Critical)]);

    // An unreadable set is not reported as a missing port.
    live(&mut fake, "", "");
    fake.answer("list set inet", None);
    fake.inspect(|report| {
        let [problem] = &*report.problems else {
            panic!("{report}");
        };
        assert!(problem.message.starts_with("cannot read"), "{report}");
        assert!(
            problem
                .hint
                .ends_with("list set inet wyrmhole forwarded_ports")
        );
    });
}

#[test]
fn a_container_is_the_child_of_its_monitor() {
    let mut fake = Fake::new();
    fake.config.containers = vec!["podman-app".into()];
    fake.answer("show podman-app.service", "ActiveState=active\nMainPID=7");
    let tasks = fake.path("proc/7/task/7");
    fs::create_dir_all(&tasks).unwrap();
    fs::write(tasks.join("children"), "1 ").unwrap();
    assert_eq!(fake.problems(), []);
    fake.inspect(|report| {
        assert_eq!(report.services["podman-app"].process_attached, Some(true));
    });
    // A child in another namespace.
    fs::write(tasks.join("children"), "8 ").unwrap();
    let codes: Vec<_> = fake.problems().iter().map(|p| (p.0, p.1)).collect();
    assert_eq!(codes, [("service", Critical), ("dns", Critical)]);
    // A monitor without a child: nothing was checked.
    fs::write(tasks.join("children"), "").unwrap();
    let codes: Vec<_> = fake.problems().iter().map(|p| (p.0, p.1)).collect();
    assert_eq!(codes, [("service", Degraded)]);
}

#[test]
fn enabled_ipv6_sysctl_is_reported() {
    let mut fake = Fake::new();
    let message = "IPv6 is not disabled on every namespace interface";
    for values in [Some("1\n0\n1\n1\n1"), Some("1\n1\n1\n1"), None] {
        fake.replace("@cat@", values);
        assert_eq!(fake.messages(), [message]);
    }
    for name in ["all", "default", "lo", "wg0", "vn-test"] {
        assert!(fake.ran(&format!("/sys/net/ipv6/conf/{name}/disable_ipv6")));
    }
    fake.config.ipv6 = "tunnel".into();
    assert_eq!(fake.inspect(|report| report.ipv6_disabled), None);
}

#[test]
fn wireguard_state_must_match_configuration() {
    let mut fake = Fake::new();
    assert_eq!(fake.problems(), []);
    let wg = fake
        .commands
        .borrow()
        .iter()
        .filter(|c| c.contains(" @wg@ "))
        .count();
    assert_eq!(wg, 2);
    assert!(fake.ran("allowed-ips") && fake.ran("latest-handshakes"));

    let default_route = json!([{ "dst": "default", "dev": "wg0" }]).to_string();
    let allowed = format!("{PEER}\t0.0.0.0/0");
    let narrow = format!("{PEER}\t10.0.0.0/8");
    let invalid = format!("{PEER}\tnot-a-network");
    let bypass = json!([{ "dst": "default", "dev": "eth0" }, { "dst": "default", "dev": "wg0" }])
        .to_string();
    for (key, value, healthy, code) in [
        ("allowed-ips", "", &allowed, "peers"),
        ("allowed-ips", &narrow, &allowed, "peers"),
        ("allowed-ips", &invalid, &allowed, "peers"),
        ("-j route", "[]", &default_route, "routes"),
        ("-j route", &bypass, &default_route, "routes"),
    ] {
        fake.replace(key, value);
        assert_eq!(fake.problem().0, code, "{key}: {value}");
        fake.inspect(|report| {
            let output = to_json(std::slice::from_ref(report)).unwrap() + &report.to_string();
            assert!(!output.contains(PEER), "{output}");
        });
        fake.replace(key, &**healthy);
    }
}

#[test]
fn a_provider_file_needs_only_resolved_endpoints() {
    let mut fake = Fake::new();
    let file = fake.config.key_files.remove(0);
    fake.config.config_file = Some(file.clone());
    fake.config.units.config_file = Some("config-file@test".into());
    fake.config.units.endpoint_resolver = Some("resolver@test".into());
    fake.config.peers.clear();
    // The resolver is skipped when the file has only addresses.
    fake.answer("show resolver@test.service", "ActiveState=inactive");
    fake.answer("show wg0 endpoints", &*format!("{PEER}\t192.0.2.1:51820"));
    assert_eq!(fake.problems(), []);

    fake.answer("show wg0 endpoints", &*format!("{PEER}\t(none)"));
    let (code, severity, _, hint) = fake.problem();
    assert_eq!((code, severity), ("endpoint", Degraded));
    assert_eq!(hint, "journalctl -b -u resolver@test");

    // A stale address still works for now, so only the unit tells.
    fake.answer("show wg0 endpoints", &*format!("{PEER}\t192.0.2.1:51820"));
    let restarting = "ActiveState=activating\nSubState=auto-restart";
    fake.answer("show resolver@test.service", restarting);
    let (code, _, message, _) = fake.problem();
    assert_eq!(code, "endpoint");
    assert!(message.starts_with("resolver@test keeps failing"));

    // A mistake in the file stops its unit, which everything needs.
    fake.answer("show config-file@test.service", "ActiveState=failed");
    let (code, _, message, _) = fake.problem();
    assert_eq!(code, "tunnel");
    assert_eq!(message, "tunnel is down: config-file@test is failed");

    fs::remove_file(&file).unwrap();
    let (code, _, message, _) = fake.problem();
    assert_eq!(code, "key");
    assert!(message.starts_with(&format!("provider file {file} is missing")));
    let note = fake.notes().remove(0).unwrap();
    assert!(note.starts_with("Save your provider's file at"), "{note}");
}

#[test]
fn a_missing_route_points_to_the_provider_file() {
    let mut fake = Fake::new();
    let file = fake.config.key_files.remove(0);
    fake.config.config_file = Some(file.clone());
    fake.replace("-j route", "[]");
    let note = fake.notes().remove(0).unwrap();
    assert!(
        note.starts_with(&format!("Check AllowedIPs in {file}.")),
        "{note}"
    );
}

#[test]
fn a_field_that_the_module_stops_writing_is_an_error() {
    let complete = serde_json::to_value(Fake::new().config).unwrap();
    assert!(serde_json::from_value::<Namespace>(complete.clone()).is_ok());
    for field in complete.as_object().unwrap().keys() {
        let mut partial = complete.clone();
        partial.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<Namespace>(partial).is_err(),
            "{field}"
        );
    }
}

#[test]
fn a_host_port_that_is_not_published_is_reported() {
    let mut fake = Fake::new();
    let socket = "publish-lan@test-8081";
    fake.config.published_ports.push(PublishedPort {
        to: "lan".into(),
        protocol: "tcp".into(),
        port: 80,
        host_port: Some(8081),
        socket: Some(socket.into()),
    });
    assert_eq!(fake.problems(), []);
    let text = fake.inspect(|report| report.to_string());
    assert!(text.contains("published to lan: host port 8081, namespace port 80"));

    fake.answer(&format!("show {socket}.socket"), "ActiveState=failed");
    let (code, severity, message, _) = fake.problem();
    assert_eq!((code, severity), ("publish", Degraded));
    assert_eq!(
        message,
        format!("host port 8081 is not published: {socket}.socket is failed")
    );
}

#[test]
fn activation_socket_outside_namespace_is_reported() {
    let mut fake = Fake::new();
    fake.service("app", "ActiveState=active\nTriggeredBy=packaged.socket");
    fake.answer("show packaged.socket", "NetworkNamespacePath=");
    assert_eq!(
        fake.messages(),
        ["packaged.socket listens outside the namespace"]
    );
    // connectToHost listeners are wanted by the WireGuard unit and must be active.
    let host = "connect-host@test-8989";
    fake.config.helper_sockets = vec![host.into()];
    let properties = format!(
        "ActiveState=inactive\nWantedBy=wireguard-wg0.service\nNetworkNamespacePath={}",
        fake.path("netns/test").display()
    );
    fake.answer(&format!("show {host}.socket"), &*properties);
    let stopped = (
        "socket",
        Degraded,
        format!("{host}.socket is stopped"),
        format!("systemctl start {host}.socket"),
    );
    assert!(fake.problems().contains(&stopped));
}

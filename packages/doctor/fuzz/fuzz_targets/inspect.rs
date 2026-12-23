//! Fuzz what the doctor makes of the output of other programs.
//!
//! It runs as root and parses text from systemctl, ip, nft and wg, where
//! interface names and peers can be chosen by someone else. No output may
//! crash it, put terminal control characters in a report or leak a peer key.

#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use serde_json::json;
use vpn_confinement_doctor::host::Host;
use vpn_confinement_doctor::inspect::inspect;
use vpn_confinement_doctor::manifest::Manifest;
use vpn_confinement_doctor::report::to_json;

static MANIFEST: LazyLock<Manifest> = LazyLock::new(|| {
    serde_json::from_value(json!({
        "tools": {
            "cat": "cat", "ip": "ip", "nft": "nft", "sh": "sh",
            "systemctl": "systemctl", "unshare": "unshare", "wg": "wg",
        },
        // The namespace file is NETNS/NAME, which must exist: use /proc.
        "namespaces": { "proc": {
            "allowInsecureKeyMaterial": true,
            "configFile": null,
            "containers": [],
            "dns": "strict",
            "exceptions": [],
            "forwardedPortsSet": "forwarded_ports",
            "helperSockets": [],
            "hostLink": {
                "hostAddressIPv4": "169.254.1.1", "hostInterface": "vh",
                "nsAddressIPv4": "169.254.1.2", "nsInterface": "vn",
            },
            "interface": "wg0",
            "interfaceKind": "wireguard",
            "ipv6": "disable",
            "keyFiles": [],
            "peers": [{ "allowedIPs": ["0.0.0.0/0"], "keyHash": "" }],
            "publishedPorts": [],
            "resolvConf": "/etc/resolv.conf",
            "securityProfile": "balanced",
            "servicePolicy": "profile",
            "services": ["app"],
            "socketNamespace": null,
            "sockets": [],
            "tables": {
                "endpointPinning": { "name": "pinning", "file": "/pinning" },
                "hostLink": { "name": "host-link", "file": "/host-link" },
                "namespace": { "name": "namespace", "file": "/namespace" },
            },
            "units": {
                "configFile": null, "endpointPinning": "pinning",
                "endpointResolver": "resolver", "portForwarding": "forwarding", "netns": "netns",
                "wireguard": "wireguard-wg0",
            },
        } },
    }))
    .unwrap()
});

/// What a healthy tunnel answers, so that inputs reach the later checks.
/// systemd escapes unit names, so its output has no control characters.
fn unit_state(output: &str) -> String {
    let output = output.replace(|c: char| c.is_control() && c != '\n', " ");
    format!("ActiveState=active\n{output}")
}

// The input holds one output per kind of command, separated by NUL.
fuzz_target!(|input: &str| {
    let mut outputs = input.split('\0').map(str::to_owned);
    let mut next = || outputs.next().unwrap_or_default();
    let (service, links, routes, peers, handshakes, table) =
        (next(), next(), next(), next(), next(), next());
    let run = |argv: &[&str]| {
        let has = |word: &str| argv.contains(&word);
        Some(if has("systemctl") {
            let app = has("app.service");
            unit_state(if app { &service } else { "" })
        } else if has("link") {
            links.clone()
        } else if has("route") {
            routes.clone()
        } else if has("allowed-ips") {
            peers.clone()
        } else if has("latest-handshakes") {
            handshakes.clone()
        } else if has("nft") && !has("unshare") {
            table.clone()
        } else {
            "1\n1\n1\n1\n1".into()
        })
    };
    let host = Host {
        run: &run,
        netns: "/".into(),
        ..Host::new(MANIFEST.tools.clone())
    };
    let report = inspect(&host, "proc", &MANIFEST.namespaces["proc"]);
    let json = to_json(std::slice::from_ref(&report)).unwrap();
    assert!(json.is_ascii());
    let text = report.to_string();
    assert!(!json.contains(|c: char| c.is_control() && c != '\n'));
    assert!(!text.contains(|c: char| c.is_control() && c != '\n'));
    // A WireGuard key has 44 characters. The rest of a line is allowed IPs.
    for key in peers.lines().filter_map(|l| l.split_whitespace().next()) {
        let elsewhere = [&service, &links, &routes, &handshakes, &table];
        if key.len() >= 44 && key.is_ascii() && !elsewhere.iter().any(|o| o.contains(key)) {
            assert!(!json.contains(key) && !text.contains(key));
        }
    }
});

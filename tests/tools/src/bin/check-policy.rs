//! Check rendered namespace firewalls against the confinement promise.
//!
//! Input: a JSON manifest with one entry per namespace of the option matrix.
//! Run inside a throwaway user and network namespace: each policy is loaded
//! into the kernel and the checks read the kernel's own JSON view of it, so a
//! respelled rule cannot slip past a text match. Each policy must replace a
//! modified copy of itself, drop by default in every chain, and accept output
//! only to loopback, the tunnel or established host-link replies. Simulated
//! packets then check DNS, allow-list and IPv6 behavior by first match. The
//! namespace unit must load the policy before the host link exists, and load
//! the host-link table.
//!
//! usage: check-policy MANIFEST

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::net::IpAddr;
use std::process::{Command, ExitCode};
use std::{env, fs};

use serde::Deserialize;
use serde_json::Value;

/// Added to the set of forwarded ports, as the port-forwarding unit does.
const FORWARDED_PORT: &str = "53186";
const RESOLVER_PORTS: [&str; 4] = ["53", "853", "5353", "5355"];

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Entry {
    name: String,
    interface: String,
    dns: String,
    ipv6: String,
    egress: String,
    dns_servers: Vec<IpAddr>,
    publish_to_host: Ports,
    from_tunnel: Ports,
    /// The NAT-PMP gateway, if a port is forwarded.
    gateway: Option<IpAddr>,
    ns_interface: Option<String>,
    host_interface: Option<String>,
    host_address: Option<String>,
    unit_text: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ports {
    tcp: Vec<u16>,
    udp: Vec<u16>,
}

impl Ports {
    /// The protocols that have ports, with those ports.
    fn used(&self) -> impl Iterator<Item = (&'static str, BTreeSet<String>)> {
        [("tcp", &self.tcp), ("udp", &self.udp)]
            .into_iter()
            .filter(|(_, ports)| !ports.is_empty())
            .map(|(protocol, ports)| (protocol, set(ports)))
    }

    fn is_empty(&self) -> bool {
        self.used().next().is_none()
    }
}

fn set<T: ToString>(values: impl IntoIterator<Item = T>) -> BTreeSet<String> {
    values.into_iter().map(|value| value.to_string()).collect()
}

/// Text files the unit names, such as the rulesets its script loads.
fn store_files(texts: &[String]) -> BTreeMap<String, String> {
    texts
        .iter()
        .flat_map(|text| text.split(|c: char| c.is_whitespace() || "'\";".contains(c)))
        .filter_map(|word| word.find("/nix/store/").map(|start| &word[start..]))
        .filter_map(|path| Some((path.to_owned(), fs::read(path).ok()?)))
        .filter(|(_, data)| !data.contains(&0))
        .map(|(path, data)| (path, String::from_utf8_lossy(&data).into_owned()))
        .collect()
}

fn nft(args: &[&str]) -> Result<String> {
    let output = Command::new("nft").args(args).output()?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        return Err(format!("nft {}: {}", args.join(" "), error.trim()).into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// The objects of the loaded ruleset, without the handles that differ per load.
fn ruleset() -> Result<Vec<Value>> {
    let mut listing: Value = serde_json::from_str(&nft(&["-j", "list", "ruleset"])?)?;
    let objects = listing["nftables"]
        .as_array_mut()
        .ok_or("nft printed no ruleset")?;
    objects.retain(|object| object.get("metainfo").is_none());
    for object in objects.iter_mut().filter_map(Value::as_object_mut) {
        for value in object.values_mut().filter_map(Value::as_object_mut) {
            value.remove("handle");
        }
    }
    Ok(std::mem::take(objects))
}

/// All objects of one kind, such as "chain" or "rule".
fn all<'a>(objects: &'a [Value], kind: &'a str) -> impl Iterator<Item = &'a Value> {
    objects.iter().filter_map(move |object| object.get(kind))
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

/// Loads a file twice, with a stray accept in every chain in between. Returns
/// the ruleset and whether the second load restored it.
fn load(path: &str) -> Result<(Vec<Value>, bool)> {
    nft(&["flush", "ruleset"])?;
    nft(&["-f", path])?;
    let loaded = ruleset()?;
    for chain in all(&loaded, "chain") {
        let (table, name) = (text(&chain["table"]), text(&chain["name"]));
        nft(&["insert", "rule", "inet", table, name, "accept"])?;
    }
    nft(&["-f", path])?;
    let restored = ruleset()? == loaded;
    Ok((loaded, restored))
}

type Sets<'a> = BTreeMap<&'a str, &'a Value>;

/// The values a match compares with, with named sets expanded.
fn elements(right: &Value, sets: &Sets) -> BTreeSet<String> {
    let named = right.as_str().and_then(|name| name.strip_prefix('@'));
    let right = match named {
        Some(name) => sets.get(name).copied().unwrap_or(&Value::Null),
        None => right.get("set").unwrap_or(right),
    };
    let items = match right {
        Value::Null => &[],
        Value::Array(items) => &items[..],
        item => std::slice::from_ref(item),
    };
    set(items.iter().map(|item| match item {
        Value::String(value) => value.clone(),
        Value::Object(value) if value.contains_key("prefix") => {
            let prefix = &value["prefix"];
            format!("{}/{}", text(&prefix["addr"]), prefix["len"])
        }
        // An element with a timeout.
        Value::Object(value) if value.contains_key("elem") => value["elem"]["val"].to_string(),
        value => value.to_string(),
    }))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verdict {
    Accept,
    Drop,
    /// A rule this check cannot read, or one without a verdict.
    Unknown,
}

#[derive(Debug)]
struct Rule {
    matches: BTreeMap<String, BTreeSet<String>>,
    verdict: Verdict,
}

impl Rule {
    fn read(rule: &Value, sets: &Sets) -> Self {
        let mut matches = BTreeMap::new();
        let mut verdict = Verdict::Unknown;
        for expr in rule["expr"].as_array().into_iter().flatten() {
            if let Some(found) = expr.get("match") {
                let left = &found["left"];
                let mut key = if let Some(meta) = left.get("meta") {
                    text(&meta["key"]).to_owned()
                } else if let Some(ct) = left.get("ct") {
                    format!("ct {}", text(&ct["key"]))
                } else if left["fib"]["result"] == "type" {
                    format!("fib {} type", left["fib"]["flags"])
                } else if let Some(payload) = left.get("payload") {
                    format!("{} {}", text(&payload["protocol"]), text(&payload["field"]))
                } else {
                    left.to_string()
                };
                let op = text(&found["op"]);
                if !["==", "in"].contains(&op) {
                    key = format!("{key} {op}");
                }
                // Without /etc/protocols (the build sandbox) nft prints protocol numbers.
                let values = elements(&found["right"], sets)
                    .into_iter()
                    .map(|value| match &*value {
                        "6" => "tcp".into(),
                        "17" => "udp".into(),
                        _ => value,
                    })
                    .collect();
                matches.insert(key, values);
            } else if expr.get("accept").is_some() {
                verdict = Verdict::Accept;
            } else if expr.get("drop").is_some() {
                verdict = Verdict::Drop;
            } else if expr.get("counter").is_none() && expr.get("log").is_none() {
                verdict = Verdict::Unknown;
            }
        }
        Self { matches, verdict }
    }

    fn is(&self, key: &str, values: &BTreeSet<String>) -> bool {
        self.matches.get(key) == Some(values)
    }

    /// Whether the rule only matches packets on one of these interfaces.
    fn on(&self, key: &str, interfaces: &[&str]) -> bool {
        interfaces.iter().any(|name| self.is(key, &set([name])))
    }
}

/// Whether an address lies in a network; `None` if either is something else.
fn contains(network: &str, address: &str) -> Option<bool> {
    let (base, length) = network.split_once('/').unwrap_or((network, ""));
    let shift = |bits: u32| match length {
        "" => Some(0),
        length => bits.checked_sub(length.parse().ok()?),
    };
    Some(match (base.parse().ok()?, address.parse().ok()?) {
        (IpAddr::V4(base), IpAddr::V4(ip)) => {
            (base.to_bits() ^ ip.to_bits())
                .checked_shr(shift(32)?)
                .unwrap_or(0)
                == 0
        }
        (IpAddr::V6(base), IpAddr::V6(ip)) => {
            (base.to_bits() ^ ip.to_bits())
                .checked_shr(shift(128)?)
                .unwrap_or(0)
                == 0
        }
        _ => false,
    })
}

/// A new packet. `None` marks a field of the other family or protocol, which
/// no rule matches.
struct Packet(BTreeMap<String, Option<String>>);

impl Packet {
    fn new(interface: &str, address: IpAddr, protocol: &str, port: &str, inbound: bool) -> Self {
        let (family, nfproto) = match address {
            IpAddr::V4(_) => ("ip", "ipv4"),
            IpAddr::V6(_) => ("ip6", "ipv6"),
        };
        let mut fields: BTreeMap<_, _> = [
            "ip saddr",
            "ip daddr",
            "ip6 saddr",
            "ip6 daddr",
            "tcp sport",
            "tcp dport",
            "udp sport",
            "udp dport",
        ]
        .into_iter()
        .map(|field| (field.to_owned(), None))
        .collect();
        let (direction, peer) = if inbound {
            ("iifname", "saddr")
        } else {
            ("oifname", "daddr")
        };
        for (field, value) in [
            (direction.into(), interface),
            (format!("{family} {peer}"), &*address.to_string()),
            ("nfproto".into(), nfproto),
            ("l4proto".into(), protocol),
            ("th dport".into(), port),
            ("th sport".into(), "40000"),
            (format!("{protocol} dport"), port),
            ("ct state".into(), "new"),
        ] {
            fields.insert(field, Some(value.into()));
        }
        Self(fields)
    }

    /// The packet with one more field, or another value for it.
    fn with(mut self, field: &str, value: &str) -> Self {
        self.0.insert(field.into(), Some(value.into()));
        self
    }

    /// The verdict of the first matching rule. A match on a field that the
    /// packet does not describe counts as `unknown`.
    fn verdict(&self, rules: &[Rule], unknown: bool) -> Verdict {
        let matches = |rule: &&Rule| {
            rule.matches
                .iter()
                .all(|(key, values)| match self.0.get(key) {
                    None => unknown,
                    Some(None) => false,
                    Some(Some(field)) => values
                        .iter()
                        .any(|value| contains(value, field).unwrap_or(value == field)),
                })
        };
        let rule = rules.iter().find(matches);
        rule.map_or(Verdict::Drop, |rule| rule.verdict)
    }
}

/// Records an error unless a packet meets this fate under these rules.
type Expect<'a> = dyn FnMut(Verdict, String, &[Rule], &Packet) + 'a;

/// One namespace policy as the kernel reports it.
struct Policy {
    input: Vec<Rule>,
    forward: Vec<Rule>,
    output: Vec<Rule>,
    set_names: BTreeSet<String>,
}

impl Policy {
    fn read(objects: &[Value]) -> std::result::Result<Self, Vec<String>> {
        let mut errors = Vec::new();
        let tables: Vec<_> = all(objects, "table").map(|t| text(&t["name"])).collect();
        if tables.len() != 1 {
            errors.push(format!("defines tables {tables:?}, expected one"));
        }
        for hook in ["input", "forward", "output"] {
            let drops = all(objects, "chain")
                .any(|c| c["name"] == hook && c["hook"] == hook && c["policy"] == "drop");
            if !drops {
                errors.push(format!("{hook} chain does not drop by default"));
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let sets: Sets = all(objects, "set")
            .map(|s| (text(&s["name"]), &s["elem"]))
            .collect();
        let chain = |name: &str| {
            all(objects, "rule")
                .filter(|rule| rule["chain"] == name)
                .map(|rule| Rule::read(rule, &sets))
                .collect()
        };
        Ok(Self {
            input: chain("input"),
            forward: chain("forward"),
            output: chain("output"),
            set_names: set(sets.keys()),
        })
    }

    /// Rule shapes: output only to loopback, the tunnel or host-link replies;
    /// input only from loopback, the tunnel or the host to published ports.
    fn check_shapes(&self, entry: &Entry) -> Vec<String> {
        let mut errors = Vec::new();
        if self.forward.iter().any(|r| r.verdict != Verdict::Drop) {
            errors.push("forward chain accepts traffic".into());
        }
        for rule in self.output.iter().chain(&self.input) {
            if rule.verdict == Verdict::Unknown {
                errors.push(format!("rule not understood: {rule:?}"));
            }
        }
        let known = ["lo", &entry.interface];
        let host_link = |rule: &Rule, key| {
            let interface = entry.ns_interface.as_deref();
            interface.is_some_and(|interface| rule.on(key, &[interface]))
        };
        // Exactly these matches, for one of the published protocols.
        let limited = |rule: &Rule, fixed: &[(&str, BTreeSet<String>)], port: &str| {
            entry.publish_to_host.used().any(|(protocol, ports)| {
                rule.matches.len() == fixed.len() + 1
                    && fixed.iter().all(|(key, values)| rule.is(key, values))
                    && rule.is(&format!("{protocol} {port}"), &ports)
            })
        };
        let (interface, host) = (set(&entry.ns_interface), set(&entry.host_address));
        let accepts = |rule: &&Rule| rule.verdict == Verdict::Accept;
        for rule in self.output.iter().filter(accepts) {
            let reply = [
                ("oifname", interface.clone()),
                ("ip daddr", host.clone()),
                ("ct direction", set(["reply"])),
                ("ct state", set(["established"])),
            ];
            let reply = host_link(rule, "oifname") && limited(rule, &reply, "sport");
            if !rule.on("oifname", &known) && !reply {
                errors.push(format!(
                    "output accepts beyond loopback, tunnel and host replies: {rule:?}"
                ));
            }
        }
        for rule in self.input.iter().filter(accepts) {
            if host_link(rule, "iifname") {
                let from_host = [("iifname", interface.clone()), ("ip saddr", host.clone())];
                if !limited(rule, &from_host, "dport") {
                    errors.push(format!(
                        "host ingress not limited to the host address and published ports: {rule:?}"
                    ));
                }
            } else if !rule.on("iifname", &known) {
                errors.push(format!(
                    "input accepts from an unexpected interface: {rule:?}"
                ));
            }
        }
        if entry.egress == "allowAllTunnel"
            && self
                .set_names
                .iter()
                .any(|name| name.starts_with("allowed_"))
        {
            errors.push("allowAllTunnel renders inactive allowList sets".into());
        }
        errors
    }

    /// Packets with known fates.
    fn check_packets(&self, entry: &Entry) -> Result<Vec<String>> {
        let mut errors = Vec::new();
        let mut expect = |wanted, what: String, rules: &[Rule], packet: &Packet| {
            // "Must drop" assumes that unknown matches match.
            let verdict = packet.verdict(rules, wanted == Verdict::Drop);
            if verdict != wanted {
                errors.push(format!("{what}: {verdict:?}, expected {wanted:?}"));
            }
        };
        let wg = &entry.interface;
        let out = |address, protocol, port| Packet::new(wg, address, protocol, port, false);
        for protocol in ["udp", "tcp"] {
            for server in &entry.dns_servers {
                let what = format!("DNS to {server}/{protocol}");
                let packet = out(*server, protocol, "53");
                expect(Verdict::Accept, what, &self.output, &packet);
            }
            if entry.dns == "strict" {
                for other in ["10.64.0.99", "2001:db8::53"] {
                    for port in RESOLVER_PORTS {
                        let what = format!("{protocol} port {port} to another resolver");
                        let packet = out(other.parse()?, protocol, port);
                        expect(Verdict::Drop, what, &self.output, &packet);
                    }
                }
            }
        }
        if !entry.publish_to_host.is_empty() {
            self.check_host_link(entry, &mut expect)?;
        }
        self.check_open_connections(entry, &mut expect)?;
        self.check_forwarded_port(entry, &mut expect)?;
        // With someone else's address at either end, this would open a flow
        // whose later packets pass on the tunnel.
        for (source, target, fate) in [
            ("local", "local", Verdict::Accept),
            ("unicast", "local", Verdict::Drop),
            ("local", "unicast", Verdict::Drop),
        ] {
            let packet = Packet::new("lo", "10.64.0.2".parse()?, "udp", "51413", false)
                .with(r#"fib ["saddr"] type"#, source)
                .with(r#"fib ["daddr"] type"#, target);
            let what = format!("loopback from a {source} to a {target} address");
            expect(fate, what, &self.output, &packet);
        }
        if entry.ipv6 == "disable" {
            for (rules, inbound) in [(&self.output, false), (&self.input, true)] {
                let what = format!("IPv6 {}", if inbound { "input" } else { "output" });
                let packet = Packet::new(wg, "2001:db8::1".parse()?, "tcp", "443", inbound);
                expect(Verdict::Drop, what, rules, &packet);
            }
        }
        Ok(errors)
    }

    /// A policy change applies to connections that are already open: only
    /// answers pass because of the connection, and only open ports answer.
    fn check_open_connections(&self, entry: &Entry, expect: &mut Expect) -> Result<()> {
        use Verdict::{Accept, Drop};
        let peer: IpAddr = "198.51.100.1".parse()?;
        let open = |packet: Packet, direction| {
            packet
                .with("ct state", "established")
                .with("ct direction", direction)
        };
        let own = || Packet::new(&entry.interface, peer, "tcp", "80", false);
        let fate = if entry.egress == "allowList" {
            Drop
        } else {
            Accept
        };
        let what = |what: &str| format!("tunnel traffic {what}");
        expect(fate, what("to a new peer"), &self.output, &own());
        let packet = open(own(), "original");
        expect(fate, what("to a known peer"), &self.output, &packet);
        let packet = Packet::new(&entry.interface, peer, "tcp", "40000", true);
        let packet = open(packet, "reply");
        expect(
            Accept,
            what("that answers the service"),
            &self.input,
            &packet,
        );
        // ICMP errors, which carry path MTU.
        for (rules, inbound) in [(&self.input, true), (&self.output, false)] {
            for (state, fate) in [("related", Accept), ("invalid", Drop)] {
                let packet = Packet::new(&entry.interface, peer, "icmp", "", inbound);
                let packet = packet.with("ct state", state);
                expect(
                    fate,
                    format!("{state} packet, inbound {inbound}"),
                    rules,
                    &packet,
                );
            }
        }
        let declared: BTreeMap<_, _> = entry.from_tunnel.used().collect();
        for protocol in ["tcp", "udp"] {
            for port in ["51413", "51414"] {
                let listed = declared.get(protocol).is_some_and(|p| p.contains(port));
                let fate = if listed { Accept } else { Drop };
                let what = |what| format!("tunnel {what} {protocol} port {port}");
                let connect = || Packet::new(&entry.interface, peer, protocol, port, true);
                expect(fate, what("new connection to"), &self.input, &connect());
                let packet = open(connect(), "original");
                expect(fate, what("open connection to"), &self.input, &packet);
                let packet = Packet::new(&entry.interface, peer, protocol, "40000", false)
                    .with(&format!("{protocol} sport"), port);
                let packet = open(packet, "reply");
                expect(fate, what("answer from"), &self.output, &packet);
            }
        }
        Ok(())
    }

    /// The port that the provider assigns is open for its lease, both ways. The
    /// gateway that assigns it stays reachable under an allow list.
    fn check_forwarded_port(&self, entry: &Entry, expect: &mut Expect) -> Result<()> {
        use Verdict::{Accept, Drop};
        let peer: IpAddr = "198.51.100.1".parse()?;
        let wg = &entry.interface;
        for protocol in ["tcp", "udp"] {
            for port in [FORWARDED_PORT, "53187"] {
                let open = entry.gateway.is_some() && port == FORWARDED_PORT;
                let fate = if open { Accept } else { Drop };
                let what = |what| format!("{what} forwarded {protocol} port {port}");
                let packet = Packet::new(wg, peer, protocol, port, true);
                expect(fate, what("new connection to"), &self.input, &packet);
                let packet = Packet::new(wg, peer, protocol, "40000", false)
                    .with("th sport", port)
                    .with(&format!("{protocol} sport"), port)
                    .with("ct state", "established")
                    .with("ct direction", "reply");
                expect(fate, what("answer from"), &self.output, &packet);
            }
        }
        if let Some(gateway) = entry.gateway {
            let packet = Packet::new(wg, gateway, "udp", "5351", false);
            let what = "NAT-PMP to the gateway".into();
            expect(Accept, what, &self.output, &packet);
        }
        Ok(())
    }

    /// Each published port opens for its own protocol only, and the namespace
    /// only answers. A forged packet from the host would make later traffic to
    /// any host port an answer, so its address is valid on the host link alone.
    fn check_host_link(&self, entry: &Entry, expect: &mut Expect) -> Result<()> {
        use Verdict::{Accept, Drop};
        let link = entry.ns_interface.as_deref().ok_or("no host link")?;
        let host = entry.host_address.as_deref().ok_or("no host address")?;
        let address: IpAddr = host.parse()?;
        let stranger: IpAddr = "192.0.2.9".parse()?;
        let published: BTreeMap<_, _> = entry.publish_to_host.used().collect();
        for protocol in ["tcp", "udp"] {
            for port in ["53", "8080"] {
                let open = published.get(protocol).is_some_and(|p| p.contains(port));
                let fate = if open { Accept } else { Drop };
                let connect = |from| Packet::new(link, from, protocol, port, true);
                let answer = || {
                    Packet::new(link, address, protocol, "40000", false)
                        .with(&format!("{protocol} sport"), port)
                };
                let what = |what| format!("{what} {protocol} port {port}");
                expect(fate, what("host to"), &self.input, &connect(address));
                expect(Drop, what("a stranger to"), &self.input, &connect(stranger));
                let reply = answer()
                    .with("ct state", "established")
                    .with("ct direction", "reply");
                expect(fate, what("reply from"), &self.output, &reply);
                let own = answer().with("ct direction", "original");
                expect(Drop, what("new flow to the host from"), &self.output, &own);
            }
        }
        for protocol in ["tcp", "udp"] {
            let port = entry.from_tunnel.udp.first().ok_or("no tunnel port")?;
            let port = port.to_string();
            let sent = Packet::new("lo", "192.0.2.1".parse()?, protocol, "53", false);
            let sent = sent.with("ip saddr", host);
            let what = |what: &str| format!("forged host source {what}");
            expect(Drop, what("sent on loopback"), &self.output, &sent);
            for (interface, port) in [("lo", "53"), (&*entry.interface, &*port)] {
                let packet = Packet::new(interface, address, protocol, port, true);
                expect(
                    Drop,
                    what(&format!("from {interface}")),
                    &self.input,
                    &packet,
                );
            }
        }
        Ok(())
    }
}

/// The netns unit loads the policy before the veth exists and loads the host
/// link table.
fn check_unit(
    entry: &Entry,
    policy: &str,
    files: &BTreeMap<String, String>,
) -> Result<Vec<String>> {
    if entry.publish_to_host.is_empty() {
        return Ok(Vec::new());
    }
    let mut errors = Vec::new();
    let mut script = entry.unit_text.iter().chain(files.values());
    let ordered = script
        .find_map(|text| text.split_once("type veth"))
        .is_some_and(|(before, _)| before.contains(policy));
    if !ordered {
        errors.push("the policy is not loaded before the host link is created".into());
    }
    let interface = set(&entry.host_interface);
    let mut guarded = false;
    for (path, text) in files {
        if path == policy || !text.contains("hook forward") {
            continue;
        }
        let (objects, _) = load(path)?;
        let hooked = all(&objects, "chain").any(|chain| chain["hook"] == "forward");
        let rules: Vec<_> = all(&objects, "rule")
            .map(|rule| Rule::read(rule, &Sets::new()))
            .collect();
        let drops = |key: &str| {
            rules.iter().any(|r| {
                r.verdict == Verdict::Drop && r.matches.len() == 1 && r.is(key, &interface)
            })
        };
        guarded |= hooked && drops("iifname") && drops("oifname");
    }
    if !guarded {
        errors.push(format!("no host-link table drops {interface:?} traffic"));
    }
    Ok(errors)
}

fn check(entry: &Entry) -> Result<Vec<String>> {
    let files = store_files(&entry.unit_text);
    let policies: Vec<_> = files
        .iter()
        .filter(|(_, text)| text.contains("hook output"))
        .map(|(path, _)| path)
        .collect();
    let &[path] = &*policies else {
        return Err(format!("expected one rendered policy, found {policies:?}").into());
    };
    let (mut objects, restored) = load(path)?;
    if entry.gateway.is_some() {
        let element = format!("{{ {FORWARDED_PORT} timeout 60s }}");
        nft(&[
            "add",
            "element",
            "inet",
            "wyrmhole",
            "forwarded_ports",
            &element,
        ])?;
        objects = ruleset()?;
    }
    let mut errors = match Policy::read(&objects) {
        Err(errors) => errors,
        Ok(policy) => [policy.check_shapes(entry), policy.check_packets(entry)?].concat(),
    };
    errors.extend(check_unit(entry, path, &files)?);
    if !restored {
        errors.push("reloading the policy does not replace a modified copy".into());
    }
    // Kernels before 6.3 reject `destroy`; replace with add-then-delete.
    for (path, text) in &files {
        if text
            .lines()
            .any(|line| line.trim_start().starts_with("destroy "))
        {
            errors.push(format!("{path} uses destroy"));
        }
    }
    Ok(errors)
}

fn main() -> Result<ExitCode> {
    let path = env::args().nth(1).ok_or("usage: check-policy MANIFEST")?;
    let entries: Vec<Entry> = serde_json::from_str(&fs::read_to_string(path)?)?;
    let mut failures = 0;
    for entry in &entries {
        let errors = check(entry).unwrap_or_else(|error| vec![error.to_string()]);
        for error in &errors {
            println!(
                "FAIL: policy {} ({}, ipv6 {}, {}, publish {:?}): {error}",
                entry.name, entry.dns, entry.ipv6, entry.egress, entry.publish_to_host
            );
        }
        failures += errors.len();
    }
    println!(
        "policy matrix: {} namespaces, {failures} failures",
        entries.len()
    );
    // An empty matrix checks nothing.
    let passed = failures == 0 && !entries.is_empty();
    Ok(if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

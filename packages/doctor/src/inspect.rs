//! The checks, in root-cause order: a problem that explains later ones ends
//! the inspection, so one failure gives one problem.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::host::{Host, KeyIssue, file_id, file_id_in_root, key_issue};
use crate::manifest::{Namespace, Table};
use crate::report::{Interface, Problem, Report, Service, Severity, Socket, TableState, Verdict};
use Severity::{Critical, Degraded};

/// The kernel creates these down fallback devices in every new namespace while
/// the matching tunnel module is loaded. They carry no traffic unless brought up.
const FALLBACK_TUNNELS: [&str; 9] = [
    "tunl0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6_vti0", "sit0", "ip6tnl0", "ip6gre0",
];

const RESTARTS_ALL: &str = "This restarts WireGuard and every confined service.";
const RESTARTS_SERVICES: &str = "This restarts every confined service.";
const REPLACES_TABLE: &str = "This replaces only this table.";

/// The systemd properties the doctor reads. Others, such as `Environment`,
/// can hold secrets and are never requested or kept.
#[derive(Debug, Default, Eq, PartialEq)]
struct Unit {
    active: String,
    sub: String,
    kind: String,
    main_pid: u32,
    netns: String,
    wanted: bool,
    triggered_by: Vec<String>,
    sockets: Vec<String>,
}

impl Unit {
    const PROPERTIES: &str = "--property=ActiveState,SubState,Type,MainPID,NetworkNamespacePath,\
                              WantedBy,RequiredBy,TriggeredBy,Sockets";

    fn parse(text: &str) -> Self {
        let words = |value: &str| value.split_whitespace().map(str::to_owned).collect();
        let mut unit = Self {
            active: "unknown".into(),
            ..Self::default()
        };
        for (key, value) in text.lines().filter_map(|line| line.split_once('=')) {
            match key {
                "ActiveState" => unit.active = value.into(),
                "SubState" => unit.sub = value.into(),
                "Type" => unit.kind = value.into(),
                "MainPID" => unit.main_pid = value.parse().unwrap_or(0),
                "NetworkNamespacePath" => unit.netns = value.into(),
                "WantedBy" | "RequiredBy" => unit.wanted |= !value.is_empty(),
                "TriggeredBy" => unit.triggered_by = words(value),
                "Sockets" => unit.sockets = words(value),
                _ => {}
            }
        }
        unit
    }

    /// A long-running unit that should run now, not one started on demand.
    fn should_run(&self) -> bool {
        self.wanted && self.triggered_by.is_empty() && self.kind != "oneshot"
    }

    fn restarting(&self) -> bool {
        self.sub == "auto-restart"
    }

    fn changing(&self) -> bool {
        ["activating", "deactivating", "reloading", "refreshing"].contains(&&*self.active)
            && !self.restarting()
    }
}

/// One entry of `ip -j -d link show`.
#[derive(Deserialize)]
struct Link {
    ifname: Option<String>,
    mtu: Option<u64>,
    #[serde(default)]
    flags: Vec<String>,
    linkinfo: Option<LinkInfo>,
}

#[derive(Deserialize)]
struct LinkInfo {
    info_kind: Option<String>,
}

/// A CIDR or address as network address and prefix length.
fn network(value: &str) -> Option<(IpAddr, u32)> {
    let (address, length) = match value.split_once('/') {
        Some((address, length)) => (address, Some(length.parse::<u32>().ok()?)),
        None => (value, None),
    };
    match address.parse().ok()? {
        IpAddr::V4(ip) => {
            let length = length.unwrap_or(32);
            let mask = u32::MAX
                .checked_shl(32u32.checked_sub(length)?)
                .unwrap_or(0);
            Some((IpAddr::V4((ip.to_bits() & mask).into()), length))
        }
        IpAddr::V6(ip) => {
            let length = length.unwrap_or(128);
            let mask = u128::MAX
                .checked_shl(128u32.checked_sub(length)?)
                .unwrap_or(0);
            Some((IpAddr::V6((ip.to_bits() & mask).into()), length))
        }
    }
}

fn networks<'a>(values: impl Iterator<Item = &'a str>) -> Option<Vec<(IpAddr, u32)>> {
    let mut networks: Vec<_> = values
        .filter(|value| *value != "(none)")
        .map(network)
        .collect::<Option<_>>()?;
    networks.sort_unstable();
    Some(networks)
}

fn key_hash(key: &str) -> String {
    Sha256::digest(key)
        .iter()
        .fold(String::new(), |hash, byte| hash + &format!("{byte:02x}"))
}

/// Splits a listing by nft into the text without the elements of one set of
/// ports, and those ports.
fn take_elements(listing: &str, set: &str) -> (String, Vec<u16>) {
    let (mut inside, mut open) = (false, false);
    let (mut rest, mut ports) = (String::new(), Vec::new());
    for line in listing.split_inclusive('\n') {
        let words = line.trim();
        inside = (inside && words != "}") || words == format!("set {set} {{");
        // Long lists continue on the next lines.
        if inside && (open || words.starts_with("elements = {")) {
            let list = words
                .trim_start_matches("elements = {")
                .trim_end_matches('}');
            let port = |element: &str| element.split_whitespace().next()?.parse::<u16>().ok();
            ports.extend(list.split(',').filter_map(port));
            open = !words.ends_with('}');
        } else {
            rest.push_str(line);
        }
    }
    (rest, ports)
}

/// A name from the system, quoted and escaped if it could act on a terminal.
fn printable(name: &str) -> String {
    let quoted = format!("{name:?}");
    if quoted.len() == name.len() + 2 {
        name.into()
    } else {
        quoted
    }
}

struct Inspection<'a> {
    host: &'a Host<'a>,
    c: &'a Namespace,
    report: Report<'a>,
    units: BTreeMap<String, Unit>,
    path: PathBuf,
    /// The units that carry the tunnel, then every confined service and socket.
    tunnel: Vec<String>,
    members: Vec<String>,
    /// Commands that start, rebuild or restart the tunnel and its services.
    start: String,
    rebuild: String,
    restart_wg: String,
}

/// Inspects one namespace.
#[must_use]
pub fn inspect<'a>(host: &'a Host<'a>, name: &'a str, c: &'a Namespace) -> Report<'a> {
    let mut inspection = Inspection::new(host, name, c);
    inspection.run();
    let mut report = inspection.report;
    report.problems.sort_by_key(|problem| problem.severity);
    if !report.problems.is_empty() {
        report.verdict = Verdict::Problems;
    }
    report
}

impl<'a> Inspection<'a> {
    fn new(host: &'a Host<'a>, name: &'a str, c: &'a Namespace) -> Self {
        let (netns_unit, wg_unit) = (&c.units.netns, &c.units.wireguard);
        let mut tunnel = vec![netns_unit.clone(), wg_unit.clone()];
        tunnel.extend(c.units.config_file.clone());
        tunnel.extend(c.units.endpoint_pinning.clone());
        let sockets = c.sockets.iter().map(|socket| format!("{socket}.socket"));
        let services = c.services.iter().chain(&c.containers).cloned();
        let members: Vec<_> = services.chain(sockets).collect();
        let start = [&["systemctl start".into(), wg_unit.clone()], &*members]
            .concat()
            .join(" ");
        let path = host.netns.join(name);

        let mut inspection = Self {
            host,
            c,
            report: Report {
                namespace: name,
                configured: c,
                verdict: Verdict::Ok,
                problems: Vec::new(),
                exceptions: &c.exceptions,
                namespace_exists: path.exists(),
                units: BTreeMap::new(),
                firewall: None,
                host_forward_guard: None,
                endpoint_pinning: None,
                forwarded_port: None,
                interfaces: None,
                ipv6_disabled: None,
                routes_ipv4: None,
                routes_ipv6: None,
                installed_peer_count: None,
                handshake_ages_seconds: Vec::new(),
                sockets: BTreeMap::new(),
                services: BTreeMap::new(),
            },
            units: BTreeMap::new(),
            path,
            rebuild: format!("systemctl restart {netns_unit} && {start}"),
            restart_wg: format!("systemctl restart {wg_unit} && {start}"),
            tunnel,
            members,
            start,
        };
        for name in inspection.tunnel.iter().chain(&inspection.members) {
            let unit = inspection.unit(name);
            inspection.units.insert(name.clone(), unit);
        }
        for name in &inspection.tunnel {
            let state = inspection.units[name].active.clone();
            inspection.report.units.insert(name.clone(), state);
        }
        for name in c.services.iter().chain(&c.containers) {
            let unit = &inspection.units[name];
            let service = Service {
                state: unit.active.clone(),
                main_pid: unit.main_pid,
                process_attached: None,
                resolv_conf_bound: None,
            };
            inspection.report.services.insert(name.clone(), service);
        }
        inspection
    }

    fn run(&mut self) {
        if self.changing() || self.down() {
            return;
        }
        self.firewall();
        if self.interfaces() {
            self.routes();
            self.peers();
            self.endpoints();
            self.port_forwarding();
        }
        self.host_tables();
        self.services();
        self.sockets();
        self.host_sockets();
    }

    fn problem(
        &mut self,
        code: &'static str,
        severity: Severity,
        message: impl Into<String>,
        hint: impl Into<String>,
        note: Option<&str>,
    ) {
        self.report.problems.push(Problem {
            code,
            severity,
            message: message.into(),
            hint: hint.into(),
            note: note.map(Into::into),
        });
    }

    fn unit(&self, name: &str) -> Unit {
        let name = if Path::new(name).extension().is_some_and(|e| e == "socket") {
            name.to_owned()
        } else {
            format!("{name}.service")
        };
        let systemctl = &self.host.tools.systemctl;
        let argv = [systemctl, "show", &name, "--no-pager", Unit::PROPERTIES];
        Unit::parse(&(self.host.run)(&argv).unwrap_or_default())
    }

    /// Prefixes a command so that it runs in a network namespace.
    fn enter<'b>(&'b self, netns: Option<&'b str>, argv: &[&'b str]) -> Vec<&'b str> {
        let prefix = netns.map(|name| [&*self.host.tools.ip, "netns", "exec", name]);
        [prefix.as_ref().map_or(&[][..], |p| &p[..]), argv].concat()
    }

    fn inside(&self, argv: &[&str]) -> Option<String> {
        (self.host.run)(&self.enter(Some(self.report.namespace), argv))
    }

    fn inside_json<T: serde::de::DeserializeOwned>(&self, argv: &[&str]) -> Option<T> {
        self.host
            .json(&self.enter(Some(self.report.namespace), argv))
    }

    /// Compares a live nft table with its ruleset loaded in a throwaway
    /// namespace. Both listings come from the same nft and kernel, so equal
    /// text means equal rules, sets, hooks and policies. `--stateless` drops
    /// counters.
    fn table_state(&self, netns: Option<&str>, expected: &Table) -> TableState {
        let Table { name: table, file } = expected;
        let tools = &self.host.tools;
        let list = [&tools.nft, "--stateless", "list", "table", "inet", table];
        let Some(live) = (self.host.run)(&self.enter(netns, &list)) else {
            return TableState::Missing;
        };
        let script = r#""$0" -f "$1" && "$0" --stateless list table inet "$2""#;
        let load = [
            &tools.unshare,
            "--net",
            &tools.sh,
            "-c",
            script,
            &tools.nft,
            file,
            table,
        ];
        // The forwarded port comes and goes; port_forwarding reports it.
        let live = match &self.c.forwarded_ports_set {
            Some(set) => take_elements(&live, set).0,
            None => live,
        };
        match (self.host.run)(&load) {
            None => TableState::Unknown,
            Some(expected) if expected == live => TableState::Match,
            Some(_) => TableState::Differs,
        }
    }

    /// The command that reloads one table.
    fn reload(&self, netns: Option<&str>, table: &Table) -> String {
        let (nft, file) = (&self.host.tools.nft, &table.file);
        match netns {
            Some(netns) => format!("ip netns exec {netns} {nft} -f {file}"),
            None => format!("{nft} -f {file}"),
        }
    }

    /// Reports units that are changing state; nothing else is reliable then.
    fn changing(&mut self) -> bool {
        let is_job = |name: &String| {
            let unit = &self.units[name];
            unit.kind == "oneshot" && unit.active == "activating"
        };
        let tunnel = self.tunnel.iter();
        let members = self.members.iter().filter(|name| !is_job(name));
        let changing: Vec<_> = tunnel
            .chain(members)
            .filter(|name| self.units[*name].changing())
            .cloned()
            .collect();
        if changing.is_empty() {
            return false;
        }
        self.problem(
            "changing",
            Degraded,
            format!("units are changing state: {}", changing.join(", ")),
            format!("systemctl status {}", changing.join(" ")),
            Some(
                "Rerun vpn-confinement-doctor in a few seconds; if this persists, check the \
                 units' status.",
            ),
        );
        true
    }

    /// Checks the keys, the tunnel units and the namespace file. Returns
    /// whether the tunnel is down, which leaves nothing else to inspect.
    fn down(&mut self) -> bool {
        let down: Vec<_> = self
            .tunnel
            .iter()
            .filter(|name| self.units[*name].active != "active")
            .cloned()
            .collect();
        let key_missing = self.keys(!down.is_empty());
        if !down.is_empty() {
            if !key_missing {
                self.tunnel_down(&down);
            }
        } else if !self.report.namespace_exists {
            self.problem(
                "namespace",
                Degraded,
                format!(
                    "{} was removed outside systemd; running services keep the old namespace, \
                     but nothing in it can be checked or started",
                    self.path.display()
                ),
                self.rebuild.clone(),
                Some(RESTARTS_ALL),
            );
        }
        !down.is_empty() || !self.report.namespace_exists
    }

    /// Returns whether a key file is missing.
    fn keys(&mut self, down: bool) -> bool {
        let mut missing = false;
        let (c, wg) = (self.c, &self.c.units.wireguard);
        let keys = c.key_files.iter().map(|path| {
            let install = "Install the key at";
            (path, "WireGuard key file", install)
        });
        let provider = c.config_file.iter().map(|path| {
            let install = "Save your provider's file at";
            (path, "provider file", install)
        });
        for (path, what, install) in keys.chain(provider) {
            let secure = format!("chown root:root {path} && chmod 0600 {path}");
            match key_issue(path, !c.allow_insecure_key_material) {
                None => {}
                Some(KeyIssue::Exposed) => self.problem(
                    "key",
                    Critical,
                    format!("{what} {path} is not private to root"),
                    secure,
                    None,
                ),
                Some(KeyIssue::Missing) if down => {
                    missing = true;
                    let note =
                        format!("{install} {path} (owner root, mode 0600), then start the tunnel.");
                    self.problem(
                        "key",
                        Degraded,
                        format!("{what} {path} is missing, so {wg} cannot start"),
                        self.start.clone(),
                        Some(&note),
                    );
                }
                Some(KeyIssue::Missing) => {
                    missing = true;
                    let note =
                        format!("Restore {path} (owner root, mode 0600) before {wg} restarts.");
                    self.problem(
                        "key",
                        Degraded,
                        format!(
                            "{what} {path} is missing; the running tunnel keeps \
                             working but will not start again"
                        ),
                        secure,
                        Some(&note),
                    );
                }
            }
        }
        missing
    }

    fn tunnel_down(&mut self, down: &[String]) {
        // Name the failed unit: the others stopped because they depend on it.
        let failed = |name: &&String| self.units[*name].active == "failed";
        let cause = down
            .iter()
            .find(failed)
            .or_else(|| down.iter().find(|name| **name == self.c.units.wireguard))
            .unwrap_or(&down[0]);
        let state = &self.units[cause].active;
        let mut hint = self.start.clone();
        if state == "failed" {
            // systemctl start fails when the unit does, which prints its journal.
            hint = format!("{hint} || journalctl -b -u {cause}");
        }
        let message = format!("tunnel is down: {cause} is {state}");
        self.problem("tunnel", Degraded, message, hint, None);
    }

    fn firewall(&mut self) {
        let (name, expected) = (self.report.namespace, &self.c.tables.namespace);
        let state = self.table_state(Some(name), expected);
        self.report.firewall = Some(state);
        let message = match state {
            TableState::Match => return,
            TableState::Unknown => {
                return self.problem(
                    "firewall",
                    Degraded,
                    "cannot compare the namespace firewall with the configuration",
                    format!(
                        "ip netns exec {name} {} list table inet {}",
                        self.host.tools.nft, expected.name
                    ),
                    None,
                );
            }
            TableState::Missing => "namespace firewall is missing: traffic is not filtered",
            TableState::Differs => {
                "namespace firewall differs from the configuration: traffic may not be filtered"
            }
        };
        let hint = self.reload(Some(name), expected);
        self.problem("firewall", Critical, message, hint, Some(REPLACES_TABLE));
    }

    /// Returns whether the WireGuard interface exists.
    fn interfaces(&mut self) -> bool {
        let (name, c) = (self.report.namespace, self.c);
        let ip = &self.host.tools.ip;
        let links: Option<Vec<Link>> = self.inside_json(&[ip, "-j", "-d", "link", "show"]);
        let listed = links.is_some();
        let interfaces: BTreeMap<_, _> = links
            .unwrap_or_default()
            .into_iter()
            .filter_map(|link| {
                let interface = Interface {
                    kind: link.linkinfo.and_then(|info| info.info_kind),
                    mtu: link.mtu,
                    up: link.flags.iter().any(|flag| flag == "UP"),
                };
                Some((link.ifname?, interface))
            })
            .collect();
        self.report.interfaces = Some(interfaces.clone());

        let mut kinds = vec![("lo", None), (&*c.interface, Some(&*c.interface_kind))];
        let host_link = c.host_link.as_ref();
        kinds.extend(host_link.map(|link| (&*link.ns_interface, Some("veth"))));
        if !listed {
            self.problem(
                "interfaces",
                Degraded,
                "cannot list namespace interfaces",
                format!("ip -n {name} -d link show"),
                None,
            );
        } else if !interfaces.contains_key(&c.interface) {
            self.problem(
                "wireguard",
                Degraded,
                format!(
                    "WireGuard interface {} is missing from the namespace",
                    c.interface
                ),
                self.restart_wg.clone(),
                Some(RESTARTS_SERVICES),
            );
        }
        let unexpected: Vec<_> = interfaces
            .iter()
            .filter(|(name, _)| !kinds.iter().any(|(known, _)| known == name))
            .filter(|(name, i)| i.up || !FALLBACK_TUNNELS.contains(&&***name))
            .map(|(name, _)| printable(name))
            .collect();
        if !unexpected.is_empty() {
            self.rebuild_problem(
                Critical,
                format!(
                    "unexpected interfaces in namespace: {}",
                    unexpected.join(", ")
                ),
            );
        }
        for (link, kind) in &kinds {
            match interfaces.get(*link) {
                None if listed && *link != c.interface => {
                    self.rebuild_problem(Degraded, format!("interface {link} is missing"));
                }
                Some(interface) if interface.kind.as_deref() != *kind => self.rebuild_problem(
                    Critical,
                    format!(
                        "interface {link} has kind {}, expected {}",
                        printable(interface.kind.as_deref().unwrap_or("none")),
                        kind.unwrap_or("none")
                    ),
                ),
                _ => {}
            }
        }
        let present = kinds.iter().map(|(link, _)| *link);
        self.ipv6(present.filter(|link| interfaces.contains_key(*link)));
        interfaces.contains_key(&c.interface)
    }

    /// An interface problem that only a new namespace fixes.
    fn rebuild_problem(&mut self, severity: Severity, message: String) {
        let hint = self.rebuild.clone();
        self.problem("interfaces", severity, message, hint, Some(RESTARTS_ALL));
    }

    fn ipv6<'b>(&mut self, interfaces: impl Iterator<Item = &'b str>) {
        // A kernel booted with ipv6.disable=1 has no IPv6 sysctls in any namespace.
        let sysctls = self.host.proc.join("sys/net/ipv6");
        if self.c.ipv6 != "disable" || !sysctls.is_dir() {
            return;
        }
        let paths: Vec<_> = ["all", "default"]
            .into_iter()
            .chain(interfaces)
            .map(|name| format!("{}/conf/{name}/disable_ipv6", sysctls.display()))
            .collect();
        let mut argv = vec![&*self.host.tools.cat];
        argv.extend(paths.iter().map(String::as_str));
        let values = self.inside(&argv).unwrap_or_default();
        let disabled = values.split_whitespace().eq(paths.iter().map(|_| "1"));
        self.report.ipv6_disabled = Some(disabled);
        if !disabled {
            self.problem(
                "ipv6",
                Critical,
                "IPv6 is not disabled on every namespace interface",
                self.rebuild.clone(),
                Some(RESTARTS_ALL),
            );
        }
    }

    fn routes(&mut self) {
        let ip = &self.host.tools.ip;
        let show = ["route", "show", "table", "all"];
        let v4: Option<Vec<Value>> = self.inside_json(&[&[&**ip, "-j"], &show[..]].concat());
        let v6: Option<Vec<Value>> = self.inside_json(&[&[&**ip, "-6", "-j"], &show[..]].concat());
        let wg = &self.c.interface;
        let all = || v4.iter().chain(&v6).flatten();
        let bypass = all().any(|route| route["dst"] == "default" && route["dev"] != **wg);
        let usable = all().any(|route| {
            route["dev"] == **wg && route["type"].as_str().unwrap_or("unicast") == "unicast"
        });
        let listed = v4.is_some() && v6.is_some();
        self.report.routes_ipv4 = v4;
        self.report.routes_ipv6 = v6;

        let source = self.c.config_file.as_ref().map_or_else(
            || format!("networking.wireguard.interfaces.{wg}.peers.*.allowedIPs"),
            |path| format!("AllowedIPs in {path}"),
        );
        let note = format!("Check {source}. {RESTARTS_SERVICES}");
        if !listed {
            let hint = format!("ip -n {} route show table all", self.report.namespace);
            self.problem("routes", Degraded, "cannot inspect routes", hint, None);
        }
        if bypass {
            self.problem(
                "routes",
                Critical,
                "default route does not use the configured WireGuard interface",
                self.restart_wg.clone(),
                Some(&note),
            );
        }
        if !usable {
            self.problem(
                "routes",
                Degraded,
                "no usable route through the configured WireGuard interface",
                self.restart_wg.clone(),
                Some(&note),
            );
        }
    }

    fn peers(&mut self) {
        let (wg, interface) = (&self.host.tools.wg, &self.c.interface);
        // One field lists every peer with its allowed IPs; keys are hashed at once.
        let allowed = self.inside(&[wg, "show", interface, "allowed-ips"]);
        let installed: Option<BTreeMap<_, _>> = allowed.as_deref().and_then(|text| {
            text.lines()
                .map(|line| {
                    let mut words = line.split_whitespace();
                    Some((key_hash(words.next()?), networks(words)?))
                })
                .collect()
        });
        let configured: Option<BTreeMap<_, _>> = self
            .c
            .peers
            .iter()
            .map(|peer| {
                let networks = networks(peer.allowed_ips.iter().map(String::as_str))?;
                Some((peer.key_hash.clone(), networks))
            })
            .collect();
        self.report.installed_peer_count = Some(installed.as_ref().map_or(0, BTreeMap::len));
        let problem = if allowed.is_none() {
            Some((
                "wireguard",
                format!("cannot read WireGuard interface {interface}"),
            ))
        } else if self.c.config_file.is_some() {
            // The provider's file is not opened, so there is nothing to compare.
            None
        } else if installed.is_none() || installed != configured {
            Some((
                "peers",
                "installed WireGuard peers or allowed IPs do not match configuration".into(),
            ))
        } else {
            None
        };
        if let Some((code, message)) = problem {
            let hint = self.restart_wg.clone();
            self.problem(code, Degraded, message, hint, Some(RESTARTS_SERVICES));
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let handshakes = self
            .inside(&[wg, "show", interface, "latest-handshakes"])
            .unwrap_or_default();
        self.report.handshake_ages_seconds = handshakes
            .lines()
            .filter_map(|line| {
                let (_, stamp) = line.split_once(char::is_whitespace)?;
                let stamp: u64 = stamp.trim().parse().ok()?;
                Some((stamp > 0).then(|| now.saturating_sub(stamp)))
            })
            .collect();
    }

    /// Endpoints in a provider's file that are host names. The resolver is
    /// skipped, and so inactive, when there are none.
    fn endpoints(&mut self) {
        let Some(name) = &self.c.units.endpoint_resolver else {
            return;
        };
        let unit = self.unit(name);
        self.report.units.insert(name.clone(), unit.active.clone());
        let (wg, interface) = (&self.host.tools.wg, &self.c.interface);
        let endpoints = self.inside(&[wg, "show", interface, "endpoints"]);
        let message = if unit.active == "failed" || unit.restarting() {
            format!("{name} keeps failing, so endpoint host names are not kept up to date")
        } else if endpoints.is_some_and(|text| text.contains("(none)")) {
            "an endpoint host name is not resolved yet".into()
        } else {
            return;
        };
        let hint = format!("journalctl -b -u {name}");
        let note = "It retries on its own.";
        self.problem("endpoint", Degraded, message, hint, Some(note));
    }

    /// The port that the provider assigns, which is an element of a set.
    fn port_forwarding(&mut self) {
        let c = self.c;
        let (Some(name), Some(set)) = (&c.units.port_forwarding, &c.forwarded_ports_set) else {
            return;
        };
        let active = self.unit(name).active;
        self.report.units.insert(name.clone(), active);
        let (nft, table) = (&self.host.tools.nft, &c.tables.namespace.name);
        let list = [&**nft, "--stateless", "list", "set", "inet", table, set];
        let Some(text) = self.inside(&list) else {
            // Not the same as an empty set, which is the provider's doing.
            let hint = format!("ip netns exec {} {}", self.report.namespace, list.join(" "));
            let message = "cannot read the forwarded port from the namespace firewall";
            return self.problem("forwarding", Degraded, message, hint, None);
        };
        let ports = take_elements(&text, set).1;
        self.report.forwarded_port = match &*ports {
            [port] => Some(*port),
            _ => None,
        };
        if ports.len() > 1 {
            self.problem(
                "forwarding",
                Critical,
                format!(
                    "the firewall has {} forwarded ports, expected one",
                    ports.len()
                ),
                format!("systemctl restart {name}"),
                None,
            );
        } else if ports.is_empty() {
            self.problem(
                "forwarding",
                Degraded,
                "the provider forwards no port, so nobody can connect to the service",
                format!("journalctl -b -u {name}"),
                Some(
                    "Check that your account, server and WireGuard file have port forwarding, \
                     and that portForwarding.gateway is your provider's address.",
                ),
            );
        }
    }

    /// The tables outside the namespace: host link and endpoint pinning.
    fn host_tables(&mut self) {
        let c = self.c;
        if let (Some(link), Some(expected)) = (&c.host_link, &c.tables.host_link) {
            let state = self.table_state(None, expected);
            self.report.host_forward_guard = Some(state);
            if state != TableState::Match {
                self.problem(
                    "hostlink",
                    Critical,
                    format!(
                        "host-link table {} is {state}: \
                         the host may forward traffic through {}",
                        expected.name, link.host_interface
                    ),
                    self.reload(None, expected),
                    Some(REPLACES_TABLE),
                );
            }
        }
        if let Some(expected) = &c.tables.endpoint_pinning {
            let netns = c.socket_namespace.as_deref();
            let state = self.table_state(netns, expected);
            self.report.endpoint_pinning = Some(state);
            if state != TableState::Match {
                self.problem(
                    "pinning",
                    Critical,
                    format!(
                        "endpoint-pinning table {} is {state}: \
                         WireGuard is not pinned to the configured endpoints",
                        expected.name
                    ),
                    self.reload(netns, expected),
                    Some(REPLACES_TABLE),
                );
            }
        }
    }

    fn services(&mut self) {
        let namespace = file_id(&self.path);
        let resolv_conf = file_id(Path::new(&self.c.resolv_conf));
        let (services, containers) = (&self.c.services, &self.c.containers);
        for name in services.iter().chain(containers) {
            let unit = &self.units[name];
            let (failed, mut pid) = (unit.active == "failed", unit.main_pid);
            if failed || unit.restarting() {
                let what = if failed {
                    "failed"
                } else {
                    "keeps failing and restarting"
                };
                let note =
                    format!("Fix the cause the journal shows, then: systemctl restart {name}");
                self.problem(
                    "service",
                    Degraded,
                    format!("{name} {what}"),
                    format!("journalctl -b -u {name}"),
                    Some(&note),
                );
            } else if unit.active == "inactive" && unit.should_run() {
                self.problem(
                    "service",
                    Degraded,
                    format!("{name} is stopped"),
                    format!("systemctl start {name}"),
                    None,
                );
            }
            if pid > 0 && containers.contains(name) {
                pid = self.child(pid).unwrap_or(0);
                if pid == 0 {
                    self.problem(
                        "service",
                        Degraded,
                        format!("{name} has no container process that can be checked"),
                        format!("journalctl -b -u {name}"),
                        None,
                    );
                }
            }
            if pid == 0 {
                continue;
            }
            let process = self.host.proc.join(pid.to_string());
            let attached = namespace.is_some() && file_id(&process.join("ns/net")) == namespace;
            let resolver = file_id_in_root(&process.join("root"), "/etc/resolv.conf");
            let bound = resolv_conf.is_some() && resolver == resolv_conf;
            if let Some(service) = self.report.services.get_mut(name) {
                service.process_attached = Some(attached);
                service.resolv_conf_bound = Some(bound);
            }
            let restart = format!("systemctl restart {name}");
            if !attached {
                self.problem(
                    "service",
                    Critical,
                    format!("{name} runs outside the namespace"),
                    restart.clone(),
                    Some(&if containers.contains(name) {
                        "Check that the container has vpn.enable = true.".into()
                    } else {
                        format!("Check that systemd.services.{name}.vpn.enable is true.")
                    }),
                );
            }
            if !bound {
                self.problem(
                    "dns",
                    Critical,
                    format!("{name} does not see the namespace resolv.conf"),
                    restart,
                    None,
                );
            }
        }
    }

    /// The first child of a process: a container's, under Podman's monitor.
    fn child(&self, pid: u32) -> Option<u32> {
        let tasks = self.host.proc.join(format!("{pid}/task/{pid}/children"));
        let children = std::fs::read_to_string(tasks).ok()?;
        children.split_whitespace().next()?.parse().ok()
    }

    fn sockets(&mut self) {
        // Declared sockets, and any other that systemd ties to a service.
        let services = self.c.services.iter().map(|name| &self.units[name]);
        let sockets: BTreeSet<String> = services
            .flat_map(|unit| unit.triggered_by.iter().chain(&unit.sockets))
            .filter_map(|name| name.strip_suffix(".socket"))
            .chain(self.c.sockets.iter().map(String::as_str))
            .chain(self.c.helper_sockets.iter().map(String::as_str))
            .map(str::to_owned)
            .collect();
        for name in sockets {
            let socket = format!("{name}.socket");
            let unit = self.unit(&socket);
            if Path::new(&unit.netns) != self.path {
                self.problem(
                    "socket",
                    Critical,
                    format!("{socket} listens outside the namespace"),
                    format!("systemctl stop {socket}"),
                    Some(&format!(
                        "Set systemd.sockets.{name}.vpn.enable = true, or stop using this socket."
                    )),
                );
            } else if unit.active == "failed" {
                let note =
                    format!("Fix the cause the journal shows, then: systemctl restart {socket}");
                self.problem(
                    "socket",
                    Degraded,
                    format!("{socket} failed"),
                    format!("journalctl -b -u {socket}"),
                    Some(&note),
                );
            } else if unit.active == "inactive" && unit.should_run() {
                self.problem(
                    "socket",
                    Degraded,
                    format!("{socket} is stopped"),
                    format!("systemctl start {socket}"),
                    None,
                );
            }
            let entry = Socket {
                state: unit.active,
                namespace_path: unit.netns,
            };
            self.report.sockets.insert(name, entry);
        }
    }

    /// The host sockets of `publishToLocalhost` and `publishToLan`.
    fn host_sockets(&mut self) {
        for published in &self.c.published_ports {
            let (Some(socket), Some(host_port)) = (&published.socket, published.host_port) else {
                continue;
            };
            let socket = format!("{socket}.socket");
            let state = self.unit(&socket).active;
            if state == "active" {
                continue;
            }
            // Another program on the port is the usual cause.
            self.problem(
                "publish",
                Degraded,
                format!("host port {host_port} is not published: {socket} is {state}"),
                format!("systemctl restart {socket} || journalctl -b -u {socket}"),
                None,
            );
        }
    }
}

#[cfg(test)]
mod tests;

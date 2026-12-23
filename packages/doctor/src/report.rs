//! What the doctor prints, as text or JSON.

use std::collections::BTreeMap;
use std::fmt::{self, Write};

use serde::Serialize;
use serde_json::Value;

use crate::manifest::Namespace;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Traffic may bypass the tunnel or its filters, or a key is exposed.
    Critical,
    /// Something is down, which fails closed.
    Degraded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Ok,
    Problems,
}

/// A live nftables table compared with the configured ruleset.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TableState {
    Match,
    Differs,
    Missing,
    Unknown,
}

impl fmt::Display for TableState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Match => "match",
            Self::Differs => "differs",
            Self::Missing => "missing",
            Self::Unknown => "unknown",
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Problem {
    pub code: &'static str,
    pub severity: Severity,
    pub message: String,
    /// One command line that can be pasted as is.
    pub hint: String,
    /// Any prose about the hint.
    pub note: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Interface {
    pub kind: Option<String>,
    pub mtu: Option<u64>,
    pub up: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Service {
    pub state: String,
    #[serde(rename = "mainPID")]
    pub main_pid: u32,
    pub process_attached: Option<bool>,
    pub resolv_conf_bound: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Socket {
    pub state: String,
    pub namespace_path: String,
}

/// One namespace. A null field was not checked.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report<'a> {
    pub namespace: &'a str,
    pub configured: &'a Namespace,
    pub verdict: Verdict,
    pub problems: Vec<Problem>,
    pub exceptions: &'a [String],
    pub namespace_exists: bool,
    pub units: BTreeMap<String, String>,
    pub firewall: Option<TableState>,
    pub host_forward_guard: Option<TableState>,
    pub endpoint_pinning: Option<TableState>,
    /// The port that the provider forwards now.
    pub forwarded_port: Option<u16>,
    pub interfaces: Option<BTreeMap<String, Interface>>,
    pub ipv6_disabled: Option<bool>,
    #[serde(rename = "routesIPv4")]
    pub routes_ipv4: Option<Vec<Value>>,
    #[serde(rename = "routesIPv6")]
    pub routes_ipv6: Option<Vec<Value>>,
    pub installed_peer_count: Option<usize>,
    pub handshake_ages_seconds: Vec<Option<u64>>,
    pub sockets: BTreeMap<String, Socket>,
    pub services: BTreeMap<String, Service>,
}

/// Pretty JSON in ASCII: names that other tools report may hold characters
/// that a terminal acts on.
///
/// # Errors
/// Fails if a value cannot be represented in JSON.
pub fn to_json(reports: &[Report]) -> serde_json::Result<String> {
    let mut json = String::new();
    // Characters outside ASCII occur only inside strings.
    for c in serde_json::to_string_pretty(reports)?.chars() {
        if c.is_ascii() && c != '\x7f' {
            json.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(json, "\\u{unit:04x}");
            }
        }
    }
    Ok(json)
}

fn ago(age: Option<u64>) -> String {
    let Some(age) = age else {
        return "never".into();
    };
    let (unit, name) = [(86400, "d"), (3600, "h"), (60, "min")]
        .into_iter()
        .find(|(unit, _)| age >= *unit)
        .unwrap_or((1, "s"));
    format!("{} {name} ago", age / unit)
}

impl fmt::Display for Report<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let critical = self
            .problems
            .iter()
            .filter(|p| p.severity == Severity::Critical)
            .count();
        write!(f, "{}: ", self.namespace)?;
        match self.problems.len() {
            0 => write!(f, "OK")?,
            1 => write!(f, "1 problem")?,
            count => write!(f, "{count} problems")?,
        }
        if critical > 0 {
            write!(f, ", {critical} critical")?;
        }

        let c = self.configured;
        write!(f, "\n  {}; {} profile; ", c.interface, c.security_profile)?;
        if c.service_policy == "enforced" {
            write!(f, "service policy enforced; ")?;
        }
        write!(f, "DNS {}; IPv6 {}", c.dns, c.ipv6)?;
        if let Some(link) = &c.host_link {
            let (ns, host) = (&link.ns_address, &link.host_address);
            write!(f, "\n  host link: namespace {ns}, host {host}")?;
        }
        let direct = c.published_ports.iter().filter(|p| p.host_port.is_none());
        let ports: Vec<_> = direct
            .map(|p| format!("{} {}", p.protocol.to_uppercase(), p.port))
            .collect();
        if !ports.is_empty() {
            write!(f, "\n  published to host: {}", ports.join(", "))?;
        }
        for published in &c.published_ports {
            if let Some(host_port) = published.host_port {
                write!(
                    f,
                    "\n  published to {}: host port {host_port}, namespace port {}",
                    published.to, published.port
                )?;
            }
        }
        if let Some(port) = self.forwarded_port {
            write!(f, "\n  forwarded by the provider: port {port}")?;
        }
        for problem in &self.problems {
            let label = match problem.severity {
                Severity::Critical => "critical",
                Severity::Degraded => "problem",
            };
            write!(f, "\n  {label}: {}", problem.message)?;
            if let Some(note) = &problem.note {
                write!(f, "\n    note: {note}")?;
            }
            write!(f, "\n    fix: {}", problem.hint)?;
        }
        for exception in self.exceptions {
            write!(f, "\n  exception: {exception}")?;
        }
        for (name, service) in &self.services {
            let attached = match service.process_attached {
                Some(true) => "in namespace",
                Some(false) => "OUTSIDE namespace",
                None if service.main_pid > 0 => "not checked",
                None => "no process",
            };
            write!(f, "\n  service {name}: {}, {attached}", service.state)?;
        }
        if !self.handshake_ages_seconds.is_empty() {
            let ages: Vec<_> = self
                .handshake_ages_seconds
                .iter()
                .map(|age| ago(*age))
                .collect();
            write!(f, "\n  handshakes: {}", ages.join(", "))?;
        }
        Ok(())
    }
}

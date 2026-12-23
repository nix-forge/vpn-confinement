use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;

use lexopt::prelude::*;
use nix::unistd::geteuid;
use vpn_confinement_doctor::host::Host;
use vpn_confinement_doctor::inspect::inspect;
use vpn_confinement_doctor::manifest::Manifest;
use vpn_confinement_doctor::report::to_json;

const USAGE: &str = "usage: vpn-confinement-doctor [-h] [--json] [namespace]";
const HELP: &str = "Check VPN confinement namespaces on this host. Read-only and local.

  namespace   configured namespace; default: all
  --json      print a machine-readable report
  -h, --help  print this help

Every check is local and read-only: no network traffic, no unit or firewall
change, no command error output. Key files are checked for owner and mode but
never opened, and `wg show` is used only for fields without secrets. Firewall
tables are compared with the configured ruleset loaded into a throwaway network
namespace. Reachability is not probed; an idle handshake is not a failure.
Passing checks do not rule out every host communication path; review host
sockets and privileged helpers separately.

A \"critical\" problem means traffic may bypass the tunnel or its filters, or a
key is exposed; other problems mean something is down, which fails closed.
When the tunnel is down or units are changing state, only that is reported.

Exit status: 0 no problems, 1 problems found, 2 invalid arguments, not root or
an unreadable manifest.

--json prints one object per namespace: namespace, configured (build-time
manifest), verdict (\"ok\" or \"problems\"), problems [{code, severity (\"critical\"
or \"degraded\"), message, hint (one command line), note (prose or null)}],
exceptions, namespaceExists, units {unit: ActiveState}, firewall,
hostForwardGuard (the host-link table), endpointPinning (\"match\", \"differs\",
\"missing\" or \"unknown\"; null if not checked), forwardedPort, interfaces
{name: {kind, mtu, up}}, ipv6Disabled, routesIPv4, routesIPv6, installedPeerCount,
handshakeAgesSeconds, services
{name: {state, mainPID, processAttached, resolvConfBound}}, sockets
{name: {state, namespacePath}}.";

#[derive(Default)]
struct Args {
    help: bool,
    json: bool,
    /// Set by the wrapper that `doctor.nix` installs.
    manifest: Option<String>,
    namespace: Option<String>,
}

fn parse_args() -> Result<Args, lexopt::Error> {
    let mut args = Args::default();
    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => args.help = true,
            Long("json") => args.json = true,
            Long("manifest") => args.manifest = Some(parser.value()?.string()?),
            Value(value) if args.namespace.is_none() => args.namespace = Some(value.string()?),
            _ => return Err(arg.unexpected()),
        }
    }
    Ok(args)
}

/// Prints to stdout. A reader such as `head` may close it early.
fn print(text: &str) {
    let _ = writeln!(io::stdout(), "{text}");
}

/// Returns whether any namespace has a problem.
fn check() -> Result<bool, String> {
    let args = parse_args().map_err(|error| format!("{USAGE}\n{error}"))?;
    if args.help {
        print(&format!("{USAGE}\n\n{HELP}"));
        return Ok(false);
    }
    if !geteuid().is_root() {
        return Err("Run with sudo to inspect namespaces and confined process mounts.".into());
    }
    let path = args
        .manifest
        .ok_or("--manifest is missing; run the command that the NixOS module installs")?;
    let manifest: Manifest = fs::read_to_string(&path)
        .map_err(|error| error.to_string())
        .and_then(|text| serde_json::from_str(&text).map_err(|error| error.to_string()))
        .map_err(|error| format!("{path}: {error}"))?;

    let mut selected = manifest.namespaces;
    if let Some(name) = args.namespace {
        let known: Vec<_> = selected.keys().cloned().collect();
        selected.retain(|key, _| *key == name);
        if selected.is_empty() {
            let known = if known.is_empty() {
                "none".into()
            } else {
                known.join(", ")
            };
            return Err(format!(
                "{USAGE}\nunknown namespace; choose one of: {known}"
            ));
        }
    }

    let host = Host::new(manifest.tools);
    let reports: Vec<_> = selected
        .iter()
        .map(|(name, namespace)| inspect(&host, name, namespace))
        .collect();
    if args.json {
        print(&to_json(&reports).map_err(|error| error.to_string())?);
    } else {
        for report in &reports {
            print(&report.to_string());
        }
    }
    Ok(reports.iter().any(|report| !report.problems.is_empty()))
}

fn main() -> ExitCode {
    match check() {
        Ok(problems) => ExitCode::from(u8::from(problems)),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

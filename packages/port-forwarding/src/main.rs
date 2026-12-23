//! Keeps the port that a VPN provider forwards open in the namespace firewall,
//! and tells services which one it is.
//!
//! The port is an element of an nftables set that expires with the lease. If
//! this program or the provider stops, the port closes by itself.
//!
//! usage: vpn-confinement-port-forwarding SETTINGS

mod natpmp;

use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};
use std::{env, error, fs};

use natpmp::Lease;
use serde::Deserialize;

type Result<T> = std::result::Result<T, Box<dyn error::Error>>;

const RETRY: Duration = Duration::from_secs(5);
/// A gateway that grants shorter leases must not make services restart all the
/// time. The port is closed in between.
const SHORTEST_PAUSE: Duration = Duration::from_secs(5);
/// Services wait this long for the first port. Then they start without one.
const PATIENCE: Duration = Duration::from_secs(20);

/// `port-forwarding.nix` writes these; an unknown or missing field is an error,
/// so the two cannot drift apart.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Settings {
    gateway: Ipv4Addr,
    nft: PathBuf,
    /// The namespace firewall, and its set of forwarded ports.
    table: String,
    set: String,
    /// Ports with another purpose, such as a web UI. The provider chooses the
    /// port, and must not open these to its network.
    reserved_ports: Vec<u16>,
    /// Environment variables that name the port to services.
    variables: Vec<String>,
    outputs: Outputs,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Outputs {
    /// `EnvironmentFile` of the services.
    environment: PathBuf,
    /// Opens the port again when the firewall was replaced.
    rules: PathBuf,
    /// Exists when services that run have to read the environment again.
    changed: PathBuf,
}

/// nft commands that make `lease` the only element of the set. An element that
/// is added again would keep its old timeout.
fn rules(settings: &Settings, lease: Lease) -> String {
    let (table, set) = (&settings.table, &settings.set);
    let (port, lifetime) = (lease.port, lease.lifetime.as_secs());
    format!(
        "flush set inet {table} {set}\n\
         add element inet {table} {set} {{ {port} timeout {lifetime}s }}\n"
    )
}

fn environment(variables: &[String], port: Option<u16>) -> String {
    let Some(port) = port else {
        return "# The provider forwards no port.\n".into();
    };
    let mut text = format!("# The provider forwards port {port}.\n");
    for variable in variables {
        let _ = writeln!(text, "{variable}={port}");
    }
    text
}

fn replace(path: &Path, contents: &str) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, contents)?;
    fs::rename(temporary, path)
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

fn load(nft: &Path, rules: &str) -> Result<()> {
    let mut child = Command::new(nft)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()?;
    // Dropped at the end of the statement, which closes the pipe.
    child
        .stdin
        .take()
        .ok_or("nft has no input")?
        .write_all(rules.as_bytes())?;
    if !child.wait()?.success() {
        return Err("nft cannot open the port".into());
    }
    Ok(())
}

/// Lets the services that wait for this unit start.
fn notify_ready() -> io::Result<()> {
    if let Some(socket) = env::var_os("NOTIFY_SOCKET") {
        UnixDatagram::unbound()?.send_to(b"READY=1", socket)?;
    }
    Ok(())
}

fn serve(settings: &Settings) -> Result<()> {
    let outputs = &settings.outputs;
    let started = Instant::now();
    let mut ready = false;
    // What services were told last, also when that was "no port". The file
    // outlives a restart of this unit.
    let mut told = fs::read_to_string(&outputs.environment).ok();
    let mut problem = None;
    let mut expires = started;
    loop {
        let lease = natpmp::lease(settings.gateway).map_err(|error| error.to_string());
        let lease = lease.and_then(|lease| {
            if settings.reserved_ports.contains(&lease.port) {
                Err(format!(
                    "it forwards port {}, which this namespace uses for something else",
                    lease.port
                ))
            } else {
                Ok(lease)
            }
        });
        let pause = match lease {
            Ok(lease) => {
                let rules = rules(settings, lease);
                load(&settings.nft, &rules)?;
                replace(&outputs.rules, &rules)?;
                expires = Instant::now() + lease.lifetime;
                let environment = environment(&settings.variables, Some(lease.port));
                if told.as_ref() != Some(&environment) {
                    let running = ready || told.is_some();
                    replace(&outputs.environment, &environment)?;
                    if running {
                        fs::write(&outputs.changed, &environment)?;
                    }
                    told = Some(environment);
                    println!("the provider forwards port {}", lease.port);
                } else if problem.is_some() || !ready {
                    println!("the provider still forwards port {}", lease.port);
                }
                problem = None;
                if !ready {
                    notify_ready()?;
                    ready = true;
                }
                (lease.lifetime / 2).max(SHORTEST_PAUSE)
            }
            Err(error) => {
                if problem.as_ref() != Some(&error) {
                    eprintln!("no forwarded port from {}: {error}", settings.gateway);
                    problem = Some(error);
                }
                if Instant::now() >= expires {
                    remove(&outputs.rules)?;
                }
                if !ready && started.elapsed() >= PATIENCE {
                    eprintln!("services start without a forwarded port");
                    let environment = environment(&settings.variables, None);
                    replace(&outputs.environment, &environment)?;
                    told = Some(environment);
                    notify_ready()?;
                    ready = true;
                }
                RETRY
            }
        };
        sleep(pause);
    }
}

fn run() -> Result<()> {
    let path = env::args_os()
        .nth(1)
        .ok_or("usage: vpn-confinement-port-forwarding SETTINGS")?;
    let settings: Settings = serde_json::from_str(&fs::read_to_string(path)?)?;
    serve(&settings)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

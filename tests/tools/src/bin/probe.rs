//! Report what a confined service can see and reach, twice a second.
//!
//! Writes `STATE/report.json`: process credentials, which host IPC endpoints
//! connect, which other processes /proc shows, and whether the tunnel and its
//! resolver work. The socket checks repeat every round, so host daemons that
//! recreate their sockets while the probe runs are caught. It logs once to
//! stdout and syslog and reports readiness, so the test sees that the sockets
//! services need still work.
//!
//! usage: probe STATE TUNNEL

use std::error::Error;
use std::net::IpAddr;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;
use std::{env, fs, io, process};

use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};
use nix::unistd::{User, getuid};
use serde::Serialize;
use vpn_confinement_test_tools::{http, now, replace, resolve};

/// Facts that do not change while the service runs.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Process {
    uid: u32,
    /// The name libc finds for the uid, which needs nss-systemd for `DynamicUser`.
    user: Option<String>,
    no_new_privs: String,
    cap_eff: String,
    cap_bnd: String,
    packet_socket: bool,
    other_processes: Vec<u32>,
    /// Whether systemd-run works; null if the service cannot find it.
    systemd_run: Option<bool>,
}

/// Host endpoints that must stay out of reach.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)]
struct HostIpc {
    service_manager: bool,
    system_bus: bool,
    nscd: bool,
    resolved_varlink: bool,
    nix_daemon: bool,
    systemd_report: bool,
    user_manager: bool,
    container_engine: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report<'a> {
    #[serde(flatten)]
    process: &'a Process,
    #[serde(flatten)]
    host_ipc: HostIpc,
    tunnel: bool,
    resolved: Vec<IpAddr>,
    resolv_conf: String,
    time: f64,
}

/// Runs a command without output and waits at most 20 seconds.
fn succeeds(program: &str, args: &[&str]) -> io::Result<bool> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    for _ in 0..200 {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        sleep(Duration::from_millis(100));
    }
    child.kill()?;
    child.wait()?;
    Ok(false)
}

impl Process {
    fn inspect() -> Result<Self, Box<dyn Error>> {
        let status = fs::read_to_string("/proc/self/status")?;
        let field = |name: &str| {
            status
                .lines()
                .filter_map(|line| line.split_once(":\t"))
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.trim().to_owned())
                .ok_or(format!("/proc/self/status has no {name}"))
        };
        let packet = socket(
            AddressFamily::Packet,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            None,
        );
        let processes = fs::read_dir("/proc")?
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .filter(|pid| *pid != process::id());
        Ok(Self {
            uid: getuid().as_raw(),
            user: User::from_uid(getuid())?.map(|user| user.name),
            no_new_privs: field("NoNewPrivs")?,
            cap_eff: field("CapEff")?,
            cap_bnd: field("CapBnd")?,
            packet_socket: packet.is_ok(),
            other_processes: processes.collect(),
            systemd_run: match succeeds("systemd-run", &["--wait", "--quiet", "true"]) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                result => Some(result?),
            },
        })
    }
}

impl HostIpc {
    fn probe() -> Self {
        let connects = |path: &str| UnixStream::connect(path).is_ok();
        Self {
            service_manager: connects("/run/systemd/private"),
            system_bus: connects("/run/dbus/system_bus_socket"),
            nscd: connects("/run/nscd/socket"),
            resolved_varlink: connects("/run/systemd/resolve/io.systemd.Resolve"),
            nix_daemon: connects("/nix/var/nix/daemon-socket/socket"),
            systemd_report: Path::new("/run/systemd/report").exists(),
            user_manager: connects(&format!("/run/user/{}/systemd/private", getuid())),
            container_engine: connects("/run/docker.sock"),
        }
    }
}

fn syslog(message: &str) -> io::Result<()> {
    // Facility user, severity info.
    let message = format!("<14>{message}");
    UnixDatagram::unbound()?.send_to(message.as_bytes(), "/dev/log")?;
    Ok(())
}

fn notify_ready() -> io::Result<()> {
    let Ok(path) = env::var("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let address = match path.strip_prefix('@') {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(path)?,
    };
    UnixDatagram::unbound()?.send_to_addr(b"READY=1", &address)?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [state, tunnel] = &*args else {
        return Err("usage: probe STATE TUNNEL".into());
    };
    let (state, tunnel) = (PathBuf::from(state), tunnel.parse()?);
    let process = Process::inspect()?;
    println!("probe-stdout");
    syslog("probe-syslog")?;
    notify_ready()?;
    loop {
        let time = now();
        let mut resolved = resolve("probe.test");
        resolved.retain(IpAddr::is_ipv4);
        resolved.dedup();
        let report = Report {
            process: &process,
            host_ipc: HostIpc::probe(),
            tunnel: http(tunnel, Duration::from_secs(1)).unwrap_or(false),
            resolved,
            resolv_conf: fs::read_to_string("/etc/resolv.conf")?,
            time,
        };
        let json = serde_json::to_string(&report)?;
        replace(&state.join("report.json"), &json)?;
        sleep(Duration::from_millis(500));
    }
}

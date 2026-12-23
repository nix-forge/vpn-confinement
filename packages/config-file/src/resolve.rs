//! Keeps endpoints that are host names resolved.
//!
//! Names are resolved in the host's namespace. The answer can hold an address
//! that the sending namespace cannot reach, such as an IPv6 one; it gets no
//! handshake, and the first one is tried again. The pinning table admits an address
//! before WireGuard uses it.

use std::collections::BTreeMap;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{error, fs};

use crate::render::{Endpoints, endpoint_elements};
use crate::settings::Settings;

type Result<T> = std::result::Result<T, Box<dyn error::Error>>;

/// WireGuard discards a session this long after its handshake.
const SESSION: u64 = 180;
const POLL: Duration = Duration::from_secs(10);
const LONGEST_RETRY: Duration = Duration::from_secs(30);

/// One peer's counters from `wg show`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Traffic {
    handshake: u64,
    received: u64,
    sent: u64,
}

impl Traffic {
    /// Whether the peer stopped answering: it was sent something since the
    /// last look, nothing came back, and its session is over. An idle tunnel
    /// also has an old handshake, but sends nothing.
    fn unanswered(self, before: Self, now: u64) -> bool {
        now.saturating_sub(self.handshake) > SESSION
            && self.sent > before.sent
            && self.received == before.received
    }

    /// Whether the address chosen at `since` never worked. WireGuard does not
    /// count what it could not send, so `unanswered` would not notice.
    fn unused(self, since: u64, now: u64) -> bool {
        self.handshake < since && now.saturating_sub(since) > SESSION
    }
}

/// The address after the current one, so that a dead server is not retried
/// while the name has others.
fn next(addresses: &[SocketAddr], current: Option<SocketAddr>) -> Option<SocketAddr> {
    let after = current
        .and_then(|current| addresses.iter().position(|a| *a == current))
        .map_or(0, |index| (index + 1) % addresses.len());
    addresses.get(after).copied()
}

fn run(command: &[String], arguments: &[&str]) -> Result<String> {
    let (program, prefix) = command.split_first().ok_or("empty command")?;
    let output = Command::new(program)
        .args(prefix)
        .args(arguments)
        .output()?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{program} failed: {}", error.trim()).into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

fn traffic(settings: &Settings) -> Result<BTreeMap<String, Traffic>> {
    let show = |field| run(&settings.wg, &["show", &settings.interface, field]);
    let mut peers: BTreeMap<String, Traffic> = BTreeMap::new();
    for line in show("latest-handshakes")?.lines() {
        if let [key, time] = *line.split_whitespace().collect::<Vec<_>>() {
            peers.entry(key.into()).or_default().handshake = time.parse()?;
        }
    }
    for line in show("transfer")?.lines() {
        if let [key, received, sent] = *line.split_whitespace().collect::<Vec<_>>() {
            let peer = peers.entry(key.into()).or_default();
            (peer.received, peer.sent) = (received.parse()?, sent.parse()?);
        }
    }
    Ok(peers)
}

fn replace(path: &std::path::Path, contents: &str) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, contents)?;
    fs::rename(temporary, path)
}

/// Resolves and applies endpoints until the unit stops.
///
/// # Errors
/// Fails if a command that changes the tunnel fails; systemd then restarts
/// the unit.
pub fn serve(settings: &Settings) -> Result<()> {
    let endpoints = fs::read_to_string(&settings.outputs.endpoints)?;
    let endpoints: Endpoints = serde_json::from_str(&endpoints)?;
    let mut current: BTreeMap<&str, SocketAddr> = BTreeMap::new();
    let mut looked_up: BTreeMap<&str, u64> = BTreeMap::new();
    let mut before = traffic(settings)?;
    let mut retry = Duration::from_secs(1);
    loop {
        let after = traffic(settings)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut failed = false;
        for peer in &endpoints.named {
            let key = &*peer.public_key;
            let chosen = current.get(key).copied();
            let get = |peers: &BTreeMap<_, _>| peers.get(key).copied().unwrap_or_default();
            let unused = looked_up
                .get(key)
                .is_some_and(|since| get(&after).unused(*since, now));
            let unanswered = get(&after).unanswered(get(&before), now);
            if chosen.is_some() && !unused && !unanswered {
                continue;
            }
            let addresses: Vec<_> = match (&*peer.host, peer.port).to_socket_addrs() {
                Ok(addresses) => addresses.collect(),
                Err(error) => {
                    eprintln!("cannot resolve {}: {error}", peer.host);
                    failed = true;
                    continue;
                }
            };
            looked_up.insert(key, now);
            // An idle tunnel is also unused. It starts again from the first
            // address: the list has those that the host cannot reach last.
            let tried = chosen.filter(|_| unanswered);
            let Some(address) = next(&addresses, tried).filter(|a| Some(*a) != chosen) else {
                continue;
            };
            current.insert(key, address);
            if !settings.load_pinning.is_empty() {
                let allowed: Vec<_> = current.values().chain(&endpoints.fixed).copied().collect();
                let rules = endpoint_elements(&settings.pinning_table, &allowed);
                replace(&settings.outputs.endpoint_elements, &rules)?;
                run(&settings.load_pinning, &[])?;
            }
            let endpoint = address.to_string();
            let set = [
                "set",
                &settings.interface,
                "peer",
                key,
                "endpoint",
                &endpoint,
            ];
            run(&settings.wg, &set)?;
            println!("{} is {endpoint}", peer.host);
        }
        before = after;
        sleep(if failed { retry } else { POLL });
        retry = if failed {
            (retry * 2).min(LONGEST_RETRY)
        } else {
            Duration::from_secs(1)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_peer_that_stopped_answering_is_looked_up_again() {
        let seen = |handshake, received, sent| Traffic {
            handshake,
            received,
            sent,
        };
        let now = 10_000;
        let old = now - SESSION - 1;
        assert!(seen(old, 5, 20).unanswered(seen(old, 5, 10), now));
        assert!(
            seen(0, 0, 148).unanswered(seen(0, 0, 0), now),
            "never answered"
        );
        assert!(!seen(old, 5, 10).unanswered(seen(old, 5, 10), now), "idle");
        assert!(
            !seen(now, 5, 20).unanswered(seen(old, 5, 10), now),
            "new session"
        );
        assert!(
            !seen(old, 6, 20).unanswered(seen(old, 5, 10), now),
            "answered"
        );
    }

    #[test]
    fn an_address_without_a_handshake_is_given_up() {
        let peer = |handshake| Traffic {
            handshake,
            ..Traffic::default()
        };
        let (since, late) = (10_000, 10_000 + SESSION + 1);
        assert!(peer(since - 1).unused(since, late));
        assert!(!peer(since - 1).unused(since, since + SESSION), "too early");
        assert!(!peer(since + 5).unused(since, late), "it worked");
    }

    #[test]
    fn a_dead_address_moves_to_the_back() {
        let [a, b, c] = [1, 2, 3].map(|n| SocketAddr::from(([192, 0, 2, n], 51820)));
        assert_eq!(next(&[a, b], None), Some(a));
        assert_eq!(next(&[a, b], Some(a)), Some(b));
        assert_eq!(next(&[a, b], Some(b)), Some(a));
        assert_eq!(
            next(&[a, b], Some(c)),
            Some(a),
            "the provider moved the name"
        );
        assert_eq!(next(&[], Some(a)), None);
    }
}

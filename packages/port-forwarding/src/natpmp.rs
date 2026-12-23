//! NAT-PMP port mappings (RFC 6886), as VPN providers use them.
//!
//! A home router maps a port of its own to the port that a client names. A VPN
//! provider instead gives the tunnel a port and sends it on unchanged: the
//! client asks with internal port 0, and listens on the port it is given.

use std::fmt;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

const PORT: u16 = 5351;
const INTERNAL_PORT: u16 = 0;
/// Any port: the gateway decides. Proton VPN documents 1, not the RFC's 0.
const SUGGESTED_PORT: u16 = 1;
/// The lifetime that Proton VPN documents, in seconds.
const LIFETIME: u32 = 60;
/// The first wait for an answer. Each further one is twice as long (RFC 6886,
/// section 3.1), 8 seconds in total.
const FIRST_WAIT: Duration = Duration::from_millis(250);
const ATTEMPTS: u32 = 5;

#[derive(Clone, Copy, Debug)]
enum Protocol {
    Udp = 1,
    Tcp = 2,
}

/// A port that the gateway forwards, over both protocols.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lease {
    pub port: u16,
    pub lifetime: Duration,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    NoAnswer,
    Refused(u16),
    /// The gateway gave UDP and TCP different ports. An application listens on
    /// one port for both.
    Different(u16, u16),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            // An ICMP error: nothing listens there.
            ErrorKind::ConnectionRefused => Self::NoAnswer,
            _ => Self::Io(error),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::NoAnswer => f.write_str("it does not answer"),
            Self::Refused(code) => {
                let reason = match code {
                    1 => "unsupported version",
                    2 => "not authorized",
                    3 => "network failure",
                    4 => "out of resources",
                    5 => "unsupported operation",
                    _ => "unknown reason",
                };
                write!(f, "it refuses: {reason} (code {code})")
            }
            Self::Different(udp, tcp) => {
                write!(f, "it forwards UDP port {udp} but TCP port {tcp}")
            }
        }
    }
}

fn request(protocol: Protocol) -> [u8; 12] {
    let mut packet = [0; 12]; // version 0
    packet[1] = protocol as u8;
    packet[4..6].copy_from_slice(&INTERNAL_PORT.to_be_bytes());
    packet[6..8].copy_from_slice(&SUGGESTED_PORT.to_be_bytes());
    packet[8..12].copy_from_slice(&LIFETIME.to_be_bytes());
    packet
}

/// Reads an answer. None if it belongs to another request.
fn answer(protocol: Protocol, packet: &[u8]) -> Option<Result<Lease, Error>> {
    let &[_, operation, code0, code1, ..] = packet else {
        return None;
    };
    if operation != 128 + protocol as u8 {
        return None;
    }
    let code = u16::from_be_bytes([code0, code1]);
    if code != 0 {
        return Some(Err(Error::Refused(code)));
    }
    // Version, operation, code, epoch, internal port, port, lifetime.
    let packet: &[u8; 16] = packet.try_into().ok()?;
    let word = |at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
    if packet[0] != 0 || word(8) != INTERNAL_PORT {
        return None;
    }
    let port = word(10);
    // Never longer than asked for, so that a lost lease closes the port soon.
    let lifetime = (u32::from(word(12)) << 16 | u32::from(word(14))).min(LIFETIME);
    if port == 0 || lifetime == 0 {
        return Some(Err(Error::Refused(2)));
    }
    Some(Ok(Lease {
        port,
        lifetime: Duration::from_secs(lifetime.into()),
    }))
}

fn map(socket: &UdpSocket, protocol: Protocol) -> Result<Lease, Error> {
    for attempt in 0..ATTEMPTS {
        socket.send(&request(protocol))?;
        let deadline = Instant::now() + FIRST_WAIT * 2u32.pow(attempt);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            socket.set_read_timeout(Some(left))?;
            let mut packet = [0; 64];
            match socket.recv(&mut packet) {
                Ok(length) => {
                    if let Some(result) = answer(protocol, &packet[..length]) {
                        return result;
                    }
                }
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    Err(Error::NoAnswer)
}

/// Asks the gateway for a port, or to keep the one it gave.
///
/// # Errors
/// Fails if the gateway does not forward one port for both protocols.
pub fn lease(gateway: Ipv4Addr) -> Result<Lease, Error> {
    // Connected, so the kernel drops what others send.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect((gateway, PORT))?;
    let udp = map(&socket, Protocol::Udp)?;
    let tcp = map(&socket, Protocol::Tcp)?;
    if udp.port != tcp.port {
        return Err(Error::Different(udp.port, tcp.port));
    }
    Ok(Lease {
        port: udp.port,
        lifetime: udp.lifetime.min(tcp.lifetime),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(operation: u8, code: u8, internal: u8, port: u16, lifetime: u32) -> Vec<u8> {
        let mut packet = vec![0, operation, 0, code, 0, 0, 0, 9, 0, internal];
        packet.extend(port.to_be_bytes());
        packet.extend(lifetime.to_be_bytes());
        packet
    }

    #[test]
    fn asks_as_the_provider_documents() {
        // natpmpc -a 1 0 tcp 60
        assert_eq!(
            request(Protocol::Tcp),
            [0, 2, 0, 0, 0, 0, 0, 1, 0, 0, 0, 60]
        );
        assert_eq!(request(Protocol::Udp)[1], 1);
    }

    #[test]
    fn reads_the_port_and_a_bounded_lifetime() {
        let lease = |lifetime| Lease {
            port: 53186,
            lifetime: Duration::from_secs(lifetime),
        };
        let read = |packet: &[u8]| answer(Protocol::Udp, packet).unwrap().unwrap();
        assert_eq!(read(&reply(129, 0, 0, 53186, 30)), lease(30));
        assert_eq!(read(&reply(129, 0, 0, 53186, u32::MAX)), lease(60));
    }

    #[test]
    fn reports_a_refusal() {
        for packet in [
            reply(129, 2, 0, 0, 0),
            // A short error, and a mapping that is none.
            vec![0, 129, 0, 2],
            reply(129, 0, 0, 0, 60),
            reply(129, 0, 0, 53186, 0),
        ] {
            let result = answer(Protocol::Udp, &packet);
            assert!(matches!(result, Some(Err(Error::Refused(2)))), "{packet:?}");
        }
    }

    #[test]
    fn ignores_what_is_no_answer_to_the_request() {
        for packet in [
            vec![],
            vec![0, 129],
            // TCP, another internal port, too short, too long, a request.
            reply(130, 0, 0, 53186, 60),
            reply(129, 0, 7, 53186, 60),
            reply(129, 0, 0, 53186, 60)[..15].to_vec(),
            [reply(129, 0, 0, 53186, 60), vec![0]].concat(),
            request(Protocol::Udp).to_vec(),
        ] {
            assert!(answer(Protocol::Udp, &packet).is_none(), "{packet:?}");
        }
    }
}

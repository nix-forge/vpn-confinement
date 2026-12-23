//! UDP over a host link: the two ends, and an attacker.
//!
//! usage: udp echo PORT...
//!        udp ask ADDRESS PORT `SOURCE_PORT` TEXT
//!        udp forge SOURCE `SOURCE_PORT` TARGET `TARGET_PORT`

use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd;
use std::thread;
use std::time::Duration;

use nix::errno::Errno;
use nix::sys::socket::{
    AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn, sendto, socket,
};

/// Answers with what it was sent. "also PORT" first sends to that other port
/// of the client from the same socket: a flow that the client did not open,
/// which the firewall must drop.
fn echo(socket: &UdpSocket) -> io::Result<()> {
    let mut data = [0; 2048];
    loop {
        let (length, client) = socket.recv_from(&mut data)?;
        let text = String::from_utf8_lossy(&data[..length]);
        if let Some(port) = text.strip_prefix("also ").and_then(|p| p.parse().ok()) {
            // The output policy reports its drop as an error.
            let _ = socket.send_to(b"unasked", SocketAddr::new(client.ip(), port));
        }
        let _ = socket.send_to(&data[..length], client);
    }
}

/// Prints the answer to one datagram.
fn ask(target: SocketAddrV4, source_port: u16, text: &str) -> io::Result<()> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, source_port))?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    // Connected: an answer from another address or port is not delivered.
    socket.connect(target)?;
    socket.send(text.as_bytes())?;
    let mut data = [0; 2048];
    let length = socket.recv(&mut data)?;
    println!("{}", String::from_utf8_lossy(&data[..length]));
    Ok(())
}

/// Sends a datagram with a source address that is not the sender's, and
/// prints whether the firewall let it out. Needs `CAP_NET_RAW`, which some
/// service modules grant.
fn forge(source: SocketAddrV4, target: SocketAddrV4) -> Result<(), Box<dyn Error>> {
    let payload = b"forged";
    let length = u16::try_from(8 + payload.len())?;
    // Version 4, five words, TTL 64, UDP. The kernel fills in the total
    // length, the identification and the checksum.
    let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
    packet.extend(source.ip().octets());
    packet.extend(target.ip().octets());
    for field in [source.port(), target.port(), length, 0] {
        packet.extend(field.to_be_bytes());
    }
    packet.extend(payload);
    let raw = socket(
        AddressFamily::Inet,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::Raw,
    )?;
    let address = SockaddrIn::from(SocketAddrV4::new(*target.ip(), 0));
    match sendto(raw.as_raw_fd(), &packet, &address, MsgFlags::empty()) {
        Ok(_) => println!("sent"),
        Err(Errno::EPERM) => println!("blocked"),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let address = |ip: &str, port: &str| -> Result<_, Box<dyn Error>> {
        Ok(SocketAddrV4::new(ip.parse()?, port.parse()?))
    };
    match args[..] {
        ["echo", ref ports @ ..] if !ports.is_empty() => {
            let mut threads = Vec::new();
            for port in ports {
                let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port.parse()?))?;
                threads.push(thread::spawn(move || echo(&socket)));
            }
            for thread in threads {
                thread.join().map_err(|_| "a listener panicked")??;
            }
            Ok(())
        }
        ["ask", ip, port, source_port, text] => {
            Ok(ask(address(ip, port)?, source_port.parse()?, text)?)
        }
        ["forge", source, source_port, target, target_port] => {
            forge(address(source, source_port)?, address(target, target_port)?)
        }
        _ => Err("usage: udp echo PORT... | ask ADDRESS PORT SOURCE_PORT TEXT | forge SOURCE SOURCE_PORT TARGET TARGET_PORT".into()),
    }
}

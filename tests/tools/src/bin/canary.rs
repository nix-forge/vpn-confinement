//! Answer HTTP on TCP 8080 with "canary" and echo UDP 4444, IPv4 and IPv6.

use std::io::{self, Read, Write};
use std::net::{Ipv6Addr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

use vpn_confinement_test_tools::{ECHO_PORT, HTTP_BODY, HTTP_PORT};

fn echo(socket: &UdpSocket) -> io::Result<()> {
    let mut data = [0; 4096];
    loop {
        let (length, peer) = socket.recv_from(&mut data)?;
        // The route back may be gone; the next peer is not affected.
        let _ = socket.send_to(&data[..length], peer);
    }
}

fn answer(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let _ = stream.read(&mut [0; 1024])?;
    write!(stream, "HTTP/1.0 200 OK\r\n\r\n{HTTP_BODY}\n")
}

fn main() -> io::Result<()> {
    // On Linux an IPv6 wildcard socket also serves IPv4 (net.ipv6.bindv6only=0).
    let udp = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, ECHO_PORT))?;
    let tcp = TcpListener::bind((Ipv6Addr::UNSPECIFIED, HTTP_PORT))?;
    thread::spawn(move || echo(&udp));
    for stream in tcp.incoming() {
        let _ = stream.and_then(answer);
    }
    Ok(())
}

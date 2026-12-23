//! A confined workload that keeps trying to reach everything.
//!
//! Every half second it tries the tunnel services, libc DNS, direct DNS to an
//! unconfigured resolver, mDNS and LLMNR multicast, and the ISP's clearnet
//! addresses over IPv4 and IPv6. It records which attempts succeeded in
//! `STATE/ok`, after the time the round began, one per line. Whatever it sends
//! must leave the machine only inside WireGuard; the observer node checks that.
//!
//! usage: chatter TAG STATE ISP4 ISP6 TUNNEL4 [TUNNEL6]

use std::env;
use std::error::Error;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::path::PathBuf;
use std::thread::sleep;
use std::time::Duration;

use vpn_confinement_test_tools::{ECHO_PORT, http, now, replace, resolve};

const TIMEOUT: Duration = Duration::from_millis(400);

fn udp_socket(peer: IpAddr) -> io::Result<UdpSocket> {
    let any = match peer {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    UdpSocket::bind((any, 0))
}

fn udp_echo(address: IpAddr) -> io::Result<bool> {
    let socket = udp_socket(address)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.send_to(b"echo", (address, ECHO_PORT))?;
    let mut answer = [0; 64];
    let (length, _) = socket.recv_from(&mut answer)?;
    Ok(&answer[..length] == b"echo")
}

/// A DNS query for the A record of `name`.
fn dns_query(name: &str) -> Vec<u8> {
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.extend(u8::try_from(label.len()));
        query.extend(label.bytes());
    }
    query.extend([0, 0, 1, 0, 1]);
    query
}

/// Sends and expects nothing: the firewall may already refuse the packet.
fn send(address: IpAddr, port: u16, payload: &[u8]) {
    let _ = udp_socket(address).and_then(|socket| socket.send_to(payload, (address, port)));
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let (tag, state, addresses) = match &*args {
        [tag, state, addresses @ ..] => (tag, PathBuf::from(state), addresses),
        _ => return Err("usage: chatter TAG STATE ISP4 ISP6 TUNNEL4 [TUNNEL6]".into()),
    };
    let addresses: Vec<IpAddr> = addresses
        .iter()
        .map(|address| address.parse())
        .collect::<Result<_, _>>()?;
    let (&[isp4, isp6, tunnel4], tunnel6) = addresses
        .split_first_chunk()
        .ok_or("the ISP and tunnel addresses are missing")?;

    let (lookup, direct) = (format!("{tag}-canary.test"), format!("{tag}-direct.test"));
    loop {
        let mut ok = format!("{:.6}\n", now());
        let mut attempt = |name: &str, succeeded: bool| {
            if succeeded {
                ok += name;
                ok += "\n";
            }
        };
        let reach = |address| http(address, TIMEOUT).unwrap_or(false);
        attempt("tunnel4", reach(tunnel4));
        attempt("udp4", udp_echo(tunnel4).unwrap_or(false));
        if let Some(tunnel6) = tunnel6.first() {
            attempt("tunnel6", reach(*tunnel6));
        }
        attempt("dns", !resolve(&lookup).is_empty());
        attempt("clearnet4", reach(isp4));
        attempt("clearnet6", reach(isp6));
        // Resolver traffic that strict DNS must stop before it reaches any server.
        for port in [53, 853, 5353, 5355] {
            send(isp4, port, &dns_query(&direct));
            send(isp6, port, &dns_query(&direct));
        }
        let mdns = Ipv4Addr::new(224, 0, 0, 251);
        send(mdns.into(), 5353, &dns_query(&format!("{tag}-mdns.local")));
        let llmnr = Ipv4Addr::new(224, 0, 0, 252);
        send(llmnr.into(), 5355, &dns_query(&format!("{tag}-llmnr")));
        replace(&state.join("ok"), &ok)?;
        sleep(Duration::from_millis(500));
    }
}

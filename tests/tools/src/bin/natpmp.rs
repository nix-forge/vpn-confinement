//! A VPN provider's NAT-PMP gateway: grants the port that a file names, as
//! Proton VPN does. No answer while the file is missing.
//!
//! usage: natpmp ADDRESS FILE

use std::error::Error;
use std::net::UdpSocket;
use std::{env, fs};

fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = env::args().skip(1);
    let (Some(address), Some(file)) = (arguments.next(), arguments.next()) else {
        return Err("usage: natpmp ADDRESS FILE".into());
    };
    let socket = UdpSocket::bind((address, 5351))?;
    let mut packet = [0; 64];
    loop {
        let (length, client) = socket.recv_from(&mut packet)?;
        // Version, operation, internal port, suggested port, lifetime.
        // The ports are the ones that Proton VPN documents: 0 and 1.
        let ([0, operation @ (1 | 2), 0, 0, 0, 0, 0, 1, ..], 12) = (&packet, length) else {
            continue;
        };
        let Ok(port) = fs::read_to_string(&file) else {
            continue;
        };
        let port: u16 = port.trim().parse()?;
        let mut answer = vec![0, 128 + operation, 0, 0, 0, 0, 0, 1];
        answer.extend(&packet[4..6]);
        answer.extend(port.to_be_bytes());
        answer.extend(&packet[8..12]);
        let _ = socket.send_to(&answer, client);
    }
}

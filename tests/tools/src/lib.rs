//! Code that the test workloads share.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The canary's HTTP port and its answer.
pub const HTTP_PORT: u16 = 8080;
pub const HTTP_BODY: &str = "canary";
/// The canary's UDP echo port.
pub const ECHO_PORT: u16 = 4444;

/// Whether the canary at `address` answers HTTP.
///
/// # Errors
/// Fails if the connection fails or times out.
pub fn http(address: IpAddr, timeout: Duration) -> io::Result<bool> {
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(address, HTTP_PORT), timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.write_all(b"GET / HTTP/1.0\r\n\r\n")?;
    let mut answer = [0; 256];
    let length = stream.read(&mut answer)?;
    Ok(String::from_utf8_lossy(&answer[..length]).contains(HTTP_BODY))
}

/// The addresses of a name according to libc, as any service would ask.
#[must_use]
pub fn resolve(name: &str) -> Vec<IpAddr> {
    let addresses = (name, 80).to_socket_addrs();
    addresses.map_or_else(|_| Vec::new(), |found| found.map(|a| a.ip()).collect())
}

/// Seconds since the epoch.
#[must_use]
pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

/// Replaces a file in one step, so that a reader never sees half of it.
///
/// # Errors
/// Fails if the file cannot be written.
pub fn replace(path: &Path, contents: &str) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, contents)?;
    fs::rename(temporary, path)
}

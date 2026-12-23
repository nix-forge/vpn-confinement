//! A strict reader for the WireGuard files that VPN providers hand out.
//!
//! Every value is parsed into a type before it is used, because the output
//! ends up in commands that run as root. Errors name the line and the setting,
//! never the value: it may be a key.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// An address with a prefix length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cidr {
    pub address: IpAddr,
    pub prefix: u8,
}

impl FromStr for Cidr {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, ()> {
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (address, Some(number(prefix).ok_or(())?)),
            None => (value, None),
        };
        let address: IpAddr = address.parse().map_err(|_| ())?;
        let longest = if address.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(longest);
        (prefix <= longest)
            .then_some(Self { address, prefix })
            .ok_or(())
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

/// A Curve25519 key in base64. `Debug` hides it.
#[derive(Clone, Eq, PartialEq)]
pub struct Key(String);

impl Key {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Key {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, ()> {
        let base64 = |c: u8| c.is_ascii_alphanumeric() || c == b'+' || c == b'/';
        let valid = value.len() == 44
            && value.ends_with('=')
            && value.bytes().take(43).all(base64)
            // The last digit carries four bits: the other two must be zero.
            && value[42..43].contains(|c| "AEIMQUYcgkosw048".contains(c));
        valid.then(|| Self(value.into())).ok_or(())
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(hidden)")
    }
}

/// A host name, checked so that it can only be a name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Host {
    Address(IpAddr),
    Name(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Endpoint {
    pub host: Host,
    pub port: u16,
}

impl FromStr for Endpoint {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, ()> {
        let (host, port) = value.rsplit_once(':').ok_or(())?;
        let port = number(port).filter(|port| *port > 0).ok_or(())?;
        let host = if let Some(address) = host.strip_prefix('[') {
            let address = address.strip_suffix(']').ok_or(())?;
            Host::Address(IpAddr::V6(address.parse().map_err(|_| ())?))
        } else if let Ok(address) = host.parse() {
            // An unbracketed IPv6 address leaves the port ambiguous.
            Host::Address(IpAddr::V4(address))
        } else if is_domain(host) {
            Host::Name(host.into())
        } else {
            return Err(());
        };
        Ok(Self { host, port })
    }
}

#[derive(Clone, Debug)]
pub struct Peer {
    pub public_key: Key,
    pub preshared_key: Option<Key>,
    pub allowed_ips: Vec<Cidr>,
    pub endpoint: Endpoint,
    pub keepalive: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub private_key: Key,
    pub addresses: Vec<Cidr>,
    pub dns: Vec<IpAddr>,
    pub search: Vec<String>,
    pub mtu: Option<u16>,
    pub listen_port: Option<u16>,
    pub peers: Vec<Peer>,
    /// Settings that do not apply here, with the line and the reason.
    pub ignored: Vec<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Error(String);

impl Error {
    pub(crate) fn new(message: String) -> Self {
        Self(message)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// A decimal number without signs or spaces.
fn number<T: FromStr>(value: &str) -> Option<T> {
    let digits = !value.is_empty() && value.bytes().all(|c| c.is_ascii_digit());
    digits.then(|| value.parse().ok()).flatten()
}

fn is_domain(value: &str) -> bool {
    let name = value.strip_suffix('.').unwrap_or(value);
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    };
    name.len() <= 253
        && name.split('.').all(label)
        // A malformed address is not a name.
        && name.contains(|c: char| c.is_ascii_alphabetic())
}

/// The settings of one section that may appear once.
struct Setting<T> {
    value: Option<T>,
}

impl<T> Default for Setting<T> {
    fn default() -> Self {
        Self { value: None }
    }
}

/// One `key = value` line.
struct Line<'a> {
    number: usize,
    key: &'a str,
    value: &'a str,
}

impl Line<'_> {
    fn error(&self, problem: &str) -> Error {
        Error(format!("line {}: {} {problem}", self.number, self.key))
    }

    fn parse_key(&self) -> Result<Key, Error> {
        let key = self.value.parse();
        key.map_err(|()| self.error("is not a WireGuard key"))
    }

    fn number(&self) -> Result<u16, Error> {
        number(self.value).ok_or_else(|| self.error("is not a number from 0 to 65535"))
    }

    /// A comma-separated list. An empty value is an empty list, as in wg.
    fn list(&self) -> impl Iterator<Item = &str> {
        self.value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
    }

    fn cidrs(&self) -> Result<Vec<Cidr>, Error> {
        self.list()
            .map(|item| {
                item.parse()
                    .map_err(|()| self.error("has an invalid value"))
            })
            .collect()
    }

    fn set<T>(&self, setting: &mut Setting<T>, value: T) -> Result<(), Error> {
        match setting.value.replace(value) {
            None => Ok(()),
            Some(_) => Err(self.error("is set twice")),
        }
    }
}

#[derive(Default)]
struct RawPeer {
    line: usize,
    public_key: Setting<Key>,
    preshared_key: Setting<Key>,
    allowed_ips: Vec<Cidr>,
    endpoint: Setting<Endpoint>,
    keepalive: Setting<Option<u16>>,
}

impl RawPeer {
    fn read(&mut self, line: &Line) -> Result<(), Error> {
        match &*line.key.to_ascii_lowercase() {
            "publickey" => line.set(&mut self.public_key, line.parse_key()?),
            "presharedkey" => line.set(&mut self.preshared_key, line.parse_key()?),
            "allowedips" => {
                self.allowed_ips.extend(line.cidrs()?);
                Ok(())
            }
            "endpoint" => {
                let endpoint = line.value.parse().map_err(|()| {
                    line.error(
                        "is not an address or host name with a port, such as 192.0.2.1:51820",
                    )
                })?;
                line.set(&mut self.endpoint, endpoint)
            }
            "persistentkeepalive" => {
                let seconds = if line.value.eq_ignore_ascii_case("off") {
                    0
                } else {
                    line.number()?
                };
                line.set(&mut self.keepalive, (seconds > 0).then_some(seconds))
            }
            _ => Err(line.error("is not a known [Peer] setting")),
        }
    }

    fn finish(self) -> Result<Peer, Error> {
        let missing = |key| Error(format!("the [Peer] at line {} has no {key}", self.line));
        if self.allowed_ips.is_empty() {
            return Err(missing("AllowedIPs"));
        }
        Ok(Peer {
            public_key: self.public_key.value.ok_or_else(|| missing("PublicKey"))?,
            preshared_key: self.preshared_key.value,
            endpoint: self.endpoint.value.ok_or_else(|| missing("Endpoint"))?,
            allowed_ips: self.allowed_ips,
            keepalive: self.keepalive.value.flatten(),
        })
    }
}

#[derive(Default)]
struct RawInterface {
    private_key: Setting<Key>,
    addresses: Vec<Cidr>,
    dns: Vec<IpAddr>,
    search: Vec<String>,
    mtu: Setting<u16>,
    listen_port: Setting<u16>,
    ignored: Vec<String>,
}

impl RawInterface {
    fn read(&mut self, line: &Line) -> Result<(), Error> {
        let mut ignore = |why: &str| {
            self.ignored
                .push(format!("line {}: {} {why}", line.number, line.key));
            Ok(())
        };
        match &*line.key.to_ascii_lowercase() {
            "privatekey" => line.set(&mut self.private_key, line.parse_key()?),
            "address" => {
                self.addresses.extend(line.cidrs()?);
                Ok(())
            }
            "dns" => {
                for item in line.list() {
                    if let Ok(address) = item.parse() {
                        self.dns.push(address);
                    } else if is_domain(item) {
                        self.search.push(item.into());
                    } else {
                        return Err(line.error("has an invalid value"));
                    }
                }
                Ok(())
            }
            "mtu" => {
                let mtu = line.number()?;
                // IPv4 needs 576 bytes and IPv6 1280.
                if mtu < 576 {
                    return Err(line.error("is too small"));
                }
                line.set(&mut self.mtu, mtu)
            }
            "listenport" => line.set(&mut self.listen_port, line.number()?),
            "preup" | "postup" | "predown" | "postdown" => {
                ignore("ignored: commands in the file never run")
            }
            "table" | "fwmark" | "saveconfig" => ignore("ignored: the module sets this itself"),
            _ => Err(line.error("is not a known [Interface] setting")),
        }
    }
}

enum Section {
    None,
    Interface,
    Peer(RawPeer),
}

impl FromStr for Config {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let mut interface = RawInterface::default();
        let mut seen_interface = false;
        let mut section = Section::None;
        let mut peers = Vec::new();
        // Some providers save their files with a byte order mark.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for (index, raw) in text.lines().enumerate() {
            let number = index + 1;
            let content = raw.split('#').next().unwrap_or_default().trim();
            if content.is_empty() {
                continue;
            }
            if content.starts_with('[') {
                if let Section::Peer(peer) = std::mem::replace(&mut section, Section::None) {
                    peers.push(peer.finish()?);
                }
                section = if content.eq_ignore_ascii_case("[interface]") {
                    if std::mem::replace(&mut seen_interface, true) {
                        return Err(Error(format!("line {number}: a second [Interface]")));
                    }
                    Section::Interface
                } else if content.eq_ignore_ascii_case("[peer]") {
                    Section::Peer(RawPeer {
                        line: number,
                        ..RawPeer::default()
                    })
                } else {
                    return Err(Error(format!("line {number}: unknown section")));
                };
                continue;
            }
            let (key, value) = content
                .split_once('=')
                .ok_or_else(|| Error(format!("line {number}: not a setting")))?;
            let line = Line {
                number,
                key: key.trim(),
                value: value.trim(),
            };
            // The name is printed in errors: it may not be part of a key.
            if !line.key.bytes().all(|c| c.is_ascii_alphanumeric()) || line.key.len() > 24 {
                return Err(Error(format!("line {number}: not a setting")));
            }
            match &mut section {
                Section::None => return Err(line.error("is outside a section")),
                Section::Interface => interface.read(&line)?,
                Section::Peer(peer) => peer.read(&line)?,
            }
        }
        if let Section::Peer(peer) = section {
            peers.push(peer.finish()?);
        }
        let missing = |what| Error(format!("the file has no {what}"));
        if interface.addresses.is_empty() {
            return Err(missing("Address"));
        }
        if peers.is_empty() {
            return Err(missing("[Peer] section"));
        }
        Ok(Self {
            private_key: interface
                .private_key
                .value
                .ok_or_else(|| missing("PrivateKey"))?,
            addresses: interface.addresses,
            dns: interface.dns,
            search: interface.search,
            mtu: interface.mtu.value,
            listen_port: interface.listen_port.value,
            ignored: interface.ignored,
            peers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "2J2fBgmlaUDX1vztQR7HLN3GHs0+7QP0YUtRDssJxG0=";

    fn file(interface: &str, peer: &str) -> String {
        format!(
            "[Interface]\nPrivateKey = {KEY}\nAddress = 10.2.0.2/32\n{interface}\n\
             [Peer]\nPublicKey = {KEY}\nAllowedIPs = 0.0.0.0/0, ::/0\n\
             Endpoint = 192.0.2.1:51820\n{peer}\n"
        )
    }

    fn error(text: &str) -> String {
        text.parse::<Config>().unwrap_err().to_string()
    }

    #[test]
    fn reads_what_providers_write() {
        let text = format!(
            "\u{feff}# Device: Quick Fox\r\n[interface]\r\n\
             privatekey={KEY} # secret\r\n\
             Address = 10.64.0.2/32,fc00:bbbb::2/128\r\nAddress = 10.65.0.2\r\n\
             DNS = 10.64.0.1, corp.example, fd00::1\r\nMTU = 1380\r\n\
             PostUp = iptables -I OUTPUT ! -o %i -j REJECT\r\nTable = off\r\n\r\n\
             [Peer]\r\nPublicKey = WO7levvmnB6ZLicip/sVnImLAnEi+iRPzyXr/o3i4jc=\r\n\
             AllowedIPs = 0.0.0.0/0,::0/0\r\nEndpoint = nl-1.vpn.example:51820\r\n\
             PersistentKeepalive = 25"
        );
        let config: Config = text.parse().unwrap();
        let shown = |cidrs: &[Cidr]| cidrs.iter().map(Cidr::to_string).collect::<Vec<_>>();
        assert_eq!(
            shown(&config.addresses),
            ["10.64.0.2/32", "fc00:bbbb::2/128", "10.65.0.2/32"]
        );
        assert_eq!(config.dns.len(), 2);
        assert_eq!(config.search, ["corp.example"]);
        assert_eq!(config.mtu, Some(1380));
        let [peer] = &*config.peers else {
            panic!("one peer")
        };
        assert_eq!(shown(&peer.allowed_ips), ["0.0.0.0/0", "::/0"]);
        assert_eq!(peer.endpoint.host, Host::Name("nl-1.vpn.example".into()));
        assert_eq!(peer.keepalive, Some(25));
        assert_eq!(
            config.ignored,
            [
                "line 8: PostUp ignored: commands in the file never run",
                "line 9: Table ignored: the module sets this itself",
            ]
        );
    }

    #[test]
    fn errors_name_the_line_but_never_the_value() {
        for (interface, peer, expected) in [
            (
                "PrivateKey = x",
                "",
                "line 4: PrivateKey is not a WireGuard key",
            ),
            (
                &*format!("PrivateKey = {KEY}"),
                "",
                "line 4: PrivateKey is set twice",
            ),
            (
                "MTU = 1420; id",
                "",
                "line 4: MTU is not a number from 0 to 65535",
            ),
            ("MTU = 100", "", "line 4: MTU is too small"),
            (
                "Address = 10.0.0.1/33",
                "",
                "line 4: Address has an invalid value",
            ),
            ("DNS = 10.0.0.1; id", "", "line 4: DNS has an invalid value"),
            (
                "Jc = 4",
                "",
                "line 4: Jc is not a known [Interface] setting",
            ),
            (KEY, "", "line 4: not a setting"),
            ("[Interface]", "", "line 4: a second [Interface]"),
            (
                "",
                "Endpoint = 192.0.2.2:1",
                "line 9: Endpoint is set twice",
            ),
            (
                "",
                "PersistentKeepalive = -1",
                "line 9: PersistentKeepalive is not a number from 0 to 65535",
            ),
            ("", "[Peer]", "the [Peer] at line 9 has no AllowedIPs"),
        ] {
            assert_eq!(error(&file(interface, peer)), expected);
        }
        assert_eq!(error(""), "the file has no Address");
        assert_eq!(error("MTU = 1"), "line 1: MTU is outside a section");
        assert!(!format!("{:?}", file("", "").parse::<Config>()).contains(KEY));
    }

    #[test]
    fn endpoints_are_addresses_or_names_with_a_port() {
        for good in [
            "192.0.2.1:51820",
            "[2001:db8::1]:1",
            "a.example:65535",
            "a.example.:1",
        ] {
            assert!(good.parse::<Endpoint>().is_ok(), "{good}");
        }
        for bad in [
            "192.0.2.1",
            "192.0.2.1:0",
            "192.0.2.1:65536",
            "192.0.2.1:+1",
            "2001:db8::1:51820",
            "[192.0.2.1]:1",
            "192.0.2.256:1",
            "-a.example:1",
            "a b:1",
            "a;id:1",
            "$(id):1",
            ":1",
            "a..b:1",
            "[::1:1",
        ] {
            assert!(bad.parse::<Endpoint>().is_err(), "{bad}");
        }
    }
}

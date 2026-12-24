//! Turns a provider file into the few files that the privileged units load.
//!
//! This step runs without capabilities or a network. The units that follow
//! see only what it writes, never the provider's file.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::{Cidr, Config, Error, Host};
use crate::settings::{Outputs, Settings};

/// A peer whose endpoint is a host name.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Named {
    pub public_key: String,
    pub host: String,
    pub port: u16,
}

/// What the endpoint resolver needs to keep host names resolved.
#[derive(Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Endpoints {
    /// Endpoints that the file gives as addresses.
    pub fixed: Vec<SocketAddr>,
    pub named: Vec<Named>,
}

/// The contents of the files that `Outputs` names.
#[derive(Debug)]
pub struct Files {
    pub resolv_conf: String,
    pub dns_elements: String,
    pub endpoint_elements: String,
    pub wireguard: String,
    pub interface: String,
    pub endpoints: Endpoints,
    /// Notes for the journal.
    pub notes: Vec<String>,
}

/// `add element` commands for a pair of sets, one per address family.
fn elements(table: &str, set: &str, v4: &[String], v6: &[String]) -> String {
    let mut text = String::new();
    for (family, values) in [("ipv4", v4), ("ipv6", v6)] {
        if !values.is_empty() {
            let _ = writeln!(
                text,
                "add element inet {table} {set}_{family} {{ {} }}",
                values.join(", ")
            );
        }
    }
    text
}

/// The pinning elements that allow WireGuard to reach these endpoints.
#[must_use]
pub fn endpoint_elements(table: &str, endpoints: &[SocketAddr]) -> String {
    let (v4, v6): (Vec<&SocketAddr>, _) = endpoints.iter().partition(|e| e.is_ipv4());
    let shown = |list: Vec<&SocketAddr>| -> Vec<String> {
        let mut list: Vec<_> = list
            .into_iter()
            .map(|e| format!("{} . {}", e.ip(), e.port()))
            .collect();
        list.sort();
        list.dedup();
        list
    };
    elements(table, "endpoints", &shown(v4), &shown(v6))
}

/// The namespace's `resolv.conf`, and the firewall elements that allow it.
/// Resolvers in the Nix configuration replace those in the file.
fn resolvers(config: &Config, settings: &Settings) -> Result<(String, String), Error> {
    let from_file = settings.dns_servers.is_empty();
    let servers = if from_file {
        &config.dns
    } else {
        &settings.dns_servers
    };
    let (v4, v6): (Vec<IpAddr>, _) = servers
        .iter()
        .filter(|address| settings.ipv6 || address.is_ipv4())
        .partition(|address| address.is_ipv4());
    if v4.is_empty() && v6.is_empty() {
        let message = "the file has no usable DNS server; set dns.servers";
        return Err(Error::new(message.into()));
    }
    let search = if from_file && settings.dns_search.is_empty() {
        &config.search
    } else {
        &settings.dns_search
    };
    let mut text = String::new();
    for server in servers.iter().filter(|a| v4.contains(a) || v6.contains(a)) {
        let _ = writeln!(text, "nameserver {server}");
    }
    if !search.is_empty() {
        let _ = writeln!(text, "search {}", search.join(" "));
    }
    text.push_str("options edns0\n");
    let shown = |list: Vec<IpAddr>| list.iter().map(ToString::to_string).collect::<Vec<_>>();
    Ok((
        text,
        elements(&settings.namespace_table, "dns", &shown(v4), &shown(v6)),
    ))
}

impl Files {
    /// # Errors
    /// Fails if nothing in the file is usable with these settings.
    pub fn new(config: &Config, settings: &Settings) -> Result<Self, Error> {
        let mut notes = config.ignored.clone();
        let fail = |message: String| Err(Error::new(message));
        let family = |cidrs: &[Cidr]| -> Vec<Cidr> {
            let usable = cidrs
                .iter()
                .filter(|cidr| settings.ipv6 || cidr.address.is_ipv4());
            usable.copied().collect()
        };

        let addresses = family(&config.addresses);
        if addresses.is_empty() {
            return fail("the file has only IPv6 addresses; set ipv6.mode = \"tunnel\"".into());
        }
        if addresses.len() < config.addresses.len() {
            notes.push("IPv6 addresses left out: ipv6.mode is \"disable\"".into());
        }

        let (resolv_conf, dns_elements) = resolvers(config, settings)?;
        let name = &settings.interface;
        let mut wireguard = format!(
            "[Interface]\nPrivateKey = {}\nFwMark = {}\n",
            config.private_key.as_str(),
            settings.fw_mark
        );
        if let Some(port) = config.listen_port {
            let _ = writeln!(wireguard, "ListenPort = {port}");
        }
        let mut interface = String::new();
        for address in &addresses {
            let _ = writeln!(interface, "address add {address} dev {name}");
        }
        if let Some(mtu) = config.mtu {
            if settings.ipv6 && mtu < 1280 {
                return fail("MTU is too small for IPv6, which needs 1280".into());
            }
            let _ = writeln!(interface, "link set {name} mtu {mtu}");
        }
        let _ = writeln!(interface, "link set {name} up");

        let mut endpoints = Endpoints::default();
        for peer in &config.peers {
            let allowed = family(&peer.allowed_ips);
            if allowed.is_empty() {
                return fail("a peer has only IPv6 AllowedIPs; set ipv6.mode = \"tunnel\"".into());
            }
            let public_key = peer.public_key.as_str();
            let _ = writeln!(wireguard, "\n[Peer]\nPublicKey = {public_key}");
            if let Some(key) = &peer.preshared_key {
                let _ = writeln!(wireguard, "PresharedKey = {}", key.as_str());
            }
            let shown: Vec<_> = allowed.iter().map(ToString::to_string).collect();
            let _ = writeln!(wireguard, "AllowedIPs = {}", shown.join(", "));
            if let Some(seconds) = peer.keepalive {
                let _ = writeln!(wireguard, "PersistentKeepalive = {seconds}");
            }
            for route in &allowed {
                let _ = writeln!(interface, "route replace {route} dev {name}");
            }
            let port = peer.endpoint.port;
            match &peer.endpoint.host {
                Host::Address(address) => {
                    let endpoint = SocketAddr::new(*address, port);
                    let _ = writeln!(wireguard, "Endpoint = {endpoint}");
                    endpoints.fixed.push(endpoint);
                }
                Host::Name(host) => endpoints.named.push(Named {
                    public_key: public_key.into(),
                    host: host.clone(),
                    port,
                }),
            }
        }

        Ok(Self {
            resolv_conf,
            dns_elements,
            endpoint_elements: endpoint_elements(&settings.pinning_table, &endpoints.fixed),
            wireguard,
            interface,
            endpoints,
            notes,
        })
    }

    /// # Errors
    /// Fails if a file cannot be written.
    pub fn write(&self, outputs: &Outputs) -> io::Result<()> {
        create(&outputs.resolv_conf, 0o644, &self.resolv_conf)?;
        create(&outputs.dns_elements, 0o644, &self.dns_elements)?;
        create(&outputs.endpoint_elements, 0o644, &self.endpoint_elements)?;
        create(&outputs.wireguard, 0o600, &self.wireguard)?;
        create(&outputs.interface, 0o600, &self.interface)?;
        // The endpoint resolver starts only if this file exists.
        if self.endpoints.named.is_empty() {
            return Ok(());
        }
        let endpoints = serde_json::to_string(&self.endpoints)?;
        create(&outputs.endpoints, 0o600, &endpoints)
    }
}

fn create(path: &Path, mode: u32, contents: &str) -> io::Result<()> {
    let mut options = OpenOptions::new();
    let mut file = options.write(true).create_new(true).mode(mode).open(path)?;
    // The umask of the unit does not narrow the readable files.
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    file.write_all(contents.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "2J2fBgmlaUDX1vztQR7HLN3GHs0+7QP0YUtRDssJxG0=";

    fn settings(ipv6: bool, dns: &[&str]) -> Settings {
        Settings {
            interface: "wg0".into(),
            fw_mark: 7,
            ipv6,
            dns_servers: dns.iter().map(|a| a.parse().unwrap()).collect(),
            dns_search: Vec::new(),
            namespace_table: "wyrmhole".into(),
            pinning_table: "pins".into(),
            outputs: Outputs::default(),
            load_pinning: Vec::new(),
            wg: vec!["wg".into()],
        }
    }

    fn render(endpoint: &str, settings: &Settings) -> Result<Files, Error> {
        let text = format!(
            "[Interface]\nPrivateKey={KEY}\nAddress=10.2.0.2/32, fd00::2/128\n\
             DNS=10.2.0.1, fd00::1, corp.example\nMTU=1300\n\
             [Peer]\nPublicKey={KEY}\nAllowedIPs=0.0.0.0/0, ::/0\nEndpoint={endpoint}\n"
        );
        Files::new(&text.parse().unwrap(), settings)
    }

    #[test]
    fn without_ipv6_nothing_uses_it() {
        let files = render("192.0.2.1:51820", &settings(false, &[])).unwrap();
        assert_eq!(
            files.dns_elements,
            "add element inet wyrmhole dns_ipv4 { 10.2.0.1 }\n"
        );
        assert_eq!(
            files.endpoint_elements,
            "add element inet pins endpoints_ipv4 { 192.0.2.1 . 51820 }\n"
        );
        assert_eq!(
            files.interface,
            "address add 10.2.0.2/32 dev wg0\nlink set wg0 mtu 1300\nlink set wg0 up\n\
             route replace 0.0.0.0/0 dev wg0\n"
        );
        assert_eq!(
            files.resolv_conf,
            "nameserver 10.2.0.1\nsearch corp.example\noptions edns0\n"
        );
        assert!(files.wireguard.contains("FwMark = 7\n"));
        assert!(
            files
                .wireguard
                .contains("AllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820")
        );
        assert_eq!(files.endpoints.named, []);
    }

    #[test]
    fn with_ipv6_both_families_are_set_up() {
        let files = render("[2001:db8::1]:51820", &settings(true, &[])).unwrap();
        assert!(files.dns_elements.contains("dns_ipv6 { fd00::1 }"));
        assert!(
            files
                .endpoint_elements
                .contains("endpoints_ipv6 { 2001:db8::1 . 51820 }")
        );
        assert!(files.interface.contains("route replace ::/0 dev wg0"));
    }

    #[test]
    fn a_host_name_is_left_to_the_endpoint_resolver() {
        let files = render("vpn.example:51820", &settings(false, &[])).unwrap();
        assert_eq!(
            files.endpoint_elements, "",
            "nothing is allowed out before the name resolves"
        );
        assert!(!files.wireguard.contains("Endpoint"));
        assert_eq!(files.endpoints.named[0].host, "vpn.example");
    }

    #[test]
    fn resolvers_in_nix_replace_those_in_the_file() {
        let files = render("192.0.2.1:1", &settings(false, &["10.9.9.9"])).unwrap();
        assert_eq!(files.resolv_conf, "nameserver 10.9.9.9\noptions edns0\n");
        assert_eq!(
            files.dns_elements,
            "add element inet wyrmhole dns_ipv4 { 10.9.9.9 }\n"
        );
    }
}

//! The configuration the module was built with. `doctor.nix` writes it; an
//! unknown or missing field is an error, so the two cannot drift apart.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub namespaces: BTreeMap<String, Namespace>,
    pub tools: Tools,
}

/// Store paths of the commands the doctor runs.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tools {
    pub cat: String,
    pub ip: String,
    pub nft: String,
    pub sh: String,
    pub systemctl: String,
    pub unshare: String,
    pub wg: String,
}

/// One namespace. `--json` prints it back as `configured`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Namespace {
    pub allow_insecure_key_material: bool,
    /// The provider's file, if the tunnel comes from one. `peers` is then empty.
    pub config_file: Option<String>,
    pub dns: String,
    pub endpoint_table: String,
    pub exceptions: Vec<String>,
    pub forwards: Vec<Forward>,
    /// Sockets without `vpn.enable` that listen in the namespace.
    pub helper_sockets: Vec<String>,
    pub host: HostLink,
    pub host_link_interface: Option<String>,
    pub interface: String,
    pub interface_kind: String,
    pub ipv6: String,
    pub key_files: Vec<String>,
    pub peers: Vec<Peer>,
    pub published_ports: Ports,
    pub resolv_conf: String,
    pub security_profile: String,
    pub service_policy: String,
    pub services: Vec<String>,
    pub socket_namespace: Option<String>,
    pub sockets: Vec<String>,
    pub tables: Tables,
}

/// A host socket whose connections go to a port in the namespace.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Forward {
    pub socket: String,
    /// Who may connect: `localhost` or `lan`.
    pub to: String,
    pub host_port: u16,
    pub port: u16,
}

/// Ports that the host reaches over the host link.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ports {
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
}

/// The host side of the host link; every field is null when it is off.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostLink {
    #[serde(rename = "forwardTable")]
    pub forward_table: Option<String>,
    #[serde(rename = "hostAddressIPv4")]
    pub host_address: Option<String>,
    pub interface: Option<String>,
    #[serde(rename = "nsAddressIPv4")]
    pub ns_address: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    #[serde(rename = "allowedIPs")]
    pub allowed_ips: Vec<String>,
    /// SHA-256 of the public key, so that reports do not identify the peer.
    #[serde(rename = "keyHash")]
    pub key_hash: String,
}

/// Ruleset files the module loads; live tables are compared with them.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tables {
    pub endpoint: Option<String>,
    pub host_link: Option<String>,
    pub namespace: String,
}

//! The configuration the module was built with. `doctor.nix` writes it; an
//! unknown or missing field is an error, so the two cannot drift apart. Serde
//! reads a missing `Option` as null, except with `deserialize_with`.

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
    #[serde(deserialize_with = "Option::deserialize")]
    pub config_file: Option<String>,
    /// Units of containers. Their main process is Podman's monitor, outside the
    /// namespace; its children are the container.
    pub containers: Vec<String>,
    pub dns: String,
    pub exceptions: Vec<String>,
    /// The set of the namespace table that holds the port from the provider.
    #[serde(deserialize_with = "Option::deserialize")]
    pub forwarded_ports_set: Option<String>,
    /// Sockets without `vpn.enable` that listen in the namespace.
    pub helper_sockets: Vec<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub host_link: Option<HostLink>,
    pub interface: String,
    pub interface_kind: String,
    pub ipv6: String,
    pub key_files: Vec<String>,
    pub peers: Vec<Peer>,
    pub published_ports: Vec<PublishedPort>,
    pub resolv_conf: String,
    pub security_profile: String,
    pub service_policy: String,
    pub services: Vec<String>,
    /// The namespace that sends the encrypted traffic, if not the host's.
    #[serde(deserialize_with = "Option::deserialize")]
    pub socket_namespace: Option<String>,
    pub sockets: Vec<String>,
    pub tables: Tables,
    pub units: Units,
}

/// A port of the namespace that something outside it can reach.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublishedPort {
    /// Who may connect: `host`, over the host link; or `localhost` or `lan`,
    /// through a socket unit on the host.
    pub to: String,
    pub protocol: String,
    pub port: u16,
    #[serde(deserialize_with = "Option::deserialize")]
    pub host_port: Option<u16>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub socket: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostLink {
    pub host_interface: String,
    pub ns_interface: String,
    #[serde(rename = "hostAddressIPv4")]
    pub host_address: String,
    #[serde(rename = "nsAddressIPv4")]
    pub ns_address: String,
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

/// The nftables tables that the module loads.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tables {
    #[serde(deserialize_with = "Option::deserialize")]
    pub endpoint_pinning: Option<Table>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub host_link: Option<Table>,
    pub namespace: Table,
}

/// The name of a table, and the ruleset file that the live one is compared with.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Table {
    pub name: String,
    pub file: String,
}

/// The units that carry the tunnel, without the `.service` suffix.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Units {
    #[serde(deserialize_with = "Option::deserialize")]
    pub config_file: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub endpoint_pinning: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub endpoint_resolver: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub port_forwarding: Option<String>,
    pub netns: String,
    pub wireguard: String,
}

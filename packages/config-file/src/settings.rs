//! The namespace's settings. `config-file.nix` writes them; an unknown or
//! missing field is an error, so the two cannot drift apart.

use std::net::IpAddr;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    pub interface: String,
    pub fw_mark: u32,
    /// Whether IPv6 is routed through the tunnel.
    pub ipv6: bool,
    /// Resolvers and search domains that replace those in the file.
    pub dns_servers: Vec<IpAddr>,
    pub dns_search: Vec<String>,
    /// The namespace firewall, whose resolver sets are filled.
    pub namespace_table: String,
    pub pinning_table: String,
    pub outputs: Outputs,
    /// Command that reloads the pinning table; empty when pinning is off.
    pub load_pinning: Vec<String>,
    /// Command prefix that runs `wg` in the namespace.
    pub wg: Vec<String>,
}

/// Where `render` writes its files, by what they hold (see `names.nix`).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Outputs {
    pub resolv_conf: PathBuf,
    /// Elements of the namespace firewall's resolver sets.
    pub dns_elements: PathBuf,
    /// Elements of the endpoint-pinning sets.
    pub endpoint_elements: PathBuf,
    /// For `wg setconf`; holds the keys.
    pub wireguard: PathBuf,
    /// For `ip -batch`.
    pub interface: PathBuf,
    /// For `resolve`. Written only when an endpoint is a host name.
    pub endpoints: PathBuf,
}

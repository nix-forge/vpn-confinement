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
    pub dns: Vec<IpAddr>,
    pub search: Vec<String>,
    pub pin_table: String,
    /// The unit's runtime directory.
    pub directory: PathBuf,
    /// Command that reloads the pinning table; empty when pinning is off.
    pub pin: Vec<String>,
    /// Command prefix that runs `wg` in the namespace.
    pub wg: Vec<String>,
}

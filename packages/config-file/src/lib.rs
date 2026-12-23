//! Tunnel setup for `wireguard.configFile`: `render` reads the provider's
//! file, `resolve` keeps endpoints that are host names up to date.

pub mod config;
pub mod render;
pub mod resolve;
pub mod settings;

//! Diagnostics for VPN confinement namespaces.
//!
//! [`manifest`] is the build-time configuration that `doctor.nix` renders,
//! [`host`] the only code that touches the running system, [`inspect`] the
//! checks, and [`report`] what they print.

pub mod host;
pub mod inspect;
pub mod manifest;
pub mod report;

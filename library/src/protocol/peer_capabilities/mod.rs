//! The protocol capabilities a peer advertises in its pairing
//! `communication_info`, and this device's own advertisement.
//!
//! Four reserved keys carry them: the lowest version the sender accepts, the
//! version it speaks, the version below which it deprecates peers, and its
//! key-rotation stance. A peer that predates them advertises none, and reads
//! as the defaults: version 0.0, no deprecation, rotation unsupported.
//! Malformed values read as the default too, never as an error.

mod advertisement;
mod capabilities;
mod communication_info;
mod key_rotation;
mod refusal;

pub(crate) use advertisement::Advertisement;
pub(crate) use capabilities::PeerCapabilities;
pub(crate) use communication_info::{announced_info, roster_communication_info};
pub(crate) use refusal::{rotation_refusal, version_refusal};

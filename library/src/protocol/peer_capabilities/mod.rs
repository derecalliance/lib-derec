//! The protocol capabilities a peer advertises in its pairing
//! `communication_info`, and this device's own advertisement.
//!
//! Four reserved keys carry them: the lowest version the sender accepts, the
//! version it speaks, the version below which it deprecates peers, and its
//! key-rotation stance. A peer that predates them advertises none, and reads
//! as the defaults: version 0.0, no deprecation, rotation unsupported.
//! Malformed values read as the default too, never as an error.

use crate::Error;
use crate::primitives::pairing::PairingError;
use crate::protocol::KeyRotation;
use crate::protocol::context::Local;
use crate::protocol::utils::reserved_keys::{
    DEREC_DEPRECATED_BELOW_KEY, DEREC_KEY_ROTATION_KEY, DEREC_MIN_PROTOCOL_VERSION_KEY,
    DEREC_PROTOCOL_VERSION_KEY, strip_reserved,
};
use crate::protocol_version::{CURRENT, DEPRECATED_BELOW, ProtocolVersion};
use derec_proto::communication_info_key_value::Value;
use derec_proto::{CommunicationInfo, CommunicationInfoKeyValue};
use std::array;
use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

/// A peer's key-rotation stance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PeerKeyRotation {
    /// The peer does not know key rotation; also what an absent or
    /// unrecognised value reads as.
    #[default]
    Unsupported,
    /// The peer knows key rotation and has it off.
    Disabled,
    /// The peer rotates keys.
    Enabled,
}

impl PeerKeyRotation {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Disabled => "disabled",
            Self::Enabled => "enabled",
        }
    }
}

impl FromStr for PeerKeyRotation {
    type Err = Error;

    /// Parses the wire form, case-sensitively and without surrounding
    /// whitespace.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "unsupported" => Ok(Self::Unsupported),
            "disabled" => Ok(Self::Disabled),
            "enabled" => Ok(Self::Enabled),
            _ => Err(Error::InvalidInput(
                "key rotation must be \"unsupported\", \"disabled\" or \"enabled\"",
            )),
        }
    }
}

impl fmt::Display for PeerKeyRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<PeerKeyRotation> for &'static str {
    fn from(rotation: PeerKeyRotation) -> Self {
        rotation.as_str()
    }
}

/// The stance a device with this setting advertises: `disabled` when off,
/// `enabled` otherwise.
impl From<KeyRotation> for PeerKeyRotation {
    fn from(setting: KeyRotation) -> Self {
        match setting {
            KeyRotation::Off => Self::Disabled,
            KeyRotation::Preferred | KeyRotation::Required => Self::Enabled,
        }
    }
}

/// What a peer advertised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerCapabilities {
    pub(crate) min_version: ProtocolVersion,
    pub(crate) version: ProtocolVersion,
    /// `None` when the peer did not state a threshold. A stated `0.0` is
    /// `Some(0.0)`, which deprecates nothing.
    pub(crate) deprecated_below: Option<ProtocolVersion>,
    pub(crate) key_rotation: PeerKeyRotation,
}

/// What a peer that advertises nothing reads as: version 0.0, minimum 0.0,
/// no deprecation threshold, rotation unsupported.
impl Default for PeerCapabilities {
    fn default() -> Self {
        Self {
            min_version: ProtocolVersion::ZERO,
            version: ProtocolVersion::ZERO,
            deprecated_below: None,
            key_rotation: PeerKeyRotation::default(),
        }
    }
}

/// Reads the four reserved keys from a peer's `communication_info`.
impl From<&HashMap<String, String>> for PeerCapabilities {
    fn from(info: &HashMap<String, String>) -> Self {
        Self {
            min_version: version_or_default(info, DEREC_MIN_PROTOCOL_VERSION_KEY),
            version: version_or_default(info, DEREC_PROTOCOL_VERSION_KEY),
            deprecated_below: info
                .get(DEREC_DEPRECATED_BELOW_KEY)
                .and_then(|v| ProtocolVersion::from_str(v).ok()),
            key_rotation: info
                .get(DEREC_KEY_ROTATION_KEY)
                .and_then(|v| v.parse().ok())
                .unwrap_or_default(),
        }
    }
}

impl PeerCapabilities {
    pub(crate) fn is_1_0_or_later(&self) -> bool {
        self.version.major >= 1
    }

    /// Whether the peer, as a replica-group member, leaves as soon as it is
    /// told it is removed. Before 0.1 a member only flags itself and leaves
    /// when a roster that omits it arrives.
    pub(crate) fn leaves_when_told(&self) -> bool {
        self.version >= ProtocolVersion { major: 0, minor: 1 }
    }

    /// Whether the peer rotates keys with this device: it says so, and
    /// speaks a version that defines rotation.
    pub(crate) fn follows_rotation(&self) -> bool {
        self.key_rotation == PeerKeyRotation::Enabled && self.is_1_0_or_later()
    }
}

/// Why this device cannot pair with `peer` over key rotation: this device
/// requires it and the peer cannot follow it, or `group_rotated` — a replica
/// group member is joining while this device holds a channel past epoch 0 —
/// and the peer predates key rotation (below 1.0), so it would drop the epoch
/// of the key it is sent. `None` otherwise.
pub(crate) fn rotation_refusal(
    own: KeyRotation,
    peer: &PeerCapabilities,
    group_rotated: bool,
) -> Option<PairingError> {
    let cannot_read_epoch = group_rotated && !peer.is_1_0_or_later();
    let required_but_cannot_follow = own == KeyRotation::Required && !peer.follows_rotation();
    (required_but_cannot_follow || cannot_read_epoch).then(|| {
        let stance = if peer.key_rotation == PeerKeyRotation::Enabled {
            format!("{} at version {}", peer.key_rotation, peer.version)
        } else {
            peer.key_rotation.to_string()
        };
        PairingError::IncompatibleKeyRotation { peer: stance }
    })
}

/// Why this device cannot pair with `peer`: the peer's minimum protocol
/// version is above the one this device speaks.
pub(crate) fn version_refusal(peer: &PeerCapabilities) -> Option<Error> {
    (peer.min_version > CURRENT).then_some(Error::IncompatibleProtocolVersion {
        peer_major: peer.min_version.major,
        peer_minor: peer.min_version.minor,
    })
}

/// The four reserved entries, as stored on a channel record.
///
/// Exactly the four reserved keys, never any free-form entry. An absent
/// `deprecated_below` is written as `0.0`, which reads back as `Some(0.0)`
/// and deprecates nothing. A record written at pairing, restore or hydrate
/// states all four; one stored before 1.0 and later raised or updated may
/// state fewer, and every reader takes the defaults for the missing ones.
impl IntoIterator for PeerCapabilities {
    type Item = (String, String);
    type IntoIter = array::IntoIter<(String, String), 4>;

    fn into_iter(self) -> Self::IntoIter {
        [
            (
                DEREC_MIN_PROTOCOL_VERSION_KEY.to_owned(),
                self.min_version.to_string(),
            ),
            (
                DEREC_PROTOCOL_VERSION_KEY.to_owned(),
                self.version.to_string(),
            ),
            (
                DEREC_DEPRECATED_BELOW_KEY.to_owned(),
                self.deprecated_below
                    .unwrap_or(ProtocolVersion::ZERO)
                    .to_string(),
            ),
            (
                DEREC_KEY_ROTATION_KEY.to_owned(),
                self.key_rotation.to_string(),
            ),
        ]
        .into_iter()
    }
}

impl From<PeerCapabilities> for HashMap<String, String> {
    fn from(caps: PeerCapabilities) -> Self {
        caps.into_iter().collect()
    }
}

impl Local<'_> {
    /// What this device tells a peer about its protocol version and key
    /// rotation.
    pub(crate) fn advertisement(&self) -> Advertisement {
        Advertisement {
            min_version: self.min_protocol_version,
            key_rotation: self.key_rotation,
        }
    }
}

/// What this device advertises to a peer at pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Advertisement {
    pub(crate) min_version: ProtocolVersion,
    pub(crate) key_rotation: KeyRotation,
}

/// The capabilities a peer reads from this advertisement: this device's
/// minimum, the current version, its deprecation threshold, and `disabled`
/// rotation when off and `enabled` otherwise.
impl From<Advertisement> for PeerCapabilities {
    fn from(advertisement: Advertisement) -> Self {
        Self {
            min_version: advertisement.min_version,
            version: CURRENT,
            deprecated_below: Some(DEPRECATED_BELOW),
            key_rotation: advertisement.key_rotation.into(),
        }
    }
}

/// The four reserved entries this device writes into its `communication_info`.
impl From<Advertisement> for HashMap<String, String> {
    fn from(advertisement: Advertisement) -> Self {
        PeerCapabilities::from(advertisement).into()
    }
}

/// The four reserved entries this device writes into its `communication_info`,
/// in wire form.
impl From<Advertisement> for CommunicationInfo {
    fn from(advertisement: Advertisement) -> Self {
        Self {
            communication_info_entries: PeerCapabilities::from(advertisement)
                .into_iter()
                .map(|(key, value)| CommunicationInfoKeyValue {
                    key,
                    value: Some(Value::StringValue(value)),
                })
                .collect(),
        }
    }
}

/// A roster row's `communication_info` as it is published and as it is stored
/// from a published secret: the free-form entries and exactly the four
/// capability entries, normalised. A row that states none reads as the
/// defaults, an unreadable value as its default, and every other reserved
/// key is dropped.
pub(crate) fn roster_communication_info(info: &HashMap<String, String>) -> HashMap<String, String> {
    let mut row = strip_reserved(info);
    row.extend(PeerCapabilities::from(info));
    row
}

/// The entries of a peer's update that can change what is stored for it: its
/// free-form entries, and the minimum version, deprecation threshold and
/// key-rotation stance it states readably, normalised.
///
/// The peer's version, its replica id, any other reserved key and any
/// unreadable value are not part of it. This is both what the application is
/// shown for the update and what an accepted update stores.
pub(crate) fn announced_info(incoming: &HashMap<String, String>) -> HashMap<String, String> {
    let mut info = strip_reserved(incoming);
    if let Some(min) = readable::<ProtocolVersion>(incoming, DEREC_MIN_PROTOCOL_VERSION_KEY) {
        info.insert(DEREC_MIN_PROTOCOL_VERSION_KEY.to_owned(), min);
    }
    if let Some(below) = readable::<ProtocolVersion>(incoming, DEREC_DEPRECATED_BELOW_KEY) {
        info.insert(DEREC_DEPRECATED_BELOW_KEY.to_owned(), below);
    }
    if let Some(rotation) = readable::<PeerKeyRotation>(incoming, DEREC_KEY_ROTATION_KEY) {
        info.insert(DEREC_KEY_ROTATION_KEY.to_owned(), rotation);
    }
    info
}

/// The normalised form of the value `info` states for `key`, or `None` when
/// it states none or an unreadable one. Surrounding whitespace is ignored, as
/// at pairing.
fn readable<T: FromStr + ToString>(info: &HashMap<String, String>, key: &str) -> Option<String> {
    info.get(key)?
        .trim()
        .parse::<T>()
        .ok()
        .map(|v| v.to_string())
}

fn version_or_default(info: &HashMap<String, String>, key: &str) -> ProtocolVersion {
    info.get(key)
        .and_then(|v| ProtocolVersion::from_str(v).ok())
        .unwrap_or(ProtocolVersion::ZERO)
}

#[cfg(test)]
mod tests;

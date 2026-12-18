//! What a peer advertised, read from and written to the four reserved
//! `communication_info` entries.

use super::key_rotation::PeerKeyRotation;
use crate::protocol::utils::reserved_keys::{
    DEREC_DEPRECATED_BELOW_KEY, DEREC_KEY_ROTATION_KEY, DEREC_MIN_PROTOCOL_VERSION_KEY,
    DEREC_PROTOCOL_VERSION_KEY,
};
use crate::protocol_version::{self, ProtocolVersion};
use std::array;
use std::collections::HashMap;
use std::str::FromStr;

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
            min_version: protocol_version::ZERO,
            version: protocol_version::ZERO,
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

    /// Whether a pairing with the peer combines the ML-KEM and ECDH shared
    /// secrets with the ciphertext-binding combiner, as both sides at 1.0 or
    /// later do. A peer before 1.0 knows only XOR.
    pub(crate) fn binds_pairing_ciphertexts(&self) -> bool {
        self.is_1_0_or_later()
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
                    .unwrap_or(protocol_version::ZERO)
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

fn version_or_default(info: &HashMap<String, String>, key: &str) -> ProtocolVersion {
    info.get(key)
        .and_then(|v| ProtocolVersion::from_str(v).ok())
        .unwrap_or(protocol_version::ZERO)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn v(major: u32, minor: u32) -> ProtocolVersion {
        ProtocolVersion { major, minor }
    }

    /// What a channel record stores for a peer that advertised `info`.
    fn stored(info: &HashMap<String, String>) -> HashMap<String, String> {
        PeerCapabilities::from(info).into()
    }

    #[test]
    fn capabilities_of_an_empty_map_are_the_defaults() {
        let caps = PeerCapabilities::from(&HashMap::new());
        assert_eq!(caps.min_version, v(0, 0));
        assert_eq!(caps.version, v(0, 0));
        assert_eq!(caps.deprecated_below, None);
        assert_eq!(caps.key_rotation, PeerKeyRotation::Unsupported);
        assert!(!caps.follows_rotation());
    }

    #[test]
    fn reads_advertised_values() {
        let caps = PeerCapabilities::from(&info(&[
            (DEREC_MIN_PROTOCOL_VERSION_KEY, "1.0"),
            (DEREC_PROTOCOL_VERSION_KEY, "1.0"),
            (DEREC_DEPRECATED_BELOW_KEY, "0.9"),
            (DEREC_KEY_ROTATION_KEY, "enabled"),
        ]));
        assert_eq!(caps.min_version, v(1, 0));
        assert_eq!(caps.version, v(1, 0));
        assert_eq!(caps.deprecated_below, Some(v(0, 9)));
        assert_eq!(caps.key_rotation, PeerKeyRotation::Enabled);
        assert!(caps.is_1_0_or_later());
        assert!(caps.follows_rotation());
    }

    #[test]
    fn malformed_values_read_as_defaults() {
        for bad in ["1", "a.b", "1.0.3", "", "1.0 ", " 1.0", "\t1.0"] {
            let caps = PeerCapabilities::from(&info(&[
                (DEREC_MIN_PROTOCOL_VERSION_KEY, bad),
                (DEREC_PROTOCOL_VERSION_KEY, bad),
                (DEREC_DEPRECATED_BELOW_KEY, bad),
            ]));
            assert_eq!(caps.min_version, v(0, 0), "{bad:?}");
            assert_eq!(caps.version, v(0, 0), "{bad:?}");
            assert_eq!(caps.deprecated_below, None, "{bad:?}");
        }
        for bad in ["ENABLED", "yes", " enabled"] {
            let caps = PeerCapabilities::from(&info(&[(DEREC_KEY_ROTATION_KEY, bad)]));
            assert_eq!(caps.key_rotation, PeerKeyRotation::Unsupported, "{bad:?}");
        }
    }

    #[test]
    fn a_0x_peer_never_follows_rotation() {
        let caps = PeerCapabilities::from(&info(&[
            (DEREC_PROTOCOL_VERSION_KEY, "0.1"),
            (DEREC_KEY_ROTATION_KEY, "enabled"),
        ]));
        assert!(!caps.follows_rotation());
    }

    #[test]
    fn pairing_binds_the_ciphertexts_from_1_0() {
        let speaking = |version| PeerCapabilities {
            version,
            ..PeerCapabilities::default()
        };
        assert!(!PeerCapabilities::default().binds_pairing_ciphertexts());
        assert!(!speaking(v(0, 1)).binds_pairing_ciphertexts());
        assert!(speaking(v(1, 0)).binds_pairing_ciphertexts());
        assert!(speaking(v(1, 1)).binds_pairing_ciphertexts());
    }

    #[test]
    fn a_member_leaves_when_told_from_0_1() {
        let leaves = |version: Option<&str>| {
            let pairs: Vec<(&str, &str)> = version
                .map(|v| (DEREC_PROTOCOL_VERSION_KEY, v))
                .into_iter()
                .collect();
            PeerCapabilities::from(&info(&pairs)).leaves_when_told()
        };
        assert!(!leaves(None));
        assert!(!leaves(Some("0.0")));
        assert!(leaves(Some("0.1")));
        assert!(leaves(Some("1.0")));
    }

    #[test]
    fn storing_a_map_fills_defaults() {
        let entries = stored(&info(&[("name", "x")]));
        assert_eq!(
            entries,
            info(&[
                (DEREC_MIN_PROTOCOL_VERSION_KEY, "0.0"),
                (DEREC_PROTOCOL_VERSION_KEY, "0.0"),
                (DEREC_DEPRECATED_BELOW_KEY, "0.0"),
                (DEREC_KEY_ROTATION_KEY, "unsupported"),
            ])
        );
    }

    #[test]
    fn storing_a_map_keeps_valid_values() {
        let entries = stored(&info(&[
            (DEREC_PROTOCOL_VERSION_KEY, "1.0"),
            (DEREC_DEPRECATED_BELOW_KEY, "0.9"),
            (DEREC_KEY_ROTATION_KEY, "disabled"),
        ]));
        assert_eq!(entries[DEREC_PROTOCOL_VERSION_KEY], "1.0");
        assert_eq!(entries[DEREC_DEPRECATED_BELOW_KEY], "0.9");
        assert_eq!(entries[DEREC_KEY_ROTATION_KEY], "disabled");
    }

    #[test]
    fn storing_a_map_replaces_malformed_values() {
        let entries = stored(&info(&[
            (DEREC_PROTOCOL_VERSION_KEY, "x"),
            (DEREC_MIN_PROTOCOL_VERSION_KEY, "1.0.3"),
            (DEREC_DEPRECATED_BELOW_KEY, ""),
            (DEREC_KEY_ROTATION_KEY, "ENABLED"),
        ]));
        assert_eq!(entries[DEREC_PROTOCOL_VERSION_KEY], "0.0");
        assert_eq!(entries[DEREC_MIN_PROTOCOL_VERSION_KEY], "0.0");
        assert_eq!(entries[DEREC_DEPRECATED_BELOW_KEY], "0.0");
        assert_eq!(entries[DEREC_KEY_ROTATION_KEY], "unsupported");
    }

    #[test]
    fn stored_entries_read_back_as_the_same_capabilities() {
        let inputs = [
            HashMap::new(),
            info(&[
                (DEREC_MIN_PROTOCOL_VERSION_KEY, "0.1"),
                (DEREC_PROTOCOL_VERSION_KEY, "1.0"),
                (DEREC_DEPRECATED_BELOW_KEY, "0.9"),
                (DEREC_KEY_ROTATION_KEY, "enabled"),
            ]),
            info(&[
                (DEREC_PROTOCOL_VERSION_KEY, "x"),
                (DEREC_KEY_ROTATION_KEY, "yes"),
            ]),
        ];
        for input in inputs {
            let stored = PeerCapabilities::from(&stored(&input));
            let direct = PeerCapabilities::from(&input);
            assert_eq!(stored.min_version, direct.min_version);
            assert_eq!(stored.version, direct.version);
            assert_eq!(stored.key_rotation, direct.key_rotation);
            assert_eq!(
                stored.deprecated_below,
                Some(direct.deprecated_below.unwrap_or(v(0, 0)))
            );
        }
    }

    #[test]
    fn capabilities_write_exactly_the_four_reserved_entries() {
        let caps = PeerCapabilities {
            min_version: v(0, 1),
            version: v(1, 0),
            deprecated_below: Some(v(0, 9)),
            key_rotation: PeerKeyRotation::Disabled,
        };
        assert_eq!(
            HashMap::from(caps),
            info(&[
                (DEREC_MIN_PROTOCOL_VERSION_KEY, "0.1"),
                (DEREC_PROTOCOL_VERSION_KEY, "1.0"),
                (DEREC_DEPRECATED_BELOW_KEY, "0.9"),
                (DEREC_KEY_ROTATION_KEY, "disabled"),
            ])
        );
        let unstated: HashMap<String, String> = PeerCapabilities {
            deprecated_below: None,
            ..caps
        }
        .into();
        assert_eq!(unstated[DEREC_DEPRECATED_BELOW_KEY], "0.0");
    }

    #[test]
    fn a_peer_that_advertised_nothing_reads_as_the_default() {
        assert_eq!(
            PeerCapabilities::default(),
            PeerCapabilities {
                min_version: v(0, 0),
                version: v(0, 0),
                deprecated_below: None,
                key_rotation: PeerKeyRotation::Unsupported,
            }
        );
        assert_eq!(
            PeerCapabilities::from(&HashMap::new()),
            PeerCapabilities::default()
        );
    }

    #[test]
    fn capabilities_iterate_as_their_four_stored_entries() {
        let caps = PeerCapabilities {
            min_version: v(0, 1),
            version: v(1, 0),
            deprecated_below: None,
            key_rotation: PeerKeyRotation::Enabled,
        };
        let entries: Vec<_> = caps.into_iter().collect();
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries.into_iter().collect::<HashMap<_, _>>(),
            HashMap::from(caps)
        );
    }
}

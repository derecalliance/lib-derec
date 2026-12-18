//! What this device advertises to a peer at pairing.

use super::capabilities::PeerCapabilities;
use crate::protocol::KeyRotation;
use crate::protocol::context::Local;
use crate::protocol_version::{CURRENT, DEPRECATED_BELOW, ProtocolVersion};
use derec_proto::communication_info_key_value::Value;
use derec_proto::{CommunicationInfo, CommunicationInfoKeyValue};
use std::collections::HashMap;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::peer_capabilities::key_rotation::PeerKeyRotation;
    use crate::protocol::utils::reserved_keys::{
        DEREC_DEPRECATED_BELOW_KEY, DEREC_KEY_ROTATION_KEY, DEREC_MIN_PROTOCOL_VERSION_KEY,
        DEREC_PROTOCOL_VERSION_KEY,
    };
    use crate::transport::TransportPolicy;

    fn v(major: u32, minor: u32) -> ProtocolVersion {
        ProtocolVersion { major, minor }
    }

    #[test]
    fn an_advertisement_writes_the_four_reserved_entries() {
        let entries = |rotation| {
            HashMap::<String, String>::from(Advertisement {
                min_version: v(0, 0),
                key_rotation: rotation,
            })
        };
        let off = entries(KeyRotation::Off);
        assert_eq!(off[DEREC_KEY_ROTATION_KEY], "disabled");
        assert_eq!(off[DEREC_PROTOCOL_VERSION_KEY], "1.0");
        assert_eq!(off[DEREC_MIN_PROTOCOL_VERSION_KEY], "0.0");
        assert_eq!(off[DEREC_DEPRECATED_BELOW_KEY], "0.0");
        assert_eq!(off.len(), 4);
        for r in [KeyRotation::Preferred, KeyRotation::Required] {
            assert_eq!(entries(r)[DEREC_KEY_ROTATION_KEY], "enabled");
        }
    }

    #[test]
    fn local_advertises_its_floor_and_rotation() {
        let own_transports = [];
        let communication_info = HashMap::new();
        let local = Local {
            secret_id: 0,
            replica_id: None,
            own_transports: &own_transports,
            policy: TransportPolicy::new(false),
            communication_info: &communication_info,
            parameter_range: None,
            key_rotation: KeyRotation::Required,
            min_protocol_version: v(0, 1),
            communication_info_validator: None,
        };
        assert_eq!(
            local.advertisement(),
            Advertisement {
                min_version: v(0, 1),
                key_rotation: KeyRotation::Required,
            }
        );
    }

    #[test]
    fn an_advertisement_reads_back_as_advertised() {
        for (rotation, expected) in [
            (KeyRotation::Off, PeerKeyRotation::Disabled),
            (KeyRotation::Preferred, PeerKeyRotation::Enabled),
            (KeyRotation::Required, PeerKeyRotation::Enabled),
        ] {
            let advertisement = Advertisement {
                min_version: v(0, 1),
                key_rotation: rotation,
            };
            let advertised = PeerCapabilities {
                min_version: v(0, 1),
                version: CURRENT,
                deprecated_below: Some(DEPRECATED_BELOW),
                key_rotation: expected,
            };
            assert_eq!(PeerCapabilities::from(advertisement), advertised);
            let entries: HashMap<String, String> = advertisement.into();
            assert_eq!(PeerCapabilities::from(&entries), advertised);
        }
    }

    #[test]
    fn an_advertisement_in_wire_form_holds_the_same_four_entries() {
        let advertisement = Advertisement {
            min_version: v(0, 1),
            key_rotation: KeyRotation::Preferred,
        };
        let wire = CommunicationInfo::from(advertisement);
        let entries: HashMap<String, String> = wire
            .communication_info_entries
            .into_iter()
            .map(|e| match e.value {
                Some(Value::StringValue(value)) => (e.key, value),
                other => panic!("{} carries {other:?}", e.key),
            })
            .collect();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries, HashMap::from(advertisement));
    }
}

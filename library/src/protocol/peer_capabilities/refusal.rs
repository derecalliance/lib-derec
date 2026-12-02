//! Whether this device refuses to pair with a peer over what it advertised.

use super::capabilities::PeerCapabilities;
use super::key_rotation::PeerKeyRotation;
use crate::Error;
use crate::primitives::pairing::PairingError;
use crate::protocol::KeyRotation;
use crate::protocol_version::CURRENT;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol_version::ProtocolVersion;

    fn v(major: u32, minor: u32) -> ProtocolVersion {
        ProtocolVersion { major, minor }
    }

    fn peer(key_rotation: PeerKeyRotation, version: ProtocolVersion) -> PeerCapabilities {
        PeerCapabilities {
            version,
            key_rotation,
            ..PeerCapabilities::default()
        }
    }

    #[test]
    fn only_required_refuses_a_peer_that_cannot_follow_rotation() {
        let cannot_follow = [
            peer(PeerKeyRotation::Unsupported, v(1, 0)),
            peer(PeerKeyRotation::Disabled, v(1, 0)),
            peer(PeerKeyRotation::Enabled, v(0, 1)),
            PeerCapabilities::default(),
        ];
        for capabilities in cannot_follow {
            assert!(matches!(
                rotation_refusal(KeyRotation::Required, &capabilities, false),
                Some(PairingError::IncompatibleKeyRotation { .. })
            ));
            assert!(rotation_refusal(KeyRotation::Preferred, &capabilities, false).is_none());
            assert!(rotation_refusal(KeyRotation::Off, &capabilities, false).is_none());
        }
    }

    #[test]
    fn a_rotated_group_refuses_a_peer_below_1_0_whatever_the_setting() {
        let cannot_follow = peer(PeerKeyRotation::Unsupported, v(0, 0));
        for own in [
            KeyRotation::Off,
            KeyRotation::Preferred,
            KeyRotation::Required,
        ] {
            assert!(matches!(
                rotation_refusal(own, &cannot_follow, true),
                Some(PairingError::IncompatibleKeyRotation { .. })
            ));
            for stance in [PeerKeyRotation::Enabled, PeerKeyRotation::Disabled] {
                let reads_epoch = peer(stance, v(1, 0));
                let refused = rotation_refusal(own, &reads_epoch, true).is_some();
                assert_eq!(
                    refused,
                    own == KeyRotation::Required && stance == PeerKeyRotation::Disabled
                );
            }
        }
    }

    #[test]
    fn required_accepts_a_peer_that_follows_rotation() {
        let capabilities = peer(PeerKeyRotation::Enabled, v(1, 0));
        assert!(rotation_refusal(KeyRotation::Required, &capabilities, false).is_none());
    }

    #[test]
    fn a_peer_minimum_above_ours_is_a_version_refusal() {
        let above = PeerCapabilities {
            min_version: v(2, 0),
            ..PeerCapabilities::default()
        };
        assert!(matches!(
            version_refusal(&above),
            Some(Error::IncompatibleProtocolVersion {
                peer_major: 2,
                peer_minor: 0
            })
        ));
        let equal = PeerCapabilities {
            min_version: CURRENT,
            ..PeerCapabilities::default()
        };
        assert!(version_refusal(&equal).is_none());
        assert!(version_refusal(&PeerCapabilities::default()).is_none());
    }
}

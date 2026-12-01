// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_types::models::ProtocolVersion;

/// Current DeRec protocol version supported by this SDK.
///
/// This constant is the source of truth for the protocol version reported by
/// [`current`].
///
/// # Example
///
/// ```rust
/// use derec_library::protocol_version::{self, CURRENT};
///
/// assert_eq!(CURRENT, protocol_version::current());
/// ```
pub const CURRENT: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

/// The oldest DeRec protocol version this SDK accepts from a peer. Only its
/// major version is compared; see [`accepts`].
pub const MIN_SUPPORTED: ProtocolVersion = ProtocolVersion { major: 0, minor: 0 };

/// Peers below this version are still accepted but are slated for removal
/// from the supported range. No version is deprecated yet.
pub const DEPRECATED_BELOW: ProtocolVersion = ProtocolVersion { major: 0, minor: 0 };

/// Version `0.0`: what a peer that advertises no version, or a malformed
/// one, is taken to speak. Distinct from [`MIN_SUPPORTED`], which is a
/// property of this implementation rather than of an unadvertised peer.
pub(crate) const ZERO: ProtocolVersion = ProtocolVersion { major: 0, minor: 0 };

/// Returns the current DeRec protocol version supported by this SDK.
///
/// This value corresponds to the protocol version that should be written
/// into the `protocolVersionMajor` and `protocolVersionMinor` fields of
/// the `DeRecMessage` envelope.
///
/// This function reports the supported **protocol** version only. It does
/// not expose the crate or package release version.
///
/// # Compatibility
///
/// A peer is accepted when its major version is between [`MIN_SUPPORTED`]
/// and [`CURRENT`], both included; see [`accepts`]. Peers on any 0.x release
/// are therefore accepted. The minor version is never a reason to refuse:
/// within one major it only adds. The range is protocol identity, not an
/// application setting.
///
/// An application that wants to stop talking to older peers sets a floor with
/// [`with_min_protocol_version`](crate::protocol::DeRecProtocolBuilder::with_min_protocol_version);
/// messages below it are ignored unread. That floor is the opt-in cut-off.
///
/// An authenticated request from a peer outside the range (a major above
/// [`CURRENT`]) is answered with `INCOMPATIBLE_PROTOCOL_VERSION` in a
/// response of the requested type and is not acted on; such a peer's response
/// is not answered and fails
/// [`process`](crate::protocol::DeRecProtocol::process) with
/// [`Error::IncompatibleProtocolVersion`](crate::Error::IncompatibleProtocolVersion).
///
/// # Example
///
/// ```rust
/// use derec_library::protocol_version;
///
/// let version = protocol_version::current();
///
/// println!("DeRec protocol version: {}.{}", version.major, version.minor);
/// ```
pub const fn current() -> ProtocolVersion {
    CURRENT
}

/// Whether a peer speaking major version `peer_major` is accepted:
/// between [`MIN_SUPPORTED`] and [`CURRENT`], both included.
///
/// ```rust
/// use derec_library::protocol_version::{self, CURRENT};
///
/// assert!(protocol_version::accepts(CURRENT.major));
/// assert!(!protocol_version::accepts(CURRENT.major + 1));
/// ```
pub const fn accepts(peer_major: u32) -> bool {
    const LOWEST: u32 = MIN_SUPPORTED.major;
    const HIGHEST: u32 = CURRENT.major;
    matches!(peer_major, LOWEST..=HIGHEST)
}

/// The oldest protocol version this SDK accepts from a peer; see
/// [`MIN_SUPPORTED`].
pub const fn min_supported() -> ProtocolVersion {
    MIN_SUPPORTED
}

/// The version below which a peer is still accepted but is slated for
/// removal; see [`DEPRECATED_BELOW`].
pub const fn deprecated_below() -> ProtocolVersion {
    DEPRECATED_BELOW
}

/// The higher of `version` and [`MIN_SUPPORTED`]: an application floor below
/// the supported minimum cannot lower what a device advertises.
pub(crate) fn at_least_min_supported(version: ProtocolVersion) -> ProtocolVersion {
    version.max(MIN_SUPPORTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(major: u32, minor: u32) -> ProtocolVersion {
        ProtocolVersion { major, minor }
    }

    #[test]
    fn every_major_in_the_supported_range_is_accepted() {
        assert!(accepts(MIN_SUPPORTED.major));
        assert!(accepts(CURRENT.major));
        for major in MIN_SUPPORTED.major..=CURRENT.major {
            assert!(accepts(major), "major {major}");
        }
    }

    #[test]
    fn a_0x_peer_is_accepted() {
        assert!(accepts(0));
    }

    #[test]
    fn a_newer_major_is_refused() {
        assert!(!accepts(CURRENT.major + 1));
        assert!(!accepts(u32::MAX));
    }

    #[test]
    fn nothing_is_deprecated_at_1_0() {
        assert_eq!(DEPRECATED_BELOW, version(0, 0));
        assert_eq!(deprecated_below(), DEPRECATED_BELOW);
        assert_eq!(min_supported(), MIN_SUPPORTED);
        assert_eq!(MIN_SUPPORTED, version(0, 0));
    }

    #[test]
    fn a_floor_below_the_minimum_is_raised_to_it() {
        assert_eq!(at_least_min_supported(version(0, 0)), MIN_SUPPORTED);
        assert_eq!(at_least_min_supported(version(1, 2)), version(1, 2));
    }

    #[test]
    fn the_current_version_is_1_0() {
        assert_eq!(current(), version(1, 0));
        assert_eq!(ZERO, version(0, 0));
    }
}

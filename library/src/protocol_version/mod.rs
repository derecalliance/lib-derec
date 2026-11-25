// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::{fmt, str::FromStr};

use crate::Error;

/// DeRec protocol version supported by this SDK.
///
/// This type represents the protocol-level version carried in the
/// [`DeRecMessage`](derec_proto::DeRecMessage) envelope:
///
/// - `protocolVersionMajor`
/// - `protocolVersionMinor`
///
/// This is **not** the same as the Rust crate version, npm package version,
/// or NuGet package version. Package versions identify SDK releases, while
/// `ProtocolVersion` identifies the DeRec wire protocol version expected by
/// protocol messages.
///
/// # Fields
///
/// * `major` - Protocol major version.
/// * `minor` - Protocol minor version.
///
/// # Compatibility
///
/// A peer is accepted when its major version is between [`MIN_SUPPORTED`]
/// and [`CURRENT`], both included; see [`ProtocolVersion::accepts`]. Peers on
/// any 0.x release are therefore accepted. The minor version is never a
/// reason to refuse: within one major it only adds. The range is protocol
/// identity, not an application setting.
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
/// use derec_library::protocol_version::ProtocolVersion;
///
/// let version = ProtocolVersion::current();
///
/// assert!(version.major >= 0);
/// assert!(version.minor >= 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProtocolVersion {
    pub major: u32,
    pub minor: u32,
}

impl ProtocolVersion {
    /// Version `0.0`: what a peer that advertises no version, or a malformed
    /// one, is taken to speak. Distinct from [`MIN_SUPPORTED`], which is a
    /// property of this implementation rather than of an unadvertised peer.
    pub(crate) const ZERO: Self = Self { major: 0, minor: 0 };

    /// Returns the current DeRec protocol version supported by this SDK.
    ///
    /// This value corresponds to the protocol version that should be written
    /// into the `protocolVersionMajor` and `protocolVersionMinor` fields of
    /// the `DeRecMessage` envelope.
    ///
    /// This function reports the supported **protocol** version only. It does
    /// not expose the crate or package release version.
    ///
    /// # Returns
    ///
    /// Returns the current [`ProtocolVersion`] supported by this SDK.
    ///
    /// # Example
    ///
    /// ```rust
    /// use derec_library::protocol_version::ProtocolVersion;
    ///
    /// let version = ProtocolVersion::current();
    ///
    /// println!("DeRec protocol version: {}.{}", version.major, version.minor);
    /// ```
    pub const fn current() -> Self {
        CURRENT
    }

    /// Whether a peer speaking major version `peer_major` is accepted:
    /// between [`MIN_SUPPORTED`] and [`CURRENT`], both included.
    ///
    /// ```rust
    /// use derec_library::protocol_version::{CURRENT, ProtocolVersion};
    ///
    /// assert!(ProtocolVersion::accepts(CURRENT.major));
    /// assert!(!ProtocolVersion::accepts(CURRENT.major + 1));
    /// ```
    pub const fn accepts(peer_major: u32) -> bool {
        const LOWEST: u32 = MIN_SUPPORTED.major;
        const HIGHEST: u32 = CURRENT.major;
        matches!(peer_major, LOWEST..=HIGHEST)
    }

    /// The oldest protocol version this SDK accepts from a peer; see
    /// [`MIN_SUPPORTED`].
    pub const fn min_supported() -> Self {
        MIN_SUPPORTED
    }

    /// The higher of this version and [`MIN_SUPPORTED`]: an application floor
    /// below the supported minimum cannot lower what a device advertises.
    pub(crate) fn at_least_min_supported(self) -> Self {
        self.max(MIN_SUPPORTED)
    }

    /// The version below which a peer is still accepted but is slated for
    /// removal; see [`DEPRECATED_BELOW`].
    pub const fn deprecated_below() -> Self {
        DEPRECATED_BELOW
    }
}

impl FromStr for ProtocolVersion {
    type Err = Error;

    /// Parses the `"<major>.<minor>"` form that [`Display`](fmt::Display)
    /// writes and peers advertise: two unsigned decimal numbers separated by
    /// one dot, with no sign, whitespace or further parts.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const INVALID: Error = Error::InvalidInput("protocol version must be \"<major>.<minor>\"");
        let (major, minor) = text.split_once('.').ok_or(INVALID)?;
        let number = |part: &str| {
            if part.bytes().all(|b| b.is_ascii_digit()) {
                part.parse::<u32>().map_err(|_| INVALID)
            } else {
                Err(INVALID)
            }
        };
        Ok(Self {
            major: number(major)?,
            minor: number(minor)?,
        })
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Current DeRec protocol version supported by this SDK.
///
/// This constant is the source of truth for the protocol version reported by
/// [`ProtocolVersion::current`].
///
/// # Example
///
/// ```rust
/// use derec_library::protocol_version::{CURRENT, ProtocolVersion};
///
/// assert_eq!(CURRENT, ProtocolVersion::current());
/// ```
pub const CURRENT: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

/// The oldest DeRec protocol version this SDK accepts from a peer. Only its
/// major version is compared; see [`ProtocolVersion::accepts`].
pub const MIN_SUPPORTED: ProtocolVersion = ProtocolVersion { major: 0, minor: 0 };

/// Peers below this version are still accepted but are slated for removal
/// from the supported range. No version is deprecated yet.
pub const DEPRECATED_BELOW: ProtocolVersion = ProtocolVersion { major: 0, minor: 0 };

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::fmt;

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
/// and [`CURRENT`], both included; see [`ProtocolVersion::accepts`]. The
/// minor version is never a reason to refuse: within one major it only adds.
/// The range is protocol identity, not an application setting.
///
/// An authenticated request from a peer outside it is answered with
/// `INCOMPATIBLE_PROTOCOL_VERSION` in a response of the requested type and
/// is not acted on; such a peer's response is not answered and fails
/// [`process`](crate::protocol::DeRecProtocol::process) with
/// [`Error::IncompatibleProtocolVersion`](crate::Error::IncompatibleProtocolVersion).
/// Raising [`MIN_SUPPORTED`] therefore also decides which older peers can
/// still read the refusal: a peer that cannot decode the response learns
/// nothing from it.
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
        MIN_SUPPORTED.major <= peer_major && peer_major <= CURRENT.major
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
pub const MIN_SUPPORTED: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

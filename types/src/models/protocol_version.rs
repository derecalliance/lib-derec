// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The DeRec protocol version a message envelope carries.

use std::fmt;
use std::str::FromStr;

/// A DeRec protocol version.
///
/// This type represents the protocol-level version carried in the
/// `DeRecMessage` envelope:
///
/// - `protocolVersionMajor`
/// - `protocolVersionMinor`
///
/// This is **not** the same as the Rust crate version, npm package version,
/// or NuGet package version. Package versions identify SDK releases, while
/// `ProtocolVersion` identifies the DeRec wire protocol version expected by
/// protocol messages.
///
/// Versions order by major, then minor. The minor version is never a reason
/// to refuse a peer: within one major it only adds. Which versions a device
/// speaks and accepts is the protocol's policy, defined by the crate that
/// implements it.
///
/// # Fields
///
/// * `major` - Protocol major version.
/// * `minor` - Protocol minor version.
///
/// # Text form
///
/// `"<major>.<minor>"`: [`Display`](fmt::Display) writes it and [`FromStr`]
/// reads it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProtocolVersion {
    pub major: u32,
    pub minor: u32,
}

/// Text that is not a `"<major>.<minor>"` protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseProtocolVersionError;

impl ParseProtocolVersionError {
    /// Why the text was refused.
    pub const MESSAGE: &'static str = "protocol version must be \"<major>.<minor>\"";
}

impl fmt::Display for ParseProtocolVersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(Self::MESSAGE)
    }
}

impl std::error::Error for ParseProtocolVersionError {}

impl FromStr for ProtocolVersion {
    type Err = ParseProtocolVersionError;

    /// Parses the `"<major>.<minor>"` form that [`Display`](fmt::Display)
    /// writes and peers advertise: two unsigned decimal numbers separated by
    /// one dot, with no sign, whitespace or further parts.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (major, minor) = text.split_once('.').ok_or(ParseProtocolVersionError)?;
        let number = |part: &str| {
            if part.bytes().all(|b| b.is_ascii_digit()) {
                part.parse::<u32>().map_err(|_| ParseProtocolVersionError)
            } else {
                Err(ParseProtocolVersionError)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn version(major: u32, minor: u32) -> ProtocolVersion {
        ProtocolVersion { major, minor }
    }

    #[test]
    fn parses_major_minor() {
        assert_eq!("1.0".parse().ok(), Some(version(1, 0)));
        assert_eq!("0.0".parse().ok(), Some(version(0, 0)));
        assert_eq!("12.34".parse().ok(), Some(version(12, 34)));
    }

    #[test]
    fn rejects_anything_else() {
        for text in ["", "1", "1.0.3", "a.b", " 1.0", "-1.0", "1.", ".1", "1.0 "] {
            assert_eq!(
                text.parse::<ProtocolVersion>(),
                Err(ParseProtocolVersionError),
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_version_reads_back_what_it_writes() {
        let version = version(3, 14);
        assert_eq!(version.to_string(), "3.14");
        assert_eq!(version.to_string().parse(), Ok(version));
    }

    #[test]
    fn versions_order_by_major_then_minor() {
        assert!(version(0, 9) < version(1, 0));
        assert!(version(1, 0) < version(1, 1));
    }

    #[test]
    fn the_error_says_what_form_is_expected() {
        assert_eq!(
            ParseProtocolVersionError.to_string(),
            "protocol version must be \"<major>.<minor>\""
        );
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::{CURRENT, DEPRECATED_BELOW, MIN_SUPPORTED, ProtocolVersion};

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
        assert!(text.parse::<ProtocolVersion>().is_err(), "{text:?}");
    }
}

#[test]
fn every_major_in_the_supported_range_is_accepted() {
    assert!(ProtocolVersion::accepts(MIN_SUPPORTED.major));
    assert!(ProtocolVersion::accepts(CURRENT.major));
    for major in MIN_SUPPORTED.major..=CURRENT.major {
        assert!(ProtocolVersion::accepts(major), "major {major}");
    }
}

#[test]
fn a_0x_peer_is_accepted() {
    assert!(ProtocolVersion::accepts(0));
}

#[test]
fn a_newer_major_is_refused() {
    assert!(!ProtocolVersion::accepts(CURRENT.major + 1));
    assert!(!ProtocolVersion::accepts(u32::MAX));
}

#[test]
fn nothing_is_deprecated_at_1_0() {
    assert_eq!(DEPRECATED_BELOW, version(0, 0));
    assert_eq!(ProtocolVersion::deprecated_below(), DEPRECATED_BELOW);
    assert_eq!(ProtocolVersion::min_supported(), MIN_SUPPORTED);
    assert_eq!(MIN_SUPPORTED, version(0, 0));
}

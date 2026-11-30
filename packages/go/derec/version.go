// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package derec

import "github.com/derecalliance/lib-derec/packages/go/internal/native"

// ProtocolVersion is the DeRec protocol version a build speaks, as reported
// by the core library. Record it in audit trails and logs. In the canonical
// config JSON it is {"major": <n>, "minor": <n>}, both JSON numbers.
type ProtocolVersion struct {
	Major uint32 `json:"major"`
	Minor uint32 `json:"minor"`
}

// CurrentProtocolVersion returns the protocol version compiled into the
// embedded core library.
func CurrentProtocolVersion() ProtocolVersion {
	major, minor := native.ProtocolVersion()
	return ProtocolVersion{Major: major, Minor: minor}
}

// MinSupportedProtocolVersion returns the oldest protocol version the core
// library can still talk to.
func MinSupportedProtocolVersion() ProtocolVersion {
	major, minor := native.MinSupportedProtocolVersion()
	return ProtocolVersion{Major: major, Minor: minor}
}

// DeprecatedBelowProtocolVersion returns the version below which peers are
// deprecated: an older peer still works but is expected to upgrade.
func DeprecatedBelowProtocolVersion() ProtocolVersion {
	major, minor := native.DeprecatedBelowProtocolVersion()
	return ProtocolVersion{Major: major, Minor: minor}
}

// ParseProtocolVersion parses "major.minor", the form the wire and the
// stored ReservedKeys().ProtocolVersion entry use. A text that is not a
// version is refused with the library's error.
func ParseProtocolVersion(text string) (ProtocolVersion, error) {
	major, minor, err := native.ParseProtocolVersion(text)
	if err != nil {
		return ProtocolVersion{}, err
	}
	return ProtocolVersion{Major: major, Minor: minor}, nil
}

// CompareProtocolVersions orders two versions as the library does: negative
// when a is older than b, zero when equal, positive when newer.
func CompareProtocolVersions(a, b ProtocolVersion) int {
	return int(native.CompareProtocolVersions(a.Major, a.Minor, b.Major, b.Minor))
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package native

import (
	"sync"

	"github.com/ebitengine/purego"
)

// DeRecProtocolVersion mirrors the #[repr(C)] struct returned by
// derec_protocol_version.
type DeRecProtocolVersion struct {
	Major uint32
	Minor uint32
}

var (
	protocolVersionOnce sync.Once
	protocolVersionFn   func() DeRecProtocolVersion
)

// ProtocolVersion returns the compiled-in protocol version. Registering a Go
// func that returns the struct by value exercises purego's amd64/arm64
// struct-return path — the mechanism every result-returning FFI call relies on.
func ProtocolVersion() (uint32, uint32) {
	protocolVersionOnce.Do(func() {
		purego.RegisterFunc(&protocolVersionFn, symbol("derec_protocol_version"))
	})
	v := protocolVersionFn()
	return v.Major, v.Minor
}

// DeRecProtocolVersionResult mirrors #[repr(C)] struct
// DeRecProtocolVersionResult: the standard DeRecError envelope plus the
// version, zeroed on error.
type DeRecProtocolVersionResult struct {
	Error   DeRecError
	Version DeRecProtocolVersion
}

var (
	minSupportedVersionOnce sync.Once
	minSupportedVersionFn   func() DeRecProtocolVersion

	deprecatedBelowOnce sync.Once
	deprecatedBelowFn   func() DeRecProtocolVersion

	versionParseOnce sync.Once
	versionParseFn   func(text *byte, textLen uintptr) DeRecProtocolVersionResult

	versionCompareOnce sync.Once
	versionCompareFn   func(aMajor, aMinor, bMajor, bMinor uint32) int32

	protocolEffectiveMinOnce sync.Once
	protocolEffectiveMinFn   func(handle uintptr) DeRecProtocolVersionResult
)

// MinSupportedProtocolVersion wraps derec_protocol_min_supported_version.
func MinSupportedProtocolVersion() (uint32, uint32) {
	minSupportedVersionOnce.Do(func() {
		purego.RegisterFunc(&minSupportedVersionFn, symbol("derec_protocol_min_supported_version"))
	})
	v := minSupportedVersionFn()
	return v.Major, v.Minor
}

// DeprecatedBelowProtocolVersion wraps derec_protocol_deprecated_below.
func DeprecatedBelowProtocolVersion() (uint32, uint32) {
	deprecatedBelowOnce.Do(func() {
		purego.RegisterFunc(&deprecatedBelowFn, symbol("derec_protocol_deprecated_below"))
	})
	v := deprecatedBelowFn()
	return v.Major, v.Minor
}

// ParseProtocolVersion wraps derec_protocol_version_parse; the library's
// refusal of a malformed text is returned as the error.
func ParseProtocolVersion(text string) (uint32, uint32, error) {
	versionParseOnce.Do(func() {
		purego.RegisterFunc(&versionParseFn, symbol("derec_protocol_version_parse"))
	})
	b := []byte(text)
	res := versionParseFn(bytePtr(b), uintptr(len(b)))
	if err := errorFrom(res.Error); err != nil {
		return 0, 0, err
	}
	return res.Version.Major, res.Version.Minor, nil
}

// CompareProtocolVersions wraps derec_protocol_version_compare.
func CompareProtocolVersions(aMajor, aMinor, bMajor, bMinor uint32) int32 {
	versionCompareOnce.Do(func() {
		purego.RegisterFunc(&versionCompareFn, symbol("derec_protocol_version_compare"))
	})
	return versionCompareFn(aMajor, aMinor, bMajor, bMinor)
}

// EffectiveMinProtocolVersion wraps
// derec_protocol_effective_min_protocol_version.
func (p *ProtocolInstance) EffectiveMinProtocolVersion() (uint32, uint32, error) {
	protocolEffectiveMinOnce.Do(func() {
		purego.RegisterFunc(&protocolEffectiveMinFn, symbol("derec_protocol_effective_min_protocol_version"))
	})
	res := protocolEffectiveMinFn(p.handle)
	if err := errorFrom(res.Error); err != nil {
		return 0, 0, err
	}
	return res.Version.Major, res.Version.Minor, nil
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package native

import "testing"

func TestSymbolResolvesKnownExport(t *testing.T) {
	addr := symbol("derec_protocol_version")
	if addr == 0 {
		t.Fatal("expected non-zero address for derec_protocol_version")
	}
}

func TestProtocolVersionMatchesSourceOfTruth(t *testing.T) {
	major, minor := ProtocolVersion()
	// primitives/src/protocol_version/policy.rs defines CURRENT = { major: 1, minor: 0 }
	// as the source of truth for the DeRec protocol version.
	if major != 1 || minor != 0 {
		t.Fatalf("expected protocol version 1.0 (per primitives/src/protocol_version/policy.rs CURRENT), got %d.%d", major, minor)
	}
}

func TestErrorFromSuccessIsNil(t *testing.T) {
	if err := errorFrom(DeRecError{Category: categoryOK}); err != nil {
		t.Fatalf("expected nil error for OK category, got %v", err)
	}
}

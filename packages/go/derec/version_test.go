// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package derec_test

import (
	"errors"
	"testing"

	"github.com/derecalliance/lib-derec/packages/go/derec"
	"github.com/derecalliance/lib-derec/packages/go/derecpb"
	"github.com/derecalliance/lib-derec/packages/go/primitives/unpairing"
	"google.golang.org/protobuf/proto"
)

func TestCurrentProtocolVersionMatchesCore(t *testing.T) {
	got := derec.CurrentProtocolVersion()
	// primitives/src/protocol_version/policy.rs: CURRENT = { major: 1, minor: 0 }.
	if want := (derec.ProtocolVersion{Major: 1, Minor: 0}); got != want {
		t.Fatalf("want %+v got %+v", want, got)
	}
}

func TestCurrentProtocolVersionMatchesEnvelopeStamp(t *testing.T) {
	key := make([]byte, 32)
	wire, err := unpairing.Request.Produce(1, "", key, 0, nil, 1)
	if err != nil {
		t.Fatalf("produce: %v", err)
	}
	var msg derecpb.DeRecMessage
	if err := proto.Unmarshal(wire, &msg); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	got := derec.CurrentProtocolVersion()
	if int64(got.Major) != int64(msg.GetProtocolVersionMajor()) || int64(got.Minor) != int64(msg.GetProtocolVersionMinor()) {
		t.Fatalf("version %+v differs from envelope stamp %d.%d", got, msg.GetProtocolVersionMajor(), msg.GetProtocolVersionMinor())
	}
}

func TestProtocolVersionHelpersComeFromTheCore(t *testing.T) {
	if got, want := derec.MinSupportedProtocolVersion(), (derec.ProtocolVersion{}); got != want {
		t.Fatalf("min supported: want %+v got %+v", want, got)
	}
	if got, want := derec.DeprecatedBelowProtocolVersion(), (derec.ProtocolVersion{}); got != want {
		t.Fatalf("deprecated below: want %+v got %+v", want, got)
	}
	v, err := derec.ParseProtocolVersion("0.10")
	if err != nil || v != (derec.ProtocolVersion{Major: 0, Minor: 10}) {
		t.Fatalf("parse: %+v %v", v, err)
	}
	nine, _ := derec.ParseProtocolVersion("0.9")
	if derec.CompareProtocolVersions(nine, v) >= 0 || derec.CompareProtocolVersions(v, nine) <= 0 || derec.CompareProtocolVersions(v, v) != 0 {
		t.Fatal("0.9 must order below 0.10")
	}
}

func TestParseProtocolVersionRefusesMalformedText(t *testing.T) {
	for _, text := range []string{"", "1", "a.b", "1.", "1.0.0", "1.0\x00junk"} {
		_, err := derec.ParseProtocolVersion(text)
		var de *derec.Error
		if !errors.As(err, &de) || de.Code != derec.CodeInvalidInput {
			t.Fatalf("%q: want the core error, got %v", text, err)
		}
	}
}

func TestParseProtocolVersionRefusesInvalidUTF8(t *testing.T) {
	_, err := derec.ParseProtocolVersion("\xff.0")
	var de *derec.Error
	if !errors.As(err, &de) || de.Code != derec.CodeFFIBadUTF8 {
		t.Fatalf("want CodeFFIBadUTF8, got %v", err)
	}
}

func TestReservedKeysComeFromTheCore(t *testing.T) {
	k := derec.ReservedKeys()
	for name, got := range map[string]string{
		"MinProtocolVersion": k.MinProtocolVersion, "ProtocolVersion": k.ProtocolVersion,
		"DeprecatedBelow": k.DeprecatedBelow, "KeyRotation": k.KeyRotation, "ReplicaID": k.ReplicaID,
	} {
		if got == "" {
			t.Fatalf("%s is empty", name)
		}
	}
	if k.ProtocolVersion != "derec.protocol_version" {
		t.Fatalf("got %q", k.ProtocolVersion)
	}
}

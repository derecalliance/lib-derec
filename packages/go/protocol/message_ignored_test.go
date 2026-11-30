// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDecodeEvents_MessageIgnored(t *testing.T) {
	ev := decodeOne(t, `{"type": "MessageIgnored", "channel_id": "18446744073709551615", "reason": "PendingVerification", "trace_id": "42"}`)
	if ev.Type != EventTypeMessageIgnored ||
		ev.ChannelID != 18446744073709551615 ||
		ev.Reason != IgnoreReasonPendingVerification ||
		ev.TraceID != 42 {
		t.Fatalf("got %+v", ev)
	}
}

func TestIgnoreReasonConstantsMatchTheFixture(t *testing.T) {
	path := filepath.Join("..", "..", "..", "library", "tests", "fixtures", "enums.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var doc struct {
		Enums map[string]json.RawMessage `json:"enums"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	var reasons struct {
		Variants []struct {
			Wire string `json:"wire"`
		} `json:"variants"`
	}
	if err := json.Unmarshal(doc.Enums["IgnoreReason"], &reasons); err != nil {
		t.Fatalf("parsing IgnoreReason: %v", err)
	}

	constants := map[string]bool{
		IgnoreReasonPendingVerification:     true,
		IgnoreReasonExpired:                 true,
		IgnoreReasonTimestampMismatch:       true,
		IgnoreReasonStaleResponse:           true,
		IgnoreReasonSuperseded:              true,
		IgnoreReasonProtocolVersionTooOld:   true,
		IgnoreReasonProtocolVersionMismatch: true,
		IgnoreReasonKeyUnavailable:          true,
	}
	variants := reasons.Variants
	for _, v := range variants {
		if !constants[v.Wire] {
			t.Errorf("fixture reason %q has no IgnoreReason constant", v.Wire)
		}
	}
	if len(variants) != len(constants) {
		t.Errorf("fixture lists %d reasons, Go declares %d", len(variants), len(constants))
	}
}

func TestNotRestoredReasonConstantsMatchTheFixture(t *testing.T) {
	path := filepath.Join("..", "..", "..", "library", "tests", "fixtures", "enums.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var doc struct {
		Enums map[string]json.RawMessage `json:"enums"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	var reasons struct {
		Variants []struct {
			Wire string `json:"wire"`
		} `json:"variants"`
	}
	if err := json.Unmarshal(doc.Enums["NotRestoredReason"], &reasons); err != nil {
		t.Fatalf("parsing NotRestoredReason: %v", err)
	}

	constants := map[string]bool{
		NotRestoredReasonNoTransports:        true,
		NotRestoredReasonReplicaGroupDropped: true,
	}
	variants := reasons.Variants
	for _, v := range variants {
		if !constants[v.Wire] {
			t.Errorf("fixture reason %q has no NotRestoredReason constant", v.Wire)
		}
	}
	if len(variants) != len(constants) {
		t.Errorf("fixture lists %d reasons, Go declares %d", len(variants), len(constants))
	}
}

func TestCorruptionReasonConstantsMatchTheFixture(t *testing.T) {
	path := filepath.Join("..", "..", "..", "library", "tests", "fixtures", "enums.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var doc struct {
		Enums map[string]json.RawMessage `json:"enums"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	var reasons struct {
		Variants []struct {
			Wire string `json:"wire"`
		} `json:"variants"`
	}
	if err := json.Unmarshal(doc.Enums["CorruptionReason"], &reasons); err != nil {
		t.Fatalf("parsing CorruptionReason: %v", err)
	}

	constants := map[string]bool{
		CorruptionReasonMalformed:    true,
		CorruptionReasonInvalidProof: true,
		CorruptionReasonForged:       true,
	}
	variants := reasons.Variants
	for _, v := range variants {
		if !constants[v.Wire] {
			t.Errorf("fixture reason %q has no CorruptionReason constant", v.Wire)
		}
	}
	if len(variants) != len(constants) {
		t.Errorf("fixture lists %d reasons, Go declares %d", len(variants), len(constants))
	}
}

func TestVerifyFailureReasonConstantsMatchTheFixture(t *testing.T) {
	path := filepath.Join("..", "..", "..", "library", "tests", "fixtures", "enums.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var doc struct {
		Enums map[string]json.RawMessage `json:"enums"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	var reasons struct {
		Variants []struct {
			Wire string `json:"wire"`
		} `json:"variants"`
	}
	if err := json.Unmarshal(doc.Enums["VerifyFailureReason"], &reasons); err != nil {
		t.Fatalf("parsing VerifyFailureReason: %v", err)
	}

	constants := map[string]bool{
		VerifyFailureReasonNoSharedKey:    true,
		VerifyFailureReasonNoProof:        true,
		VerifyFailureReasonDispatchFailed: true,
	}
	variants := reasons.Variants
	for _, v := range variants {
		if !constants[v.Wire] {
			t.Errorf("fixture reason %q has no VerifyFailureReason constant", v.Wire)
		}
	}
	if len(variants) != len(constants) {
		t.Errorf("fixture lists %d reasons, Go declares %d", len(variants), len(constants))
	}
}

func TestRecoverFailureReasonConstantsMatchTheFixture(t *testing.T) {
	path := filepath.Join("..", "..", "..", "library", "tests", "fixtures", "enums.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var doc struct {
		Enums map[string]json.RawMessage `json:"enums"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	var reasons struct {
		Variants []struct {
			Wire string `json:"wire"`
		} `json:"variants"`
	}
	if err := json.Unmarshal(doc.Enums["RecoverFailureReason"], &reasons); err != nil {
		t.Fatalf("parsing RecoverFailureReason: %v", err)
	}

	constants := map[string]bool{
		RecoverFailureReasonNoSharedKey:    true,
		RecoverFailureReasonDispatchFailed: true,
		RecoverFailureReasonTimedOut:       true,
	}
	variants := reasons.Variants
	for _, v := range variants {
		if !constants[v.Wire] {
			t.Errorf("fixture reason %q has no RecoverFailureReason constant", v.Wire)
		}
	}
	if len(variants) != len(constants) {
		t.Errorf("fixture lists %d reasons, Go declares %d", len(variants), len(constants))
	}
}

func TestShareRejectReasonConstantsMatchTheFixture(t *testing.T) {
	path := filepath.Join("..", "..", "..", "library", "tests", "fixtures", "enums.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var doc struct {
		Enums map[string]json.RawMessage `json:"enums"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	var reasons struct {
		Variants []struct {
			Wire string `json:"wire"`
		} `json:"variants"`
	}
	if err := json.Unmarshal(doc.Enums["ShareRejectReason"], &reasons); err != nil {
		t.Fatalf("parsing ShareRejectReason: %v", err)
	}

	constants := map[string]bool{
		ShareRejectReasonRefused:  true,
		ShareRejectReasonTimedOut: true,
	}
	variants := reasons.Variants
	for _, v := range variants {
		if !constants[v.Wire] {
			t.Errorf("fixture reason %q has no ShareRejectReason constant", v.Wire)
		}
	}
	if len(variants) != len(constants) {
		t.Errorf("fixture lists %d reasons, Go declares %d", len(variants), len(constants))
	}
}

func TestReplicaSyncFailureReasonConstantsMatchTheFixture(t *testing.T) {
	path := filepath.Join("..", "..", "..", "library", "tests", "fixtures", "enums.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var doc struct {
		Enums map[string]json.RawMessage `json:"enums"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	var reasons struct {
		Variants []struct {
			Wire string `json:"wire"`
		} `json:"variants"`
	}
	if err := json.Unmarshal(doc.Enums["ReplicaSyncFailureReason"], &reasons); err != nil {
		t.Fatalf("parsing ReplicaSyncFailureReason: %v", err)
	}

	constants := map[string]bool{
		ReplicaSyncFailureReasonDispatchFailed: true,
		ReplicaSyncFailureReasonTimedOut:       true,
	}
	variants := reasons.Variants
	for _, v := range variants {
		if !constants[v.Wire] {
			t.Errorf("fixture reason %q has no ReplicaSyncFailureReason constant", v.Wire)
		}
	}
	if len(variants) != len(constants) {
		t.Errorf("fixture lists %d reasons, Go declares %d", len(variants), len(constants))
	}
}

func TestActionKindConstantsMatchTheFixture(t *testing.T) {
	path := filepath.Join("..", "..", "..", "library", "tests", "fixtures", "enums.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var doc struct {
		Enums map[string]json.RawMessage `json:"enums"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	var kinds struct {
		Variants []struct {
			Wire string `json:"wire"`
		} `json:"variants"`
	}
	if err := json.Unmarshal(doc.Enums["PendingActionKind"], &kinds); err != nil {
		t.Fatalf("parsing PendingActionKind: %v", err)
	}

	constants := map[string]bool{
		ActionKindPairing:           true,
		ActionKindPrePair:           true,
		ActionKindStoreShare:        true,
		ActionKindVerifyShare:       true,
		ActionKindDiscovery:         true,
		ActionKindGetShare:          true,
		ActionKindUnpair:            true,
		ActionKindUpdateChannelInfo: true,
		ActionKindFailed:            true,
	}
	for _, v := range kinds.Variants {
		if !constants[v.Wire] {
			t.Errorf("fixture kind %q has no ActionKind constant", v.Wire)
		}
	}
	if len(kinds.Variants) != len(constants) {
		t.Errorf("fixture lists %d kinds, Go declares %d", len(kinds.Variants), len(constants))
	}
}

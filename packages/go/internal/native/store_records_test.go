// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package native

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
)

// --- Channel records: JSON rides serde directly on the Rust side (see
// interop/src/ffi/protocol/stores.rs doc comment), so EncodeChannelRecord's
// output must match ChannelRecord's derived Serialize shape byte-for-byte:
// externally tagged enum ("Helper" / "Replica" wrapper key), bare-number ids
// (ChannelId and ReplicaId are #[serde(transparent)]), nested transport
// object with a plain-int protocol field, and PascalCase enum strings for
// status/peer_role/role (Rust's default unit-variant serde form, not
// SCREAMING_CASE). Field order matches the Rust struct declaration order.

func TestEncodeChannelRecord_Helper_MatchesRustJSONShape(t *testing.T) {
	h := HelperChannel{
		ChannelID: 123456789,
		Transports: []TransportEndpoint{{
			URI:      "https://example.com/derec",
			Protocol: 0,
		}},
		CommunicationInfo: map[string]string{"name": "helper"},
		PeerRole:          SenderKindHelper,
		Status:            ChannelStatusPaired,
		CreatedAt:         1700000000,
		Weight:            2,
	}

	got, err := EncodeChannelRecord(ChannelRecord{Helper: &h})
	if err != nil {
		t.Fatalf("EncodeChannelRecord: %v", err)
	}

	want := `{"Helper":{"schema_version":4,"channel_id":123456789,"transports":[{"uri":"https://example.com/derec","protocol":0}],` +
		`"communication_info":{"name":"helper"},"peer_role":"Helper","status":"Paired","created_at":1700000000,"weight":2}}`
	if string(got) != want {
		t.Fatalf("EncodeChannelRecord mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestEncodeChannelRecord_Replica_MatchesRustJSONShape(t *testing.T) {
	m := ReplicaMember{
		ChannelID:         123456789,
		ReplicaID:         42,
		Transports:        []TransportEndpoint{{URI: "https://replica.example.com", Protocol: 0}},
		CommunicationInfo: map[string]string{"name": "alice-2"},
		Role:              ReplicaRoleDestination,
		Status:            ChannelStatusPending,
		CreatedAt:         1700000000,
	}

	got, err := EncodeChannelRecord(ChannelRecord{Replica: &m})
	if err != nil {
		t.Fatalf("EncodeChannelRecord: %v", err)
	}

	want := `{"Replica":{"schema_version":4,"channel_id":123456789,"replica_id":42,"transports":[{"uri":"https://replica.example.com","protocol":0}],` +
		`"communication_info":{"name":"alice-2"},"role":"Destination","status":"Pending","created_at":1700000000}}`
	if string(got) != want {
		t.Fatalf("EncodeChannelRecord mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestEncodeChannelRecord_EmptyCommunicationInfoIsEmptyObjectNotNull(t *testing.T) {
	h := HelperChannel{
		ChannelID:  1,
		Transports: []TransportEndpoint{{URI: "https://h.example.com", Protocol: 0}},
		Status:     ChannelStatusPending,
		PeerRole:   SenderKindOwner,
	}
	got, err := EncodeChannelRecord(ChannelRecord{Helper: &h})
	if err != nil {
		t.Fatalf("EncodeChannelRecord: %v", err)
	}
	if !strings.Contains(string(got), `"communication_info":{}`) {
		t.Fatalf("expected empty object for nil CommunicationInfo (Rust HashMap never serializes as null), got: %s", got)
	}
}

// Whether a record carries exactly one variant is the library's decision:
// whatever is set is marshalled as given, and Rust's externally tagged
// ChannelRecord refuses `{}` and a two-key object alike.
func TestEncodeChannelRecord_MarshalsVariantsAsGiven(t *testing.T) {
	raw, err := EncodeChannelRecord(ChannelRecord{})
	if err != nil {
		t.Fatalf("EncodeChannelRecord(neither): %v", err)
	}
	if string(raw) != `{}` {
		t.Fatalf("neither variant: got %s, want {}", raw)
	}
	h := HelperChannel{ChannelID: 1}
	m := ReplicaMember{ChannelID: 1, ReplicaID: 2}
	raw, err = EncodeChannelRecord(ChannelRecord{Helper: &h, Replica: &m})
	if err != nil {
		t.Fatalf("EncodeChannelRecord(both): %v", err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := keys["Helper"]; !ok {
		t.Fatalf("both variants: Helper missing from %s", raw)
	}
	if _, ok := keys["Replica"]; !ok {
		t.Fatalf("both variants: Replica missing from %s", raw)
	}
}

// DecodeChannelRecord against hand-written samples matching the exact shape
// produced by Rust's serde derive (see types/src/models/channel/wire/mod.rs).
func TestDecodeChannelRecord_KnownGoodRustSamples(t *testing.T) {
	helperSample := `{"Helper":{"channel_id":987654321,"transports":[{"uri":"https://owner.example.com","protocol":0}],` +
		`"communication_info":{"name":"owner"},"peer_role":"Owner","status":"Pending","created_at":42}}`

	record, err := DecodeChannelRecord([]byte(helperSample))
	if err != nil {
		t.Fatalf("DecodeChannelRecord(helper): %v", err)
	}
	if record.Helper == nil {
		t.Fatal("expected the Helper variant")
	}
	ch := record.Helper
	if ch.ChannelID != 987654321 {
		t.Errorf("ChannelID = %d, want 987654321", ch.ChannelID)
	}
	if ch.Transports[0].URI != "https://owner.example.com" || ch.Transports[0].Protocol != 0 {
		t.Errorf("Transport = %+v", ch.Transports[0])
	}
	if ch.CommunicationInfo["name"] != "owner" {
		t.Errorf("CommunicationInfo = %v", ch.CommunicationInfo)
	}
	if ch.Status != ChannelStatusPending {
		t.Errorf("Status = %v, want Pending", ch.Status)
	}
	if ch.CreatedAt != 42 {
		t.Errorf("CreatedAt = %d, want 42", ch.CreatedAt)
	}
	if ch.PeerRole != SenderKindOwner {
		t.Errorf("PeerRole = %v, want Owner", ch.PeerRole)
	}

	replicaSample := `{"Replica":{"channel_id":987654321,"replica_id":7,"transports":[{"uri":"https://alice-2.example.com","protocol":0}],` +
		`"communication_info":{},"role":"Source","status":"Paired","created_at":42}}`

	record, err = DecodeChannelRecord([]byte(replicaSample))
	if err != nil {
		t.Fatalf("DecodeChannelRecord(replica): %v", err)
	}
	if record.Replica == nil {
		t.Fatal("expected the Replica variant")
	}
	if record.Replica.ReplicaID != 7 {
		t.Errorf("ReplicaID = %d, want 7", record.Replica.ReplicaID)
	}
	if record.Replica.Role != ReplicaRoleSource {
		t.Errorf("Role = %v, want Source", record.Replica.Role)
	}
}

// The core stamps schema_version on every record it writes, and a record
// written before the marker existed carries none. Decoding has to accept
// both: the samples above are the unversioned shape, this is the current one.
func TestDecodeChannelRecord_AcceptsTheSchemaVersionMarker(t *testing.T) {
	versioned := `{"Helper":{"schema_version":3,"channel_id":987654321,` +
		`"transports":[{"uri":"https://owner.example.com","protocol":0}],` +
		`"communication_info":{},"peer_role":"Owner","status":"Pending","created_at":42}}`

	record, err := DecodeChannelRecord([]byte(versioned))
	if err != nil {
		t.Fatalf("DecodeChannelRecord(versioned): %v", err)
	}
	if record.Helper == nil {
		t.Fatal("expected the Helper variant")
	}
	if record.Helper.ChannelID != 987654321 {
		t.Errorf("ChannelID = %d, want 987654321", record.Helper.ChannelID)
	}
}

// Re-encoding must stamp the marker even when the record came in without one,
// so a record that round-trips through this package does not keep looking
// older than the shape it is actually written in.
func TestChannelRecordRoundTrip_StampsTheMarkerOnUnversionedInput(t *testing.T) {
	unversioned := `{"Helper":{"channel_id":1,"transports":[{"uri":"https://a.example","protocol":0}],` +
		`"communication_info":{},"peer_role":"Owner","status":"Paired","created_at":0}}`

	record, err := DecodeChannelRecord([]byte(unversioned))
	if err != nil {
		t.Fatalf("DecodeChannelRecord: %v", err)
	}
	got, err := EncodeChannelRecord(record)
	if err != nil {
		t.Fatalf("EncodeChannelRecord: %v", err)
	}
	if !strings.Contains(string(got), `"schema_version":4`) {
		t.Fatalf("re-encoded record is missing the marker: %s", got)
	}
}

// The core writes weight on every helper record, and the bridge carries it
// unchanged.
func TestDecodeChannelRecord_HelperWeight(t *testing.T) {
	sample := `{"Helper":{"schema_version":3,"channel_id":1,"transports":[{"uri":"https://a.example","protocol":0}],` +
		`"communication_info":{},"peer_role":"Helper","status":"Paired","created_at":0,"weight":3}}`
	record, err := DecodeChannelRecord([]byte(sample))
	if err != nil {
		t.Fatalf("DecodeChannelRecord: %v", err)
	}
	if record.Helper.Weight != 3 {
		t.Errorf("Weight = %d, want 3", record.Helper.Weight)
	}
}

func TestHelperChannelWeightRoundTrip(t *testing.T) {
	orig := HelperChannel{
		ChannelID:  9,
		Transports: []TransportEndpoint{{URI: "https://h.example.com", Protocol: 0}},
		PeerRole:   SenderKindHelper,
		Status:     ChannelStatusPaired,
		Weight:     4,
	}
	wire, err := EncodeChannelRecord(ChannelRecord{Helper: &orig})
	if err != nil {
		t.Fatalf("EncodeChannelRecord: %v", err)
	}
	record, err := DecodeChannelRecord(wire)
	if err != nil {
		t.Fatalf("DecodeChannelRecord: %v", err)
	}
	if record.Helper.Weight != 4 {
		t.Fatalf("Weight = %d, want 4 (wire %s)", record.Helper.Weight, wire)
	}
}

func TestDecodeChannelRecord_CarriesWhatTheLibrarySent(t *testing.T) {
	r, err := DecodeChannelRecord([]byte(`{}`))
	if err != nil {
		t.Fatalf("DecodeChannelRecord({}): %v", err)
	}
	if r.Helper != nil || r.Replica != nil {
		t.Fatalf("empty object must decode to no variant, got %+v", r)
	}
}

func TestChannelRecordRoundTrip(t *testing.T) {
	orig := ReplicaMember{
		ChannelID:         5,
		ReplicaID:         7,
		Transports:        []TransportEndpoint{{URI: "https://x.example.com", Protocol: 0}},
		CommunicationInfo: map[string]string{"a": "1", "b": "2"},
		Role:              ReplicaRoleDestination,
		Status:            ChannelStatusPaired,
		CreatedAt:         999,
	}
	wire, err := EncodeChannelRecord(ChannelRecord{Replica: &orig})
	if err != nil {
		t.Fatalf("EncodeChannelRecord: %v", err)
	}
	record, err := DecodeChannelRecord(wire)
	if err != nil {
		t.Fatalf("DecodeChannelRecord: %v", err)
	}
	got := record.Replica
	if got == nil {
		t.Fatal("expected the Replica variant")
	}
	if got.ChannelID != orig.ChannelID || got.ReplicaID != orig.ReplicaID ||
		got.Transports[0] != orig.Transports[0] || got.Status != orig.Status ||
		got.CreatedAt != orig.CreatedAt || got.Role != orig.Role {
		t.Fatalf("round trip mismatch: got %+v, want %+v", got, orig)
	}
	if len(got.CommunicationInfo) != 2 || got.CommunicationInfo["a"] != "1" || got.CommunicationInfo["b"] != "2" {
		t.Fatalf("CommunicationInfo mismatch: %v", got.CommunicationInfo)
	}
}

// --- Share: wire shape is ShareRecord { secret_id: String, version: u32,
// bytes: Vec<u8> } — secret_id stringified, bytes a number array (serde_json's
// default Vec<u8> representation, not base64).

func TestEncodeShare_MatchesRustJSONShape(t *testing.T) {
	s := Share{SecretID: 18446744073709551615, Version: 3, Bytes: []byte{1, 2, 255}}
	got, err := EncodeShare(s)
	if err != nil {
		t.Fatalf("EncodeShare: %v", err)
	}
	want := `{"secret_id":"18446744073709551615","version":3,"bytes":[1,2,255]}`
	if string(got) != want {
		t.Fatalf("EncodeShare mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestDecodeShare_KnownGoodRustSample(t *testing.T) {
	sample := `{"secret_id":"42","version":7,"bytes":[10,20,30]}`
	s, err := DecodeShare([]byte(sample))
	if err != nil {
		t.Fatalf("DecodeShare: %v", err)
	}
	if s.SecretID != 42 || s.Version != 7 {
		t.Errorf("got SecretID=%d Version=%d", s.SecretID, s.Version)
	}
	if string(s.Bytes) != string([]byte{10, 20, 30}) {
		t.Errorf("Bytes = %v", s.Bytes)
	}
}

func TestShareListRoundTrip(t *testing.T) {
	shares := []Share{
		{SecretID: 1, Version: 1, Bytes: []byte{1}},
		{SecretID: 2, Version: 2, Bytes: []byte{}},
	}
	wire, err := EncodeShareList(shares)
	if err != nil {
		t.Fatalf("EncodeShareList: %v", err)
	}
	got, err := DecodeShareList(wire)
	if err != nil {
		t.Fatalf("DecodeShareList: %v", err)
	}
	if len(got) != 2 || got[0].SecretID != 1 || got[1].SecretID != 2 {
		t.Fatalf("got %+v", got)
	}
}

// subshares is the owner-side count: omitted when nil, and absent or null
// decode as nil.
func TestShareSubshares_MatchesRustJSONShape(t *testing.T) {
	three := uint32(3)
	got, err := EncodeShare(Share{SecretID: 7, Version: 2, Bytes: []byte{1, 2}, Subshares: &three})
	if err != nil {
		t.Fatalf("EncodeShare: %v", err)
	}
	want := `{"secret_id":"7","version":2,"bytes":[1,2],"subshares":3}`
	if string(got) != want {
		t.Fatalf("EncodeShare mismatch:\n got: %s\nwant: %s", got, want)
	}
	list, err := EncodeShareList([]Share{{SecretID: 7, Version: 2, Bytes: []byte{1, 2}, Subshares: &three}})
	if err != nil {
		t.Fatalf("EncodeShareList: %v", err)
	}
	if string(list) != "["+want+"]" {
		t.Fatalf("EncodeShareList mismatch: %s", list)
	}
}

func TestShareSubshares_Decode(t *testing.T) {
	for sample, want := range map[string]*uint32{
		`{"secret_id":"7","version":2,"bytes":[1]}`:                  nil,
		`{"secret_id":"7","version":2,"bytes":[1],"subshares":null}`: nil,
		`{"secret_id":"7","version":2,"bytes":[1],"subshares":2}`:    func() *uint32 { v := uint32(2); return &v }(),
	} {
		s, err := DecodeShare([]byte(sample))
		if err != nil {
			t.Fatalf("DecodeShare(%s): %v", sample, err)
		}
		list, err := DecodeShareList([]byte("[" + sample + "]"))
		if err != nil {
			t.Fatalf("DecodeShareList(%s): %v", sample, err)
		}
		for _, got := range []*uint32{s.Subshares, list[0].Subshares} {
			if (got == nil) != (want == nil) || (got != nil && *got != *want) {
				t.Fatalf("%s: got %v want %v", sample, got, want)
			}
		}
	}
}

func TestDecodeShareList_EmptyArray(t *testing.T) {
	got, err := DecodeShareList([]byte(`[]`))
	if err != nil {
		t.Fatalf("DecodeShareList: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty slice, got %v", got)
	}
}

// --- SecretValue: wire shape is SecretValueRecord { kind: u32, bytes: Vec<u8> }.

func TestSecretValueRoundTrip_AllKinds(t *testing.T) {
	cases := []SecretValue{
		{Kind: SecretKindSharedKey, Bytes: make([]byte, 32)},
		{Kind: SecretKindPairingSecret, Bytes: []byte{1, 2, 3}},
		{Kind: SecretKindPairingContact, Bytes: []byte{4, 5, 6, 7}},
		{Kind: SecretKindKeyRing, Bytes: []byte{8, 9, 10, 11, 12}},
	}
	for _, want := range cases {
		wire, err := EncodeSecretValue(want)
		if err != nil {
			t.Fatalf("EncodeSecretValue(kind=%d): %v", want.Kind, err)
		}
		got, err := DecodeSecretValue(wire)
		if err != nil {
			t.Fatalf("DecodeSecretValue(kind=%d): %v", want.Kind, err)
		}
		if got.Kind != want.Kind || string(got.Bytes) != string(want.Bytes) {
			t.Fatalf("round trip mismatch: got %+v, want %+v", got, want)
		}
	}
}

func TestEncodeSecretValue_MatchesRustJSONShape(t *testing.T) {
	got, err := EncodeSecretValue(SecretValue{Kind: SecretKindPairingContact, Bytes: []byte{1, 2}})
	if err != nil {
		t.Fatalf("EncodeSecretValue: %v", err)
	}
	want := `{"kind":2,"bytes":[1,2]}`
	if string(got) != want {
		t.Fatalf("mismatch:\n got: %s\nwant: %s", got, want)
	}
}

// What each SecretKind requires of its payload is checked by the library
// (SecretValueRecord::into_value), so the codec carries kind and bytes
// verbatim.
func TestDecodeSecretValue_CarriesKindAndBytesVerbatim(t *testing.T) {
	v, err := DecodeSecretValue([]byte(`{"kind":9,"bytes":[1,2,3]}`))
	if err != nil {
		t.Fatalf("DecodeSecretValue: %v", err)
	}
	if v.Kind != SecretKind(9) || !bytes.Equal(v.Bytes, []byte{1, 2, 3}) {
		t.Fatalf("got %+v, want kind 9 and bytes [1 2 3]", v)
	}
}

// --- StateKey: wire shape is StateKeyRecord { kind: u32, channel_id:
// Option<String>, version: Option<u32> }, absent fields omitted.

func TestStateKeyRoundTrip_AllKinds(t *testing.T) {
	cid := uint64(10)
	sid := uint64(0xA0)
	ver := uint32(3)
	cases := []StateKey{
		{Kind: StateKindPendingVerification, ChannelID: &cid},
		{Kind: StateKindPendingRecovery, SecretID: &sid, Version: &ver},
		{Kind: StateKindPendingUnpair, ChannelID: &cid},
		{Kind: StateKindSharingRound, Version: &ver},
		{Kind: StateKindPendingReplicaDiscovery},
	}
	for _, want := range cases {
		wire, err := EncodeStateKey(want)
		if err != nil {
			t.Fatalf("EncodeStateKey(kind=%d): %v", want.Kind, err)
		}
		got, err := DecodeStateKey(wire)
		if err != nil {
			t.Fatalf("DecodeStateKey(kind=%d): %v", want.Kind, err)
		}
		if got.Kind != want.Kind {
			t.Fatalf("Kind mismatch: got %d want %d", got.Kind, want.Kind)
		}
		if (got.ChannelID == nil) != (want.ChannelID == nil) {
			t.Fatalf("ChannelID presence mismatch for kind=%d", want.Kind)
		}
		if want.ChannelID != nil && *got.ChannelID != *want.ChannelID {
			t.Fatalf("ChannelID mismatch: got %v want %v", got.ChannelID, want.ChannelID)
		}
		if (got.Version == nil) != (want.Version == nil) {
			t.Fatalf("Version presence mismatch for kind=%d", want.Kind)
		}
	}
}

func TestEncodeStateKey_OmitsAbsentFields(t *testing.T) {
	got, err := EncodeStateKey(StateKey{Kind: StateKindPendingReplicaDiscovery})
	if err != nil {
		t.Fatalf("EncodeStateKey: %v", err)
	}
	want := `{"kind":4}`
	if string(got) != want {
		t.Fatalf("mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestDecodeStateKey_KnownGoodRustSample(t *testing.T) {
	sample := `{"kind":0,"channel_id":"55"}`
	k, err := DecodeStateKey([]byte(sample))
	if err != nil {
		t.Fatalf("DecodeStateKey: %v", err)
	}
	if k.Kind != StateKindPendingVerification || k.ChannelID == nil || *k.ChannelID != 55 {
		t.Fatalf("got %+v", k)
	}
}

// --- StateItem: wire shape is StateItemRecord (see stores.rs). Field
// presence is driven by Kind, per StateItem's From/into_item impls.

func TestStateItemRoundTrip_PendingVerification(t *testing.T) {
	cid := uint64(11)
	want := StateItem{Kind: StateKindPendingVerification, ChannelID: &cid, Bytes: []byte{1, 2, 3}}
	wire, err := EncodeStateItem(want)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	got, err := DecodeStateItem(wire)
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if got.Kind != want.Kind || *got.ChannelID != *want.ChannelID || string(got.Bytes) != string(want.Bytes) {
		t.Fatalf("mismatch: got %+v want %+v", got, want)
	}
}

func TestStateItemRoundTrip_PendingRecovery(t *testing.T) {
	sid := uint64(0xA0)
	ver := uint32(4)
	started := uint64(1_700_000_000)
	want := StateItem{
		Kind:          StateKindPendingRecovery,
		SecretID:      &sid,
		Version:       &ver,
		StartedAt:     &started,
		Shares:        [][]byte{{1, 2}, {3, 4, 5}},
		ShareChannels: []uint64{math.MaxUint64, 7},
		Pending:       []uint64{6, math.MaxUint64 - 1},
	}
	wire, err := EncodeStateItem(want)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	if !strings.Contains(string(wire), `"share_channels":["18446744073709551615","7"]`) {
		t.Fatalf("share_channels must travel as decimal strings, got %s", wire)
	}
	if !strings.Contains(string(wire), `"pending":["6","18446744073709551614"]`) ||
		!strings.Contains(string(wire), `"started_at":"1700000000"`) {
		t.Fatalf("pending and started_at must travel as decimal strings, got %s", wire)
	}
	got, err := DecodeStateItem(wire)
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if got.Kind != want.Kind || *got.Version != *want.Version || len(got.Shares) != 2 ||
		len(got.ShareChannels) != 2 || got.ShareChannels[0] != math.MaxUint64 || got.ShareChannels[1] != 7 ||
		len(got.Pending) != 2 || got.Pending[0] != 6 || got.Pending[1] != math.MaxUint64-1 ||
		got.StartedAt == nil || *got.StartedAt != started {
		t.Fatalf("mismatch: got %+v want %+v", got, want)
	}
}

// A recovery the library has heard back from every helper carries an empty
// pending set, which must stay present rather than collapse to absent.
func TestEncodeStateItem_PendingRecoveryEmptyPendingStillPresent(t *testing.T) {
	sid := uint64(0xA0)
	ver := uint32(1)
	got, err := EncodeStateItem(StateItem{Kind: StateKindPendingRecovery, SecretID: &sid, Version: &ver, Shares: [][]byte{}, Pending: []uint64{}})
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	if !strings.Contains(string(got), `"pending":[]`) {
		t.Fatalf("expected an empty pending set to stay present, got %s", got)
	}
}

// A row written before a recovery tracked who was asked carries neither
// pending nor started_at; both stay absent so the library reads the row as
// none pending, sent at 0.
func TestStateItemRoundTrip_PendingRecoveryWithoutPending(t *testing.T) {
	got, err := DecodeStateItem([]byte(`{"kind":1,"secret_id":"11","version":3,"shares":[],"share_channels":[]}`))
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if got.Pending != nil || got.StartedAt != nil {
		t.Fatalf("absent pending/started_at must stay absent, got %+v", got)
	}
	wire, err := EncodeStateItem(got)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	if strings.Contains(string(wire), "pending") || strings.Contains(string(wire), "started_at") {
		t.Fatalf("absent pending/started_at must not be invented, got %s", wire)
	}
}

// A row written before share_channels existed must reach the library
// without one, so it is read as no shares collected rather than misattributed.
func TestStateItemRoundTrip_PendingRecoveryWithoutShareChannels(t *testing.T) {
	got, err := DecodeStateItem([]byte(`{"kind":1,"secret_id":"160","version":4,"shares":[[1,2]]}`))
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if got.ShareChannels != nil {
		t.Fatalf("absent share_channels must stay absent, got %v", got.ShareChannels)
	}
	wire, err := EncodeStateItem(got)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	if strings.Contains(string(wire), "share_channels") {
		t.Fatalf("absent share_channels must not be invented, got %s", wire)
	}
}

// PendingRecovery with zero shares must still emit "shares":[] on the wire
// (Rust always wraps Some(...) for this variant, even over an empty vec —
// it is not the same as the field being entirely absent).
func TestEncodeStateItem_PendingRecoveryEmptySharesStillPresent(t *testing.T) {
	sid := uint64(0xA0)
	ver := uint32(1)
	got, err := EncodeStateItem(StateItem{Kind: StateKindPendingRecovery, SecretID: &sid, Version: &ver, Shares: [][]byte{}})
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(got, &raw); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	sharesRaw, ok := raw["shares"]
	if !ok {
		t.Fatalf("expected \"shares\" key to be present even when empty, got: %s", got)
	}
	if string(sharesRaw) != "[]" {
		t.Fatalf("expected shares:[], got %s", sharesRaw)
	}
}

func TestStateItemRoundTrip_PendingUnpair(t *testing.T) {
	cid := uint64(20)
	sa := uint64(1700000000)
	want := StateItem{Kind: StateKindPendingUnpair, ChannelID: &cid, StartedAt: &sa}
	wire, err := EncodeStateItem(want)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	got, err := DecodeStateItem(wire)
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if got.Kind != want.Kind || *got.ChannelID != *want.ChannelID || *got.StartedAt != *want.StartedAt {
		t.Fatalf("mismatch: got %+v want %+v", got, want)
	}
}

func TestStateItemRoundTrip_SharingRound(t *testing.T) {
	ver := uint32(2)
	sa := uint64(1234)
	want := StateItem{
		Kind:      StateKindSharingRound,
		Version:   &ver,
		StartedAt: &sa,
		Pending:   []uint64{1, 2},
		Confirmed: []uint64{3},
		Failed:    []uint64{},
	}
	wire, err := EncodeStateItem(want)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	got, err := DecodeStateItem(wire)
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if got.Kind != want.Kind || *got.Version != *want.Version || *got.StartedAt != *want.StartedAt {
		t.Fatalf("mismatch: got %+v want %+v", got, want)
	}
	if len(got.Pending) != 2 || len(got.Confirmed) != 1 || len(got.Failed) != 0 {
		t.Fatalf("set mismatch: got %+v", got)
	}
}

func TestStateItemRoundTrip_SharingRoundKeepVersion(t *testing.T) {
	ver := uint32(4)
	sa := uint64(100)
	keep := uint32(2)
	wire, err := EncodeStateItem(StateItem{
		Kind:        StateKindSharingRound,
		Version:     &ver,
		StartedAt:   &sa,
		KeepVersion: &keep,
	})
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	if !strings.Contains(string(wire), `"keep_version":2`) {
		t.Fatalf("keep_version must be written as a plain number, got %s", wire)
	}
	got, err := DecodeStateItem(wire)
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if got.KeepVersion == nil || *got.KeepVersion != 2 {
		t.Fatalf("KeepVersion = %v", got.KeepVersion)
	}
}

// A row with no keep_version (a round that sent no share) decodes with
// KeepVersion absent, and stays absent when written back.
func TestDecodeStateItem_SharingRoundWithoutKeepVersion(t *testing.T) {
	item, err := DecodeStateItem([]byte(`{"kind":3,"version":5,"started_at":"1","pending":[],"confirmed":[],"failed":[]}`))
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if item.KeepVersion != nil {
		t.Fatalf("absent keep_version must stay absent, got %v", *item.KeepVersion)
	}
	wire, err := EncodeStateItem(item)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	if strings.Contains(string(wire), "keep_version") {
		t.Fatalf("absent keep_version must not be written, got %s", wire)
	}
}

// A closed sharing round's outcome round-trips as a JSON boolean, both
// ways; an open round carries none and writes none back, so it stays open.
func TestStateItemRoundTrip_SharingRoundThresholdMet(t *testing.T) {
	ver := uint32(2)
	sa := uint64(100)
	for _, met := range []bool{true, false} {
		wire, err := EncodeStateItem(StateItem{
			Kind:         StateKindSharingRound,
			Version:      &ver,
			StartedAt:    &sa,
			ThresholdMet: &met,
		})
		if err != nil {
			t.Fatalf("EncodeStateItem: %v", err)
		}
		if want := fmt.Sprintf(`"threshold_met":%t`, met); !strings.Contains(string(wire), want) {
			t.Fatalf("threshold_met must be written as a boolean, want %s in %s", want, wire)
		}
		got, err := DecodeStateItem(wire)
		if err != nil {
			t.Fatalf("DecodeStateItem: %v", err)
		}
		if got.ThresholdMet == nil || *got.ThresholdMet != met {
			t.Fatalf("ThresholdMet = %v, want %t", got.ThresholdMet, met)
		}
		again, err := EncodeStateItem(got)
		if err != nil {
			t.Fatalf("EncodeStateItem: %v", err)
		}
		if string(again) != string(wire) {
			t.Fatalf("load then save changed the row: %s -> %s", wire, again)
		}
	}

	open, err := DecodeStateItem([]byte(`{"kind":3,"version":5,"started_at":"1","pending":[],"confirmed":[],"failed":[]}`))
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if open.ThresholdMet != nil {
		t.Fatalf("an open round must decode with no outcome, got %v", *open.ThresholdMet)
	}
	wire, err := EncodeStateItem(open)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	if strings.Contains(string(wire), "threshold_met") {
		t.Fatalf("an open round must not write threshold_met, got %s", wire)
	}
}

// A pending unpair marked to drop its channel whatever the Helper answers
// round-trips the mark; an unmarked row (or one written before the field
// existed) carries none and writes none back.
func TestStateItemRoundTrip_PendingUnpairDropOnRejection(t *testing.T) {
	cid := uint64(9)
	sa := uint64(100)
	drop := true
	wire, err := EncodeStateItem(StateItem{
		Kind:            StateKindPendingUnpair,
		ChannelID:       &cid,
		StartedAt:       &sa,
		DropOnRejection: &drop,
	})
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	if !strings.Contains(string(wire), `"drop_on_rejection":true`) {
		t.Fatalf("drop_on_rejection must be written, got %s", wire)
	}
	got, err := DecodeStateItem(wire)
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if got.DropOnRejection == nil || !*got.DropOnRejection {
		t.Fatalf("DropOnRejection = %v", got.DropOnRejection)
	}

	older, err := DecodeStateItem([]byte(`{"kind":2,"channel_id":"9","started_at":"100"}`))
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if older.DropOnRejection != nil {
		t.Fatalf("absent drop_on_rejection must stay absent, got %v", *older.DropOnRejection)
	}
	wire, err = EncodeStateItem(older)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	if strings.Contains(string(wire), "drop_on_rejection") {
		t.Fatalf("absent drop_on_rejection must not be written, got %s", wire)
	}
}

func TestDecodeStateItem_KnownGoodRustSample_SharingRound(t *testing.T) {
	sample := `{"kind":3,"version":5,"started_at":"1700000000","pending":["1","2"],"confirmed":[],"failed":["3"]}`
	item, err := DecodeStateItem([]byte(sample))
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if item.Kind != StateKindSharingRound || *item.Version != 5 || *item.StartedAt != 1700000000 {
		t.Fatalf("got %+v", item)
	}
	if len(item.Pending) != 2 || item.Pending[0] != 1 || item.Pending[1] != 2 {
		t.Fatalf("Pending = %v", item.Pending)
	}
	if len(item.Confirmed) != 0 {
		t.Fatalf("Confirmed = %v", item.Confirmed)
	}
	if len(item.Failed) != 1 || item.Failed[0] != 3 {
		t.Fatalf("Failed = %v", item.Failed)
	}
}

// An absent set decodes as nil and a present one, even empty, as non-nil;
// which sets a kind requires is checked by the library
// (StateItemRecord::into_item).
func TestDecodeStateItem_SetsPresenceIsCarried(t *testing.T) {
	item, err := DecodeStateItem([]byte(`{"kind":3,"version":1,"started_at":"1","pending":[]}`))
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if item.Pending == nil || len(item.Pending) != 0 {
		t.Fatalf("present empty set must decode as non-nil empty, got %#v", item.Pending)
	}
	if item.Confirmed != nil || item.Failed != nil {
		t.Fatalf("absent sets must decode as nil, got %#v / %#v", item.Confirmed, item.Failed)
	}
}

func TestStateItemRoundTrip_PendingReplicaDiscovery(t *testing.T) {
	lv, sa := uint32(5), uint64(100)
	item := StateItem{
		Kind:            StateKindPendingReplicaDiscovery,
		LocalVersion:    &lv,
		StartedAt:       &sa,
		PendingReplicas: []uint64{21},
		Reported:        map[uint64]uint32{22: 6},
	}
	raw, err := EncodeStateItem(item)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	back, err := DecodeStateItem(raw)
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if back.Kind != StateKindPendingReplicaDiscovery || back.LocalVersion == nil || *back.LocalVersion != 5 ||
		back.StartedAt == nil || *back.StartedAt != 100 ||
		len(back.PendingReplicas) != 1 || back.PendingReplicas[0] != 21 || back.Reported[22] != 6 {
		t.Fatalf("round-trip lost data: %+v", back)
	}
}

func TestPendingReplicaDiscoveryItemCarriesNoVersion(t *testing.T) {
	lv, sa := uint32(5), uint64(100)
	raw, err := EncodeStateItem(StateItem{Kind: StateKindPendingReplicaDiscovery, LocalVersion: &lv, StartedAt: &sa})
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if _, ok := fields["version"]; ok {
		t.Fatalf("catch-up item must not carry the key field `version`: %s", raw)
	}
	key := StateItem{Kind: StateKindPendingReplicaDiscovery}.Key()
	if key.Kind != StateKindPendingReplicaDiscovery {
		t.Fatalf("Key() = %+v, want PendingReplicaDiscovery", key)
	}
	if _, err := EncodeStateKey(key); err != nil {
		t.Fatalf("EncodeStateKey: %v", err)
	}
}

func TestDecodeStateItem_KnownGoodRustSample_PendingReplicaDiscovery(t *testing.T) {
	sample := `{"kind":4,"started_at":"100","local_version":5,"pending_replicas":["21"],"reported":[{"replica_id":"22","version":6}]}`
	item, err := DecodeStateItem([]byte(sample))
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if *item.LocalVersion != 5 || item.Reported[22] != 6 {
		t.Fatalf("got %+v", item)
	}
	// A row written before local_version existed carries `version`. The
	// codec carries it as given; the library reads it in place of
	// local_version (StateItemRecord::into_item).
	legacy := `{"kind":4,"version":5,"started_at":"100","pending_replicas":[],"reported":[]}`
	item, err = DecodeStateItem([]byte(legacy))
	if err != nil || item.Version == nil || *item.Version != 5 || item.LocalVersion != nil {
		t.Fatalf("legacy row must decode verbatim: %+v, %v", item, err)
	}
	raw, err := EncodeStateItem(item)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if string(fields["version"]) != "5" {
		t.Fatalf("legacy row must reach the library with its version: %s", raw)
	}
}

func TestStateItemKey(t *testing.T) {
	cid := uint64(5)
	item := StateItem{Kind: StateKindPendingVerification, ChannelID: &cid}
	key := item.Key()
	if key.Kind != StateKindPendingVerification || key.ChannelID == nil || *key.ChannelID != 5 {
		t.Fatalf("Key() = %+v", key)
	}
}

// --- UserSecrets: wire shape is UserSecretsRecord { version, secrets:
// [UserSecretRecord], description: Option<String> }.

func TestUserSecretsRoundTrip(t *testing.T) {
	desc := "v1"
	want := UserSecrets{
		Version: 1,
		Secrets: []UserSecret{
			{ID: []byte{1}, Name: "a", Data: []byte{9, 9}},
			{ID: []byte{2}, Name: "b", Data: []byte{}},
		},
		Description: &desc,
	}
	wire, err := EncodeUserSecrets(want)
	if err != nil {
		t.Fatalf("EncodeUserSecrets: %v", err)
	}
	got, err := DecodeUserSecrets(wire)
	if err != nil {
		t.Fatalf("DecodeUserSecrets: %v", err)
	}
	if got.Version != want.Version || len(got.Secrets) != 2 || *got.Description != desc {
		t.Fatalf("mismatch: got %+v", got)
	}
	if got.Secrets[0].Name != "a" || string(got.Secrets[0].Data) != string([]byte{9, 9}) {
		t.Fatalf("Secrets[0] = %+v", got.Secrets[0])
	}
}

func TestEncodeUserSecrets_NoDescriptionOmitsField(t *testing.T) {
	got, err := EncodeUserSecrets(UserSecrets{Version: 1, Secrets: nil})
	if err != nil {
		t.Fatalf("EncodeUserSecrets: %v", err)
	}
	want := `{"version":1,"secrets":[]}`
	if string(got) != want {
		t.Fatalf("mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestUserSecrets_AuthorReplicaIDRoundTrip(t *testing.T) {
	author := uint64(18446744073709551615)
	wire, err := EncodeUserSecrets(UserSecrets{Version: 3, AuthorReplicaID: &author})
	if err != nil {
		t.Fatalf("EncodeUserSecrets: %v", err)
	}
	want := `{"version":3,"secrets":[],"author_replica_id":"18446744073709551615"}`
	if string(wire) != want {
		t.Fatalf("mismatch:\n got: %s\nwant: %s", wire, want)
	}
	got, err := DecodeUserSecrets([]byte(want))
	if err != nil {
		t.Fatalf("DecodeUserSecrets: %v", err)
	}
	if got.AuthorReplicaID == nil || *got.AuthorReplicaID != author {
		t.Fatalf("AuthorReplicaID: got %v", got.AuthorReplicaID)
	}
	again, err := EncodeUserSecrets(got)
	if err != nil || string(again) != want {
		t.Fatalf("re-encode: got %s err=%v", again, err)
	}
}

func TestUserSecrets_NoAuthorReplicaIDRoundTrip(t *testing.T) {
	got, err := DecodeUserSecrets([]byte(`{"version":3,"secrets":[]}`))
	if err != nil {
		t.Fatalf("DecodeUserSecrets: %v", err)
	}
	if got.AuthorReplicaID != nil {
		t.Fatalf("AuthorReplicaID: got %v, want nil", *got.AuthorReplicaID)
	}
	wire, err := EncodeUserSecrets(got)
	if err != nil {
		t.Fatalf("EncodeUserSecrets: %v", err)
	}
	if string(wire) != `{"version":3,"secrets":[]}` {
		t.Fatalf("author key must be omitted: %s", wire)
	}
}

func TestDecodeUserSecrets_RejectsNonDecimalAuthor(t *testing.T) {
	if _, err := DecodeUserSecrets([]byte(`{"version":1,"secrets":[],"author_replica_id":"x"}`)); err == nil {
		t.Fatal("expected an error for a non-decimal author_replica_id")
	}
}

// --- uint array helpers used for channel-id / version lists that cross
// the FFI as plain JSON number arrays (Vec<u64>/Vec<u32>, never
// stringified).

func TestUint64ArrayRoundTrip(t *testing.T) {
	want := []uint64{1, 2, 18446744073709551615}
	wire, err := EncodeUint64Array(want)
	if err != nil {
		t.Fatalf("EncodeUint64Array: %v", err)
	}
	if string(wire) != `[1,2,18446744073709551615]` {
		t.Fatalf("unexpected wire shape (must be a plain number array, not strings): %s", wire)
	}
	got, err := DecodeUint64Array(wire)
	if err != nil {
		t.Fatalf("DecodeUint64Array: %v", err)
	}
	if len(got) != 3 || got[2] != 18446744073709551615 {
		t.Fatalf("got %v", got)
	}
}

func TestUint32ArrayRoundTrip(t *testing.T) {
	want := []uint32{7, 8}
	wire, err := EncodeUint32Array(want)
	if err != nil {
		t.Fatalf("EncodeUint32Array: %v", err)
	}
	got, err := DecodeUint32Array(wire)
	if err != nil {
		t.Fatalf("DecodeUint32Array: %v", err)
	}
	if len(got) != 2 || got[0] != 7 || got[1] != 8 {
		t.Fatalf("got %v", got)
	}
}

// --- JSONByteArray: the core reason a naive struct-tag []byte field would
// be wrong here — Go's encoding/json base64-encodes []byte by default,
// but serde_json's default Vec<u8> representation is a number array.

func TestJsonByteArray_MarshalsAsNumberArrayNotBase64(t *testing.T) {
	b := JSONByteArray{0, 1, 255}
	out, err := json.Marshal(b)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if string(out) != "[0,1,255]" {
		t.Fatalf("expected number array, got %s (base64 would be wrong here)", out)
	}
}

func TestJsonByteArray_UnmarshalRejectsOutOfRange(t *testing.T) {
	var b JSONByteArray
	if err := json.Unmarshal([]byte("[1,2,300]"), &b); err == nil {
		t.Fatal("expected error for byte value out of range")
	}
}

// --- PendingRecovery carries the secret being recovered --------------
//
// The recovering device runs an ephemeral instance, so the secret named
// in a PendingRecovery row is not the secret_id partitioning the store.
// Both the key and the item must carry it, or the Rust side rejects the
// row and every recovered share is dropped.

func TestStateKeyRoundTrip_PendingRecoveryCarriesSecretID(t *testing.T) {
	sid := uint64(0xA0)
	ver := uint32(3)
	wire, err := EncodeStateKey(StateKey{Kind: StateKindPendingRecovery, SecretID: &sid, Version: &ver})
	if err != nil {
		t.Fatalf("EncodeStateKey: %v", err)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(wire, &raw); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if string(raw["secret_id"]) != `"160"` {
		t.Fatalf("secret_id must be a stringified u64, got: %s", wire)
	}

	got, err := DecodeStateKey(wire)
	if err != nil {
		t.Fatalf("DecodeStateKey: %v", err)
	}
	if got.SecretID == nil || *got.SecretID != sid {
		t.Fatalf("SecretID mismatch: got %+v want %d", got.SecretID, sid)
	}
}

// --- SharingRound keys carry the round's version: several rounds can be in
// flight for one secret, and an unversioned key would let one round's row
// replace another's.

func TestStateItemKey_SharingRoundCarriesVersion(t *testing.T) {
	v1, v2 := uint32(1), uint32(2)
	k1 := StateItem{Kind: StateKindSharingRound, Version: &v1}.Key()
	k2 := StateItem{Kind: StateKindSharingRound, Version: &v2}.Key()
	if k1.Kind != StateKindSharingRound || k1.Version == nil || *k1.Version != v1 {
		t.Fatalf("key for version %d: got %+v", v1, k1)
	}
	if k2.Version == nil || *k2.Version == *k1.Version {
		t.Fatalf("keys for versions %d and %d must differ: %+v vs %+v", v1, v2, k1, k2)
	}
}

func TestStateKeyRoundTrip_SharingRoundCarriesVersion(t *testing.T) {
	ver := uint32(7)
	wire, err := EncodeStateKey(StateKey{Kind: StateKindSharingRound, Version: &ver})
	if err != nil {
		t.Fatalf("EncodeStateKey: %v", err)
	}
	if want := `{"kind":3,"version":7}`; string(wire) != want {
		t.Fatalf("mismatch:\n got: %s\nwant: %s", wire, want)
	}
	got, err := DecodeStateKey(wire)
	if err != nil {
		t.Fatalf("DecodeStateKey: %v", err)
	}
	if got.Kind != StateKindSharingRound || got.Version == nil || *got.Version != ver {
		t.Fatalf("got %+v, want SharingRound version %d", got, ver)
	}
}

// The exact shape Rust's StateKeyRecord serializes for
// StateKey::SharingRound { version: 9 }.
func TestDecodeStateKey_SharingRoundRustSample(t *testing.T) {
	k, err := DecodeStateKey([]byte(`{"kind":3,"version":9}`))
	if err != nil {
		t.Fatalf("DecodeStateKey: %v", err)
	}
	if k.Kind != StateKindSharingRound || k.Version == nil || *k.Version != 9 {
		t.Fatalf("got %+v, want SharingRound version 9", k)
	}
}

// Which fields a key kind requires is the library's decision; the codec
// marshals the fields set and nothing else.
func TestEncodeStateKey_MarshalsOnlyTheFieldsSet(t *testing.T) {
	raw, err := EncodeStateKey(StateKey{Kind: StateKindSharingRound})
	if err != nil {
		t.Fatalf("EncodeStateKey: %v", err)
	}
	if string(raw) != `{"kind":3}` {
		t.Fatalf("got %s, want {\"kind\":3}", raw)
	}
}

func TestStateItemRoundTrip_PendingRecoveryCarriesSecretID(t *testing.T) {
	sid := uint64(0xA0)
	ver := uint32(4)
	want := StateItem{
		Kind:     StateKindPendingRecovery,
		SecretID: &sid,
		Version:  &ver,
		Shares:   [][]byte{{1, 2}},
	}
	wire, err := EncodeStateItem(want)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	got, err := DecodeStateItem(wire)
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if got.SecretID == nil || *got.SecretID != sid {
		t.Fatalf("SecretID mismatch: got %+v want %d", got.SecretID, sid)
	}
}

func TestStateItemKey_PendingRecoveryPropagatesSecretID(t *testing.T) {
	sid := uint64(0xA0)
	ver := uint32(4)
	key := StateItem{Kind: StateKindPendingRecovery, SecretID: &sid, Version: &ver}.Key()
	if key.SecretID == nil || *key.SecretID != sid {
		t.Fatalf("Key() dropped SecretID: %+v", key)
	}
	if key.Version == nil || *key.Version != ver {
		t.Fatalf("Key() dropped Version: %+v", key)
	}
}

func TestDecodeStateItem_PendingRecoveryWithoutSecretIDDecodesVerbatim(t *testing.T) {
	item, err := DecodeStateItem([]byte(`{"kind":1,"version":4,"shares":[]}`))
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if item.SecretID != nil || item.Version == nil || *item.Version != 4 || item.Shares == nil {
		t.Fatalf("got %+v", item)
	}
}

// The owner's recorded threshold crosses the share record like subshares:
// omitted when nil, and absent or null reads as nil.
func TestShareThreshold_MatchesRustJSONShape(t *testing.T) {
	one, three := uint32(1), uint32(3)
	got, err := EncodeShare(Share{SecretID: 7, Version: 2, Bytes: []byte{1, 2}, Subshares: &one, Threshold: &three})
	if err != nil {
		t.Fatalf("EncodeShare: %v", err)
	}
	want := `{"secret_id":"7","version":2,"bytes":[1,2],"subshares":1,"threshold":3}`
	if string(got) != want {
		t.Fatalf("EncodeShare mismatch:\n got: %s\nwant: %s", got, want)
	}
	list, err := EncodeShareList([]Share{{SecretID: 7, Version: 2, Bytes: []byte{1, 2}, Subshares: &one, Threshold: &three}})
	if err != nil {
		t.Fatalf("EncodeShareList: %v", err)
	}
	if string(list) != "["+want+"]" {
		t.Fatalf("EncodeShareList mismatch: %s", list)
	}
	for sample, want := range map[string]*uint32{
		`{"secret_id":"7","version":2,"bytes":[1]}`:                  nil,
		`{"secret_id":"7","version":2,"bytes":[1],"threshold":null}`: nil,
		`{"secret_id":"7","version":2,"bytes":[1],"threshold":3}`:    &three,
	} {
		s, err := DecodeShare([]byte(sample))
		if err != nil {
			t.Fatalf("DecodeShare(%s): %v", sample, err)
		}
		list, err := DecodeShareList([]byte("[" + sample + "]"))
		if err != nil {
			t.Fatalf("DecodeShareList(%s): %v", sample, err)
		}
		for _, got := range []*uint32{s.Threshold, list[0].Threshold} {
			if (got == nil) != (want == nil) || (got != nil && *got != *want) {
				t.Fatalf("%s: got %v want %v", sample, got, want)
			}
		}
	}
}

// The snapshot's threshold is written when set, omitted when nil, and an
// absent or null value reads as nil.
func TestUserSecretsThreshold_RoundTrip(t *testing.T) {
	three := uint32(3)
	wire, err := EncodeUserSecrets(UserSecrets{Version: 2, Secrets: []UserSecret{}, Threshold: &three})
	if err != nil {
		t.Fatalf("EncodeUserSecrets: %v", err)
	}
	if string(wire) != `{"version":2,"secrets":[],"threshold":3}` {
		t.Fatalf("EncodeUserSecrets = %s", wire)
	}
	got, err := DecodeUserSecrets(wire)
	if err != nil {
		t.Fatalf("DecodeUserSecrets: %v", err)
	}
	if got.Threshold == nil || *got.Threshold != 3 {
		t.Fatalf("Threshold = %v", got.Threshold)
	}
	wire, err = EncodeUserSecrets(UserSecrets{Version: 2, Secrets: []UserSecret{}})
	if err != nil {
		t.Fatalf("EncodeUserSecrets: %v", err)
	}
	if strings.Contains(string(wire), "threshold") {
		t.Fatalf("a nil threshold must not be written, got %s", wire)
	}
	for _, sample := range []string{`{"version":2,"secrets":[]}`, `{"version":2,"secrets":[],"threshold":null}`} {
		got, err := DecodeUserSecrets([]byte(sample))
		if err != nil {
			t.Fatalf("DecodeUserSecrets(%s): %v", sample, err)
		}
		if got.Threshold != nil {
			t.Fatalf("%s: Threshold = %v", sample, *got.Threshold)
		}
	}
}

// A sharing round carries the threshold it split at; a row without one keeps
// it absent so the library judges the round against the builder's.
func TestStateItemRoundTrip_SharingRoundThreshold(t *testing.T) {
	ver, sa, three := uint32(4), uint64(100), uint32(3)
	wire, err := EncodeStateItem(StateItem{
		Kind:      StateKindSharingRound,
		Version:   &ver,
		StartedAt: &sa,
		Threshold: &three,
	})
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	if !strings.Contains(string(wire), `"threshold":3`) {
		t.Fatalf("threshold not written: %s", wire)
	}
	got, err := DecodeStateItem(wire)
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if got.Threshold == nil || *got.Threshold != 3 {
		t.Fatalf("Threshold = %v", got.Threshold)
	}
	item, err := DecodeStateItem([]byte(`{"kind":3,"version":5,"started_at":"1","pending":[],"confirmed":[],"failed":[]}`))
	if err != nil {
		t.Fatalf("DecodeStateItem: %v", err)
	}
	if item.Threshold != nil {
		t.Fatalf("absent threshold must stay absent, got %v", *item.Threshold)
	}
	wire, err = EncodeStateItem(item)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	if strings.Contains(string(wire), "threshold") {
		t.Fatalf("absent threshold must not be written, got %s", wire)
	}
}

// A member row carries handover_channel only while it is set, matching the
// core, which skips the field when it is None.
func TestChannelRecordRoundTrip_HandoverChannel(t *testing.T) {
	handover := uint64(7)
	m := ReplicaMember{
		ChannelID:       9,
		ReplicaID:       3,
		Transports:      []TransportEndpoint{{URI: "https://member.example", Protocol: 0}},
		Role:            ReplicaRoleSource,
		Status:          ChannelStatusPaired,
		HandoverChannel: &handover,
	}
	got, err := EncodeChannelRecord(ChannelRecord{Replica: &m})
	if err != nil {
		t.Fatalf("EncodeChannelRecord: %v", err)
	}
	want := `{"Replica":{"schema_version":4,"channel_id":9,"replica_id":3,"transports":[{"uri":"https://member.example","protocol":0}],` +
		`"communication_info":{},"role":"Source","status":"Paired","created_at":0,"handover_channel":7}}`
	if string(got) != want {
		t.Fatalf("EncodeChannelRecord mismatch:\n got: %s\nwant: %s", got, want)
	}
	record, err := DecodeChannelRecord(got)
	if err != nil {
		t.Fatalf("DecodeChannelRecord: %v", err)
	}
	if record.Replica.HandoverChannel == nil || *record.Replica.HandoverChannel != 7 {
		t.Fatalf("HandoverChannel = %v, want 7", record.Replica.HandoverChannel)
	}

	m.HandoverChannel = nil
	got, err = EncodeChannelRecord(ChannelRecord{Replica: &m})
	if err != nil {
		t.Fatalf("EncodeChannelRecord: %v", err)
	}
	if strings.Contains(string(got), "handover_channel") {
		t.Fatalf("an unset handover channel is written: %s", got)
	}
}

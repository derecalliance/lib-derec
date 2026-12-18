// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package native

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

// --- Mock store implementations -----------------------------------------
//
// Each mock satisfies the corresponding unexported *Store interface
// structurally (channelStore, secretStore, shareStore, userSecretStore,
// stateStore, transportSender) via configurable function fields, so every
// test can drive a specific dispatch path — including a deliberate panic —
// without a real backend.

type mockChannelStore struct {
	loadFn         func(secretID, channelID, replicaID uint64) (ChannelRecord, bool, error)
	saveFn         func(secretID uint64, record ChannelRecord) error
	saveManyFn     func(secretID uint64, records []ChannelRecord) error
	removeFn       func(secretID, channelID, replicaID uint64) (bool, error)
	removeManyFn   func(secretID uint64, queries []ChannelQuery) error
	listHelpersFn  func(secretID uint64) ([]HelperChannel, error)
	listReplicasFn func(secretID uint64) ([]ReplicaMember, error)
	linkFn         func(secretID, a, b uint64) error
	linkedFn       func(secretID, channelID uint64) ([]uint64, error)
}

func (m *mockChannelStore) Load(secretID, channelID, replicaID uint64) (ChannelRecord, bool, error) {
	return m.loadFn(secretID, channelID, replicaID)
}
func (m *mockChannelStore) Save(secretID uint64, record ChannelRecord) error {
	return m.saveFn(secretID, record)
}
func (m *mockChannelStore) SaveMany(secretID uint64, records []ChannelRecord) error {
	return m.saveManyFn(secretID, records)
}
func (m *mockChannelStore) Remove(secretID, channelID, replicaID uint64) (bool, error) {
	return m.removeFn(secretID, channelID, replicaID)
}
func (m *mockChannelStore) RemoveMany(secretID uint64, queries []ChannelQuery) error {
	return m.removeManyFn(secretID, queries)
}
func (m *mockChannelStore) ListHelpers(secretID uint64, _ HelperFilter) ([]HelperChannel, error) {
	return m.listHelpersFn(secretID)
}
func (m *mockChannelStore) ListReplicas(secretID uint64, _ ReplicaFilter) ([]ReplicaMember, error) {
	return m.listReplicasFn(secretID)
}
func (m *mockChannelStore) LinkChannel(secretID, a, b uint64) error {
	return m.linkFn(secretID, a, b)
}
func (m *mockChannelStore) LinkedChannels(secretID, channelID uint64) ([]uint64, error) {
	return m.linkedFn(secretID, channelID)
}

var _ channelStore = (*mockChannelStore)(nil)

type mockSecretStore struct {
	loadFn       func(secretID, channelID uint64, kind SecretKind) (SecretValue, bool, error)
	loadManyFn   func(secretID uint64, channelIDs []uint64, kind SecretKind) ([]*SecretValue, error)
	saveFn       func(secretID, channelID uint64, value SecretValue) error
	saveManyFn   func(secretID uint64, entries []SecretValueEntry) error
	removeFn     func(secretID, channelID uint64, kind SecretKind) error
	removeManyFn func(secretID uint64, entries []SecretEntry) error
}

func (m *mockSecretStore) Load(secretID, channelID uint64, kind SecretKind) (SecretValue, bool, error) {
	return m.loadFn(secretID, channelID, kind)
}
func (m *mockSecretStore) LoadMany(secretID uint64, channelIDs []uint64, kind SecretKind) ([]*SecretValue, error) {
	return m.loadManyFn(secretID, channelIDs, kind)
}
func (m *mockSecretStore) Save(secretID, channelID uint64, value SecretValue) error {
	return m.saveFn(secretID, channelID, value)
}
func (m *mockSecretStore) SaveMany(secretID uint64, entries []SecretValueEntry) error {
	return m.saveManyFn(secretID, entries)
}
func (m *mockSecretStore) Remove(secretID, channelID uint64, kind SecretKind) error {
	return m.removeFn(secretID, channelID, kind)
}
func (m *mockSecretStore) RemoveMany(secretID uint64, entries []SecretEntry) error {
	return m.removeManyFn(secretID, entries)
}

var _ secretStore = (*mockSecretStore)(nil)

type mockShareStore struct {
	loadFn               func(secretID, channelID uint64, versions []uint32) ([]Share, error)
	loadManyFn           func(secretID uint64, channelIDs []uint64, versions []uint32) ([]ShareEntry, error)
	loadAllFn            func(secretID uint64, channelIDs []uint64) ([]Share, error)
	latestVersionFn      func(secretID uint64) (uint32, bool, error)
	saveFn               func(secretID, channelID uint64, share Share) error
	saveManyFn           func(secretID uint64, entries []ShareEntry) error
	removeChannelFn      func(secretID, channelID uint64) error
	removeVersionsFn     func(secretID, channelID uint64, versions []uint32) error
	removeVersionsManyFn func(secretID uint64, entries []ShareVersionsEntry) error
	recordVerificationFn func(secretID, channelID uint64, version uint32) error
}

func (m *mockShareStore) Load(secretID, channelID uint64, versions []uint32) ([]Share, error) {
	return m.loadFn(secretID, channelID, versions)
}
func (m *mockShareStore) LoadMany(secretID uint64, channelIDs []uint64, versions []uint32) ([]ShareEntry, error) {
	return m.loadManyFn(secretID, channelIDs, versions)
}
func (m *mockShareStore) LoadAll(secretID uint64, channelIDs []uint64) ([]Share, error) {
	return m.loadAllFn(secretID, channelIDs)
}
func (m *mockShareStore) LatestVersion(secretID uint64) (uint32, bool, error) {
	return m.latestVersionFn(secretID)
}
func (m *mockShareStore) Save(secretID, channelID uint64, share Share) error {
	return m.saveFn(secretID, channelID, share)
}
func (m *mockShareStore) SaveMany(secretID uint64, entries []ShareEntry) error {
	return m.saveManyFn(secretID, entries)
}
func (m *mockShareStore) RemoveChannel(secretID, channelID uint64) error {
	return m.removeChannelFn(secretID, channelID)
}
func (m *mockShareStore) RemoveVersions(secretID, channelID uint64, versions []uint32) error {
	return m.removeVersionsFn(secretID, channelID, versions)
}
func (m *mockShareStore) RemoveVersionsMany(secretID uint64, entries []ShareVersionsEntry) error {
	return m.removeVersionsManyFn(secretID, entries)
}
func (m *mockShareStore) RecordVerification(secretID, channelID uint64, version uint32) error {
	return m.recordVerificationFn(secretID, channelID, version)
}

var _ shareStore = (*mockShareStore)(nil)

type mockUserSecretStore struct {
	loadLatestFn func(secretID uint64) (UserSecrets, bool, error)
	saveLatestFn func(secretID uint64, value UserSecrets) error
	removeFn     func(secretID uint64) error
}

func (m *mockUserSecretStore) LoadLatest(secretID uint64) (UserSecrets, bool, error) {
	return m.loadLatestFn(secretID)
}
func (m *mockUserSecretStore) SaveLatest(secretID uint64, value UserSecrets) error {
	return m.saveLatestFn(secretID, value)
}
func (m *mockUserSecretStore) Remove(secretID uint64) error {
	return m.removeFn(secretID)
}

var _ userSecretStore = (*mockUserSecretStore)(nil)

type mockStateStore struct {
	saveFn       func(secretID uint64, item StateItem) error
	saveManyFn   func(secretID uint64, items []StateItem) error
	loadFn       func(secretID uint64, key StateKey) (StateItem, bool, error)
	removeFn     func(secretID uint64, key StateKey) (bool, error)
	removeManyFn func(secretID uint64, keys []StateKey) error
	loadAllFn    func(secretID uint64, kind StateKind) ([]StateItem, error)
}

func (m *mockStateStore) Save(secretID uint64, item StateItem) error {
	return m.saveFn(secretID, item)
}
func (m *mockStateStore) SaveMany(secretID uint64, items []StateItem) error {
	return m.saveManyFn(secretID, items)
}
func (m *mockStateStore) Load(secretID uint64, key StateKey) (StateItem, bool, error) {
	return m.loadFn(secretID, key)
}
func (m *mockStateStore) Remove(secretID uint64, key StateKey) (bool, error) {
	return m.removeFn(secretID, key)
}
func (m *mockStateStore) RemoveMany(secretID uint64, keys []StateKey) error {
	return m.removeManyFn(secretID, keys)
}
func (m *mockStateStore) LoadAll(secretID uint64, kind StateKind) ([]StateItem, error) {
	return m.loadAllFn(secretID, kind)
}

var _ stateStore = (*mockStateStore)(nil)

type mockTransportSender struct {
	sendFn func(endpoints []Endpoint, message []byte) error
}

func (m *mockTransportSender) Send(endpoints []Endpoint, message []byte) error {
	return m.sendFn(endpoints, message)
}

var _ transportSender = (*mockTransportSender)(nil)

// --- ChannelStore dispatch ------------------------------------------------

func TestDispatchChannelLoad_Found(t *testing.T) {
	helper := HelperChannel{ChannelID: 7, Status: ChannelStatusPaired, PeerRole: SenderKindOwner, CommunicationInfo: map[string]string{}}
	s := &storeSet{channel: &mockChannelStore{
		loadFn: func(secretID, channelID, replicaID uint64) (ChannelRecord, bool, error) {
			if secretID != 100 || channelID != 7 || replicaID != 0 {
				t.Fatalf("unexpected args: %d %d %d", secretID, channelID, replicaID)
			}
			return ChannelRecord{Helper: &helper}, true, nil
		},
	}}
	status, out := dispatchChannelLoad(s, 100, 7, 0)
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	got, err := DecodeChannelRecord(out)
	if err != nil {
		t.Fatalf("DecodeChannelRecord: %v", err)
	}
	if got.Helper == nil || got.Helper.ChannelID != helper.ChannelID || got.Helper.PeerRole != helper.PeerRole {
		t.Fatalf("decoded = %+v, want %+v", got, helper)
	}
}

// A member row is addressed by its replica id, and the query must reach the
// store verbatim — a member and a helper channel can share a channel id.
func TestDispatchChannelLoad_ReplicaMember(t *testing.T) {
	member := ReplicaMember{ChannelID: 7, ReplicaID: 42, Role: ReplicaRoleDestination, Status: ChannelStatusPaired, CommunicationInfo: map[string]string{}}
	s := &storeSet{channel: &mockChannelStore{
		loadFn: func(secretID, channelID, replicaID uint64) (ChannelRecord, bool, error) {
			if channelID != 7 || replicaID != 42 {
				t.Fatalf("query must reach the store verbatim: %d %d", channelID, replicaID)
			}
			return ChannelRecord{Replica: &member}, true, nil
		},
	}}
	status, out := dispatchChannelLoad(s, 100, 7, 42)
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	got, err := DecodeChannelRecord(out)
	if err != nil {
		t.Fatalf("DecodeChannelRecord: %v", err)
	}
	if got.Replica == nil || got.Replica.ReplicaID != 42 || got.Replica.Role != ReplicaRoleDestination {
		t.Fatalf("decoded = %+v, want %+v", got, member)
	}
}

func TestDispatchChannelLoad_NotFound(t *testing.T) {
	s := &storeSet{channel: &mockChannelStore{
		loadFn: func(secretID, channelID, replicaID uint64) (ChannelRecord, bool, error) {
			return ChannelRecord{}, false, nil
		},
	}}
	status, out := dispatchChannelLoad(s, 1, 2, 0)
	if status != ffiStatusNotFound {
		t.Fatalf("status = %d, want ffiStatusNotFound", status)
	}
	if out != nil {
		t.Fatalf("expected nil out on not-found, got %v", out)
	}
}

func TestDispatchChannelLoad_BackendError(t *testing.T) {
	s := &storeSet{channel: &mockChannelStore{
		loadFn: func(secretID, channelID, replicaID uint64) (ChannelRecord, bool, error) {
			return ChannelRecord{}, false, errors.New("boom")
		},
	}}
	status, _ := dispatchChannelLoad(s, 1, 2, 0)
	if status != ffiStatusFailure {
		t.Fatalf("status = %d, want ffiStatusFailure", status)
	}
}

// TestDispatchChannelLoad_PanicRecovered is the REQUIRED panic-safety proof:
// a store implementation panicking during a callback dispatch must never
// propagate past this function — it must come back as ffiStatusFailure, not
// a crash.
func TestDispatchChannelLoad_PanicRecovered(t *testing.T) {
	s := &storeSet{channel: &mockChannelStore{
		loadFn: func(secretID, channelID, replicaID uint64) (ChannelRecord, bool, error) {
			panic("mock store blew up")
		},
	}}
	status, out := dispatchChannelLoad(s, 1, 2, 0)
	if status != ffiStatusFailure {
		t.Fatalf("status = %d, want ffiStatusFailure after recovered panic", status)
	}
	if out != nil {
		t.Fatalf("expected nil out after recovered panic, got %v", out)
	}
}

func TestDispatchChannelSave_RecordsValue(t *testing.T) {
	var saved ChannelRecord
	var savedSecretID uint64
	s := &storeSet{channel: &mockChannelStore{
		saveFn: func(secretID uint64, record ChannelRecord) error {
			savedSecretID = secretID
			saved = record
			return nil
		},
	}}
	ch := HelperChannel{ChannelID: 9, Status: ChannelStatusPending, PeerRole: SenderKindHelper, CommunicationInfo: map[string]string{}}
	payload, err := EncodeChannelRecord(ChannelRecord{Helper: &ch})
	if err != nil {
		t.Fatalf("EncodeChannelRecord: %v", err)
	}
	status := dispatchChannelSave(s, 55, 9, 0, payload)
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	if savedSecretID != 55 || saved.Helper == nil || saved.Helper.ChannelID != 9 || saved.Helper.PeerRole != SenderKindHelper {
		t.Fatalf("mock did not record expected save: secretID=%d record=%+v", savedSecretID, saved)
	}
}

func TestDispatchChannelSave_InvalidJSON(t *testing.T) {
	s := &storeSet{channel: &mockChannelStore{
		saveFn: func(secretID uint64, record ChannelRecord) error {
			t.Fatal("save should not be called for undecodable input")
			return nil
		},
	}}
	status := dispatchChannelSave(s, 1, 2, 0, []byte("not json"))
	if status != ffiStatusFailure {
		t.Fatalf("status = %d, want ffiStatusFailure", status)
	}
}

func TestDispatchChannelRemove_ExistedTransitions(t *testing.T) {
	existed := true
	s := &storeSet{channel: &mockChannelStore{
		removeFn: func(secretID, channelID, replicaID uint64) (bool, error) {
			return existed, nil
		},
	}}
	status, got := dispatchChannelRemove(s, 1, 2, 0)
	if status != ffiStatusOK || !got {
		t.Fatalf("first remove: status=%d existed=%v, want ok/true", status, got)
	}
	existed = false
	status, got = dispatchChannelRemove(s, 1, 2, 0)
	if status != ffiStatusOK || got {
		t.Fatalf("second remove: status=%d existed=%v, want ok/false", status, got)
	}
}

func TestDispatchChannelSaveMany_DecodesTriples(t *testing.T) {
	var got []ChannelRecord
	var gotSecretID uint64
	calls := 0
	s := &storeSet{channel: &mockChannelStore{
		saveManyFn: func(secretID uint64, records []ChannelRecord) error {
			calls++
			gotSecretID = secretID
			got = records
			return nil
		},
	}}
	helper := HelperChannel{ChannelID: 11, Status: ChannelStatusPaired, PeerRole: SenderKindHelper, CommunicationInfo: map[string]string{}}
	member := ReplicaMember{ReplicaID: 18446744073709551615, ChannelID: 7, Role: ReplicaRoleDestination, Status: ChannelStatusPending, CommunicationInfo: map[string]string{}}
	helperJSON, err := EncodeChannelRecord(ChannelRecord{Helper: &helper})
	if err != nil {
		t.Fatalf("EncodeChannelRecord(helper): %v", err)
	}
	memberJSON, err := EncodeChannelRecord(ChannelRecord{Replica: &member})
	if err != nil {
		t.Fatalf("EncodeChannelRecord(member): %v", err)
	}
	payload, err := json.Marshal([][3]string{
		{"11", "0", string(helperJSON)},
		{"7", "18446744073709551615", string(memberJSON)},
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if status := dispatchChannelSaveMany(s, 55, payload); status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	if gotSecretID != 55 || len(got) != 2 {
		t.Fatalf("secretID = %d records = %+v, want 55 and two records", gotSecretID, got)
	}
	if got[0].Helper == nil || got[0].Helper.ChannelID != 11 || got[0].Helper.Status != ChannelStatusPaired {
		t.Fatalf("records[0] = %+v, want helper channel 11", got[0])
	}
	if got[1].Replica == nil || got[1].Replica.ReplicaID != 18446744073709551615 || got[1].Replica.ChannelID != 7 {
		t.Fatalf("records[1] = %+v, want replica member on channel 7", got[1])
	}
	if status := dispatchChannelSaveMany(s, 1, nil); status != ffiStatusOK || len(got) != 0 {
		t.Fatalf("empty buffer: status = %d records = %v, want ok and none", status, got)
	}
	calls = 0
	badIDs := [][3]string{{"x", "0", string(helperJSON)}, {"11", "y", string(helperJSON)}, {"11", "-1", string(helperJSON)}}
	malformed := []string{`[["11","0","not json"]]`, `[["11","0"]]`, `[["11","0",{}]]`, `not json`}
	for _, triple := range badIDs {
		encoded, err := json.Marshal([][3]string{triple})
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		malformed = append(malformed, string(encoded))
	}
	for _, bad := range malformed {
		if status := dispatchChannelSaveMany(s, 1, []byte(bad)); status != ffiStatusFailure {
			t.Fatalf("%s: status = %d, want ffiStatusFailure", bad, status)
		}
	}
	if calls != 0 {
		t.Fatalf("malformed input reached the store %d times", calls)
	}
}

func TestDispatchSecretSaveMany_DecodesTriples(t *testing.T) {
	var got []SecretValueEntry
	calls := 0
	s := &storeSet{secret: &mockSecretStore{
		saveManyFn: func(secretID uint64, entries []SecretValueEntry) error {
			calls++
			got = entries
			return nil
		},
	}}
	keyJSON, err := EncodeSecretValue(SecretValue{Kind: SecretKindSharedKey, Bytes: []byte{1, 2, 3}})
	if err != nil {
		t.Fatalf("EncodeSecretValue(key): %v", err)
	}
	ringJSON, err := EncodeSecretValue(SecretValue{Kind: SecretKindKeyRing, Bytes: []byte{4, 5}})
	if err != nil {
		t.Fatalf("EncodeSecretValue(ring): %v", err)
	}
	payload, err := json.Marshal([][3]any{
		{"12", 0, string(keyJSON)},
		{"18446744073709551615", 3, string(ringJSON)},
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if status := dispatchSecretSaveMany(s, 1, payload); status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	if len(got) != 2 ||
		got[0].ChannelID != 12 || got[0].Value.Kind != SecretKindSharedKey || !bytes.Equal(got[0].Value.Bytes, []byte{1, 2, 3}) ||
		got[1].ChannelID != 18446744073709551615 || got[1].Value.Kind != SecretKindKeyRing || !bytes.Equal(got[1].Value.Bytes, []byte{4, 5}) {
		t.Fatalf("entries = %+v, want the two encoded values", got)
	}
	if status := dispatchSecretSaveMany(s, 1, nil); status != ffiStatusOK || len(got) != 0 {
		t.Fatalf("empty buffer: status = %d entries = %v, want ok and none", status, got)
	}
	calls = 0
	for _, bad := range []string{`[["x",0,"{}"]]`, `[[12,0,"{}"]]`, `[["12",0]]`, `[["12",0,"not json"]]`, `[["12",0,{}]]`} {
		if status := dispatchSecretSaveMany(s, 1, []byte(bad)); status != ffiStatusFailure {
			t.Fatalf("%s: status = %d, want ffiStatusFailure", bad, status)
		}
	}
	if calls != 0 {
		t.Fatalf("malformed input reached the store %d times", calls)
	}
}

func TestDispatchChannelRemoveMany_DecodesPairs(t *testing.T) {
	var got []ChannelQuery
	s := &storeSet{channel: &mockChannelStore{
		removeManyFn: func(secretID uint64, queries []ChannelQuery) error {
			got = queries
			return nil
		},
	}}
	status := dispatchChannelRemoveMany(s, 1, []byte(`[["12","0"],["7","18446744073709551615"]]`))
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	want := []ChannelQuery{{ChannelID: 12, ReplicaID: 0}, {ChannelID: 7, ReplicaID: 18446744073709551615}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("queries = %v, want %v", got, want)
	}
	if status := dispatchChannelRemoveMany(s, 1, []byte(`[["x","0"]]`)); status != ffiStatusFailure {
		t.Fatalf("malformed id: status = %d, want ffiStatusFailure", status)
	}
}

func TestDispatchSecretRemoveMany_DecodesPairs(t *testing.T) {
	var got []SecretEntry
	calls := 0
	s := &storeSet{secret: &mockSecretStore{
		removeManyFn: func(secretID uint64, entries []SecretEntry) error {
			calls++
			got = entries
			return nil
		},
	}}
	status := dispatchSecretRemoveMany(s, 1, []byte(`[["12",0],["18446744073709551615",2]]`))
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	want := []SecretEntry{
		{ChannelID: 12, Kind: SecretKindSharedKey},
		{ChannelID: 18446744073709551615, Kind: SecretKindPairingContact},
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("entries = %v, want %v", got, want)
	}
	if status := dispatchSecretRemoveMany(s, 1, nil); status != ffiStatusOK || len(got) != 0 {
		t.Fatalf("empty buffer: status = %d entries = %v, want ok and none", status, got)
	}
	calls = 0
	for _, bad := range []string{`[["x",0]]`, `[[12,0]]`, `[["12"]]`, `[["12","0"]]`} {
		if status := dispatchSecretRemoveMany(s, 1, []byte(bad)); status != ffiStatusFailure {
			t.Fatalf("%s: status = %d, want ffiStatusFailure", bad, status)
		}
	}
	if calls != 0 {
		t.Fatalf("malformed input reached the store %d times", calls)
	}
}

func TestDispatchStateSaveMany_DecodesItems(t *testing.T) {
	var got []StateItem
	calls := 0
	s := &storeSet{state: &mockStateStore{
		saveManyFn: func(secretID uint64, items []StateItem) error {
			calls++
			got = items
			return nil
		},
	}}
	cid, version := uint64(12), uint32(4)
	verification, err := EncodeStateItem(StateItem{Kind: StateKindPendingVerification, ChannelID: &cid, Bytes: []byte{1, 2}})
	if err != nil {
		t.Fatalf("EncodeStateItem(verification): %v", err)
	}
	round, err := EncodeStateItem(StateItem{Kind: StateKindSharingRound, Version: &version, Bytes: []byte{3}})
	if err != nil {
		t.Fatalf("EncodeStateItem(round): %v", err)
	}
	payload, err := json.Marshal([]json.RawMessage{verification, round})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if status := dispatchStateSaveMany(s, 1, payload); status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	if len(got) != 2 ||
		got[0].Kind != StateKindPendingVerification || got[0].ChannelID == nil || *got[0].ChannelID != 12 || !bytes.Equal(got[0].Bytes, []byte{1, 2}) ||
		got[1].Kind != StateKindSharingRound || got[1].Version == nil || *got[1].Version != 4 {
		t.Fatalf("items = %+v, want [PendingVerification ch 12, SharingRound v4]", got)
	}
	if status := dispatchStateSaveMany(s, 1, nil); status != ffiStatusOK || len(got) != 0 {
		t.Fatalf("empty buffer: status = %d items = %v, want ok and none", status, got)
	}

	failing := &storeSet{state: &mockStateStore{
		saveManyFn: func(secretID uint64, items []StateItem) error {
			return errors.New("backend down")
		},
	}}
	if status := dispatchStateSaveMany(failing, 1, payload); status != ffiStatusFailure {
		t.Fatalf("store error must surface as ffiStatusFailure, got %d", status)
	}

	calls = 0
	for _, bad := range []string{`not json`, `[{"kind":0,"channel_id":"x","bytes":[]}]`, `["not an object"]`} {
		if status := dispatchStateSaveMany(s, 1, []byte(bad)); status != ffiStatusFailure {
			t.Fatalf("%s: status = %d, want ffiStatusFailure", bad, status)
		}
	}
	if calls != 0 {
		t.Fatalf("malformed input reached the store %d times", calls)
	}
}

func TestDispatchStateRemoveMany_DecodesKeys(t *testing.T) {
	var got []StateKey
	calls := 0
	s := &storeSet{state: &mockStateStore{
		removeManyFn: func(secretID uint64, keys []StateKey) error {
			calls++
			got = keys
			return nil
		},
	}}
	status := dispatchStateRemoveMany(s, 1, []byte(`[{"kind":0,"channel_id":"12"},{"kind":3,"version":4}]`))
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	if len(got) != 2 ||
		got[0].Kind != StateKindPendingVerification || got[0].ChannelID == nil || *got[0].ChannelID != 12 ||
		got[1].Kind != StateKindSharingRound || got[1].Version == nil || *got[1].Version != 4 {
		t.Fatalf("keys = %+v, want [PendingVerification ch 12, SharingRound v4]", got)
	}
	if status := dispatchStateRemoveMany(s, 1, nil); status != ffiStatusOK || len(got) != 0 {
		t.Fatalf("empty buffer: status = %d keys = %v, want ok and none", status, got)
	}
	calls = 0
	if status := dispatchStateRemoveMany(s, 1, []byte(`[{"kind":0,"channel_id":"x"}]`)); status != ffiStatusFailure {
		t.Fatalf("malformed key: status = %d, want ffiStatusFailure", status)
	}
	if calls != 0 {
		t.Fatalf("malformed input reached the store %d times", calls)
	}
}

func TestDispatchChannelListHelpers(t *testing.T) {
	s := &storeSet{channel: &mockChannelStore{
		listHelpersFn: func(secretID uint64) ([]HelperChannel, error) {
			return []HelperChannel{
				{ChannelID: 1, CommunicationInfo: map[string]string{}},
				{ChannelID: 2, CommunicationInfo: map[string]string{}},
			}, nil
		},
	}}
	status, out := dispatchChannelListHelpers(s, 1, nil)
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	var decoded []helperChannelWire
	if err := json.Unmarshal(out, &decoded); err != nil || len(decoded) != 2 {
		t.Fatalf("decode listHelpers: decoded=%v err=%v", decoded, err)
	}
}

func TestDispatchChannelListReplicas(t *testing.T) {
	s := &storeSet{channel: &mockChannelStore{
		listReplicasFn: func(secretID uint64) ([]ReplicaMember, error) {
			return []ReplicaMember{
				{ChannelID: 5, ReplicaID: 1, Role: ReplicaRoleSource, CommunicationInfo: map[string]string{}},
				{ChannelID: 5, ReplicaID: 2, Role: ReplicaRoleDestination, CommunicationInfo: map[string]string{}},
			}, nil
		},
	}}
	status, out := dispatchChannelListReplicas(s, 1, nil)
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	var decoded []replicaMemberWire
	if err := json.Unmarshal(out, &decoded); err != nil || len(decoded) != 2 {
		t.Fatalf("decode listReplicas: decoded=%v err=%v", decoded, err)
	}
	if decoded[0].Role != ReplicaRoleSource || decoded[1].Role != ReplicaRoleDestination {
		t.Fatalf("roles must survive the round trip: %+v", decoded)
	}
}

func TestDispatchChannelLinkChannel(t *testing.T) {
	var gotA, gotB uint64
	s := &storeSet{channel: &mockChannelStore{
		linkFn: func(secretID, a, b uint64) error {
			gotA, gotB = a, b
			return nil
		},
	}}
	status := dispatchChannelLinkChannel(s, 1, 10, 20)
	if status != ffiStatusOK || gotA != 10 || gotB != 20 {
		t.Fatalf("status=%d gotA=%d gotB=%d", status, gotA, gotB)
	}
}

func TestDispatchChannelLinkedChannels(t *testing.T) {
	s := &storeSet{channel: &mockChannelStore{
		linkedFn: func(secretID, channelID uint64) ([]uint64, error) {
			return []uint64{channelID}, nil
		},
	}}
	status, out := dispatchChannelLinkedChannels(s, 1, 42)
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	ids, err := DecodeUint64Array(out)
	if err != nil || len(ids) != 1 || ids[0] != 42 {
		t.Fatalf("DecodeUint64Array: ids=%v err=%v", ids, err)
	}
}

// --- SecretStore dispatch --------------------------------------------------

func TestDispatchSecretLoad_FoundAndNotFound(t *testing.T) {
	s := &storeSet{secret: &mockSecretStore{
		loadFn: func(secretID, channelID uint64, kind SecretKind) (SecretValue, bool, error) {
			if kind == SecretKindSharedKey {
				return SecretValue{Kind: SecretKindSharedKey, Bytes: make([]byte, 32)}, true, nil
			}
			return SecretValue{}, false, nil
		},
	}}
	status, out := dispatchSecretLoad(s, 1, 2, uint32(SecretKindSharedKey))
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	v, err := DecodeSecretValue(out)
	if err != nil || v.Kind != SecretKindSharedKey {
		t.Fatalf("DecodeSecretValue: v=%+v err=%v", v, err)
	}

	status, out = dispatchSecretLoad(s, 1, 2, uint32(SecretKindPairingSecret))
	if status != ffiStatusNotFound || out != nil {
		t.Fatalf("status=%d out=%v, want not-found/nil", status, out)
	}
}

func TestDispatchSecretLoadMany_OneEntryPerIDInOrder(t *testing.T) {
	var gotIDs []uint64
	var gotKind SecretKind
	s := &storeSet{secret: &mockSecretStore{
		loadManyFn: func(secretID uint64, channelIDs []uint64, kind SecretKind) ([]*SecretValue, error) {
			gotIDs, gotKind = channelIDs, kind
			return []*SecretValue{{Kind: SecretKindSharedKey, Bytes: []byte{9}}, nil}, nil
		},
	}}
	idsJSON, _ := EncodeUint64Array([]uint64{7, 9})
	status, out := dispatchSecretLoadMany(s, 1, idsJSON, uint32(SecretKindSharedKey))
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	if len(gotIDs) != 2 || gotIDs[0] != 7 || gotIDs[1] != 9 || gotKind != SecretKindSharedKey {
		t.Fatalf("LoadMany got ids=%v kind=%d", gotIDs, gotKind)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(out, &entries); err != nil || len(entries) != 2 {
		t.Fatalf("entries=%s err=%v", out, err)
	}
	if v, err := DecodeSecretValue(entries[0]); err != nil || v.Kind != SecretKindSharedKey || len(v.Bytes) != 1 || v.Bytes[0] != 9 {
		t.Fatalf("entry[0] = %s err=%v", entries[0], err)
	}
	if string(entries[1]) != "null" {
		t.Fatalf("entry[1] = %s, want null", entries[1])
	}
}

func TestDispatchSecretLoadMany_ErrorIsFailure(t *testing.T) {
	s := &storeSet{secret: &mockSecretStore{
		loadManyFn: func(secretID uint64, channelIDs []uint64, kind SecretKind) ([]*SecretValue, error) {
			return nil, errors.New("backend down")
		},
	}}
	idsJSON, _ := EncodeUint64Array([]uint64{7})
	status, out := dispatchSecretLoadMany(s, 1, idsJSON, uint32(SecretKindSharedKey))
	if status != ffiStatusFailure || out != nil {
		t.Fatalf("status=%d out=%v, want failure/nil", status, out)
	}
}

func TestDispatchSecretSave_PanicRecovered(t *testing.T) {
	s := &storeSet{secret: &mockSecretStore{
		saveFn: func(secretID, channelID uint64, value SecretValue) error {
			panic("secret store exploded")
		},
	}}
	payload, err := EncodeSecretValue(SecretValue{Kind: SecretKindSharedKey, Bytes: make([]byte, 32)})
	if err != nil {
		t.Fatalf("EncodeSecretValue: %v", err)
	}
	status := dispatchSecretSave(s, 1, 2, payload)
	if status != ffiStatusFailure {
		t.Fatalf("status = %d, want ffiStatusFailure after recovered panic", status)
	}
}

func TestDispatchSecretRemove(t *testing.T) {
	var gotKind SecretKind
	s := &storeSet{secret: &mockSecretStore{
		removeFn: func(secretID, channelID uint64, kind SecretKind) error {
			gotKind = kind
			return nil
		},
	}}
	status := dispatchSecretRemove(s, 1, 2, uint32(SecretKindPairingContact))
	if status != ffiStatusOK || gotKind != SecretKindPairingContact {
		t.Fatalf("status=%d gotKind=%d", status, gotKind)
	}
}

// --- ShareStore dispatch ---------------------------------------------------

func TestDispatchShareLoad(t *testing.T) {
	s := &storeSet{share: &mockShareStore{
		loadFn: func(secretID, channelID uint64, versions []uint32) ([]Share, error) {
			if len(versions) != 2 || versions[0] != 1 || versions[1] != 2 {
				t.Fatalf("unexpected versions: %v", versions)
			}
			return []Share{{SecretID: secretID, Version: 2, Bytes: []byte{9}}}, nil
		},
	}}
	versionsJSON, _ := EncodeUint32Array([]uint32{1, 2})
	status, out := dispatchShareLoad(s, 5, 6, versionsJSON)
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	shares, err := DecodeShareList(out)
	if err != nil || len(shares) != 1 || shares[0].Version != 2 {
		t.Fatalf("DecodeShareList: shares=%v err=%v", shares, err)
	}
}

func TestDispatchShareLoad_PanicRecovered(t *testing.T) {
	s := &storeSet{share: &mockShareStore{
		loadFn: func(secretID, channelID uint64, versions []uint32) ([]Share, error) {
			panic("share store blew up")
		},
	}}
	versionsJSON, _ := EncodeUint32Array(nil)
	status, out := dispatchShareLoad(s, 1, 2, versionsJSON)
	if status != ffiStatusFailure || out != nil {
		t.Fatalf("status=%d out=%v, want failure/nil after recovered panic", status, out)
	}
}

func TestDispatchShareLoadMany(t *testing.T) {
	s := &storeSet{share: &mockShareStore{
		loadManyFn: func(secretID uint64, channelIDs []uint64, versions []uint32) ([]ShareEntry, error) {
			return []ShareEntry{{ChannelID: channelIDs[1], Share: Share{SecretID: secretID, Version: 1}}}, nil
		},
	}}
	idsJSON, _ := EncodeUint64Array([]uint64{1, 2})
	versionsJSON, _ := EncodeUint32Array([]uint32{1})
	status, out := dispatchShareLoadMany(s, 5, idsJSON, versionsJSON)
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	var pairs []json.RawMessage
	if err := json.Unmarshal(out, &pairs); err != nil || len(pairs) != 1 {
		t.Fatalf("load_many response must be a JSON array of one pair: out=%s err=%v", out, err)
	}
	var pair []json.RawMessage
	if err := json.Unmarshal(pairs[0], &pair); err != nil || len(pair) != 2 {
		t.Fatalf("load_many entry must be a [channel_id, share] pair: %s err=%v", pairs[0], err)
	}
	var channelID string
	if err := json.Unmarshal(pair[0], &channelID); err != nil || channelID != "2" {
		t.Fatalf("channel_id must be the decimal string \"2\", got %s err=%v", pair[0], err)
	}
	share, err := DecodeShare(pair[1])
	if err != nil || share.SecretID != 5 || share.Version != 1 {
		t.Fatalf("DecodeShare: share=%v err=%v", share, err)
	}
}

// TestEncodeShareEntryList_WireShape pins the load_many buffer: an array of
// [channel_id, ShareRecord] pairs, channel_id a decimal string even above
// 2^53, the share encoded exactly as load encodes it.
func TestEncodeShareEntryList_WireShape(t *testing.T) {
	threshold := uint32(2)
	share := Share{SecretID: 7, Version: 3, Bytes: []byte{1, 2}, Threshold: &threshold}
	got, err := EncodeShareEntryList([]ShareEntry{{ChannelID: 1 << 60, Share: share}})
	if err != nil {
		t.Fatalf("EncodeShareEntryList: %v", err)
	}
	single, err := EncodeShareList([]Share{share})
	if err != nil {
		t.Fatalf("EncodeShareList: %v", err)
	}
	want := `[["1152921504606846976",` + string(single[1:len(single)-1]) + `]]`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	empty, err := EncodeShareEntryList(nil)
	if err != nil || string(empty) != "[]" {
		t.Fatalf("an empty result must encode as [], got %s err=%v", empty, err)
	}
}

func TestDispatchShareLoadAll(t *testing.T) {
	s := &storeSet{share: &mockShareStore{
		loadAllFn: func(secretID uint64, channelIDs []uint64) ([]Share, error) {
			return nil, nil
		},
	}}
	idsJSON, _ := EncodeUint64Array([]uint64{1})
	status, out := dispatchShareLoadAll(s, 5, idsJSON)
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	shares, err := DecodeShareList(out)
	if err != nil || len(shares) != 0 {
		t.Fatalf("DecodeShareList: shares=%v err=%v", shares, err)
	}
}

func TestDispatchShareLatestVersion(t *testing.T) {
	s := &storeSet{share: &mockShareStore{
		latestVersionFn: func(secretID uint64) (uint32, bool, error) {
			return 3, true, nil
		},
	}}
	status, has, version := dispatchShareLatestVersion(s, 5)
	if status != ffiStatusOK || !has || version != 3 {
		t.Fatalf("status=%d has=%v version=%d", status, has, version)
	}

	s2 := &storeSet{share: &mockShareStore{
		latestVersionFn: func(secretID uint64) (uint32, bool, error) {
			return 0, false, nil
		},
	}}
	status, has, _ = dispatchShareLatestVersion(s2, 5)
	if status != ffiStatusOK || has {
		t.Fatalf("status=%d has=%v, want ok/false", status, has)
	}
}

func TestDispatchShareSave(t *testing.T) {
	var savedChannelID uint64
	var savedShare Share
	s := &storeSet{share: &mockShareStore{
		saveFn: func(secretID, channelID uint64, share Share) error {
			savedChannelID = channelID
			savedShare = share
			return nil
		},
	}}
	payload, err := EncodeShare(Share{SecretID: 5, Version: 4, Bytes: []byte{1, 2}})
	if err != nil {
		t.Fatalf("EncodeShare: %v", err)
	}
	status := dispatchShareSave(s, 5, 6, payload)
	if status != ffiStatusOK || savedChannelID != 6 || savedShare.Version != 4 {
		t.Fatalf("status=%d savedChannelID=%d savedShare=%+v", status, savedChannelID, savedShare)
	}
}

func TestDispatchShareSaveMany_DecodesPairs(t *testing.T) {
	var gotSecretID uint64
	var got []ShareEntry
	calls := 0
	s := &storeSet{share: &mockShareStore{
		saveManyFn: func(secretID uint64, entries []ShareEntry) error {
			calls++
			gotSecretID, got = secretID, entries
			return nil
		},
	}}
	threshold := uint32(2)
	first, err := EncodeShare(Share{SecretID: 9, Version: 4, Bytes: []byte{1, 2}, Threshold: &threshold})
	if err != nil {
		t.Fatalf("EncodeShare(first): %v", err)
	}
	second, err := EncodeShare(Share{SecretID: 5, Version: 7, Bytes: []byte{3}})
	if err != nil {
		t.Fatalf("EncodeShare(second): %v", err)
	}
	payload, err := json.Marshal([][2]any{
		{"12", json.RawMessage(first)},
		{"18446744073709551615", json.RawMessage(second)},
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if status := dispatchShareSaveMany(s, 5, payload); status != ffiStatusOK || gotSecretID != 5 {
		t.Fatalf("status = %d secretID = %d, want ffiStatusOK and 5", status, gotSecretID)
	}
	want := []ShareEntry{
		{ChannelID: 12, Share: Share{SecretID: 9, Version: 4, Bytes: []byte{1, 2}, Threshold: &threshold}},
		{ChannelID: 18446744073709551615, Share: Share{SecretID: 5, Version: 7, Bytes: []byte{3}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("entries = %+v, want %+v", got, want)
	}
	if status := dispatchShareSaveMany(s, 5, nil); status != ffiStatusOK || len(got) != 0 {
		t.Fatalf("empty buffer: status = %d entries = %v, want ok and none", status, got)
	}

	failing := &storeSet{share: &mockShareStore{
		saveManyFn: func(secretID uint64, entries []ShareEntry) error {
			return errors.New("backend down")
		},
	}}
	if status := dispatchShareSaveMany(failing, 5, payload); status != ffiStatusFailure {
		t.Fatalf("store error must surface as ffiStatusFailure, got %d", status)
	}

	calls = 0
	for _, bad := range []string{`not json`, `[["x",{}]]`, `[[12,{}]]`, `[["12"]]`, `[["12","not an object"]]`, `[["12",{"secret_id":"x","version":1,"bytes":[]}]]`} {
		if status := dispatchShareSaveMany(s, 5, []byte(bad)); status != ffiStatusFailure {
			t.Fatalf("%s: status = %d, want ffiStatusFailure", bad, status)
		}
	}
	if calls != 0 {
		t.Fatalf("malformed input reached the store %d times", calls)
	}
}

// TestShareSaveRefusalReturnsStatusCode proves dispatchShareSave,
// dispatchShareSaveMany and dispatchShareRecordVerification map a
// *ShareStoreRefusedError to the FFI return code documented on
// ShareStoreCallbacks.Save/SaveMany/RecordVerification in
// stores.rs (3/4/10, the StatusEnum numbers), and fall back to the existing
// backend-failure code for a plain error that is not a refusal.
func TestShareSaveRefusalReturnsStatusCode(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int32
	}{
		{"TooFrequent", &ShareStoreRefusedError{Refusal: RefusalTooFrequent}, 4},
		{"SizeLimitExceeded", &ShareStoreRefusedError{Refusal: RefusalSizeLimitExceeded}, 3},
		{"Rejected", &ShareStoreRefusedError{Refusal: RefusalRejected}, 10},
		{"PlainError", errors.New("backend down"), ffiStatusFailure},
	}

	for _, c := range cases {
		t.Run("Save/"+c.name, func(t *testing.T) {
			payload, err := EncodeShare(Share{SecretID: 5, Version: 4, Bytes: []byte{1, 2}})
			if err != nil {
				t.Fatalf("EncodeShare: %v", err)
			}
			s := &storeSet{share: &mockShareStore{
				saveFn: func(secretID, channelID uint64, share Share) error {
					return c.err
				},
			}}
			if status := dispatchShareSave(s, 5, 6, payload); status != c.want {
				t.Fatalf("status = %d, want %d", status, c.want)
			}
		})

		t.Run("SaveMany/"+c.name, func(t *testing.T) {
			share, err := EncodeShare(Share{SecretID: 5, Version: 4, Bytes: []byte{1, 2}})
			if err != nil {
				t.Fatalf("EncodeShare: %v", err)
			}
			payload, err := json.Marshal([][2]any{{"6", json.RawMessage(share)}})
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			s := &storeSet{share: &mockShareStore{
				saveManyFn: func(secretID uint64, entries []ShareEntry) error {
					return c.err
				},
			}}
			if status := dispatchShareSaveMany(s, 5, payload); status != c.want {
				t.Fatalf("status = %d, want %d", status, c.want)
			}
		})

		t.Run("RecordVerification/"+c.name, func(t *testing.T) {
			s := &storeSet{share: &mockShareStore{
				recordVerificationFn: func(secretID, channelID uint64, version uint32) error {
					return c.err
				},
			}}
			if status := dispatchShareRecordVerification(s, 5, 6, 4); status != c.want {
				t.Fatalf("status = %d, want %d", status, c.want)
			}
		})
	}
}

func TestDispatchShareRecordVerification_Success(t *testing.T) {
	var gotSecretID, gotChannelID uint64
	var gotVersion uint32
	s := &storeSet{share: &mockShareStore{
		recordVerificationFn: func(secretID, channelID uint64, version uint32) error {
			gotSecretID, gotChannelID, gotVersion = secretID, channelID, version
			return nil
		},
	}}
	status := dispatchShareRecordVerification(s, 5, 6, 4)
	if status != ffiStatusOK || gotSecretID != 5 || gotChannelID != 6 || gotVersion != 4 {
		t.Fatalf("status=%d secretID=%d channelID=%d version=%d", status, gotSecretID, gotChannelID, gotVersion)
	}
}

func TestDispatchShareRecordVerification_PanicRecovered(t *testing.T) {
	s := &storeSet{share: &mockShareStore{
		recordVerificationFn: func(secretID, channelID uint64, version uint32) error {
			panic("share store blew up")
		},
	}}
	status := dispatchShareRecordVerification(s, 1, 2, 3)
	if status != ffiStatusFailure {
		t.Fatalf("status = %d, want ffiStatusFailure after recovered panic", status)
	}
}

func TestDispatchShareRemoveChannel(t *testing.T) {
	called := false
	s := &storeSet{share: &mockShareStore{
		removeChannelFn: func(secretID, channelID uint64) error {
			called = true
			return nil
		},
	}}
	status := dispatchShareRemoveChannel(s, 5, 6)
	if status != ffiStatusOK || !called {
		t.Fatalf("status=%d called=%v", status, called)
	}
}

func TestDispatchShareRemoveVersions(t *testing.T) {
	var gotSecretID, gotChannelID uint64
	var gotVersions []uint32
	s := &storeSet{share: &mockShareStore{
		removeVersionsFn: func(secretID, channelID uint64, versions []uint32) error {
			gotSecretID, gotChannelID, gotVersions = secretID, channelID, versions
			return nil
		},
	}}
	status := dispatchShareRemoveVersions(s, 5, 6, []byte("[1,3]"))
	if status != ffiStatusOK || gotSecretID != 5 || gotChannelID != 6 ||
		len(gotVersions) != 2 || gotVersions[0] != 1 || gotVersions[1] != 3 {
		t.Fatalf("status=%d secretID=%d channelID=%d versions=%v", status, gotSecretID, gotChannelID, gotVersions)
	}

	failing := &storeSet{share: &mockShareStore{
		removeVersionsFn: func(secretID, channelID uint64, versions []uint32) error {
			return errors.New("backend down")
		},
	}}
	if status := dispatchShareRemoveVersions(failing, 5, 6, []byte("[1]")); status != ffiStatusFailure {
		t.Fatalf("store error must surface as ffiStatusFailure, got %d", status)
	}
	if status := dispatchShareRemoveVersions(s, 5, 6, []byte("not json")); status != ffiStatusFailure {
		t.Fatalf("malformed versions JSON must surface as ffiStatusFailure, got %d", status)
	}
}

func TestDispatchShareRemoveVersionsMany_DecodesPairs(t *testing.T) {
	var gotSecretID uint64
	var got []ShareVersionsEntry
	calls := 0
	s := &storeSet{share: &mockShareStore{
		removeVersionsManyFn: func(secretID uint64, entries []ShareVersionsEntry) error {
			calls++
			gotSecretID, got = secretID, entries
			return nil
		},
	}}
	status := dispatchShareRemoveVersionsMany(s, 5, []byte(`[["12",[3,4]],["18446744073709551615",[1]]]`))
	if status != ffiStatusOK || gotSecretID != 5 {
		t.Fatalf("status = %d secretID = %d, want ffiStatusOK and 5", status, gotSecretID)
	}
	want := []ShareVersionsEntry{
		{ChannelID: 12, Versions: []uint32{3, 4}},
		{ChannelID: 18446744073709551615, Versions: []uint32{1}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}
	if status := dispatchShareRemoveVersionsMany(s, 5, nil); status != ffiStatusOK || len(got) != 0 {
		t.Fatalf("empty buffer: status = %d entries = %v, want ok and none", status, got)
	}

	failing := &storeSet{share: &mockShareStore{
		removeVersionsManyFn: func(secretID uint64, entries []ShareVersionsEntry) error {
			return errors.New("backend down")
		},
	}}
	if status := dispatchShareRemoveVersionsMany(failing, 5, []byte(`[["12",[1]]]`)); status != ffiStatusFailure {
		t.Fatalf("store error must surface as ffiStatusFailure, got %d", status)
	}

	calls = 0
	for _, bad := range []string{`not json`, `[["x",[1]]]`, `[[12,[1]]]`, `[["12"]]`, `[["12",1]]`, `[["12",[-1]]]`} {
		if status := dispatchShareRemoveVersionsMany(s, 5, []byte(bad)); status != ffiStatusFailure {
			t.Fatalf("%s: status = %d, want ffiStatusFailure", bad, status)
		}
	}
	if calls != 0 {
		t.Fatalf("malformed input reached the store %d times", calls)
	}
}

// --- UserSecretStore dispatch ----------------------------------------------

func TestDispatchUserSecretLoadLatest_FoundAndNotFound(t *testing.T) {
	s := &storeSet{userSecret: &mockUserSecretStore{
		loadLatestFn: func(secretID uint64) (UserSecrets, bool, error) {
			return UserSecrets{Version: 2, Secrets: []UserSecret{{ID: []byte{1}, Name: "n", Data: []byte{2}}}}, true, nil
		},
	}}
	status, out := dispatchUserSecretLoadLatest(s, 1)
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	got, err := DecodeUserSecrets(out)
	if err != nil || got.Version != 2 || len(got.Secrets) != 1 {
		t.Fatalf("DecodeUserSecrets: got=%+v err=%v", got, err)
	}

	s2 := &storeSet{userSecret: &mockUserSecretStore{
		loadLatestFn: func(secretID uint64) (UserSecrets, bool, error) {
			return UserSecrets{}, false, nil
		},
	}}
	status, out = dispatchUserSecretLoadLatest(s2, 1)
	if status != ffiStatusNotFound || out != nil {
		t.Fatalf("status=%d out=%v, want not-found/nil", status, out)
	}
}

func TestDispatchUserSecretSaveLatest_PanicRecovered(t *testing.T) {
	s := &storeSet{userSecret: &mockUserSecretStore{
		saveLatestFn: func(secretID uint64, value UserSecrets) error {
			panic("user secret store exploded")
		},
	}}
	payload, err := EncodeUserSecrets(UserSecrets{Version: 1})
	if err != nil {
		t.Fatalf("EncodeUserSecrets: %v", err)
	}
	status := dispatchUserSecretSaveLatest(s, 1, payload)
	if status != ffiStatusFailure {
		t.Fatalf("status = %d, want ffiStatusFailure after recovered panic", status)
	}
}

func TestDispatchUserSecret_SaveThenLoadPreservesAuthor(t *testing.T) {
	stored := map[uint64]UserSecrets{}
	s := &storeSet{userSecret: &mockUserSecretStore{
		saveLatestFn: func(secretID uint64, value UserSecrets) error {
			stored[secretID] = value
			return nil
		},
		loadLatestFn: func(secretID uint64) (UserSecrets, bool, error) {
			v, ok := stored[secretID]
			return v, ok, nil
		},
	}}
	for _, payload := range []string{
		`{"version":3,"secrets":[],"author_replica_id":"18446744073709551615"}`,
		`{"version":4,"secrets":[]}`,
	} {
		if status := dispatchUserSecretSaveLatest(s, 7, []byte(payload)); status != ffiStatusOK {
			t.Fatalf("save status = %d", status)
		}
		status, out := dispatchUserSecretLoadLatest(s, 7)
		if status != ffiStatusOK || string(out) != payload {
			t.Fatalf("load: status=%d\n got: %s\nwant: %s", status, out, payload)
		}
	}
}

func TestDispatchUserSecretRemove(t *testing.T) {
	called := false
	s := &storeSet{userSecret: &mockUserSecretStore{
		removeFn: func(secretID uint64) error {
			called = true
			return nil
		},
	}}
	status := dispatchUserSecretRemove(s, 1)
	if status != ffiStatusOK || !called {
		t.Fatalf("status=%d called=%v", status, called)
	}
}

// --- StateStore dispatch ----------------------------------------------------

func TestDispatchStateSaveLoadRoundTrip(t *testing.T) {
	var stored StateItem
	cid := uint64(5)
	s := &storeSet{state: &mockStateStore{
		saveFn: func(secretID uint64, item StateItem) error {
			stored = item
			return nil
		},
		loadFn: func(secretID uint64, key StateKey) (StateItem, bool, error) {
			if key.Kind != StateKindPendingVerification {
				t.Fatalf("unexpected key: %+v", key)
			}
			return stored, true, nil
		},
	}}
	item := StateItem{Kind: StateKindPendingVerification, ChannelID: &cid, Bytes: []byte{1, 2, 3}}
	itemJSON, err := EncodeStateItem(item)
	if err != nil {
		t.Fatalf("EncodeStateItem: %v", err)
	}
	if status := dispatchStateSave(s, 1, itemJSON); status != ffiStatusOK {
		t.Fatalf("save status = %d", status)
	}

	keyJSON, err := EncodeStateKey(item.Key())
	if err != nil {
		t.Fatalf("EncodeStateKey: %v", err)
	}
	status, out := dispatchStateLoad(s, 1, keyJSON)
	if status != ffiStatusOK {
		t.Fatalf("load status = %d, want ffiStatusOK", status)
	}
	got, err := DecodeStateItem(out)
	if err != nil || got.Kind != StateKindPendingVerification || *got.ChannelID != cid {
		t.Fatalf("DecodeStateItem: got=%+v err=%v", got, err)
	}
}

func TestDispatchStateLoad_NotFound(t *testing.T) {
	s := &storeSet{state: &mockStateStore{
		loadFn: func(secretID uint64, key StateKey) (StateItem, bool, error) {
			return StateItem{}, false, nil
		},
	}}
	keyJSON := []byte(`{"kind":3,"version":1}`)
	status, out := dispatchStateLoad(s, 1, keyJSON)
	if status != ffiStatusNotFound || out != nil {
		t.Fatalf("status=%d out=%v, want not-found/nil", status, out)
	}
}

func TestDispatchStateLoad_PanicRecovered(t *testing.T) {
	s := &storeSet{state: &mockStateStore{
		loadFn: func(secretID uint64, key StateKey) (StateItem, bool, error) {
			panic("state store blew up")
		},
	}}
	keyJSON := []byte(`{"kind":3,"version":1}`)
	status, out := dispatchStateLoad(s, 1, keyJSON)
	if status != ffiStatusFailure || out != nil {
		t.Fatalf("status=%d out=%v, want failure/nil after recovered panic", status, out)
	}
}

func TestDispatchStateRemove(t *testing.T) {
	s := &storeSet{state: &mockStateStore{
		removeFn: func(secretID uint64, key StateKey) (bool, error) {
			return true, nil
		},
	}}
	keyJSON := []byte(`{"kind":3,"version":1}`)
	status, removed := dispatchStateRemove(s, 1, keyJSON)
	if status != ffiStatusOK || !removed {
		t.Fatalf("status=%d removed=%v", status, removed)
	}
}

func TestDispatchStateLoadAll(t *testing.T) {
	s := &storeSet{state: &mockStateStore{
		loadAllFn: func(secretID uint64, kind StateKind) ([]StateItem, error) {
			if kind != StateKindPendingUnpair {
				t.Fatalf("unexpected kind: %d", kind)
			}
			cid := uint64(9)
			sa := uint64(1234)
			return []StateItem{{Kind: StateKindPendingUnpair, ChannelID: &cid, StartedAt: &sa}}, nil
		},
	}}
	status, out := dispatchStateLoadAll(s, 1, uint32(StateKindPendingUnpair))
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ffiStatusOK", status)
	}
	var raw []struct {
		Kind uint32 `json:"kind"`
	}
	if err := json.Unmarshal(out, &raw); err != nil || len(raw) != 1 {
		t.Fatalf("decode list: raw=%v err=%v", raw, err)
	}
}

// --- Transport dispatch -----------------------------------------------------

func TestDispatchTransportSend(t *testing.T) {
	var gotURI string
	var gotProtocol int32
	var gotMessage []byte
	s := &storeSet{transport: &mockTransportSender{
		sendFn: func(endpoints []Endpoint, message []byte) error {
			gotURI = endpoints[0].URI
			gotProtocol = endpoints[0].Protocol
			gotMessage = message
			return nil
		},
	}}
	status := dispatchTransportSend(s, []Endpoint{{URI: "https://example.com", Protocol: 0}}, []byte("hello"))
	if status != ffiStatusOK || gotURI != "https://example.com" || gotProtocol != 0 || string(gotMessage) != "hello" {
		t.Fatalf("status=%d uri=%q protocol=%d message=%q", status, gotURI, gotProtocol, gotMessage)
	}
}

func TestDispatchTransportSend_PanicRecovered(t *testing.T) {
	s := &storeSet{transport: &mockTransportSender{
		sendFn: func(endpoints []Endpoint, message []byte) error {
			panic("transport blew up")
		},
	}}
	status := dispatchTransportSend(s, []Endpoint{{URI: "https://example.com", Protocol: 0}}, nil)
	if status != ffiStatusFailure {
		t.Fatalf("status = %d, want ffiStatusFailure after recovered panic", status)
	}
}

func TestDispatchTransportSend_Error(t *testing.T) {
	s := &storeSet{transport: &mockTransportSender{
		sendFn: func(endpoints []Endpoint, message []byte) error {
			return errors.New("simulated transport failure")
		},
	}}
	status := dispatchTransportSend(s, []Endpoint{{URI: "https://example.com", Protocol: 0}}, nil)
	if status != ffiStatusFailure {
		t.Fatalf("status = %d, want ffiStatusFailure", status)
	}
}

type mockCommunicationInfoValidator struct {
	validateFn func(received ReceivedCommunicationInfo) (map[string]string, error)
}

func (m *mockCommunicationInfoValidator) Validate(received ReceivedCommunicationInfo) (map[string]string, error) {
	return m.validateFn(received)
}

const receivedCommunicationInfoJSON = `{"channel_id":"18446744073709551615","peer_kind":1,"origin":"update_channel_info","entries":{"name":"Bob","bio":"long"}}`

func TestDispatchCommunicationInfoValidate_Keep(t *testing.T) {
	var got ReceivedCommunicationInfo
	s := &storeSet{communicationInfoValidator: &mockCommunicationInfoValidator{
		validateFn: func(received ReceivedCommunicationInfo) (map[string]string, error) {
			got = received
			return map[string]string{"name": received.Entries["name"]}, nil
		},
	}}
	status, out := dispatchCommunicationInfoValidate(s, []byte(receivedCommunicationInfoJSON))
	if status != ffiStatusOK {
		t.Fatalf("status = %d, want ok", status)
	}
	want := ReceivedCommunicationInfo{
		ChannelID: 18446744073709551615,
		PeerKind:  SenderKindHelper,
		Origin:    CommunicationInfoOriginUpdateChannelInfo,
		Entries:   map[string]string{"name": "Bob", "bio": "long"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("received = %+v, want %+v", got, want)
	}
	if string(out) != `{"entries":{"name":"Bob"}}` {
		t.Fatalf("answer = %s", out)
	}
}

func TestDispatchCommunicationInfoValidate_Rejected(t *testing.T) {
	s := &storeSet{communicationInfoValidator: &mockCommunicationInfoValidator{
		validateFn: func(ReceivedCommunicationInfo) (map[string]string, error) {
			return nil, &CommunicationInfoRejected{Reason: "name is too long"}
		},
	}}
	status, out := dispatchCommunicationInfoValidate(s, []byte(receivedCommunicationInfoJSON))
	if status != ffiStatusOK || string(out) != `{"rejected":"name is too long"}` {
		t.Fatalf("status = %d, answer = %s", status, out)
	}
}

func TestDispatchCommunicationInfoValidate_NilEntriesKeepNone(t *testing.T) {
	s := &storeSet{communicationInfoValidator: &mockCommunicationInfoValidator{
		validateFn: func(ReceivedCommunicationInfo) (map[string]string, error) { return nil, nil },
	}}
	status, out := dispatchCommunicationInfoValidate(s, []byte(receivedCommunicationInfoJSON))
	if status != ffiStatusOK || string(out) != `{"entries":{}}` {
		t.Fatalf("status = %d, answer = %s", status, out)
	}
}

func TestDispatchCommunicationInfoValidate_FailureAndPanic(t *testing.T) {
	for name, fn := range map[string]func(ReceivedCommunicationInfo) (map[string]string, error){
		"error": func(ReceivedCommunicationInfo) (map[string]string, error) { return nil, errors.New("backend down") },
		"panic": func(ReceivedCommunicationInfo) (map[string]string, error) { panic("boom") },
	} {
		s := &storeSet{communicationInfoValidator: &mockCommunicationInfoValidator{validateFn: fn}}
		if status, _ := dispatchCommunicationInfoValidate(s, []byte(receivedCommunicationInfoJSON)); status == ffiStatusOK {
			t.Fatalf("%s: status = ok, want a failure", name)
		}
	}
	if status, _ := dispatchCommunicationInfoValidate(&storeSet{}, []byte(receivedCommunicationInfoJSON)); status == ffiStatusOK {
		t.Fatal("no validator: status = ok, want a failure")
	}
}

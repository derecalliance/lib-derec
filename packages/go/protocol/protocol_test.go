// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package protocol

import (
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/derecalliance/lib-derec/packages/go/derec"
	"github.com/derecalliance/lib-derec/packages/go/derecpb"

	"google.golang.org/protobuf/proto"
)

// The in-memory store doubles below are real map-backed storage behind a
// mutex (a protocol instance's callbacks may be invoked from whatever
// goroutine the caller drives process()/accept()/start() from), one type
// per store interface in package protocol.

// Two maps, mirroring the two primary keys the interface defines: a helper
// channel is unique per channelID, while a replica-group member is unique per
// replicaID and moves between channels during an admission handover.
type inMemoryChannelStore struct {
	mu      sync.Mutex
	helpers map[[2]uint64]HelperChannel
	members map[[2]uint64]ReplicaMember
	links   map[[2]uint64]map[uint64]struct{}
}

func newInMemoryChannelStore() *inMemoryChannelStore {
	return &inMemoryChannelStore{
		helpers: make(map[[2]uint64]HelperChannel),
		members: make(map[[2]uint64]ReplicaMember),
		links:   make(map[[2]uint64]map[uint64]struct{}),
	}
}

func (s *inMemoryChannelStore) Load(secretID, channelID, replicaID uint64) (ChannelRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if replicaID == 0 {
		h, ok := s.helpers[[2]uint64{secretID, channelID}]
		if !ok {
			return ChannelRecord{}, false, nil
		}
		return ChannelRecord{Helper: &h}, true, nil
	}
	m, ok := s.members[[2]uint64{secretID, replicaID}]
	if !ok {
		return ChannelRecord{}, false, nil
	}
	return ChannelRecord{Replica: &m}, true, nil
}

func (s *inMemoryChannelStore) Save(secretID uint64, record ChannelRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if record.Helper != nil {
		s.helpers[[2]uint64{secretID, record.Helper.ChannelID}] = *record.Helper
	}
	if record.Replica != nil {
		s.members[[2]uint64{secretID, record.Replica.ReplicaID}] = *record.Replica
	}
	return nil
}

func (s *inMemoryChannelStore) SaveMany(secretID uint64, records []ChannelRecord) error {
	for _, r := range records {
		if err := s.Save(secretID, r); err != nil {
			return err
		}
	}
	return nil
}

func (s *inMemoryChannelStore) Remove(secretID, channelID, replicaID uint64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if replicaID == 0 {
		key := [2]uint64{secretID, channelID}
		_, existed := s.helpers[key]
		delete(s.helpers, key)
		return existed, nil
	}
	key := [2]uint64{secretID, replicaID}
	_, existed := s.members[key]
	delete(s.members, key)
	return existed, nil
}

func (s *inMemoryChannelStore) RemoveMany(secretID uint64, queries []ChannelQuery) error {
	for _, q := range queries {
		if _, err := s.Remove(secretID, q.ChannelID, q.ReplicaID); err != nil {
			return err
		}
	}
	return nil
}

func (s *inMemoryChannelStore) ListHelpers(secretID uint64, filter HelperFilter) ([]HelperChannel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []HelperChannel
	for key, h := range s.helpers {
		if key[0] == secretID && filter.Matches(h.ChannelID, h.Status, h.PeerRole) {
			out = append(out, h)
		}
	}
	return out, nil
}

func (s *inMemoryChannelStore) ListReplicas(secretID uint64, filter ReplicaFilter) ([]ReplicaMember, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ReplicaMember
	for key, m := range s.members {
		if key[0] == secretID && filter.Matches(m.ReplicaID, m.Status, m.Role) {
			out = append(out, m)
		}
	}
	return out, nil
}

func (s *inMemoryChannelStore) LinkChannel(secretID, a, b uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a == b {
		return nil
	}
	keyA, keyB := [2]uint64{secretID, a}, [2]uint64{secretID, b}
	if s.links[keyA] == nil {
		s.links[keyA] = make(map[uint64]struct{})
	}
	if s.links[keyB] == nil {
		s.links[keyB] = make(map[uint64]struct{})
	}
	s.links[keyA][b] = struct{}{}
	s.links[keyB][a] = struct{}{}
	return nil
}

func (s *inMemoryChannelStore) LinkedChannels(secretID, channelID uint64) ([]uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	visited := map[uint64]struct{}{channelID: {}}
	queue := []uint64{channelID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for n := range s.links[[2]uint64{secretID, cur}] {
			if _, ok := visited[n]; !ok {
				visited[n] = struct{}{}
				queue = append(queue, n)
			}
		}
	}
	out := make([]uint64, 0, len(visited))
	for id := range visited {
		out = append(out, id)
	}
	return out, nil
}

var _ ChannelStore = (*inMemoryChannelStore)(nil)

type secretStoreKey struct {
	secretID  uint64
	channelID uint64
	kind      SecretKind
}

type inMemorySecretStore struct {
	mu   sync.Mutex
	data map[secretStoreKey]SecretValue
	// loadManyCalls records the channelIDs of every LoadMany call, in order,
	// and loadManyKinds the kind each of those calls asked for.
	loadManyCalls [][]uint64
	loadManyKinds []SecretKind
}

func newInMemorySecretStore() *inMemorySecretStore {
	return &inMemorySecretStore{data: make(map[secretStoreKey]SecretValue)}
}

func (s *inMemorySecretStore) Load(secretID, channelID uint64, kind SecretKind) (SecretValue, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[secretStoreKey{secretID, channelID, kind}]
	return v, ok, nil
}

func (s *inMemorySecretStore) LoadMany(secretID uint64, channelIDs []uint64, kind SecretKind) ([]*SecretValue, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadManyCalls = append(s.loadManyCalls, append([]uint64(nil), channelIDs...))
	s.loadManyKinds = append(s.loadManyKinds, kind)
	out := make([]*SecretValue, len(channelIDs))
	for i, c := range channelIDs {
		if v, ok := s.data[secretStoreKey{secretID, c, kind}]; ok {
			out[i] = &v
		}
	}
	return out, nil
}

func (s *inMemorySecretStore) Save(secretID, channelID uint64, value SecretValue) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[secretStoreKey{secretID, channelID, value.Kind}] = value
	return nil
}

func (s *inMemorySecretStore) SaveMany(secretID uint64, entries []SecretValueEntry) error {
	for _, e := range entries {
		if err := s.Save(secretID, e.ChannelID, e.Value); err != nil {
			return err
		}
	}
	return nil
}

func (s *inMemorySecretStore) Remove(secretID, channelID uint64, kind SecretKind) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, secretStoreKey{secretID, channelID, kind})
	return nil
}

func (s *inMemorySecretStore) RemoveMany(secretID uint64, entries []SecretEntry) error {
	for _, e := range entries {
		if err := s.Remove(secretID, e.ChannelID, e.Kind); err != nil {
			return err
		}
	}
	return nil
}

var _ SecretStore = (*inMemorySecretStore)(nil)

type shareStoreKey struct {
	channelID uint64
	secretID  uint64
	version   uint32
}

type inMemoryShareStore struct {
	mu   sync.Mutex
	data map[shareStoreKey]Share

	// keep, when keepSet, is every KeepVersion answer; otherwise the store
	// answers version-1, keeping the previous version.
	keep             uint32
	keepSet          bool
	keepVersionCalls []uint32

	// recordVerificationErr, when non-nil, is returned by every
	// RecordVerification call instead of nil — lets a test inject a
	// *ShareStoreRefusedError or a plain backend error.
	recordVerificationErr   error
	recordVerificationCalls []shareStoreKey
}

func newInMemoryShareStore() *inMemoryShareStore {
	return &inMemoryShareStore{data: make(map[shareStoreKey]Share)}
}

func (s *inMemoryShareStore) matches(secretID uint64, channelIDs map[uint64]struct{}, versions map[uint32]struct{}) []ShareEntry {
	var out []ShareEntry
	for k, share := range s.data {
		if k.secretID != secretID {
			continue
		}
		if channelIDs != nil {
			if _, ok := channelIDs[k.channelID]; !ok {
				continue
			}
		}
		if versions != nil {
			if _, ok := versions[k.version]; !ok {
				continue
			}
		}
		out = append(out, ShareEntry{ChannelID: k.channelID, Share: share})
	}
	return out
}

func sharesOf(entries []ShareEntry) []Share {
	out := make([]Share, len(entries))
	for i, e := range entries {
		out[i] = e.Share
	}
	return out
}

func toSet[T comparable](vals []T) map[T]struct{} {
	if len(vals) == 0 {
		return nil
	}
	set := make(map[T]struct{}, len(vals))
	for _, v := range vals {
		set[v] = struct{}{}
	}
	return set
}

func (s *inMemoryShareStore) Load(secretID, channelID uint64, versions []uint32) ([]Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sharesOf(s.matches(secretID, map[uint64]struct{}{channelID: {}}, toSet(versions))), nil
}

func (s *inMemoryShareStore) LoadMany(secretID uint64, channelIDs []uint64, versions []uint32) ([]ShareEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.matches(secretID, toSet(channelIDs), toSet(versions)), nil
}

func (s *inMemoryShareStore) LoadAll(secretID uint64, channelIDs []uint64) ([]Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sharesOf(s.matches(secretID, toSet(channelIDs), nil)), nil
}

func (s *inMemoryShareStore) LatestVersion(secretID uint64) (uint32, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var max uint32
	found := false
	for k := range s.data {
		if k.secretID != secretID {
			continue
		}
		if !found || k.version > max {
			max = k.version
			found = true
		}
	}
	return max, found, nil
}

func (s *inMemoryShareStore) Save(secretID uint64, channelID uint64, share Share) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[shareStoreKey{channelID, share.SecretID, share.Version}] = share
	return nil
}

func (s *inMemoryShareStore) SaveMany(secretID uint64, entries []ShareEntry) error {
	for _, e := range entries {
		if err := s.Save(secretID, e.ChannelID, e.Share); err != nil {
			return err
		}
	}
	return nil
}

func (s *inMemoryShareStore) RemoveChannel(secretID, channelID uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.data {
		if k.channelID == channelID && k.secretID == secretID {
			delete(s.data, k)
		}
	}
	return nil
}

func (s *inMemoryShareStore) RemoveVersions(secretID, channelID uint64, versions []uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range versions {
		delete(s.data, shareStoreKey{channelID, secretID, v})
	}
	return nil
}

func (s *inMemoryShareStore) RemoveVersionsMany(secretID uint64, entries []ShareVersionsEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range entries {
		for _, v := range e.Versions {
			delete(s.data, shareStoreKey{e.ChannelID, secretID, v})
		}
	}
	return nil
}

func (s *inMemoryShareStore) KeepVersion(secretID uint64, version uint32) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keepVersionCalls = append(s.keepVersionCalls, version)
	if s.keepSet {
		return s.keep, nil
	}
	return version - 1, nil
}

func (s *inMemoryShareStore) RecordVerification(secretID, channelID uint64, version uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordVerificationCalls = append(s.recordVerificationCalls, shareStoreKey{channelID, secretID, version})
	return s.recordVerificationErr
}

var _ ShareStore = (*inMemoryShareStore)(nil)

type inMemoryUserSecretStore struct {
	mu   sync.Mutex
	data map[uint64]UserSecrets
}

func newInMemoryUserSecretStore() *inMemoryUserSecretStore {
	return &inMemoryUserSecretStore{data: make(map[uint64]UserSecrets)}
}

func (s *inMemoryUserSecretStore) LoadLatest(secretID uint64) (UserSecrets, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[secretID]
	return v, ok, nil
}

func (s *inMemoryUserSecretStore) SaveLatest(secretID uint64, value UserSecrets) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[secretID] = value
	return nil
}

func (s *inMemoryUserSecretStore) Remove(secretID uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, secretID)
	return nil
}

var _ UserSecretStore = (*inMemoryUserSecretStore)(nil)

type inMemoryStateStore struct {
	mu   sync.Mutex
	data map[uint64]map[string]StateItem
}

// stateKeyID renders a StateKey as a comparable value.
//
// StateKey cannot be used as a map key directly: its ChannelID/SecretID/
// Version fields are pointers, and Go compares pointer fields by address.
// A key rebuilt for Load would never match the one Save derived from
// item.Key(), so every lookup would miss.
func stateKeyID(k StateKey) string {
	optU64 := func(v *uint64) string {
		if v == nil {
			return ""
		}
		return strconv.FormatUint(*v, 10)
	}
	optU32 := func(v *uint32) string {
		if v == nil {
			return ""
		}
		return strconv.FormatUint(uint64(*v), 10)
	}
	return strings.Join([]string{
		strconv.FormatUint(uint64(k.Kind), 10),
		optU64(k.ChannelID),
		optU64(k.SecretID),
		optU32(k.Version),
	}, ":")
}

func newInMemoryStateStore() *inMemoryStateStore {
	return &inMemoryStateStore{data: make(map[uint64]map[string]StateItem)}
}

func (s *inMemoryStateStore) Save(secretID uint64, item StateItem) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data[secretID] == nil {
		s.data[secretID] = make(map[string]StateItem)
	}
	s.data[secretID][stateKeyID(item.Key())] = item
	return nil
}

func (s *inMemoryStateStore) SaveMany(secretID uint64, items []StateItem) error {
	for _, item := range items {
		if err := s.Save(secretID, item); err != nil {
			return err
		}
	}
	return nil
}

func (s *inMemoryStateStore) Load(secretID uint64, key StateKey) (StateItem, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.data[secretID][stateKeyID(key)]
	return item, ok, nil
}

func (s *inMemoryStateStore) Remove(secretID uint64, key StateKey) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := stateKeyID(key)
	_, existed := s.data[secretID][id]
	delete(s.data[secretID], id)
	return existed, nil
}

func (s *inMemoryStateStore) RemoveMany(secretID uint64, keys []StateKey) error {
	for _, k := range keys {
		if _, err := s.Remove(secretID, k); err != nil {
			return err
		}
	}
	return nil
}

func (s *inMemoryStateStore) LoadAll(secretID uint64, kind StateKind) ([]StateItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []StateItem
	for _, item := range s.data[secretID] {
		if item.Kind == kind {
			out = append(out, item)
		}
	}
	return out, nil
}

// A key rebuilt from equal values must find the row Save stored, or the
// store silently loses every row it is given.
func TestInMemoryStateStore_LoadsRowSavedUnderAnEquivalentKey(t *testing.T) {
	s := newInMemoryStateStore()
	sid, ver := uint64(0xA0), uint32(3)
	if err := s.Save(1, StateItem{
		Kind:     StateKindPendingRecovery,
		SecretID: &sid,
		Version:  &ver,
		Shares:   [][]byte{{1}},
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Same values, freshly allocated — as the library rebuilds them.
	sid2, ver2 := uint64(0xA0), uint32(3)
	got, ok, err := s.Load(1, StateKey{
		Kind:     StateKindPendingRecovery,
		SecretID: &sid2,
		Version:  &ver2,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !ok {
		t.Fatal("row not found: the map key compared pointers, not values")
	}
	if len(got.Shares) != 1 {
		t.Fatalf("wrong row loaded: %+v", got)
	}
}

// Recoveries of two different secrets at the same version must occupy
// separate rows.
func TestInMemoryStateStore_SeparatesConcurrentRecoveryTargets(t *testing.T) {
	s := newInMemoryStateStore()
	ver := uint32(1)
	sidA, sidB := uint64(0xA0), uint64(0xB0)
	for sid, shares := range map[*uint64][][]byte{
		&sidA: {{1}},
		&sidB: {{2}, {3}},
	} {
		if err := s.Save(1, StateItem{
			Kind: StateKindPendingRecovery, SecretID: sid, Version: &ver, Shares: shares,
		}); err != nil {
			t.Fatalf("Save: %v", err)
		}
	}

	got, ok, err := s.Load(1, StateKey{
		Kind: StateKindPendingRecovery, SecretID: &sidA, Version: &ver,
	})
	if err != nil || !ok {
		t.Fatalf("Load(A): ok=%v err=%v", ok, err)
	}
	if len(got.Shares) != 1 {
		t.Fatalf("vault A row was clobbered by vault B: %+v", got)
	}
}

var _ StateStore = (*inMemoryStateStore)(nil)

// inMemoryTransport buffers outbound (uri, protocol, message) tuples
// instead of performing network I/O — this task exercises construction
// and teardown only, so nothing ever drains the buffer.
type inMemoryTransport struct {
	mu   sync.Mutex
	sent []sentMessage
}

type sentMessage struct {
	uri      string
	protocol int32
	message  []byte
}

func newInMemoryTransport() *inMemoryTransport {
	return &inMemoryTransport{}
}

func (t *inMemoryTransport) Send(endpoints []Endpoint, message []byte) error {
	uri := endpoints[0].URI
	protocol := endpoints[0].Protocol
	_ = protocol
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sent = append(t.sent, sentMessage{uri, protocol, append([]byte(nil), message...)})
	return nil
}

var _ Transport = (*inMemoryTransport)(nil)

// newTestStores builds one full set of in-memory store doubles.
func newTestStores() (ChannelStore, ShareStore, SecretStore, UserSecretStore, StateStore, Transport) {
	return newInMemoryChannelStore(),
		newInMemoryShareStore(),
		newInMemorySecretStore(),
		newInMemoryUserSecretStore(),
		newInMemoryStateStore(),
		newInMemoryTransport()
}

// TestNew_ConstructsRealProtocolHandleAndCloses is the end-to-end
// validation of M3 Tasks 2-4: New assembles the six store/transport
// implementations into their C callback tables and drives a genuine
// derec_protocol_new round trip through the compiled derec-library
// dylib. A non-nil *DeRecProtocol with no error means the FFI accepted the
// JSON config and every callback pointer, and stored them into a
// live Rust-side protocol handle.
func TestNew_ConstructsRealProtocolHandleAndCloses(t *testing.T) {
	channel, share, secret, userSecret, state, transport := newTestStores()

	cfg := Config{
		SecretID: 1,
		DeRecProtocolConfig: DeRecProtocolConfig{
			OwnTransports: []TransportProtocolParam{{URI: "https://owner.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}},
			Threshold:     proto.Uint32(2),
		},
	}

	p, err := New(Stores{Channel: channel, Share: share, Secret: secret, UserSecret: userSecret, State: state}, transport, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if p == nil {
		t.Fatal("expected a non-nil DeRecProtocol")
	}

	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Close must be idempotent.
	if err := p.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// TestNew_TwoInstancesBothConstructAndClose builds two independent
// protocol instances back to back, proving the Task 4 shared-callback fix
// (purego.NewCallback registered once, reused across instances) holds
// under a real derec_protocol_new construction, not just the
// unit-level buildCallbacks tests in internal/native.
func TestNew_TwoInstancesBothConstructAndClose(t *testing.T) {
	channel1, share1, secret1, userSecret1, state1, transport1 := newTestStores()
	channel2, share2, secret2, userSecret2, state2, transport2 := newTestStores()

	cfg1 := Config{
		SecretID: 1,
		DeRecProtocolConfig: DeRecProtocolConfig{
			OwnTransports: []TransportProtocolParam{{URI: "https://owner-a.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}},
			Threshold:     proto.Uint32(2),
		},
	}
	cfg2 := Config{
		SecretID: 2,
		DeRecProtocolConfig: DeRecProtocolConfig{
			OwnTransports: []TransportProtocolParam{{URI: "https://owner-b.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}},
			Threshold:     proto.Uint32(2),
		},
	}

	p1, err := New(Stores{Channel: channel1, Share: share1, Secret: secret1, UserSecret: userSecret1, State: state1}, transport1, cfg1)
	if err != nil {
		t.Fatalf("New (instance 1): %v", err)
	}
	defer p1.Close()

	p2, err := New(Stores{Channel: channel2, Share: share2, Secret: secret2, UserSecret: userSecret2, State: state2}, transport2, cfg2)
	if err != nil {
		t.Fatalf("New (instance 2): %v", err)
	}
	defer p2.Close()

	if err := p1.Close(); err != nil {
		t.Fatalf("Close (instance 1): %v", err)
	}
	if err := p2.Close(); err != nil {
		t.Fatalf("Close (instance 2): %v", err)
	}
}

func TestNew_RequiresEveryStoreAndTransport(t *testing.T) {
	channel, share, secret, userSecret, state, transport := newTestStores()
	cfg := Config{
		SecretID: 1,
		DeRecProtocolConfig: DeRecProtocolConfig{
			OwnTransports: []TransportProtocolParam{{URI: "https://owner.example.com"}},
		},
	}

	cases := []struct {
		name string
		call func() (*DeRecProtocol, error)
	}{
		{"nil channelStore", func() (*DeRecProtocol, error) {
			return New(Stores{Channel: nil, Share: share, Secret: secret, UserSecret: userSecret, State: state}, transport, cfg)
		}},
		{"nil shareStore", func() (*DeRecProtocol, error) {
			return New(Stores{Channel: channel, Share: nil, Secret: secret, UserSecret: userSecret, State: state}, transport, cfg)
		}},
		{"nil secretStore", func() (*DeRecProtocol, error) {
			return New(Stores{Channel: channel, Share: share, Secret: nil, UserSecret: userSecret, State: state}, transport, cfg)
		}},
		{"nil userSecretStore", func() (*DeRecProtocol, error) {
			return New(Stores{Channel: channel, Share: share, Secret: secret, UserSecret: nil, State: state}, transport, cfg)
		}},
		{"nil stateStore", func() (*DeRecProtocol, error) {
			return New(Stores{Channel: channel, Share: share, Secret: secret, UserSecret: userSecret, State: nil}, transport, cfg)
		}},
		{"nil transport", func() (*DeRecProtocol, error) {
			return New(Stores{Channel: channel, Share: share, Secret: secret, UserSecret: userSecret, State: state}, nil, cfg)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.call()
			var de *derec.Error
			if !errors.As(err, &de) || de.Category != derec.CategoryInvalidInput || de.Code != derec.CodeInvalidInput {
				t.Fatalf("want the library's invalid-input error, got %v", err)
			}
		})
	}
}

// A threshold below 2 is a protocol decision: the SDK forwards it and the
// library refuses it. An unset threshold takes the library default.
func TestNew_ThresholdIsDecidedByTheLibrary(t *testing.T) {
	build := func(threshold *uint32) error {
		channel, share, secret, userSecret, state, transport := newTestStores()
		p, err := New(Stores{Channel: channel, Share: share, Secret: secret, UserSecret: userSecret, State: state}, transport, Config{
			SecretID: 1,
			DeRecProtocolConfig: DeRecProtocolConfig{
				OwnTransports: []TransportProtocolParam{{URI: "https://owner.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}},
				Threshold:     threshold,
			},
		})
		if err == nil {
			p.Close()
		}
		return err
	}

	for _, threshold := range []uint32{0, 1} {
		err := build(proto.Uint32(threshold))
		var derecErr *derec.Error
		if !errors.As(err, &derecErr) {
			t.Fatalf("threshold %d: expected a *derec.Error from the library, got %v", threshold, err)
		}
		if derecErr.Code != derec.CodeInvalidInput {
			t.Fatalf("threshold %d: got code %d, want CodeInvalidInput", threshold, derecErr.Code)
		}
	}

	if err := build(nil); err != nil {
		t.Fatalf("unset threshold must take the library default: %v", err)
	}
	if err := build(proto.Uint32(2)); err != nil {
		t.Fatalf("threshold 2: %v", err)
	}
}

// A node with no endpoint cannot be reached by any peer, so the library
// refuses to construct one; an absent or empty list reaches it unchanged.
func TestNew_EmptyOwnTransportsAreRefusedByTheLibrary(t *testing.T) {
	for _, own := range [][]TransportProtocolParam{nil, {}} {
		channel, share, secret, userSecret, state, transport := newTestStores()
		p, err := New(Stores{Channel: channel, Share: share, Secret: secret, UserSecret: userSecret, State: state}, transport, Config{
			SecretID: 1,
			DeRecProtocolConfig: DeRecProtocolConfig{
				OwnTransports: own,
			},
		})
		if err == nil {
			p.Close()
			t.Fatalf("own transports %v: expected the library to refuse the build", own)
		}
		var derecErr *derec.Error
		if !errors.As(err, &derecErr) {
			t.Fatalf("own transports %v: expected a *derec.Error from the library, got %v", own, err)
		}
		if derecErr.Code != derec.CodeInvalidInput {
			t.Fatalf("own transports %v: got code %d, want CodeInvalidInput", own, derecErr.Code)
		}
	}
}

// A stored value is forwarded to the library as the store returned it; the
// library is what refuses a shared key that is not 32 bytes.
func TestSecretStore_SharedKeyLengthIsCheckedByTheLibrary(t *testing.T) {
	channel, share, _, userSecret, state, transport := newTestStores()
	secrets := newInMemorySecretStore()
	p, err := New(Stores{Channel: channel, Share: share, Secret: secrets, UserSecret: userSecret, State: state}, transport, Config{
		SecretID: 1,
		DeRecProtocolConfig: DeRecProtocolConfig{
			OwnTransports: []TransportProtocolParam{{URI: "https://owner.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { p.Close() })

	const goodChannel, shortChannel = 7, 8
	if err := secrets.Save(1, goodChannel, SecretValue{Kind: SecretKindSharedKey, Bytes: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	if err := secrets.Save(1, shortChannel, SecretValue{Kind: SecretKindSharedKey, Bytes: make([]byte, 31)}); err != nil {
		t.Fatal(err)
	}

	if _, err := p.GetFingerprint(goodChannel); err != nil {
		t.Fatalf("32-byte shared key: %v", err)
	}
	_, err = p.GetFingerprint(shortChannel)
	var derecErr *derec.Error
	if !errors.As(err, &derecErr) {
		t.Fatalf("31-byte shared key: expected a *derec.Error from the library, got %v", err)
	}
}

// newTestProtocol builds a real protocol instance backed by in-memory store
// doubles, for exercising the M3 Task 6 handle-method bindings
// (GetFingerprint, VerifyFingerprint, SetOwnTransports,
// SetCommunicationInfo).
func newTestProtocol(t *testing.T) *DeRecProtocol {
	t.Helper()
	channel, share, secret, userSecret, state, transport := newTestStores()
	cfg := Config{
		SecretID: 1,
		DeRecProtocolConfig: DeRecProtocolConfig{
			OwnTransports: []TransportProtocolParam{{URI: "https://owner.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}},
			Threshold:     proto.Uint32(2),
		},
	}
	p, err := New(Stores{Channel: channel, Share: share, Secret: secret, UserSecret: userSecret, State: state}, transport, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

// TestSetOwnTransports_ValidHTTPSURI covers the happy path: a well-formed
// https URI is accepted and stored without contacting any peer.
func TestSetOwnTransports_ValidHTTPSURI(t *testing.T) {
	p := newTestProtocol(t)
	transports := []TransportProtocolParam{{URI: "https://owner-new.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}}
	if err := p.SetOwnTransports(transports); err != nil {
		t.Fatalf("SetOwnTransports: %v", err)
	}
}

// TestSetOwnTransports_ClosedProtocol asserts the closed-instance guard
// rejects the call instead of touching a freed handle.
func TestSetOwnTransports_ClosedProtocol(t *testing.T) {
	p := newTestProtocol(t)
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	transports := []TransportProtocolParam{{URI: "https://owner-new.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}}
	if err := p.SetOwnTransports(transports); err == nil {
		t.Fatal("expected an error on a closed protocol")
	}
}

// TestSetCommunicationInfo_ValidMap covers the happy path: a non-empty
// string map is JSON-encoded and accepted.
func TestSetCommunicationInfo_ValidMap(t *testing.T) {
	p := newTestProtocol(t)
	if err := p.SetCommunicationInfo(map[string]string{"name": "Owner"}); err != nil {
		t.Fatalf("SetCommunicationInfo: %v", err)
	}
}

// TestSetCommunicationInfo_EmptyMap covers the "no entries" convention:
// a nil/empty map must round-trip without the FFI's JSON parser ever
// seeing a `null` body (info_json_len == 0 short-circuits parsing on the
// Rust side).
func TestSetCommunicationInfo_EmptyMap(t *testing.T) {
	p := newTestProtocol(t)
	if err := p.SetCommunicationInfo(nil); err != nil {
		t.Fatalf("SetCommunicationInfo(nil): %v", err)
	}
	if err := p.SetCommunicationInfo(map[string]string{}); err != nil {
		t.Fatalf("SetCommunicationInfo(empty map): %v", err)
	}
}

// TestGetFingerprint_UnpairedChannel asserts the clean error path: a
// channel with no shared key (never paired) fails with a structured
// *derec.Error rather than crashing. The full get→verify round trip
// needs a genuinely paired channel, which this unit test cannot set up
// without driving the pairing flow end to end — that's covered by the
// Task 9 smoke test.
func TestGetFingerprint_UnpairedChannel(t *testing.T) {
	p := newTestProtocol(t)
	_, err := p.GetFingerprint(42)
	if err == nil {
		t.Fatal("expected an error for an unpaired channel")
	}
	var derecErr *derec.Error
	if !errors.As(err, &derecErr) {
		t.Fatalf("expected a *derec.Error, got %T: %v", err, err)
	}
}

// TestVerifyFingerprint_UnpairedChannel mirrors
// TestGetFingerprint_UnpairedChannel: verifying against a channel with no
// shared key must fail with an error instead of crashing.
func TestVerifyFingerprint_UnpairedChannel(t *testing.T) {
	p := newTestProtocol(t)
	if err := p.VerifyFingerprint(42, "not-a-real-fingerprint"); err == nil {
		t.Fatal("expected an error for an unpaired channel")
	}
}

// TestGetFingerprint_ClosedProtocol and TestVerifyFingerprint_ClosedProtocol
// assert the closed-instance guard rejects calls instead of touching a
// freed handle.
func TestGetFingerprint_ClosedProtocol(t *testing.T) {
	p := newTestProtocol(t)
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := p.GetFingerprint(42); err == nil {
		t.Fatal("expected an error on a closed protocol")
	}
}

func TestVerifyFingerprint_ClosedProtocol(t *testing.T) {
	p := newTestProtocol(t)
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := p.VerifyFingerprint(42, "fp"); err == nil {
		t.Fatal("expected an error on a closed protocol")
	}
}

// TestSetCommunicationInfo_ClosedProtocol asserts the closed-instance
// guard rejects the call instead of touching a freed handle.
func TestSetCommunicationInfo_ClosedProtocol(t *testing.T) {
	p := newTestProtocol(t)
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := p.SetCommunicationInfo(map[string]string{"name": "Owner"}); err == nil {
		t.Fatal("expected an error on a closed protocol")
	}
}

// TestNew_WithGeneratedReplicaID asserts a protocol builds with a replica id
// minted by derec.GenerateReplicaID.
func TestNew_WithGeneratedReplicaID(t *testing.T) {
	channel, share, secret, userSecret, state, transport := newTestStores()
	replicaID := derec.GenerateReplicaID()
	p, err := New(Stores{Channel: channel, Share: share, Secret: secret, UserSecret: userSecret, State: state}, transport, Config{
		SecretID: 1,
		DeRecProtocolConfig: DeRecProtocolConfig{
			OwnTransports: []TransportProtocolParam{{URI: "https://owner.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}},
			Threshold:     proto.Uint32(2),
			ReplicaID:     &replicaID,
		},
	})
	if err != nil {
		t.Fatalf("New with generated ReplicaID %d: %v", replicaID, err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

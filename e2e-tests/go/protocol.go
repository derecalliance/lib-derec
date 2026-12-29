// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

// Protocol-level e2e test: real *protocol.DeRecProtocol instances (Owner
// plus two Helpers), each backed by in-memory implementations of the six
// store/transport interfaces, driven through a genuine pairing ->
// protect-secret -> ShareStored flow over an in-process transport. Mirrors
// e2e-tests/rust/src/protocol.rs and packages/go/protocol/orchestrator_test.go,
// but as an external consumer: only the public
// github.com/derecalliance/lib-derec/packages/go/protocol package is
// imported, never packages/go/internal/....
package main

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/derecalliance/lib-derec/packages/go/derec"
	"github.com/derecalliance/lib-derec/packages/go/derecpb"
	"github.com/derecalliance/lib-derec/packages/go/primitives/discovery"
	"github.com/derecalliance/lib-derec/packages/go/protocol"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// protocolSecretID is the shared secret identity both peers configure —
// agreed out of band before pairing, mirroring
// e2e-tests/rust/src/protocol.rs's DEFAULT_TEST_SECRET_ID.
const protocolSecretID = uint64(0xDE2EC)

// -- In-memory store implementations, one per protocol.*Store interface --

// Two maps, mirroring the two primary keys the interface defines: a helper
// channel is unique per channelID, while a replica-group member is unique per
// replicaID and moves between channels during an admission handover.
type memChannelStore struct {
	mu      sync.Mutex
	helpers map[[2]uint64]protocol.HelperChannel
	members map[[2]uint64]protocol.ReplicaMember
	links   map[[2]uint64]map[uint64]struct{}
	// listHelpersTwice makes ListHelpers return every row twice, the shape
	// a store built on a join produces.
	listHelpersTwice bool
	// listNoReplicas makes ListReplicas return no row, the shape of a store
	// that lost the group's member rows.
	listNoReplicas bool
}

func newMemChannelStore() *memChannelStore {
	return &memChannelStore{
		helpers: make(map[[2]uint64]protocol.HelperChannel),
		members: make(map[[2]uint64]protocol.ReplicaMember),
		links:   make(map[[2]uint64]map[uint64]struct{}),
	}
}

func (s *memChannelStore) Load(secretID, channelID, replicaID uint64) (protocol.ChannelRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if replicaID == 0 {
		h, ok := s.helpers[[2]uint64{secretID, channelID}]
		if !ok {
			return protocol.ChannelRecord{}, false, nil
		}
		return protocol.ChannelRecord{Helper: &h}, true, nil
	}
	m, ok := s.members[[2]uint64{secretID, replicaID}]
	if !ok {
		return protocol.ChannelRecord{}, false, nil
	}
	return protocol.ChannelRecord{Replica: &m}, true, nil
}

func (s *memChannelStore) Save(secretID uint64, record protocol.ChannelRecord) error {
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

func (s *memChannelStore) SaveMany(secretID uint64, records []protocol.ChannelRecord) error {
	for _, r := range records {
		if err := s.Save(secretID, r); err != nil {
			return err
		}
	}
	return nil
}

func (s *memChannelStore) Remove(secretID, channelID, replicaID uint64) (bool, error) {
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

func (s *memChannelStore) RemoveMany(secretID uint64, queries []protocol.ChannelQuery) error {
	for _, q := range queries {
		if _, err := s.Remove(secretID, q.ChannelID, q.ReplicaID); err != nil {
			return err
		}
	}
	return nil
}

func (s *memChannelStore) ListHelpers(secretID uint64, filter protocol.HelperFilter) ([]protocol.HelperChannel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []protocol.HelperChannel
	for key, h := range s.helpers {
		if key[0] == secretID && filter.Matches(h.ChannelID, h.Status, h.PeerRole) {
			out = append(out, h)
		}
	}
	if s.listHelpersTwice {
		out = append(out, out...)
	}
	return out, nil
}

func (s *memChannelStore) ListReplicas(secretID uint64, filter protocol.ReplicaFilter) ([]protocol.ReplicaMember, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listNoReplicas {
		return nil, nil
	}
	var out []protocol.ReplicaMember
	for key, m := range s.members {
		if key[0] == secretID && filter.Matches(m.ReplicaID, m.Status, m.Role) {
			out = append(out, m)
		}
	}
	return out, nil
}

func (s *memChannelStore) LinkChannel(secretID, a, b uint64) error {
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

func (s *memChannelStore) LinkedChannels(secretID, channelID uint64) ([]uint64, error) {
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

var _ protocol.ChannelStore = (*memChannelStore)(nil)

type secretStoreKey struct {
	secretID  uint64
	channelID uint64
	kind      protocol.SecretKind
}

type memSecretStore struct {
	mu   sync.Mutex
	data map[secretStoreKey]protocol.SecretValue
	// loadManyCalls records the channelIDs of every LoadMany call, in order,
	// and loadManyKinds the kind each of those calls asked for.
	loadManyCalls [][]uint64
	loadManyKinds []protocol.SecretKind
	// pairingSecretFor lists the channels whose SharedKey requests are
	// answered with a record of kind PairingSecret.
	pairingSecretFor map[uint64]bool
}

func newMemSecretStore() *memSecretStore {
	return &memSecretStore{data: make(map[secretStoreKey]protocol.SecretValue)}
}

func (s *memSecretStore) Load(secretID, channelID uint64, kind protocol.SecretKind) (protocol.SecretValue, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[secretStoreKey{secretID, channelID, kind}]
	if ok && kind == protocol.SecretKindSharedKey && s.pairingSecretFor[channelID] {
		v.Kind = protocol.SecretKindPairingSecret
	}
	return v, ok, nil
}

func (s *memSecretStore) LoadMany(secretID uint64, channelIDs []uint64, kind protocol.SecretKind) ([]*protocol.SecretValue, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadManyCalls = append(s.loadManyCalls, append([]uint64(nil), channelIDs...))
	s.loadManyKinds = append(s.loadManyKinds, kind)
	out := make([]*protocol.SecretValue, len(channelIDs))
	for i, c := range channelIDs {
		if v, ok := s.data[secretStoreKey{secretID, c, kind}]; ok {
			if kind == protocol.SecretKindSharedKey && s.pairingSecretFor[c] {
				v.Kind = protocol.SecretKindPairingSecret
			}
			out[i] = &v
		}
	}
	return out, nil
}

func (s *memSecretStore) Save(secretID, channelID uint64, value protocol.SecretValue) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[secretStoreKey{secretID, channelID, value.Kind}] = value
	return nil
}

func (s *memSecretStore) SaveMany(secretID uint64, entries []protocol.SecretValueEntry) error {
	for _, e := range entries {
		if err := s.Save(secretID, e.ChannelID, e.Value); err != nil {
			return err
		}
	}
	return nil
}

func (s *memSecretStore) Remove(secretID, channelID uint64, kind protocol.SecretKind) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, secretStoreKey{secretID, channelID, kind})
	return nil
}

func (s *memSecretStore) RemoveMany(secretID uint64, entries []protocol.SecretEntry) error {
	for _, e := range entries {
		if err := s.Remove(secretID, e.ChannelID, e.Kind); err != nil {
			return err
		}
	}
	return nil
}

var _ protocol.SecretStore = (*memSecretStore)(nil)

type shareStoreKey struct {
	channelID uint64
	secretID  uint64
	version   uint32
}

type memShareStore struct {
	mu   sync.Mutex
	data map[shareStoreKey]protocol.Share

	// refuseSaves / refuseVerifications refuse with RefusalTooFrequent, the
	// way an application's rate limit would.
	refuseSaves         bool
	refuseVerifications bool

	// failSaves fails every save with a plain error, the way an unavailable
	// storage backend would.
	failSaves bool

	// failNextRemoveChannel fails the next RemoveChannel with a plain error,
	// once.
	failNextRemoveChannel bool

	removeVersionsCalls []removeVersionsCall
}

// removeVersionsCall is one RemoveVersions call as the store received it.
type removeVersionsCall struct {
	secretID  uint64
	channelID uint64
	versions  []uint32
}

func newMemShareStore() *memShareStore {
	return &memShareStore{data: make(map[shareStoreKey]protocol.Share)}
}

func (s *memShareStore) matches(secretID uint64, channelIDs map[uint64]struct{}, versions map[uint32]struct{}) []protocol.ShareEntry {
	var out []protocol.ShareEntry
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
		out = append(out, protocol.ShareEntry{ChannelID: k.channelID, Share: share})
	}
	return out
}

func sharesOf(entries []protocol.ShareEntry) []protocol.Share {
	out := make([]protocol.Share, len(entries))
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

func (s *memShareStore) Load(secretID, channelID uint64, versions []uint32) ([]protocol.Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sharesOf(s.matches(secretID, map[uint64]struct{}{channelID: {}}, toSet(versions))), nil
}

func (s *memShareStore) LoadMany(secretID uint64, channelIDs []uint64, versions []uint32) ([]protocol.ShareEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.matches(secretID, toSet(channelIDs), toSet(versions)), nil
}

func (s *memShareStore) LoadAll(secretID uint64, channelIDs []uint64) ([]protocol.Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sharesOf(s.matches(secretID, toSet(channelIDs), nil)), nil
}

func (s *memShareStore) LatestVersion(secretID uint64) (uint32, bool, error) {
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

func (s *memShareStore) Save(secretID, channelID uint64, share protocol.Share) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refuseSaves {
		return &protocol.ShareStoreRefusedError{Refusal: protocol.RefusalTooFrequent}
	}
	if s.failSaves {
		return errors.New("share backend unavailable")
	}
	// Keyed by the partition, which is what every read here filters by.
	// share.SecretID names the Owner's secret and differs from the partition
	// whenever this peer is a Helper, so keying on it would put rows where no
	// read looks.
	s.data[shareStoreKey{channelID, secretID, share.Version}] = share
	return nil
}

func (s *memShareStore) SaveMany(secretID uint64, entries []protocol.ShareEntry) error {
	for _, e := range entries {
		if err := s.Save(secretID, e.ChannelID, e.Share); err != nil {
			return err
		}
	}
	return nil
}

func (s *memShareStore) RemoveChannel(secretID, channelID uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failNextRemoveChannel {
		s.failNextRemoveChannel = false
		return errors.New("share backend unavailable")
	}
	for k := range s.data {
		if k.channelID == channelID && k.secretID == secretID {
			delete(s.data, k)
		}
	}
	return nil
}

func (s *memShareStore) RemoveVersions(secretID, channelID uint64, versions []uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeVersionsCalls = append(s.removeVersionsCalls, removeVersionsCall{secretID, channelID, append([]uint32(nil), versions...)})
	for _, v := range versions {
		delete(s.data, shareStoreKey{channelID, secretID, v})
	}
	return nil
}

func (s *memShareStore) RemoveVersionsMany(secretID uint64, entries []protocol.ShareVersionsEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range entries {
		s.removeVersionsCalls = append(s.removeVersionsCalls, removeVersionsCall{secretID, e.ChannelID, append([]uint32(nil), e.Versions...)})
		for _, v := range e.Versions {
			delete(s.data, shareStoreKey{e.ChannelID, secretID, v})
		}
	}
	return nil
}

// storedVersions returns, sorted, every version stored for secretID.
func (s *memShareStore) storedVersions(secretID uint64) []uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var versions []uint32
	for k := range s.data {
		if k.secretID == secretID {
			versions = append(versions, k.version)
		}
	}
	slices.Sort(versions)
	return versions
}

func (s *memShareStore) RecordVerification(secretID, channelID uint64, version uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refuseVerifications {
		return &protocol.ShareStoreRefusedError{Refusal: protocol.RefusalTooFrequent}
	}
	return nil
}

var _ protocol.ShareStore = (*memShareStore)(nil)

type memUserSecretStore struct {
	mu   sync.Mutex
	data map[uint64]protocol.UserSecrets
}

func newMemUserSecretStore() *memUserSecretStore {
	return &memUserSecretStore{data: make(map[uint64]protocol.UserSecrets)}
}

func (s *memUserSecretStore) LoadLatest(secretID uint64) (protocol.UserSecrets, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[secretID]
	return v, ok, nil
}

func (s *memUserSecretStore) SaveLatest(secretID uint64, value protocol.UserSecrets) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[secretID] = value
	return nil
}

func (s *memUserSecretStore) Remove(secretID uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, secretID)
	return nil
}

var _ protocol.UserSecretStore = (*memUserSecretStore)(nil)

type memStateStore struct {
	mu   sync.Mutex
	data map[uint64]map[string]protocol.StateItem
}

// stateKeyID renders a StateKey as a comparable value. StateKey cannot key a
// map directly: its ChannelID/SecretID/Version fields are pointers, which Go
// compares by address, so a key rebuilt for Load would never match the one
// Save derived from item.Key().
func stateKeyID(k protocol.StateKey) string {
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

func newMemStateStore() *memStateStore {
	return &memStateStore{data: make(map[uint64]map[string]protocol.StateItem)}
}

func (s *memStateStore) Save(secretID uint64, item protocol.StateItem) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data[secretID] == nil {
		s.data[secretID] = make(map[string]protocol.StateItem)
	}
	s.data[secretID][stateKeyID(item.Key())] = item
	return nil
}

func (s *memStateStore) SaveMany(secretID uint64, items []protocol.StateItem) error {
	for _, item := range items {
		if err := s.Save(secretID, item); err != nil {
			return err
		}
	}
	return nil
}

func (s *memStateStore) Load(secretID uint64, key protocol.StateKey) (protocol.StateItem, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.data[secretID][stateKeyID(key)]
	return item, ok, nil
}

func (s *memStateStore) Remove(secretID uint64, key protocol.StateKey) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := stateKeyID(key)
	_, existed := s.data[secretID][id]
	delete(s.data[secretID], id)
	return existed, nil
}

func (s *memStateStore) RemoveMany(secretID uint64, keys []protocol.StateKey) error {
	for _, k := range keys {
		if _, err := s.Remove(secretID, k); err != nil {
			return err
		}
	}
	return nil
}

func (s *memStateStore) LoadAll(secretID uint64, kind protocol.StateKind) ([]protocol.StateItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []protocol.StateItem
	for _, item := range s.data[secretID] {
		if item.Kind == kind {
			out = append(out, item)
		}
	}
	return out, nil
}

var _ protocol.StateStore = (*memStateStore)(nil)

// outboxEntry is one buffered outbound message: destination URI plus the
// wire-encoded envelope bytes.
type outboxEntry struct {
	uri     string
	message []byte
}

// memTransport buffers outbound (uri, message) pairs instead of performing
// network I/O: Send appends to the outbox, drain retrieves and clears it.
//
// The library hands over every endpoint the peer advertised, filtered but
// unranked, and delivery to any one of them is success. A real transport
// would try them in order and fall back; buffering the first is enough here.
type memTransport struct {
	mu     sync.Mutex
	outbox []outboxEntry
	// failing holds the URIs every send to fails, the way a broken link to
	// one peer would while the others stay healthy.
	failing map[string]bool
	// deliveredButFailing holds the URIs every send to delivers and still
	// fails, the way a send that timed out after the peer received it does.
	deliveredButFailing map[string]bool
	// offered records how many endpoints each send was offered, in send order.
	offered []int
}

func newMemTransport() *memTransport {
	return &memTransport{failing: make(map[string]bool), deliveredButFailing: make(map[string]bool)}
}

// failURI makes every later send to uri fail.
func (t *memTransport) failURI(uri string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.failing[uri] = true
}

// deliverButFailURI makes every later send to uri deliver the message and
// still fail.
func (t *memTransport) deliverButFailURI(uri string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.deliveredButFailing[uri] = true
}

func (t *memTransport) Send(endpoints []protocol.Endpoint, message []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.offered = append(t.offered, len(endpoints))
	if len(endpoints) == 0 {
		return errors.New("transport: send called with no endpoints")
	}
	if t.failing[endpoints[0].URI] {
		return errors.New("transport: simulated failure")
	}
	t.outbox = append(t.outbox, outboxEntry{uri: endpoints[0].URI, message: append([]byte(nil), message...)})
	if t.deliveredButFailing[endpoints[0].URI] {
		return errors.New("transport: simulated failure after delivery")
	}
	return nil
}

func (t *memTransport) drain() []outboxEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.outbox
	t.outbox = nil
	return out
}

// takeOffered returns how many endpoints each send since the last call was
// offered.
func (t *memTransport) takeOffered() []int {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.offered
	t.offered = nil
	return out
}

var _ protocol.Transport = (*memTransport)(nil)

// peer bundles a protocol instance with the metadata needed to route
// messages to it (its own advertised transport URI) and the concrete store
// doubles backing it, so the e2e test can assert directly on what a store
// actually persisted.
type peer struct {
	label        string
	uri          string
	proto        *protocol.DeRecProtocol
	transport    *memTransport
	shareStore   *memShareStore
	channelStore *memChannelStore
	secretStore  *memSecretStore
	userSecrets  *memUserSecretStore
	stateStore   *memStateStore
}

func newPeer(label, uri string, threshold uint32) *peer {
	return newPeerWithReplicaID(label, uri, threshold, nil)
}

func newPeerWithReplicaID(label, uri string, threshold uint32, replicaID *uint64) *peer {
	p, err := newPeerWithConfig(label, uri, protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold: proto.Uint32(threshold),
			ReplicaID: replicaID,
		},
	})
	must(err, fmt.Sprintf("protocol.New(%s)", label))
	return p
}

// newPeerWithConfig builds a peer from cfg, filling in the shared secret id
// and an HTTPS own transport at uri, and returns protocol.New's error as is.
func newPeerWithConfig(label, uri string, cfg protocol.Config) (*peer, error) {
	cfg.SecretID = protocolSecretID
	cfg.OwnTransports = []protocol.TransportProtocolParam{{URI: uri, Protocol: int32(derecpb.Protocol_HTTPS)}}
	return newPeerFromConfig(label, cfg)
}

// newPeerFromConfig builds a peer from cfg as given, addressed by its first
// own transport, and returns protocol.New's error as is.
func newPeerFromConfig(label string, cfg protocol.Config) (*peer, error) {
	channelStore := newMemChannelStore()
	shareStore := newMemShareStore()
	secretStore := newMemSecretStore()
	userSecretStore := newMemUserSecretStore()
	stateStore := newMemStateStore()
	transport := newMemTransport()

	uri := ""
	if len(cfg.OwnTransports) > 0 {
		uri = cfg.OwnTransports[0].URI
	}
	p, err := protocol.New(protocol.Stores{Channel: channelStore, Share: shareStore, Secret: secretStore, UserSecret: userSecretStore, State: stateStore}, transport, cfg)
	if err != nil {
		return nil, err
	}

	return &peer{
		label:        label,
		uri:          uri,
		proto:        p,
		transport:    transport,
		shareStore:   shareStore,
		channelStore: channelStore,
		secretStore:  secretStore,
		userSecrets:  userSecretStore,
		stateStore:   stateStore,
	}, nil
}

func (p *peer) drain() []outboxEntry {
	return p.transport.drain()
}

// deliver feeds bytes to peer.proto.Process, then satisfies every emitted
// ActionRequired via peer.proto.Accept — mirroring the `deliver` helper in
// e2e-tests/rust/src/protocol.rs. Returns every event produced by Process
// and the follow-up Accept calls.
func deliver(p *peer, bytes []byte) []protocol.Event {
	collected, err := p.proto.Process(bytes)
	must(err, fmt.Sprintf("[%s] Process()", p.label))

	for i := 0; i < len(collected); i++ {
		if collected[i].Type != protocol.EventTypeActionRequired {
			continue
		}
		acceptEvents, err := p.proto.Accept(collected[i].Action)
		must(err, fmt.Sprintf("[%s] Accept()", p.label))
		collected = append(collected, acceptEvents...)
	}
	return collected
}

// pump drains `from`'s outbox and delivers each message to whichever peer's
// own URI matches the destination, recursively transporting any replies
// until the network is quiescent — mirroring `pump` in
// e2e-tests/rust/src/protocol.rs.
func pump(from, to *peer) []protocol.Event {
	var allEvents []protocol.Event
	pending := from.drain()

	for len(pending) > 0 {
		entry := pending[0]
		pending = pending[1:]

		var target *peer
		switch entry.uri {
		case to.uri:
			target = to
		case from.uri:
			target = from
		default:
			fail("no peer for destination uri %s (have %s / %s)", entry.uri, from.uri, to.uri)
		}

		events := deliver(target, entry.message)
		pending = append(pending, target.drain()...)
		allEvents = append(allEvents, events...)
	}

	return allEvents
}

// pumpMany is the multi-peer variant of pump, for flows that fan out to
// more than one participant in a single round (e.g. Owner -> several
// Helpers) — mirroring `pump_many` in e2e-tests/rust/src/protocol.rs.
func pumpMany(peers []*peer) []protocol.Event {
	var allEvents []protocol.Event

	type routed struct {
		target *peer
		entry  outboxEntry
	}

	for {
		var work []routed
		for _, src := range peers {
			for _, entry := range src.drain() {
				var target *peer
				for _, p := range peers {
					if p.uri == entry.uri {
						target = p
						break
					}
				}
				if target == nil {
					fail("no peer for destination uri %s", entry.uri)
				}
				work = append(work, routed{target: target, entry: entry})
			}
		}
		if len(work) == 0 {
			break
		}
		for _, w := range work {
			allEvents = append(allEvents, deliver(w.target, w.entry.message)...)
		}
	}

	return allEvents
}

// pairPeers drives a full pairing handshake — Owner creates a contact,
// Helper starts pairing from it, and bytes are pumped both ways until both
// sides report PairingCompleted — mirroring `pair` in
// e2e-tests/rust/src/protocol.rs. Returns the long-term channel_id both
// peers rotated to.
func pairPeers(owner, helper *peer, pairingChannelID uint64) uint64 {
	return pairPeersWithMode(owner, helper, pairingChannelID, protocol.ContactModeInlineKeys)
}

// pairPeersWithMode is pairPeers over any contact mode.
//
// HashedKeys and NoKeys insert a PrePair round-trip before the handshake
// proper: the scanner asks for the real keys, and the contact creator either
// republishes the ones it committed to (HashedKeys) or generates them on the
// spot (NoKeys). pump follows the chain, so the extra legs need no special
// handling here — only the mode the contact is minted with differs.
func pairPeersWithMode(owner, helper *peer, pairingChannelID uint64, mode protocol.ContactMode) uint64 {
	contact, err := owner.proto.CreateContact(&pairingChannelID, mode, nil)
	must(err, "owner.CreateContact")
	assertTrue(contact.ChannelID == pairingChannelID, "CreateContact.ChannelID = %d, want %d", contact.ChannelID, pairingChannelID)

	startEvents, err := helper.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:                  protocol.SenderKindHelper,
		Contact:               contact.ContactBytes,
		PeerCommunicationInfo: map[string]string{"name": "helper"},
	})
	must(err, "helper.Start(Pairing)")

	var sawPairingStarted bool
	for _, ev := range startEvents {
		assertTrue(ev.Type != protocol.EventTypePairingCompleted, "PairingCompleted must not appear in Start(Pairing) — it fires from Process() after the peer round-trip")
		if ev.Type == protocol.EventTypePairingStarted {
			sawPairingStarted = true
			assertTrue(ev.ChannelID == pairingChannelID, "PairingStarted.ChannelID = %d, want %d", ev.ChannelID, pairingChannelID)
			assertTrue(ev.Kind == protocol.SenderKindHelper, "PairingStarted.Kind = %d, want %d (Helper)", ev.Kind, protocol.SenderKindHelper)
		}
	}
	assertTrue(sawPairingStarted, "Start(Pairing) must emit PairingStarted")

	helperToOwner := pump(helper, owner)
	ownerToHelper := pump(owner, helper)

	var completions []protocol.Event
	for _, ev := range helperToOwner {
		if ev.Type == protocol.EventTypePairingCompleted {
			completions = append(completions, ev)
		}
	}
	for _, ev := range ownerToHelper {
		if ev.Type == protocol.EventTypePairingCompleted {
			completions = append(completions, ev)
		}
	}
	assertTrue(len(completions) >= 2, "expected PairingCompleted on both sides, got %d", len(completions))

	newChannelID := completions[0].ChannelID

	for _, ev := range completions {
		assertTrue(ev.PairingChannelID == pairingChannelID, "PairingCompleted.PairingChannelID = %d, want %d (the transient contact channel_id)", ev.PairingChannelID, pairingChannelID)
		cid := ev.ChannelID
		assertTrue(cid == newChannelID, "both peers must rotate to the same long-term channel_id: got %d and %d", cid, newChannelID)
		for key := range ev.PeerCommunicationInfo {
			assertTrue(!strings.HasPrefix(key, "derec."), "PairingCompleted.PeerCommunicationInfo must omit the reserved derec.* entries, got %q", key)
		}
	}

	return newChannelID
}

// runProtocol is the M3-parity payoff flow: real DeRecProtocol instances
// (Owner + two Helpers), each with its own in-memory stores and an
// in-process transport, driven through a genuine pairing ->
// protect-secret -> share-stored flow. Two Helpers, not one: the builder
// rejects Threshold < 2, and the sharing handler only VSS-splits shares
// once the Helpers' total subshares reach the threshold — with no
// weighted Helper that means helpers.len() >= threshold, so a single
// Helper would never observe a real ShareStored event.
// runEveryContactModePairs proves this SDK can pair over all three contact
// modes. It only ever exercised InlineKeys, so the two modes with a PrePair
// leg — the ones where the wire choreography actually differs — were never
// driven from Go at all. It then refuses a HashedKeys contact whose binding
// hash was tampered with and a NoKeys PrePair naming another nonce. Mirrors
// run_hashed_keys_pairing_flow and run_no_keys_pairing_flow in
// e2e-tests/rust/src/protocol.rs.
func runEveryContactModePairs() {
	fmt.Println("=== Protocol contact-mode pairing test ===")

	const threshold = 2
	modes := []struct {
		name string
		mode protocol.ContactMode
	}{
		{"InlineKeys", protocol.ContactModeInlineKeys},
		{"HashedKeys", protocol.ContactModeHashedKeys},
		{"NoKeys", protocol.ContactModeNoKeys},
	}

	for i, m := range modes {
		owner := newPeer("owner", fmt.Sprintf("https://owner-%d.example.com", i), threshold)
		helper := newPeer("helper", fmt.Sprintf("https://helper-%d.example.com", i), threshold)

		channelID := pairPeersWithMode(owner, helper, uint64(900+i), m.mode)
		assertTrue(channelID != uint64(900+i),
			"%s: both peers must rotate off the transient pairing id", m.name)

		// The strongest end-to-end check: the handshake converged on one key.
		ownerKey, ok, err := owner.secretStore.Load(protocolSecretID, channelID, 0)
		must(err, fmt.Sprintf("%s owner secretStore.Load", m.name))
		assertTrue(ok, "%s: owner must hold a shared key", m.name)
		helperKey, ok, err := helper.secretStore.Load(protocolSecretID, channelID, 0)
		must(err, fmt.Sprintf("%s helper secretStore.Load", m.name))
		assertTrue(ok, "%s: helper must hold a shared key", m.name)
		assertTrue(bytes.Equal(ownerKey.Bytes, helperKey.Bytes),
			"%s: owner and helper shared keys must match", m.name)

		// NoKeys stores the contact on the creator so it can authenticate the
		// PrePairRequest by nonce. Once the handshake has rekeyed that row is
		// spent and must not survive — it used to.
		_, stranded, err := owner.secretStore.Load(protocolSecretID, uint64(900+i), 2)
		must(err, fmt.Sprintf("%s owner transient contact lookup", m.name))
		assertTrue(!stranded,
			"%s: the transient PairingContact must not outlive the handshake", m.name)

		// The gate. NoKeys inlines neither the keys nor a commitment to them,
		// so nothing binds what arrived over the plaintext PrePair leg to the
		// contact delivered out of band. Both sides hold the channel Pending
		// until the fingerprints are compared; the other two modes are usable
		// straight away.
		wantStatus := protocol.ChannelStatusPaired
		if m.mode == protocol.ContactModeNoKeys {
			wantStatus = protocol.ChannelStatusPending
		}
		for _, side := range []struct {
			label string
			peer  *peer
		}{{"owner", owner}, {"helper", helper}} {
			rec, ok, err := side.peer.channelStore.Load(protocolSecretID, channelID, 0)
			must(err, fmt.Sprintf("%s %s channelStore.Load", m.name, side.label))
			assertTrue(ok, "%s: %s must hold the channel", m.name, side.label)
			assertTrue(rec.Helper.Status == wantStatus,
				"%s: %s channel status = %v, want %v", m.name, side.label, rec.Helper.Status, wantStatus)
		}

		if m.mode == protocol.ContactModeNoKeys {
			ownerFP, err := owner.proto.GetFingerprint(channelID)
			must(err, "owner GetFingerprint")
			helperFP, err := helper.proto.GetFingerprint(channelID)
			must(err, "helper GetFingerprint")
			assertTrue(ownerFP == helperFP, "both sides must derive one fingerprint")

			must(owner.proto.VerifyFingerprint(channelID, helperFP), "owner VerifyFingerprint")
			must(helper.proto.VerifyFingerprint(channelID, ownerFP), "helper VerifyFingerprint")

			for _, side := range []struct {
				label string
				peer  *peer
			}{{"owner", owner}, {"helper", helper}} {
				rec, ok, err := side.peer.channelStore.Load(protocolSecretID, channelID, 0)
				must(err, fmt.Sprintf("%s channelStore.Load after verify", side.label))
				assertTrue(ok, "%s must still hold the channel", side.label)
				assertTrue(rec.Helper.Status == protocol.ChannelStatusPaired,
					"%s: a confirmed NoKeys channel must be Paired, got %v", side.label, rec.Helper.Status)
			}
			fmt.Println("  NoKeys held Pending until the fingerprint confirmed it  ✓")
		}

		fmt.Printf("  %s paired → channel_id=%d, shared_key=%dB, no transient state left  ✓\n",
			m.name, channelID, len(ownerKey.Bytes))
	}

	// A HashedKeys contact commits to the creator's keys; keys that do not
	// open the commitment are refused by the scanner.
	owner := newPeer("owner", "https://owner-hash-tampered.example.com", threshold)
	helper := newPeer("helper", "https://helper-hash-tampered.example.com", threshold)
	defer owner.proto.Close()
	defer helper.proto.Close()
	hashedChannel := uint64(910)
	hashed, err := owner.proto.CreateContact(&hashedChannel, protocol.ContactModeHashedKeys, nil)
	must(err, "owner CreateContact(HashedKeys)")
	var hashedContact derecpb.ContactMessage
	must(proto.Unmarshal(hashed.ContactBytes, &hashedContact), "decode the HashedKeys contact")
	assertTrue(len(hashedContact.ContactBindingHash) != 0, "a HashedKeys contact must carry a binding hash")
	assertTrue(hashedContact.MlkemEncapsulationKey == nil && hashedContact.EciesPublicKey == nil,
		"a HashedKeys contact must not carry inline public keys")
	hashedContact.ContactBindingHash[0] ^= 0xFF
	tampered, err := proto.Marshal(&hashedContact)
	must(err, "encode the tampered contact")
	_, err = helper.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{Kind: protocol.SenderKindHelper, Contact: tampered})
	must(err, "helper Start(Pairing, tampered HashedKeys)")
	prePairRequest := helper.drain()
	assertTrue(len(prePairRequest) == 1, "the helper must send exactly one PrePairRequest, got %d", len(prePairRequest))
	deliver(owner, prePairRequest[0].message)
	prePairResponse := owner.drain()
	assertTrue(len(prePairResponse) == 1, "the owner must send exactly one PrePairResponse, got %d", len(prePairResponse))
	_, err = helper.proto.Process(prePairResponse[0].message)
	var hashErr *derec.Error
	assertTrue(errors.As(err, &hashErr) && hashErr.Code == derec.CodePrepairHashMismatch,
		"a tampered binding hash must fail Process with CodePrepairHashMismatch, got %v", err)
	fmt.Println("  HashedKeys with a tampered binding hash → Process fails with CodePrepairHashMismatch  ✓")

	// A request without the contact's nonce comes from someone who never saw
	// the contact: it is refused on arrival, before the application is asked.
	creator := newPeer("owner", "https://owner-nonce.example.com", threshold)
	scanner := newPeer("helper", "https://helper-nonce.example.com", threshold)
	defer creator.proto.Close()
	defer scanner.proto.Close()
	noKeysChannel, realNonce := uint64(9999), uint64(8888)
	noKeys, err := creator.proto.CreateContact(&noKeysChannel, protocol.ContactModeNoKeys, &realNonce)
	must(err, "owner CreateContact(NoKeys)")
	var noKeysContact derecpb.ContactMessage
	must(proto.Unmarshal(noKeys.ContactBytes, &noKeysContact), "decode the NoKeys contact")
	noKeysContact.Nonce = 7777
	wrongNonce, err := proto.Marshal(&noKeysContact)
	must(err, "encode the contact with another nonce")
	_, err = scanner.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{Kind: protocol.SenderKindHelper, Contact: wrongNonce})
	must(err, "helper Start(Pairing, NoKeys with another nonce)")
	prePair := scanner.drain()
	assertTrue(len(prePair) == 1, "the helper must send exactly one PrePairRequest, got %d", len(prePair))
	_, err = creator.proto.Process(prePair[0].message)
	var nonceErr *derec.Error
	assertTrue(errors.As(err, &nonceErr) && nonceErr.Category == derec.CategoryPairing && nonceErr.Code == derec.CodeProtocolViolation,
		"a PrePair with another nonce must be refused with CategoryPairing/CodeProtocolViolation, got %v", err)
	assertTrue(len(creator.drain()) == 0, "a refused PrePair publishes no keys")
	fmt.Println("  NoKeys PrePair with another nonce → Process refuses it (CodeProtocolViolation); nothing sent  ✓")

	fmt.Println("Protocol contact-mode pairing test passed.")
}

func runProtocol() {
	fmt.Println("=== Protocol pairing + protect-secret flow test ===")

	const threshold = 2

	owner := newPeer("owner", "https://owner.example.com", threshold)
	helperA := newPeer("helper-a", "https://helper-a.example.com", threshold)
	helperB := newPeer("helper-b", "https://helper-b.example.com", threshold)

	// Tick before anything is in flight: proves the symbol resolves through
	// purego (a registration failure only surfaces at call time) and that an
	// idle protocol is a safe thing for a scheduler to poke.
	idleEvents, err := owner.proto.Tick()
	must(err, "owner.Tick on an idle protocol")
	assertTrue(len(idleEvents) == 0, "idle Tick must produce no events, got %d", len(idleEvents))
	fmt.Println("  Tick on an idle protocol returns no events  ✓")

	channelA := pairPeers(owner, helperA, 1)
	channelB := pairPeers(owner, helperB, 2)
	assertTrue(channelA != 1 && channelB != 2, "long-term channel_id must differ from the transient pairing id (got channelA=%d, channelB=%d)", channelA, channelB)

	for _, check := range []struct {
		label string
		store *memChannelStore
		cid   uint64
	}{
		{"owner/channelA", owner.channelStore, channelA},
		{"helper-a/channelA", helperA.channelStore, channelA},
		{"owner/channelB", owner.channelStore, channelB},
		{"helper-b/channelB", helperB.channelStore, channelB},
	} {
		_, ok, err := check.store.Load(protocolSecretID, check.cid, 0)
		must(err, fmt.Sprintf("%s channelStore.Load", check.label))
		assertTrue(ok, "%s channelStore must have the paired channel", check.label)
	}

	ownerFP, err := owner.proto.GetFingerprint(channelA)
	must(err, "owner.GetFingerprint(channelA)")
	helperAFP, err := helperA.proto.GetFingerprint(channelA)
	must(err, "helperA.GetFingerprint(channelA)")
	assertTrue(ownerFP == helperAFP, "owner and helper-a fingerprints must match: %q vs %q", ownerFP, helperAFP)

	fmt.Println("  pairing: two channels paired, fingerprints match ✓")

	owner.secretStore.loadManyCalls, owner.secretStore.loadManyKinds = nil, nil
	secretData := []byte("super-secret-value")
	description := "e2e-test distribution"
	protectEvents, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets:     []protocol.UserSecret{{ID: []byte{1, 2, 3}, Name: "e2e-test secret", Data: secretData}},
		Description: &description,
	})
	must(err, "owner.Start(ProtectSecret)")

	// The broadcast reads its channel keys in batches rather than one Load per
	// channel: one SecretStore.LoadMany for every helper's SharedKey, then one
	// for every helper's KeyRing.
	keyCalls, keyKinds := owner.secretStore.loadManyCalls, owner.secretStore.loadManyKinds
	assertTrue(slices.Equal(keyKinds, []protocol.SecretKind{protocol.SecretKindSharedKey, protocol.SecretKindKeyRing}),
		"ProtectSecret broadcast must call SecretStore.LoadMany once per kind (SharedKey, KeyRing), got kinds %v for calls %v", keyKinds, keyCalls)
	for _, call := range keyCalls {
		assertTrue(len(call) == 2 && slices.Contains(call, channelA) && slices.Contains(call, channelB),
			"SecretStore.LoadMany must receive both helper channels [%d %d], got %v", channelA, channelB, call)
	}
	fmt.Printf("  ProtectSecret broadcast → one SecretStore.LoadMany(%v) per kind (SharedKey, KeyRing)  ✓\n", keyCalls[0])

	protectStartedVersions := map[uint64]uint32{}
	for _, ev := range protectEvents {
		assertTrue(ev.Type != protocol.EventTypeProtectSecretFailed, "Start(ProtectSecret) emitted ProtectSecretFailed: %+v", ev)
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			protectStartedVersions[ev.ChannelID] = *ev.Version
		}
	}
	assertTrue(len(protectStartedVersions) == 2, "Start(ProtectSecret) must emit ProtectSecretStarted for both paired channels, got %+v", protectEvents)

	shareEvents := pumpMany([]*peer{owner, helperA, helperB})

	storedFor := map[uint64]bool{}
	confirmedCount := 0
	storeShareActions := 0
	for _, ev := range shareEvents {
		if ev.Type == protocol.EventTypeActionRequired && ev.ActionKind == protocol.ActionKindStoreShare {
			storeShareActions++
			assertTrue(ev.ShareSize != nil && *ev.ShareSize > 0, "StoreShare ActionRequired must carry a positive ShareSize, got %+v", ev)
			assertTrue(ev.TraceID != 0, "StoreShare ActionRequired must carry a TraceID, got %+v", ev)
		}
		switch ev.Type {
		case protocol.EventTypeShareStored:
			storedFor[ev.ChannelID] = true
		case protocol.EventTypeShareConfirmed:
			confirmedCount++
		}
	}
	assertTrue(storedFor[channelA], "expected a ShareStored event for channel-a (%d)", channelA)
	assertTrue(storedFor[channelB], "expected a ShareStored event for channel-b (%d)", channelB)
	assertTrue(storeShareActions == 2, "expected 2 StoreShare ActionRequired events (one per helper), got %d", storeShareActions)
	assertTrue(confirmedCount == 2, "expected 2 ShareConfirmed events (one per helper), got %d", confirmedCount)

	for _, check := range []struct {
		label     string
		store     *memShareStore
		channelID uint64
	}{
		{"helper-a", helperA.shareStore, channelA},
		{"helper-b", helperB.shareStore, channelB},
	} {
		storedShares, err := check.store.Load(protocolSecretID, check.channelID, nil)
		must(err, fmt.Sprintf("%s.shareStore.Load", check.label))
		assertTrue(len(storedShares) != 0, "%s shareStore has no shares for channel %d — the Save callback never fired", check.label, check.channelID)
		assertTrue(len(storedShares[0].Bytes) != 0, "%s stored share has empty Bytes", check.label)
		wantVersion, ok := protectStartedVersions[check.channelID]
		assertTrue(ok, "%s: no ProtectSecretStarted version recorded for channel %d", check.label, check.channelID)
		assertTrue(storedShares[0].Version == wantVersion, "%s stored share version = %d, want %d (from ProtectSecretStarted)", check.label, storedShares[0].Version, wantVersion)
	}

	fmt.Println("  protect-secret: ShareStored + ShareConfirmed observed on both helpers, store contents verified ✓")

	owner.proto.Close()
	helperA.proto.Close()
	helperB.proto.Close()

	fmt.Println("Protocol pairing + protect-secret flow test passed.")

	runExpiredChannelCleanup()
}

// runPairingRefusal mirrors e2e-tests/rust/src/protocol.rs's
// run_pairing_rejects_incompatible_parameter_range: a responder whose
// ParameterRange does not overlap the requester's refuses the PairRequest. It
// reports PairingRefused, sends exactly one rejecting PairResponse, and the
// requester's Process fails with the peer's status and memo on derec.Error.
func runPairingRefusal() {
	fmt.Println("=== Protocol pairing refusal test ===")

	// The memo is read by the requester, so its own range comes first.
	const expectedMemo = "`shareSize` range [10000000, 500000000] does not overlap the accepted range [1000000000, 5000000000]"

	newRangePeer := func(label, uri string, minShareSize, maxShareSize int64) *peer {
		p, err := newPeerWithConfig(label, uri, protocol.Config{
			DeRecProtocolConfig: protocol.DeRecProtocolConfig{
				Threshold:      proto.Uint32(2),
				ParameterRange: &protocol.ParameterRange{MinShareSize: minShareSize, MaxShareSize: maxShareSize},
			},
		})
		must(err, fmt.Sprintf("protocol.New(%s)", label))
		return p
	}
	owner := newRangePeer("owner", "https://owner-refusal.example.com", 1_000_000_000, 5_000_000_000)
	helper := newRangePeer("helper", "https://helper-refusal.example.com", 10_000_000, 500_000_000)
	defer owner.proto.Close()
	defer helper.proto.Close()

	pairingChannelID := uint64(1)
	contact, err := owner.proto.CreateContact(&pairingChannelID, protocol.ContactModeInlineKeys, nil)
	must(err, "owner.CreateContact")
	_, err = helper.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:    protocol.SenderKindHelper,
		Contact: contact.ContactBytes,
	})
	must(err, "helper.Start(Pairing)")
	pairRequest := helper.drain()
	assertTrue(len(pairRequest) == 1, "helper must send exactly one PairRequest, got %d", len(pairRequest))

	ownerEvents, err := owner.proto.Process(pairRequest[0].message)
	must(err, "owner.Process(PairRequest): a pairing refusal is reported, not an error")
	assertTrue(len(ownerEvents) == 1 && ownerEvents[0].Type == protocol.EventTypePairingRefused,
		"the responder must report exactly one PairingRefused, got %+v", ownerEvents)
	refused := ownerEvents[0]
	assertTrue(refused.Status == derecpb.StatusEnum_INCOMPATIBLE_PARAMETER_RANGE,
		"PairingRefused.Status: want INCOMPATIBLE_PARAMETER_RANGE, got %v", refused.Status)
	assertTrue(refused.Memo == expectedMemo, "PairingRefused.Memo must read from the requester's side, got %q", refused.Memo)
	assertTrue(refused.ErrorCode == "incompatible_parameter_range",
		"PairingRefused.ErrorCode: want incompatible_parameter_range, got %q", refused.ErrorCode)
	assertTrue(refused.Message != "", "PairingRefused.Message must be non-empty")
	fmt.Println("  owner.Process(PairRequest) → PairingRefused(IncompatibleParameterRange) with memo, error_code and message  ✓")

	pairResponse := owner.drain()
	assertTrue(len(pairResponse) == 1, "the responder must send exactly one rejecting PairResponse, got %d", len(pairResponse))

	_, err = helper.proto.Process(pairResponse[0].message)
	var peerErr *derec.Error
	assertTrue(errors.As(err, &peerErr) && peerErr.Code == derec.CodeNonOKStatus,
		"the requester must fail with CodeNonOKStatus on a rejecting PairResponse, got %v", err)
	assertTrue(peerErr.PeerStatus == int32(derecpb.StatusEnum_INCOMPATIBLE_PARAMETER_RANGE),
		"derec.Error.PeerStatus: want INCOMPATIBLE_PARAMETER_RANGE, got %d", peerErr.PeerStatus)
	assertTrue(peerErr.PeerMemo == expectedMemo, "derec.Error.PeerMemo must carry the responder's memo, got %q", peerErr.PeerMemo)
	fmt.Println("  helper.Process(PairResponse:rejected) → derec.Error(NonOKStatus) with PeerStatus and PeerMemo  ✓")
	fmt.Println("Protocol pairing refusal test passed.")
}

// runProtocolWeightedProtectSecret pairs an owner with two helpers, gives one
// of them a weight of 2 via ProtectSecretParams.Weights, and asserts the
// resulting ProtectSecretStarted events carry that weight — keyed by the
// long-term channel id pairing returns, not the transient pairing id (an
// invalid key there surfaces as InvalidWeight from the core, not a silently
// ignored weight).
func runProtocolWeightedProtectSecret() {
	fmt.Println("=== Protocol weighted protect-secret test ===")

	const threshold = 3

	owner := newPeer("owner", "https://owner-weighted.example.com", threshold)
	helperA := newPeer("helper-a", "https://helper-a-weighted.example.com", threshold)
	helperB := newPeer("helper-b", "https://helper-b-weighted.example.com", threshold)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()

	channelA := pairPeers(owner, helperA, 1)
	channelB := pairPeers(owner, helperB, 2)

	secretData := []byte("weighted-helpers-secret")
	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{7}, Name: "weighted secret", Data: secretData}},
		Weights: map[uint64]uint32{channelA: 2},
	})
	must(err, "owner.Start(ProtectSecret, weighted)")

	gotWeight := map[uint64]uint32{}
	var v1 uint32
	for _, ev := range events {
		assertTrue(ev.Type != protocol.EventTypeProtectSecretFailed, "weighted Start(ProtectSecret) emitted ProtectSecretFailed: %+v", ev)
		if ev.Type == protocol.EventTypeProtectSecretStarted {
			assertTrue(ev.Weight != nil, "ProtectSecretStarted must carry Weight, got %+v", ev)
			gotWeight[ev.ChannelID] = *ev.Weight
			if ev.Version != nil {
				v1 = *ev.Version
			}
		}
	}
	assertTrue(gotWeight[channelA] == 2, "channel-a weight: want 2, got %d", gotWeight[channelA])
	assertTrue(gotWeight[channelB] == 1, "channel-b (unweighted) weight: want 1, got %d", gotWeight[channelB])

	pumpMany([]*peer{owner, helperA, helperB})

	fmt.Println("  ProtectSecretStarted carries Weight=2 for the weighted channel, Weight=1 for the unweighted one  ✓")

	// The owner records each helper's subshare count on the share it keeps;
	// the helpers record none.
	assertTrue(storedSubshares(owner, channelA, v1) == "2" && storedSubshares(owner, channelB, v1) == "1",
		"owner's v1 shares must record A=2, B=1; got A=%s, B=%s",
		storedSubshares(owner, channelA, v1), storedSubshares(owner, channelB, v1))
	fmt.Println("  owner's stored shares record Subshares A=2, B=1  ✓")
	assertTrue(storedSubshares(helperA, channelA, v1) == "nil" && storedSubshares(helperB, channelB, v1) == "nil",
		"helpers' shares must carry no count; got A=%s, B=%s",
		storedSubshares(helperA, channelA, v1), storedSubshares(helperB, channelB, v1))
	fmt.Println("  helpers' stored shares carry Subshares=nil  ✓")
	got := verifiedSubshares(owner, []*peer{owner, helperA, helperB}, v1)
	assertTrue(got[channelA] == "2" && got[channelB] == "1",
		"ShareVerified must report A=2, B=1 for v1; got %v", got)
	fmt.Println("  ShareVerified.Subshares reports A=2, B=1  ✓")

	// The library wrote the resolved weights into the helper records it saved
	// through this store.
	storedWeight := func(channelID uint64) uint32 {
		record, ok, err := owner.channelStore.Load(protocolSecretID, channelID, 0)
		must(err, "owner.channelStore.Load")
		assertTrue(ok && record.Helper != nil, "helper channel %d missing", channelID)
		return record.Helper.Weight
	}
	assertTrue(storedWeight(channelA) == 2 && storedWeight(channelB) == 1,
		"stored weights must be A=2, B=1; got A=%d, B=%d", storedWeight(channelA), storedWeight(channelB))
	fmt.Println("  HelperChannel.Weight records the resolved weights  ✓")

	// Pairing a third helper makes the library publish on its own, reading
	// the stored weights back from this store: A keeps 2, the new helper
	// starts at 1.
	helperC := newPeer("helper-c", "https://helper-c-weighted.example.com", threshold)
	defer helperC.proto.Close()
	pairingChannelC := uint64(3)
	contact, err := owner.proto.CreateContact(&pairingChannelC, protocol.ContactModeInlineKeys, nil)
	must(err, "owner.CreateContact(helper-c)")
	_, err = helperC.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:    protocol.SenderKindHelper,
		Contact: contact.ContactBytes,
	})
	must(err, "helperC.Start(Pairing)")
	// The publish fans out to every helper, so every peer takes part in the
	// pump.
	var channelC uint64
	var v2 uint32
	republished := map[uint64]uint32{}
	for _, ev := range pumpMany([]*peer{owner, helperA, helperB, helperC}) {
		switch {
		case ev.Type == protocol.EventTypePairingCompleted:
			channelC = ev.ChannelID
		case ev.Type == protocol.EventTypeProtectSecretStarted && ev.Weight != nil:
			republished[ev.ChannelID] = *ev.Weight
			if ev.Version != nil {
				v2 = *ev.Version
			}
		}
	}
	assertTrue(len(republished) == 3 && republished[channelA] == 2 && republished[channelB] == 1 && republished[channelC] == 1,
		"the pairing publish must reuse the stored weights (A=2, B=1, C=1); got %v", republished)
	fmt.Println("  a pairing publish reuses the stored weights; the new helper gets 1  ✓")

	// Re-weight: B now holds 2 and A 1. The pairing publish (v2) met its
	// threshold, so the re-weighted round keeps it on the helpers, and
	// verifying v2 still reports the counts of the round that published it.
	_, err = owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{7}, Name: "weighted secret", Data: []byte("re-weighted")}},
		Weights: map[uint64]uint32{channelB: 2},
	})
	must(err, "owner.Start(ProtectSecret, re-weighted)")
	all := []*peer{owner, helperA, helperB, helperC}
	pumpMany(all)
	got = verifiedSubshares(owner, all, v2)
	assertTrue(got[channelA] == "2" && got[channelB] == "1",
		"after re-weighting, verifying v2 must still report A=2, B=1; got %v", got)
	fmt.Println("  re-weighted (A=1, B=2); verifying v2 still reports A=2, B=1  ✓")
	fmt.Println("Protocol weighted protect-secret test passed.")
}

// runStoredRoundThresholdBelowTwo checks that a sharing round whose stored
// threshold reads below 2 never counts as met, even when every helper
// confirms: no round writes such a value, so its version must not become the
// keepVersion that drops older shares.
func runStoredRoundThresholdBelowTwo() {
	fmt.Println("=== Protocol stored round threshold below 2 test ===")

	const threshold = 2
	owner := newPeer("owner", "https://owner-round-threshold.example.com", threshold)
	helperA := newPeer("helper-a", "https://helper-a-round-threshold.example.com", threshold)
	helperB := newPeer("helper-b", "https://helper-b-round-threshold.example.com", threshold)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()
	pairPeers(owner, helperA, 4401)
	pairPeers(owner, helperB, 4402)

	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{44}, Name: "stored threshold", Data: []byte("a round read back with threshold 0")}},
	})
	must(err, "owner.Start(ProtectSecret)")
	var version *uint32
	for _, ev := range events {
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			version = ev.Version
		}
	}
	assertTrue(version != nil, "the round must report the version it published, got %+v", events)

	round, ok, err := owner.stateStore.Load(protocolSecretID, protocol.StateKey{Kind: protocol.StateKindSharingRound, Version: version})
	must(err, "owner.stateStore.Load(SharingRound)")
	assertTrue(ok, "the published version %d has an open round", *version)
	zero := uint32(0)
	round.Threshold = &zero
	must(owner.stateStore.Save(protocolSecretID, round), "owner.stateStore.Save(SharingRound)")

	var complete *protocol.Event
	shareEvents := pumpMany([]*peer{owner, helperA, helperB})
	for i := range shareEvents {
		if shareEvents[i].Type == protocol.EventTypeSharingComplete {
			complete = &shareEvents[i]
		}
	}
	assertTrue(complete != nil, "the round completes once every helper confirms, got %+v", shareEvents)
	assertTrue(!complete.ThresholdMet, "a round stored with threshold 0 must not count as met")
	fmt.Println("  [owner] a round stored with threshold 0 is not met  ✓")
}

// runHelperListedTwice checks that a channel store listing the same helper
// more than once has each helper used once: the round splits for two
// helpers, not four, and meets the default threshold of 2.
func runHelperListedTwice() {
	fmt.Println("=== Protocol helper listed twice test ===")

	const threshold = 2
	owner := newPeer("owner", "https://owner-listed-twice.example.com", threshold)
	helperA := newPeer("helper-a", "https://helper-a-listed-twice.example.com", threshold)
	helperB := newPeer("helper-b", "https://helper-b-listed-twice.example.com", threshold)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()
	channelA := pairPeers(owner, helperA, 4411)
	channelB := pairPeers(owner, helperB, 4412)
	owner.channelStore.mu.Lock()
	owner.channelStore.listHelpersTwice = true
	owner.channelStore.mu.Unlock()

	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{45}, Name: "listed twice", Data: []byte("a helper the store lists twice")}},
	})
	must(err, "owner.Start(ProtectSecret) with a helper listed twice")
	started := map[uint64]int{}
	for _, ev := range events {
		if ev.Type == protocol.EventTypeProtectSecretStarted {
			started[ev.ChannelID]++
		}
	}
	assertTrue(len(started) == 2 && started[channelA] == 1 && started[channelB] == 1,
		"one ProtectSecretStarted per helper (%d, %d), got %v", channelA, channelB, started)

	var complete *protocol.Event
	shareEvents := pumpMany([]*peer{owner, helperA, helperB})
	for i := range shareEvents {
		if shareEvents[i].Type == protocol.EventTypeSharingComplete {
			complete = &shareEvents[i]
		}
	}
	assertTrue(complete != nil, "the round completes once every helper confirms, got %+v", shareEvents)
	assertTrue(complete.ThresholdMet, "two helpers must meet the default threshold of 2")
	fmt.Println("  [owner] a helper listed twice by the store is used once  ✓")
}

// runSecretOfAnotherKind checks that a secret store answering a SharedKey
// request with a record of another kind is refused as a secret-store error,
// rather than read as a channel that is not paired.
func runSecretOfAnotherKind() {
	fmt.Println("=== Protocol secret of another kind test ===")

	const threshold = 2
	owner := newPeer("owner", "https://owner-other-kind.example.com", threshold)
	helper := newPeer("helper", "https://helper-other-kind.example.com", threshold)
	defer owner.proto.Close()
	defer helper.proto.Close()
	channelID := pairPeers(owner, helper, 4421)
	owner.secretStore.mu.Lock()
	owner.secretStore.pairingSecretFor = map[uint64]bool{channelID: true}
	owner.secretStore.mu.Unlock()

	_, err := owner.proto.Start(protocol.FlowKindDiscovery, protocol.DiscoveryParams{Target: protocol.TargetOne(channelID)})
	var de *derec.Error
	assertTrue(errors.As(err, &de) && de.Category == derec.CategorySecretStore && de.Code == derec.CodeStoreError &&
		strings.Contains(de.Message, "secret store returned a PairingSecret record for a SharedKey request"),
		"a record of another kind must fail as a secret-store error naming both kinds, not as an unpaired channel, got %v", err)
	fmt.Println("  [owner] a PairingSecret record answering a SharedKey request is refused  ✓")
}

// runProtocolStickyThreshold checks that the threshold is sticky: each
// version's threshold is recorded on the owner's shares and reported by
// ShareVerified after a later round changed it, helpers record none, and the
// publish the library starts after a pairing splits at the stored threshold,
// not the configured one.
func runProtocolStickyThreshold() {
	fmt.Println("=== Protocol sticky threshold test ===")

	// The configured threshold is 2.
	owner := newPeer("owner", "https://owner-sticky.example.com", 2)
	helperA := newPeer("helper-a", "https://helper-a-sticky.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-sticky.example.com", 2)
	helperC := newPeer("helper-c", "https://helper-c-sticky.example.com", 2)
	helperD := newPeer("helper-d", "https://helper-d-sticky.example.com", 2)
	for _, p := range []*peer{owner, helperA, helperB, helperC, helperD} {
		defer p.proto.Close()
	}
	channels := []uint64{pairPeers(owner, helperA, 1), pairPeers(owner, helperB, 2), pairPeers(owner, helperC, 3)}
	helpers := []*peer{helperA, helperB, helperC}
	all := []*peer{owner, helperA, helperB, helperC}

	protect := func(data string, threshold *uint32) uint32 {
		events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
			Secrets:   []protocol.UserSecret{{ID: []byte{9}, Name: "sticky secret", Data: []byte(data)}},
			Threshold: threshold,
		})
		must(err, "owner.Start(ProtectSecret)")
		var version uint32
		for _, ev := range events {
			if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
				version = *ev.Version
			}
		}
		pumpMany(all)
		return version
	}
	three := uint32(3)
	v1 := protect("v1", nil)
	v2 := protect("v2", &three)

	for _, c := range channels {
		assertTrue(storedThreshold(owner, c, v1) == "2" && storedThreshold(owner, c, v2) == "3",
			"owner's shares must record v1 t=2, v2 t=3; got %s, %s", storedThreshold(owner, c, v1), storedThreshold(owner, c, v2))
	}
	fmt.Println("  owner's stored shares record Threshold v1=2, v2=3  ✓")
	for i, h := range helpers {
		assertTrue(storedThreshold(h, channels[i], v1) == "nil", "%s's share must carry no threshold", h.label)
	}
	fmt.Println("  helpers' stored shares carry Threshold=nil  ✓")
	snapshot, ok, err := owner.userSecrets.LoadLatest(protocolSecretID)
	must(err, "owner.userSecrets.LoadLatest")
	assertTrue(ok && subsharesText(snapshot.Threshold) == "3", "the snapshot must store t=3, got %s", subsharesText(snapshot.Threshold))
	fmt.Println("  UserSecrets.Threshold is 3  ✓")

	_, err = owner.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
		SecretID: protocolSecretID,
		Version:  v1,
		Target:   protocol.TargetAll(),
	})
	must(err, "owner.Start(VerifyShares)")
	verified := map[uint64]string{}
	for _, ev := range pumpMany(all) {
		if ev.Type == protocol.EventTypeShareVerified && ev.Version != nil && *ev.Version == v1 {
			verified[ev.ChannelID] = subsharesText(ev.Threshold)
		}
	}
	for _, c := range channels {
		assertTrue(verified[c] == "2", "ShareVerified for v1 must report t=2; got %v", verified)
	}
	fmt.Println("  ShareVerified.Threshold reports v1's t=2 after v2 changed it  ✓")

	// Pairing a fourth helper makes the library publish on its own.
	pairingChannelD := uint64(4)
	contact, err := owner.proto.CreateContact(&pairingChannelD, protocol.ContactModeInlineKeys, nil)
	must(err, "owner.CreateContact(helper-d)")
	_, err = helperD.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:    protocol.SenderKindHelper,
		Contact: contact.ContactBytes,
	})
	must(err, "helperD.Start(Pairing)")
	var channelD uint64
	for _, ev := range pumpMany(append(all, helperD)) {
		if ev.Type == protocol.EventTypePairingCompleted {
			channelD = ev.ChannelID
		}
	}
	for _, c := range append(channels, channelD) {
		assertTrue(storedThreshold(owner, c, v2+1) == "3",
			"the library-started publish must split at the stored t=3; got %s", storedThreshold(owner, c, v2+1))
	}
	fmt.Println("  the pairing publish splits at the stored t=3, not the configured 2  ✓")
	fmt.Println("Protocol sticky threshold test passed.")
}

// storedThreshold is the Threshold of the share p stores for channelID at
// version.
func storedThreshold(p *peer, channelID uint64, version uint32) string {
	shares, err := p.shareStore.Load(protocolSecretID, channelID, []uint32{version})
	must(err, p.label+".shareStore.Load")
	assertTrue(len(shares) == 1, "%s must store one share for channel %d at v%d, got %d", p.label, channelID, version, len(shares))
	return subsharesText(shares[0].Threshold)
}

// subsharesText renders an optional subshare count for assertions.
func subsharesText(n *uint32) string {
	if n == nil {
		return "nil"
	}
	return fmt.Sprint(*n)
}

// storedSubshares is the Subshares of the share p stores for channelID at
// version.
func storedSubshares(p *peer, channelID uint64, version uint32) string {
	shares, err := p.shareStore.Load(protocolSecretID, channelID, []uint32{version})
	must(err, p.label+".shareStore.Load")
	assertTrue(len(shares) == 1, "%s must store one share for channel %d at v%d, got %d", p.label, channelID, version, len(shares))
	return subsharesText(shares[0].Subshares)
}

// verifiedSubshares verifies version on every helper and returns the
// Subshares of each ShareVerified, by channel.
func verifiedSubshares(owner *peer, peers []*peer, version uint32) map[uint64]string {
	_, err := owner.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
		SecretID: protocolSecretID,
		Version:  version,
		Target:   protocol.TargetAll(),
	})
	must(err, "owner.Start(VerifyShares)")
	out := map[uint64]string{}
	for _, ev := range pumpMany(peers) {
		if ev.Type == protocol.EventTypeShareVerified && ev.Version != nil && *ev.Version == version {
			out[ev.ChannelID] = subsharesText(ev.Subshares)
		}
	}
	return out
}

// runProtocolMaxSubshares exercises Config.MaxSubshares: a cap below the
// threshold is refused by New with CodeInvalidInput, and a round whose
// weights total more than the cap fails Start(ProtectSecret) with
// CodeTooManySubshares before anything is sent.
func runProtocolMaxSubshares() {
	fmt.Println("=== Protocol max-subshares cap test ===")

	const threshold = 3

	var buildErr *derec.Error
	_, err := newPeerWithConfig("owner", "https://owner-capped.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold:    proto.Uint32(threshold),
			MaxSubshares: proto.Uint64(threshold - 1),
		},
	})
	assertTrue(errors.As(err, &buildErr) && buildErr.Code == derec.CodeInvalidInput,
		"a cap below the threshold must fail New with CodeInvalidInput, got %v", err)
	fmt.Println("  New refuses a cap below the threshold (CodeInvalidInput)  ✓")

	owner, err := newPeerWithConfig("owner", "https://owner-capped.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold:    proto.Uint32(threshold),
			MaxSubshares: proto.Uint64(threshold),
		},
	})
	must(err, "protocol.New(owner, capped)")
	helperA := newPeer("helper-a", "https://helper-a-capped.example.com", threshold)
	helperB := newPeer("helper-b", "https://helper-b-capped.example.com", threshold)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()

	channelA := pairPeers(owner, helperA, 1)
	channelB := pairPeers(owner, helperB, 2)
	owner.drain()

	var startErr *derec.Error
	_, err = owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{8}, Name: "capped secret", Data: []byte("capped-secret")}},
		Weights: map[uint64]uint32{channelA: 2, channelB: 2},
	})
	assertTrue(errors.As(err, &startErr) && startErr.Code == derec.CodeTooManySubshares,
		"4 subshares over a cap of 3 must fail with CodeTooManySubshares, got %v", err)
	assertTrue(len(owner.drain()) == 0, "a round over the cap must send nothing")
	fmt.Println("  Start(ProtectSecret) over the cap fails with CodeTooManySubshares and sends nothing  ✓")
	fmt.Println("Protocol max-subshares cap test passed.")
}

// startKeepRound starts one ProtectSecret round on owner, its payload tagged
// with round so every round distributes a new version.
func startKeepRound(owner *peer, secretTag byte, round int) error {
	_, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{secretTag}, Name: "kept", Data: []byte(fmt.Sprintf("round-%d", round))}},
	})
	return err
}

// deliverKeepRound delivers every envelope owner sent to the helper it is
// addressed to and hands each helper's answer back to owner. refusing, when
// set, refuses the share through its store. It returns owner's events and
// the envelope each helper received, by label.
func deliverKeepRound(owner *peer, helpers []*peer, refusing *peer) ([]protocol.Event, map[string][]byte) {
	var events []protocol.Event
	sent := map[string][]byte{}
	for _, entry := range owner.drain() {
		var target *peer
		for _, h := range helpers {
			if h.uri == entry.uri {
				target = h
			}
		}
		if target == nil {
			fail("no peer for destination uri %s", entry.uri)
		}
		sent[target.label] = entry.message
		target.shareStore.mu.Lock()
		target.shareStore.refuseSaves = target == refusing
		target.shareStore.mu.Unlock()
		deliver(target, entry.message)
		target.shareStore.mu.Lock()
		target.shareStore.refuseSaves = false
		target.shareStore.mu.Unlock()
		for _, answer := range target.drain() {
			events = append(events, deliver(owner, answer.message)...)
		}
	}
	return events, sent
}

// runHelperKeepVersionPrunesShareStore: a helper applies each request's
// keepVersion through ShareStore.RemoveVersions. Every round meets its
// threshold, so the library keeps the previous version each time: the v4
// publish removes v2 and each helper ends up holding exactly v3 and v4.
func runHelperKeepVersionPrunesShareStore() {
	fmt.Println("=== Helper keepVersion prunes the share store ===")

	const threshold = 2
	owner := newPeer("owner", "https://owner-keep-prune.example.com", threshold)
	helperA := newPeer("helper-a", "https://helper-a-keep-prune.example.com", threshold)
	helperB := newPeer("helper-b", "https://helper-b-keep-prune.example.com", threshold)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()
	pairPeers(owner, helperA, 21)
	pairPeers(owner, helperB, 22)
	owner.drain()

	helpers := []*peer{helperA, helperB}
	for round := 1; round <= 4; round++ {
		must(startKeepRound(owner, 0x03, round), fmt.Sprintf("round %d Start(ProtectSecret)", round))
		deliverKeepRound(owner, helpers, nil)
	}

	for _, h := range helpers {
		versions := h.shareStore.storedVersions(protocolSecretID)
		assertTrue(slices.Equal(versions, []uint32{3, 4}), "[%s] must keep exactly versions [3 4], got %v", h.label, versions)
		h.shareStore.mu.Lock()
		removedV2 := slices.ContainsFunc(h.shareStore.removeVersionsCalls, func(c removeVersionsCall) bool {
			return c.secretID == protocolSecretID && slices.Equal(c.versions, []uint32{2})
		})
		h.shareStore.mu.Unlock()
		assertTrue(removedV2, "[%s] RemoveVersions must reach the app store with [2]", h.label)
	}
	fmt.Println("  v4 with keepVersion 3 removed v2 via RemoveVersions on both helpers  ✓")
	fmt.Println("Helper keepVersion test passed.")
}

// legacyMessage is library/tests/fixtures/legacy_messages.json: a
// StoreShareRequest the 0.0.11 release produced, and the helper channel and
// shared key it was sealed under.
type legacyMessage struct {
	secretID  uint64
	channelID uint64
	key       []byte
	request   []byte
}

func readLegacyMessage() legacyMessage {
	path := filepath.Join("..", "..", "library", "tests", "fixtures", "legacy_messages.json")
	raw, err := os.ReadFile(path)
	must(err, "read "+path)
	var fixture map[string]string
	must(json.Unmarshal(raw, &fixture), "parse "+path)
	decimal := func(name string) uint64 {
		n, err := strconv.ParseUint(fixture[name], 10, 64)
		must(err, "parse "+name)
		return n
	}
	unhex := func(name string) []byte {
		b, err := hex.DecodeString(fixture[name])
		must(err, "decode "+name)
		return b
	}
	return legacyMessage{
		secretID:  decimal("secret_id"),
		channelID: decimal("channel_id"),
		key:       unhex("shared_key_hex"),
		request:   unhex("store_share_request_hex"),
	}
}

// processLegacyMessage seeds a helper paired with the fixture's owner and
// processes the fixture's StoreShareRequest with minimum as the oldest
// protocol version accepted, messages of any age being admitted.
func processLegacyMessage(minimum *derec.ProtocolVersion) []protocol.Event {
	legacy := readLegacyMessage()
	channels := newMemChannelStore()
	secrets := newMemSecretStore()
	must(channels.Save(legacy.secretID, protocol.ChannelRecord{Helper: &protocol.HelperChannel{
		ChannelID:  legacy.channelID,
		Transports: []protocol.TransportEndpoint{{URI: "https://owner.example/derec", Protocol: int32(derecpb.Protocol_HTTPS)}},
		PeerRole:   protocol.SenderKindOwner,
		Status:     protocol.ChannelStatusPaired,
		Weight:     1,
	}}), "seed channel")
	must(secrets.Save(legacy.secretID, legacy.channelID, protocol.SecretValue{Kind: protocol.SecretKindSharedKey, Bytes: legacy.key}), "seed key")
	p, err := protocol.New(protocol.Stores{
		Channel:    channels,
		Share:      newMemShareStore(),
		Secret:     secrets,
		UserSecret: newMemUserSecretStore(),
		State:      newMemStateStore(),
	}, newMemTransport(), protocol.Config{
		SecretID: legacy.secretID,
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			OwnTransports:      []protocol.TransportProtocolParam{{URI: "https://helper.example/derec", Protocol: int32(derecpb.Protocol_HTTPS)}},
			Timeouts:           &protocol.Timeouts{InboundMessageSecs: proto.Uint64(1 << 40)},
			MinProtocolVersion: minimum,
		},
	})
	must(err, "protocol.New(legacy helper)")
	defer p.Close()
	events, err := p.Process(legacy.request)
	must(err, "Process(legacy request)")
	return events
}

// runLegacyMessageMinimumVersion: a message the 0.0.11 release produced is
// accepted while the minimum protocol version admits 0.0, and ignored unread
// as ProtocolVersionTooOld once the minimum is 0.1.
func runLegacyMessageMinimumVersion() {
	fmt.Println("=== Protocol legacy message and minimum protocol version ===")

	events := processLegacyMessage(nil)
	assertTrue(len(events) > 0, "the legacy message must raise events, got none")
	for _, ev := range events {
		assertTrue(ev.Type != protocol.EventTypeMessageIgnored, "the legacy message must not be ignored by default, got %+v", events)
	}
	fmt.Println("  a message from 0.0.11 is accepted by default  ✓")

	events = processLegacyMessage(&derec.ProtocolVersion{Major: 0, Minor: 1})
	assertTrue(len(events) == 1 && events[0].Type == protocol.EventTypeMessageIgnored &&
		events[0].Reason == protocol.IgnoreReasonProtocolVersionTooOld,
		"the legacy message must be ignored as ProtocolVersionTooOld, got %+v", events)
	fmt.Println("  a message from 0.0.11 is ignored once the minimum is 0.1  ✓")
}

// runSupersededShareRequest: a helper that dropped v2 under v3's keepVersion
// does not store v2 again when v2's request is delivered once more: it is
// ignored as Superseded, unanswered. helper-b refuses v2, so v2 falls short
// of its threshold and v3 keeps v1.
func runSupersededShareRequest() {
	fmt.Println("=== Superseded share request ===")

	const threshold = 2
	owner := newPeer("owner", "https://owner-superseded.example.com", threshold)
	helperA := newPeer("helper-a", "https://helper-a-superseded.example.com", threshold)
	helperB := newPeer("helper-b", "https://helper-b-superseded.example.com", threshold)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()
	channelA := pairPeers(owner, helperA, 63)
	pairPeers(owner, helperB, 64)
	owner.drain()
	helpers := []*peer{helperA, helperB}

	must(startKeepRound(owner, 0x05, 1), "round 1 Start(ProtectSecret)")
	deliverKeepRound(owner, helpers, nil)

	must(startKeepRound(owner, 0x05, 2), "round 2 Start(ProtectSecret)")
	_, sent := deliverKeepRound(owner, helpers, helperB)
	v2ForA := sent[helperA.label]
	assertTrue(v2ForA != nil, "v2 was sent to helper-a")

	must(startKeepRound(owner, 0x05, 3), "round 3 Start(ProtectSecret)")
	deliverKeepRound(owner, helpers, nil)
	versions := helperA.shareStore.storedVersions(protocolSecretID)
	assertTrue(slices.Equal(versions, []uint32{1, 3}), "helper-a must hold exactly [1 3], got %v", versions)

	events, err := helperA.proto.Process(v2ForA)
	must(err, "helper-a Process(v2 again)")
	assertTrue(len(events) == 1 && events[0].Type == protocol.EventTypeMessageIgnored &&
		events[0].Reason == protocol.IgnoreReasonSuperseded && events[0].ChannelID == channelA,
		"v2 delivered again must be MessageIgnored(Superseded), got %+v", events)
	versions = helperA.shareStore.storedVersions(protocolSecretID)
	assertTrue(slices.Equal(versions, []uint32{1, 3}), "helper-a must still hold exactly [1 3], got %v", versions)
	assertTrue(len(helperA.drain()) == 0, "a superseded request is not answered")
	fmt.Println("  [helper-a] v2 delivered after v3 → MessageIgnored(Superseded), still holds [1 3]  ✓")
	fmt.Println("Superseded share request test passed.")
}

// runUnconfirmedJoiner: a joiner whose fingerprint is not yet confirmed is
// not a member. The source neither lists it in the roster it publishes nor
// asks it in a version check, and a check whose only member stays silent
// concludes once its budget elapses — mirroring `run_unconfirmed_joiner_flow`
// in e2e-tests/rust/src/protocol.rs.
func runUnconfirmedJoiner() {
	fmt.Println("=== Protocol replica unconfirmed joiner test ===")

	sourceID, destID, joinerID := uint64(0x5050), uint64(0xD1D1), uint64(0xD3D3)
	source, err := newPeerWithConfig("source", "https://source-unconfirmed.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold: proto.Uint32(2),
			ReplicaID: &sourceID,
			Timeouts:  &protocol.Timeouts{GetShareResponseSecs: proto.Uint64(1)},
		},
	})
	must(err, "protocol.New(source)")
	defer source.proto.Close()
	dest := newPeerWithReplicaID("dest", "https://dest-unconfirmed.example.com", 2, &destID)
	joiner := newPeerWithReplicaID("joiner", "https://joiner-unconfirmed.example.com", 2, &joinerID)
	defer dest.proto.Close()
	defer joiner.proto.Close()

	pairingCompleted := func(events []protocol.Event, transient uint64) uint64 {
		for _, ev := range events {
			if ev.Type == protocol.EventTypePairingCompleted && ev.PairingChannelID == transient {
				return ev.ChannelID
			}
		}
		fail("the pairing on %d must complete, got %+v", transient, events)
		return 0
	}

	startReplicaScan(dest, source, 191, protocol.SenderKindReplicaDestination)
	group := pairingCompleted(append(pump(dest, source), pump(source, dest)...), 191)
	crossConfirmFingerprint(source, dest, group)
	pumpMany([]*peer{source, dest})
	assertProtects(source, "unconfirmed joiner")
	pumpMany([]*peer{source, dest})

	startReplicaScan(joiner, source, 192, protocol.SenderKindReplicaDestination)
	pairingCompleted(append(pump(joiner, source), pump(source, joiner)...), 192)
	pumpMany([]*peer{source, dest, joiner})

	assertProtects(source, "unconfirmed joiner")
	var listed []uint64
	received := false
	for _, ev := range pumpMany([]*peer{source, dest, joiner}) {
		if (ev.Type == protocol.EventTypeReplicaSecretReceived || ev.Type == protocol.EventTypeReplicaSecretInstalled) &&
			ev.Secret != nil && ev.Secret.Replicas != nil {
			received = true
			for _, m := range ev.Secret.Replicas.Members {
				listed = append(listed, m.ReplicaID)
			}
		}
	}
	assertTrue(received, "the destination must receive the new version")
	assertTrue(len(listed) == 2, "source and destination only, got %v", listed)
	for _, id := range listed {
		assertTrue(id != joinerID, "an unconfirmed joiner must not be published, got %v", listed)
	}
	fmt.Println("  the published roster leaves out the unconfirmed joiner  ✓")

	_, err = source.proto.Start(protocol.FlowKindReplicaDiscovery, nil)
	must(err, "source.Start(ReplicaDiscovery)")
	concludedAtOnce := false
	for _, ev := range pumpMany([]*peer{source, dest, joiner}) {
		assertTrue(ev.Type != protocol.EventTypeMessageIgnored, "the joiner must not be asked, got %+v", ev)
		if ev.Type == protocol.EventTypeReplicaDiscoveryComplete {
			concludedAtOnce = true
		}
	}
	assertTrue(concludedAtOnce, "the check concludes on the destination's answer")
	fmt.Println("  the version check skips the joiner and concludes at once  ✓")

	_, err = source.proto.Start(protocol.FlowKindReplicaDiscovery, nil)
	must(err, "source.Start(ReplicaDiscovery)")
	source.drain()
	early, err := source.proto.Tick()
	must(err, "source.Tick()")
	assertTrue(len(early) == 0, "the check waits out its window, got %+v", early)
	time.Sleep(2100 * time.Millisecond)
	concluded, err := source.proto.Tick()
	must(err, "source.Tick()")
	assertTrue(len(concluded) == 1 && concluded[0].Type == protocol.EventTypeReplicaDiscoveryComplete &&
		concluded[0].FetchedFrom == nil,
		"expected ReplicaDiscoveryComplete, got %+v", concluded)
	after, err := source.proto.Tick()
	must(err, "source.Tick()")
	assertTrue(len(after) == 0, "the check is closed once concluded, got %+v", after)
	fmt.Println("  a silent member's check concludes on the timeout  ✓")

	fmt.Println("Protocol replica unconfirmed joiner test passed.")
	fmt.Println()
}

// runPairingExpiry: a pairing has a lifetime, timeouts.pairing_secs, and
// both sides enforce it without sending anything. The scanner refuses an
// expired contact, and the creator ignores a request on one and refuses a
// late accept. Pairing involves both parties, so the remedy is a fresh
// contact. Mirrors run_pairing_expiry_flow in e2e-tests/rust/src/protocol.rs.
func runPairingExpiry() {
	fmt.Println("=== Pairing expiry ===")

	shortWindow := func(label, uri string) *peer {
		p, err := newPeerWithConfig(label, uri, protocol.Config{
			DeRecProtocolConfig: protocol.DeRecProtocolConfig{
				Threshold: proto.Uint32(2),
				Timeouts:  &protocol.Timeouts{PairingSecs: proto.Uint64(1)},
			},
		})
		must(err, fmt.Sprintf("protocol.New(%s)", label))
		return p
	}
	scanAsOwner := func(scanner *peer, contact []byte) error {
		_, err := scanner.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
			Kind:    protocol.SenderKindOwner,
			Contact: contact,
		})
		return err
	}
	createContact := func(creator *peer, channelID uint64) []byte {
		contact, err := creator.proto.CreateContact(&channelID, protocol.ContactModeInlineKeys, nil)
		must(err, fmt.Sprintf("[%s] CreateContact", creator.label))
		return contact.ContactBytes
	}
	isExpired := func(err error) bool {
		var derecErr *derec.Error
		return errors.As(err, &derecErr) && derecErr.Code == derec.CodePairingExpired &&
			derecErr.Category == derec.CategoryPairing
	}

	creatorA := newPeer("helper-expiry-a", "https://helper-expiry-a.example.com", 2)
	scannerA := shortWindow("owner-expiry-a", "https://owner-expiry-a.example.com")
	creatorB := shortWindow("helper-expiry-b", "https://helper-expiry-b.example.com")
	scannerB := newPeer("owner-expiry-b", "https://owner-expiry-b.example.com", 2)
	creatorC := shortWindow("helper-expiry-c", "https://helper-expiry-c.example.com")
	scannerC := newPeer("owner-expiry-c", "https://owner-expiry-c.example.com", 2)
	for _, p := range []*peer{creatorA, scannerA, creatorB, scannerB, creatorC, scannerC} {
		defer p.proto.Close()
	}

	staleContact := createContact(creatorA, 181)
	expiringContact := createContact(creatorB, 182)
	must(scanAsOwner(scannerC, createContact(creatorC, 183)), "scanner-c Start(Pairing)")
	sent := scannerC.drain()
	assertTrue(len(sent) == 1, "scanner-c sends one pair request, got %d", len(sent))
	prompt, err := creatorC.proto.Process(sent[0].message)
	must(err, "creator-c Process(PairRequest)")
	var late *protocol.Event
	for i := range prompt {
		if prompt[i].Type == protocol.EventTypeActionRequired {
			late = &prompt[i]
		}
	}
	assertTrue(late != nil, "creator-c is asked to accept the pairing, got %+v", prompt)

	time.Sleep(2100 * time.Millisecond)

	err = scanAsOwner(scannerA, staleContact)
	assertTrue(isExpired(err), "the scanner must refuse an expired contact with CodePairingExpired, got %v", err)
	assertTrue(len(scannerA.drain()) == 0, "nothing is sent for an expired contact")
	fmt.Println("  [owner] scanning a contact older than the window → CodePairingExpired, nothing sent  ✓")

	must(scanAsOwner(scannerB, expiringContact), "scanner-b Start(Pairing)")
	sent = scannerB.drain()
	assertTrue(len(sent) == 1, "scanner-b sends one pair request, got %d", len(sent))
	events, err := creatorB.proto.Process(sent[0].message)
	must(err, "creator-b Process(PairRequest)")
	assertTrue(len(events) == 1 && events[0].Type == protocol.EventTypeMessageIgnored &&
		events[0].Reason == protocol.IgnoreReasonExpired && events[0].ChannelID == 182,
		"a request on an expired contact must be MessageIgnored(Expired), got %+v", events)
	assertTrue(len(creatorB.drain()) == 0, "the creator does not answer it")
	fmt.Println("  [helper] request on its expired contact → MessageIgnored(Expired), nothing sent  ✓")

	_, err = creatorC.proto.Accept(late.Action)
	assertTrue(isExpired(err), "a late accept must be refused with CodePairingExpired, got %v", err)
	assertTrue(len(creatorC.drain()) == 0, "a refused accept sends nothing")
	channels, err := creatorC.channelStore.ListHelpers(protocolSecretID, protocol.HelperFilter{})
	must(err, "creator-c ListHelpers")
	assertTrue(len(channels) == 0, "a refused accept records no channel, got %+v", channels)
	fmt.Println("  [helper] accepting after the window → CodePairingExpired, no channel, nothing sent  ✓")

	must(scanAsOwner(scannerC, createContact(creatorC, 184)), "scanner-c Start(Pairing) on the fresh contact")
	paired := false
	for _, ev := range pump(scannerC, creatorC) {
		paired = paired || ev.Type == protocol.EventTypePairingCompleted
	}
	assertTrue(paired, "a fresh contact pairs")
	fmt.Println("  [helper] a fresh contact pairs  ✓")

	fmt.Println("Pairing expiry test passed.")
}

// runOneSidedPairing: the scanner can give up on a pairing the creator can
// still accept. The helper's expired-channel cleanup drops its pending
// pairing, the owner then accepts within its own lifetime and holds a channel
// the helper does not: the owner's messages fail on the helper as an unknown
// channel, and the owner's first share round on that channel times out.
// Mirrors run_one_sided_pairing_flow in e2e-tests/rust/src/protocol.rs.
func runOneSidedPairing() {
	fmt.Println("=== Protocol one-sided pairing flow ===")

	owner, err := newPeerWithConfig("owner-one-sided", "https://one-sided-owner.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold: proto.Uint32(2),
			Timeouts:  &protocol.Timeouts{SharingRoundSecs: proto.Uint64(1)},
		},
	})
	must(err, "protocol.New(owner-one-sided)")
	helperA := newPeer("helper-one-sided-a", "https://one-sided-helper-a.example.com", 2)
	helperB, err := newPeerWithConfig("helper-one-sided-b", "https://one-sided-helper-b.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold: proto.Uint32(2),
			Timeouts: &protocol.Timeouts{
				ExpiredChannels: &protocol.RemoveExpiredChannelsPolicy{Enabled: true, TimeoutInSecs: 1},
			},
		},
	})
	must(err, "protocol.New(helper-one-sided-b)")
	for _, p := range []*peer{owner, helperA, helperB} {
		defer p.proto.Close()
	}

	pairPeers(owner, helperA, 4461)
	publish(owner, "one-sided")
	pump(owner, helperA)

	contactChannel := uint64(4462)
	contact, err := owner.proto.CreateContact(&contactChannel, protocol.ContactModeInlineKeys, nil)
	must(err, "owner CreateContact")
	_, err = helperB.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:    protocol.SenderKindHelper,
		Contact: contact.ContactBytes,
	})
	must(err, "helper-b Start(Pairing)")
	sent := helperB.drain()
	assertTrue(len(sent) == 1, "helper-b sends one pair request, got %d", len(sent))
	prompt, err := owner.proto.Process(sent[0].message)
	must(err, "owner Process(PairRequest)")
	var action *protocol.Event
	for i := range prompt {
		if prompt[i].Type == protocol.EventTypeActionRequired {
			action = &prompt[i]
		}
	}
	assertTrue(action != nil, "the owner is asked to accept the pairing, got %+v", prompt)

	time.Sleep(2100 * time.Millisecond)
	swept, err := helperB.proto.Tick()
	must(err, "helper-b Tick")
	channels, err := helperB.channelStore.ListHelpers(protocolSecretID, protocol.HelperFilter{})
	must(err, "helper-b ListHelpers")
	assertTrue(len(channels) == 0, "the helper's cleanup dropped its pending pairing, got %+v", channels)
	for _, ev := range swept {
		assertTrue(ev.Type != protocol.EventTypePairingCompleted,
			"nothing on the helper reports a completed pairing, got %+v", swept)
	}
	fmt.Println("  step 1: the helper's cleanup drops its pending pairing; nothing is reported  ✓")

	accepted, err := owner.proto.Accept(action.Action)
	must(err, "the owner accepts within the pairing lifetime")
	var channelB uint64
	completed := false
	for _, ev := range accepted {
		if ev.Type == protocol.EventTypePairingCompleted {
			channelB, completed = ev.ChannelID, true
		}
	}
	assertTrue(completed, "the owner records the pairing, got %+v", accepted)
	fmt.Println("  step 2: the owner accepts within its lifetime and reports PairingCompleted  ✓")

	refused := 0
	for _, entry := range owner.drain() {
		if entry.uri == helperB.uri {
			_, err := helperB.proto.Process(entry.message)
			var derr *derec.Error
			assertTrue(errors.As(err, &derr) && derr.Code == derec.CodeInvalidInput,
				"the helper holds nothing for that channel, got %v", err)
			refused++
		} else {
			deliver(helperA, entry.message)
		}
	}
	assertTrue(refused >= 1, "the owner's answer reached the helper")
	pump(helperA, owner)
	assertTrue(len(helperB.drain()) == 0, "the helper answers nothing")
	fmt.Println("  step 3: the owner's messages fail on the helper as an unknown channel  ✓")

	time.Sleep(2100 * time.Millisecond)
	timedOut, err := owner.proto.Tick()
	must(err, "owner Tick")
	rejected := false
	for _, ev := range timedOut {
		rejected = rejected || (ev.Type == protocol.EventTypeShareRejected &&
			ev.Reason == protocol.ShareRejectReasonTimedOut && ev.ChannelID == channelB)
	}
	assertTrue(rejected, "the owner's first round times out on the new helper, got %+v", timedOut)
	fmt.Println("  step 4: the owner's first share round times out on the new helper  ✓")

	fmt.Println("Protocol one-sided pairing flow test passed.")
}

// runPairingWithoutTheContactNonce: a party that learned a contact's channel
// and keys, but never saw the contact itself, does not know its nonce. Its
// pre-pair and pairing requests carry another one and are refused by the
// creator: no keys are published, nothing is answered or recorded, and the
// real scanner pairs on the same contact.
// Mirrors run_pairing_without_the_contact_nonce_flow in e2e-tests/rust/src/protocol.rs.
func runPairingWithoutTheContactNonce() {
	fmt.Println("=== Protocol pairing without the contact nonce flow ===")

	for _, tc := range []struct {
		label   string
		mode    protocol.ContactMode
		channel uint64
	}{
		{"InlineKeys", protocol.ContactModeInlineKeys, 4471},
		{"HashedKeys", protocol.ContactModeHashedKeys, 4472},
	} {
		func() {
			owner := newPeer("owner-nonce", "https://nonce-owner.example.com", 2)
			intruder := newPeer("intruder-nonce", "https://nonce-intruder.example.com", 2)
			helper := newPeer("helper-nonce", "https://nonce-helper.example.com", 2)
			for _, p := range []*peer{owner, intruder, helper} {
				defer p.proto.Close()
			}
			channel := tc.channel
			contact, err := owner.proto.CreateContact(&channel, tc.mode, nil)
			must(err, "owner CreateContact")

			var guessed derecpb.ContactMessage
			must(proto.Unmarshal(contact.ContactBytes, &guessed), "decode the contact")
			guessed.Nonce ^= 1
			guessedBytes, err := proto.Marshal(&guessed)
			must(err, "encode the contact with another nonce")
			_, err = intruder.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{Kind: protocol.SenderKindHelper, Contact: guessedBytes})
			must(err, "intruder Start(Pairing)")
			sent := intruder.drain()
			assertTrue(len(sent) > 0, "[%s] the intruder sent a request", tc.label)
			_, err = owner.proto.Process(sent[len(sent)-1].message)
			var derr *derec.Error
			assertTrue(errors.As(err, &derr) && derr.Category == derec.CategoryPairing && derr.Code == derec.CodeProtocolViolation,
				"[%s] a request without the contact's nonce is refused with CategoryPairing/CodeProtocolViolation, got %v", tc.label, err)
			assertTrue(len(owner.drain()) == 0, "[%s] the owner sends nothing", tc.label)
			channels, err := owner.channelStore.ListHelpers(protocolSecretID, protocol.HelperFilter{})
			must(err, "owner ListHelpers")
			assertTrue(len(channels) == 0, "[%s] no channel is recorded, got %+v", tc.label, channels)
			fmt.Printf("  [%s] a request without the contact's nonce is refused; nothing sent or recorded  ✓\n", tc.label)

			_, err = helper.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{Kind: protocol.SenderKindHelper, Contact: contact.ContactBytes})
			must(err, "helper Start(Pairing)")
			events := pump(helper, owner)
			completed := false
			for _, ev := range events {
				if ev.Type == protocol.EventTypePairingCompleted {
					completed = true
				}
			}
			assertTrue(completed, "[%s] the real scanner pairs on the same contact, got %+v", tc.label, events)
			fmt.Printf("  [%s] the real scanner pairs on the same contact  ✓\n", tc.label)
		}()
	}

	fmt.Println("Protocol pairing without the contact nonce flow test passed.")
}

// runOwnerKeepVersionAfterShortRound: the library chooses keepVersion from
// the outcome of earlier rounds. v1 meets its threshold; helper-b refuses v2,
// so v2's round closes short of its threshold and the owner's state store
// keeps that outcome in ThresholdMet. v3 therefore carries keepVersion 1:
// helper-a drops the v2 it stored, and both helpers hold exactly v1 and v3.
func runOwnerKeepVersionAfterShortRound() {
	fmt.Println("=== Owner keepVersion after a round short of threshold ===")

	const threshold = 2
	owner := newPeer("owner", "https://owner-keep-short.example.com", threshold)
	helperA := newPeer("helper-a", "https://helper-a-keep-short.example.com", threshold)
	helperB := newPeer("helper-b", "https://helper-b-keep-short.example.com", threshold)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()
	pairPeers(owner, helperA, 31)
	pairPeers(owner, helperB, 32)
	owner.drain()
	helpers := []*peer{helperA, helperB}

	must(startKeepRound(owner, 0x04, 1), "round 1 Start(ProtectSecret)")
	deliverKeepRound(owner, helpers, nil)

	must(startKeepRound(owner, 0x04, 2), "round 2 Start(ProtectSecret)")
	events, _ := deliverKeepRound(owner, helpers, helperB)
	var complete *protocol.Event
	for i := range events {
		if events[i].Type == protocol.EventTypeSharingComplete {
			complete = &events[i]
		}
	}
	assertTrue(complete != nil && complete.Version != nil && *complete.Version == 2 && !complete.ThresholdMet,
		"v2 must close with ThresholdMet=false, got %+v", events)
	rounds, err := owner.stateStore.LoadAll(protocolSecretID, protocol.StateKindSharingRound)
	must(err, "owner.stateStore.LoadAll(SharingRound)")
	var round2 *protocol.StateItem
	for i := range rounds {
		if rounds[i].Version != nil && *rounds[i].Version == 2 {
			round2 = &rounds[i]
		}
	}
	assertTrue(round2 != nil && round2.ThresholdMet != nil && !*round2.ThresholdMet,
		"the owner's state store must keep v2's round with ThresholdMet=false, got %+v", round2)
	fmt.Println("  [owner] helper-b refused v2 → SharingComplete(ThresholdMet=false), outcome kept in the state store  ✓")

	must(startKeepRound(owner, 0x04, 3), "round 3 Start(ProtectSecret)")
	deliverKeepRound(owner, helpers, nil)
	for _, h := range helpers {
		versions := h.shareStore.storedVersions(protocolSecretID)
		assertTrue(slices.Equal(versions, []uint32{1, 3}), "[%s] must keep exactly versions [1 3], got %v", h.label, versions)
	}
	fmt.Println("  v3 carried keepVersion 1: both helpers hold exactly [1 3]  ✓")
	fmt.Println("Owner keepVersion test passed.")
}

// runShareStoreRefusal has a helper's share store refuse with
// RefusalTooFrequent, first from Save and then from RecordVerification. The
// helper still answers, so the owner observes ShareRejected and
// ShareVerifyRejected with status TOO_FREQUENT, and deliver's Process/Accept
// calls succeed on the helper.
func runShareStoreRefusal() {
	fmt.Println("=== Protocol share store refusal test ===")

	owner := newPeer("owner", "https://owner.example.com", 2)
	helperA := newPeer("helper-a", "https://helper-a.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b.example.com", 2)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()
	peers := []*peer{owner, helperA, helperB}

	channelA := pairPeers(owner, helperA, 1)
	pairPeers(owner, helperB, 2)

	protect := func(data string) uint32 {
		events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
			Secrets: []protocol.UserSecret{{ID: []byte{9}, Name: "rate-limited", Data: []byte(data)}},
		})
		must(err, "owner.Start(ProtectSecret)")
		for _, ev := range events {
			if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
				return *ev.Version
			}
		}
		fail("Start(ProtectSecret) must emit ProtectSecretStarted, got %+v", events)
		return 0
	}

	version := protect("first version")
	pumpMany(peers)

	helperA.shareStore.mu.Lock()
	helperA.shareStore.refuseSaves = true
	helperA.shareStore.mu.Unlock()
	nextVersion := protect("second version")
	var shareRejected []protocol.Event
	for _, ev := range pumpMany(peers) {
		if ev.Type == protocol.EventTypeShareRejected {
			shareRejected = append(shareRejected, ev)
		}
	}
	assertTrue(len(shareRejected) == 1 && shareRejected[0].ChannelID == channelA &&
		shareRejected[0].Version != nil && *shareRejected[0].Version == nextVersion &&
		shareRejected[0].Reason == protocol.ShareRejectReasonRefused &&
		shareRejected[0].Status == derecpb.StatusEnum_TOO_FREQUENT,
		"expected one ShareRejected(TOO_FREQUENT) from helper-a, got %+v", shareRejected)
	fmt.Println("  helper-a Save → RefusalTooFrequent; owner ShareRejected(status=TOO_FREQUENT)  ✓")

	helperA.shareStore.mu.Lock()
	helperA.shareStore.refuseSaves = false
	helperA.shareStore.refuseVerifications = true
	helperA.shareStore.mu.Unlock()
	_, err := owner.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
		SecretID: protocolSecretID,
		Version:  version,
		Target:   protocol.TargetAll(),
	})
	must(err, "owner.Start(VerifyShares)")
	var verifyRejected []protocol.Event
	verified := 0
	for _, ev := range pumpMany(peers) {
		switch ev.Type {
		case protocol.EventTypeShareVerifyRejected:
			verifyRejected = append(verifyRejected, ev)
		case protocol.EventTypeShareVerified:
			verified++
		}
	}
	assertTrue(len(verifyRejected) == 1 && verifyRejected[0].ChannelID == channelA &&
		verifyRejected[0].Status == derecpb.StatusEnum_TOO_FREQUENT,
		"expected one ShareVerifyRejected(TOO_FREQUENT) from helper-a, got %+v", verifyRejected)
	assertTrue(verified == 1, "helper-b must still prove possession, got %d ShareVerified", verified)
	fmt.Println("  helper-a RecordVerification → RefusalTooFrequent; owner ShareVerifyRejected(status=TOO_FREQUENT)  ✓")

	fmt.Println("Protocol share store refusal test passed.")
}

// runRequestFailedToken: with AutoRespondOnFailure off (the default), a
// request whose handling fails is not answered by the library. It is reported
// as a RequestFailed event carrying a token, and Reject on that token sends the
// one response the peer is owed. The failure is a share store backend error on
// an accepted StoreShare; the owner observes exactly one ShareRejected carrying
// the status passed to Reject.
func runRequestFailedToken() {
	fmt.Println("=== Protocol failed request answered through its token test ===")

	owner := newPeer("owner", "https://owner.example.com", 2)
	helperA := newPeer("helper-a", "https://helper-a.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b.example.com", 2)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()

	channelA := pairPeers(owner, helperA, 1)
	pairPeers(owner, helperB, 2)

	helperA.shareStore.mu.Lock()
	helperA.shareStore.failSaves = true
	helperA.shareStore.mu.Unlock()
	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{10}, Name: "failing", Data: []byte("payload")}},
	})
	must(err, "owner.Start(ProtectSecret)")
	var version uint32
	for _, ev := range events {
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			version = *ev.Version
		}
	}
	assertTrue(version != 0, "Start(ProtectSecret) must emit ProtectSecretStarted, got %+v", events)

	var ownerEvents []protocol.Event
	var failed []protocol.Event
	for _, entry := range owner.drain() {
		switch entry.uri {
		case helperB.uri:
			deliver(helperB, entry.message)
			for _, reply := range helperB.drain() {
				ownerEvents = append(ownerEvents, deliver(owner, reply.message)...)
			}
		case helperA.uri:
			for _, ev := range deliver(helperA, entry.message) {
				if ev.Type == protocol.EventTypeRequestFailed {
					failed = append(failed, ev)
				}
			}
		default:
			fail("no peer for destination uri %s", entry.uri)
		}
	}
	assertTrue(len(failed) == 1, "helper-a must report one RequestFailed, got %+v", failed)
	rf := failed[0]
	assertTrue(rf.ChannelID == channelA && rf.ActionKind == protocol.ActionKindStoreShare &&
		!rf.Responded && len(rf.Action) > 0 && rf.ErrorCode != "" &&
		rf.Status == derecpb.StatusEnum_FAIL && rf.Memo == "request could not be processed",
		"unexpected RequestFailed: %+v", rf)
	pending := helperA.drain()
	assertTrue(len(pending) == 0,
		"with AutoRespondOnFailure off, helper-a must not answer by itself; sent %d", len(pending))
	fmt.Printf("  helper-a Save fails → RequestFailed(action_kind=%s, responded=false, status=%s, memo=%q, error_code=%s) with a token, nothing sent  ✓\n",
		rf.ActionKind, rf.Status, rf.Memo, rf.ErrorCode)

	must(helperA.proto.Reject(rf.Action, rf.Status, rf.Memo), "helper-a Reject(token)")
	replies := helperA.drain()
	assertTrue(len(replies) == 1, "Reject(token) must send exactly one response; sent %d", len(replies))
	ownerEvents = append(ownerEvents, deliver(owner, replies[0].message)...)

	var rejected []protocol.Event
	for _, ev := range ownerEvents {
		if ev.Type == protocol.EventTypeShareRejected {
			rejected = append(rejected, ev)
		}
	}
	assertTrue(len(rejected) == 1 && rejected[0].ChannelID == channelA &&
		rejected[0].Version != nil && *rejected[0].Version == version &&
		rejected[0].Reason == protocol.ShareRejectReasonRefused &&
		rejected[0].Status == derecpb.StatusEnum_FAIL && rejected[0].Memo == rf.Memo,
		"expected one ShareRejected(FAIL, event memo) from helper-a, got %+v", rejected)
	fmt.Println("  helper-a Reject(token, event Status, event Memo) → one response; owner ShareRejected(status=FAIL, same memo)  ✓")

	fmt.Println("Protocol failed request answered through its token test passed.")
}

// runExpiredChannelCleanup: with the automatic sweep disabled, a Pending
// replica pairing survives a manual sweep, stays usable afterwards, and once
// Paired is never swept. Mirrors run_expired_channel_cleanup_flow in
// e2e-tests/rust/src/protocol.rs.
//
// The contradictory pair — Enabled false alongside a non-zero timeout — is
// the point: the wrapper must forward both values verbatim and let the
// library decide that a disabled policy ignores its timeout. A wrapper that
// interpreted the flag locally (dropping the timeout, or substituting its
// own default) would still pass a happy-path test, so the config is chosen
// to fail if any interpretation crept into the Go layer.
func runExpiredChannelCleanup() {
	fmt.Println("=== Protocol expired-channel cleanup test ===")

	disabled := func(label, uri string, replicaID uint64) *peer {
		p, err := newPeerWithConfig(label, uri, protocol.Config{
			DeRecProtocolConfig: protocol.DeRecProtocolConfig{
				Threshold: proto.Uint32(2),
				ReplicaID: &replicaID,
				Timeouts: &protocol.Timeouts{
					ExpiredChannels: &protocol.RemoveExpiredChannelsPolicy{
						Enabled:       false,
						TimeoutInSecs: 900,
					},
				},
			},
		})
		must(err, fmt.Sprintf("protocol.New(%s)", label))
		return p
	}
	owner := disabled("owner", "https://owner-cleanup.example.com", 11)
	replica := disabled("replica", "https://replica-cleanup.example.com", 12)
	defer owner.proto.Close()
	defer replica.proto.Close()

	channelID := pairReplicaHandshake(owner, replica, 0xEC0001)

	// Both ends are Pending until the fingerprints are compared, and with
	// the policy disabled nothing sweeps them.
	removed, err := owner.proto.RemoveExpiredChannels(3600)
	must(err, "owner RemoveExpiredChannels(3600)")
	assertTrue(len(removed) == 0, "a Pending channel younger than the threshold survives the sweep, got %v", removed)
	fmt.Println("  Pending replica pairing survives RemoveExpiredChannels(3600) under a disabled policy  ✓")

	// Still usable: the fingerprint round-trip completes, which it could not
	// had the sweep dropped the channel or its key.
	crossConfirmFingerprint(owner, replica, channelID)
	fmt.Println("  the swept-over pairing still completes its fingerprint round-trip  ✓")

	removed, err = owner.proto.RemoveExpiredChannels(0)
	must(err, "owner RemoveExpiredChannels(0) after verification")
	assertTrue(len(removed) == 0, "Paired channels are out of scope for the sweep, got %v", removed)
	fmt.Println("  Paired channel is never swept  ✓")
	fmt.Println("Protocol expired-channel cleanup test passed.")
}

// testSharedKey is the 32-byte channel key the seeded-store flows plant
// alongside a channel record.
func testSharedKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte((i*11 + 5) & 0xff)
	}
	return key
}

// hasSharedKey reports whether p's SecretStore still holds a SharedKey for
// channelID.
func hasSharedKey(p *peer, channelID uint64) bool {
	_, ok, err := p.secretStore.Load(protocolSecretID, channelID, protocol.SecretKindSharedKey)
	must(err, fmt.Sprintf("[%s] secretStore.Load(%d)", p.label, channelID))
	return ok
}

// hasChannelRecord reports whether p's ChannelStore still holds the record
// addressed by (channelID, replicaID).
func hasChannelRecord(p *peer, channelID, replicaID uint64) bool {
	_, ok, err := p.channelStore.Load(protocolSecretID, channelID, replicaID)
	must(err, fmt.Sprintf("[%s] channelStore.Load(%d, %d)", p.label, channelID, replicaID))
	return ok
}

// assertFingerprintMismatch checks that err is the Pairing-category
// FingerprintMismatch a rejected VerifyFingerprint returns, naming the
// channel it was about.
func assertFingerprintMismatch(err error, channelID uint64, label string) {
	var fpErr *derec.Error
	assertTrue(errors.As(err, &fpErr) && fpErr.Code == derec.CodeFingerprintMismatch && fpErr.Category == derec.CategoryPairing,
		"%s must fail with Pairing/CodeFingerprintMismatch (17), got %v", label, err)
	assertChannelID(fpErr, channelID, label)
}

// assertChannelID checks that err names channelID as the channel it is about.
func assertChannelID(err *derec.Error, channelID uint64, label string) {
	assertTrue(err.ChannelID != nil && *err.ChannelID == channelID,
		"%s must name channel %d, got %v", label, channelID, err.ChannelID)
}

// runFingerprintMismatch: VerifyFingerprint(wrong) on a still-Pending channel
// is the man-in-the-middle case. It must fail with FingerprintMismatch and
// revoke the pairing, so neither the member record nor the channel key
// survives.
func runFingerprintMismatch() {
	fmt.Println("=== Protocol fingerprint mismatch test ===")

	const channelID = uint64(5151)
	const replicaID = uint64(0xcafe)

	node := newPeer("owner", "https://owner-fp-mismatch.example.com", 2)
	defer node.proto.Close()

	// The post-replica-pair state: a Pending member and its shared key,
	// awaiting the fingerprint confirmation that would make it Paired.
	must(node.channelStore.Save(protocolSecretID, protocol.ChannelRecord{Replica: &protocol.ReplicaMember{
		ChannelID:         channelID,
		ReplicaID:         replicaID,
		Transports:        []protocol.TransportEndpoint{{URI: "https://peer.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}},
		CommunicationInfo: map[string]string{},
		Role:              protocol.ReplicaRoleDestination,
		Status:            protocol.ChannelStatusPending,
		CreatedAt:         nowSeconds(),
	}}), "seed replica member")
	must(node.secretStore.Save(protocolSecretID, channelID, protocol.SecretValue{Kind: protocol.SecretKindSharedKey, Bytes: testSharedKey()}),
		"seed shared key")

	assertFingerprintMismatch(node.proto.VerifyFingerprint(channelID, "0000-0000-0000-0000"), channelID, "VerifyFingerprint(wrong)")
	fmt.Println("  verifyFingerprint(wrong) fails with FingerprintMismatch  ✓")

	assertTrue(!hasChannelRecord(node, channelID, replicaID), "VerifyFingerprint(wrong) must remove the member record")
	assertTrue(!hasSharedKey(node, channelID), "VerifyFingerprint(wrong) must remove the channel key")
	fmt.Println("  member record and channel key removed  ✓")

	fmt.Println("Protocol fingerprint mismatch test passed.")
}

// runNoKeysFingerprintMismatch drives the same rejection over a real NoKeys
// pairing: the owner refuses the fingerprint before either side confirmed it.
// Only the rejecting side revokes; the helper's Pending channel is its own
// and stays until it confirms or rejects on its side.
func runNoKeysFingerprintMismatch() {
	fmt.Println("=== Protocol NoKeys fingerprint mismatch test ===")

	owner := newPeer("owner", "https://owner-nokeys-mismatch.example.com", 2)
	helper := newPeer("helper", "https://helper-nokeys-mismatch.example.com", 2)
	defer owner.proto.Close()
	defer helper.proto.Close()

	channelID := pairPeersWithMode(owner, helper, 920, protocol.ContactModeNoKeys)

	fingerprint, err := owner.proto.GetFingerprint(channelID)
	must(err, "owner GetFingerprint")
	assertFingerprintMismatch(owner.proto.VerifyFingerprint(channelID, fingerprint+"\x00junk"), channelID, "owner VerifyFingerprint(correct + NUL suffix)")
	fmt.Println("  owner verifyFingerprint(correct + NUL suffix) fails with FingerprintMismatch  ✓")

	assertTrue(!hasChannelRecord(owner, channelID, 0), "owner must drop the rejected helper channel")
	_, err = owner.proto.GetFingerprint(channelID)
	assertTrue(err != nil, "owner GetFingerprint must fail once the channel key is gone")
	fmt.Println("  owner channel record and key removed  ✓")

	rec, ok, err := helper.channelStore.Load(protocolSecretID, channelID, 0)
	must(err, "helper channelStore.Load")
	assertTrue(ok && rec.Helper.Status == protocol.ChannelStatusPending,
		"helper channel must remain Pending, got ok=%v record=%+v", ok, rec.Helper)
	_, err = helper.proto.GetFingerprint(channelID)
	must(err, "helper GetFingerprint after owner rejection")
	fmt.Println("  helper channel untouched: still Pending, fingerprint derivable  ✓")

	fmt.Println("Protocol NoKeys fingerprint mismatch test passed.")
}

// runExpiredPendingPairingLosesItsKey checks that the expired-channel sweep
// takes a Pending channel's SharedKey with its record, for helper channels and
// replica members alike, while a Paired channel is never swept.
func runExpiredPendingPairingLosesItsKey() {
	fmt.Println("=== Protocol expired Pending channel key cleanup test ===")

	node, err := newPeerWithConfig("owner", "https://owner-expired-key.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold: proto.Uint32(2),
			Timeouts: &protocol.Timeouts{
				ExpiredChannels: &protocol.RemoveExpiredChannelsPolicy{
					Enabled:       false,
					TimeoutInSecs: 900,
				},
			},
		},
	})
	must(err, "protocol.New(expired-key)")
	defer node.proto.Close()

	const (
		pendingHelper  = uint64(6161)
		pendingReplica = uint64(6162)
		pairedHelper   = uint64(6163)
		replicaID      = uint64(0xbeef)
	)
	transports := []protocol.TransportEndpoint{{URI: "https://peer.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}}

	for _, rec := range []protocol.ChannelRecord{
		{Helper: &protocol.HelperChannel{
			ChannelID: pendingHelper, Transports: transports, CommunicationInfo: map[string]string{},
			PeerRole: protocol.SenderKindHelper, Status: protocol.ChannelStatusPending, CreatedAt: 1700000000, Weight: 1,
		}},
		{Replica: &protocol.ReplicaMember{
			ChannelID: pendingReplica, ReplicaID: replicaID, Transports: transports, CommunicationInfo: map[string]string{},
			Role: protocol.ReplicaRoleDestination, Status: protocol.ChannelStatusPending, CreatedAt: 1700000000,
		}},
		{Helper: &protocol.HelperChannel{
			ChannelID: pairedHelper, Transports: transports, CommunicationInfo: map[string]string{},
			PeerRole: protocol.SenderKindHelper, Status: protocol.ChannelStatusPaired, CreatedAt: 1700000000, Weight: 1,
		}},
	} {
		must(node.channelStore.Save(protocolSecretID, rec), "seed channel record")
	}
	for _, cid := range []uint64{pendingHelper, pendingReplica, pairedHelper} {
		must(node.secretStore.Save(protocolSecretID, cid, protocol.SecretValue{Kind: protocol.SecretKindSharedKey, Bytes: testSharedKey()}),
			fmt.Sprintf("seed shared key %d", cid))
	}

	removed, err := node.proto.RemoveExpiredChannels(60)
	must(err, "RemoveExpiredChannels(60)")
	assertTrue(slices.Contains(removed, pendingHelper) && slices.Contains(removed, pendingReplica) && !slices.Contains(removed, pairedHelper),
		"RemoveExpiredChannels must report %d and %d but not %d, got %v", pendingHelper, pendingReplica, pairedHelper, removed)
	fmt.Printf("  sweep removed %v, Paired %d kept  ✓\n", removed, pairedHelper)

	assertTrue(!hasChannelRecord(node, pendingHelper, 0) && !hasSharedKey(node, pendingHelper),
		"expired Pending helper channel %d must lose its record and SharedKey", pendingHelper)
	assertTrue(!hasChannelRecord(node, pendingReplica, replicaID) && !hasSharedKey(node, pendingReplica),
		"expired Pending replica channel %d must lose its record and SharedKey", pendingReplica)
	fmt.Println("  expired Pending channels lost their record and SharedKey  ✓")

	assertTrue(hasChannelRecord(node, pairedHelper, 0) && hasSharedKey(node, pairedHelper),
		"Paired channel %d must keep its record and SharedKey", pairedHelper)
	fmt.Println("  Paired channel kept its record and SharedKey  ✓")

	fmt.Println("Protocol expired Pending channel key cleanup test passed.")
}

// runUnsafeConnection proves the unsafe_connection setting survives the JSON
// config boundary and actually changes behaviour.
//
// Worth its own test because the failure mode is silent: the Rust side reads
// the field with serde's `default`, so a name mismatch between this SDK and
// the FFI config would deserialize as `false` and the setting would appear to
// do nothing — with every other test still passing. Exactly the shape of the
// bug that made three enum variants `undefined` in the JS shims.
func runUnsafeConnection() {
	fmt.Println("=== Protocol unsafe_connection config test ===")

	build := func(uri string, allow bool) error {
		cfg := protocol.Config{
			SecretID: protocolSecretID,
			DeRecProtocolConfig: protocol.DeRecProtocolConfig{
				OwnTransports:    []protocol.TransportProtocolParam{{URI: uri, Protocol: int32(derecpb.Protocol_HTTPS)}},
				Threshold:        proto.Uint32(2),
				UnsafeConnection: &allow,
			},
		}
		p, err := protocol.New(
			protocol.Stores{
				Channel:    newMemChannelStore(),
				Share:      newMemShareStore(),
				Secret:     newMemSecretStore(),
				UserSecret: newMemUserSecretStore(),
				State:      newMemStateStore(),
			},
			newMemTransport(), cfg,
		)
		if err != nil {
			return err
		}
		p.Close()
		return nil
	}

	// Loopback is free — a local dev server needs no configuration.
	must(build("http://127.0.0.1:8080", false), "loopback plaintext with unsafe_connection=false")
	fmt.Println("  loopback http accepted with unsafe_connection=false  ✓")

	// A LAN address is not, until asked for. If the field name did not match
	// the FFI config, this would build and the assertion would fail here.
	if err := build("http://192.168.1.42:8080", false); err == nil {
		panic("LAN plaintext must be refused when unsafe_connection=false — " +
			"the setting is not reaching the library")
	}
	fmt.Println("  LAN http refused with unsafe_connection=false  ✓")

	must(build("http://192.168.1.42:8080", true), "LAN plaintext with unsafe_connection=true")
	fmt.Println("  LAN http accepted with unsafe_connection=true  ✓")

	fmt.Println("Protocol unsafe_connection config test passed.")
}

// runConfigSurface exercises the config knobs and validation rules an
// application reaches through the Go SDK, each of which crosses the FFI as a
// JSON field. A mismatch between this shim's field names and the Rust
// DeRecProtocolConfig would fail the build rather than apply, so each
// assertion here is checking that the value actually arrived.
func runConfigSurface() {
	fmt.Println("=== Protocol config surface test ===")

	base := func() protocol.Config {
		return protocol.Config{
			SecretID: protocolSecretID,
			DeRecProtocolConfig: protocol.DeRecProtocolConfig{
				OwnTransports: []protocol.TransportProtocolParam{{URI: "https://owner.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}},
				Threshold:     proto.Uint32(2),
			},
		}
	}
	build := func(cfg protocol.Config) (*protocol.DeRecProtocol, error) {
		return protocol.New(
			protocol.Stores{
				Channel:    newMemChannelStore(),
				Share:      newMemShareStore(),
				Secret:     newMemSecretStore(),
				UserSecret: newMemUserSecretStore(),
				State:      newMemStateStore(),
			},
			newMemTransport(), cfg,
		)
	}

	// ParameterRange reaches the library. Bounds that cannot intersect any
	// peer range would still build — this only proves the field is carried,
	// which is what was missing before it existed in the FFI config.
	cfg := base()
	cfg.ParameterRange = &protocol.ParameterRange{
		MinShareSize:                1,
		MaxShareSize:                1 << 20,
		MinTimeBetweenVerifications: 1,
		MaxTimeBetweenVerifications: 3600,
	}
	p, err := build(cfg)
	must(err, "build with ParameterRange")
	p.Close()
	fmt.Println("  ParameterRange accepted by the FFI config  ✓")

	// A negative bound, or a min above a non-zero max, is refused by the
	// library, not by this SDK.
	for _, bad := range []struct {
		label string
		r     protocol.ParameterRange
	}{
		{"a negative min", protocol.ParameterRange{MinShareSize: -1, MaxShareSize: 1 << 20}},
		{"min above a non-zero max", protocol.ParameterRange{MinShareSize: 4096, MaxShareSize: 1024}},
	} {
		cfg = base()
		cfg.ParameterRange = &bad.r
		var rangeErr *derec.Error
		_, err := build(cfg)
		assertTrue(errors.As(err, &rangeErr) && rangeErr.Code == derec.CodeInvalidInput,
			"a ParameterRange with %s must fail New with CodeInvalidInput, got %v", bad.label, err)
	}
	fmt.Println("  malformed ParameterRange (negative, min > max) refused with CodeInvalidInput  ✓")

	// A device serves at most one endpoint per protocol: two HTTPS entries
	// contradict rather than extend, so the set is refused even though each
	// entry is individually well-formed.
	cfg = base()
	cfg.OwnTransports = []protocol.TransportProtocolParam{
		{URI: "https://a.example", Protocol: int32(derecpb.Protocol_HTTPS)},
		{URI: "https://b.example", Protocol: int32(derecpb.Protocol_HTTPS)},
	}
	if _, err := build(cfg); err == nil {
		panic("two endpoints of one protocol must be refused — " +
			"the one-per-protocol rule is not reaching the library")
	}
	fmt.Println("  two endpoints of one protocol refused  ✓")

	// Distinct protocols are what the list is for.
	cfg = base()
	cfg.OwnTransports = []protocol.TransportProtocolParam{
		{URI: "https://a.example", Protocol: int32(derecpb.Protocol_HTTPS)},
		{URI: "grpcs://a.example:443", Protocol: int32(derecpb.Protocol_GRPC)},
	}
	p, err = build(cfg)
	must(err, "build with one endpoint per protocol")
	fmt.Println("  distinct protocols accepted  ✓")

	// SetOwnTransports replaces the whole set, and is refused the same way
	// the builder is when it would produce a duplicate.
	must(p.SetOwnTransports([]protocol.TransportProtocolParam{
		{URI: "https://only.example", Protocol: int32(derecpb.Protocol_HTTPS)},
	}), "SetOwnTransports replaces the set")
	fmt.Println("  SetOwnTransports replaces the whole set  ✓")

	if err := p.SetOwnTransports([]protocol.TransportProtocolParam{
		{URI: "https://a.example", Protocol: int32(derecpb.Protocol_HTTPS)},
		{URI: "https://b.example", Protocol: int32(derecpb.Protocol_HTTPS)},
	}); err == nil {
		panic("SetOwnTransports must apply the same one-per-protocol rule as the builder")
	}
	fmt.Println("  SetOwnTransports refuses a duplicate protocol  ✓")

	// An empty list is refused by the core, which the SDK forwards as is.
	var emptyErr *derec.Error
	if err := p.SetOwnTransports([]protocol.TransportProtocolParam{}); !errors.As(err, &emptyErr) ||
		emptyErr.Code != derec.CodeInvalidInput {
		panic(fmt.Sprintf("SetOwnTransports with no endpoints must fail with CodeInvalidInput, got %v", err))
	}
	fmt.Println("  SetOwnTransports refuses an empty list  ✓")
	p.Close()

	// The error constants are a mirror of the Rust DEREC_CODE_* values.
	// Drift here means an application branching on a code would take the
	// wrong branch, which no other test would catch.
	assertTrue(derec.CodeReplicaIDConflict == 16,
		"CodeReplicaIDConflict must be 16, got %d", derec.CodeReplicaIDConflict)
	assertTrue(derec.CodeUnsupportedByPeer == 19 && derec.CodeIncompatibleKeyRotation == 50,
		"CodeUnsupportedByPeer must be 19 and CodeIncompatibleKeyRotation 50, got %d and %d",
		derec.CodeUnsupportedByPeer, derec.CodeIncompatibleKeyRotation)
	assertTrue(derec.CodeNoUsableEndpoint == 121,
		"CodeNoUsableEndpoint must be 121, got %d", derec.CodeNoUsableEndpoint)
	assertTrue(derec.CodeTooManySubshares == 66,
		"CodeTooManySubshares must be 66, got %d", derec.CodeTooManySubshares)
	assertTrue(derec.CodeInvalidKeepVersion == 67,
		"CodeInvalidKeepVersion must be 67, got %d", derec.CodeInvalidKeepVersion)
	assertTrue((&derec.Error{Code: derec.CodeInvalidKeepVersion}).CodeName() == "invalid_keep_version",
		"CodeInvalidKeepVersion must be named invalid_keep_version, got %q", (&derec.Error{Code: derec.CodeInvalidKeepVersion}).CodeName())
	assertTrue(derec.CodeVersionExhausted == 68,
		"CodeVersionExhausted must be 68, got %d", derec.CodeVersionExhausted)
	assertTrue((&derec.Error{Code: derec.CodeVersionExhausted}).CodeName() == "version_exhausted",
		"CodeVersionExhausted must be named version_exhausted, got %q", (&derec.Error{Code: derec.CodeVersionExhausted}).CodeName())
	assertTrue(derec.CodeContactInUse == 24,
		"CodeContactInUse must be 24, got %d", derec.CodeContactInUse)
	assertTrue((&derec.Error{Code: derec.CodeContactInUse}).CodeName() == "contact_in_use",
		"CodeContactInUse must be named contact_in_use, got %q", (&derec.Error{Code: derec.CodeContactInUse}).CodeName())
	assertTrue(derec.CodeCommunicationInfoRejected == 25,
		"CodeCommunicationInfoRejected must be 25, got %d", derec.CodeCommunicationInfoRejected)
	assertTrue((&derec.Error{Code: derec.CodeCommunicationInfoRejected}).CodeName() == "communication_info_rejected",
		"CodeCommunicationInfoRejected must be named communication_info_rejected, got %q", (&derec.Error{Code: derec.CodeCommunicationInfoRejected}).CodeName())
	assertTrue(derec.CodeFingerprintCommitmentMismatch == 48,
		"CodeFingerprintCommitmentMismatch must be 48, got %d", derec.CodeFingerprintCommitmentMismatch)
	assertTrue(derec.CategoryStateStore == 15,
		"CategoryStateStore must be 15, got %d", derec.CategoryStateStore)
	assertTrue(derec.CodeTransportSendFailed == 123,
		"CodeTransportSendFailed must be 123, got %d", derec.CodeTransportSendFailed)
	assertTrue(derec.CategoryTransport == 16,
		"CategoryTransport must be 16, got %d", derec.CategoryTransport)
	fmt.Println("  error code/category values match the FFI  ✓")

	fmt.Println("Protocol config surface test passed.")
}

func runUnconfirmedDestination() {
	fmt.Println("=== Protocol unconfirmed replica destination test ===")

	sourceID, destinationID := uint64(0x50505050), uint64(0xDE57DE57)
	source := newPeerWithReplicaID("source", "https://source.example.com", 2, &sourceID)
	destination := newPeerWithReplicaID("destination", "https://destination.example.com", 2, &destinationID)

	pairingChannelID := uint64(31)
	contact, err := source.proto.CreateContact(&pairingChannelID, protocol.ContactModeInlineKeys, nil)
	must(err, "source.CreateContact")
	_, err = destination.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:    protocol.SenderKindReplicaDestination,
		Contact: contact.ContactBytes,
	})
	must(err, "destination.Start(Pairing)")
	handshake := append(pump(destination, source), pump(source, destination)...)
	var replicaChannel uint64
	for _, ev := range handshake {
		if ev.Type == protocol.EventTypePairingCompleted {
			replicaChannel = ev.ChannelID
		}
	}
	assertTrue(replicaChannel != 0, "the replica handshake must complete")

	destinationFp, err := destination.proto.GetFingerprint(replicaChannel)
	must(err, "destination.GetFingerprint")
	must(source.proto.VerifyFingerprint(replicaChannel, destinationFp), "source.VerifyFingerprint")
	_, err = source.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{})
	must(err, "the source's application publishes once the source confirmed")

	var ignored bool
	for _, ev := range pump(source, destination) {
		switch ev.Type {
		case protocol.EventTypeMessageIgnored:
			ignored = ignored || (ev.Reason == protocol.IgnoreReasonPendingVerification &&
				ev.ChannelID == replicaChannel)
		case protocol.EventTypeReplicaSecretInstalled, protocol.EventTypeReplicaSecretReceived, protocol.EventTypeReplicaSecretAcked:
			fail("nothing may be installed or acknowledged before the destination confirms, got %s", ev.Type)
		}
	}
	assertTrue(ignored, "a copy sent before the destination confirms must surface as MessageIgnored(PendingVerification)")
	fmt.Println("  copy sent before the destination confirmed was ignored  ✓")

	sourceFp, err := source.proto.GetFingerprint(replicaChannel)
	must(err, "source.GetFingerprint")
	must(destination.proto.VerifyFingerprint(replicaChannel, sourceFp), "destination.VerifyFingerprint")
	_, err = destination.proto.Start(protocol.FlowKindReplicaDiscovery, nil)
	must(err, "destination.Start(ReplicaDiscovery)")

	var installed *protocol.Event
	var seen []string
	for _, ev := range pump(destination, source) {
		seen = append(seen, ev.Type)
		if ev.Type == protocol.EventTypeReplicaSecretInstalled {
			installed = &ev
		}
	}
	assertTrue(installed != nil, "after confirming, ReplicaDiscovery must install the copy, got %v", seen)
	fmt.Println("  destination pulled the copy with ReplicaDiscovery after confirming  ✓")

	assertTrue(installed.AuthorReplicaID != nil && *installed.AuthorReplicaID == sourceID,
		"ReplicaSecretInstalled.AuthorReplicaID must name the publisher %d, got %v", sourceID, installed.AuthorReplicaID)
	held, ok, err := destination.userSecrets.LoadLatest(protocolSecretID)
	must(err, "destination.userSecrets.LoadLatest")
	assertTrue(ok, "the destination must persist the installed user secrets")
	assertTrue(held.AuthorReplicaID != nil && *held.AuthorReplicaID == sourceID,
		"the destination's user-secret store must record author %d, got %v", sourceID, held.AuthorReplicaID)
	fmt.Println("  installed copy names the publisher as author, in the event and in the store  ✓")

	fmt.Println("Protocol unconfirmed replica destination test passed.")
	fmt.Println()
}

// startReplicaScan has scanner start a replica pairing of kind on a fresh
// InlineKeys contact from creator — mirroring `start_replica_scan` in
// e2e-tests/rust/src/protocol.rs. Nothing is delivered.
func startReplicaScan(scanner, creator *peer, transient uint64, kind protocol.SenderKind) {
	contact, err := creator.proto.CreateContact(&transient, protocol.ContactModeInlineKeys, nil)
	must(err, fmt.Sprintf("[%s] CreateContact", creator.label))
	_, err = scanner.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:    kind,
		Contact: contact.ContactBytes,
	})
	must(err, fmt.Sprintf("[%s] Start(Pairing)", scanner.label))
}

// assertProtects fails unless owner can start a ProtectSecret round —
// mirroring `assert_protects` in e2e-tests/rust/src/protocol.rs.
func assertProtects(owner *peer, name string) {
	_, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{11}, Name: name, Data: []byte(name)}},
	})
	must(err, fmt.Sprintf("ProtectSecret (%s) must succeed", name))
}

// confirmFingerprints has both ends of a channel confirm the other's
// fingerprint, and nothing more.
func confirmFingerprints(a, b *peer, channelID uint64) {
	aFp, err := a.proto.GetFingerprint(channelID)
	must(err, fmt.Sprintf("[%s] GetFingerprint", a.label))
	bFp, err := b.proto.GetFingerprint(channelID)
	must(err, fmt.Sprintf("[%s] GetFingerprint", b.label))
	assertTrue(aFp == bFp, "both ends must derive the same fingerprint, got %q and %q", aFp, bFp)
	must(a.proto.VerifyFingerprint(channelID, bFp), fmt.Sprintf("[%s] VerifyFingerprint", a.label))
	must(b.proto.VerifyFingerprint(channelID, aFp), fmt.Sprintf("[%s] VerifyFingerprint", b.label))
}

// crossConfirmFingerprint has both ends of a channel confirm the other's
// fingerprint and, when owner holds no helper record on it, publishes as the
// owner's application does once a replica pairing is confirmed — mirroring
// `cross_confirm_fingerprint` in e2e-tests/rust/src/protocol.rs.
func crossConfirmFingerprint(owner, replica *peer, channelID uint64) {
	confirmFingerprints(owner, replica, channelID)
	_, isHelper, err := owner.channelStore.Load(owner.proto.SecretID(), channelID, 0)
	must(err, fmt.Sprintf("[%s] channelStore.Load(%d)", owner.label, channelID))
	if !isHelper {
		publishAfterConfirming(owner)
	}
}

// publishAfterConfirming is what the owner's application does once both
// sides of a replica pairing have confirmed: publish the latest snapshot, or
// an empty one when there is none, so the joiner receives the vault, the
// roster and the group key — mirroring `publish_after_confirming` in
// e2e-tests/rust/src/protocol.rs.
func publishAfterConfirming(source *peer) {
	latest, ok, err := source.userSecrets.LoadLatest(source.proto.SecretID())
	must(err, fmt.Sprintf("[%s] userSecrets.LoadLatest", source.label))
	var params protocol.ProtectSecretParams
	if ok {
		params.Secrets = latest.Secrets
		params.Description = latest.Description
	}
	_, err = source.proto.Start(protocol.FlowKindProtectSecret, params)
	must(err, fmt.Sprintf("[%s] the application's publish after confirming", source.label))
}

// runAbandonedReplicaPairing: a replica pairing the peer never answers leaves
// only a Pending placeholder, so publishing to helpers still works while it
// is in flight, a later confirmed pairing fixes the group channel, and the
// expiry sweep of the abandoned one does not disturb it — mirroring
// `run_abandoned_replica_pairing_flow` in e2e-tests/rust/src/protocol.rs.
func runAbandonedReplicaPairing() {
	fmt.Println("=== Protocol abandoned replica pairing test ===")

	aID, bID, cID := uint64(0xA1A1), uint64(0xB2B2), uint64(0xC3C3)
	a, err := newPeerWithConfig("replica-a", "https://replica-a-abandoned.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold: proto.Uint32(2),
			ReplicaID: &aID,
			Timeouts: &protocol.Timeouts{
				ExpiredChannels: &protocol.RemoveExpiredChannelsPolicy{Enabled: true, TimeoutInSecs: 1},
			},
		},
	})
	must(err, "protocol.New(replica-a)")
	defer a.proto.Close()
	b := newPeerWithReplicaID("replica-b", "https://replica-b-abandoned.example.com", 2, &bID)
	c := newPeerWithReplicaID("replica-c", "https://replica-c-abandoned.example.com", 2, &cID)
	defer b.proto.Close()
	defer c.proto.Close()

	// B never hears of the request.
	startReplicaScan(a, b, 100, protocol.SenderKindReplicaSource)
	a.drain()
	assertProtects(a, "while a replica pairing is pending")
	fmt.Println("  ProtectSecret succeeds while a replica pairing is pending  ✓")

	startReplicaScan(a, c, 200, protocol.SenderKindReplicaSource)
	handshake := append(pump(a, c), pump(c, a)...)
	var groupChannel uint64
	for _, ev := range handshake {
		if ev.Type == protocol.EventTypePairingCompleted && ev.PairingChannelID == 200 {
			groupChannel = ev.ChannelID
		}
	}
	assertTrue(groupChannel != 0, "the pairing with C must complete, got %+v", handshake)
	crossConfirmFingerprint(a, c, groupChannel)
	pumpMany([]*peer{a, c})
	assertProtects(a, "after a later pairing is confirmed")
	pumpMany([]*peer{a, c})
	fmt.Println("  ProtectSecret succeeds after the pairing with C is confirmed  ✓")

	time.Sleep(2100 * time.Millisecond)
	_, err = a.proto.Tick()
	must(err, "replica-a.Tick()")
	assertProtects(a, "after the expiry sweep")
	pumpMany([]*peer{a, c})
	fmt.Println("  ProtectSecret succeeds after the expiry sweep  ✓")

	own, err := a.channelStore.ListReplicas(a.proto.SecretID(), protocol.ReplicaFilter{
		ChannelFilter: protocol.ChannelFilter{IDs: []uint64{aID}},
	})
	must(err, "replica-a.channelStore.ListReplicas")
	assertTrue(len(own) == 1, "A must keep its own row, got %+v", own)
	assertTrue(own[0].ChannelID == groupChannel, "A's own row must be on the confirmed group channel %d, got %d", groupChannel, own[0].ChannelID)
	assertTrue(own[0].Status == protocol.ChannelStatusPaired, "A's own row must be Paired, got %v", own[0].Status)
	fmt.Println("  A's own row is on the C channel and Paired  ✓")

	fmt.Println("Protocol abandoned replica pairing test passed.")
}

// runReplicaPairingWithTheSameID: two devices configured with the same
// replica id, neither yet in a group, must not pair: neither would ever send
// a copy to a member carrying its own id. The creator refuses before anything
// is stored, and the scanner is told — mirroring
// `run_replica_pairing_with_the_same_id_flow` in e2e-tests/rust/src/protocol.rs.
func runReplicaPairingWithTheSameID() {
	fmt.Println("=== Protocol replica pairing with the same id test ===")

	sharedID := uint64(0xD1D1)
	creator := newPeerWithReplicaID("replica-a", "https://replica-a-same-id.example.com", 2, &sharedID)
	scanner := newPeerWithReplicaID("replica-b", "https://replica-b-same-id.example.com", 2, &sharedID)
	defer creator.proto.Close()
	defer scanner.proto.Close()

	startReplicaScan(scanner, creator, 310, protocol.SenderKindReplicaSource)
	request := scanner.drain()
	assertTrue(len(request) == 1, "the scanner sends one pair request, got %d", len(request))
	events := deliver(creator, request[0].message)
	assertTrue(len(events) == 1 && events[0].Type == protocol.EventTypePairingRefused &&
		events[0].Status == derecpb.StatusEnum_REPLICA_ID_CONFLICT &&
		events[0].ErrorCode == "replica_id_conflict",
		"the creator refuses with REPLICA_ID_CONFLICT, got %+v", events)
	fmt.Println("  [replica-a] process(PairRequest) → PairingRefused(REPLICA_ID_CONFLICT)  ✓")

	response := creator.drain()
	assertTrue(len(response) == 1, "the creator sends one refusing PairResponse, got %d", len(response))
	_, err := scanner.proto.Process(response[0].message)
	var de *derec.Error
	assertTrue(errors.As(err, &de) && de.Code == derec.CodeNonOKStatus &&
		de.PeerStatus == int32(derecpb.StatusEnum_REPLICA_ID_CONFLICT),
		"the scanner sees REPLICA_ID_CONFLICT, got %v", err)
	fmt.Println("  [replica-b] process(PairResponse) → NonOKStatus(REPLICA_ID_CONFLICT)  ✓")

	for _, p := range []*peer{creator, scanner} {
		members, err := p.channelStore.ListReplicas(p.proto.SecretID(), protocol.ReplicaFilter{})
		must(err, fmt.Sprintf("[%s] channelStore.ListReplicas", p.label))
		assertTrue(len(members) == 0, "[%s] holds no member after the refusal, got %+v", p.label, members)
	}
	fmt.Println("  neither device holds a replica member  ✓")

	fmt.Println("Protocol replica pairing with the same id test passed.")
}

// runRefusedRequestKeepsTheContact: a pairing request is not authenticated,
// so anyone holding a contact can send one the creator refuses on its own.
// The refusal is sent and reported, and the contact stays open: the intended
// peer still pairs on it — mirroring
// `run_refused_request_keeps_the_contact_flow` in e2e-tests/rust/src/protocol.rs.
func runRefusedRequestKeepsTheContact() {
	fmt.Println("=== Protocol refused request keeps the contact test ===")

	creator := newRotationPeer("creator", "https://helper-contact.example.com", protocol.KeyRotationRequired)
	intruder := newPeer("intruder", "https://intruder.example.com", 2)
	intended := newRotationPeer("intended", "https://owner-contact.example.com", protocol.KeyRotationRequired)
	defer creator.proto.Close()
	defer intruder.proto.Close()
	defer intended.proto.Close()

	channelID := uint64(320)
	contact, err := creator.proto.CreateContact(&channelID, protocol.ContactModeInlineKeys, nil)
	must(err, "creator.CreateContact")
	for _, scanner := range []*peer{intruder, intended} {
		_, err := scanner.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
			Kind:    protocol.SenderKindOwner,
			Contact: contact.ContactBytes,
		})
		must(err, fmt.Sprintf("[%s] Start(Pairing)", scanner.label))
	}

	request := intruder.drain()
	assertTrue(len(request) == 1, "the intruder sends one pair request, got %d", len(request))
	events := deliver(creator, request[0].message)
	assertTrue(len(events) == 1 && events[0].Type == protocol.EventTypePairingRefused &&
		events[0].ErrorCode == "incompatible_key_rotation",
		"the creator refuses the intruder on its own, got %+v", events)
	refusal := creator.drain()
	assertTrue(len(refusal) == 1, "the refusal is sent, got %d", len(refusal))
	_, err = intruder.proto.Process(refusal[0].message)
	assertTrue(err != nil, "the intruder is told")
	fmt.Println("  a request refused on its own → PairingRefused, refusal sent  ✓")

	rounds := pump(intended, creator)
	completed := false
	for _, ev := range rounds {
		if ev.Type == protocol.EventTypePairingCompleted {
			completed = true
		}
	}
	assertTrue(completed, "the intended peer pairs on the same contact, got %+v", rounds)
	pump(creator, intended)
	for _, p := range []*peer{creator, intended} {
		assertTrue(len(channelsOf(p)) > 0, "[%s] holds the channel", p.label)
	}
	fmt.Println("  the intended peer then pairs on the same contact  ✓")

	fmt.Println("Protocol refused request keeps the contact test passed.")
}

// runPrePairMessageOnTheWrongSide: `PrePair` messages travel in the clear and
// need only the channel id. A `PrePairRequest` is only ever sent to a
// contact's creator and a `PrePairResponse` only to the device that scanned
// it; on the other side each is refused as a message on an unknown channel,
// and the pairing in progress still completes — mirroring
// `run_pre_pair_message_on_the_wrong_side_flow` in e2e-tests/rust/src/protocol.rs.
func runPrePairMessageOnTheWrongSide() {
	fmt.Println("=== Protocol pre-pair message on the wrong side test ===")

	owner := newPeer("owner", "https://owner-prepair.example.com", 2)
	helper := newPeer("helper", "https://helper-prepair.example.com", 2)
	defer owner.proto.Close()
	defer helper.proto.Close()

	channelID := uint64(330)
	contact, err := owner.proto.CreateContact(&channelID, protocol.ContactModeHashedKeys, nil)
	must(err, "owner.CreateContact")
	_, err = helper.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:    protocol.SenderKindHelper,
		Contact: contact.ContactBytes,
	})
	must(err, "[helper] Start(Pairing)")

	sent := helper.drain()
	assertTrue(len(sent) == 1, "the helper sends one PrePairRequest, got %d", len(sent))
	prePairRequest := sent[0].message
	deliver(owner, prePairRequest)
	sent = owner.drain()
	assertTrue(len(sent) == 1, "the owner sends one PrePairResponse, got %d", len(sent))
	prePairResponse := sent[0].message

	_, err = owner.proto.Process(prePairResponse)
	var derr *derec.Error
	assertTrue(errors.As(err, &derr) && derr.Code == derec.CodeInvalidInput,
		"a PrePairResponse at the creator is an unknown channel, got %v", err)
	sent = owner.drain()
	assertTrue(len(sent) == 0, "the creator sends nothing, got %d", len(sent))
	fmt.Println("  PrePairResponse at the creator → invalid_input, nothing sent  ✓")

	deliver(helper, prePairResponse)
	_, err = helper.proto.Process(prePairRequest)
	derr = nil
	assertTrue(errors.As(err, &derr) && derr.Code == derec.CodeInvalidInput,
		"a PrePairRequest at the scanner is an unknown channel, got %v", err)
	fmt.Println("  PrePairRequest at the scanner → invalid_input  ✓")

	events := pump(helper, owner)
	completed := 0
	for _, ev := range events {
		if ev.Type == protocol.EventTypePairingCompleted {
			completed++
		}
	}
	assertTrue(completed >= 2, "the pairing completes on both sides, got %+v", events)
	fmt.Println("  the pairing then completes on both sides  ✓")

	fmt.Println("Protocol pre-pair message on the wrong side test passed.")
}

// runPrePairResponseWithAnotherCommitment: the `PrePair` leg travels in the
// clear, and the contact's binding hash covers the keys but not the
// fingerprint commitment. A `HashedKeys` contact carries its creator's
// commitment, so a `PrePairResponse` that returns the creator's keys with
// another commitment is refused, and the creator's own answer still pairs
// both sides — mirroring `run_pre_pair_response_with_another_commitment_flow`
// in e2e-tests/rust/src/protocol.rs.
func runPrePairResponseWithAnotherCommitment() {
	fmt.Println("=== Protocol pre-pair response with another commitment test ===")

	owner := newPeer("owner", "https://owner-commitment.example.com", 2)
	helper := newPeer("helper", "https://helper-commitment.example.com", 2)
	defer owner.proto.Close()
	defer helper.proto.Close()

	channelID := uint64(340)
	contact, err := owner.proto.CreateContact(&channelID, protocol.ContactModeHashedKeys, nil)
	must(err, "owner.CreateContact")
	var contactMsg derecpb.ContactMessage
	must(proto.Unmarshal(contact.ContactBytes, &contactMsg), "decode ContactMessage")
	assertTrue(len(contactMsg.GetPrePairFingerprintCommitment()) == 32,
		"a HashedKeys contact carries the creator's commitment, got %d bytes",
		len(contactMsg.GetPrePairFingerprintCommitment()))
	fmt.Println("  the HashedKeys contact carries the creator's commitment  ✓")

	_, err = helper.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:    protocol.SenderKindHelper,
		Contact: contact.ContactBytes,
	})
	must(err, "[helper] Start(Pairing)")
	sent := helper.drain()
	assertTrue(len(sent) == 1, "the helper sends one PrePairRequest, got %d", len(sent))
	deliver(owner, sent[0].message)
	sent = owner.drain()
	assertTrue(len(sent) == 1, "the owner sends one PrePairResponse, got %d", len(sent))
	genuine := sent[0].message

	var envelope derecpb.DeRecMessage
	must(proto.Unmarshal(genuine, &envelope), "decode the PrePairResponse envelope")
	var payload derecpb.DeRecPayload
	must(proto.Unmarshal(envelope.GetMessage(), &payload), "decode the PrePairResponse payload")
	var forged derecpb.PrePairResponseMessage
	must(proto.Unmarshal(payload.GetValue(), &forged), "decode PrePairResponseMessage")
	commitment := append([]byte(nil), forged.GetFingerprintCommitment()...)
	assertTrue(len(commitment) == 32, "the response carries a commitment, got %d bytes", len(commitment))
	commitment[0] ^= 0xff
	forged.FingerprintCommitment = commitment
	timestamp := timestamppb.Now()
	forged.Timestamp = timestamp
	payload.Value, err = proto.Marshal(&forged)
	must(err, "encode the forged PrePairResponseMessage")
	envelope.Message, err = proto.Marshal(&payload)
	must(err, "encode the forged payload")
	envelope.Timestamp = timestamp
	injected, err := proto.Marshal(&envelope)
	must(err, "encode the forged envelope")

	_, err = helper.proto.Process(injected)
	var derr *derec.Error
	assertTrue(errors.As(err, &derr) && derr.Code == derec.CodePrepairHashMismatch,
		"another commitment is a binding mismatch, got %v", err)
	sent = helper.drain()
	assertTrue(len(sent) == 0, "no PairRequest goes out, got %d", len(sent))
	fmt.Println("  PrePairResponse with another commitment → prepair_hash_mismatch  ✓")

	deliver(helper, genuine)
	events := pump(helper, owner)
	completed := 0
	for _, ev := range events {
		if ev.Type == protocol.EventTypePairingCompleted {
			completed++
		}
	}
	assertTrue(completed >= 2, "the pairing completes on both sides, got %+v", events)
	fmt.Println("  the creator's own answer then pairs both sides  ✓")

	fmt.Println("Protocol pre-pair response with another commitment test passed.")
}

// runContactOnTheGroupChannel: a contact naming the replica group's channel
// is refused before anything is sent, the group's traffic is still
// processed, and an expired Pending pairing record on that channel does not
// take the group's key — mirroring `run_contact_on_the_group_channel_flow`
// in e2e-tests/rust/src/protocol.rs.
func runContactOnTheGroupChannel() {
	fmt.Println("=== Protocol contact on the group channel test ===")

	aID, cID := uint64(0xA1A1), uint64(0xC3C3)
	a, err := newPeerWithConfig("replica-a", "https://replica-a-group-contact.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold: proto.Uint32(2),
			ReplicaID: &aID,
			Timeouts: &protocol.Timeouts{
				ExpiredChannels: &protocol.RemoveExpiredChannelsPolicy{Enabled: true, TimeoutInSecs: 1},
			},
		},
	})
	must(err, "protocol.New(replica-a)")
	defer a.proto.Close()
	c := newPeerWithReplicaID("replica-c", "https://replica-c-group-contact.example.com", 2, &cID)
	defer c.proto.Close()
	adversary := newPeer("adversary", "https://adversary-group-contact.example.com", 2)
	defer adversary.proto.Close()

	startReplicaScan(a, c, 200, protocol.SenderKindReplicaSource)
	handshake := append(pump(a, c), pump(c, a)...)
	var groupChannel uint64
	for _, ev := range handshake {
		if ev.Type == protocol.EventTypePairingCompleted && ev.PairingChannelID == 200 {
			groupChannel = ev.ChannelID
		}
	}
	assertTrue(groupChannel != 0, "the pairing with C must complete, got %+v", handshake)
	crossConfirmFingerprint(a, c, groupChannel)
	pumpMany([]*peer{a, c})

	contact, err := adversary.proto.CreateContact(&groupChannel, protocol.ContactModeInlineKeys, nil)
	must(err, "[adversary] CreateContact")
	_, err = a.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:    protocol.SenderKindOwner,
		Contact: contact.ContactBytes,
	})
	var pairErr *derec.Error
	assertTrue(errors.As(err, &pairErr) && pairErr.Code == derec.CodeChannelAlreadyPaired,
		"a contact on the group channel %d must be refused with CodeChannelAlreadyPaired, got %v", groupChannel, err)
	assertChannelID(pairErr, groupChannel, "the refused group-channel contact")
	sent := a.drain()
	assertTrue(len(sent) == 0, "nothing is sent for a refused contact, got %d messages", len(sent))
	fmt.Println("  contact on the group channel refused  ✓")

	assertProtects(c, "group traffic after the refused contact")
	for _, ev := range pump(c, a) {
		assertTrue(ev.Type != protocol.EventTypeMessageIgnored,
			"A must still process the group's traffic, got %+v", ev)
	}
	pumpMany([]*peer{a, c})
	fmt.Println("  group traffic still processed  ✓")

	must(a.channelStore.Save(a.proto.SecretID(), protocol.ChannelRecord{Helper: &protocol.HelperChannel{
		ChannelID: groupChannel, Transports: []protocol.TransportEndpoint{}, CommunicationInfo: map[string]string{},
		PeerRole: protocol.SenderKindHelper, Status: protocol.ChannelStatusPending, CreatedAt: 0, Weight: 1,
	}}), "record a pending pairing on the group channel")
	_, err = a.proto.Tick()
	must(err, "replica-a.Tick()")
	assertTrue(hasSharedKey(a, groupChannel),
		"an expired pairing on the group channel %d must not take the group key", groupChannel)
	assertProtects(a, "after the expiry sweep")
	fmt.Println("  expired pairing on the group channel leaves the group key  ✓")

	fmt.Println("Protocol contact on the group channel test passed.")
}

// runRecoverRestoreRepublish protects a weighted secret, loses the owner,
// recovers the secret on a new device at the same endpoint, restores it there
// and republishes with the stored weights. The weights and the threshold reach
// Rust only inside the recovered Secret this SDK re-encodes for Restore, so the
// republish splitting at the original threshold with the original weights
// proves that encoding carried them. The restored device holds no proof of the
// recovered version, so verifying it fails with NoProof and sends nothing.
func runRecoverRestoreRepublish() {
	fmt.Println("=== Protocol recover → restore → republish test ===")

	const ownerURI = "https://owner-restore.example.com"
	owner := newPeer("owner", ownerURI, 2)
	helperA := newPeer("helper-a", "https://helper-a-restore.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-restore.example.com", 2)
	defer helperA.proto.Close()
	defer helperB.proto.Close()

	channelA := pairPeers(owner, helperA, 1)
	channelB := pairPeers(owner, helperB, 2)

	three := uint32(3)
	secretData := []byte("restore-me")
	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets:   []protocol.UserSecret{{ID: []byte{11}, Name: "restored secret", Data: secretData}},
		Weights:   map[uint64]uint32{channelA: 2},
		Threshold: &three,
	})
	must(err, "owner.Start(ProtectSecret)")
	var v1 uint32
	for _, ev := range events {
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			v1 = *ev.Version
		}
	}
	assertTrue(v1 != 0, "Start(ProtectSecret) must emit ProtectSecretStarted, got %+v", events)
	pumpMany([]*peer{owner, helperA, helperB})

	// A second version keeps the first, so the helpers hold both, and the
	// device below restores the older one.
	events, err = owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets:   []protocol.UserSecret{{ID: []byte{11}, Name: "restored secret", Data: []byte("a later edit")}},
		Weights:   map[uint64]uint32{channelA: 2},
		Threshold: &three,
	})
	must(err, "owner.Start(ProtectSecret) of the second version")
	var newest uint32
	for _, ev := range events {
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			newest = *ev.Version
		}
	}
	assertTrue(newest > v1, "the second publish must be a newer version, got v%d", newest)
	pumpMany([]*peer{owner, helperA, helperB})
	owner.proto.Close()

	// The new device pairs with each helper afresh; each helper links its
	// original channel to the new one so the recovery request finds the share
	// stored under the original.
	device := newPeer("device", ownerURI, 2)
	defer device.proto.Close()
	recoveryA := pairPeers(device, helperA, 100)
	recoveryB := pairPeers(device, helperB, 101)
	must(helperA.channelStore.LinkChannel(protocolSecretID, channelA, recoveryA), "helper-a LinkChannel")
	must(helperB.channelStore.LinkChannel(protocolSecretID, channelB, recoveryB), "helper-b LinkChannel")
	all := []*peer{device, helperA, helperB}

	_, err = device.proto.Start(protocol.FlowKindRecoverSecret, protocol.RecoverSecretParams{
		SecretID: protocolSecretID,
		Version:  v1,
	})
	must(err, "device.Start(RecoverSecret)")
	var recovered *protocol.Secret
	for _, ev := range pumpMany(all) {
		if ev.Type == protocol.EventTypeSecretRecovered && ev.Secret != nil {
			recovered = ev.Secret
		}
	}
	assertTrue(recovered != nil, "RecoverSecret must surface SecretRecovered")
	assertTrue(len(recovered.Secrets) == 1 && bytes.Equal(recovered.Secrets[0].Data, secretData),
		"the recovered secret must carry the protected data, got %+v", recovered.Secrets)
	assertTrue(recovered.Threshold != nil && *recovered.Threshold == 3,
		"the recovered secret must carry t=3, got %s", subsharesText(recovered.Threshold))
	recoveredWeights := map[uint64]uint32{}
	for _, h := range recovered.Helpers {
		recoveredWeights[h.ChannelID] = h.Weight
	}
	assertTrue(len(recoveredWeights) == 2 && recoveredWeights[channelA] == 2 && recoveredWeights[channelB] == 1,
		"the recovered secret must carry weights A=2, B=1, got %v", recoveredWeights)
	fmt.Println("  SecretRecovered carries t=3 and weights A=2, B=1  ✓")

	var lastVersionErr *derec.Error
	_, err = device.proto.Restore(*recovered, v1, math.MaxUint32, nil)
	assertTrue(errors.As(err, &lastVersionErr) && lastVersionErr.Code == derec.CodeInvalidInput,
		"Restore at newestVersion math.MaxUint32 must fail with CodeInvalidInput, got %v", err)
	fmt.Println("  Restore refuses newestVersion = math.MaxUint32 and commits nothing  ✓")

	restoreEvents, err := device.proto.Restore(*recovered, v1, newest, nil)
	must(err, "device.Restore")
	started := map[uint64]bool{}
	for _, ev := range restoreEvents {
		assertTrue(ev.Type != protocol.EventTypeUnpaired,
			"Restore must wait for the recovery helpers' answers, got %+v", restoreEvents)
		if ev.Type == protocol.EventTypeUnpairStarted {
			started[ev.ChannelID] = true
		}
	}
	assertTrue(len(started) == 2 && started[recoveryA] && started[recoveryB],
		"Restore must start unpairing both recovery channels, got %+v", restoreEvents)
	for _, c := range []uint64{recoveryA, recoveryB} {
		record, ok, err := device.channelStore.Load(protocolSecretID, c, 0)
		must(err, "device.channelStore.Load")
		assertTrue(ok && record.Helper != nil && record.Helper.Status == protocol.ChannelStatusUnpairing,
			"recovery channel %d must be Unpairing until its helper answers", c)
	}
	// helper-a accepts its unpair; helper-b's application refuses its own.
	for _, entry := range device.drain() {
		if entry.uri == helperA.uri {
			deliver(helperA, entry.message)
			continue
		}
		processed, err := helperB.proto.Process(entry.message)
		must(err, "helper-b Process(UnpairRequest)")
		idx := slices.IndexFunc(processed, func(ev protocol.Event) bool {
			return ev.Type == protocol.EventTypeActionRequired
		})
		assertTrue(idx >= 0, "helper-b must be asked whether to unpair, got %+v", processed)
		must(helperB.proto.Reject(processed[idx].Action, derecpb.StatusEnum_FAIL, "not now"), "helper-b Reject(Unpair)")
	}
	answers := pumpMany(all)
	unpaired := map[uint64]bool{}
	for _, ev := range answers {
		if ev.Type == protocol.EventTypeUnpaired && ev.Acknowledged {
			unpaired[ev.ChannelID] = true
		}
	}
	assertTrue(unpaired[recoveryA],
		"helper-a's acceptance unpairs its recovery channel, acknowledged, got %+v", answers)
	rejected := slices.IndexFunc(answers, func(ev protocol.Event) bool {
		return ev.Type == protocol.EventTypeUnpairRejected && ev.ChannelID == recoveryB
	})
	dropped := slices.IndexFunc(answers, func(ev protocol.Event) bool {
		return ev.Type == protocol.EventTypeUnpaired && ev.ChannelID == recoveryB && !ev.Acknowledged
	})
	assertTrue(rejected >= 0 && dropped >= 0 && rejected < dropped,
		"helper-b's refusal is reported, then its recovery channel is unpaired anyway, got %+v", answers)
	for _, c := range []uint64{recoveryA, recoveryB} {
		_, ok, err := device.channelStore.Load(protocolSecretID, c, 0)
		must(err, "device.channelStore.Load")
		assertTrue(!ok, "recovery channel %d is gone whatever its helper answered", c)
	}
	fmt.Println("  Restore unpairs the recovery channels whatever their helpers answer (accept → Unpaired acknowledged, refuse → UnpairRejected + Unpaired unacknowledged)  ✓")
	snapshot, ok, err := device.userSecrets.LoadLatest(protocolSecretID)
	must(err, "device.userSecrets.LoadLatest")
	assertTrue(ok && snapshot.Version == newest && subsharesText(snapshot.Threshold) == "3",
		"Restore must record the recovered secrets at the newest v%d, at t=3 over the configured 2, got ok=%v v%d t=%s",
		newest, ok, snapshot.Version, subsharesText(snapshot.Threshold))
	assertTrue(len(snapshot.Secrets) == 1 && bytes.Equal(snapshot.Secrets[0].Data, secretData),
		"the snapshot must carry the recovered secrets, got %+v", snapshot.Secrets)
	storedWeights := map[uint64]uint32{}
	for _, c := range []uint64{channelA, channelB} {
		record, ok, err := device.channelStore.Load(protocolSecretID, c, 0)
		must(err, "device.channelStore.Load")
		assertTrue(ok && record.Helper != nil, "Restore must write helper channel %d", c)
		storedWeights[c] = record.Helper.Weight
	}
	assertTrue(storedWeights[channelA] == 2 && storedWeights[channelB] == 1,
		"Restore must store weights A=2, B=1, got %v", storedWeights)
	fmt.Println("  Restore stores t=3 and HelperChannel.Weight A=2, B=1  ✓")

	events, err = device.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: snapshot.Secrets,
		Weights: storedWeights,
	})
	must(err, "device.Start(ProtectSecret) after Restore")
	var v2 uint32
	republished := map[uint64]uint32{}
	for _, ev := range events {
		assertTrue(ev.Type != protocol.EventTypeProtectSecretFailed, "republish emitted ProtectSecretFailed: %+v", ev)
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Weight != nil && ev.Version != nil {
			republished[ev.ChannelID] = *ev.Weight
			v2 = *ev.Version
		}
	}
	assertTrue(v2 == newest+1 && republished[channelA] == 2 && republished[channelB] == 1,
		"the republish must follow the newest version with weights A=2, B=1; got v%d %v", v2, republished)
	confirmed := 0
	for _, ev := range pumpMany(all) {
		if ev.Type == protocol.EventTypeShareConfirmed {
			confirmed++
		}
	}
	assertTrue(confirmed == 2, "both helpers must confirm the republish, got %d", confirmed)
	for _, c := range []uint64{channelA, channelB} {
		assertTrue(storedThreshold(device, c, v2) == "3",
			"the republish must split at the restored t=3, got %s", storedThreshold(device, c, v2))
	}
	assertTrue(storedSubshares(device, channelA, v2) == "2" && storedSubshares(device, channelB, v2) == "1",
		"the republish must give A=2, B=1 subshares, got A=%s, B=%s",
		storedSubshares(device, channelA, v2), storedSubshares(device, channelB, v2))
	fmt.Printf("  republish v%d with the stored weights splits at t=3 with A=2, B=1, both helpers confirm  ✓\n", v2)

	events, err = device.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
		SecretID: protocolSecretID,
		Version:  v1,
		Target:   protocol.TargetAll(),
	})
	must(err, "device.Start(VerifyShares) of the recovered version")
	noProof := map[uint64]bool{}
	for _, ev := range events {
		if ev.Type == protocol.EventTypeVerifySharesFailed && ev.Reason == protocol.VerifyFailureReasonNoProof {
			noProof[ev.ChannelID] = true
		}
	}
	assertTrue(noProof[channelA] && noProof[channelB],
		"Restore writes no proof, so verifying v%d must fail with NoProof on both helpers; got %+v", v1, events)
	assertTrue(len(device.drain()) == 0, "no challenge may be sent without a proof to check the answer against")
	fmt.Printf("  verifying the recovered v%d → VerifySharesFailed(NoProof) on both helpers, nothing sent  ✓\n", v1)

	fmt.Println("Protocol recover → restore → republish test passed.")
}

// runRestoreOnRecoveryChannels recovers on a new device, restores keeping
// the recovery channels, publishes, then retires the old channels with a
// linked unpair — mirroring `run_restore_on_recovery_channels_flow` in
// e2e-tests/rust/src/protocol.rs. Every version Discovery reports names the
// old channel it is stored on, which maps each recovery channel to the roster
// helper it replaces. The recovered replica group is dropped, and the old
// devices — which still hold the old channels' keys — reach no helper
// afterwards.
func runRestoreOnRecoveryChannels() {
	fmt.Println("=== Protocol restore on recovery channels flow test ===")

	const secretID uint64 = 0x2E6
	source := newReplicaPeer("lost-source", "https://lost-source.example.com", secretID, 0x5011, 2)
	replica := newReplicaPeer("lost-replica", "https://lost-replica.example.com", secretID, 0x5012, 2)
	helperA := newPeer("helper-a", "https://helper-a-keep.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-keep.example.com", 2)
	oldA := pairPeers(source, helperA, 1)
	oldB := pairPeers(source, helperB, 2)
	group := pairReplicaHandshake(source, replica, 3)
	crossConfirmFingerprint(source, replica, group)
	pumpMany([]*peer{source, replica, helperA, helperB})
	version := protectAcross(source, []*peer{replica, helperA, helperB}, "kept secret")

	// Both devices are lost. A new one pairs with each helper afresh, and
	// each helper links the owner's old channel to the new one.
	device := newPeerWithSecretID("device", "https://device-keep.example.com", secretID, 2)
	for _, p := range []*peer{source, replica, helperA, helperB, device} {
		defer p.proto.Close()
	}
	recoveryA := pairPeers(device, helperA, 100)
	recoveryB := pairPeers(device, helperB, 101)
	for _, link := range []struct {
		helper        *peer
		old, recovery uint64
	}{{helperA, oldA, recoveryA}, {helperB, oldB, recoveryB}} {
		must(link.helper.channelStore.LinkChannel(link.helper.proto.SecretID(), link.old, link.recovery),
			"link the recovery channel to the old one")
	}

	_, err := device.proto.Start(protocol.FlowKindDiscovery, protocol.DiscoveryParams{Target: protocol.TargetMany(recoveryA, recoveryB)})
	must(err, "device.Start(Discovery)")
	owning := map[uint64]uint64{}
	for _, ev := range pumpMany([]*peer{device, helperA, helperB}) {
		if ev.Type != protocol.EventTypeSecretsDiscovered {
			continue
		}
		var held *protocol.DiscoveredVersion
		for _, s := range ev.Secrets {
			if s.SecretID != secretID {
				continue
			}
			for i := range s.Versions {
				if s.Versions[i].Version == version {
					held = &s.Versions[i]
				}
			}
		}
		assertTrue(held != nil, "the helper on %d must report the published version, got %+v", ev.ChannelID, ev.Secrets)
		owning[ev.ChannelID] = held.ChannelID
	}
	assertTrue(len(owning) == 2 && owning[recoveryA] == oldA && owning[recoveryB] == oldB,
		"each version names the old channel its share is stored on, got %v", owning)
	fmt.Println("  Discovery maps each recovery channel to the old channel it replaces  ✓")

	_, err = device.proto.Start(protocol.FlowKindRecoverSecret, protocol.RecoverSecretParams{SecretID: secretID, Version: version})
	must(err, "device.Start(RecoverSecret)")
	var recovered *protocol.Secret
	for _, ev := range pumpMany([]*peer{device, helperA, helperB}) {
		if ev.Type == protocol.EventTypeSecretRecovered && ev.Secret != nil {
			recovered = ev.Secret
		}
	}
	assertTrue(recovered != nil, "RecoverSecret must surface SecretRecovered")
	assertTrue(recovered.Replicas != nil, "the recovered roster carries the replica group")

	keep := make([]protocol.KeepRecoveryChannel, 0, len(owning))
	for recovery, old := range owning {
		keep = append(keep, protocol.KeepRecoveryChannel{RosterChannelID: old, RecoveryChannelID: recovery})
	}
	restoreEvents, err := device.proto.Restore(*recovered, version, version, keep)
	must(err, "restore keeping the recovery channels")
	var dropped []uint64
	for _, ev := range restoreEvents {
		assertTrue(ev.Type != protocol.EventTypeUnpairStarted, "the kept recovery channels are not unpaired, got %+v", restoreEvents)
		if ev.Type == protocol.EventTypePeerNotRestored && ev.ReplicaID != nil &&
			ev.Reason == protocol.NotRestoredReasonReplicaGroupDropped {
			dropped = append(dropped, *ev.ReplicaID)
		}
	}
	slices.Sort(dropped)
	assertTrue(slices.Equal(dropped, []uint64{0x5011, 0x5012}),
		"every member of the recovered group is reported as dropped, got %v", dropped)
	deviceSID := device.proto.SecretID()
	for _, pair := range [][2]uint64{{recoveryA, oldA}, {recoveryB, oldB}} {
		record, ok, err := device.channelStore.Load(deviceSID, pair[0], 0)
		must(err, "device.channelStore.Load")
		assertTrue(ok && record.Helper != nil && record.Helper.Status == protocol.ChannelStatusPaired,
			"the recovery channel %d is kept Paired, got ok=%v %+v", pair[0], ok, record)
		_, ok, err = device.channelStore.Load(deviceSID, pair[1], 0)
		must(err, "device.channelStore.Load")
		assertTrue(!ok, "the old channel %d is not written", pair[1])
	}
	members, err := device.channelStore.ListReplicas(deviceSID, protocol.ReplicaFilter{})
	must(err, "device.channelStore.ListReplicas")
	assertTrue(len(members) == 0, "no replica group is written, got %+v", members)
	fmt.Println("  restore keeps both recovery channels and drops the replica group  ✓")

	published := protectAcross(device, []*peer{helperA, helperB}, "kept secret")
	for _, channelID := range []uint64{recoveryA, recoveryB} {
		rows, err := device.shareStore.Load(deviceSID, channelID, []uint32{published})
		must(err, "device.shareStore.Load")
		assertTrue(len(rows) == 1, "the publish reached %d", channelID)
	}
	fmt.Printf("  the restored device publishes v%d on the kept channels as a lone owner  ✓\n", published)

	for _, pair := range [][2]uint64{{recoveryA, oldA}, {recoveryB, oldB}} {
		old := pair[1]
		_, err := device.proto.Start(protocol.FlowKindUnpair, protocol.UnpairParams{ChannelID: pair[0], LinkedChannelID: &old})
		must(err, "device.Start(Unpair) of the old channel")
	}
	unpaired := map[uint64]bool{}
	for _, ev := range pumpMany([]*peer{device, helperA, helperB}) {
		if ev.Type == protocol.EventTypeUnpaired {
			assertTrue(ev.Acknowledged, "an accepted linked unpair is acknowledged, got %+v", ev)
			unpaired[ev.ChannelID] = true
		}
	}
	assertTrue(len(unpaired) == 2 && unpaired[oldA] && unpaired[oldB],
		"the linked unpairs drop only the old channels, got %v", unpaired)
	for _, c := range []struct {
		helper        *peer
		old, recovery uint64
	}{{helperA, oldA, recoveryA}, {helperB, oldB, recoveryB}} {
		assertTrue(!hasChannelRecord(c.helper, c.old, 0), "%s: the old channel is gone", c.helper.label)
		assertTrue(hasChannelRecord(c.helper, c.recovery, 0), "%s: the kept channel stays", c.helper.label)
	}
	fmt.Println("  linked unpairs retire both old channels at the helpers  ✓")

	// The lost source still runs and publishes; no helper holds a key for
	// its channels any more, so nothing it sends is accepted.
	_, err = source.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{10}, Name: "stale", Data: []byte("stale")}},
	})
	must(err, "the lost source still starts a round")
	refused := 0
	for _, entry := range source.drain() {
		var helper *peer
		switch entry.uri {
		case helperA.uri:
			helper = helperA
		case helperB.uri:
			helper = helperB
		default:
			continue
		}
		_, err := helper.proto.Process(entry.message)
		assertTrue(err != nil, "%s must not accept a message on a retired channel", helper.label)
		assertTrue(len(helper.drain()) == 0, "%s answers nothing", helper.label)
		refused++
	}
	assertTrue(refused == 2, "the lost source reached both helpers and was refused by both, got %d", refused)
	fmt.Println("  the lost source's round reaches no helper  ✓")

	_, err = device.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
		SecretID: secretID,
		Version:  published,
		Target:   protocol.TargetAll(),
	})
	must(err, "device.Start(VerifyShares)")
	verified := verifiedChannels(pumpMany([]*peer{device, helperA, helperB}))
	assertTrue(len(verified) == 2 && verified[recoveryA] && verified[recoveryB],
		"both kept channels still verify, got %v", verified)
	fmt.Println("  both kept channels verify after the old ones are retired  ✓")

	fmt.Println("Protocol restore on recovery channels flow test passed.")
}

// runLinkedUnpairBeforeReshareIsRefused: a helper refuses a linked unpair
// until a share is stored on the channel it arrives on, since before the
// restored device publishes, the old channel may hold that helper's only
// share for the owner — mirroring
// `run_linked_unpair_before_reshare_is_refused_flow` in
// e2e-tests/rust/src/protocol.rs.
func runLinkedUnpairBeforeReshareIsRefused() {
	fmt.Println("=== Protocol linked unpair before reshare is refused flow test ===")

	const secretID uint64 = 0x2E7
	lost := newPeerWithSecretID("lost", "https://lost-early.example.com", secretID, 2)
	helperA := newPeer("helper-a", "https://helper-a-early.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-early.example.com", 2)
	defer helperA.proto.Close()
	defer helperB.proto.Close()
	oldA := pairPeers(lost, helperA, 1)
	oldB := pairPeers(lost, helperB, 2)
	version := protectAcross(lost, []*peer{helperA, helperB}, "early")
	must(lost.proto.Close(), "lost.Close")

	device := newPeerWithSecretID("device", "https://device-early.example.com", secretID, 2)
	defer device.proto.Close()
	recoveryA := pairPeers(device, helperA, 100)
	recoveryB := pairPeers(device, helperB, 101)
	for _, link := range []struct {
		helper        *peer
		old, recovery uint64
	}{{helperA, oldA, recoveryA}, {helperB, oldB, recoveryB}} {
		must(link.helper.channelStore.LinkChannel(link.helper.proto.SecretID(), link.old, link.recovery),
			"link the recovery channel to the old one")
	}
	_, err := device.proto.Start(protocol.FlowKindRecoverSecret, protocol.RecoverSecretParams{SecretID: secretID, Version: version})
	must(err, "device.Start(RecoverSecret)")
	var recovered *protocol.Secret
	for _, ev := range pumpMany([]*peer{device, helperA, helperB}) {
		if ev.Type == protocol.EventTypeSecretRecovered && ev.Secret != nil {
			recovered = ev.Secret
		}
	}
	assertTrue(recovered != nil, "RecoverSecret must surface SecretRecovered")
	_, err = device.proto.Restore(*recovered, version, version, []protocol.KeepRecoveryChannel{
		{RosterChannelID: oldA, RecoveryChannelID: recoveryA},
		{RosterChannelID: oldB, RecoveryChannelID: recoveryB},
	})
	must(err, "restore keeping the recovery channels")

	_, err = device.proto.Start(protocol.FlowKindUnpair, protocol.UnpairParams{ChannelID: recoveryA, LinkedChannelID: &oldA})
	must(err, "device.Start(Unpair) of the old channel")
	events := pumpMany([]*peer{device, helperA, helperB})
	rejected := false
	for _, ev := range events {
		if ev.Type == protocol.EventTypeUnpairRejected && ev.ChannelID == oldA && ev.Status == derecpb.StatusEnum_FAIL {
			rejected = true
		}
	}
	assertTrue(rejected, "the helper refuses the linked unpair before a share is stored on the kept channel, got %+v", events)
	held, err := helperA.shareStore.Load(helperA.proto.SecretID(), oldA, nil)
	must(err, "helper-a shareStore.Load")
	assertTrue(len(held) > 0, "the old channel keeps its share")
	fmt.Println("  a linked unpair before the reshare → UnpairRejected(FAIL), old share kept  ✓")

	fmt.Println("Protocol linked unpair before reshare is refused flow test passed.")
}

// runReplicaSecretRefused: a replica destination's library refuses a copy
// whose share map does not verify: it reports ReplicaSecretRefused and writes
// nothing. The copy here is a catch-up served from the source's stores, one
// of whose tracked shares was corrupted, so it is not answered — mirroring
// `run_replica_secret_refused_flow` in e2e-tests/rust/src/protocol.rs.
func runReplicaSecretRefused() {
	fmt.Println("=== Protocol replica copy refused flow test ===")

	const secretID uint64 = 0x5EC7
	const sourceReplicaID uint64 = 0x7171
	source := newReplicaPeer("source", "https://refusing-source.example.com", secretID, sourceReplicaID, 2)
	helperA := newPeer("helper-a", "https://refusing-helper-a.example.com", 2)
	helperB := newPeer("helper-b", "https://refusing-helper-b.example.com", 2)
	destination := newReplicaPeer("destination", "https://refusing-destination.example.com", secretID, 0x7272, 2)
	all := []*peer{source, helperA, helperB, destination}
	for _, p := range all {
		defer p.proto.Close()
	}

	channelA := pairPeers(source, helperA, 4444)
	pairPeers(source, helperB, 4445)
	replicaChannel := pairReplicaHandshake(source, destination, 4446)
	// The source confirms first, so its publish reaches the destination while
	// the destination still shows the code and is ignored there.
	destinationFp, err := destination.proto.GetFingerprint(replicaChannel)
	must(err, "destination.GetFingerprint")
	must(source.proto.VerifyFingerprint(replicaChannel, destinationFp), "the source must accept the matching fingerprint")
	publishAfterConfirming(source)
	pumpMany(all)

	latest, ok, err := source.userSecrets.LoadLatest(secretID)
	must(err, "source.userSecrets.LoadLatest")
	assertTrue(ok, "the source must hold a snapshot")
	version := latest.Version
	tracked, err := source.shareStore.Load(secretID, channelA, []uint32{version})
	must(err, "source.shareStore.Load")
	assertTrue(len(tracked) == 1, "the source must track helper-a's v%d share, got %d", version, len(tracked))
	// One byte of the committed share's Merkle commitment: the share still
	// decodes, and its proof no longer opens to the commitment.
	var committed derecpb.CommittedDeRecShare
	must(proto.Unmarshal(tracked[0].Bytes, &committed), "the tracked share is a CommittedDeRecShare")
	committed.Commitment[0] ^= 0xff
	corrupted := tracked[0]
	corrupted.Bytes, err = proto.Marshal(&committed)
	must(err, "encode the corrupted share")
	must(source.shareStore.Save(secretID, channelA, corrupted), "source stores the corrupted share")

	sourceFp, err := source.proto.GetFingerprint(replicaChannel)
	must(err, "source.GetFingerprint")
	must(destination.proto.VerifyFingerprint(replicaChannel, sourceFp), "the destination must accept the matching fingerprint")
	_, err = destination.proto.Start(protocol.FlowKindReplicaDiscovery, nil)
	must(err, "destination.Start(ReplicaDiscovery)")
	events := pump(destination, source)

	var refused []protocol.Event
	for _, ev := range events {
		switch ev.Type {
		case protocol.EventTypeReplicaSecretRefused:
			refused = append(refused, ev)
		case protocol.EventTypeReplicaSecretInstalled, protocol.EventTypeReplicaSecretReceived:
			fail("a refused copy must not be installed, got %s", ev.Type)
		}
	}
	assertTrue(len(refused) == 1 &&
		refused[0].FromReplicaID == sourceReplicaID &&
		refused[0].SecretID == secretID &&
		refused[0].Version != nil && *refused[0].Version == version &&
		refused[0].Status == derecpb.StatusEnum_VERIFICATION_FAILED &&
		refused[0].Memo == "CommittedDeRecShare Merkle proof verification failed",
		"the destination must refuse the copy, got %+v", events)
	_, held, err := destination.userSecrets.LoadLatest(secretID)
	must(err, "destination.userSecrets.LoadLatest")
	assertTrue(!held, "a refused copy must write nothing")
	fmt.Println("  [destination] catch-up with a corrupted share → ReplicaSecretRefused(status=VERIFICATION_FAILED), nothing written  ✓")

	fmt.Println("Protocol replica copy refused flow test passed.")
}

// runReplicaCopyWithoutRosterRefused: a replica destination's library refuses
// a copy that carries helpers but no roster, and writes nothing. The copy
// here is a catch-up served by a source whose channel store lists no group
// member, so the roster it builds is empty while its helpers are still
// listed — mirroring `run_replica_copy_without_roster_refused_flow` in
// e2e-tests/rust/src/protocol.rs.
func runReplicaCopyWithoutRosterRefused() {
	fmt.Println("=== Protocol replica copy without a roster refused flow test ===")

	const secretID uint64 = 0x5EC8
	const sourceReplicaID uint64 = 0x7373
	source := newReplicaPeer("source", "https://rosterless-source.example.com", secretID, sourceReplicaID, 2)
	helperA := newPeer("helper-a", "https://rosterless-helper-a.example.com", 2)
	helperB := newPeer("helper-b", "https://rosterless-helper-b.example.com", 2)
	destination := newReplicaPeer("destination", "https://rosterless-destination.example.com", secretID, 0x7474, 2)
	all := []*peer{source, helperA, helperB, destination}
	for _, p := range all {
		defer p.proto.Close()
	}

	pairPeers(source, helperA, 4441)
	pairPeers(source, helperB, 4442)
	replicaChannel := pairReplicaHandshake(source, destination, 4443)
	// The source confirms first, so its publish reaches the destination while
	// the destination still shows the code and is ignored there.
	destinationFp, err := destination.proto.GetFingerprint(replicaChannel)
	must(err, "destination.GetFingerprint")
	must(source.proto.VerifyFingerprint(replicaChannel, destinationFp), "the source must accept the matching fingerprint")
	publishAfterConfirming(source)
	pumpMany(all)

	latest, ok, err := source.userSecrets.LoadLatest(secretID)
	must(err, "source.userSecrets.LoadLatest")
	assertTrue(ok, "the source must hold a snapshot")
	version := latest.Version

	sourceFp, err := source.proto.GetFingerprint(replicaChannel)
	must(err, "source.GetFingerprint")
	must(destination.proto.VerifyFingerprint(replicaChannel, sourceFp), "the destination must accept the matching fingerprint")
	source.channelStore.listNoReplicas = true
	_, err = destination.proto.Start(protocol.FlowKindReplicaDiscovery, nil)
	must(err, "destination.Start(ReplicaDiscovery)")
	events := pump(destination, source)
	source.channelStore.listNoReplicas = false

	var refused []protocol.Event
	for _, ev := range events {
		switch ev.Type {
		case protocol.EventTypeReplicaSecretRefused:
			refused = append(refused, ev)
		case protocol.EventTypeReplicaSecretInstalled, protocol.EventTypeReplicaSecretReceived:
			fail("a refused copy must not be installed, got %s", ev.Type)
		}
	}
	assertTrue(len(refused) == 1 &&
		refused[0].FromReplicaID == sourceReplicaID &&
		refused[0].SecretID == secretID &&
		refused[0].Version != nil && *refused[0].Version == version &&
		refused[0].Status == derecpb.StatusEnum_FORMAT_ERROR &&
		refused[0].Memo == "a copy without a roster must carry no helper, secret or share",
		"the destination must refuse the copy once, got %+v", events)
	_, held, err := destination.userSecrets.LoadLatest(secretID)
	must(err, "destination.userSecrets.LoadLatest")
	assertTrue(!held, "a refused copy must write no snapshot")
	helpers, err := destination.channelStore.ListHelpers(secretID, protocol.HelperFilter{})
	must(err, "destination.channelStore.ListHelpers")
	assertTrue(len(helpers) == 0, "a refused copy must write no helper channel, got %d", len(helpers))
	fmt.Println("  [destination] catch-up with helpers and no roster → ReplicaSecretRefused(status=FORMAT_ERROR), nothing written  ✓")

	fmt.Println("Protocol replica copy without a roster refused flow test passed.")
}

// pumpManyRefusingUnpair is pumpMany where refuser's app rejects every
// ActionRequired for an unpair instead of accepting it. It returns the events
// observer reports and the channels refuser rejected an unpair on.
func pumpManyRefusingUnpair(peers []*peer, refuser, observer *peer) ([]protocol.Event, []uint64) {
	var observed []protocol.Event
	var refused []uint64
	for {
		type routed struct {
			target *peer
			entry  outboxEntry
		}
		var work []routed
		for _, src := range peers {
			for _, entry := range src.drain() {
				var target *peer
				for _, p := range peers {
					if p.uri == entry.uri {
						target = p
						break
					}
				}
				if target == nil {
					fail("no peer for destination uri %s", entry.uri)
				}
				work = append(work, routed{target: target, entry: entry})
			}
		}
		if len(work) == 0 {
			return observed, refused
		}
		for _, w := range work {
			var events []protocol.Event
			if w.target == refuser {
				processed, err := refuser.proto.Process(w.entry.message)
				must(err, fmt.Sprintf("[%s] Process()", refuser.label))
				for _, ev := range processed {
					switch {
					case ev.Type == protocol.EventTypeActionRequired && ev.ActionKind == protocol.ActionKindUnpair:
						refused = append(refused, ev.ChannelID)
						must(refuser.proto.Reject(ev.Action, derecpb.StatusEnum_REJECTED, "unpair refused"),
							fmt.Sprintf("[%s] Reject(Unpair)", refuser.label))
					case ev.Type == protocol.EventTypeActionRequired:
						accepted, err := refuser.proto.Accept(ev.Action)
						must(err, fmt.Sprintf("[%s] Accept()", refuser.label))
						events = append(events, accepted...)
					default:
						events = append(events, ev)
					}
				}
			} else {
				events = deliver(w.target, w.entry.message)
			}
			if w.target == observer {
				observed = append(observed, events...)
			}
		}
	}
}

// runRestoreRecoveryUnpairRefused: after a restore the owner unpairs its
// recovery channels. A helper that refuses that unpair must not keep the
// recovery channel alive on the owner: the owner reports the refusal, drops
// the channel, and every later publish sends that helper one share, over its
// restored helper channel. Mirrors run_restore_recovery_unpair_refused_flow in
// e2e-tests/rust/src/protocol.rs.
func runRestoreRecoveryUnpairRefused() {
	fmt.Println("=== Protocol restore: a helper refuses the recovery-channel unpair ===")

	const ownerURI = "https://owner-refusal.example.com"
	owner := newPeer("owner", ownerURI, 2)
	helperA := newPeer("helper-a", "https://helper-a-refusal.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-refusal.example.com", 2)
	defer helperA.proto.Close()
	defer helperB.proto.Close()

	channelA := pairPeers(owner, helperA, 1)
	channelB := pairPeers(owner, helperB, 2)

	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{12}, Name: "own secret", Data: []byte("own secret")}},
	})
	must(err, "owner.Start(ProtectSecret)")
	var version uint32
	for _, ev := range events {
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			version = *ev.Version
		}
	}
	assertTrue(version != 0, "Start(ProtectSecret) must emit ProtectSecretStarted, got %+v", events)
	confirmed := 0
	for _, ev := range pumpMany([]*peer{owner, helperA, helperB}) {
		if ev.Type == protocol.EventTypeShareConfirmed {
			confirmed++
		}
	}
	assertTrue(confirmed == 2, "both helpers must confirm the share, got %d", confirmed)
	owner.proto.Close()

	device := newPeer("device", ownerURI, 2)
	defer device.proto.Close()
	recoveryA := pairPeers(device, helperA, 100)
	recoveryB := pairPeers(device, helperB, 101)
	must(helperA.channelStore.LinkChannel(protocolSecretID, channelA, recoveryA), "helper-a LinkChannel")
	must(helperB.channelStore.LinkChannel(protocolSecretID, channelB, recoveryB), "helper-b LinkChannel")
	all := []*peer{device, helperA, helperB}

	_, err = device.proto.Start(protocol.FlowKindRecoverSecret, protocol.RecoverSecretParams{
		SecretID: protocolSecretID,
		Version:  version,
	})
	must(err, "device.Start(RecoverSecret)")
	var recovered *protocol.Secret
	for _, ev := range pumpMany(all) {
		if ev.Type == protocol.EventTypeSecretRecovered && ev.Secret != nil {
			recovered = ev.Secret
		}
	}
	assertTrue(recovered != nil, "RecoverSecret must surface SecretRecovered")

	restoreEvents, err := device.proto.Restore(*recovered, version, version, nil)
	must(err, "device.Restore")
	started := map[uint64]bool{}
	for _, ev := range restoreEvents {
		if ev.Type == protocol.EventTypeUnpairStarted {
			started[ev.ChannelID] = true
		}
	}
	assertTrue(len(started) == 2 && started[recoveryA] && started[recoveryB],
		"Restore must start unpairing both recovery channels, got %+v", restoreEvents)
	fmt.Println("  [device]   Restore → UnpairStarted on both recovery channels  ✓")

	deviceEvents, refused := pumpManyRefusingUnpair(all, helperB, device)
	assertTrue(len(refused) == 1 && refused[0] == recoveryB,
		"helper-b's app must reject exactly the unpair of its recovery channel %d, rejected %v", recoveryB, refused)
	rejectedAt, unpairedAt := -1, -1
	unpairedA := false
	for i, ev := range deviceEvents {
		switch {
		case ev.Type == protocol.EventTypeUnpairRejected && ev.ChannelID == recoveryB &&
			ev.Status == derecpb.StatusEnum_REJECTED && rejectedAt < 0:
			rejectedAt = i
		case ev.Type == protocol.EventTypeUnpaired && ev.ChannelID == recoveryB && unpairedAt < 0:
			unpairedAt = i
		case ev.Type == protocol.EventTypeUnpaired && ev.ChannelID == recoveryA:
			unpairedA = true
		}
	}
	assertTrue(rejectedAt >= 0 && unpairedAt > rejectedAt,
		"the device must report UnpairRejected(REJECTED), then Unpaired, for %d; got %+v", recoveryB, deviceEvents)
	assertTrue(unpairedA, "helper-a accepts, so its recovery channel %d must be unpaired; got %+v", recoveryA, deviceEvents)
	fmt.Println("  [helper-b] Reject(Unpair) → [device] UnpairRejected(REJECTED) then Unpaired  ✓")

	for _, c := range []uint64{recoveryA, recoveryB} {
		assertTrue(!hasChannelRecord(device, c, 0),
			"recovery channel %d must be gone from the device's channel store", c)
	}
	fmt.Println("  [device]   both recovery channels gone from the channel store  ✓")

	events, err = device.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{10}, Name: "after refusal", Data: []byte("after refusal")}},
	})
	must(err, "device.Start(ProtectSecret) after the refused unpair")
	targets := map[uint64]int{}
	for _, ev := range events {
		assertTrue(ev.Type != protocol.EventTypeProtectSecretFailed, "the publish emitted ProtectSecretFailed: %+v", ev)
		if ev.Type == protocol.EventTypeProtectSecretStarted {
			targets[ev.ChannelID]++
		}
	}
	assertTrue(len(targets) == 2 && targets[channelA] == 1 && targets[channelB] == 1,
		"the publish must target each restored helper channel (%d, %d) exactly once, got %v", channelA, channelB, targets)
	sent := map[string]int{}
	for _, entry := range device.drain() {
		sent[entry.uri]++
	}
	assertTrue(sent[helperA.uri] == 1, "helper-a must receive one share, got %v", sent)
	assertTrue(sent[helperB.uri] == 1, "helper-b must receive one share, not one per channel, got %v", sent)
	fmt.Println("  [device]   next ProtectSecret → one share per helper, restored channels only  ✓")

	fmt.Println("Protocol restore: a helper refuses the recovery-channel unpair test passed.")
}

// runSilentHelperRecovery recovers with three helpers while one never
// receives its request — mirroring `run_silent_helper_recovery_flow` in
// e2e-tests/rust/src/protocol.rs. Nothing is decided while that helper's
// answer is due; once get_share_response has elapsed, Tick reports it as
// timed out and settles the recovery on the two shares it holds.
func runSilentHelperRecovery() {
	fmt.Println("=== Protocol silent helper recovery test ===")

	owner, err := newPeerWithConfig("owner", "https://owner-silent.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold: proto.Uint32(2),
			Timeouts:  &protocol.Timeouts{GetShareResponseSecs: proto.Uint64(1)},
		},
	})
	must(err, "protocol.New(owner)")
	defer owner.proto.Close()
	helperA := newPeer("helper-a", "https://helper-a-silent.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-silent.example.com", 2)
	helperC := newPeer("helper-c", "https://helper-c-silent.example.com", 2)
	defer helperA.proto.Close()
	defer helperB.proto.Close()
	defer helperC.proto.Close()

	pairPeers(owner, helperA, 1)
	pairPeers(owner, helperB, 2)
	channelC := pairPeers(owner, helperC, 3)

	secretData := []byte("three helpers, one silent")
	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{9}, Name: "silent-helper secret", Data: secretData}},
	})
	must(err, "owner.Start(ProtectSecret)")
	var version uint32
	for _, ev := range events {
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			version = *ev.Version
		}
	}
	assertTrue(version != 0, "Start(ProtectSecret) must emit ProtectSecretStarted, got %+v", events)
	pumpMany([]*peer{owner, helperA, helperB, helperC})

	_, err = owner.proto.Start(protocol.FlowKindRecoverSecret, protocol.RecoverSecretParams{
		SecretID: protocolSecretID,
		Version:  version,
	})
	must(err, "owner.Start(RecoverSecret)")

	// helper-c never sees its request.
	var recoveryEvents []protocol.Event
	for _, entry := range owner.drain() {
		switch entry.uri {
		case helperA.uri:
			recoveryEvents = append(recoveryEvents, deliver(helperA, entry.message)...)
		case helperB.uri:
			recoveryEvents = append(recoveryEvents, deliver(helperB, entry.message)...)
		}
	}
	recoveryEvents = append(recoveryEvents, pumpMany([]*peer{owner, helperA, helperB})...)

	received := 0
	for _, ev := range recoveryEvents {
		assertTrue(ev.Type != protocol.EventTypeSecretRecovered,
			"nothing is decided while helper-c's answer is due, got %+v", recoveryEvents)
		if ev.Type == protocol.EventTypeRecoveryShareReceived {
			received++
			assertTrue(ev.ShareSize != nil && *ev.ShareSize > 0,
				"every collected share must report its size, got %+v", ev)
		}
	}
	assertTrue(received == 2, "helper-a and helper-b must answer, got %d shares", received)
	idle, err := owner.proto.Tick()
	must(err, "owner.Tick() inside the window")
	assertTrue(len(idle) == 0, "the recovery must wait out its window, got %+v", idle)
	fmt.Println("  two of three helpers answer → no SecretRecovered, Tick() empty  ✓")

	time.Sleep(2100 * time.Millisecond)
	settled, err := owner.proto.Tick()
	must(err, "owner.Tick() after the window")
	assertTrue(len(settled) == 2, "expected a timeout then SecretRecovered, got %+v", settled)
	failed, recovered := settled[0], settled[1]
	assertTrue(failed.Type == protocol.EventTypeRecoverSecretFailed && failed.ChannelID == channelC &&
		failed.Version != nil && *failed.Version == version && failed.Reason == protocol.RecoverFailureReasonTimedOut,
		"helper-c must be reported as timed out, got %+v", failed)
	assertTrue(recovered.Type == protocol.EventTypeSecretRecovered && recovered.Secret != nil,
		"the recovery must settle as SecretRecovered, got %+v", recovered)
	carried := false
	for _, s := range recovered.Secret.Secrets {
		if bytes.Equal(s.ID, []byte{9}) && bytes.Equal(s.Data, secretData) {
			carried = true
		}
	}
	assertTrue(carried, "the recovered secret must carry the protected bytes, got %+v", recovered.Secret.Secrets)
	fmt.Println("  after the window Tick() → [RecoverSecretFailed(helper-c, \"timeout\"), SecretRecovered]  ✓")

	closed, err := owner.proto.Tick()
	must(err, "owner.Tick() after the decision")
	assertTrue(len(closed) == 0, "the recovery is closed once decided, got %+v", closed)
	fmt.Println("  Tick() afterwards is empty  ✓")

	fmt.Println("Protocol silent helper recovery test passed.")
}

// disputeSecretID is the secret both owners of the dispute scenarios protect,
// so the two splits share a secret id and a version.
const disputeSecretID uint64 = 44

// newPeerWithSecretID builds a peer of secretID at threshold, addressed by an
// HTTPS own transport at uri.
func newPeerWithSecretID(label, uri string, secretID uint64, threshold uint32) *peer {
	p, err := newPeerFromConfig(label, protocol.Config{
		SecretID: secretID,
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold:     proto.Uint32(threshold),
			OwnTransports: []protocol.TransportProtocolParam{{URI: uri, Protocol: int32(derecpb.Protocol_HTTPS)}},
		},
	})
	must(err, fmt.Sprintf("protocol.New(%s)", label))
	return p
}

// newDisputeOwner builds an owner of disputeSecretID at threshold.
func newDisputeOwner(label, uri string, threshold uint32) *peer {
	return newPeerWithSecretID(label, uri, disputeSecretID, threshold)
}

// protectAcross publishes one secret named name from owner to helpers and
// returns the version it published — mirroring `protect_across` in
// e2e-tests/rust/src/protocol.rs.
func protectAcross(owner *peer, helpers []*peer, name string) uint32 {
	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{10}, Name: name, Data: []byte(name)}},
	})
	must(err, fmt.Sprintf("[%s] Start(ProtectSecret)", owner.label))
	var version uint32
	for _, ev := range events {
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			version = *ev.Version
		}
	}
	assertTrue(version != 0, "[%s] the round must report the version it published, got %+v", owner.label, events)
	pumpMany(append([]*peer{owner}, helpers...))
	return version
}

// heldShare loads the one share p's share store holds for channel and
// version.
func heldShare(p *peer, channel uint64, version uint32) protocol.Share {
	shares, err := p.shareStore.Load(p.proto.SecretID(), channel, []uint32{version})
	must(err, fmt.Sprintf("[%s] shareStore.Load", p.label))
	assertTrue(len(shares) == 1, "[%s] must hold one share for channel %d v%d, got %d", p.label, channel, version, len(shares))
	return shares[0]
}

// transplantShare overwrites the bytes to holds on toChannel for version with
// the bytes from holds on fromChannel, through the helpers' own share stores
// — mirroring `transplant_share` in e2e-tests/rust/src/protocol.rs.
func transplantShare(from *peer, fromChannel uint64, to *peer, toChannel uint64, version uint32) {
	held := heldShare(to, toChannel, version)
	held.Bytes = heldShare(from, fromChannel, version).Bytes
	must(to.shareStore.Save(to.proto.SecretID(), toChannel, held), fmt.Sprintf("[%s] shareStore.Save", to.label))
}

// recoverWithTwoOfFiveFromAnotherSplit has owner A (threshold 3) protect
// "owner-a secret" across five helpers that advertise themselves as
// helper-1..helper-5, and owner B (bThreshold) protect "owner-b secret" at the
// same secret id and version across three helpers of its own. The shares
// helper-4 and helper-5 hold for A are then replaced with two of B's, and A
// recovers with all five answering — mirroring
// `recover_with_two_of_five_from_another_split` in
// e2e-tests/rust/src/protocol.rs. Returns the recovery's events and A's
// five helper channels.
func recoverWithTwoOfFiveFromAnotherSplit(tag string, bThreshold uint32) ([]protocol.Event, []uint64) {
	owner := newDisputeOwner("owner-a", "https://owner-a-"+tag+".example.com", 3)
	defer owner.proto.Close()
	helpers := make([]*peer, 5)
	channels := make([]uint64, 5)
	for i := range helpers {
		label := fmt.Sprintf("helper-%d", i+1)
		helpers[i] = newPeer(label, "https://"+label+"-"+tag+".example.com", 2)
		defer helpers[i].proto.Close()
		must(helpers[i].proto.SetCommunicationInfo(map[string]string{"name": label}), label+" SetCommunicationInfo")
		channels[i] = pairPeers(owner, helpers[i], uint64(10+i))
	}
	version := protectAcross(owner, helpers, "owner-a secret")

	other := newDisputeOwner("owner-b", "https://owner-b-"+tag+".example.com", bThreshold)
	defer other.proto.Close()
	xs := make([]*peer, 3)
	xChannels := make([]uint64, 3)
	for i := range xs {
		label := fmt.Sprintf("x%d", i+1)
		xs[i] = newPeer(label, "https://"+label+"-"+tag+".example.com", 2)
		defer xs[i].proto.Close()
		xChannels[i] = pairPeers(other, xs[i], uint64(21+i))
	}
	otherVersion := protectAcross(other, xs, "owner-b secret")
	assertTrue(otherVersion == version, "both splits must be of the same version, got v%d and v%d", version, otherVersion)

	transplantShare(xs[0], xChannels[0], helpers[3], channels[3], version)
	transplantShare(xs[1], xChannels[1], helpers[4], channels[4], version)

	_, err := owner.proto.Start(protocol.FlowKindRecoverSecret, protocol.RecoverSecretParams{
		SecretID: disputeSecretID,
		Version:  version,
	})
	must(err, "owner-a.Start(RecoverSecret)")
	events := pumpMany(append([]*peer{owner}, helpers...))
	for _, ev := range events {
		assertTrue(ev.Type != protocol.EventTypeRecoveryShareCorrupted,
			"a share of another split is not evidence against its helper, got %+v", events)
	}
	return events, channels
}

func recoveryHelperChannels(helpers []protocol.RecoveryHelper) []uint64 {
	out := make([]uint64, len(helpers))
	for i, h := range helpers {
		out[i] = h.ChannelID
	}
	return out
}

func recoveryHelperNames(helpers []protocol.RecoveryHelper) []string {
	out := make([]string, len(helpers))
	for i, h := range helpers {
		out[i] = h.CommunicationInfo["name"]
	}
	return out
}

// runDisputedRecovery: three helpers back the owner's split; two hold valid
// shares of another split that cannot reconstruct. The library cannot tell
// which side is the owner's, so it reports RecoveryDisputed naming both
// sides — mirroring `run_disputed_recovery_flow` in
// e2e-tests/rust/src/protocol.rs.
func runDisputedRecovery() {
	fmt.Println("=== Protocol disputed recovery test ===")

	events, channels := recoverWithTwoOfFiveFromAnotherSplit("disputed", 3)
	var disputed *protocol.Event
	for i := range events {
		assertTrue(events[i].Type != protocol.EventTypeSecretRecovered,
			"a disputed secret is never reported as recovered, got %+v", events)
		if events[i].Type == protocol.EventTypeRecoveryDisputed {
			disputed = &events[i]
		}
	}
	assertTrue(disputed != nil, "expected RecoveryDisputed, got %+v", events)
	assertTrue(disputed.Secret != nil && len(disputed.Secret.Secrets) > 0 && disputed.Secret.Secrets[0].Name == "owner-a secret",
		"the disputed secret must be owner A's, got %+v", disputed.Secret)
	assertTrue(slices.Equal(recoveryHelperChannels(disputed.SupportedBy), channels[:3]),
		"supported_by must be helper-1..3's channels, got %v", recoveryHelperChannels(disputed.SupportedBy))
	assertTrue(slices.Equal(recoveryHelperChannels(disputed.DisputedBy), channels[3:]),
		"disputed_by must be helper-4..5's channels, got %v", recoveryHelperChannels(disputed.DisputedBy))
	assertTrue(slices.Equal(recoveryHelperNames(disputed.SupportedBy), []string{"helper-1", "helper-2", "helper-3"}),
		"each side names the helpers as they advertised themselves, got %v", recoveryHelperNames(disputed.SupportedBy))
	assertTrue(slices.Equal(recoveryHelperNames(disputed.DisputedBy), []string{"helper-4", "helper-5"}),
		"disputed_by must name helper-4, helper-5, got %v", recoveryHelperNames(disputed.DisputedBy))
	fmt.Println("  two of five shares from another split → RecoveryDisputed(owner-a secret, [helper-1..3] vs [helper-4, helper-5]), no corruption  ✓")

	fmt.Println("Protocol disputed recovery test passed.")
}

// runConflictingRecovery: the other split was made at threshold 2, so its two
// shares reconstruct too and the library reports RecoveryConflict with both
// candidates — mirroring `run_conflicting_recovery_flow` in
// e2e-tests/rust/src/protocol.rs.
func runConflictingRecovery() {
	fmt.Println("=== Protocol conflicting recovery test ===")

	events, channels := recoverWithTwoOfFiveFromAnotherSplit("conflict", 2)
	var conflict *protocol.Event
	for i := range events {
		if events[i].Type == protocol.EventTypeRecoveryConflict {
			conflict = &events[i]
		}
	}
	assertTrue(conflict != nil, "expected RecoveryConflict, got %+v", events)
	assertTrue(len(conflict.Candidates) == 2, "expected two candidates, got %+v", conflict.Candidates)
	want := []struct {
		name     string
		channels []uint64
	}{{"owner-a secret", channels[:3]}, {"owner-b secret", channels[3:]}}
	for i, w := range want {
		c := conflict.Candidates[i]
		assertTrue(len(c.Secret.Secrets) > 0 && c.Secret.Secrets[0].Name == w.name &&
			slices.Equal(recoveryHelperChannels(c.SupportedBy), w.channels),
			"candidate %d must be (%s, %v), got (%+v, %v)", i, w.name, w.channels, c.Secret.Secrets, recoveryHelperChannels(c.SupportedBy))
	}
	assertTrue(len(conflict.DisputedBy) == 0, "every share is on one side or the other, got %+v", conflict.DisputedBy)
	fmt.Println("  two of five shares from a threshold-2 split → RecoveryConflict[(owner-a secret, helper-1..3), (owner-b secret, helper-4..5)]  ✓")

	fmt.Println("Protocol conflicting recovery test passed.")
}

// runRestoreKeepsHelperDuties: a device that already helps another owner
// recovers and restores its own secret. Restore wipes only the recovery
// channels to its own helpers; the channel to the other owner, and the share
// held for it, survive — mirroring `run_restore_keeps_helper_duties_flow` in
// e2e-tests/rust/src/protocol.rs.
func runRestoreKeepsHelperDuties() {
	fmt.Println("=== Protocol restore keeps helper duties test ===")

	const ownSecretID uint64 = 4545
	lost := newPeerWithSecretID("lost-device", "https://lost-duties.example.com", ownSecretID, 2)
	helperA := newPeer("helper-a", "https://helper-a-duties.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-duties.example.com", 2)
	defer helperA.proto.Close()
	defer helperB.proto.Close()
	channelA := pairPeers(lost, helperA, 1)
	channelB := pairPeers(lost, helperB, 2)
	version := protectAcross(lost, []*peer{helperA, helperB}, "own secret")
	lost.proto.Close()

	device := newPeerWithSecretID("new-device", "https://device-duties.example.com", ownSecretID, 2)
	defer device.proto.Close()

	// The new device helps another owner first.
	otherOwner := newPeerWithSecretID("other-owner", "https://other-duties.example.com", 9090, 2)
	otherHelper := newPeer("other-helper", "https://other-helper-duties.example.com", 2)
	defer otherOwner.proto.Close()
	defer otherHelper.proto.Close()
	dutyChannel := pairPeers(otherOwner, device, 3)
	pairPeers(otherOwner, otherHelper, 4)
	otherVersion := protectAcross(otherOwner, []*peer{device, otherHelper}, "other owner's secret")
	heldForOther := func() int {
		shares, err := device.shareStore.Load(device.proto.SecretID(), dutyChannel, []uint32{otherVersion})
		must(err, "device.shareStore.Load")
		return len(shares)
	}
	assertTrue(heldForOther() == 1, "the device must hold the other owner's share, got %d", heldForOther())

	// Then it recovers its own secret over fresh recovery channels.
	recoveryA := pairPeers(device, helperA, 100)
	recoveryB := pairPeers(device, helperB, 101)
	must(helperA.channelStore.LinkChannel(helperA.proto.SecretID(), channelA, recoveryA), "helper-a LinkChannel")
	must(helperB.channelStore.LinkChannel(helperB.proto.SecretID(), channelB, recoveryB), "helper-b LinkChannel")
	all := []*peer{device, helperA, helperB}

	_, err := device.proto.Start(protocol.FlowKindRecoverSecret, protocol.RecoverSecretParams{
		SecretID: ownSecretID,
		Version:  version,
	})
	must(err, "device.Start(RecoverSecret)")
	var recovered *protocol.Secret
	for _, ev := range pumpMany(all) {
		if ev.Type == protocol.EventTypeSecretRecovered && ev.Secret != nil {
			recovered = ev.Secret
		}
	}
	assertTrue(recovered != nil, "the device must recover its own secret")

	restoreEvents, err := device.proto.Restore(*recovered, version, version, nil)
	must(err, "device.Restore")
	touched := map[uint64]bool{}
	for _, ev := range restoreEvents {
		switch ev.Type {
		case protocol.EventTypeUnpairStarted, protocol.EventTypeUnpaired, protocol.EventTypeUnpairFailed:
			touched[ev.ChannelID] = true
		}
	}
	assertTrue(!touched[dutyChannel], "restore must not unpair the channel to the other owner, got %+v", restoreEvents)
	assertTrue(touched[recoveryA] && touched[recoveryB], "restore must still wipe both recovery channels, got %+v", restoreEvents)
	fmt.Println("  Restore unpairs both recovery channels, never the channel to the other owner  ✓")
	pumpMany(all)

	record, ok, err := device.channelStore.Load(device.proto.SecretID(), dutyChannel, 0)
	must(err, "device.channelStore.Load")
	assertTrue(ok && record.Helper != nil && record.Helper.Status == protocol.ChannelStatusPaired,
		"the channel to the other owner must survive restore as Paired, got ok=%v %+v", ok, record)
	assertTrue(heldForOther() == 1, "the share held for the other owner must survive restore, got %d", heldForOther())
	fmt.Println("  the channel to the other owner stays Paired and its share stays stored  ✓")

	_, err = otherOwner.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
		SecretID: otherOwner.proto.SecretID(),
		Version:  otherVersion,
		Target:   protocol.TargetAll(),
	})
	must(err, "other-owner.Start(VerifyShares)")
	verified := map[uint64]bool{}
	for _, ev := range pumpMany([]*peer{otherOwner, device, otherHelper}) {
		if ev.Type == protocol.EventTypeShareVerified {
			verified[ev.ChannelID] = true
		}
	}
	assertTrue(verified[dutyChannel], "the other owner must still verify the restored device's share, got %v", verified)
	fmt.Println("  the other owner still verifies the restored device's share  ✓")

	fmt.Println("Protocol restore keeps helper duties test passed.")
}

// runHelperShareRefused gives one helper a ParameterRange whose share-size
// bound every share exceeds. The helper refuses the share itself, before any
// ActionRequired, and the owner sees the same status and memo.
func runHelperShareRefused() {
	fmt.Println("=== Protocol helper share-size refusal test ===")

	owner := newPeer("owner", "https://owner-size.example.com", 2)
	helperA, err := newPeerWithConfig("helper-a", "https://helper-a-size.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold:      proto.Uint32(2),
			ParameterRange: &protocol.ParameterRange{MinShareSize: 1, MaxShareSize: 16},
		},
	})
	must(err, "protocol.New(helper-a, bounded)")
	helperB := newPeer("helper-b", "https://helper-b-size.example.com", 2)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()

	channelA := pairPeers(owner, helperA, 1)
	channelB := pairPeers(owner, helperB, 2)

	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{12}, Name: "oversized", Data: []byte("larger than sixteen bytes")}},
	})
	must(err, "owner.Start(ProtectSecret)")
	var version uint32
	for _, ev := range events {
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			version = *ev.Version
		}
	}

	var refused, rejected []protocol.Event
	stored := map[uint64]bool{}
	for _, ev := range pumpMany([]*peer{owner, helperA, helperB}) {
		switch ev.Type {
		case protocol.EventTypeShareRefused:
			refused = append(refused, ev)
		case protocol.EventTypeShareRejected:
			rejected = append(rejected, ev)
		case protocol.EventTypeShareStored:
			stored[ev.ChannelID] = true
		}
	}
	assertTrue(len(refused) == 1 && refused[0].ChannelID == channelA &&
		refused[0].Version != nil && *refused[0].Version == version &&
		refused[0].Status == derecpb.StatusEnum_SIZE_LIMIT_EXCEEDED && refused[0].Memo != "",
		"helper-a must report one ShareRefused(SIZE_LIMIT_EXCEEDED) for v%d, got %+v", version, refused)
	assertTrue(len(rejected) == 1 && rejected[0].ChannelID == channelA &&
		rejected[0].Reason == protocol.ShareRejectReasonRefused &&
		rejected[0].Status == derecpb.StatusEnum_SIZE_LIMIT_EXCEEDED && rejected[0].Memo == refused[0].Memo,
		"the owner must see one ShareRejected(SIZE_LIMIT_EXCEEDED) with the helper's memo, got %+v", rejected)
	assertTrue(!stored[channelA] && stored[channelB], "only helper-b may store its share, got %v", stored)
	held, err := helperA.shareStore.Load(protocolSecretID, channelA, nil)
	must(err, "helper-a shareStore.Load")
	assertTrue(len(held) == 0, "a refused share must not reach the helper's store, got %d", len(held))
	fmt.Printf("  helper-a ShareRefused(SIZE_LIMIT_EXCEEDED, %q); owner ShareRejected with the same status and memo  ✓\n", refused[0].Memo)
	fmt.Println("Protocol helper share-size refusal test passed.")
}

// runProtocolInvalidWeight checks that Start(ProtectSecret) refuses a weight
// that is not below the threshold, and a weight keyed by an id that names no
// paired channel, with CodeInvalidWeight before anything is sent or stored.
func runProtocolInvalidWeight() {
	fmt.Println("=== Protocol invalid weight test ===")

	const threshold = 3
	owner := newPeer("owner", "https://owner-invalid-weight.example.com", threshold)
	helperA := newPeer("helper-a", "https://helper-a-invalid-weight.example.com", threshold)
	helperB := newPeer("helper-b", "https://helper-b-invalid-weight.example.com", threshold)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()

	channelA := pairPeers(owner, helperA, 1)
	pairPeers(owner, helperB, 2)
	owner.drain()

	for _, c := range []struct {
		label   string
		weights map[uint64]uint32
	}{
		{"a weight equal to the threshold", map[uint64]uint32{channelA: threshold}},
		{"a weight keyed by the transient pairing id", map[uint64]uint32{1: 2}},
	} {
		var startErr *derec.Error
		_, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
			Secrets: []protocol.UserSecret{{ID: []byte{13}, Name: "invalid weight", Data: []byte("payload")}},
			Weights: c.weights,
		})
		assertTrue(errors.As(err, &startErr) && startErr.Code == derec.CodeInvalidWeight,
			"%s must fail with CodeInvalidWeight (65), got %v", c.label, err)
		assertTrue(len(owner.drain()) == 0, "%s must send nothing", c.label)
		_, ok, err := owner.userSecrets.LoadLatest(protocolSecretID)
		must(err, "owner.userSecrets.LoadLatest")
		assertTrue(!ok, "%s must store no snapshot", c.label)
		fmt.Printf("  %s → CodeInvalidWeight, nothing sent or stored  ✓\n", c.label)
	}
	fmt.Println("Protocol invalid weight test passed.")
}

// runAutoRespondOnFailure is runRequestFailedToken with AutoRespondOnFailure
// on: the library answers the failed request itself, so the RequestFailed event
// carries no token and the owner observes the response the library sent.
func runAutoRespondOnFailure() {
	fmt.Println("=== Protocol failed request answered by the library test ===")

	owner := newPeer("owner", "https://owner-autorespond.example.com", 2)
	helperA, err := newPeerWithConfig("helper-a", "https://helper-a-autorespond.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold:            proto.Uint32(2),
			AutoRespondOnFailure: proto.Bool(true),
		},
	})
	must(err, "protocol.New(helper-a, auto-respond)")
	helperB := newPeer("helper-b", "https://helper-b-autorespond.example.com", 2)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()

	channelA := pairPeers(owner, helperA, 1)
	pairPeers(owner, helperB, 2)

	helperA.shareStore.mu.Lock()
	helperA.shareStore.failSaves = true
	helperA.shareStore.mu.Unlock()
	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{14}, Name: "failing", Data: []byte("payload")}},
	})
	must(err, "owner.Start(ProtectSecret)")
	var version uint32
	for _, ev := range events {
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			version = *ev.Version
		}
	}
	assertTrue(version != 0, "Start(ProtectSecret) must emit ProtectSecretStarted, got %+v", events)

	var ownerEvents []protocol.Event
	var failed []protocol.Event
	for _, entry := range owner.drain() {
		var target *peer
		switch entry.uri {
		case helperA.uri:
			target = helperA
		case helperB.uri:
			target = helperB
		default:
			fail("no peer for destination uri %s", entry.uri)
		}
		for _, ev := range deliver(target, entry.message) {
			if ev.Type == protocol.EventTypeRequestFailed {
				failed = append(failed, ev)
			}
		}
		for _, reply := range target.drain() {
			ownerEvents = append(ownerEvents, deliver(owner, reply.message)...)
		}
	}
	assertTrue(len(failed) == 1, "helper-a must report one RequestFailed, got %+v", failed)
	rf := failed[0]
	assertTrue(rf.ChannelID == channelA && rf.ActionKind == protocol.ActionKindStoreShare &&
		rf.Responded && len(rf.Action) == 0 && rf.ErrorCode != "" &&
		rf.Status == derecpb.StatusEnum_FAIL && rf.Memo == "request could not be processed",
		"unexpected RequestFailed: %+v", rf)
	fmt.Printf("  helper-a Save fails → RequestFailed(action_kind=%s, responded=true, no token, status=%s, memo=%q)  ✓\n",
		rf.ActionKind, rf.Status, rf.Memo)

	var rejected []protocol.Event
	for _, ev := range ownerEvents {
		if ev.Type == protocol.EventTypeShareRejected {
			rejected = append(rejected, ev)
		}
	}
	assertTrue(len(rejected) == 1 && rejected[0].ChannelID == channelA &&
		rejected[0].Version != nil && *rejected[0].Version == version &&
		rejected[0].Reason == protocol.ShareRejectReasonRefused &&
		rejected[0].Status == derecpb.StatusEnum_FAIL && rejected[0].Memo == "request could not be processed",
		"expected one ShareRejected(FAIL, generic memo) from helper-a, got %+v", rejected)
	fmt.Println("  the library's own response reaches the owner as ShareRejected(status=FAIL, same memo)  ✓")
	fmt.Println("Protocol failed request answered by the library test passed.")
}

// runVerificationResponseVerdicts covers the verdicts on a verification
// answer that does not prove the share: the answer to a challenge a newer one
// replaced is ignored as StaleResponse, a proof over bytes that differ from the
// owner's is ShareVerifyInvalid, and a message whose plaintext envelope
// timestamp differs from the encrypted inner one is ignored as
// TimestampMismatch.
func runVerificationResponseVerdicts() {
	fmt.Println("=== Protocol verification response verdicts test ===")

	owner := newPeer("owner", "https://owner-verdicts.example.com", 2)
	helperA := newPeer("helper-a", "https://helper-a-verdicts.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-verdicts.example.com", 2)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()

	channelA := pairPeers(owner, helperA, 1)
	pairPeers(owner, helperB, 2)

	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{15}, Name: "verdicts", Data: []byte("verdicts")}},
	})
	must(err, "owner.Start(ProtectSecret)")
	var version uint32
	for _, ev := range events {
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			version = *ev.Version
		}
	}
	pumpMany([]*peer{owner, helperA, helperB})

	challenge := func() (uint64, []byte) {
		events, err := owner.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
			SecretID: protocolSecretID,
			Version:  version,
			Target:   protocol.TargetOne(channelA),
		})
		must(err, "owner.Start(VerifyShares)")
		var traceID uint64
		for _, ev := range events {
			if ev.Type == protocol.EventTypeVerifySharesStarted {
				traceID = ev.TraceID
			}
		}
		sent := owner.drain()
		assertTrue(len(sent) == 1, "VerifyShares on one channel must send one challenge, sent %d", len(sent))
		return traceID, sent[0].message
	}
	answer := func(challenge []byte) []byte {
		deliver(helperA, challenge)
		sent := helperA.drain()
		assertTrue(len(sent) == 1, "helper-a must answer the challenge once, sent %d", len(sent))
		return sent[0].message
	}

	firstTrace, firstChallenge := challenge()
	_, secondChallenge := challenge()
	firstAnswer := answer(firstChallenge)
	secondAnswer := answer(secondChallenge)
	stale, err := owner.proto.Process(firstAnswer)
	must(err, "owner.Process(stale answer)")
	assertTrue(len(stale) == 1 && stale[0].Type == protocol.EventTypeMessageIgnored &&
		stale[0].Reason == protocol.IgnoreReasonStaleResponse && stale[0].ChannelID == channelA &&
		stale[0].TraceID == firstTrace,
		"the replaced challenge's answer must be MessageIgnored(StaleResponse, trace %d), got %+v", firstTrace, stale)
	current, err := owner.proto.Process(secondAnswer)
	must(err, "owner.Process(current answer)")
	assertTrue(slices.ContainsFunc(current, func(ev protocol.Event) bool {
		return ev.Type == protocol.EventTypeShareVerified && ev.ChannelID == channelA
	}), "the current challenge's answer must still verify, got %+v", current)
	fmt.Println("  answer to a replaced challenge → MessageIgnored(StaleResponse); current answer → ShareVerified  ✓")

	// helper-a's stored share no longer matches the bytes the owner holds a
	// proof of, as after storage corruption.
	held, err := helperA.shareStore.Load(protocolSecretID, channelA, []uint32{version})
	must(err, "helper-a shareStore.Load")
	assertTrue(len(held) == 1, "helper-a must hold one share at v%d, got %d", version, len(held))
	var request derecpb.StoreShareRequestMessage
	must(proto.Unmarshal(held[0].Bytes, &request), "decode helper-a's stored StoreShareRequestMessage")
	request.Share[len(request.Share)/2] ^= 0xFF
	corrupted := held[0]
	corrupted.Bytes, err = proto.Marshal(&request)
	must(err, "encode the corrupted StoreShareRequestMessage")
	must(helperA.shareStore.Save(protocolSecretID, channelA, corrupted), "helper-a shareStore.Save(corrupted)")
	_, invalidChallenge := challenge()
	invalid, err := owner.proto.Process(answer(invalidChallenge))
	must(err, "owner.Process(proof over corrupted bytes)")
	assertTrue(len(invalid) == 1 && invalid[0].Type == protocol.EventTypeShareVerifyInvalid &&
		invalid[0].ChannelID == channelA && invalid[0].Version != nil && *invalid[0].Version == version,
		"a proof over corrupted bytes must be ShareVerifyInvalid, got %+v", invalid)
	fmt.Println("  proof over helper-a's corrupted share → ShareVerifyInvalid  ✓")

	_, tsChallenge := challenge()
	var envelope derecpb.DeRecMessage
	must(proto.Unmarshal(tsChallenge, &envelope), "decode the challenge envelope")
	envelope.Timestamp.Nanos = (envelope.Timestamp.Nanos + 1) % 1_000_000_000
	mismatched, err := proto.Marshal(&envelope)
	must(err, "encode the re-stamped envelope")
	ignored, err := helperA.proto.Process(mismatched)
	must(err, "helper-a.Process(mismatched timestamp)")
	assertTrue(len(ignored) == 1 && ignored[0].Type == protocol.EventTypeMessageIgnored &&
		ignored[0].Reason == protocol.IgnoreReasonTimestampMismatch && ignored[0].ChannelID == channelA,
		"a mismatched envelope timestamp must be MessageIgnored(TimestampMismatch), got %+v", ignored)
	assertTrue(len(helperA.drain()) == 0, "a message ignored for its timestamp must not be answered")
	fmt.Println("  envelope timestamp ≠ inner timestamp → MessageIgnored(TimestampMismatch), nothing sent  ✓")

	fmt.Println("Protocol verification response verdicts test passed.")
}

// pairedChannelID returns the long-term channel the pairing on transient
// rotated to, failing when no PairingCompleted names it — mirroring
// `extract_paired_channel_id` in e2e-tests/rust/src/protocol.rs.
func pairedChannelID(events []protocol.Event, transient uint64) uint64 {
	for _, ev := range events {
		if ev.Type == protocol.EventTypePairingCompleted && ev.PairingChannelID == transient {
			return ev.ChannelID
		}
	}
	fail("the pairing on %d must complete, got %+v", transient, events)
	return 0
}

// latestVersion is the version of the peer's latest user-secret snapshot, or
// nil when nothing has been published.
func latestVersion(p *peer) *uint32 {
	snapshot, ok, err := p.userSecrets.LoadLatest(protocolSecretID)
	must(err, fmt.Sprintf("[%s] userSecrets.LoadLatest", p.label))
	if !ok {
		return nil
	}
	return &snapshot.Version
}

func versionText(v *uint32) string {
	if v == nil {
		return "nil"
	}
	return strconv.FormatUint(uint64(*v), 10)
}

type storedShare struct {
	channelID uint64
	version   uint32
}

// storedVersions lists the (channel, version) of every ShareStored event,
// ordered by channel.
func storedVersions(events []protocol.Event) []storedShare {
	var stored []storedShare
	for _, ev := range events {
		if ev.Type == protocol.EventTypeShareStored && ev.Version != nil {
			stored = append(stored, storedShare{channelID: ev.ChannelID, version: *ev.Version})
		}
	}
	return sortedByChannel(stored)
}

func sortedByChannel(shares []storedShare) []storedShare {
	slices.SortFunc(shares, func(a, b storedShare) int { return cmp.Compare(a.channelID, b.channelID) })
	return shares
}

// helperStartPair has helper start a Helper pairing on a fresh contact from
// owner; nothing is delivered — mirroring `helper_start_pair` in
// e2e-tests/rust/src/protocol.rs.
func helperStartPair(owner, helper *peer, transient uint64) {
	contact, err := owner.proto.CreateContact(&transient, protocol.ContactModeInlineKeys, nil)
	must(err, fmt.Sprintf("[%s] CreateContact", owner.label))
	_, err = helper.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:    protocol.SenderKindHelper,
		Contact: contact.ContactBytes,
	})
	must(err, fmt.Sprintf("[%s] Start(Pairing)", helper.label))
}

// newReplicaPeer builds a replica-capable peer of secretID at threshold,
// addressed by an HTTPS own transport at uri.
func newReplicaPeer(label, uri string, secretID, replicaID uint64, threshold uint32) *peer {
	p, err := newPeerFromConfig(label, protocol.Config{
		SecretID: secretID,
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold:     proto.Uint32(threshold),
			ReplicaID:     &replicaID,
			OwnTransports: []protocol.TransportProtocolParam{{URI: uri, Protocol: int32(derecpb.Protocol_HTTPS)}},
		},
	})
	must(err, fmt.Sprintf("protocol.New(%s)", label))
	return p
}

// channelKey returns the SharedKey p stores for channelID under secretID, or
// nil when it holds none.
func channelKey(p *peer, secretID, channelID uint64) []byte {
	v, ok, err := p.secretStore.Load(secretID, channelID, protocol.SecretKindSharedKey)
	must(err, fmt.Sprintf("[%s] secretStore.Load(%d)", p.label, channelID))
	if !ok {
		return nil
	}
	return v.Bytes
}

// publish has p publish one user secret carrying payload — mirroring
// `publish` in e2e-tests/rust/src/protocol.rs.
func publish(p *peer, payload string) {
	_, err := p.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{0x42}, Name: "handover", Data: []byte(payload)}},
	})
	must(err, fmt.Sprintf("[%s] Start(ProtectSecret)", p.label))
}

// assertHolds fails unless p's latest snapshot carries payload — mirroring
// `assert_holds` in e2e-tests/rust/src/protocol.rs.
func assertHolds(p *peer, secretID uint64, payload string) {
	snapshot, ok, err := p.userSecrets.LoadLatest(secretID)
	must(err, fmt.Sprintf("[%s] userSecrets.LoadLatest", p.label))
	assertTrue(ok, "%s must hold a snapshot", p.label)
	assertTrue(slices.ContainsFunc(snapshot.Secrets, func(us protocol.UserSecret) bool { return string(us.Data) == payload }),
		"%s must hold the publish carrying %q", p.label, payload)
}

// memberRow returns the member row p records for replicaID.
func memberRow(p *peer, secretID, replicaID uint64) protocol.ReplicaMember {
	roster, err := p.channelStore.ListReplicas(secretID, protocol.ReplicaFilter{})
	must(err, p.label+" ListReplicas")
	idx := slices.IndexFunc(roster, func(m protocol.ReplicaMember) bool { return m.ReplicaID == replicaID })
	assertTrue(idx >= 0, "%s holds no member row for %#x", p.label, replicaID)
	return roster[idx]
}

// memberChannel returns the channel p records replicaID on — mirroring
// `member_channel` in e2e-tests/rust/src/protocol.rs.
func memberChannel(p *peer, secretID, replicaID uint64) uint64 {
	return memberRow(p, secretID, replicaID).ChannelID
}

// memberHandoverChannel returns the channel p recorded replicaID as having
// handed the group over on, or nil once it is no longer in use — mirroring
// `member_handover_channel` in e2e-tests/rust/src/protocol.rs.
func memberHandoverChannel(p *peer, secretID, replicaID uint64) *uint64 {
	return memberRow(p, secretID, replicaID).HandoverChannel
}

// loadChannelKey is channelKey for a key that must be present.
func loadChannelKey(p *peer, secretID, channelID uint64) []byte {
	key := channelKey(p, secretID, channelID)
	assertTrue(key != nil, "[%s] must hold a key for channel %d", p.label, channelID)
	return key
}

// startedVersion is the version the ProtectSecretStarted events of a round
// report, or 0 when there are none.
func startedVersion(events []protocol.Event) uint32 {
	for _, ev := range events {
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			return *ev.Version
		}
	}
	return 0
}

// verifiedChannels collects the channels a ShareVerified names.
func verifiedChannels(events []protocol.Event) map[uint64]bool {
	out := map[uint64]bool{}
	for _, ev := range events {
		if ev.Type == protocol.EventTypeShareVerified {
			out[ev.ChannelID] = true
		}
	}
	return out
}

// replicaArrival returns the first ReplicaSecretInstalled or
// ReplicaSecretReceived on channelID, and whether it was an install, or nil
// when none arrived — mirroring `find_replica_event` in
// e2e-tests/rust/src/protocol.rs.
func replicaArrival(events []protocol.Event, channelID uint64) (*protocol.Event, bool) {
	for i := range events {
		ev := events[i]
		if ev.ChannelID != channelID || ev.Secret == nil || ev.Version == nil {
			continue
		}
		switch ev.Type {
		case protocol.EventTypeReplicaSecretInstalled:
			return &ev, true
		case protocol.EventTypeReplicaSecretReceived:
			return &ev, false
		}
	}
	return nil, false
}

// anyReplicaArrival is replicaArrival on whichever channel the copy came in.
func anyReplicaArrival(events []protocol.Event) *protocol.Event {
	for i := range events {
		ev := events[i]
		if (ev.Type == protocol.EventTypeReplicaSecretInstalled || ev.Type == protocol.EventTypeReplicaSecretReceived) &&
			ev.Secret != nil && ev.Version != nil {
			return &ev
		}
	}
	return nil
}

// rosterSize is the number of members a received secret's roster names.
func rosterSize(secret *protocol.Secret) int {
	if secret.Replicas == nil {
		return 0
	}
	return len(secret.Replicas.Members)
}

// assertHydrated checks that a replica's own stores hold what the source
// published: the snapshot version and secrets, every helper channel, and a
// roster naming exactly one source — mirroring `assert_hydrated` in
// e2e-tests/rust/src/protocol.rs.
func assertHydrated(p *peer, label string, version uint32, helpers, secrets, members int) {
	sid := p.proto.SecretID()
	snapshot, ok, err := p.userSecrets.LoadLatest(sid)
	must(err, fmt.Sprintf("[%s] userSecrets.LoadLatest", label))
	assertTrue(ok, "replica %s must hold a snapshot", label)
	assertTrue(snapshot.Version == version, "replica %s must hold v=%d, got v=%d", label, version, snapshot.Version)
	assertTrue(len(snapshot.Secrets) == secrets, "replica %s secret count: want %d, got %d", label, secrets, len(snapshot.Secrets))
	stored, err := p.channelStore.ListHelpers(sid, protocol.HelperFilter{})
	must(err, fmt.Sprintf("[%s] ListHelpers", label))
	assertTrue(len(stored) == helpers, "replica %s must have materialised %d helper channels, got %d", label, helpers, len(stored))
	roster, err := p.channelStore.ListReplicas(sid, protocol.ReplicaFilter{})
	must(err, fmt.Sprintf("[%s] ListReplicas", label))
	assertTrue(len(roster) == members, "replica %s roster size (includes itself): want %d, got %d", label, members, len(roster))
	sources := 0
	for _, m := range roster {
		if m.Role == protocol.ReplicaRoleSource {
			sources++
		}
	}
	assertTrue(sources == 1, "replica %s roster must name exactly one source, got %d", label, sources)
}

// runProtectSecretPerTargetFailure fans a ProtectSecret out to two helpers
// while the owner's transport fails every send to helper-b: the round reports
// ProtectSecretStarted for helper-a and ProtectSecretFailed for helper-b, and
// Start itself succeeds. Mirrors run_protect_secret_per_target_failure_flow in
// e2e-tests/rust/src/protocol.rs.
func runProtectSecretPerTargetFailure() {
	fmt.Println("=== Protocol ProtectSecret per-target failure test ===")

	owner := newPeerWithSecretID("owner", "https://owner-per-target.example.com", 42, 2)
	helperA := newPeer("helper-a", "https://helper-a-per-target.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-per-target.example.com", 2)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()

	channelA := pairPeers(owner, helperA, 1)
	channelB := pairPeers(owner, helperB, 2)

	owner.transport.failURI(helperB.uri)
	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{1, 2, 3}, Name: "per-target-failure", Data: []byte("payload")}},
	})
	must(err, "Start(ProtectSecret) must not fail on a per-target failure")

	var started, failed []protocol.Event
	for _, ev := range events {
		switch ev.Type {
		case protocol.EventTypeProtectSecretStarted:
			started = append(started, ev)
		case protocol.EventTypeProtectSecretFailed:
			failed = append(failed, ev)
		}
	}
	assertTrue(len(started) == 1 && started[0].ChannelID == channelA,
		"expected exactly one ProtectSecretStarted, for helper-a; got %+v", started)
	assertTrue(len(failed) == 1 && failed[0].ChannelID == channelB && failed[0].Error == "transport send failed: the message reached none of the peer's endpoints",
		"expected exactly one ProtectSecretFailed with the transport failure, for helper-b; got %+v", failed)
	fmt.Printf("  helper-a: ProtectSecretStarted ✓   helper-b: ProtectSecretFailed(%q)  ✓\n", failed[0].Error)

	fmt.Println("Protocol ProtectSecret per-target failure test passed.")
}

// runReplicaMirrorThenVerify: a Destination that received the Source's copy
// verifies the Source's helpers itself, both for a version pushed to it and
// for one it pulled with ReplicaDiscovery after missing the push. Mirrors
// run_replica_mirror_then_verify_flow in e2e-tests/rust/src/protocol.rs.
func runReplicaMirrorThenVerify() {
	fmt.Println("=== Protocol replica mirror-then-verify test ===")

	source := newReplicaPeer("source", "https://source-mirror.example.com", 0xC0FFEE, 0xAAAAAAAAAAAAAAAA, 2)
	helperA := newPeer("helper-a", "https://helper-a-mirror.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-mirror.example.com", 2)
	destination := newReplicaPeer("destination", "https://destination-mirror.example.com", protocolSecretID, 0xBBBBBBBBBBBBBBBB, 2)
	all := []*peer{source, helperA, helperB, destination}
	for _, p := range all {
		defer p.proto.Close()
	}

	channelA := pairPeers(source, helperA, 1)
	channelB := pairPeers(source, helperB, 2)
	replicaChannel := pairReplicaHandshake(source, destination, 3)
	confirmFingerprints(source, destination, replicaChannel)

	_, err := source.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{1}, Name: "mirrored secret", Data: []byte("vault-contents")}},
	})
	must(err, "source.Start(ProtectSecret)")
	mirrored := anyReplicaArrival(pumpMany(all))
	assertTrue(mirrored != nil, "the destination must report the mirrored vault")
	assertTrue(len(mirrored.Shares) == 2, "the mirrored payload must carry one share per helper, got %d", len(mirrored.Shares))
	mirroredVersion := *mirrored.Version

	destinationSID := destination.proto.SecretID()
	for _, ch := range []uint64{channelA, channelB} {
		tracked, err := destination.shareStore.Load(destinationSID, ch, []uint32{mirroredVersion})
		must(err, "destination shareStore.Load")
		assertTrue(len(tracked) == 1 && len(tracked[0].Bytes) != 0,
			"the destination must hold a tracking share for helper channel %d at v%d, got %d", ch, mirroredVersion, len(tracked))
	}

	_, err = destination.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
		SecretID: destinationSID,
		Version:  mirroredVersion,
		Target:   protocol.TargetAll(),
	})
	must(err, "destination.Start(VerifyShares)")
	verified := verifiedChannels(pumpMany(all))
	assertTrue(verified[channelA] && verified[channelB],
		"a destination holding a mirrored vault must verify the helpers that hold its shares; verified %v", verified)
	fmt.Printf("  destination verifies both helpers for pushed v%d  ✓\n", mirroredVersion)

	events, err := source.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{1}, Name: "mirrored secret", Data: []byte("vault-contents-v2")}},
	})
	must(err, "source.Start(ProtectSecret) of the missed round")
	missedVersion := startedVersion(events)
	assertTrue(missedVersion > mirroredVersion, "the missed round must be newer, got v%d after v%d", missedVersion, mirroredVersion)
	// The destination's copy of this round is dropped, leaving it behind.
	for _, entry := range source.drain() {
		switch entry.uri {
		case helperA.uri:
			deliver(helperA, entry.message)
		case helperB.uri:
			deliver(helperB, entry.message)
		}
	}
	pumpMany([]*peer{source, helperA, helperB})

	_, err = destination.proto.Start(protocol.FlowKindReplicaDiscovery, nil)
	must(err, "destination.Start(ReplicaDiscovery)")
	caughtUp := false
	for _, ev := range pumpMany(all) {
		if ev.Type == protocol.EventTypeReplicaSecretReceived && ev.Version != nil && *ev.Version == missedVersion {
			caughtUp = true
		}
	}
	assertTrue(caughtUp, "the catch-up must hydrate the missed v%d", missedVersion)

	_, err = destination.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
		SecretID: destinationSID,
		Version:  missedVersion,
		Target:   protocol.TargetAll(),
	})
	must(err, "destination.Start(VerifyShares) after the catch-up")
	verified = verifiedChannels(pumpMany(all))
	assertTrue(verified[channelA] && verified[channelB],
		"a version obtained by catch-up must be as verifiable as one received by push; verified %v", verified)
	fmt.Printf("  destination verifies both helpers for pulled v%d  ✓\n", missedVersion)

	fmt.Println("Protocol replica mirror-then-verify test passed.")
}

// runReplicaRosterDescribesEveryMember: a published roster describes every
// member the same way, the publisher included — every endpoint in preference
// order and its communication_info — and the destination stores each member
// so. Mirrors run_replica_roster_describes_every_member_flow in
// e2e-tests/rust/src/protocol.rs.
func runReplicaRosterDescribesEveryMember() {
	fmt.Println("=== Protocol replica roster describes every member test ===")

	sourceID, destinationID := uint64(0xCCCCCCCCCCCCCCCC), uint64(0xDDDDDDDDDDDDDDDD)
	identity := func(label, name string, replicaID uint64) (*peer, []string) {
		endpoints := []string{"https://" + label + ".example.com", "grpcs://" + label + ".example.com:443"}
		p, err := newPeerFromConfig(label, protocol.Config{
			SecretID: protocolSecretID,
			DeRecProtocolConfig: protocol.DeRecProtocolConfig{
				Threshold: proto.Uint32(2),
				ReplicaID: &replicaID,
				OwnTransports: []protocol.TransportProtocolParam{
					{URI: endpoints[0], Protocol: int32(derecpb.Protocol_HTTPS)},
					{URI: endpoints[1], Protocol: int32(derecpb.Protocol_GRPC)},
				},
				CommunicationInfo: map[string]string{"name": name},
			},
		})
		must(err, fmt.Sprintf("protocol.New(%s)", label))
		return p, endpoints
	}
	source, sourceEndpoints := identity("roster-source", "Alice-1", sourceID)
	destination, destinationEndpoints := identity("roster-destination", "Alice-2", destinationID)
	defer source.proto.Close()
	defer destination.proto.Close()

	groupChannel := pairReplicaHandshake(source, destination, 0x0570)
	crossConfirmFingerprint(source, destination, groupChannel)
	pumpMany([]*peer{source, destination})

	_, err := source.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{1}, Name: "roster secret", Data: []byte("roster-contents")}},
	})
	must(err, "source.Start(ProtectSecret)")
	events := pumpMany([]*peer{source, destination})
	var secret *protocol.Secret
	for i := len(events) - 1; i >= 0 && secret == nil; i-- {
		ev := events[i]
		if (ev.Type == protocol.EventTypeReplicaSecretReceived || ev.Type == protocol.EventTypeReplicaSecretInstalled) && ev.Secret != nil {
			secret = ev.Secret
		}
	}
	assertTrue(secret != nil && secret.Replicas != nil, "the destination must receive the published secret with its roster")

	want := []struct {
		replicaID uint64
		endpoints []string
		name      string
	}{{sourceID, sourceEndpoints, "Alice-1"}, {destinationID, destinationEndpoints, "Alice-2"}}

	members := secret.Replicas.Members
	assertTrue(len(members) == 2, "both members are published, got %+v", members)
	for _, w := range want {
		idx := slices.IndexFunc(members, func(m protocol.Replica) bool { return m.ReplicaID == w.replicaID })
		assertTrue(idx >= 0, "member %#x missing from %+v", w.replicaID, members)
		var uris []string
		for _, t := range members[idx].Transports {
			uris = append(uris, t.URI)
		}
		assertTrue(slices.Equal(uris, w.endpoints) && members[idx].CommunicationInfo["name"] == w.name,
			"published row for %s: want (%v, %s), got (%v, %v)", w.name, w.endpoints, w.name, uris, members[idx].CommunicationInfo)
	}
	fmt.Println("  published roster names and reaches the writer as well as its peer  ✓")

	stored, err := destination.channelStore.ListReplicas(destination.proto.SecretID(), protocol.ReplicaFilter{})
	must(err, "destination ListReplicas")
	for _, w := range want {
		idx := slices.IndexFunc(stored, func(m protocol.ReplicaMember) bool { return m.ReplicaID == w.replicaID })
		assertTrue(idx >= 0, "destination holds no row for %#x", w.replicaID)
		var uris []string
		for _, t := range stored[idx].Transports {
			uris = append(uris, t.URI)
		}
		assertTrue(slices.Equal(uris, w.endpoints) && stored[idx].CommunicationInfo["name"] == w.name,
			"destination's stored row for %s: want (%v, %s), got (%v, %v)", w.name, w.endpoints, w.name, uris, stored[idx].CommunicationInfo)
	}
	fmt.Println("  destination stores every member, itself included, the same way  ✓")

	fmt.Println("Protocol replica roster describes every member test passed.")
}

// runReplicaVerifiesOnlySyncedVersions: a Destination paired after v1 is
// synced v2 only. Restore on it is refused as already provisioned, both
// devices verify v2, and only the source verifies v1: the Destination fails
// each channel with NoProof and sends nothing. Mirrors
// run_replica_verifies_only_synced_versions_flow in
// e2e-tests/rust/src/protocol.rs.
func runReplicaVerifiesOnlySyncedVersions() {
	fmt.Println("=== Protocol replica verifies only synced versions test ===")

	alice := newReplicaPeer("alice", "https://alice-synced.example.com", 0xC0FFEE, 0xA11CE, 2)
	h1 := newPeer("helper-1", "https://helper-1-synced.example.com", 2)
	h2 := newPeer("helper-2", "https://helper-2-synced.example.com", 2)
	h3 := newPeer("helper-3", "https://helper-3-synced.example.com", 2)
	bob := newReplicaPeer("bob", "https://bob-synced.example.com", protocolSecretID, 0xB0B, 2)
	all := []*peer{alice, h1, h2, h3, bob}
	for _, p := range all {
		defer p.proto.Close()
	}

	helperChannels := []uint64{pairPeers(alice, h1, 1), pairPeers(alice, h2, 2), pairPeers(alice, h3, 3)}
	events, err := alice.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{1}, Name: "wallet", Data: []byte("alice-secret-v1")}},
	})
	must(err, "alice.Start(ProtectSecret) v1")
	v1 := startedVersion(events)
	assertTrue(v1 != 0, "v1 must report a version, got %+v", events)
	pumpMany([]*peer{alice, h1, h2, h3})

	replicaChannel := pairReplicaHandshake(alice, bob, 4)
	crossConfirmFingerprint(alice, bob, replicaChannel)
	synced := anyReplicaArrival(pumpMany(all))
	assertTrue(synced != nil, "bob must be synced when he joins the roster")
	v2 := *synced.Version
	assertTrue(v2 > v1, "joining must publish a newer version (v1=%d, v2=%d)", v1, v2)

	_, err = bob.proto.Restore(*synced.Secret, v2, v2, nil)
	var restoreErr *derec.Error
	assertTrue(errors.As(err, &restoreErr) && restoreErr.Code == derec.CodeAlreadyRestored,
		"a synced destination is already provisioned; Restore must refuse it with CodeAlreadyRestored, got %v", err)
	fmt.Println("  Restore on a synced destination → CodeAlreadyRestored  ✓")

	aliceSID, bobSID := alice.proto.SecretID(), bob.proto.SecretID()
	for _, ch := range helperChannels {
		for _, c := range []struct {
			label    string
			p        *peer
			sid      uint64
			version  uint32
			expected int
		}{
			{"alice", alice, aliceSID, v1, 1},
			{"alice", alice, aliceSID, v2, 1},
			{"bob", bob, bobSID, v1, 0},
			{"bob", bob, bobSID, v2, 1},
		} {
			rows, err := c.p.shareStore.Load(c.sid, ch, []uint32{c.version})
			must(err, c.label+" shareStore.Load")
			assertTrue(len(rows) == c.expected, "%s must hold %d tracking share(s) for helper %d at v%d, got %d",
				c.label, c.expected, ch, c.version, len(rows))
		}
	}

	verify := func(p *peer, sid uint64, version uint32) map[uint64]bool {
		_, err := p.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
			SecretID: sid,
			Version:  version,
			Target:   protocol.TargetAll(),
		})
		must(err, fmt.Sprintf("%s.Start(VerifyShares v%d)", p.label, version))
		return verifiedChannels(pumpMany(all))
	}
	for _, c := range []struct {
		p       *peer
		sid     uint64
		version uint32
	}{{alice, aliceSID, v2}, {bob, bobSID, v2}, {alice, aliceSID, v1}} {
		verified := verify(c.p, c.sid, c.version)
		for _, ch := range helperChannels {
			assertTrue(verified[ch], "%s must verify v%d against all three helpers; verified %v", c.p.label, c.version, verified)
		}
	}

	events, err = bob.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
		SecretID: bobSID,
		Version:  v1,
		Target:   protocol.TargetAll(),
	})
	must(err, "a missing proof fails its channel, not the round")
	noProof := map[uint64]bool{}
	for _, ev := range events {
		if ev.Type == protocol.EventTypeVerifySharesFailed && ev.Reason == protocol.VerifyFailureReasonNoProof {
			noProof[ev.ChannelID] = true
		}
	}
	for _, ch := range helperChannels {
		assertTrue(noProof[ch], "bob holds no v1 bytes, so every helper channel fails with NoProof; got %+v", events)
	}
	assertTrue(len(bob.drain()) == 0, "no v1 challenge is sent without a proof to check the answer against")
	fmt.Printf("  alice: v%d ✓ v%d ✓   bob: v%d NoProof (never synced) v%d ✓  ✓\n", v1, v2, v1, v2)

	fmt.Println("Protocol replica verifies only synced versions test passed.")
}

// runDiscoveryAndRecovery: an owner that lost its snapshot and its channels
// re-pairs with each helper, discovers the secret and its versions through
// Discovery, recovers it, and restores it on a fresh device. Mirrors
// run_discovery_and_recovery_flow in e2e-tests/rust/src/protocol.rs.
func runDiscoveryAndRecovery() {
	fmt.Println("=== Protocol discovery & recovery test ===")

	const protectedSecretID uint64 = 7777
	secretIDBytes := []byte{9, 9, 9}
	secretData := []byte("correct horse battery staple")
	owner := newPeerWithSecretID("owner", "https://owner-discovery.example.com", protectedSecretID, 2)
	helperA := newPeerWithSecretID("helper-a", "https://helper-a-discovery.example.com", protectedSecretID, 2)
	helperB := newPeerWithSecretID("helper-b", "https://helper-b-discovery.example.com", protectedSecretID, 2)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()

	channelA := pairPeers(owner, helperA, 1)
	channelB := pairPeers(owner, helperB, 2)
	description := "wallet seed phrase"
	_, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets:     []protocol.UserSecret{{ID: secretIDBytes, Name: "wallet seed", Data: secretData}},
		Description: &description,
	})
	must(err, "owner.Start(ProtectSecret)")
	stored := map[uint64]bool{}
	confirmed := 0
	for _, ev := range pumpMany([]*peer{owner, helperA, helperB}) {
		switch ev.Type {
		case protocol.EventTypeShareStored:
			stored[ev.ChannelID] = true
		case protocol.EventTypeShareConfirmed:
			confirmed++
		}
	}
	assertTrue(stored[channelA] && stored[channelB] && confirmed == 2,
		"both helpers must store and confirm, got stored=%v confirmed=%d", stored, confirmed)

	must(owner.userSecrets.Remove(protectedSecretID), "owner userSecrets.Remove")

	var rekeyed []uint64
	for i, helper := range []*peer{helperA, helperB} {
		fresh := uint64(100 + i)
		contact, err := owner.proto.CreateContact(&fresh, protocol.ContactModeInlineKeys, nil)
		must(err, "owner.CreateContact(recovery)")
		_, err = helper.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
			Kind:                  protocol.SenderKindHelper,
			Contact:               contact.ContactBytes,
			PeerCommunicationInfo: map[string]string{"name": "recovering-owner"},
		})
		must(err, fmt.Sprintf("%s Start(Pairing recovery)", helper.label))
		rekeyed = append(rekeyed, pairedChannelID(pumpMany([]*peer{owner, helper}), fresh))
	}
	recoveryA, recoveryB := rekeyed[0], rekeyed[1]
	must(helperA.channelStore.LinkChannel(protectedSecretID, channelA, recoveryA), "helper-a LinkChannel")
	must(helperB.channelStore.LinkChannel(protectedSecretID, channelB, recoveryB), "helper-b LinkChannel")
	_, err = owner.channelStore.Remove(protectedSecretID, channelA, 0)
	must(err, "owner remove(channelA)")
	_, err = owner.channelStore.Remove(protectedSecretID, channelB, 0)
	must(err, "owner remove(channelB)")

	_, err = owner.proto.Start(protocol.FlowKindDiscovery, protocol.DiscoveryParams{Target: protocol.TargetMany(recoveryA, recoveryB)})
	must(err, "owner.Start(Discovery)")
	discoveredOn := 0
	var recoverVersion uint32
	foundSecret, describedVersion := false, false
	for _, ev := range pumpMany([]*peer{owner, helperA, helperB}) {
		if ev.Type != protocol.EventTypeSecretsDiscovered {
			continue
		}
		discoveredOn++
		for _, s := range ev.Secrets {
			if s.SecretID != protectedSecretID {
				continue
			}
			foundSecret = true
			for _, v := range s.Versions {
				describedVersion = describedVersion || v.Description == description
				recoverVersion = max(recoverVersion, v.Version)
			}
		}
	}
	assertTrue(discoveredOn > 0, "expected at least one SecretsDiscovered event on the owner")
	assertTrue(foundSecret && recoverVersion != 0, "the discovered list must contain secret %d with a version", protectedSecretID)
	assertTrue(describedVersion, "the version description must be preserved through discovery")
	fmt.Printf("  Discovery → SecretsDiscovered from %d helper(s): secret_id=%d v%d %q  ✓\n",
		discoveredOn, protectedSecretID, recoverVersion, description)

	_, err = owner.proto.Start(protocol.FlowKindRecoverSecret, protocol.RecoverSecretParams{
		SecretID: protectedSecretID,
		Version:  recoverVersion,
	})
	must(err, "owner.Start(RecoverSecret)")
	var recovered *protocol.Secret
	for _, ev := range pumpMany([]*peer{owner, helperA, helperB}) {
		if ev.Type == protocol.EventTypeSecretRecovered && ev.Secret != nil {
			recovered = ev.Secret
		}
	}
	assertTrue(recovered != nil, "expected SecretRecovered on the owner")
	idx := slices.IndexFunc(recovered.Secrets, func(s protocol.UserSecret) bool { return bytes.Equal(s.ID, secretIDBytes) })
	assertTrue(idx >= 0 && bytes.Equal(recovered.Secrets[idx].Data, secretData) && recovered.Secrets[idx].Name == "wallet seed",
		"the recovered secret must carry the protected user secret, got %+v", recovered.Secrets)
	fmt.Printf("  RecoverSecret → UserSecret %q (%dB)  ✓\n", recovered.Secrets[idx].Name, len(recovered.Secrets[idx].Data))

	restored := newPeerWithSecretID("restored-owner", "https://restored-discovery.example.com", protectedSecretID, 2)
	defer restored.proto.Close()
	_, err = restored.proto.Restore(*recovered, recoverVersion, recoverVersion, nil)
	must(err, "Restore on a fresh peer")
	snapshot, ok, err := restored.userSecrets.LoadLatest(protectedSecretID)
	must(err, "restored userSecrets.LoadLatest")
	assertTrue(ok && snapshot.Version == recoverVersion, "the restored snapshot must be v%d, got ok=%v v%d", recoverVersion, ok, snapshot.Version)
	assertTrue(slices.ContainsFunc(snapshot.Secrets, func(s protocol.UserSecret) bool {
		return bytes.Equal(s.ID, secretIDBytes) && bytes.Equal(s.Data, secretData)
	}), "the restored snapshot must carry the protected user secret")
	for _, h := range recovered.Helpers {
		record, ok, err := restored.channelStore.Load(protectedSecretID, h.ChannelID, 0)
		must(err, "restored channelStore.Load")
		assertTrue(ok && record.Helper != nil && record.Helper.PeerRole == protocol.SenderKindHelper,
			"restored helper channel %d must exist as a Helper, got ok=%v %+v", h.ChannelID, ok, record)
	}
	fmt.Println("  Restore on a fresh peer writes the snapshot and every helper channel  ✓")

	fmt.Println("Protocol discovery & recovery test passed.")
}

// recoverAfter protects one secret across three helpers, lets damage alter
// helper-a's stored share, and recovers. It then recovers a version no helper
// holds. It returns helper-a's channel, the version, and the events of the
// verification, the recovery and the recovery of the missing version
// (version + 100).
func recoverAfter(tag string, secretID uint64, secret protocol.UserSecret, damage func(helperA *peer, channelA uint64, version uint32)) (uint64, uint32, []protocol.Event, []protocol.Event, []protocol.Event) {
	owner := newPeerWithSecretID("owner", "https://owner-"+tag+".example.com", secretID, 2)
	helperA := newPeer("helper-a", "https://helper-a-"+tag+".example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-"+tag+".example.com", 2)
	helperC := newPeer("helper-c", "https://helper-c-"+tag+".example.com", 2)
	all := []*peer{owner, helperA, helperB, helperC}
	for _, p := range all {
		defer p.proto.Close()
	}
	channelA := pairPeers(owner, helperA, 1)
	pairPeers(owner, helperB, 2)
	pairPeers(owner, helperC, 3)

	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{secret},
	})
	must(err, "owner.Start(ProtectSecret)")
	version := startedVersion(events)
	assertTrue(version != 0, "the round must report the version it published, got %+v", events)
	pumpMany(all)

	damage(helperA, channelA, version)

	_, err = owner.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
		SecretID: secretID,
		Version:  version,
		Target:   protocol.TargetAll(),
	})
	must(err, "owner.Start(VerifyShares)")
	verifyEvents := pumpMany(all)

	started, err := owner.proto.Start(protocol.FlowKindRecoverSecret, protocol.RecoverSecretParams{
		SecretID: secretID,
		Version:  version,
	})
	must(err, "owner.Start(RecoverSecret)")
	asked := 0
	for _, ev := range started {
		if ev.Type == protocol.EventTypeRecoverSecretStarted {
			asked++
		}
	}
	assertTrue(asked == 3, "every helper is asked for its share, got %d", asked)
	recoveryEvents := pumpMany(all)

	_, err = owner.proto.Start(protocol.FlowKindRecoverSecret, protocol.RecoverSecretParams{
		SecretID: secretID,
		Version:  version + 100,
	})
	must(err, "owner.Start(RecoverSecret) for a missing version")
	return channelA, version, verifyEvents, recoveryEvents, pumpMany(all)
}

// assertRecoveredDespite fails unless the recovery decided SecretRecovered
// carrying secret, never RecoveryIncomplete or RecoveryConflict.
func assertRecoveredDespite(events []protocol.Event, secret protocol.UserSecret, what string) {
	var recovered *protocol.Secret
	for _, ev := range events {
		assertTrue(ev.Type != protocol.EventTypeRecoveryIncomplete && ev.Type != protocol.EventTypeRecoveryConflict,
			"%s must not leave the recovery undecided: %+v", what, events)
		if ev.Type == protocol.EventTypeSecretRecovered && ev.Secret != nil {
			recovered = ev.Secret
		}
	}
	assertTrue(recovered != nil, "the two remaining helpers must complete the recovery, got %+v", events)
	assertTrue(slices.ContainsFunc(recovered.Secrets, func(s protocol.UserSecret) bool {
		return bytes.Equal(s.ID, secret.ID) && bytes.Equal(s.Data, secret.Data)
	}), "the recovered secret must carry the protected bytes, got %+v", recovered.Secrets)
}

// runHelperWithoutTheVersion: one of three helpers no longer holds the
// version. It answers the challenge and the recovery request with
// UNKNOWN_SHARE_VERSION; the owner reports ShareVerifyRejected and
// RecoveryShareRefused and recovers from the other two. Mirrors
// run_helper_without_the_version_flow in e2e-tests/rust/src/protocol.rs.
func runHelperWithoutTheVersion() {
	fmt.Println("=== Protocol helper without the version test ===")

	secret := protocol.UserSecret{ID: []byte{7}, Name: "forgetful-helper secret", Data: []byte("three helpers, one forgetful")}
	channelA, version, verifyEvents, recoveryEvents, missingEvents := recoverAfter("forgetful", 42, secret, func(helperA *peer, channelA uint64, version uint32) {
		must(helperA.shareStore.RemoveVersions(helperA.proto.SecretID(), channelA, []uint32{version}), "helper-a drops its share")
	})

	var rejected []protocol.Event
	verified := 0
	for _, ev := range verifyEvents {
		switch ev.Type {
		case protocol.EventTypeShareVerifyRejected:
			rejected = append(rejected, ev)
		case protocol.EventTypeShareVerified:
			verified++
		}
	}
	assertTrue(len(rejected) == 1 && rejected[0].ChannelID == channelA && rejected[0].Status == derecpb.StatusEnum_UNKNOWN_SHARE_VERSION,
		"helper-a must refuse the challenge with UNKNOWN_SHARE_VERSION, got %+v", rejected)
	assertTrue(verified == 2, "helper-b and helper-c still prove possession, got %d", verified)
	fmt.Println("  VerifyShares → ShareVerifyRejected(helper-a, UNKNOWN_SHARE_VERSION), two ShareVerified  ✓")

	var refused []protocol.Event
	for _, ev := range recoveryEvents {
		if ev.Type == protocol.EventTypeRecoveryShareRefused {
			refused = append(refused, ev)
		}
	}
	assertTrue(len(refused) == 1 && refused[0].ChannelID == channelA && refused[0].Version != nil && *refused[0].Version == version &&
		refused[0].Status == derecpb.StatusEnum_UNKNOWN_SHARE_VERSION,
		"the app sees exactly one refusal, from helper-a, got %+v", refused)
	assertRecoveredDespite(recoveryEvents, secret, "a refusal")
	fmt.Println("  RecoverSecret → RecoveryShareRefused(helper-a, UNKNOWN_SHARE_VERSION), SecretRecovered from the rest  ✓")

	var incomplete []protocol.Event
	for _, ev := range missingEvents {
		if ev.Type == protocol.EventTypeRecoveryIncomplete {
			incomplete = append(incomplete, ev)
		}
	}
	assertTrue(len(incomplete) == 1 && incomplete[0].SecretID == 42 && incomplete[0].Version != nil &&
		*incomplete[0].Version == version+100 && incomplete[0].SharesReceived == 0,
		"a version no helper holds closes as RecoveryIncomplete naming its secret, got %+v", missingEvents)
	fmt.Println("  RecoverSecret for a version no helper holds → RecoveryIncomplete(secret 42, 0 shares)  ✓")

	fmt.Println("Protocol helper without the version test passed.")
}

// runCorruptedShare: one of three helpers holds a share with one byte of a y
// coordinate flipped in storage, so it still answers OK. The owner reports
// RecoveryShareCorrupted(InvalidProof) against it and recovers from the other
// two. Mirrors run_corrupted_share_flow in e2e-tests/rust/src/protocol.rs.
func runCorruptedShare() {
	fmt.Println("=== Protocol corrupted share test ===")

	secret := protocol.UserSecret{ID: []byte{8}, Name: "tampered-helper secret", Data: []byte("three helpers, one tampered")}
	channelA, version, _, recoveryEvents, _ := recoverAfter("corrupted", 43, secret, func(helperA *peer, channelA uint64, version uint32) {
		stored := heldShare(helperA, channelA, version)
		var request derecpb.StoreShareRequestMessage
		must(proto.Unmarshal(stored.Bytes, &request), "decode the stored StoreShareRequestMessage")
		var committed derecpb.CommittedDeRecShare
		must(proto.Unmarshal(request.Share, &committed), "decode the CommittedDeRecShare")
		var share derecpb.DeRecShare
		must(proto.Unmarshal(committed.DeRecShare, &share), "decode the DeRecShare")
		share.Subshares[0].Y[0] ^= 0x01
		var err error
		committed.DeRecShare, err = proto.Marshal(&share)
		must(err, "encode the DeRecShare")
		request.Share, err = proto.Marshal(&committed)
		must(err, "encode the CommittedDeRecShare")
		stored.Bytes, err = proto.Marshal(&request)
		must(err, "encode the StoreShareRequestMessage")
		must(helperA.shareStore.Save(helperA.proto.SecretID(), channelA, stored), "helper-a stores the tampered share")
	})

	var corrupted []protocol.Event
	for _, ev := range recoveryEvents {
		if ev.Type == protocol.EventTypeRecoveryShareCorrupted {
			corrupted = append(corrupted, ev)
		}
	}
	assertTrue(len(corrupted) == 1 && corrupted[0].ChannelID == channelA && corrupted[0].Version != nil &&
		*corrupted[0].Version == version && corrupted[0].Reason == protocol.CorruptionReasonInvalidProof,
		"the app sees exactly one corrupted share, from helper-a (InvalidProof), got %+v", corrupted)
	assertRecoveredDespite(recoveryEvents, secret, "a corrupted share")
	fmt.Println("  RecoverSecret → RecoveryShareCorrupted(helper-a, InvalidProof), SecretRecovered from the rest  ✓")

	fmt.Println("Protocol corrupted share test passed.")
}

// runUnpairing: the owner starts an unpair, the helper accepts it, both sides
// report Unpaired and drop the channel record. A helper starting an unpair is
// refused with CodeRoleMismatch. Mirrors run_unpairing_flow in
// e2e-tests/rust/src/protocol.rs.
func runUnpairing() {
	fmt.Println("=== Protocol unpairing test ===")

	owner := newPeer("owner", "https://owner-unpair.example.com", 2)
	helper := newPeer("helper", "https://helper-unpair.example.com", 2)
	defer owner.proto.Close()
	defer helper.proto.Close()
	channelID := pairPeers(owner, helper, 7)

	memo := "decommissioning"
	_, err := owner.proto.Start(protocol.FlowKindUnpair, protocol.UnpairParams{ChannelID: channelID, Memo: &memo})
	must(err, "owner.Start(Unpair)")
	unpaired := 0
	for _, ev := range pump(owner, helper) {
		assertTrue(ev.Type != protocol.EventTypeUnpairRejected, "an accepted unpair must not be rejected, got %+v", ev)
		if ev.Type == protocol.EventTypeUnpaired && ev.ChannelID == channelID && ev.Acknowledged {
			unpaired++
		}
	}
	assertTrue(unpaired >= 2, "expected acknowledged Unpaired on both sides, got %d", unpaired)
	assertTrue(!hasChannelRecord(owner, channelID, 0), "the owner's channel record must be removed after unpair")
	assertTrue(!hasChannelRecord(helper, channelID, 0), "the helper's channel record must be removed after unpair")
	fmt.Println("  Start(Unpair) → Unpaired on both sides, channel record gone on both  ✓")

	owner2 := newPeer("owner", "https://owner-unpair-2.example.com", 2)
	helper2 := newPeer("helper", "https://helper-unpair-2.example.com", 2)
	defer owner2.proto.Close()
	defer helper2.proto.Close()
	helperChannel := pairPeers(owner2, helper2, 8)
	helperMemo := "helper trying to unpair"
	_, err = helper2.proto.Start(protocol.FlowKindUnpair, protocol.UnpairParams{ChannelID: helperChannel, Memo: &helperMemo})
	var roleErr *derec.Error
	assertTrue(errors.As(err, &roleErr) && roleErr.Code == derec.CodeRoleMismatch,
		"a helper-started unpair must be refused with CodeRoleMismatch, got %v", err)
	assertChannelID(roleErr, helperChannel, "the refused helper unpair")
	fmt.Println("  helper Start(Unpair) → CodeRoleMismatch  ✓")

	fmt.Println("Protocol unpairing test passed.")
}

// runUnpairDeleteFailureRetry: a helper answers an accepted unpair with OK
// before it deletes. When the share store fails to remove the channel, the
// helper reports RequestFailed(responded) after Unpaired and keeps the
// channel; processing the same request again finishes the delete and answers
// OK once more, which the owner, already unpaired, can no longer open.
func runUnpairDeleteFailureRetry() {
	fmt.Println("=== Protocol unpair delete failure retry test ===")

	owner := newPeer("owner", "https://owner-unpair-retry.example.com", 2)
	helperA, err := newPeerWithConfig("helper-a", "https://helper-a-unpair-retry.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold:  proto.Uint32(2),
			AutoAccept: &protocol.AutoAcceptPolicy{Unpair: true},
		},
	})
	must(err, "protocol.New(helper-a, auto-accept unpair)")
	helperB := newPeer("helper-b", "https://helper-b-unpair-retry.example.com", 2)
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()
	channelA := pairPeers(owner, helperA, 4431)
	pairPeers(owner, helperB, 4432)
	_, err = owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{46}, Name: "unpair retry", Data: []byte("payload")}},
	})
	must(err, "owner.Start(ProtectSecret)")
	pumpMany([]*peer{owner, helperA, helperB})
	holdsShare := func() bool {
		shares, err := helperA.shareStore.Load(protocolSecretID, channelA, nil)
		must(err, "helper-a share load")
		return len(shares) > 0
	}
	assertTrue(holdsShare(), "helper-a must hold a share before the unpair")

	_, err = owner.proto.Start(protocol.FlowKindUnpair, protocol.UnpairParams{ChannelID: channelA})
	must(err, "owner.Start(Unpair)")
	outbound := owner.drain()
	assertTrue(len(outbound) == 1, "the owner must send one unpair request, sent %d", len(outbound))
	request := outbound[0].message

	helperA.shareStore.mu.Lock()
	helperA.shareStore.failNextRemoveChannel = true
	helperA.shareStore.mu.Unlock()
	first, err := helperA.proto.Process(request)
	must(err, "a failed delete after the OK must not fail Process")
	n := len(first)
	assertTrue(n >= 2 &&
		first[n-2].Type == protocol.EventTypeUnpaired && first[n-2].ChannelID == channelA && first[n-2].Acknowledged &&
		first[n-1].Type == protocol.EventTypeRequestFailed && first[n-1].ChannelID == channelA &&
		first[n-1].ActionKind == protocol.ActionKindUnpair && first[n-1].Responded &&
		first[n-1].ErrorCode == "store_error",
		"expected Unpaired then RequestFailed(Unpair, responded, store_error), got %+v", first)
	assertTrue(holdsShare(), "helper-a must still hold its share after the failed delete")
	assertTrue(hasChannelRecord(helperA, channelA, 0), "helper-a must still hold the channel after the failed delete")
	fmt.Println("  [helper-a] delete fails after OK → Unpaired + RequestFailed(store_error)  ✓")

	replies := helperA.drain()
	assertTrue(len(replies) == 1, "helper-a must answer the first request once, sent %d", len(replies))
	ownerAcked := false
	for _, ev := range deliver(owner, replies[0].message) {
		if ev.Type == protocol.EventTypeUnpaired && ev.ChannelID == channelA && ev.Acknowledged {
			ownerAcked = true
		}
	}
	assertTrue(ownerAcked, "the owner must see the unpair acknowledged")

	second, err := helperA.proto.Process(request)
	must(err, "processing the same request again")
	unpairedAgain := false
	for _, ev := range second {
		assertTrue(ev.Type != protocol.EventTypeRequestFailed, "the second delete must succeed, got %+v", second)
		if ev.Type == protocol.EventTypeUnpaired && ev.ChannelID == channelA && ev.Acknowledged {
			unpairedAgain = true
		}
	}
	assertTrue(unpairedAgain, "processing the request again must report Unpaired, got %+v", second)
	assertTrue(!holdsShare(), "helper-a's share must be gone after the retry")
	assertTrue(!hasChannelRecord(helperA, channelA, 0), "helper-a's channel must be gone after the retry")
	replies = helperA.drain()
	assertTrue(len(replies) == 1, "helper-a must answer the retried request again, sent %d", len(replies))
	_, err = owner.proto.Process(replies[0].message)
	var lateErr *derec.Error
	assertTrue(errors.As(err, &lateErr) && lateErr.Code == derec.CodeInvalidInput,
		"the owner no longer holds the channel's key, so the second OK must be refused with CodeInvalidInput, got %v", err)
	assertChannelID(lateErr, channelA, "the refused second OK")
	fmt.Println("  [helper-a] same request processed again → share and channel deleted  ✓")

	fmt.Println("Protocol unpair delete failure retry test passed.")
}

// runUpdateChannelInfo: the owner changes its communication info and
// endpoint and announces both; both sides report ChannelInfoUpdated and the
// helper's stored record reflects the update. An update naming neither is
// refused with CodeInvalidInput. Mirrors run_update_channel_info_flow in
// e2e-tests/rust/src/protocol.rs.
func runUpdateChannelInfo() {
	fmt.Println("=== Protocol UpdateChannelInfo test ===")

	owner := newPeer("owner", "https://owner-update.example.com", 2)
	helper := newPeer("helper", "https://helper-update.example.com", 2)
	defer owner.proto.Close()
	defer helper.proto.Close()
	channelID := pairPeers(owner, helper, 42)

	newURI := "https://owner-update.NEW.example.com"
	newInfo := map[string]string{"name": "Owner-renamed", "email": "owner.new@example.com"}
	newTransports := []protocol.TransportProtocolParam{{URI: newURI, Protocol: int32(derecpb.Protocol_HTTPS)}}
	must(owner.proto.SetCommunicationInfo(newInfo), "owner SetCommunicationInfo")
	must(owner.proto.SetOwnTransports(newTransports), "owner SetOwnTransports")
	owner.uri = newURI

	_, err := owner.proto.Start(protocol.FlowKindUpdateChannelInfo, protocol.UpdateChannelInfoParams{
		Target:            protocol.TargetOne(channelID),
		CommunicationInfo: newInfo,
		OwnTransports:     newTransports,
	})
	must(err, "owner.Start(UpdateChannelInfo)")
	updated := 0
	var prompt *protocol.Event
	for _, ev := range pump(owner, helper) {
		if ev.Type == protocol.EventTypeChannelInfoUpdated && ev.ChannelID == channelID {
			updated++
		}
		if ev.Type == protocol.EventTypeActionRequired && ev.ActionKind == protocol.ActionKindUpdateChannelInfo && ev.ChannelID == channelID {
			prompt = &ev
		}
	}
	assertTrue(updated >= 2, "expected ChannelInfoUpdated on both sides, got %d", updated)
	assertTrue(prompt != nil, "the helper must surface ActionRequired(UpdateChannelInfo)")
	reserved := derec.ReservedKeys()
	announcedOwn := 0
	for key, value := range prompt.UpdatedCommunicationInfo {
		switch key {
		case reserved.MinProtocolVersion, reserved.DeprecatedBelow, reserved.KeyRotation:
		case reserved.ProtocolVersion, reserved.ReplicaID:
			fail("UpdatedCommunicationInfo must not carry %s, got %v", key, prompt.UpdatedCommunicationInfo)
		default:
			assertTrue(newInfo[key] == value, "UpdatedCommunicationInfo %s = %q is not announced, got %v", key, value, prompt.UpdatedCommunicationInfo)
			announcedOwn++
		}
	}
	for _, key := range []string{reserved.MinProtocolVersion, reserved.DeprecatedBelow, reserved.KeyRotation} {
		_, present := prompt.UpdatedCommunicationInfo[key]
		assertTrue(present, "UpdatedCommunicationInfo must carry %s, got %v", key, prompt.UpdatedCommunicationInfo)
	}
	assertTrue(announcedOwn == len(newInfo),
		"UpdatedCommunicationInfo must carry the free-form entries %v, got %v", newInfo, prompt.UpdatedCommunicationInfo)
	fmt.Println("  ActionRequired(UpdateChannelInfo) carries the announced info plus readable reserved entries only  ✓")
	fmt.Println("  Start(UpdateChannelInfo) → ChannelInfoUpdated on both sides  ✓")

	record, ok, err := helper.channelStore.Load(protocolSecretID, channelID, 0)
	must(err, "helper channelStore.Load")
	assertTrue(ok && record.Helper != nil, "the helper channel must still exist after UpdateChannelInfo")
	assertTrue(len(record.Helper.Transports) > 0 && record.Helper.Transports[0].URI == newURI,
		"the helper's stored transport must be %s, got %+v", newURI, record.Helper.Transports)
	assertTrue(record.Helper.CommunicationInfo["name"] == newInfo["name"] && record.Helper.CommunicationInfo["email"] == newInfo["email"],
		"the helper's stored communication_info must mirror the announced map, got %v", record.Helper.CommunicationInfo)
	for _, key := range []string{"derec.min_protocol_version", "derec.protocol_version", "derec.deprecated_below", "derec.key_rotation"} {
		_, present := record.Helper.CommunicationInfo[key]
		assertTrue(present, "the helper's stored communication_info must carry %s, got %v", key, record.Helper.CommunicationInfo)
	}
	fmt.Println("  the helper's stored record reflects the new endpoint and communication info  ✓")

	_, err = owner.proto.Start(protocol.FlowKindUpdateChannelInfo, protocol.UpdateChannelInfoParams{
		Target: protocol.TargetOne(channelID),
	})
	var inputErr *derec.Error
	assertTrue(errors.As(err, &inputErr) && inputErr.Code == derec.CodeInvalidInput,
		"an update naming neither field must fail with CodeInvalidInput, got %v", err)
	fmt.Println("  an update naming neither field → CodeInvalidInput  ✓")

	fmt.Println("Protocol UpdateChannelInfo test passed.")
}

// runReplyTo: with AutoReplyTo on, an outbound request still goes to the
// peer's stored endpoint but carries this device's endpoints as replyTo; and
// a responder routes its reply to an inbound request's replyTo instead of the
// stored endpoint. Mirrors run_reply_to_flow in
// e2e-tests/rust/src/protocol.rs.
func runReplyTo() {
	fmt.Println("=== Protocol replyTo test ===")

	owner, err := newPeerWithConfig("owner-reply", "https://owner-reply.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold:   proto.Uint32(2),
			AutoReplyTo: proto.Bool(true),
		},
	})
	must(err, "protocol.New(owner-reply)")
	helper := newPeer("helper-reply", "https://helper-reply.example.com", 2)
	defer owner.proto.Close()
	defer helper.proto.Close()
	channelID := pairPeers(owner, helper, 7)

	_, err = owner.proto.Start(protocol.FlowKindDiscovery, protocol.DiscoveryParams{Target: protocol.TargetOne(channelID)})
	must(err, "owner.Start(Discovery)")
	outbound := owner.drain()
	assertTrue(len(outbound) == 1, "expected exactly one outbound Discovery request, got %d", len(outbound))
	assertTrue(outbound[0].uri == helper.uri, "the request must still route to the helper's stored endpoint, got %s", outbound[0].uri)

	sharedKey := loadChannelKey(owner, protocolSecretID, channelID)
	extracted, err := discovery.Request.Extract(outbound[0].message, sharedKey)
	must(err, "discovery.Request.Extract")
	var request derecpb.GetSecretIdsVersionsRequestMessage
	must(proto.Unmarshal(extracted.RequestProto, &request), "decode GetSecretIdsVersionsRequestMessage")
	replyTo := request.GetReplyToTransports()
	assertTrue(len(replyTo) > 0 && replyTo[0].GetUri() == owner.uri,
		"AutoReplyTo must stamp replyToTransports leading with %s, got %v", owner.uri, replyTo)
	fmt.Println("  AutoReplyTo stamps the outbound request with this device's endpoint  ✓")

	const phantomURI = "https://phantom-replica.example.com"
	crafted, err := discovery.Request.Produce(channelID, sharedKey, 0,
		[]discovery.Endpoint{{URI: phantomURI, Protocol: int32(derecpb.Protocol_HTTPS)}})
	must(err, "discovery.Request.Produce with replyTo")
	helper.drain()
	deliver(helper, crafted)
	answers := helper.drain()
	assertTrue(len(answers) == 1, "expected exactly one Discovery response, got %d", len(answers))
	assertTrue(answers[0].uri == phantomURI,
		"the responder must route to the request's replyTo, not the stored endpoint; got %s", answers[0].uri)
	fmt.Println("  the responder routes its reply to the inbound replyTo  ✓")

	// A device serves one address per protocol, so a replyTo listing more is
	// answered at the first entry of each protocol only.
	listed := make([]discovery.Endpoint, 1000)
	for i := range listed {
		listed[i] = discovery.Endpoint{URI: fmt.Sprintf("https://10.0.%d.%d/", i/256, i%256), Protocol: int32(derecpb.Protocol_HTTPS)}
	}
	craftedMany, err := discovery.Request.Produce(channelID, sharedKey, 0, listed)
	must(err, "discovery.Request.Produce with 1,000 replyTo endpoints")
	helper.transport.takeOffered()
	deliver(helper, craftedMany)
	answers = helper.drain()
	assertTrue(len(answers) == 1, "expected exactly one Discovery response, got %d", len(answers))
	assertTrue(answers[0].uri == listed[0].URI, "answered at the first entry %s, got %s", listed[0].URI, answers[0].uri)
	offered := helper.transport.takeOffered()
	assertTrue(len(offered) == 1 && offered[0] == 1,
		"the transport is offered one endpoint, not the whole list; offered %v", offered)
	fmt.Println("  a replyTo listing 1,000 HTTPS endpoints is answered at the first only  ✓")

	fmt.Println("Protocol replyTo test passed.")
}

// runRestoreKeepsOneEndpointPerProtocol: a restored vault's endpoints are
// taken as written, plaintext included, since the application chose the
// vault; only the first endpoint of each protocol is kept, as a device
// serves one per protocol. Mirrors
// run_restore_keeps_one_endpoint_per_protocol_flow in
// e2e-tests/rust/src/protocol.rs.
func runRestoreKeepsOneEndpointPerProtocol() {
	fmt.Println("=== Protocol restore keeps one endpoint per protocol test ===")

	plaintext := protocol.EndpointJSON{URI: "http://helper-restore.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}
	grpc := protocol.EndpointJSON{URI: "grpcs://helper-restore.example.com:443", Protocol: int32(derecpb.Protocol_GRPC)}
	listed := []protocol.EndpointJSON{plaintext, grpc}
	for i := range 100 {
		listed = append(listed, protocol.EndpointJSON{URI: fmt.Sprintf("https://10.0.0.%d/", i), Protocol: int32(derecpb.Protocol_HTTPS)})
	}
	vault := protocol.Secret{
		Helpers: []protocol.Helper{{
			ChannelID:         350,
			Transports:        listed,
			SharedKey:         bytes.Repeat([]byte{0x35}, 32),
			CommunicationInfo: map[string]string{},
			Weight:            1,
			KeyEpoch:          0,
		}},
	}

	device := newPeer("restored", "https://restored-endpoints.example.com", 2)
	defer device.proto.Close()
	events, err := device.proto.Restore(vault, 1, 1, nil)
	must(err, "Restore")
	assertTrue(!slices.ContainsFunc(events, func(ev protocol.Event) bool { return ev.Type == protocol.EventTypePeerNotRestored }),
		"the helper is restored, got %+v", events)
	record, ok, err := device.channelStore.Load(protocolSecretID, 350, 0)
	must(err, "channelStore.Load")
	assertTrue(ok && record.Helper != nil, "the helper channel is written, got ok=%v %+v", ok, record)
	got := record.Helper.Transports
	assertTrue(len(got) == 2 &&
		got[0].URI == plaintext.URI && got[0].Protocol == plaintext.Protocol &&
		got[1].URI == grpc.URI && got[1].Protocol == grpc.Protocol,
		"the first endpoint of each protocol, as written; got %+v", got)
	fmt.Println("  a vault listing 102 endpoints restores the first of each protocol  ✓")

	fmt.Println("Protocol restore keeps one endpoint per protocol test passed.")
}

// runAutoAccept: helpers whose AutoAccept policy opts into StoreShare store
// each share without ActionRequired, reporting AutoAccepted instead, and the
// owner sees both ShareConfirmed. Mirrors run_auto_accept_flow in
// e2e-tests/rust/src/protocol.rs.
func runAutoAccept() {
	fmt.Println("=== Protocol auto-accept test ===")

	autoAccepting := func(label, uri string) *peer {
		p, err := newPeerWithConfig(label, uri, protocol.Config{
			DeRecProtocolConfig: protocol.DeRecProtocolConfig{
				Threshold:  proto.Uint32(2),
				AutoAccept: &protocol.AutoAcceptPolicy{StoreShare: true},
			},
		})
		must(err, fmt.Sprintf("protocol.New(%s)", label))
		return p
	}
	owner := newPeerWithSecretID("owner", "https://owner-auto-accept.example.com", 99, 2)
	helperA := autoAccepting("helper-a", "https://helper-a-auto-accept.example.com")
	helperB := autoAccepting("helper-b", "https://helper-b-auto-accept.example.com")
	defer owner.proto.Close()
	defer helperA.proto.Close()
	defer helperB.proto.Close()
	channelA := pairPeers(owner, helperA, 1)
	channelB := pairPeers(owner, helperB, 2)

	description := "auto-accept smoke"
	_, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets:     []protocol.UserSecret{{ID: []byte{1, 2, 3}, Name: "auto-accept smoke secret", Data: []byte("auto-accepted-value")}},
		Description: &description,
	})
	must(err, "owner.Start(ProtectSecret)")
	autoAccepted, confirmed := 0, 0
	stored := map[uint64]bool{}
	for _, ev := range pumpMany([]*peer{owner, helperA, helperB}) {
		switch ev.Type {
		case protocol.EventTypeAutoAccepted:
			if ev.ActionKind == protocol.ActionKindStoreShare {
				autoAccepted++
			}
		case protocol.EventTypeActionRequired:
			assertTrue(ev.ActionKind != protocol.ActionKindStoreShare, "auto-accept must suppress ActionRequired(StoreShare), got %+v", ev)
		case protocol.EventTypeShareStored:
			stored[ev.ChannelID] = true
		case protocol.EventTypeShareConfirmed:
			confirmed++
		}
	}
	assertTrue(autoAccepted == 2, "expected AutoAccepted(StoreShare) on both helpers, got %d", autoAccepted)
	assertTrue(stored[channelA] && stored[channelB], "expected ShareStored on both helpers, got %v", stored)
	assertTrue(confirmed == 2, "expected ShareConfirmed from both helpers, got %d", confirmed)
	fmt.Println("  helpers auto-accept StoreShare: AutoAccepted + ShareStored, no ActionRequired; owner ShareConfirmed ×2  ✓")

	fmt.Println("Protocol auto-accept test passed.")
}

// runStartPairingRejectsAlreadyPaired: scanning a fresh contact on a channel
// that already finished pairing is refused with CodeChannelAlreadyPaired; the
// channel stays Paired with its SharedKey, no pairing secret or contact is
// stored, and nothing is sent. Mirrors
// run_start_pairing_rejects_already_paired_channel in
// e2e-tests/rust/src/protocol.rs.
func runStartPairingRejectsAlreadyPaired() {
	fmt.Println("=== Protocol start(Pairing) rejects already-Paired channel test ===")

	everyFlow := &protocol.AutoAcceptPolicy{
		Pairing: true, PrePair: true, StoreShare: true, VerifyShare: true,
		Discovery: true, GetShare: true, Unpair: true, UpdateChannelInfo: true,
	}
	autoAccepting := func(label, uri string) *peer {
		p, err := newPeerWithConfig(label, uri, protocol.Config{
			DeRecProtocolConfig: protocol.DeRecProtocolConfig{Threshold: proto.Uint32(2), AutoAccept: everyFlow},
		})
		must(err, fmt.Sprintf("protocol.New(%s)", label))
		return p
	}
	owner := autoAccepting("owner", "https://owner-already-paired.example.com")
	helper := autoAccepting("helper", "https://helper-already-paired.example.com")
	defer owner.proto.Close()
	defer helper.proto.Close()
	channelID := pairPeers(owner, helper, 1000)

	status := func() protocol.ChannelStatus {
		record, ok, err := helper.channelStore.Load(protocolSecretID, channelID, 0)
		must(err, "helper channelStore.Load")
		assertTrue(ok && record.Helper != nil, "the helper channel must exist")
		return record.Helper.Status
	}
	assertTrue(status() == protocol.ChannelStatusPaired, "the channel must be Paired after pairing")

	fresh, err := owner.proto.CreateContact(&channelID, protocol.ContactModeInlineKeys, nil)
	must(err, "owner.CreateContact (round 2)")
	_, err = helper.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{Kind: protocol.SenderKindHelper, Contact: fresh.ContactBytes})
	var pairErr *derec.Error
	assertTrue(errors.As(err, &pairErr) && pairErr.Code == derec.CodeChannelAlreadyPaired,
		"Start(Pairing) on an already-Paired channel must fail with CodeChannelAlreadyPaired, got %v", err)
	assertChannelID(pairErr, channelID, "the refused re-scan")

	assertTrue(status() == protocol.ChannelStatusPaired, "the channel must remain Paired after the refused start")
	assertTrue(hasSharedKey(helper, channelID), "the SharedKey must remain after the refused start")
	for _, kind := range []protocol.SecretKind{protocol.SecretKindPairingSecret, protocol.SecretKindPairingContact} {
		_, ok, err := helper.secretStore.Load(protocolSecretID, channelID, kind)
		must(err, "helper secretStore.Load")
		assertTrue(!ok, "secret kind %v must remain absent after the refused start", kind)
	}
	queued := helper.drain()
	assertTrue(len(queued) == 0, "a refused start must send nothing, got %d message(s)", len(queued))
	fmt.Println("  helper Start(Pairing) on an already-Paired channel → CodeChannelAlreadyPaired, no state change  ✓")

	fmt.Println("Protocol start(Pairing) rejects already-Paired channel test passed.")
}

// runScanOverOwnContactIsRefused: a device that created a contact and has
// not finished pairing it refuses to scan another contact naming the same
// channel, with CodeContactInUse: the scanned contact would replace its own,
// mode and timestamp included. The own contact is kept, no channel record is
// written and nothing is sent. Mirrors run_scan_over_own_contact_is_refused
// in e2e-tests/rust/src/protocol.rs.
func runScanOverOwnContactIsRefused() {
	fmt.Println("=== Protocol start(Pairing) refuses a contact on the own contact's channel ===")

	owner := newPeer("owner", "https://owner-own-contact.example.com", 2)
	other := newPeer("other", "https://other-own-contact.example.com", 2)
	defer owner.proto.Close()
	defer other.proto.Close()

	channelID := uint64(1100)
	nonce := uint64(7)
	own, err := owner.proto.CreateContact(&channelID, protocol.ContactModeNoKeys, &nonce)
	must(err, "owner.CreateContact(NoKeys)")
	colliding, err := other.proto.CreateContact(&channelID, protocol.ContactModeHashedKeys, nil)
	must(err, "other.CreateContact(HashedKeys)")

	_, err = owner.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{Kind: protocol.SenderKindOwner, Contact: colliding.ContactBytes})
	var pairErr *derec.Error
	assertTrue(errors.As(err, &pairErr) && pairErr.Code == derec.CodeContactInUse,
		"a scan on the own contact's channel must fail with CodeContactInUse, got %v", err)
	assertChannelID(pairErr, channelID, "the refused scan")

	stored, ok, err := owner.secretStore.Load(protocolSecretID, channelID, protocol.SecretKindPairingContact)
	must(err, "owner secretStore.Load")
	assertTrue(ok && bytes.Equal(stored.Bytes, own.ContactBytes), "the own contact must be left as it was")
	_, ok, err = owner.channelStore.Load(protocolSecretID, channelID, 0)
	must(err, "owner channelStore.Load")
	assertTrue(!ok, "the refused scan must write no channel record")
	queued := owner.drain()
	assertTrue(len(queued) == 0, "the refused scan must send nothing, got %d message(s)", len(queued))
	fmt.Println("  owner scans a contact on its own contact's channel → CodeContactInUse, own contact kept, nothing sent  ✓")

	fmt.Println("Protocol start(Pairing) refuses a contact on the own contact's channel test passed.")
}

// nameOnlyValidator keeps a peer's name entry alone, and refuses a name
// longer than maxValidatedName bytes.
type nameOnlyValidator struct{}

const maxValidatedName = 64

func (nameOnlyValidator) Validate(received protocol.ReceivedCommunicationInfo) (map[string]string, error) {
	name, ok := received.Entries["name"]
	if !ok {
		return map[string]string{}, nil
	}
	if len(name) > maxValidatedName {
		return nil, &protocol.CommunicationInfoRejected{Reason: "name is too long"}
	}
	return map[string]string{"name": name}, nil
}

// storedFreeForm is the free-form communication info p stores for the
// helper on channelID, without the reserved derec.* entries.
func storedFreeForm(p *peer, channelID uint64) map[string]string {
	record, ok, err := p.channelStore.Load(protocolSecretID, channelID, 0)
	must(err, fmt.Sprintf("[%s] channelStore.Load", p.label))
	assertTrue(ok && record.Helper != nil, "[%s] must keep the helper on channel %d", p.label, channelID)
	out := map[string]string{}
	for key, value := range record.Helper.CommunicationInfo {
		if !strings.HasPrefix(key, "derec.") {
			out[key] = value
		}
	}
	return out
}

// runCommunicationInfoValidator: an application's communication-info
// validator trims what a peer sends before it is stored, and refuses an
// update it does not accept, leaving the stored record as it was. Mirrors
// run_communication_info_validator in e2e-tests/rust/src/protocol.rs.
func runCommunicationInfoValidator() {
	fmt.Println("=== Protocol communication-info validator trims and refuses a peer's entries ===")

	owner := newPeer("owner", "https://owner-validator.example.com", 2)
	helper := newPeer("helper", "https://helper-validator.example.com", 2)
	defer owner.proto.Close()
	defer helper.proto.Close()
	must(owner.proto.SetCommunicationInfoValidator(nameOnlyValidator{}), "owner SetCommunicationInfoValidator")
	must(helper.proto.SetCommunicationInfo(map[string]string{
		"name": "Bob",
		"bio":  strings.Repeat("x", 4096),
	}), "helper SetCommunicationInfo")

	channelID := pairPeers(owner, helper, 1110)
	stored := storedFreeForm(owner, channelID)
	assertTrue(maps.Equal(stored, map[string]string{"name": "Bob"}),
		"the owner must store the helper's entries as its validator left them, got %v", stored)
	fmt.Println("  helper pairs with a 4 kB bio → owner stores its name alone  ✓")

	_, err := helper.proto.Start(protocol.FlowKindUpdateChannelInfo, protocol.UpdateChannelInfoParams{
		Target:            protocol.TargetOne(channelID),
		CommunicationInfo: map[string]string{"name": strings.Repeat("x", 100*1024)},
	})
	must(err, "helper.Start(UpdateChannelInfo)")
	for _, entry := range helper.drain() {
		events := deliver(owner, entry.message)
		refused := false
		for _, ev := range events {
			if ev.Type == protocol.EventTypeRequestFailed &&
				ev.ActionKind == protocol.ActionKindUpdateChannelInfo &&
				ev.Responded &&
				ev.Status == derecpb.StatusEnum_REJECTED &&
				ev.ErrorCode == "communication_info_rejected" {
				refused = true
			}
		}
		assertTrue(refused, "the owner must refuse the update and have answered it, got %+v", events)
	}
	var answers []protocol.Event
	for _, entry := range owner.drain() {
		answers = append(answers, deliver(helper, entry.message)...)
	}
	learned := false
	for _, ev := range answers {
		if ev.Type == protocol.EventTypeChannelInfoUpdateRejected &&
			ev.Status == derecpb.StatusEnum_REJECTED &&
			ev.Memo == "name is too long" {
			learned = true
		}
	}
	assertTrue(learned, "the helper must learn the update was rejected, and why, got %+v", answers)
	stored = storedFreeForm(owner, channelID)
	assertTrue(maps.Equal(stored, map[string]string{"name": "Bob"}),
		"a refused update must leave the stored record as it was, got %v", stored)
	fmt.Println("  helper updates to a 100 kB name → owner refuses (REJECTED, reason sent), record unchanged  ✓")

	fmt.Println("Protocol communication-info validator test passed.")
}

// runReplicaIDWiring: two replica-configured peers pair in replica mode, both
// report ReplicaPaired naming the other, neither records its own row before
// confirming, and afterwards both hold the same absolute roster. A replica
// pairing is refused with CodeReplicaIDNotConfigured by an initiator, and by
// a responder, built without a replica id. Mirrors run_replica_id_wiring_flow
// in e2e-tests/rust/src/protocol.rs.
func runReplicaIDWiring() {
	fmt.Println("=== Protocol replica_id wiring test ===")

	ownerID, helperID := uint64(0x1111222233334444), uint64(0xAAAABBBBCCCCDDDD)
	owner := newPeerWithReplicaID("owner", "https://owner-wiring.example.com", 2, &ownerID)
	helper := newPeerWithReplicaID("helper", "https://helper-wiring.example.com", 2, &helperID)
	defer owner.proto.Close()
	defer helper.proto.Close()

	startReplicaScan(helper, owner, 1, protocol.SenderKindReplicaDestination)
	helperToOwner := pump(helper, owner)
	all := append(helperToOwner, pump(owner, helper)...)
	assertTrue(slices.ContainsFunc(helperToOwner, func(ev protocol.Event) bool { return ev.Type == protocol.EventTypePairingCompleted }),
		"expected PairingCompleted for the replica pairing")
	channelID := pairedChannelID(all, 1)
	replicaPaired := func(peerID uint64) bool {
		return slices.ContainsFunc(all, func(ev protocol.Event) bool {
			return ev.Type == protocol.EventTypeReplicaPaired && ev.ChannelID == channelID && ev.PeerReplicaID == peerID
		})
	}
	assertTrue(replicaPaired(helperID), "the owner-side ReplicaPaired must carry the helper's id")
	assertTrue(replicaPaired(ownerID), "the helper-side ReplicaPaired must carry the owner's id")

	for _, side := range []struct {
		p     *peer
		ownID uint64
	}{{owner, ownerID}, {helper, helperID}} {
		roster, err := side.p.channelStore.ListReplicas(protocolSecretID, protocol.ReplicaFilter{})
		must(err, side.p.label+" ListReplicas")
		for _, m := range roster {
			assertTrue(m.ReplicaID != side.ownID, "%s holds no own row before confirming, got %+v", side.p.label, roster)
		}
	}
	crossConfirmFingerprint(owner, helper, channelID)
	pumpMany([]*peer{owner, helper})

	for _, p := range []*peer{owner, helper} {
		roster, err := p.channelStore.ListReplicas(protocolSecretID, protocol.ReplicaFilter{})
		must(err, p.label+" ListReplicas")
		member := func(id uint64) protocol.ReplicaMember {
			idx := slices.IndexFunc(roster, func(m protocol.ReplicaMember) bool { return m.ReplicaID == id })
			assertTrue(idx >= 0, "%s's roster must contain a row for replica %#x, got %+v", p.label, id, roster)
			return roster[idx]
		}
		assertTrue(member(ownerID).Role == protocol.ReplicaRoleSource && member(helperID).Role == protocol.ReplicaRoleDestination,
			"%s: the owner must be the Source and the helper the Destination", p.label)
		assertTrue(member(ownerID).ChannelID == channelID && member(helperID).ChannelID == channelID,
			"%s must record every member against the group channel %d", p.label, channelID)
		for _, id := range []uint64{ownerID, helperID} {
			_, reserved := member(id).CommunicationInfo["derec.replica_id"]
			assertTrue(!reserved, "%s: communication_info must not contain the reserved key", p.label)
		}
	}
	fmt.Println("  happy path: both sides hold the same absolute roster  ✓")

	owner2 := newPeerWithReplicaID("owner", "https://owner-wiring-2.example.com", 2, &ownerID)
	unconfigured := newPeer("helper", "https://helper-wiring-2.example.com", 2)
	defer owner2.proto.Close()
	defer unconfigured.proto.Close()
	transient := uint64(2)
	contact, err := owner2.proto.CreateContact(&transient, protocol.ContactModeInlineKeys, nil)
	must(err, "owner.CreateContact")
	_, err = unconfigured.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:    protocol.SenderKindReplicaDestination,
		Contact: contact.ContactBytes,
	})
	var initiatorErr *derec.Error
	assertTrue(errors.As(err, &initiatorErr) && initiatorErr.Code == derec.CodeReplicaIDNotConfigured,
		"an initiator without a replica id must refuse a replica pairing with CodeReplicaIDNotConfigured, got %v", err)
	assertTrue(len(unconfigured.drain()) == 0, "no outbound traffic may be generated")
	fmt.Println("  initiator without replica_id → CodeReplicaIDNotConfigured, nothing sent  ✓")

	unconfiguredOwner := newPeer("owner", "https://owner-wiring-3.example.com", 2)
	helper3 := newPeerWithReplicaID("helper", "https://helper-wiring-3.example.com", 2, &helperID)
	defer unconfiguredOwner.proto.Close()
	defer helper3.proto.Close()
	startReplicaScan(helper3, unconfiguredOwner, 3, protocol.SenderKindReplicaDestination)
	request := helper3.drain()
	assertTrue(len(request) == 1, "the helper must send exactly one PairRequest, got %d", len(request))
	_, err = unconfiguredOwner.proto.Process(request[0].message)
	var responderErr *derec.Error
	assertTrue(errors.As(err, &responderErr) && responderErr.Code == derec.CodeReplicaIDNotConfigured,
		"a responder without a replica id must refuse a replica PairRequest with CodeReplicaIDNotConfigured, got %v", err)
	fmt.Println("  responder without replica_id → CodeReplicaIDNotConfigured  ✓")

	fmt.Println("Protocol replica_id wiring test passed.")
}

// runProtectSecretWithReplicaTargets: a ProtectSecret over two helpers and a
// paired Destination reports ProtectSecretStarted per helper channel only and
// sends three requests. The Destination installs the full secret, the helper
// share map and the roster, and acknowledges; the owner reports
// ReplicaSecretAcked. Mirrors run_protect_secret_with_replica_targets_flow in
// e2e-tests/rust/src/protocol.rs, except the decryption of the requests'
// share_algorithm, which needs the Rust message internals.
func runProtectSecretWithReplicaTargets() {
	fmt.Println("=== Protocol ProtectSecret(replica targets) test ===")

	ownerID, replicaID := uint64(0xAAAAAAAAAAAAAAAA), uint64(0xBBBBBBBBBBBBBBBB)
	owner := newReplicaPeer("owner", "https://owner-replica-targets.example.com", 0xC0FFEE, ownerID, 2)
	helperA := newPeer("helper-a", "https://helper-a-replica-targets.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-replica-targets.example.com", 2)
	replica := newPeerWithReplicaID("replica", "https://replica-replica-targets.example.com", 2, &replicaID)
	for _, p := range []*peer{owner, helperA, helperB, replica} {
		defer p.proto.Close()
	}

	channelA := pairPeers(owner, helperA, 1)
	channelB := pairPeers(owner, helperB, 2)
	replicaChannel := pairReplicaHandshake(owner, replica, 3)

	record, ok, err := owner.channelStore.Load(0xC0FFEE, replicaChannel, replicaID)
	must(err, "owner channelStore.Load(replica)")
	assertTrue(ok && record.Replica != nil && record.Replica.Role == protocol.ReplicaRoleDestination,
		"the owner must hold a Destination member row for the replica, got ok=%v %+v", ok, record)

	confirmFingerprints(owner, replica, replicaChannel)
	autoPublish := owner.drain()
	assertTrue(len(autoPublish) == 0, "confirming a replica destination publishes nothing; the application publishes, got %d messages", len(autoPublish))

	secretData := []byte("secret-payload-for-replica-and-helper")
	description := "replica + helper distribution"
	events, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets:     []protocol.UserSecret{{ID: []byte{0x01}, Name: "shared-secret", Data: secretData}},
		Description: &description,
	})
	must(err, "owner.Start(ProtectSecret) with a replica target")
	started := map[uint64]uint32{}
	for _, ev := range events {
		assertTrue(ev.Type != protocol.EventTypeProtectSecretFailed, "ProtectSecret emitted ProtectSecretFailed: %+v", ev)
		if ev.Type == protocol.EventTypeProtectSecretStarted && ev.Version != nil {
			started[ev.ChannelID] = *ev.Version
		}
	}
	assertTrue(len(started) == 2 && started[channelA] != 0 && started[channelA] == started[channelB],
		"ProtectSecretStarted must name each helper channel once, at one version; got %v", started)
	_, onGroup := started[replicaChannel]
	assertTrue(!onGroup, "the group channel must not appear in the helper-keyed started events")

	outbound := owner.drain()
	assertTrue(len(outbound) == 3, "expected three outbound requests (two helpers + one replica), got %d", len(outbound))
	idx := slices.IndexFunc(outbound, func(e outboxEntry) bool { return e.uri == replica.uri })
	assertTrue(idx >= 0 && slices.ContainsFunc(outbound, func(e outboxEntry) bool { return e.uri == helperA.uri }),
		"one request must route to helper-a and one to the replica")
	fmt.Println("  ProtectSecretStarted per helper channel only; three requests sent  ✓")

	replicaEvents, err := replica.proto.Process(outbound[idx].message)
	must(err, "replica.Process(StoreShareRequest)")
	installed, isInstall := replicaArrival(replicaEvents, replicaChannel)
	assertTrue(installed != nil && isInstall, "the first sync must be ReplicaSecretInstalled, got %+v", replicaEvents)
	assertTrue(installed.FromReplicaID == ownerID, "FromReplicaID must be the owner's id, got %#x", installed.FromReplicaID)
	assertTrue(installed.AuthorReplicaID != nil && *installed.AuthorReplicaID == ownerID, "the publisher is recorded as the author")
	assertTrue(installed.SecretID == 0xC0FFEE, "SecretID must be the owner's secret, got %#x", installed.SecretID)
	secret := installed.Secret
	assertTrue(len(secret.Secrets) == 1 && bytes.Equal(secret.Secrets[0].Data, secretData),
		"the secret must carry the one user secret, got %+v", secret.Secrets)
	shareChannels := map[uint64]bool{}
	for _, s := range installed.Shares {
		assertTrue(len(s.CommittedShare) != 0, "ChannelShare.CommittedShare must be non-empty")
		shareChannels[s.ChannelID] = true
	}
	assertTrue(len(installed.Shares) == 2 && shareChannels[channelA] && shareChannels[channelB],
		"the share map must be keyed by the two helper channels, got %+v", installed.Shares)
	helperChannels := map[uint64]bool{}
	for _, h := range secret.Helpers {
		assertTrue(len(h.SharedKey) == 32, "Helper.SharedKey must be a 32-byte key, got %d", len(h.SharedKey))
		helperChannels[h.ChannelID] = true
	}
	assertTrue(len(secret.Helpers) == 2 && helperChannels[channelA] && helperChannels[channelB],
		"secret.Helpers must name both helper channels, got %+v", secret.Helpers)
	assertTrue(secret.Replicas != nil && secret.Replicas.ChannelID == replicaChannel && len(secret.Replicas.Members) == 2,
		"the roster must carry the group channel and both members, got %+v", secret.Replicas)
	for _, m := range secret.Replicas.Members {
		switch m.ReplicaID {
		case ownerID:
			assertTrue(m.Role == protocol.ReplicaRoleSource, "the writer's own entry carries role Source")
		case replicaID:
			assertTrue(m.Role == protocol.ReplicaRoleDestination, "the replica's entry carries role Destination")
			assertTrue(len(m.Transports) > 0 && m.Transports[0].URI == replica.uri,
				"the Destination's entry must lead with its URI, got %+v", m.Transports)
		default:
			fail("unexpected roster member %#x", m.ReplicaID)
		}
	}
	fmt.Printf("  replica installed: from=%x, secret_id=%x, %d secret / %d helpers / %d replicas, %d helper shares  ✓\n",
		installed.FromReplicaID, installed.SecretID, len(secret.Secrets), len(secret.Helpers), len(secret.Replicas.Members), len(installed.Shares))

	ack := replica.drain()
	assertTrue(len(ack) == 1, "the replica must acknowledge with exactly one response, got %d", len(ack))
	ownerEvents, err := owner.proto.Process(ack[0].message)
	must(err, "owner.Process(replica acknowledgement)")
	idx = slices.IndexFunc(ownerEvents, func(ev protocol.Event) bool {
		return ev.Type == protocol.EventTypeReplicaSecretAcked && ev.ChannelID == replicaChannel
	})
	assertTrue(idx >= 0, "the owner must report ReplicaSecretAcked, got %+v", ownerEvents)
	acked := ownerEvents[idx]
	assertTrue(acked.FromReplicaID == replicaID && acked.Status == derecpb.StatusEnum_OK,
		"ReplicaSecretAcked must come from the replica with status OK, got %+v", acked)
	fmt.Printf("  owner received ReplicaSecretAcked: from=%x, status=%s  ✓\n", acked.FromReplicaID, acked.Status)

	fmt.Println("Protocol ProtectSecret(replica targets) test passed.")
}

// runReplicaSyncVersionProgression walks the version progression of a group
// that gains replicas, user secrets and helpers one at a time: every change
// bumps the version, every confirmed Destination is hydrated with it, and the
// helpers receive shares only once the threshold is met. Mirrors
// run_replica_sync_version_progression_flow in
// e2e-tests/rust/src/protocol.rs.
func runReplicaSyncVersionProgression() {
	fmt.Println("=== Protocol replica sync — version progression v0→v8 ===")

	const sid uint64 = 0xABBA
	const threshold = 3
	owner := newReplicaPeer("owner", "https://owner-progression.example.com", sid, 0x0001, threshold)
	replicaA := newReplicaPeer("replica-a", "https://replica-a-progression.example.com", sid, 0x000A, threshold)
	replicaB := newReplicaPeer("replica-b", "https://replica-b-progression.example.com", sid, 0x000B, threshold)
	replicaC := newReplicaPeer("replica-c", "https://replica-c-progression.example.com", sid, 0x000C, threshold)
	helper1 := newPeerWithSecretID("helper-1", "https://helper-1-progression.example.com", sid, threshold)
	helper2 := newPeerWithSecretID("helper-2", "https://helper-2-progression.example.com", sid, threshold)
	helper3 := newPeerWithSecretID("helper-3", "https://helper-3-progression.example.com", sid, threshold)
	replicas := []*peer{owner, replicaA, replicaB, replicaC}
	everyone := append(slices.Clone(replicas), helper1, helper2, helper3)
	for _, p := range everyone {
		defer p.proto.Close()
	}

	_, ok, err := owner.userSecrets.LoadLatest(sid)
	must(err, "owner userSecrets.LoadLatest")
	assertTrue(!ok, "step 0: a brand-new instance has no published snapshot")
	fmt.Println("  step 0: user_secret_store latest = None  ✓")

	arrival := func(events []protocol.Event, channel uint64, step string) (*protocol.Event, bool) {
		ev, installed := replicaArrival(events, channel)
		assertTrue(ev != nil, "%s: no replica arrival on channel %d, got %+v", step, channel, events)
		return ev, installed
	}
	shape := func(ev *protocol.Event, step string, version uint32, helpers, secrets, members, shares int) {
		assertTrue(*ev.Version == version && len(ev.Secret.Helpers) == helpers && len(ev.Secret.Secrets) == secrets &&
			rosterSize(ev.Secret) == members && len(ev.Shares) == shares,
			"%s: want v=%d h=%d s=%d r=%d shares=%d, got v=%d h=%d s=%d r=%d shares=%d", step,
			version, helpers, secrets, members, shares,
			*ev.Version, len(ev.Secret.Helpers), len(ev.Secret.Secrets), rosterSize(ev.Secret), len(ev.Shares))
	}
	storedAt := func(events []protocol.Event, channel uint64, version uint32) bool {
		return slices.ContainsFunc(events, func(ev protocol.Event) bool {
			return ev.Type == protocol.EventTypeShareStored && ev.ChannelID == channel && ev.Version != nil && *ev.Version == version
		})
	}
	anyStored := func(events []protocol.Event) bool {
		return slices.ContainsFunc(events, func(ev protocol.Event) bool { return ev.Type == protocol.EventTypeShareStored })
	}

	cidA := pairReplicaHandshake(owner, replicaA, 1)
	crossConfirmFingerprint(owner, replicaA, cidA)
	events := pumpMany(replicas)
	received, installed := arrival(events, cidA, "step 1")
	assertTrue(installed, "step 1: A had no snapshot, so its first sync installs the secret")
	shape(received, "step 1", 1, 0, 0, 2, 0)
	snapshot, ok, err := owner.userSecrets.LoadLatest(sid)
	must(err, "owner userSecrets.LoadLatest")
	assertTrue(ok && snapshot.Version == 1, "step 1: the owner's snapshot must be v=1")
	fmt.Println("  step 1: pair replica A → v=1, secret(h=0,s=0,r=2,shares=0)  ✓")

	s1 := protocol.UserSecret{ID: []byte{0x01}, Name: "secret-one", Data: []byte("first-user-secret")}
	d2 := "v=2 explicit publish"
	_, err = owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{Secrets: []protocol.UserSecret{s1}, Description: &d2})
	must(err, "ProtectSecret([s1])")
	received, _ = arrival(pumpMany(replicas), cidA, "step 2")
	shape(received, "step 2", 2, 0, 1, 2, 0)
	assertTrue(bytes.Equal(received.Secret.Secrets[0].Data, s1.Data), "step 2: A must receive s1")
	fmt.Println("  step 2: ProtectSecret([s1]) → v=2, secret(h=0,s=1,r=2,shares=0)  ✓")

	cidB := pairReplicaHandshake(owner, replicaB, 3)
	crossConfirmFingerprint(owner, replicaB, cidB)
	events = pumpMany(replicas)
	receivedA, installedA := arrival(events, cidA, "step 3 (A)")
	receivedB, installedB := arrival(events, cidB, "step 3 (B)")
	assertTrue(!installedA, "step 3: A already held the secret, so this is an update")
	assertTrue(installedB, "step 3: B is new to the secret, so this is an install")
	for _, r := range []*protocol.Event{receivedA, receivedB} {
		shape(r, "step 3", 3, 0, 1, 3, 0)
		assertTrue(bytes.Equal(r.Secret.Secrets[0].Data, s1.Data), "step 3: s1 must reach both")
	}
	fmt.Println("  step 3: pair replica B → v=3, secret(h=0,s=1,r=3,shares=0) on A+B  ✓")

	helperStartPair(owner, helper1, 11)
	events = pumpMany(everyone)
	cidH1 := pairedChannelID(events, 11)
	assertTrue(!slices.ContainsFunc(events, func(ev protocol.Event) bool {
		return ev.Type == protocol.EventTypeShareStored && ev.ChannelID == cidH1
	}), "step 4: helper-1 must not store a share (1 < threshold 3)")
	assertHydrated(replicaA, "A", 4, 1, 1, 3)
	assertHydrated(replicaB, "B", 4, 1, 1, 3)
	fmt.Println("  step 4: pair helper #1 → v=4, secret(h=1,s=1,r=3,shares=0)  ✓")

	helperStartPair(owner, helper2, 12)
	events = pumpMany(everyone)
	cidH2 := pairedChannelID(events, 12)
	assertTrue(!anyStored(events), "step 5: still below threshold, no helper stores a share")
	assertHydrated(replicaA, "A", 5, 2, 1, 3)
	assertHydrated(replicaB, "B", 5, 2, 1, 3)
	fmt.Println("  step 5: pair helper #2 → v=5, secret(h=2,s=1,r=3,shares=0)  ✓")

	s2 := protocol.UserSecret{ID: []byte{0x02}, Name: "secret-two", Data: []byte("second-user-secret")}
	d6 := "v=6 explicit publish"
	_, err = owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{Secrets: []protocol.UserSecret{s1, s2}, Description: &d6})
	must(err, "ProtectSecret([s1, s2])")
	assertTrue(!anyStored(pumpMany(everyone)), "step 6: still below threshold, no helper stores a share")
	assertHydrated(replicaA, "A", 6, 2, 2, 3)
	assertHydrated(replicaB, "B", 6, 2, 2, 3)
	snapshotA, ok, err := replicaA.userSecrets.LoadLatest(sid)
	must(err, "replica-a userSecrets.LoadLatest")
	assertTrue(ok, "A holds a snapshot")
	for _, s := range []protocol.UserSecret{s1, s2} {
		assertTrue(slices.ContainsFunc(snapshotA.Secrets, func(us protocol.UserSecret) bool { return bytes.Equal(us.Data, s.Data) }),
			"step 6: A's snapshot must carry %q", s.Name)
	}
	fmt.Println("  step 6: ProtectSecret([s1, s2]) → v=6, secret(h=2,s=2,r=3,shares=0)  ✓")

	helperStartPair(owner, helper3, 13)
	events = pumpMany(everyone)
	cidH3 := pairedChannelID(events, 13)
	helperChannels := []uint64{cidH1, cidH2, cidH3}
	for i, c := range helperChannels {
		assertTrue(storedAt(events, c, 7), "step 7: helper-%d must emit ShareStored at v=7", i+1)
	}
	assertHydrated(replicaA, "A", 7, 3, 2, 3)
	assertHydrated(replicaB, "B", 7, 3, 2, 3)
	fmt.Println("  step 7: pair helper #3 → v=7, secret(h=3,s=2,r=3,shares=3); all 3 helpers ShareStored  ✓")

	cidC := pairReplicaHandshake(owner, replicaC, 8)
	crossConfirmFingerprint(owner, replicaC, cidC)
	events = pumpMany(everyone)
	for i, c := range helperChannels {
		assertTrue(storedAt(events, c, 8), "step 8: helper-%d must emit ShareStored at v=8 (fresh VSS round)", i+1)
	}
	receivedC, _ := arrival(events, cidC, "step 8")
	shape(receivedC, "step 8", 8, 3, 2, 4, 3)
	assertHydrated(replicaA, "A", 8, 3, 2, 4)
	assertHydrated(replicaB, "B", 8, 3, 2, 4)
	assertHydrated(replicaC, "C", 8, 3, 2, 4)

	groupChannels := map[uint64]bool{}
	for _, p := range replicas {
		roster, err := p.channelStore.ListReplicas(sid, protocol.ReplicaFilter{})
		must(err, p.label+" ListReplicas")
		ids := map[uint64]bool{}
		for _, m := range roster {
			ids[m.ChannelID] = true
			groupChannels[m.ChannelID] = true
		}
		assertTrue(len(ids) == 1, "%s must place every member on one channel, got %v", p.label, ids)
	}
	assertTrue(len(groupChannels) == 1, "all devices must agree on the group channel, got %v", groupChannels)
	fmt.Println("  step 8: pair replica C → v=8, secret(h=3,s=2,r=4,shares=3) on A+B+C; all helpers refreshed  ✓")

	fmt.Println("Protocol replica sync version progression test passed.")
}

// runReplicaGroupKeyHandover: the first replica pairing fixes the group key;
// a second Destination is moved onto the group channel and key, every member
// is recorded on the group channel, and a follow-up round is decrypted by the
// newcomer. Source drops the ephemeral pairing channel once Dest2 answers on
// the group channel; Dest2 keeps it, recorded on Source's row, until Source
// reaches it on the group channel.
// Mirrors run_replica_group_key_handover_flow in
// e2e-tests/rust/src/protocol.rs.
func runReplicaGroupKeyHandover() {
	fmt.Println("=== Protocol replica group-key handover test ===")

	const sid uint64 = 0xBEEF
	const sourceID uint64 = 0xC0DEC0DEC0DEC0DE
	source := newReplicaPeer("source", "https://source-handover.example.com", sid, sourceID, 2)
	dest1 := newReplicaPeer("dest1", "https://dest1-handover.example.com", sid, 0xD1D1D1D1D1D1D1D1, 2)
	dest2 := newReplicaPeer("dest2", "https://dest2-handover.example.com", sid, 0xD2D2D2D2D2D2D2D2, 2)
	all := []*peer{source, dest1, dest2}
	for _, p := range all {
		defer p.proto.Close()
	}

	groupChannel := pairReplicaHandshake(source, dest1, 1)
	crossConfirmFingerprint(source, dest1, groupChannel)
	pumpMany(all)
	kGroup := loadChannelKey(source, sid, groupChannel)
	assertTrue(bytes.Equal(kGroup, loadChannelKey(dest1, sid, groupChannel)),
		"after pair 1: Source and Dest1 must hold the same channel key")
	fmt.Println("  step 1: pair Source↔Dest1 — K_group emerged, both sides agree  ✓")

	ephemeral := pairReplicaHandshake(source, dest2, 2)
	kEphemeral := loadChannelKey(source, sid, ephemeral)
	assertTrue(bytes.Equal(kEphemeral, loadChannelKey(dest2, sid, ephemeral)),
		"before the handover: Source and Dest2 must share the ephemeral key")
	assertTrue(!bytes.Equal(kEphemeral, kGroup), "before the handover: Dest2's ephemeral key must not be K_group")

	crossConfirmFingerprint(source, dest2, ephemeral)
	pumpMany(all)
	kSource := loadChannelKey(source, sid, groupChannel)
	assertTrue(bytes.Equal(loadChannelKey(dest1, sid, groupChannel), kSource), "Dest1 must hold K_group")
	assertTrue(bytes.Equal(loadChannelKey(dest2, sid, groupChannel), kSource), "Dest2 must have adopted K_group on the group channel")
	assertTrue(bytes.Equal(kSource, kGroup), "K_group is fixed at the first replica pairing and never re-derived")
	assertTrue(channelKey(source, sid, ephemeral) == nil,
		"Source must drop the ephemeral pairing channel's key once Dest2 answers on the group channel")
	assertTrue(channelKey(dest2, sid, ephemeral) != nil,
		"Dest2 must keep the ephemeral key until Source reaches it on the group channel")
	handover := memberHandoverChannel(dest2, sid, sourceID)
	assertTrue(handover != nil && *handover == ephemeral,
		"Dest2 records the ephemeral channel %d on Source's row, got %v", ephemeral, handover)
	for _, p := range all {
		roster, err := p.channelStore.ListReplicas(sid, protocol.ReplicaFilter{})
		must(err, p.label+" ListReplicas")
		assertTrue(len(roster) == 3, "%s's roster must hold all three members, got %d", p.label, len(roster))
		for _, m := range roster {
			assertTrue(m.ChannelID == groupChannel, "%s must place every member on the group channel, got %+v", p.label, m)
		}
	}
	fmt.Println("  step 2: pair Source↔Dest2 — group converged on one channel and K_group  ✓")

	description := "post-handover round"
	_, err := source.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets:     []protocol.UserSecret{{ID: []byte{0x42}, Name: "post-handover", Data: []byte("k_group payload")}},
		Description: &description,
	})
	must(err, "source.Start(ProtectSecret)")
	post := pumpMany(all)
	assertTrue(slices.ContainsFunc(post, func(ev protocol.Event) bool {
		return ev.Type == protocol.EventTypeReplicaSecretReceived && ev.ChannelID == groupChannel
	}), "the post-handover round must arrive on the group channel")
	snapshot, ok, err := dest2.userSecrets.LoadLatest(sid)
	must(err, "dest2 userSecrets.LoadLatest")
	assertTrue(ok && slices.ContainsFunc(snapshot.Secrets, func(us protocol.UserSecret) bool { return string(us.Data) == "k_group payload" }),
		"Dest2 must decrypt the post-handover payload with K_group")
	assertTrue(channelKey(dest2, sid, ephemeral) == nil,
		"Dest2 must drop the ephemeral key once Source reaches it on the group channel")
	assertTrue(memberHandoverChannel(dest2, sid, sourceID) == nil,
		"Dest2 must clear the handover channel once Source reaches it on the group channel")
	assertTrue(bytes.Equal(loadChannelKey(source, sid, groupChannel), kGroup), "K_group must remain stable across follow-up rounds")
	fmt.Println("  step 3: follow-up ProtectSecret round encrypted with K_group; Dest2 decrypted cleanly  ✓")

	fmt.Println("Protocol replica group-key handover test passed.")
}

// runReplicaPublishBeforeHandoverAck: the joiner's handover acknowledgement
// is lost, so the source keeps the joiner on the ephemeral pairing channel
// and re-sends its next publish there. The joiner still reads it, its answer
// on the group channel completes the move on the source, its own publish
// reaches every member on the group channel, and the source's next publish
// on the group channel lets it drop the ephemeral key. Mirrors
// run_replica_publish_before_handover_ack_flow in
// e2e-tests/rust/src/protocol.rs.
func runReplicaPublishBeforeHandoverAck() {
	fmt.Println("=== Protocol replica publish before handover ack test ===")

	const sid uint64 = 0xBEEF
	const sourceID, dest2ID uint64 = 0xC0DEC0DEC0DEC0DE, 0xD2D2D2D2D2D2D2D2
	source := newReplicaPeer("source", "https://source-lost-ack.example.com", sid, sourceID, 2)
	dest1 := newReplicaPeer("dest1", "https://dest1-lost-ack.example.com", sid, 0xD1D1D1D1D1D1D1D1, 2)
	dest2 := newReplicaPeer("dest2", "https://dest2-lost-ack.example.com", sid, dest2ID, 2)
	all := []*peer{source, dest1, dest2}
	for _, p := range all {
		defer p.proto.Close()
	}

	groupChannel := pairReplicaHandshake(source, dest1, 1)
	crossConfirmFingerprint(source, dest1, groupChannel)
	pumpMany(all)

	ephemeral := pairReplicaHandshake(source, dest2, 2)
	crossConfirmFingerprint(source, dest2, ephemeral)
	for _, entry := range source.drain() {
		switch entry.uri {
		case dest1.uri:
			deliver(dest1, entry.message)
		case dest2.uri:
			deliver(dest2, entry.message)
		}
	}
	lost := dest2.drain()
	assertTrue(len(lost) > 0, "Dest2 must have acknowledged the handover before it is dropped")
	pumpMany(all)
	assertTrue(memberChannel(source, sid, dest2ID) == ephemeral,
		"Source keeps Dest2 on the ephemeral channel until Dest2 answers on the group channel")
	assertTrue(channelKey(source, sid, ephemeral) != nil, "Source keeps the ephemeral key while Dest2 is on it")
	handover := memberHandoverChannel(dest2, sid, sourceID)
	assertTrue(handover != nil && *handover == ephemeral,
		"Dest2 keeps Source's handover channel %d while Source may still send there, got %v", ephemeral, handover)
	assertTrue(channelKey(dest2, sid, ephemeral) != nil, "Dest2 keeps the ephemeral key while Source may still send there")
	fmt.Println("  step 1: handover delivered, Dest2's acknowledgement lost  ✓")

	// Source never saw the acknowledgement, so its next publish goes on the
	// ephemeral channel again. Dest2 still reads it there, and its answer on
	// the group channel completes the move on Source.
	publish(source, "resent on the ephemeral channel")
	pumpMany(all)
	assertHolds(dest2, sid, "resent on the ephemeral channel")
	assertTrue(memberChannel(source, sid, dest2ID) == groupChannel, "Source must move Dest2 onto the group channel")
	assertTrue(channelKey(source, sid, ephemeral) == nil,
		"Source drops the ephemeral key once Dest2 answers on the group channel")
	assertTrue(channelKey(dest2, sid, ephemeral) != nil,
		"Dest2 has not heard from Source on the group channel yet")
	fmt.Println("  step 2: the resent copy is read on the ephemeral channel; Source moves Dest2  ✓")

	// Dest2 publishes before Source reaches it on the group channel. It
	// sends to every member on the group channel, so Source, which no longer
	// holds the ephemeral key, still reads it.
	publish(dest2, "published by the joiner")
	pumpMany(all)
	assertHolds(source, sid, "published by the joiner")
	assertHolds(dest1, sid, "published by the joiner")
	fmt.Println("  step 3: Dest2's own publish reaches Source on the group channel  ✓")

	publish(source, "on the group channel")
	pumpMany(all)
	assertHolds(dest2, sid, "on the group channel")
	assertTrue(channelKey(dest2, sid, ephemeral) == nil,
		"Dest2 drops the ephemeral key once Source reaches it on the group channel")
	assertTrue(memberHandoverChannel(dest2, sid, sourceID) == nil,
		"Dest2 must clear the handover channel once Source reaches it on the group channel")
	fmt.Println("  step 4: Source reaches Dest2 on the group channel; Dest2 drops the ephemeral key  ✓")

	fmt.Println("Protocol replica publish before handover ack test passed.")
}

// runReplicaLateJoiner: a device joining an existing group whose pairing the
// source confirmed, and whose application published, before the joiner
// confirmed. The joiner ignores that copy, then confirms and asks: the answer
// arrives on the pairing channel and carries the group key, and the next two
// publishes complete the handover on both sides. Mirrors
// run_replica_late_joiner_flow in e2e-tests/rust/src/protocol.rs.
func runReplicaLateJoiner() {
	fmt.Println("=== Protocol replica late joiner test ===")

	const sid uint64 = 0x1A7E
	const sourceID, joinerID uint64 = 0x5050505050505050, 0x1010101010101010
	source := newReplicaPeer("source", "https://source-late-joiner.example.com", sid, sourceID, 2)
	dest1 := newReplicaPeer("dest1", "https://dest1-late-joiner.example.com", sid, 0xD1D1D1D1D1D1D1D1, 2)
	joiner := newReplicaPeer("joiner", "https://joiner-late-joiner.example.com", sid, joinerID, 2)
	all := []*peer{source, dest1, joiner}
	for _, p := range all {
		defer p.proto.Close()
	}

	groupChannel := pairReplicaHandshake(source, dest1, 1)
	crossConfirmFingerprint(source, dest1, groupChannel)
	pumpMany(all)

	ephemeral := pairReplicaHandshake(source, joiner, 2)
	joinerFp, err := joiner.proto.GetFingerprint(ephemeral)
	must(err, "joiner.GetFingerprint")
	must(source.proto.VerifyFingerprint(ephemeral, joinerFp), "the source must accept the matching fingerprint")
	publish(source, "before the joiner confirmed")
	early := pumpMany(all)
	assertTrue(slices.ContainsFunc(early, func(ev protocol.Event) bool {
		return ev.Type == protocol.EventTypeMessageIgnored &&
			ev.Reason == protocol.IgnoreReasonPendingVerification &&
			ev.ChannelID == ephemeral
	}), "the joiner ignores a copy that arrives before it confirms, got %+v", early)
	assertHolds(dest1, sid, "before the joiner confirmed")
	_, held, err := joiner.userSecrets.LoadLatest(sid)
	must(err, "joiner userSecrets.LoadLatest")
	assertTrue(!held, "the joiner must hold no snapshot before it confirms")
	fmt.Println("  step 1: the source published before the joiner confirmed; the joiner ignored it  ✓")

	sourceFp, err := source.proto.GetFingerprint(ephemeral)
	must(err, "source.GetFingerprint")
	must(joiner.proto.VerifyFingerprint(ephemeral, sourceFp), "the joiner must accept the matching fingerprint")
	_, err = joiner.proto.Start(protocol.FlowKindReplicaDiscovery, nil)
	must(err, "joiner.Start(ReplicaDiscovery)")
	caughtUp := pumpMany(all)
	assertTrue(slices.ContainsFunc(caughtUp, func(ev protocol.Event) bool {
		return ev.Type == protocol.EventTypeReplicaSecretInstalled
	}), "the joiner installs the copy it asked for, got %+v", caughtUp)
	assertHolds(joiner, sid, "before the joiner confirmed")
	assertTrue(bytes.Equal(loadChannelKey(joiner, sid, groupChannel), loadChannelKey(source, sid, groupChannel)),
		"the answer carried the group key")
	assertTrue(memberChannel(joiner, sid, sourceID) == groupChannel, "the joiner records the source on the group channel")
	handover := memberHandoverChannel(joiner, sid, sourceID)
	assertTrue(handover != nil && *handover == ephemeral,
		"the joiner records the source's handover channel %d, got %v", ephemeral, handover)
	assertTrue(memberChannel(source, sid, joinerID) == ephemeral,
		"the source keeps the joiner on the pairing channel until it answers on the group channel")
	fmt.Println("  step 2: the joiner confirmed and asked; it holds the group key and the copy  ✓")

	publish(source, "after the joiner caught up")
	pumpMany(all)
	for _, p := range []*peer{dest1, joiner} {
		assertHolds(p, sid, "after the joiner caught up")
	}
	assertTrue(memberChannel(source, sid, joinerID) == groupChannel, "the source must move the joiner onto the group channel")
	assertTrue(channelKey(source, sid, ephemeral) == nil, "the source drops the pairing key once the joiner answers on the group channel")
	assertTrue(channelKey(joiner, sid, ephemeral) != nil, "the joiner has not heard from the source on the group channel yet")
	fmt.Println("  step 3: the next publish reaches the joiner on the pairing channel; the source moves it  ✓")

	publish(source, "on the group channel")
	pumpMany(all)
	for _, p := range []*peer{dest1, joiner} {
		assertHolds(p, sid, "on the group channel")
	}
	assertTrue(channelKey(joiner, sid, ephemeral) == nil,
		"the joiner drops the pairing key once the source reaches it on the group channel")
	assertTrue(memberHandoverChannel(joiner, sid, sourceID) == nil,
		"the joiner must clear the handover channel once the source reaches it on the group channel")
	fmt.Println("  step 4: the source reaches the joiner on the group channel; the joiner drops the pairing key  ✓")

	fmt.Println("Protocol replica late joiner test passed.")
}

// runReplicaAnswerAfterAFailedSend: a send the transport reports as failed can
// still reach the member, which then acknowledges. The round recorded that
// member as behind when the send failed and was not waiting for it, so its
// summary keeps it there: a member is listed once, and only the members the
// round sent to count as synced. Mirrors
// run_replica_answer_after_a_failed_send_flow in e2e-tests/rust/src/protocol.rs.
func runReplicaAnswerAfterAFailedSend() {
	fmt.Println("=== Protocol replica answer after a failed send test ===")

	const sid uint64 = 0x5E4D
	const sourceID, laptopID, tabletID uint64 = 0x4545454545454545, 0x4646464646464646, 0x4747474747474747
	source := newReplicaPeer("source", "https://failed-send-source.example.com", sid, sourceID, 2)
	laptop := newReplicaPeer("laptop", "https://failed-send-laptop.example.com", sid, laptopID, 2)
	tablet := newReplicaPeer("tablet", "https://failed-send-tablet.example.com", sid, tabletID, 2)
	all := []*peer{source, laptop, tablet}
	for _, p := range all {
		defer p.proto.Close()
	}

	group := pairReplicaHandshake(source, laptop, 4451)
	crossConfirmFingerprint(source, laptop, group)
	pumpMany(all)
	joining := pairReplicaHandshake(source, tablet, 4452)
	crossConfirmFingerprint(source, tablet, joining)
	pumpMany(all)
	for _, payload := range []string{"first", "second"} {
		publish(source, payload)
		pumpMany(all)
	}
	assertHolds(tablet, sid, "second")
	fmt.Println("  step 1: the laptop and the tablet are in the group  ✓")

	source.transport.deliverButFailURI(tablet.uri)
	started, err := source.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{0x42}, Name: "handover", Data: []byte("third")}},
	})
	must(err, "source.Start(ProtectSecret)")
	assertTrue(slices.ContainsFunc(started, func(ev protocol.Event) bool {
		return ev.Type == protocol.EventTypeReplicaSyncFailed &&
			ev.ReplicaID != nil && *ev.ReplicaID == tabletID &&
			ev.Reason == protocol.ReplicaSyncFailureReasonDispatchFailed
	}), "the send to the tablet is reported as failed, got %+v", started)
	fmt.Println("  step 2: the send to the tablet is reported failed, yet it arrives  ✓")

	// The tablet is listed before the laptop, so its acknowledgement reaches
	// the source while the round is still waiting on the laptop.
	answered := pumpMany([]*peer{source, tablet, laptop})
	assertHolds(tablet, sid, "third")
	assertTrue(slices.ContainsFunc(answered, func(ev protocol.Event) bool {
		return ev.Type == protocol.EventTypeReplicaSecretAcked && ev.FromReplicaID == tabletID
	}), "the tablet's acknowledgement still reaches the app, got %+v", answered)
	i := slices.IndexFunc(answered, func(ev protocol.Event) bool {
		return ev.Type == protocol.EventTypeReplicaSyncComplete
	})
	assertTrue(i >= 0, "the round reports its replica leg, got %+v", answered)
	summary := answered[i]
	assertTrue(slices.Equal(summary.Synced, []uint64{laptopID}) && slices.Equal(summary.Behind, []uint64{tabletID}),
		"the round counts only the members it sent to, each once: synced=%v behind=%v", summary.Synced, summary.Behind)
	fmt.Println("  step 3: ReplicaSyncComplete lists the laptop as synced and the tablet as behind only  ✓")

	fmt.Println("Protocol replica answer after a failed send test passed.")
}

// rosterIDs returns the replica ids p records under secretID, sorted —
// mirroring `roster_ids` in e2e-tests/rust/src/protocol.rs.
func rosterIDs(p *peer, secretID uint64) []uint64 {
	roster, err := p.channelStore.ListReplicas(secretID, protocol.ReplicaFilter{})
	must(err, p.label+" ListReplicas")
	ids := make([]uint64, 0, len(roster))
	for _, m := range roster {
		ids = append(ids, m.ReplicaID)
	}
	slices.Sort(ids)
	return ids
}

// isReplicaRemoved reports whether ev is a ReplicaRemoved naming replicaID.
func isReplicaRemoved(ev protocol.Event, replicaID uint64) bool {
	return ev.Type == protocol.EventTypeReplicaRemoved && ev.ReplicaID != nil && *ev.ReplicaID == replicaID
}

// isSelfRemoved reports whether ev is a SelfRemovedFromGroup.
func isSelfRemoved(ev protocol.Event) bool {
	return ev.Type == protocol.EventTypeSelfRemovedFromGroup
}

// runReplicaRemoval: UnpairReplica drops the member on the device that ran
// it and publishes the roster without it; the removed device drops
// everything when told and receives nothing afterwards; a device can also
// remove itself. Mirrors run_replica_removal_flow in
// e2e-tests/rust/src/protocol.rs.
func runReplicaRemoval() {
	fmt.Println("=== Protocol replica removal test ===")

	const sid uint64 = 0x7E40
	const aID, bID, cID uint64 = 0x0A0A0A0A0A0A0A0A, 0x0B0B0B0B0B0B0B0B, 0x0C0C0C0C0C0C0C0C
	a := newReplicaPeer("a", "https://a-removal.example.com", sid, aID, 2)
	b := newReplicaPeer("b", "https://b-removal.example.com", sid, bID, 2)
	c := newReplicaPeer("c", "https://c-removal.example.com", sid, cID, 2)
	all := []*peer{a, b, c}
	for _, p := range all {
		defer p.proto.Close()
	}

	group := pairReplicaHandshake(a, b, 1)
	crossConfirmFingerprint(a, b, group)
	pumpMany(all)
	joining := pairReplicaHandshake(a, c, 2)
	crossConfirmFingerprint(a, c, joining)
	pumpMany(all)
	publish(a, "before the removal")
	pumpMany(all)
	for _, p := range []*peer{b, c} {
		assertHolds(p, sid, "before the removal")
	}

	memo := "retired tablet"
	started, err := a.proto.Start(protocol.FlowKindUnpairReplica, protocol.UnpairReplicaParams{ReplicaID: cID, Memo: &memo})
	must(err, "a.Start(UnpairReplica)")
	assertTrue(slices.ContainsFunc(started, func(ev protocol.Event) bool { return isReplicaRemoved(ev, cID) }),
		"the device running the removal drops the member at once, got %+v", started)
	assertTrue(slices.Equal(rosterIDs(a, sid), []uint64{aID, bID}),
		"a must record only a and b, got %v", rosterIDs(a, sid))
	published := a.drain()
	toC := 0
	for _, entry := range published {
		if entry.uri == c.uri {
			toC++
		}
	}
	assertTrue(toC > 0, "the removed member is told")
	assertTrue(toC == 1, "the removed member receives the notice and nothing else, got %d messages", toC)
	var seenByB []protocol.Event
	for _, entry := range published {
		switch entry.uri {
		case b.uri:
			seenByB = append(seenByB, deliver(b, entry.message)...)
		case c.uri:
			events := deliver(c, entry.message)
			assertTrue(slices.ContainsFunc(events, isSelfRemoved),
				"the removed member drops everything when told, got %+v", events)
		}
	}
	fmt.Println("  step 1: removing a member drops it at once and publishes without it; it is told and drops everything  ✓")

	seenByB = append(seenByB, pumpMany(all)...)
	assertTrue(slices.ContainsFunc(seenByB, func(ev protocol.Event) bool { return isReplicaRemoved(ev, cID) }),
		"the remaining member drops it when the roster arrives, got %+v", seenByB)
	assertTrue(slices.Equal(rosterIDs(b, sid), []uint64{aID, bID}),
		"b must record only a and b, got %v", rosterIDs(b, sid))
	assertTrue(len(rosterIDs(c, sid)) == 0, "the removed member must record no member, got %v", rosterIDs(c, sid))
	_, held, err := c.userSecrets.LoadLatest(sid)
	must(err, "c userSecrets.LoadLatest")
	assertTrue(!held, "the removed member keeps no copy of the secret")
	fmt.Println("  step 2: the remaining member drops it with the roster; the removed member holds nothing  ✓")

	publish(a, "after the removal")
	after := a.drain()
	assertTrue(!slices.ContainsFunc(after, func(entry outboxEntry) bool { return entry.uri == c.uri }),
		"nothing more is sent to the removed member")
	for _, entry := range after {
		if entry.uri == b.uri {
			deliver(b, entry.message)
		}
	}
	pumpMany(all)
	assertHolds(b, sid, "after the removal")
	fmt.Println("  step 3: a later publish reaches the remaining member only  ✓")

	left, err := b.proto.Start(protocol.FlowKindUnpairReplica, protocol.UnpairReplicaParams{ReplicaID: bID})
	must(err, "b.Start(UnpairReplica) on itself")
	assertTrue(slices.ContainsFunc(left, isSelfRemoved),
		"a device removing itself publishes and then drops everything, got %+v", left)
	assertTrue(len(rosterIDs(b, sid)) == 0, "the departed device must record no member, got %v", rosterIDs(b, sid))
	var farewell []protocol.Event
	for _, entry := range b.drain() {
		if entry.uri == a.uri {
			farewell = append(farewell, deliver(a, entry.message)...)
		}
	}
	// The remaining member acknowledges the roster to a device that has
	// already dropped the channel, which refuses the acknowledgement as an
	// unknown channel.
	late := 0
	for _, entry := range a.drain() {
		if entry.uri == b.uri {
			late++
			_, err := b.proto.Process(entry.message)
			assertTrue(err != nil, "an acknowledgement reaching the departed device finds no channel")
		}
	}
	assertTrue(late > 0, "the remaining member acknowledges the departing roster")
	assertTrue(slices.ContainsFunc(farewell, func(ev protocol.Event) bool { return isReplicaRemoved(ev, bID) }),
		"the remaining member drops the device that left, got %+v", farewell)
	assertTrue(slices.Equal(rosterIDs(a, sid), []uint64{aID}),
		"a must record only itself, got %v", rosterIDs(a, sid))
	fmt.Println("  step 4: a device removing itself publishes the roster without it, then drops everything  ✓")

	fmt.Println("Protocol replica removal test passed.")
}

// pairReplicaHandshake drives only the cryptographic handshake of replica
// joining source's group as a Destination; both ends stay Pending until the
// fingerprints are confirmed — mirroring `pair_replica_handshake` in
// e2e-tests/rust/src/protocol.rs.
func pairReplicaHandshake(source, replica *peer, transient uint64) uint64 {
	startReplicaScan(replica, source, transient, protocol.SenderKindReplicaDestination)
	return pairedChannelID(append(pump(replica, source), pump(source, replica)...), transient)
}

// discoveredFrom lists the channel of every SecretsDiscovered event, ordered
// by channel — mirroring `discovered_from` in e2e-tests/rust/src/protocol.rs.
func discoveredFrom(events []protocol.Event) []uint64 {
	var channels []uint64
	for _, ev := range events {
		if ev.Type == protocol.EventTypeSecretsDiscovered {
			channels = append(channels, ev.ChannelID)
		}
	}
	slices.Sort(channels)
	return channels
}

// protectNow has owner start a ProtectSecret round of payload — mirroring
// `protect_now` in e2e-tests/rust/src/protocol.rs.
func protectNow(owner *peer, payload []byte) {
	_, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{0x42}, Name: "secret", Data: payload}},
	})
	must(err, fmt.Sprintf("[%s] Start(ProtectSecret)", owner.label))
}

// pairAndSettle pairs the last of others with owner and delivers everything
// that follows, keeping every event any peer reports. Returns the long-term
// channel and those events — mirroring `pair_and_settle` in
// e2e-tests/rust/src/protocol.rs.
func pairAndSettle(owner *peer, others []*peer, transient uint64) (uint64, []protocol.Event) {
	helperStartPair(owner, others[len(others)-1], transient)
	events := pumpMany(append([]*peer{owner}, others...))
	return pairedChannelID(events, transient), events
}

// runConfirmThenShare mirrors e2e-tests/rust/src/protocol.rs's
// run_confirm_then_share_flow: with sharing after pairing off and Discovery
// after pairing on, a new helper is asked for its catalog instead of being
// shared with, and the application shares once the helper has answered.
func runConfirmThenShare() {
	fmt.Println("=== Protocol confirm-then-share flow test ===")

	owner, err := newPeerWithConfig("owner", "https://owner-confirm.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold:             proto.Uint32(2),
			SharingAfterPairing:   proto.Bool(false),
			DiscoveryAfterPairing: proto.Bool(true),
		},
	})
	must(err, "protocol.New(owner)")
	helperA := newPeer("helper-a", "https://helper-a-confirm.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-confirm.example.com", 2)
	helperC := newPeer("helper-c", "https://helper-c-confirm.example.com", 2)
	for _, p := range []*peer{owner, helperA, helperB, helperC} {
		defer p.proto.Close()
	}

	channelA, eventsA := pairAndSettle(owner, []*peer{helperA}, 1)
	channelB, eventsB := pairAndSettle(owner, []*peer{helperA, helperB}, 2)
	assertTrue(slices.Equal(discoveredFrom(eventsA), []uint64{channelA}),
		"helper-a's pairing must be confirmed by SecretsDiscovered from it only: got %v, want [%d]", discoveredFrom(eventsA), channelA)
	assertTrue(slices.Equal(discoveredFrom(eventsB), []uint64{channelB}),
		"helper-b's pairing must be confirmed by SecretsDiscovered from it only: got %v, want [%d]", discoveredFrom(eventsB), channelB)

	protectNow(owner, []byte("first"))
	first := storedVersions(pumpMany([]*peer{owner, helperA, helperB}))
	want := sortedByChannel([]storedShare{{channelA, 1}, {channelB, 1}})
	assertTrue(slices.Equal(first, want), "both helpers store v1: got %+v, want %+v", first, want)

	channelC, confirmation := pairAndSettle(owner, []*peer{helperA, helperB, helperC}, 3)
	assertTrue(slices.Equal(discoveredFrom(confirmation), []uint64{channelC}),
		"helper-c's pairing must be confirmed by SecretsDiscovered from it only: got %v, want [%d]", discoveredFrom(confirmation), channelC)
	assertTrue(len(storedVersions(confirmation)) == 0,
		"a pairing shares nothing while sharing after pairing is off: %+v", storedVersions(confirmation))
	assertTrue(versionText(latestVersion(owner)) == "1", "no version consumed, got %s", versionText(latestVersion(owner)))

	protectNow(owner, []byte("second"))
	second := storedVersions(pumpMany([]*peer{owner, helperA, helperB, helperC}))
	want = sortedByChannel([]storedShare{{channelA, 2}, {channelB, 2}, {channelC, 2}})
	assertTrue(slices.Equal(second, want), "all three helpers store v2: got %+v, want %+v", second, want)

	fmt.Println("  pairing confirmed through Discovery, then shared once by the application  ✓")
	fmt.Println("Protocol confirm-then-share flow test passed.")
}

// runPairingBelowThresholdPublishesNothing mirrors e2e-tests/rust/src/protocol.rs's
// run_pairing_below_threshold_publishes_nothing_flow: a publish the library
// starts on its own runs only once the helpers meet the threshold. With a
// threshold of 3, pairing the second helper after a below-threshold
// ProtectSecret publishes nothing and consumes no version, and pairing the
// third publishes the stored snapshot to all three.
func runPairingBelowThresholdPublishesNothing() {
	fmt.Println("=== Protocol pairing below threshold publishes nothing flow test ===")

	owner := newPeer("owner", "https://owner-below.example.com", 3)
	helperA := newPeer("helper-a", "https://helper-a-below.example.com", 3)
	helperB := newPeer("helper-b", "https://helper-b-below.example.com", 3)
	helperC := newPeer("helper-c", "https://helper-c-below.example.com", 3)
	for _, p := range []*peer{owner, helperA, helperB, helperC} {
		defer p.proto.Close()
	}

	pairPeers(owner, helperA, 71)
	_, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{7}, Name: "staged", Data: []byte("stored before the helpers meet the threshold")}},
	})
	must(err, "owner.Start(ProtectSecret)")
	pumpMany([]*peer{owner, helperA})
	assertTrue(versionText(latestVersion(owner)) == "1", "the snapshot must be v1, got %s", versionText(latestVersion(owner)))

	helperStartPair(owner, helperB, 72)
	events := pumpMany([]*peer{owner, helperA, helperB})
	assertTrue(len(storedVersions(events)) == 0,
		"two helpers cannot meet a threshold of 3, so nothing is shared: %+v", storedVersions(events))
	assertTrue(versionText(latestVersion(owner)) == "1", "no version consumed, got %s", versionText(latestVersion(owner)))
	fmt.Println("  second helper paired below the threshold: nothing published  ✓")

	helperStartPair(owner, helperC, 73)
	stored := storedVersions(pumpMany([]*peer{owner, helperA, helperB, helperC}))
	assertTrue(len(stored) == 3, "every helper stores the snapshot: %+v", stored)
	for _, s := range stored {
		assertTrue(s.version == 2, "every helper stores v2: %+v", stored)
	}
	assertTrue(versionText(latestVersion(owner)) == "2", "the snapshot must be v2, got %s", versionText(latestVersion(owner)))
	fmt.Println("  third helper meets the threshold: v2 shared with all three  ✓")

	fmt.Println("Protocol pairing below threshold publishes nothing flow test passed.")
}

// runUnpairRepublishes mirrors e2e-tests/rust/src/protocol.rs's
// run_unpair_republishes_flow: removing a helper that holds a share
// republishes the latest snapshot to the helpers that remain once the helper
// acknowledges, so the removed helper's share belongs to a split nothing else
// is built on. A removal that leaves the helpers below the threshold
// publishes nothing.
func runUnpairRepublishes() {
	fmt.Println("=== Protocol unpair republishes flow test ===")

	owner := newPeer("owner", "https://owner-unpair.example.com", 2)
	helperA := newPeer("helper-a", "https://helper-a-unpair.example.com", 2)
	helperB := newPeer("helper-b", "https://helper-b-unpair.example.com", 2)
	helperC := newPeer("helper-c", "https://helper-c-unpair.example.com", 2)
	for _, p := range []*peer{owner, helperA, helperB, helperC} {
		defer p.proto.Close()
	}
	channelA := pairPeers(owner, helperA, 81)
	channelB := pairPeers(owner, helperB, 82)
	channelC := pairPeers(owner, helperC, 83)

	_, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{8}, Name: "republished", Data: []byte("split again when a helper leaves")}},
	})
	must(err, "owner.Start(ProtectSecret)")
	pumpMany([]*peer{owner, helperA, helperB, helperC})
	assertTrue(versionText(latestVersion(owner)) == "1", "the snapshot must be v1, got %s", versionText(latestVersion(owner)))

	started, err := owner.proto.Start(protocol.FlowKindUnpair, protocol.UnpairParams{ChannelID: channelC})
	must(err, "owner.Start(Unpair)")
	for _, ev := range started {
		assertTrue(ev.Type != protocol.EventTypeProtectSecretStarted,
			"nothing is published before the helper acknowledges: %+v", started)
	}
	events := pumpMany([]*peer{owner, helperA, helperB, helperC})
	var unpaired bool
	for _, ev := range events {
		unpaired = unpaired || (ev.Type == protocol.EventTypeUnpaired && ev.ChannelID == channelC && ev.Acknowledged)
	}
	assertTrue(unpaired, "expected Unpaired for helper-c: %+v", events)
	want := sortedByChannel([]storedShare{{channelA, 2}, {channelB, 2}})
	assertTrue(slices.Equal(storedVersions(events), want),
		"the remaining helpers store v2 and the removed one nothing: got %+v, want %+v", storedVersions(events), want)
	assertTrue(versionText(latestVersion(owner)) == "2", "the snapshot must be v2, got %s", versionText(latestVersion(owner)))
	fmt.Println("  helper-c acknowledged its removal: v2 republished to helper-a and helper-b  ✓")

	_, err = owner.proto.Start(protocol.FlowKindUnpair, protocol.UnpairParams{ChannelID: channelB})
	must(err, "owner.Start(Unpair)")
	events = pumpMany([]*peer{owner, helperA, helperB})
	assertTrue(len(storedVersions(events)) == 0,
		"one helper cannot meet a threshold of 2, so nothing is shared: %+v", storedVersions(events))
	assertTrue(versionText(latestVersion(owner)) == "2", "no version consumed, got %s", versionText(latestVersion(owner)))
	fmt.Println("  removal below the threshold: nothing published  ✓")

	fmt.Println("Protocol unpair republishes flow test passed.")
}

// runReplicaRemovalPublishesTheRoster mirrors e2e-tests/rust/src/protocol.rs's
// run_replica_removal_publishes_the_roster_flow: Start(UnpairReplica) drops
// the member at once and tells it, so the removal completes with no further
// call: the source reports ReplicaRemoved and the destination tears down.
// With no member left and no helper, there is nothing to publish, so the
// version does not move.
func runReplicaRemovalPublishesTheRoster() {
	fmt.Println("=== Protocol replica removal publishes the roster flow test ===")

	sourceID, destinationID := uint64(0x5050_5050_5050_5050), uint64(0xD0D0_D0D0_D0D0_D0D0)
	source := newPeerWithReplicaID("source", "https://source-removal.example.com", 2, &sourceID)
	destination := newPeerWithReplicaID("destination", "https://destination-removal.example.com", 2, &destinationID)
	defer source.proto.Close()
	defer destination.proto.Close()

	replicaChannel := pairReplicaHandshake(source, destination, 91)
	crossConfirmFingerprint(source, destination, replicaChannel)
	pump(source, destination)

	_, err := source.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: []protocol.UserSecret{{ID: []byte{9}, Name: "mirrored", Data: []byte("held by both devices")}},
	})
	must(err, "source.Start(ProtectSecret)")
	pump(source, destination)
	before := latestVersion(source)
	assertTrue(before != nil, "the source has published")

	memo := "retired device"
	started, err := source.proto.Start(protocol.FlowKindUnpairReplica, protocol.UnpairReplicaParams{ReplicaID: destinationID, Memo: &memo})
	must(err, "source.Start(UnpairReplica)")
	assertTrue(slices.ContainsFunc(started, func(ev protocol.Event) bool { return isReplicaRemoved(ev, destinationID) }),
		"the source reports the removal at once: %+v", started)
	after := latestVersion(source)
	assertTrue(after != nil && *after == *before,
		"with no member left and no helper, nothing is published: before %d, after %s", *before, versionText(after))

	events := pump(source, destination)
	assertTrue(slices.ContainsFunc(events, isSelfRemoved),
		"the destination must tear down when told: %+v", events)
	fmt.Println("  removal completed with no ProtectSecret from the application  ✓")

	fmt.Println("Protocol replica removal publishes the roster flow test passed.")
}

// storedKeyEpoch is the epoch of the key ring p stores for channelID, read
// from its own secret store: the ring's bytes are a version byte, 1 for the
// encoding KeyRing::as_bytes documents, followed by the big-endian u32 epoch.
func storedKeyEpoch(p *peer, channelID uint64) uint32 {
	value, ok, err := p.secretStore.Load(protocolSecretID, channelID, protocol.SecretKindKeyRing)
	must(err, fmt.Sprintf("[%s] secretStore.Load(KeyRing)", p.label))
	assertTrue(ok && value.Kind == protocol.SecretKindKeyRing && len(value.Bytes) >= 5,
		"[%s] channel %d must store a KeyRing, got ok=%v %+v", p.label, channelID, ok, value)
	assertTrue(value.Bytes[0] == 1,
		"[%s] channel %d stores KeyRing encoding %d, this reader knows 1", p.label, channelID, value.Bytes[0])
	return binary.BigEndian.Uint32(value.Bytes[1:5])
}

// confirmedCount counts the ShareConfirmed events for version.
func confirmedCount(events []protocol.Event, version uint32) int {
	n := 0
	for _, ev := range events {
		if ev.Type == protocol.EventTypeShareConfirmed && ev.Version != nil && *ev.Version == version {
			n++
		}
	}
	return n
}

// nowSeconds is the current time in seconds, for a Pending row that must
// still be inside the expired-channel window.
func nowSeconds() uint64 { return uint64(time.Now().Unix()) }

func ptr[T any](v T) *T { return &v }

// newRotationPeer builds a threshold-2 peer with the given key-rotation
// stance.
func newRotationPeer(label, uri string, rotation protocol.KeyRotation) *peer {
	p, err := newPeerWithConfig(label, uri, protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold:   proto.Uint32(2),
			KeyRotation: &rotation,
		},
	})
	must(err, fmt.Sprintf("protocol.New(%s)", label))
	return p
}

// channelsOf lists every helper channel p stores.
func channelsOf(p *peer) []protocol.HelperChannel {
	channels, err := p.channelStore.ListHelpers(protocolSecretID, protocol.HelperFilter{})
	must(err, fmt.Sprintf("[%s] ListHelpers", p.label))
	return channels
}

// pairedChannelsOf lists the helper channels p stores that are Paired.
func pairedChannelsOf(p *peer) []protocol.HelperChannel {
	var paired []protocol.HelperChannel
	for _, c := range channelsOf(p) {
		if c.Status == protocol.ChannelStatusPaired {
			paired = append(paired, c)
		}
	}
	return paired
}

// startContactPairing makes creator mint a contact and scanner start pairing
// from it as an owner, returning the scanner's PairRequest.
func startContactPairing(creator, scanner *peer, pairingChannelID uint64) []byte {
	contact, err := creator.proto.CreateContact(&pairingChannelID, protocol.ContactModeInlineKeys, nil)
	must(err, "creator.CreateContact")
	_, err = scanner.proto.Start(protocol.FlowKindPairing, protocol.PairingParams{
		Kind:    protocol.SenderKindOwner,
		Contact: contact.ContactBytes,
	})
	must(err, "scanner.Start(Pairing)")
	sent := scanner.drain()
	assertTrue(len(sent) == 1, "the scanner must send exactly one PairRequest, got %d", len(sent))
	return sent[0].message
}

// runBackwardCompatibility covers the version accessors, parse and compare,
// the reserved communication-info keys, what a pairing stores about the peer,
// key-rotation negotiation between peers, the refusal of a linked unpair
// toward a peer that advertises no version, and a stored peer version raised
// by the next message.
func runBackwardCompatibility() {
	fmt.Println("=== Protocol backward compatibility test ===")

	assertTrue(derec.CurrentProtocolVersion() == derec.ProtocolVersion{Major: 1, Minor: 0},
		"CurrentProtocolVersion must be 1.0, got %+v", derec.CurrentProtocolVersion())
	assertTrue(derec.MinSupportedProtocolVersion() == derec.ProtocolVersion{} && derec.DeprecatedBelowProtocolVersion() == derec.ProtocolVersion{},
		"MinSupported and DeprecatedBelow must be 0.0, got %+v and %+v",
		derec.MinSupportedProtocolVersion(), derec.DeprecatedBelowProtocolVersion())
	fmt.Println("  Current 1.0, MinSupported 0.0, DeprecatedBelow 0.0  ✓")

	parseOK := func(text string) derec.ProtocolVersion {
		v, err := derec.ParseProtocolVersion(text)
		must(err, "ParseProtocolVersion("+text+")")
		return v
	}
	v010, v09, v10 := parseOK("0.10"), parseOK("0.9"), parseOK("1.0")
	assertTrue(v010 == derec.ProtocolVersion{Major: 0, Minor: 10}, "ParseProtocolVersion(0.10) = %+v", v010)
	assertTrue(derec.CompareProtocolVersions(v09, v010) < 0 && derec.CompareProtocolVersions(v010, v09) > 0 &&
		derec.CompareProtocolVersions(v10, derec.CurrentProtocolVersion()) == 0 && derec.CompareProtocolVersions(v010, v10) < 0,
		"CompareProtocolVersions must order versions numerically by major then minor")
	for _, malformed := range []string{"", "1", "1.", "a.b", "1.0.0", "-1.0", "1.0\x00junk"} {
		_, err := derec.ParseProtocolVersion(malformed)
		var de *derec.Error
		assertTrue(errors.As(err, &de) && de.Code == derec.CodeInvalidInput,
			"ParseProtocolVersion(%q) must fail with CodeInvalidInput, got %v", malformed, err)
	}
	fmt.Println("  parse and compare run through the core; a malformed text is CodeInvalidInput  ✓")

	floorPeer, err := newPeerWithConfig("floor", "https://floor.example.com", protocol.Config{
		DeRecProtocolConfig: protocol.DeRecProtocolConfig{
			Threshold:          proto.Uint32(2),
			MinProtocolVersion: &derec.ProtocolVersion{Major: 0, Minor: 1},
		},
	})
	must(err, "protocol.New(floor)")
	defer floorPeer.proto.Close()
	plainPeer := newPeer("plain", "https://plain.example.com", 2)
	defer plainPeer.proto.Close()
	floor, err := floorPeer.proto.EffectiveMinProtocolVersion()
	must(err, "floor.EffectiveMinProtocolVersion")
	plain, err := plainPeer.proto.EffectiveMinProtocolVersion()
	must(err, "plain.EffectiveMinProtocolVersion")
	assertTrue(floor == derec.ProtocolVersion{Major: 0, Minor: 1} && plain == derec.ProtocolVersion{},
		"EffectiveMinProtocolVersion must be the configured floor (0.1) or MinSupported (0.0), got %+v and %+v", floor, plain)
	fmt.Println("  EffectiveMinProtocolVersion reports the advertised floor  ✓")

	reserved := derec.ReservedKeys()
	assertTrue(reserved.MinProtocolVersion == "derec.min_protocol_version" && reserved.ProtocolVersion == "derec.protocol_version" &&
		reserved.DeprecatedBelow == "derec.deprecated_below" && reserved.KeyRotation == "derec.key_rotation" &&
		reserved.ReplicaID == "derec.replica_id", "ReservedKeys must carry the library's reserved names, got %+v", reserved)
	fmt.Println("  ReservedKeys carry the library's names  ✓")

	// A pairing stores the four reserved entries of the peer on both ends.
	{
		owner := newPeer("owner", "https://owner-compat.example.com", 2)
		helper := newRotationPeer("helper", "https://helper-compat.example.com", protocol.KeyRotationPreferred)
		defer owner.proto.Close()
		defer helper.proto.Close()
		channel := pairPeers(owner, helper, 91)
		for _, side := range []struct {
			label        string
			node         *peer
			peerRotation string
		}{{"owner", owner, "enabled"}, {"helper", helper, "disabled"}} {
			record, ok, err := side.node.channelStore.Load(protocolSecretID, channel, 0)
			must(err, side.label+" channelStore.Load")
			assertTrue(ok && record.Helper != nil, "%s must store channel %d", side.label, channel)
			info := record.Helper.CommunicationInfo
			for _, key := range []string{reserved.MinProtocolVersion, reserved.ProtocolVersion, reserved.DeprecatedBelow, reserved.KeyRotation} {
				_, present := info[key]
				assertTrue(present, "%s: the stored channel info must hold %s, got %v", side.label, key, info)
			}
			assertTrue(info[reserved.ProtocolVersion] == "1.0" && info[reserved.KeyRotation] == side.peerRotation,
				"%s: the peer must read as 1.0 with key_rotation %s, got %v", side.label, side.peerRotation, info)
		}
	}
	fmt.Println("  a pairing stores the peer's four reserved entries on both ends  ✓")

	// A channel advances only when both ends rotate; a stored peer version is
	// raised by the next message from that peer.
	{
		owner := newRotationPeer("owner", "https://owner-compat.example.com", protocol.KeyRotationPreferred)
		helperA := newPeer("helper-a", "https://helper-compat.example.com", 2)
		helperB := newRotationPeer("helper-b", "https://helper-b-compat.example.com", protocol.KeyRotationPreferred)
		defer owner.proto.Close()
		defer helperA.proto.Close()
		defer helperB.proto.Close()
		channelA := pairPeers(owner, helperA, 92)
		channelB := pairPeers(owner, helperB, 93)
		_, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
			Secrets: []protocol.UserSecret{{ID: []byte{31}, Name: "compat", Data: []byte{1}}},
		})
		must(err, "owner.Start(ProtectSecret)")
		// The owner last learned HelperB at 0.1; its next message shows 1.0.
		record, ok, err := owner.channelStore.Load(protocolSecretID, channelB, 0)
		must(err, "owner channelStore.Load")
		assertTrue(ok && record.Helper != nil, "the owner must store channel %d", channelB)
		held := *record.Helper
		held.CommunicationInfo = map[string]string{}
		for key, value := range record.Helper.CommunicationInfo {
			held.CommunicationInfo[key] = value
		}
		held.CommunicationInfo[reserved.ProtocolVersion] = "0.1"
		must(owner.channelStore.Save(protocolSecretID, protocol.ChannelRecord{Helper: &held}), "rewrite HelperB's stored version")
		roundEvents := pumpMany([]*peer{owner, helperA, helperB})
		assertTrue(confirmedCount(roundEvents, 1) == 2, "both helpers must confirm v1, got %+v", roundEvents)
		var raised []protocol.Event
		for _, ev := range roundEvents {
			if ev.Type == protocol.EventTypePeerVersionChanged {
				raised = append(raised, ev)
			}
		}
		assertTrue(len(raised) == 1 && raised[0].ChannelID == channelB && raised[0].ReplicaID == nil &&
			raised[0].From == "0.1" && raised[0].To == "1.0",
			"one message must raise HelperB from 0.1 to 1.0, got %+v", raised)
		assertTrue(storedKeyEpoch(owner, channelB) == 1 && storedKeyEpoch(helperB, channelB) == 1,
			"Preferred against Preferred must advance the channel one epoch")
		assertTrue(storedKeyEpoch(owner, channelA) == 0 && storedKeyEpoch(helperA, channelA) == 0,
			"Preferred against Off must keep the channel at epoch 0 on both ends")
	}
	fmt.Println("  Preferred advances a channel only against a peer that rotates; a stored 0.1 is raised to 1.0 by one message  ✓")

	// A node that requires rotation refuses a peer that does not offer it:
	// at the creator, which answers with the refusal, and at the scanner,
	// which refuses the response.
	{
		creator := newRotationPeer("creator", "https://helper-compat.example.com", protocol.KeyRotationRequired)
		scanner := newPeer("scanner", "https://owner-compat.example.com", 2)
		defer creator.proto.Close()
		defer scanner.proto.Close()
		creatorEvents := deliver(creator, startContactPairing(creator, scanner, 94))
		var refusals []protocol.Event
		for _, ev := range creatorEvents {
			if ev.Type == protocol.EventTypePairingRefused {
				refusals = append(refusals, ev)
			}
		}
		assertTrue(len(refusals) == 1 && refusals[0].Status == derecpb.StatusEnum_INCOMPATIBLE_KEY_ROTATION &&
			refusals[0].ErrorCode == "incompatible_key_rotation",
			"the Required creator must refuse with INCOMPATIBLE_KEY_ROTATION, got %+v", creatorEvents)
		response := creator.drain()
		assertTrue(len(response) == 1, "the creator must send one refusing PairResponse, got %d", len(response))
		_, err := scanner.proto.Process(response[0].message)
		var de *derec.Error
		assertTrue(errors.As(err, &de) && de.Code == derec.CodeNonOKStatus &&
			de.PeerStatus == int32(derecpb.StatusEnum_INCOMPATIBLE_KEY_ROTATION),
			"the scanner must see the refusal as NonOKStatus with peer status 16, got %v", err)
		assertTrue(len(channelsOf(creator)) == 0, "the refusing creator must hold no channel, got %+v", channelsOf(creator))
		assertTrue(len(pairedChannelsOf(scanner)) == 0, "the refused scanner must hold no paired channel, got %+v", channelsOf(scanner))
	}
	{
		creator := newPeer("creator", "https://helper-compat.example.com", 2)
		scanner := newRotationPeer("scanner", "https://owner-compat.example.com", protocol.KeyRotationRequired)
		defer creator.proto.Close()
		defer scanner.proto.Close()
		deliver(creator, startContactPairing(creator, scanner, 95))
		response := creator.drain()
		assertTrue(len(response) == 1, "the creator must answer with one PairResponse, got %d", len(response))
		_, err := scanner.proto.Process(response[0].message)
		var de *derec.Error
		assertTrue(errors.As(err, &de) && de.Code == derec.CodeIncompatibleKeyRotation && de.Category == derec.CategoryPairing,
			"a Required scanner must refuse an Off creator's response with CodeIncompatibleKeyRotation, got %v", err)
		assertTrue(len(channelsOf(scanner)) == 0, "a Required scanner must keep no channel with an Off creator")
		// The refusing scanner closes the creator's channel with an ordinary unpair.
		unpair := scanner.drain()
		assertTrue(len(unpair) == 1, "the refusing scanner must send one unpair, got %d", len(unpair))
		deliver(creator, unpair[0].message)
		assertTrue(len(channelsOf(creator)) == 0, "the Off creator must hold no channel once the refusing scanner's unpair arrives")
	}
	fmt.Println("  Required against Off, both directions: PairingRefused at the creator, CodeIncompatibleKeyRotation at the scanner, no channel left  ✓")

	// A linked unpair toward a peer whose stored info shows no version is
	// refused locally.
	{
		const legacyChannel = uint64(0x1E6AC1)
		linked := uint64(0x1E6AC2)
		node := newPeer("owner", "https://owner-compat.example.com", 2)
		defer node.proto.Close()
		must(node.channelStore.Save(protocolSecretID, protocol.ChannelRecord{Helper: &protocol.HelperChannel{
			ChannelID:         legacyChannel,
			Transports:        []protocol.TransportEndpoint{{URI: "https://legacy.example.com", Protocol: int32(derecpb.Protocol_HTTPS)}},
			CommunicationInfo: map[string]string{},
			PeerRole:          protocol.SenderKindHelper,
			Status:            protocol.ChannelStatusPaired,
			CreatedAt:         nowSeconds(),
			Weight:            1,
		}}), "seed the legacy channel")
		must(node.secretStore.Save(protocolSecretID, legacyChannel, protocol.SecretValue{Kind: protocol.SecretKindSharedKey, Bytes: testSharedKey()}),
			"seed the legacy channel key")
		_, err := node.proto.Start(protocol.FlowKindUnpair, protocol.UnpairParams{ChannelID: legacyChannel, LinkedChannelID: &linked})
		var de *derec.Error
		assertTrue(errors.As(err, &de) && de.Code == derec.CodeUnsupportedByPeer && de.Category == derec.CategoryInvalidInput,
			"a linked unpair toward a peer below 1.0 must fail with InvalidInput/CodeUnsupportedByPeer, got %v", err)
		assertChannelID(de, legacyChannel, "the refused linked unpair")
		assertTrue(len(node.drain()) == 0, "the refused linked unpair must send nothing")
	}
	fmt.Println("  linked unpair toward a peer below 1.0 → CodeUnsupportedByPeer, nothing sent  ✓")

	fmt.Println("Protocol backward compatibility test passed.")
}

// runKeyRotation turns key rotation on for the owner. Each sharing round moves
// both helper channels one key epoch, and both ends store the new epoch in
// their key ring. An envelope whose sequence is past the forward-jump limit is
// ignored as KeyUnavailable. The recovered secret names each channel's epoch,
// and a fresh device restored from it publishes under the next one.
func runKeyRotation() {
	fmt.Println("=== Protocol key rotation test ===")

	const ownerURI = "https://owner-rotation.example.com"
	rotating := func(label string) *peer {
		p, err := newPeerWithConfig(label, ownerURI, protocol.Config{
			DeRecProtocolConfig: protocol.DeRecProtocolConfig{
				Threshold:   proto.Uint32(2),
				KeyRotation: ptr(protocol.KeyRotationPreferred),
			},
		})
		must(err, fmt.Sprintf("protocol.New(%s)", label))
		return p
	}
	owner := rotating("owner")
	helperA := newRotationPeer("helper-a", "https://helper-a-rotation.example.com", protocol.KeyRotationPreferred)
	helperB := newRotationPeer("helper-b", "https://helper-b-rotation.example.com", protocol.KeyRotationPreferred)
	defer helperA.proto.Close()
	defer helperB.proto.Close()

	channelA := pairPeers(owner, helperA, 1)
	channelB := pairPeers(owner, helperB, 2)
	helpers := map[uint64]*peer{channelA: helperA, channelB: helperB}

	for round := uint32(1); round <= 2; round++ {
		_, err := owner.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
			Secrets: []protocol.UserSecret{{ID: []byte{21}, Name: "rotating", Data: []byte{byte(round)}}},
		})
		must(err, "owner.Start(ProtectSecret)")
		events := pumpMany([]*peer{owner, helperA, helperB})
		assertTrue(confirmedCount(events, round) == 2, "both helpers must confirm v%d, got %+v", round, events)
	}
	for channelID, helper := range helpers {
		assertTrue(storedKeyEpoch(owner, channelID) == 2 && storedKeyEpoch(helper, channelID) == 2,
			"channel %d must be at KeyRing epoch 2 on both ends, got owner %d, %s %d",
			channelID, storedKeyEpoch(owner, channelID), helper.label, storedKeyEpoch(helper, channelID))
	}
	fmt.Println("  two rounds → owner and helpers store KeyRing epoch 2 on both channels  ✓")

	_, err := owner.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
		SecretID: protocolSecretID,
		Version:  2,
		Target:   protocol.TargetAll(),
	})
	must(err, "owner.Start(VerifyShares)")
	verified := map[uint64]bool{}
	for _, ev := range pumpMany([]*peer{owner, helperA, helperB}) {
		if ev.Type == protocol.EventTypeShareVerified && ev.Version != nil && *ev.Version == 2 {
			verified[ev.ChannelID] = true
		}
	}
	assertTrue(verified[channelA] && verified[channelB], "both channels must verify v2 at epoch 2, got %v", verified)
	fmt.Println("  verification of v2 at epoch 2 → ShareVerified on both channels  ✓")

	_, err = owner.proto.Start(protocol.FlowKindVerifyShares, protocol.VerifySharesParams{
		SecretID: protocolSecretID,
		Version:  2,
		Target:   protocol.TargetOne(channelA),
	})
	must(err, "owner.Start(VerifyShares) on helper-a")
	sent := owner.drain()
	assertTrue(len(sent) == 1, "one challenge to helper-a, sent %d", len(sent))
	var envelope derecpb.DeRecMessage
	must(proto.Unmarshal(sent[0].message, &envelope), "decode the challenge envelope")
	assertTrue(envelope.Sequence == 2, "the challenge must be under K2, sequence %d", envelope.Sequence)
	envelope.Sequence = 2 + 513
	forged, err := proto.Marshal(&envelope)
	must(err, "encode the forged envelope")
	ignored, err := helperA.proto.Process(forged)
	must(err, "helper-a.Process(forged sequence)")
	assertTrue(len(ignored) == 1 && ignored[0].Type == protocol.EventTypeMessageIgnored &&
		ignored[0].Reason == protocol.IgnoreReasonKeyUnavailable && ignored[0].ChannelID == channelA,
		"a sequence past the forward-jump limit must be MessageIgnored(KeyUnavailable), got %+v", ignored)
	assertTrue(len(helperA.drain()) == 0, "a message with no usable key must not be answered")
	assertTrue(storedKeyEpoch(helperA, channelA) == 2, "the ignored message must not move helper-a's ring")
	fmt.Println("  sequence 515 → MessageIgnored(KeyUnavailable), nothing sent, ring unchanged  ✓")

	_, err = owner.proto.Start(protocol.FlowKindRecoverSecret, protocol.RecoverSecretParams{
		SecretID: protocolSecretID,
		Version:  2,
	})
	must(err, "owner.Start(RecoverSecret)")
	var recovered *protocol.Secret
	for _, ev := range pumpMany([]*peer{owner, helperA, helperB}) {
		if ev.Type == protocol.EventTypeSecretRecovered && ev.Secret != nil {
			recovered = ev.Secret
		}
	}
	assertTrue(recovered != nil, "RecoverSecret must surface SecretRecovered")
	assertTrue(len(recovered.Helpers) == 2, "the recovered roster must name both helpers, got %+v", recovered.Helpers)
	for _, h := range recovered.Helpers {
		assertTrue(h.KeyEpoch == 2, "the roster must name key epoch 2 for channel %d, got %d", h.ChannelID, h.KeyEpoch)
	}
	fmt.Println("  SecretRecovered names key_epoch 2 for both helpers  ✓")
	owner.proto.Close()

	device := rotating("device")
	defer device.proto.Close()
	_, err = device.proto.Restore(*recovered, 2, 2, nil)
	must(err, "device.Restore")
	for channelID := range helpers {
		assertTrue(storedKeyEpoch(device, channelID) == 2,
			"restore must rebuild channel %d at KeyRing epoch 2, got %d", channelID, storedKeyEpoch(device, channelID))
	}
	fmt.Println("  restore on a fresh device → KeyRing epoch 2 on both channels  ✓")

	_, err = device.proto.Start(protocol.FlowKindProtectSecret, protocol.ProtectSecretParams{
		Secrets: recovered.Secrets,
	})
	must(err, "device.Start(ProtectSecret) after Restore")
	events := pumpMany([]*peer{device, helperA, helperB})
	assertTrue(confirmedCount(events, 3) == 2, "both helpers must confirm v3 from the restored device, got %+v", events)
	for channelID, helper := range helpers {
		assertTrue(storedKeyEpoch(device, channelID) == 3 && storedKeyEpoch(helper, channelID) == 3,
			"channel %d must be at KeyRing epoch 3 on both ends, got device %d, %s %d",
			channelID, storedKeyEpoch(device, channelID), helper.label, storedKeyEpoch(helper, channelID))
	}
	fmt.Println("  the restored device publishes v3 → both helpers confirm, KeyRing epoch 3  ✓")

	fmt.Println("Protocol key rotation test passed.")
}

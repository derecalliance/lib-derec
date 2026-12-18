// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package protocol

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/derecalliance/lib-derec/packages/go/derecpb"
	"github.com/derecalliance/lib-derec/packages/go/internal/native"
)

// Event-type discriminator values, one per wire::Event variant in
// interop/src/events_wire/mod.rs. Compare against Event.Type instead
// of hand-typing the string literal.
const (
	EventTypePairingCompleted          = "PairingCompleted"
	EventTypeReplicaPaired             = "ReplicaPaired"
	EventTypeReplicaSecretReceived     = "ReplicaSecretReceived"
	EventTypeReplicaSecretInstalled    = "ReplicaSecretInstalled"
	EventTypeReplicaVersionConflict    = "ReplicaVersionConflict"
	EventTypeReplicaSecretRefused      = "ReplicaSecretRefused"
	EventTypeReplicaSyncRejected       = "ReplicaSyncRejected"
	EventTypeReplicaSyncFailed         = "ReplicaSyncFailed"
	EventTypeReplicaSyncComplete       = "ReplicaSyncComplete"
	EventTypeReplicaDiscoveryComplete  = "ReplicaDiscoveryComplete"
	EventTypeReplicaRemoved            = "ReplicaRemoved"
	EventTypeReplicaSourceChanged      = "ReplicaSourceChanged"
	EventTypeSelfRemovedFromGroup      = "SelfRemovedFromGroup"
	EventTypeReplicaSecretAcked        = "ReplicaSecretAcked"
	EventTypeShareStored               = "ShareStored"
	EventTypeShareRefused              = "ShareRefused"
	EventTypeShareConfirmed            = "ShareConfirmed"
	EventTypeShareRejected             = "ShareRejected"
	EventTypeSharingComplete           = "SharingComplete"
	EventTypeShareVerified             = "ShareVerified"
	EventTypeShareVerifyInvalid        = "ShareVerifyInvalid"
	EventTypeShareVerifyRejected       = "ShareVerifyRejected"
	EventTypeSecretsDiscovered         = "SecretsDiscovered"
	EventTypeRecoveryShareReceived     = "RecoveryShareReceived"
	EventTypeRecoveryShareRefused      = "RecoveryShareRefused"
	EventTypeRecoveryShareCorrupted    = "RecoveryShareCorrupted"
	EventTypeSecretRecovered           = "SecretRecovered"
	EventTypeRecoveryDisputed          = "RecoveryDisputed"
	EventTypeRecoveryConflict          = "RecoveryConflict"
	EventTypeRecoveryIncomplete        = "RecoveryIncomplete"
	EventTypeUnpaired                  = "Unpaired"
	EventTypeUnpairRejected            = "UnpairRejected"
	EventTypePrePairRejected           = "PrePairRejected"
	EventTypeErrorResponseReceived     = "ErrorResponseReceived"
	EventTypePairingRefused            = "PairingRefused"
	EventTypeChannelInfoUpdated        = "ChannelInfoUpdated"
	EventTypeChannelInfoUpdateRejected = "ChannelInfoUpdateRejected"
	EventTypeActionRequired            = "ActionRequired"
	EventTypeAutoAccepted              = "AutoAccepted"
	EventTypeRequestFailed             = "RequestFailed"
	EventTypeNoOp                      = "NoOp"
	EventTypeMessageIgnored            = "MessageIgnored"
	EventTypePeerNotRestored           = "PeerNotRestored"
	EventTypePeerVersionChanged        = "PeerVersionChanged"
	EventTypePairingStarted            = "PairingStarted"
	EventTypeDiscoveryStarted          = "DiscoveryStarted"
	EventTypeDiscoveryFailed           = "DiscoveryFailed"
	EventTypeProtectSecretStarted      = "ProtectSecretStarted"
	EventTypeProtectSecretFailed       = "ProtectSecretFailed"
	EventTypeVerifySharesStarted       = "VerifySharesStarted"
	EventTypeVerifySharesFailed        = "VerifySharesFailed"
	EventTypeRecoverSecretStarted      = "RecoverSecretStarted"
	EventTypeRecoverSecretFailed       = "RecoverSecretFailed"
	EventTypeUnpairFailed              = "UnpairFailed"
	EventTypeUnpairStarted             = "UnpairStarted"
	EventTypeUpdateChannelInfoStarted  = "UpdateChannelInfoStarted"
	EventTypeUpdateChannelInfoFailed   = "UpdateChannelInfoFailed"
)

// Event is the decoded form of one member of the JSON event array
// DeRecProtocol.Process (and the other flow entry points) receives from
// derec_protocol_process. It mirrors wire::Event in
// interop/src/events_wire/mod.rs field-for-field: wire::Event is
// `#[serde(tag = "type")]` (internally tagged, the Rust variant name as
// the discriminator), so every JSON event object is `{"type": "...",
// ...sibling fields...}` with no nested payload object — Type carries the
// discriminator and every other field is a sibling for whichever variant
// Type names. Fields that do not apply to the current Type are left at
// their Go zero value (or nil, for pointer/slice/map fields) because the
// Rust encoder omits them from the JSON entirely.
//
// u64 identifiers (TraceID, ChannelID, PairingChannelID, PeerReplicaID,
// FromReplicaID, SecretID, the *ReplicaID fields, Synced, Behind,
// FetchedFrom, ShareSecretID) are uint64. The wire carries them as decimal
// strings so JavaScript keeps full precision; decoding parses them back to
// the exact u64 value.
//
// Fields that are `Option<T>` on the Rust side (and therefore genuinely
// absent — not just zero — on some variants) are Go pointers: Version,
// ReplicaID, AuthorReplicaID, HeldAuthorReplicaID, IncomingAuthorReplicaID,
// SenderKind, ShareDescription, ShareSecretID, ShareSize, Subshares, Threshold, UnpairMemo. Weight
// is also a Go pointer, though plain (non-Option) on the Rust side: it is
// carried only by ProtectSecretStarted/ProtectSecretFailed, so every other
// variant must decode it as absent rather than the ambiguous zero value.
// Every other field is a plain value; a variant that does not carry it
// simply leaves it at the zero value, which callers should not read without
// first checking Type.
type Event struct {
	// Type is the wire discriminator — the Rust variant name verbatim
	// (e.g. "PairingCompleted", "ShareStored", "NoOp"). Compare against
	// the EventType* constants above.
	Type string `json:"type"`

	// Every *Started event: the token identifying the round this request
	// belongs to. One token is drawn per Start call, so a fan-out shares it
	// across all of its targets, and the peer echoes it on the response.
	//
	// ActionRequired, MessageIgnored: the correlation token of the inbound
	// request. Always present on ActionRequired.
	TraceID uint64 `json:"trace_id,string"`

	// PairingCompleted, PairingStarted, ShareStored (with Version), and
	// most other channel-scoped events.
	ChannelID             uint64            `json:"channel_id,string"`
	PairingChannelID      uint64            `json:"pairing_channel_id,string"`
	Kind                  SenderKind        `json:"-"`
	PeerCommunicationInfo map[string]string `json:"peer_communication_info"`

	// ReplicaPaired, ReplicaSecretReceived, ReplicaSecretInstalled,
	// ReplicaVersionConflict, ReplicaSecretRefused, ReplicaSecretAcked.
	// SecretID is also set on RecoveryIncomplete: the secret whose recovery
	// closed. FromReplicaID is the member the copy came from: the publisher on a
	// push, the responder on a catch-up.
	PeerReplicaID uint64         `json:"peer_replica_id,string"`
	FromReplicaID uint64         `json:"from_replica_id,string"`
	SecretID      uint64         `json:"secret_id,string"`
	Version       *uint32        `json:"version"`
	Secret        *Secret        `json:"secret"`
	Shares        []ChannelShare `json:"shares"`

	// ProtectSecretStarted, ProtectSecretFailed: the number of subshares
	// sent (or, on Failed, that would have been sent) to this channel, which
	// is also the weight now stored for it — the ProtectSecretParams.Weights
	// entry for it, 1 when the map does not name it, or the stored weight on
	// a publish the library starts on its own.
	Weight *uint32 `json:"weight"`

	// ShareVerified — how many subshares this helper holds for Version: the
	// Subshares of the owner's stored share for this channel and version,
	// not the helper's current weight. nil when that share was stored before
	// the count was recorded. To judge whether a version is recoverable, sum
	// Subshares over its ShareVerified events and compare with their
	// Threshold. If either is nil on any of those events, the result is
	// unknown: a nil count is not 0 or 1.
	Subshares *uint32 `json:"subshares"`

	// ShareVerified — the threshold Version was split with: the Threshold of
	// the same owner share, not the current threshold. nil when that share
	// was stored before the threshold was recorded.
	Threshold *uint32 `json:"threshold"`

	// ReplicaSecretReceived, ReplicaSecretInstalled — the member that
	// published Version; nil when the serving member's snapshot records no
	// author.
	AuthorReplicaID *uint64 `json:"author_replica_id,string"`

	// ReplicaVersionConflict — a member offered a different copy of the
	// version this device holds. HeldAuthorReplicaID is the publisher of the
	// local copy, IncomingAuthorReplicaID the publisher of the offered one
	// (carried in Secret); either is nil when its copy records no author.
	//
	// On this event, or on ReplicaSyncRejected with status VERSION_CONFLICT,
	// do not publish from this device again until the conflict is resolved:
	// any further ProtectSecret is a higher version that every other member
	// applies over its own copy, losing the change it never merged. Get the
	// rival copy (Secret here; after ReplicaSyncRejected, run
	// ReplicaDiscovery), merge, and publish the result once with
	// ProtectSecret.
	HeldAuthorReplicaID     *uint64 `json:"held_author_replica_id,string"`
	IncomingAuthorReplicaID *uint64 `json:"incoming_author_replica_id,string"`

	// ReplicaSecretAcked, ReplicaSyncRejected, ReplicaSecretRefused,
	// ShareRejected, ShareRefused, ShareVerifyRejected, RecoveryShareRefused,
	// UnpairRejected, PrePairRejected, ChannelInfoUpdateRejected,
	// ErrorResponseReceived. Status is the protocol StatusEnum the peer
	// answered with.
	//
	// ErrorResponseReceived is the peer answering a message from this device
	// with an ErrorResponseMessage: it could not process it, typically because
	// the body could not be decoded (FORMAT_ERROR). It is never answered.
	//
	// PairingRefused is this device refusing an inbound PairRequest under a
	// protocol rule (INCOMPATIBLE_PARAMETER_RANGE, REPLICA_ID_CONFLICT or
	// INCOMPATIBLE_PROTOCOL_VERSION), whatever the AutoAccept or
	// AutoRespondOnFailure setting. The requester was sent a PairResponse
	// carrying this Status and Memo, and no channel was created. A
	// PrePairRequest from a peer whose protocol major version this device
	// does not accept is refused the same way, with a PrePairResponse. It is returned by Process, not as an error. Memo is what
	// the requester reads, written from its side; the local reason is in
	// ErrorCode and Message, as on RequestFailed.
	//
	// ReplicaSecretRefused is this device's library refusing a group
	// member's copy of the secret: FORMAT_ERROR (the payload does not decode
	// or is not self-consistent) or VERIFICATION_FAILED (a share map entry
	// does not verify against its commitment). Nothing was written. On a push
	// the publisher was answered with this Status and Memo, which it observes
	// as ReplicaSyncRejected; a copy served by a catch-up is not answered.
	//
	// RecoveryShareRefused is a helper answering a recovery share request
	// with a non-OK Status (e.g. UNKNOWN_SHARE_VERSION) instead of a share.
	// The refusal is not collected — it does not count towards
	// SharesReceived — but it is that helper's answer: it answers that
	// helper's RecoverSecretStarted and counts towards the recovery deciding.
	//
	// ShareRefused is this helper's library refusing an inbound share
	// instead of raising ActionRequired: FORMAT_ERROR (it does not decode),
	// VERIFICATION_FAILED (it does not verify against its commitment),
	// SIZE_LIMIT_EXCEEDED (outside the helper's size range) or
	// VERSION_CONFLICT (a different share is stored at Version). Nothing was
	// stored or removed, and the owner was answered with this Status and
	// Memo, which it observes as ShareRejected. A refusal from the
	// application's own share store does not raise it.
	//
	// ShareRejected carries the helper's own Status and Memo when Reason is
	// ShareRejectReasonRefused. With ShareRejectReasonTimedOut the helper did
	// not answer within Timeouts.SharingRoundSecs, Tick reports it, and Status
	// and Memo carry no answer from it.
	//
	// RequestFailed carries the status and memo this device sent, or would
	// have sent; see Responded below.
	Status derecpb.StatusEnum `json:"status"`
	Memo   string             `json:"memo"`

	// ReplicaSyncRejected, ReplicaSyncFailed, ReplicaRemoved,
	// ReplicaSourceChanged — the member the event is about. The sync events
	// are keyed by replicaID, not channelID, because every member answers on
	// the one group channel.
	//
	// PeerNotRestored — the replica group member Restore wrote no record for
	// (ChannelID is then the group's channel); nil when the entry is a helper,
	// whose channel ChannelID names.
	//
	// PeerVersionChanged — the replica group member the changed version
	// belongs to; nil when the peer is a helper, whose channel ChannelID
	// names.
	ReplicaID *uint64 `json:"replica_id,string"`

	// PeerVersionChanged — the protocol version stored for the peer before
	// and after, as "major.minor". The stored version only ever rises.
	From string `json:"from"`
	To   string `json:"to"`

	// ReplicaSyncFailed — why the member did not receive the sync, one of the
	// ReplicaSyncFailureReason* constants: ReplicaSyncFailureReasonTimedOut
	// when it did not acknowledge within Timeouts.SharingRoundSecs (reported
	// by Tick), ReplicaSyncFailureReasonDispatchFailed when nothing could be
	// sent to it. Error carries the failure, rendered for display.
	//
	// ShareRejected — whether the helper refused (ShareRejectReasonRefused)
	// or did not answer in time (ShareRejectReasonTimedOut), one of the
	// ShareRejectReason* constants.
	//
	// RecoverSecretFailed — why the helper will not contribute a share, one
	// of the RecoverFailureReason* constants. RecoverFailureReasonTimedOut is
	// a helper that did not answer within Timeouts.GetShareResponseSecs,
	// reported by Tick; otherwise the request was never sent. Error carries
	// the failure, rendered for display.
	//
	// MessageIgnored — why the message was dropped, one of the IgnoreReason*
	// constants. The message changed no store and drew no reply.
	// IgnoreReasonPendingVerification means the peer sent it before this
	// device confirmed the channel's fingerprint; confirming does not replay
	// it, so a replica destination calls Start(FlowKindReplicaDiscovery)
	// after VerifyFingerprint succeeds to pull the copy itself. TraceID and
	// ChannelID are set too.
	//
	// VerifySharesFailed — why no verdict was reached for the channel, one of
	// the VerifyFailureReason* constants. Error carries the underlying cause.
	//
	// PeerNotRestored — why Restore wrote no channel for a roster entry, one
	// of the NotRestoredReason* constants. Every other entry and the
	// user-secret snapshot were restored. The peer itself is untouched — a
	// helper still holds its share — and pairing with it again makes it
	// reachable.
	//
	// RecoveryShareCorrupted — why a helper's share was set aside, one of the
	// CorruptionReason* constants. CorruptionReasonMalformed and
	// CorruptionReasonInvalidProof are judged as the share arrives;
	// CorruptionReasonForged (its group reconstructs under one key but not
	// to a secret, or a single share reconstructs alone) is reported with the
	// recovery's decision, once per helper. The share does not count towards
	// SharesReceived and never blocks the recovery. An honest helper never
	// sends one, so the application may treat it as a sign of a damaged or
	// compromised helper, e.g. offer to unpair it. A share that only
	// disagrees with the others is never reported here: it is a dispute, not
	// evidence against its helper, and lands in DisputedBy. ChannelID and
	// Version are set too, and the event answers that helper's
	// RecoverSecretStarted.
	Reason string `json:"reason"`

	// ReplicaSyncComplete. Synced acknowledged; Behind refused, timed out, or
	// were unreachable. Behind is the application's retry list — the library
	// keeps no durable per-member sync state.
	Synced []uint64 `json:"synced"`
	Behind []uint64 `json:"behind"`

	// ReplicaDiscoveryComplete. LocalVersion is what this device held when the
	// catch-up ran, GroupVersion the newest any member reported, and
	// FetchedFrom names the member the state was pulled from — nil when this
	// device was already current, in which case no hydration event follows.
	LocalVersion *uint32 `json:"local_version"`
	GroupVersion *uint32 `json:"group_version"`
	FetchedFrom  *uint64 `json:"fetched_from,string"`

	// SharingComplete. These counts describe helpers only.
	//
	// A mixed round waits for the replica leg: the counts are known the
	// instant the helpers answer, but the event is withheld until every
	// replica member has also acknowledged, refused, or timed out. One
	// unreachable member therefore delays it by up to the configured timeout,
	// which is easy to mistake for a hang. Nothing is lost — the round always
	// terminates, and a silent member lands in ReplicaSyncComplete's Behind
	// rather than failing it. Drive per-helper progress from ShareConfirmed
	// instead; a helpers-only round is unaffected.
	ConfirmedCount uint32 `json:"confirmed_count"`
	FailedCount    uint32 `json:"failed_count"`
	ThresholdMet   bool   `json:"threshold_met"`

	// SecretsDiscovered.
	Secrets []DiscoveredSecret `json:"secrets"`

	// RecoveryShareReceived, RecoveryIncomplete. RecoveryShareReceived also
	// sets ShareSize (see the ActionRequired fields below): the length in
	// bytes of the share just collected. Recovery sets no size limit on a
	// share; show the owner each share's size, and the helpers'
	// communication info from the recovered secret, before calling Restore.
	//
	// A recovery reconstructs nothing until every helper it asked has
	// answered (a share, a refusal or a corrupted share), or the
	// get_share_response timeout has passed since the requests went out —
	// each silent helper is then reported as RecoverSecretFailed with Reason
	// RecoverFailureReasonTimedOut. It then decides exactly once: SecretRecovered (one secret
	// reconstructs and every collected share is part of it),
	// RecoveryDisputed (one secret reconstructs, but other helpers hold valid
	// shares of a different split that does not), RecoveryConflict (two or
	// more different secrets reconstruct) or RecoveryIncomplete (nothing
	// reconstructs; the recovery is closed, start it again to retry). Version
	// is set on the last three, and SecretID on RecoveryIncomplete.
	SharesReceived uint32 `json:"shares_received"`

	// RecoveryConflict — every secret that reconstructs, each with the
	// helpers whose shares rebuild it. The library never picks: involve the
	// owner, and pass the candidate they confirm to Restore.
	Candidates []RecoveryCandidate `json:"candidates"`

	// RecoveryDisputed — Secret is the one secret that reconstructs,
	// SupportedBy the helpers whose shares rebuild it. Either side can be the
	// owner's: colluding helpers can forge a complete split, and the honest
	// ones may be too few to reconstruct theirs. Show the owner what Secret
	// holds and who stands on each side, and pass it to Restore only once
	// they confirm it.
	//
	// RecoveryDisputed, RecoveryConflict — DisputedBy are the helpers whose
	// valid shares belong to no secret that reconstructs.
	SupportedBy []RecoveryHelper `json:"supported_by"`
	DisputedBy  []RecoveryHelper `json:"disputed_by"`

	// DiscoveryFailed, ProtectSecretFailed,
	// VerifySharesFailed, RecoverSecretFailed, UnpairFailed,
	// UpdateChannelInfoFailed, ReplicaSyncFailed.
	Error string `json:"error"`

	// Unpaired — whether both sides agreed to the unpair: the peer answered
	// OK on the initiator, or this device answered OK on the responder. false
	// when no acknowledgement was asked for, when it timed out, or when the
	// peer refused the teardown of a recovery channel by Restore.
	Acknowledged bool `json:"acknowledged"`

	// RequestFailed — a request that arrived on an authenticated channel
	// failed while it was being handled. Every such request is owed exactly
	// one response. Reported instead of an error from Process or Accept, so
	// the call's other events are kept.
	//
	//   - ActionKind: the type of the request that failed, one of the
	//     ActionKind* constants; ActionKindFailed for a body that could not
	//     be decoded or a request the channel cannot carry.
	//   - Responded: true when the response was handed to the transport.
	//   - Status: the StatusEnum value that was sent, or would have been.
	//   - Memo: the memo sent with Status, or that would have been;
	//     wire-safe, never the local error text. Reject(Action, Status, Memo)
	//     sends the response AutoRespondOnFailure would have sent.
	//   - ErrorCode: the error's stable code name, as derec.Error.CodeName
	//     reports it.
	//   - Message: local description of the failure, never sent to the peer.
	//   - Action: present only when Responded is false and the request can
	//     still be answered — the same opaque token ActionRequired carries.
	//     Pass it to Reject to send the response; Accept refuses it. It is
	//     nil when Reject could never answer it: a request on a replica
	//     group channel that names no member, which has no reply target, or,
	//     with AutoRespondOnFailure off, a replica copy that hands this device
	//     the group key and fails before that key is stored. Resolve each
	//     token once: the library is stateless, so rejecting the same token
	//     twice sends two responses.
	//
	// PairingRefused also sets ErrorCode (incompatible_parameter_range,
	// replica_id_conflict, incompatible_protocol_version or
	// communication_info_rejected) and Message, the
	// local description of the refusal, never sent to the requester.
	Responded bool   `json:"responded"`
	ErrorCode string `json:"error_code"`
	Message   string `json:"message"`

	// ActionRequired, AutoAccepted, RequestFailed. Action is the opaque
	// pending action to pass back to Accept/Reject verbatim; ActionKind is one
	// of the ActionKind* constants. The remaining fields are ActionRequired only and
	// set per ActionKind:
	//
	//   - SenderKind: Pairing.
	//   - Version, ShareSecretID: StoreShare, VerifyShare, GetShare (on
	//     GetShare they name the share being asked for).
	//   - ShareDescription, ShareSize: StoreShare. ShareSize is the length in
	//     bytes of the share the helper would store — what a size or quota
	//     decision is made on. ShareSize is also set, outside ActionRequired,
	//     on RecoveryShareReceived.
	//   - UnpairMemo: Unpair — the peer's memo.
	//   - UpdatedCommunicationInfo: UpdateChannelInfo — the map the peer is
	//     replacing its stored communication info with. nil means the update
	//     leaves it unchanged; a non-nil empty map means it clears it.
	//   - UpdatedTransports: UpdateChannelInfo — the endpoints the peer is
	//     moving to; nil when the update leaves its endpoints unchanged.
	Action                   []byte            `json:"action"`
	ActionKind               string            `json:"action_kind"`
	SenderKind               *SenderKind       `json:"-"`
	ShareDescription         *string           `json:"share_description"`
	ShareSecretID            *uint64           `json:"share_secret_id,string"`
	ShareSize                *uint64           `json:"share_size"`
	UnpairMemo               *string           `json:"unpair_memo"`
	UpdatedCommunicationInfo map[string]string `json:"updated_communication_info"`
	UpdatedTransports        []EndpointJSON    `json:"updated_transports"`
}

// The label vocabulary for Event.ActionKind, one value per pending-action
// kind the protocol can raise. Compare against these
// rather than writing the string literal — they match the Rust
// PendingActionKind discriminants one-for-one.
const (
	ActionKindPairing           = "Pairing"
	ActionKindPrePair           = "PrePair"
	ActionKindStoreShare        = "StoreShare"
	ActionKindVerifyShare       = "VerifyShare"
	ActionKindDiscovery         = "Discovery"
	ActionKindGetShare          = "GetShare"
	ActionKindUnpair            = "Unpair"
	ActionKindUpdateChannelInfo = "UpdateChannelInfo"
	// ActionKindFailed: a body that could not be decoded or a request the
	// channel cannot carry (RequestFailed only).
	ActionKindFailed = "Failed"
)

// The label vocabulary for Event.Reason on a MessageIgnored event. Matches
// the Rust IgnoreReason discriminants one-for-one.
const (
	IgnoreReasonPendingVerification = "PendingVerification"
	IgnoreReasonExpired             = "Expired"
	IgnoreReasonTimestampMismatch   = "TimestampMismatch"
	IgnoreReasonStaleResponse       = "StaleResponse"
	// IgnoreReasonSuperseded: a StoreShareRequest for a version older than
	// the newest one this helper stores on the channel, and not stored
	// itself. It is not stored and not answered.
	IgnoreReasonSuperseded = "Superseded"
	// IgnoreReasonProtocolVersionTooOld: the envelope names a protocol
	// version below MinProtocolVersion. Nothing is decrypted, stored or
	// answered.
	IgnoreReasonProtocolVersionTooOld = "ProtocolVersionTooOld"
	// IgnoreReasonProtocolVersionMismatch: the protocol version copied into
	// the encrypted payload differs from the envelope's. Nothing is stored or
	// answered.
	IgnoreReasonProtocolVersionMismatch = "ProtocolVersionMismatch"
	// IgnoreReasonKeyUnavailable: the envelope's sequence names an epoch
	// whose channel key this device cannot obtain. Nothing is decrypted and
	// no state changes.
	IgnoreReasonKeyUnavailable = "KeyUnavailable"
)

// The label vocabulary for Event.Reason on a PeerNotRestored event. Matches
// the Rust NotRestoredReason discriminants one-for-one.
const (
	// NotRestoredReasonNoTransports: the recovered roster names no endpoint
	// for the peer.
	NotRestoredReasonNoTransports = "NoTransports"
	// NotRestoredReasonReplicaGroupDropped: the entry is a member of the
	// recovered replica group, and Restore never carries a group forward.
	// Restoring means the owner lost its devices; any it still has join this
	// one again by pairing, and the rest are cut off from the helpers when
	// the old helper channels are retired. The member's name and role are in
	// the recovered Secret's Replicas, from the communication info it
	// advertised when it paired.
	NotRestoredReasonReplicaGroupDropped = "ReplicaGroupDropped"
)

// The label vocabulary for Event.Reason on a RecoveryShareCorrupted event.
// Matches the Rust CorruptionReason discriminants one-for-one.
const (
	// CorruptionReasonMalformed: the response carries no decodable share for
	// the requested secret and version.
	CorruptionReasonMalformed = "Malformed"
	// CorruptionReasonInvalidProof: the share fails its own Merkle proof,
	// e.g. a value altered after it was split.
	CorruptionReasonInvalidProof = "InvalidProof"
	// CorruptionReasonForged: the share's group reconstructs under one key,
	// but not to a secret, or a single share reconstructs alone. Neither
	// happens with an honest split.
	CorruptionReasonForged = "Forged"
)

// The label vocabulary for Event.Reason on a VerifySharesFailed event.
// Matches the Rust VerifyFailureReason discriminants one-for-one.
const (
	// VerifyFailureReasonNoSharedKey: the channel has no shared key to
	// challenge the helper with.
	VerifyFailureReasonNoSharedKey = "NoSharedKey"
	// VerifyFailureReasonNoProof: no stored proof exists for the version
	// being verified.
	VerifyFailureReasonNoProof = "NoProof"
	// VerifyFailureReasonDispatchFailed: the challenge could not be sent to
	// the helper.
	VerifyFailureReasonDispatchFailed = "DispatchFailed"
)

// The label vocabulary for Event.Reason on a RecoverSecretFailed event.
// Matches the Rust RecoverFailureReason discriminants one-for-one.
const (
	// RecoverFailureReasonNoSharedKey: the channel has no shared key to
	// encrypt the request to the helper with; nothing is sent.
	RecoverFailureReasonNoSharedKey = "NoSharedKey"
	// RecoverFailureReasonDispatchFailed: the request could not be prepared
	// or sent to the helper.
	RecoverFailureReasonDispatchFailed = "DispatchFailed"
	// RecoverFailureReasonTimedOut: the helper did not answer within
	// Timeouts.GetShareResponseSecs.
	RecoverFailureReasonTimedOut = "TimedOut"
)

// The label vocabulary for Event.Reason on a ShareRejected event. Matches
// the Rust ShareRejectReason discriminants one-for-one.
const (
	// ShareRejectReasonRefused: the helper answered with a non-OK status;
	// Status and Memo are its answer.
	ShareRejectReasonRefused = "Refused"
	// ShareRejectReasonTimedOut: the helper did not answer within
	// Timeouts.SharingRoundSecs.
	ShareRejectReasonTimedOut = "TimedOut"
)

// The label vocabulary for Event.Reason on a ReplicaSyncFailed event.
// Matches the Rust ReplicaSyncFailureReason discriminants one-for-one.
const (
	// ReplicaSyncFailureReasonDispatchFailed: nothing could be sent to the
	// member; Error names the transport or encoding failure.
	ReplicaSyncFailureReasonDispatchFailed = "DispatchFailed"
	// ReplicaSyncFailureReasonTimedOut: the member did not acknowledge within
	// Timeouts.SharingRoundSecs.
	ReplicaSyncFailureReasonTimedOut = "TimedOut"
)

// Secret mirrors SecretWire in wire.rs — the typed secret snapshot carried
// by ReplicaSecretReceived and SecretRecovered.
//
// Secrets reuses the UserSecret type stores.go already aliases from
// internal/native (ID/Name/Data) rather than declaring a duplicate —
// wire.rs's UserSecret DTO has the identical shape. That type carries
// explicit `json:"id"`/`"name"`/`"data"` tags that match the wire field
// names, so it decodes this event's secrets directly.
//
// Threshold is the threshold the secret was split with, nil when the roster
// records none. Restore writes it into UserSecrets.Threshold, so the next
// publish splits at the same threshold; to change it, pass
// ProtectSecretParams.Threshold on Start.
type Secret struct {
	Helpers   []Helper     `json:"helpers"`
	Secrets   []UserSecret `json:"secrets"`
	Replicas  *Replicas    `json:"replicas"`
	Threshold *uint32      `json:"threshold"`
}

// MarshalJSON implements json.Marshaler. Secret decodes with the default
// unmarshaler (the `json` tags above already match wire.rs's SecretWire
// field-for-field), but re-marshaling it — e.g. to build Restore's
// recovered_secret params — needs the Replicas and Threshold fields omitted
// when nil (mirroring `#[serde(skip_serializing_if = "Option::is_none")]` on
// SecretWire) rather than emitted as a JSON null. Helpers/Secrets
// are normalized to non-nil so a nil slice marshals as `[]`, not `null` —
// Rust's `helpers`/`secrets` fields are plain (non-Option) Vecs and would
// reject a null.
func (s Secret) MarshalJSON() ([]byte, error) {
	helpers := s.Helpers
	if helpers == nil {
		helpers = []Helper{}
	}
	secrets := s.Secrets
	if secrets == nil {
		secrets = []UserSecret{}
	}
	return json.Marshal(struct {
		Helpers   []Helper     `json:"helpers"`
		Secrets   []UserSecret `json:"secrets"`
		Replicas  *Replicas    `json:"replicas,omitempty"`
		Threshold *uint32      `json:"threshold,omitempty"`
	}{
		Helpers:   helpers,
		Secrets:   secrets,
		Replicas:  s.Replicas,
		Threshold: s.Threshold,
	})
}

// RecoveryCandidate mirrors RecoveryCandidateWire in wire.rs — one secret a
// RecoveryConflict reconstructs. Secret has the same shape as
// SecretRecovered's, so a chosen candidate is passed to Restore the same way.
// SupportedBy are the helpers whose shares rebuild it.
type RecoveryCandidate struct {
	Secret      Secret           `json:"secret"`
	SupportedBy []RecoveryHelper `json:"supported_by"`
}

// RecoveryHelper mirrors RecoveryHelperWire in wire.rs — one helper on a side
// of a RecoveryDisputed or RecoveryConflict. CommunicationInfo is what the
// helper advertised when it paired, read from its channel record, so the
// application can tell the owner who is on each side; it is absent from the
// wire when empty.
type RecoveryHelper struct {
	ChannelID         uint64            `json:"channel_id,string"`
	CommunicationInfo map[string]string `json:"communication_info,omitempty"`
}

// Replicas mirrors ReplicasWire in wire.rs — the full member roster plus
// the two things every member shares: one channel and one 32-byte group
// key. Present on Secret only when the secret_id has a replica setup.
//
// Members includes the writer and the source: the roster names its source
// by Role, so a reader can identify where the secret originated without a
// separate field.
type Replicas struct {
	ChannelID uint64    `json:"channel_id,string"`
	Members   []Replica `json:"members"`
	SharedKey []byte    `json:"shared_key"`
	// KeyEpoch is the epoch of SharedKey on the group channel. Zero is left
	// out of the JSON, which restore reads as 0.
	KeyEpoch uint32 `json:"key_epoch,omitempty"`
}

// MarshalJSON implements json.Marshaler, encoding SharedKey as the JSON
// number array serde_json's default Vec<u8> representation produces (see
// native.JSONByteArray) rather than Go's default base64 string. Replicas is
// normalized to non-nil so a nil slice marshals as `[]`, not `null` —
// Rust's `replicas` field is a plain (non-Option) Vec and would reject a
// null.
func (r Replicas) MarshalJSON() ([]byte, error) {
	members := r.Members
	if members == nil {
		members = []Replica{}
	}
	return json.Marshal(struct {
		ChannelID uint64               `json:"channel_id,string"`
		Members   []Replica            `json:"members"`
		SharedKey native.JSONByteArray `json:"shared_key"`
		KeyEpoch  uint32               `json:"key_epoch,omitempty"`
	}{
		ChannelID: r.ChannelID,
		Members:   members,
		SharedKey: native.JSONByteArray(r.SharedKey),
		KeyEpoch:  r.KeyEpoch,
	})
}

// EndpointJSON is one advertised address — in the recovered-secret roster
// and in ActionRequired.UpdatedTransports: URI plus the protocol
// discriminant, so nothing is inferred from a scheme. On the wire the
// protocol travels as its name ("https", "grpc"); the name/discriminant
// mapping is the library's.
type EndpointJSON struct {
	URI      string `json:"uri"`
	Protocol int32  `json:"protocol"`
}

type endpointWire struct {
	URI      string `json:"uri"`
	Protocol string `json:"protocol"`
}

// MarshalJSON implements json.Marshaler, writing Protocol as its name.
func (e EndpointJSON) MarshalJSON() ([]byte, error) {
	name, ok := native.TransportProtocolName(e.Protocol)
	if !ok {
		return nil, fmt.Errorf("protocol: no transport protocol with discriminant %d", e.Protocol)
	}
	return json.Marshal(endpointWire{URI: e.URI, Protocol: name})
}

// UnmarshalJSON implements json.Unmarshaler, reading Protocol from its name.
// A name the library does not define is an error.
func (e *EndpointJSON) UnmarshalJSON(data []byte) error {
	var w endpointWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	d, ok := native.TransportProtocolDiscriminant(w.Protocol)
	if !ok {
		return fmt.Errorf("protocol: unknown transport protocol %q", w.Protocol)
	}
	*e = EndpointJSON{URI: w.URI, Protocol: d}
	return nil
}

// Helper mirrors the Helper wire DTO in wire.rs — one entry of Secret's
// helper roster.
//
// Weight is the number of Shamir subshares the helper received in the round
// that wrote the roster. Restore writes it into the helper's
// HelperChannel.Weight, so the next publish gives it the same count. A zero
// Weight is left out of the JSON, which restore reads as 1, as it does an
// omitted weight in every other SDK.
type Helper struct {
	ChannelID         uint64            `json:"channel_id,string"`
	Transports        []EndpointJSON    `json:"transports"`
	SharedKey         []byte            `json:"shared_key"`
	CommunicationInfo map[string]string `json:"communication_info"`
	Weight            uint32            `json:"weight"`
	// KeyEpoch is the epoch of SharedKey on the helper's channel. Restore
	// rebuilds the channel's key at this epoch. Zero is left out of the
	// JSON, which restore reads as 0.
	KeyEpoch uint32 `json:"key_epoch,omitempty"`
}

// MarshalJSON implements json.Marshaler: SharedKey as a JSON number array
// (see native.JSONByteArray) instead of Go's default base64 string, and
// CommunicationInfo omitted when nil rather than emitted as a JSON null —
// matching the Helper wire DTO's `#[serde(skip_serializing_if =
// "Option::is_none")]` on communication_info.
func (h Helper) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ChannelID         uint64               `json:"channel_id,string"`
		Transports        []EndpointJSON       `json:"transports"`
		SharedKey         native.JSONByteArray `json:"shared_key"`
		CommunicationInfo map[string]string    `json:"communication_info,omitempty"`
		Weight            uint32               `json:"weight,omitempty"`
		KeyEpoch          uint32               `json:"key_epoch,omitempty"`
	}{
		ChannelID:         h.ChannelID,
		Transports:        h.Transports,
		SharedKey:         native.JSONByteArray(h.SharedKey),
		CommunicationInfo: h.CommunicationInfo,
		Weight:            h.Weight,
		KeyEpoch:          h.KeyEpoch,
	})
}

// Replica mirrors the Replica wire DTO in wire.rs — one member of Secret's
// replica group. Exactly one member of a group has Role ReplicaRoleSource.
type Replica struct {
	ReplicaID         uint64            `json:"replica_id,string"`
	Transports        []EndpointJSON    `json:"transports"`
	Role              ReplicaRole       `json:"role"`
	CommunicationInfo map[string]string `json:"communication_info"`
}

// MarshalJSON implements json.Marshaler, omitting CommunicationInfo when
// nil rather than emitting a JSON null — matching the Replica wire DTO's
// `#[serde(skip_serializing_if = "Option::is_none")]` on
// communication_info. Replica has no []byte fields, so this exists purely
// for the omitempty behavior, not a number-array encoding.
func (r Replica) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ReplicaID         uint64            `json:"replica_id,string"`
		Transports        []EndpointJSON    `json:"transports"`
		Role              ReplicaRole       `json:"role"`
		CommunicationInfo map[string]string `json:"communication_info,omitempty"`
	}{
		ReplicaID:         r.ReplicaID,
		Transports:        r.Transports,
		Role:              r.Role,
		CommunicationInfo: r.CommunicationInfo,
	})
}

// ChannelShare mirrors the Share wire DTO in wire.rs (renamed here to
// avoid colliding with the store-facing Share type in stores.go, which
// mirrors a different Rust type) — one helper's committed share bytes, as
// carried by ReplicaSecretReceived.
type ChannelShare struct {
	ChannelID      uint64 `json:"channel_id,string"`
	CommittedShare []byte `json:"committed_share"`
}

// DiscoveredSecret mirrors the DiscoveredSecret wire DTO in wire.rs — one
// secret_id's stored versions, as reported by a Helper in response to a
// Discovery flow.
type DiscoveredSecret struct {
	SecretID uint64              `json:"secret_id,string"`
	Versions []DiscoveredVersion `json:"versions"`
}

// DiscoveredVersion mirrors the DiscoveredVersion wire DTO in wire.rs.
type DiscoveredVersion struct {
	Version     uint32 `json:"version"`
	Description string `json:"description"`
	// ChannelID is the channel this version's share is stored on, which on
	// a recovery channel names the old channel it replaces.
	ChannelID uint64 `json:"channel_id,string"`
}

// UnmarshalJSON implements json.Unmarshaler. Every field decodes through
// its json tag except Synced and Behind, which the wire carries as arrays of
// decimal strings the `,string` option cannot express for a slice, and Kind
// and SenderKind, which the wire carries as the derec_proto::SenderKind
// numeric value.
func (e *Event) UnmarshalJSON(data []byte) error {
	type plain Event
	aux := struct {
		*plain
		Synced     []decimalU64 `json:"synced"`
		Behind     []decimalU64 `json:"behind"`
		Kind       int32        `json:"kind"`
		SenderKind *int32       `json:"sender_kind"`
	}{plain: (*plain)(e)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	e.Synced = decimalU64s(aux.Synced)
	e.Behind = decimalU64s(aux.Behind)
	e.Kind = SenderKind(aux.Kind)
	if aux.SenderKind != nil {
		sk := SenderKind(*aux.SenderKind)
		e.SenderKind = &sk
	}
	return nil
}

// decimalU64 is a u64 carried on the wire as a decimal string.
type decimalU64 uint64

func (d *decimalU64) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return fmt.Errorf("protocol: id %q is not a decimal u64: %w", s, err)
	}
	*d = decimalU64(v)
	return nil
}

func decimalU64s(in []decimalU64) []uint64 {
	if in == nil {
		return nil
	}
	out := make([]uint64, len(in))
	for i, v := range in {
		out[i] = uint64(v)
	}
	return out
}

// decodeEvents parses the UTF-8 JSON array emitted by
// derec_protocol_process (and the other flow entry points) into typed
// events. Every Event field has a json tag matching wire::Event's serde
// output, so a plain unmarshal into []Event is sufficient — no manual
// per-variant dispatch is needed; an unrecognized/NoOp object decodes into
// an Event whose only populated field is Type.
func decodeEvents(data []byte) ([]Event, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var events []Event
	if err := json.Unmarshal(data, &events); err != nil {
		return nil, err
	}
	return events, nil
}

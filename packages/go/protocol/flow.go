// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/derecalliance/lib-derec/packages/go/derecpb"
	"github.com/derecalliance/lib-derec/packages/go/internal/native"
)

// FlowKind selects which flow Start dispatches. Values match the numeric
// constants in library/src/interop/ffi/protocol/flow.rs.
type FlowKind uint32

const (
	FlowKindPairing           FlowKind = 0
	FlowKindDiscovery         FlowKind = 1
	FlowKindProtectSecret     FlowKind = 2
	FlowKindVerifyShares      FlowKind = 3
	FlowKindRecoverSecret     FlowKind = 4
	FlowKindUnpair            FlowKind = 5
	FlowKindUpdateChannelInfo FlowKind = 6
	// FlowKindReplicaDiscovery asks the replica group whether this device is behind
	// and catches up if it is. Replica-only, and takes no params.
	FlowKindReplicaDiscovery FlowKind = 7
	// FlowKindUnpairReplica removes a member from the replica group.
	// Replica-only: naming this device is a voluntary departure, naming
	// another is an eviction.
	FlowKindUnpairReplica FlowKind = 8
)

// targetKind discriminates Target's three wire shapes. The zero value
// (targetAll) is what the Target zero value carries, so an unconstructed
// Target{} is equivalent to TargetAll() — matching parse_target's
// #[serde(default)] None-means-All behavior.
type targetKind int

const (
	targetAll targetKind = iota
	targetOne
	targetMany
)

// Target selects which channels a fan-out flow (Discovery, VerifyShares,
// UpdateChannelInfo) addresses. The zero value is equivalent to TargetAll.
// Construct via TargetAll, TargetOne, or TargetMany.
type Target struct {
	kind targetKind
	ids  []uint64
}

// TargetAll addresses every paired channel.
func TargetAll() Target { return Target{kind: targetAll} }

// TargetOne addresses a single channel.
func TargetOne(channelID uint64) Target {
	return Target{kind: targetOne, ids: []uint64{channelID}}
}

// TargetMany addresses an explicit set of channels. Note this is distinct
// from TargetAll even when called with zero ids — Rust's parse_target
// resolves an empty array to zero channels, not "every channel".
func TargetMany(channelIDs ...uint64) Target {
	return Target{kind: targetMany, ids: channelIDs}
}

// MarshalJSON implements json.Marshaler, producing the wire shape
// parse_target in library/src/interop/ffi/protocol/flow.rs expects: null for
// TargetAll, a decimal-string for TargetOne, an array of decimal-strings
// for TargetMany.
func (t Target) MarshalJSON() ([]byte, error) {
	switch t.kind {
	case targetOne:
		return json.Marshal(strconv.FormatUint(t.ids[0], 10))
	case targetMany:
		strs := make([]string, len(t.ids))
		for i, id := range t.ids {
			strs[i] = strconv.FormatUint(id, 10)
		}
		return json.Marshal(strs)
	default:
		return []byte("null"), nil
	}
}

// PairingParams are the parameters for FlowKindPairing.
type PairingParams struct {
	// Kind is the local party's role in the handshake, e.g.
	// SenderKindHelper. Crosses to the library as its
	// derec_proto::SenderKind numeric value.
	Kind SenderKind
	// Contact is the prost-encoded ContactMessage received out-of-band
	// (the peer's CreatedContact.ContactBytes from CreateContact).
	Contact []byte
	// PeerCommunicationInfo is this node's communication_info to publish
	// to the peer during the handshake. Optional.
	PeerCommunicationInfo map[string]string
}

type pairingParamsWire struct {
	Kind                  int32                `json:"kind"`
	Contact               native.JSONByteArray `json:"contact"`
	PeerCommunicationInfo map[string]string    `json:"peer_communication_info,omitempty"`
}

// DiscoveryParams are the parameters for FlowKindDiscovery.
type DiscoveryParams struct {
	Target Target
}

type discoveryParamsWire struct {
	Target Target `json:"target"`
}

// ProtectSecretParams are the parameters for FlowKindProtectSecret. The
// target set is the protocol's full roster of paired Owner->Helper and
// Source->ReplicaDestination channels; it is not carried on the params.
type ProtectSecretParams struct {
	Secrets []UserSecret
	// Description is optional; nil omits it (matches the Rust side's
	// Option<String> None), a non-nil pointer — including one to an
	// empty string — sets it explicitly.
	Description *string
	// Weights maps a paired channel id to how many subshares that
	// channel should hold. The map is the full assignment, not a patch: a
	// paired helper absent from it holds one subshare. The resolved weights
	// are stored on each HelperChannel.Weight. nil omits the field entirely.
	//
	// Weights are the user's choice. Before Start, show the user each paired
	// helper's current weight, pre-filled from your ChannelStore (the stored
	// HelperChannel.Weight), and pass the user's final choice as the whole
	// map. Reading the stored weights first is the normal flow. Every other
	// Start the app makes, such as a republish after editing the secrets or
	// the follow-up after Restore, must pass the stored weights unchanged: a
	// helper left out returns to 1, which silently undoes the user's choice.
	// Only the publishes the library starts on its own (after pairing, after
	// a fingerprint is confirmed) reuse the stored weights by themselves.
	//
	// A stored weight the round's threshold does not allow fails the
	// publishes the library starts on its own with derec.CodeInvalidWeight,
	// before anything is sent: Process returns a *ProcessError whose Events
	// keep the message's events, PairingCompleted included; Accept returns
	// an error after the pairing has completed and its response was sent,
	// without returning PairingCompleted; VerifyFingerprint returns an error
	// after the promotion, which stands, and a retry returns true and
	// publishes nothing. Call Start with valid weights to publish.
	//
	// When the paired helpers' resolved total is below the round's threshold
	// (see Threshold), Start skips the split: no helper is sent anything, so no
	// EventTypeProtectSecretStarted / EventTypeProtectSecretFailed comes back
	// for one. A paired replica still gets its usual secret-only copy and
	// events; with none paired, Start returns no events at all — this is not
	// an error. The version still advances and the secrets/description are
	// saved as the latest snapshot, so the next publish that reaches
	// threshold shares it. Sum the weights about to be assigned against the
	// threshold beforehand, or count the returned helper events afterward,
	// to detect the case.
	Weights map[uint64]uint32
	// Threshold is the threshold this round splits at: the number of
	// distinct subshares that reconstruct this version. nil keeps the stored
	// threshold (UserSecrets.Threshold), or DeRecProtocolConfig.Threshold
	// when none is stored; a value changes it, and the new threshold is stored
	// with this round. Leave it nil on the follow-up after Restore, which has
	// already put the recovered threshold back. Publishes the library starts
	// on its own always use the stored threshold.
	//
	// The resolved threshold must be at least 2 (derec.CodeInvalidThreshold),
	// above every resolved weight (derec.CodeInvalidWeight), and no greater
	// than a MaxSubshares cap (derec.CodeInvalidInput). Each check runs
	// before anything is written or sent.
	Threshold *uint32
}

type protectSecretParamsWire struct {
	Secrets     []UserSecret `json:"secrets"`
	Description *string      `json:"description,omitempty"`
	// Weights marshals a map[uint64]uint32 directly: encoding/json renders
	// integer map keys as decimal-string JSON object keys, matching the
	// wire's `HashMap<String, u32>` shape without a separate wire type.
	Weights   map[uint64]uint32 `json:"weights,omitempty"`
	Threshold *uint32           `json:"threshold,omitempty"`
}

// VerifySharesParams are the parameters for FlowKindVerifyShares.
type VerifySharesParams struct {
	SecretID uint64
	Version  uint32
	Target   Target
}

type verifySharesParamsWire struct {
	SecretID string `json:"secret_id"`
	Version  uint32 `json:"version"`
	Target   Target `json:"target"`
}

// RecoverSecretParams are the parameters for FlowKindRecoverSecret.
type RecoverSecretParams struct {
	SecretID uint64
	Version  uint32
}

type recoverSecretParamsWire struct {
	SecretID string `json:"secret_id"`
	Version  uint32 `json:"version"`
}

// UnpairParams are the parameters for FlowKindUnpair.
//
// With LinkedChannelID set, the request still travels on ChannelID but asks
// the helper to unpair that older channel instead, keeping ChannelID. This is
// how a restored owner that kept its recovery channel retires the channel it
// used before: the helper accepts only when the older channel is linked to
// ChannelID and a share is already stored on ChannelID, so publish on the
// kept channel first. Every event of the flow — UnpairStarted, Unpaired,
// UnpairRejected — names the older channel, and ChannelID is never set to
// Unpairing.
type UnpairParams struct {
	// ChannelID is the channel the request travels on.
	ChannelID uint64
	// Memo is optional; nil omits it.
	Memo *string
	// LinkedChannelID is the older channel to unpair instead of ChannelID;
	// nil unpairs ChannelID itself. Naming ChannelID here fails with
	// derec.CodeInvalidInput.
	LinkedChannelID *uint64
}

type unpairParamsWire struct {
	ChannelID       string  `json:"channel_id"`
	Memo            *string `json:"memo,omitempty"`
	LinkedChannelID *string `json:"linked_channel_id,omitempty"`
}

// TransportProtocolParam is a transport endpoint: an entry of
// DeRecProtocolConfig.OwnTransports, of SetOwnTransports, and of
// UpdateChannelInfoParams. In the canonical config JSON it is
// {"uri": ..., "protocol": ...}, protocol written as its lowercase name.
type TransportProtocolParam struct {
	URI      string
	Protocol int32
}

// ReplicaDiscoveryParams carries nothing: the group and this device's own
// version are both read from the stores.
//
// Declared so every FlowKind has a params type, matching dotnet's
// ReplicaDiscoveryParams and the TypeScript `Record<string, never>`. Start
// also accepts nil for this flow.
type ReplicaDiscoveryParams struct{}

// UnpairReplicaParams are the parameters for FlowKindUnpairReplica.
// ReplicaID names the member being removed — this device for a voluntary
// departure, another for an eviction. A ReplicaID that names no current
// member is rejected rather than silently doing nothing.
//
// Start tells every member, the departing one included. Removing another
// member drops it on this device at once, with any key only it used, and
// emits EventTypeReplicaRemoved. Removing this device keeps its own row out of
// the roster, then drops this device's whole secret_id partition and emits
// EventTypeSelfRemovedFromGroup. Either way Start then publishes the latest
// snapshot, or an empty payload when there is none, with a roster that omits
// the member; the events of that round follow, as for
// FlowKindProtectSecret. The application does not publish anything itself to
// complete a removal.
//
// The departing member is on no distribution list from then on: it receives
// nothing more. Every other member flags it when told and drops it, with
// EventTypeReplicaRemoved, once that roster arrives. Absence from a roster
// alone never removes anyone. When this device removes itself, the remaining
// members acknowledge the publish after it has dropped the group channel;
// Process fails those acknowledgements with an unknown-channel error, which
// the application can disregard.
//
// Start tells every member, flags the target locally, then publishes the
// roster omitting it as the next version: an ordinary FlowKindProtectSecret of
// the latest snapshot with the stored weights and threshold, or an empty
// payload when nothing has been published yet. Its events are returned with
// the announcement's. EventTypeReplicaRemoved fires once that round
// completes, not from Start. A publish that fails is returned as the error
// with the announcement already sent and the flag kept; the next
// FlowKindProtectSecret completes the removal.
//
// Any member may remove any member, the source included: a lost or stolen
// source must be removable by the devices that remain, and the library checks
// no role. Ask the user before starting this flow, above all when it names the
// source. Removing the source promotes the first remaining member in the order
// ChannelStore.ListReplicas returns; removing a sole source dissolves the
// group. The removed member is not asked: when the notice naming it arrives it
// drops its whole secret_id partition and emits EventTypeSelfRemovedFromGroup.
// If the notice is lost it keeps what it held, but it is sent nothing new and
// the remaining members refuse its messages once the roster without it has
// reached them. The secret survives on the remaining members and the helpers.
//
// Removal does not replace the group key, so it relies on the removed device's
// library deleting its copy. That covers a lost or stolen device whose storage
// was not read. Whoever read a device's storage keeps the group key and can
// decrypt every later publication it obtains, the one completing the removal
// included.
type UnpairReplicaParams struct {
	ReplicaID uint64
	Memo      *string
}

type unpairReplicaParamsWire struct {
	ReplicaID string  `json:"replica_id"`
	Memo      *string `json:"memo,omitempty"`
}

// UpdateChannelInfoParams are the parameters for FlowKindUpdateChannelInfo.
type UpdateChannelInfoParams struct {
	Target Target
	// CommunicationInfo replaces the target(s)' view of this node's
	// communication_info. nil leaves it untouched; a non-nil map
	// (including an empty one) sets it, matching the destructive-replace
	// semantics of SetCommunicationInfo.
	CommunicationInfo map[string]string
	// OwnTransports replaces the target(s)' view of every endpoint this node
	// serves, in its own preference order. Empty leaves them untouched.
	OwnTransports []TransportProtocolParam
}

type updateChannelInfoParamsWire struct {
	Target            Target                       `json:"target"`
	CommunicationInfo *map[string]string           `json:"communication_info,omitempty"`
	OwnTransports     []transportProtocolParamWire `json:"own_transports,omitempty"`
}

type transportProtocolParamWire struct {
	URI      string `json:"uri"`
	Protocol int32  `json:"protocol"`
}

// marshalFlowParams validates params against flowKind and renders it into
// the JSON shape the matching decoder in library/src/interop/ffi/protocol/flow.rs
// expects.
func marshalFlowParams(flowKind FlowKind, params any) ([]byte, error) {
	switch flowKind {
	case FlowKindPairing:
		pp, ok := params.(PairingParams)
		if !ok {
			return nil, fmt.Errorf("protocol: Start: FlowKindPairing requires PairingParams, got %T", params)
		}
		return json.Marshal(pairingParamsWire{
			Kind:                  int32(pp.Kind),
			Contact:               native.JSONByteArray(pp.Contact),
			PeerCommunicationInfo: pp.PeerCommunicationInfo,
		})
	case FlowKindDiscovery:
		dp, ok := params.(DiscoveryParams)
		if !ok {
			return nil, fmt.Errorf("protocol: Start: FlowKindDiscovery requires DiscoveryParams, got %T", params)
		}
		return json.Marshal(discoveryParamsWire{Target: dp.Target})
	case FlowKindProtectSecret:
		psp, ok := params.(ProtectSecretParams)
		if !ok {
			return nil, fmt.Errorf("protocol: Start: FlowKindProtectSecret requires ProtectSecretParams, got %T", params)
		}
		secrets := psp.Secrets
		if secrets == nil {
			// A nil slice with no `omitempty` marshals as JSON null, not
			// `[]` — the Rust decoder's `secrets: Vec<UserSecret>` field
			// isn't Option-wrapped, so it would reject a null. Normalize
			// to a non-nil empty slice to keep marshaling `[]`.
			secrets = []UserSecret{}
		}
		return json.Marshal(protectSecretParamsWire{
			Secrets:     secrets,
			Description: psp.Description,
			Weights:     psp.Weights,
			Threshold:   psp.Threshold,
		})
	case FlowKindVerifyShares:
		vsp, ok := params.(VerifySharesParams)
		if !ok {
			return nil, fmt.Errorf("protocol: Start: FlowKindVerifyShares requires VerifySharesParams, got %T", params)
		}
		return json.Marshal(verifySharesParamsWire{
			SecretID: strconv.FormatUint(vsp.SecretID, 10),
			Version:  vsp.Version,
			Target:   vsp.Target,
		})
	case FlowKindRecoverSecret:
		rsp, ok := params.(RecoverSecretParams)
		if !ok {
			return nil, fmt.Errorf("protocol: Start: FlowKindRecoverSecret requires RecoverSecretParams, got %T", params)
		}
		return json.Marshal(recoverSecretParamsWire{
			SecretID: strconv.FormatUint(rsp.SecretID, 10),
			Version:  rsp.Version,
		})
	case FlowKindUnpair:
		up, ok := params.(UnpairParams)
		if !ok {
			return nil, fmt.Errorf("protocol: Start: FlowKindUnpair requires UnpairParams, got %T", params)
		}
		w := unpairParamsWire{
			ChannelID: strconv.FormatUint(up.ChannelID, 10),
			Memo:      up.Memo,
		}
		if up.LinkedChannelID != nil {
			linked := strconv.FormatUint(*up.LinkedChannelID, 10)
			w.LinkedChannelID = &linked
		}
		return json.Marshal(w)
	case FlowKindUpdateChannelInfo:
		ucip, ok := params.(UpdateChannelInfoParams)
		if !ok {
			return nil, fmt.Errorf("protocol: Start: FlowKindUpdateChannelInfo requires UpdateChannelInfoParams, got %T", params)
		}
		w := updateChannelInfoParamsWire{Target: ucip.Target}
		if ucip.CommunicationInfo != nil {
			w.CommunicationInfo = &ucip.CommunicationInfo
		}
		if len(ucip.OwnTransports) > 0 {
			w.OwnTransports = make([]transportProtocolParamWire, len(ucip.OwnTransports))
			for i, t := range ucip.OwnTransports {
				w.OwnTransports[i] = transportProtocolParamWire{URI: t.URI, Protocol: t.Protocol}
			}
		}
		return json.Marshal(w)
	case FlowKindUnpairReplica:
		rrp, ok := params.(UnpairReplicaParams)
		if !ok {
			return nil, fmt.Errorf("protocol: Start: FlowKindUnpairReplica requires UnpairReplicaParams, got %T", params)
		}
		return json.Marshal(unpairReplicaParamsWire{
			ReplicaID: strconv.FormatUint(rrp.ReplicaID, 10),
			Memo:      rrp.Memo,
		})
	case FlowKindReplicaDiscovery:
		// No parameters: the group and this device's own version both come
		// from the stores. nil is accepted for the same reason the other
		// SDKs make theirs optional.
		if params != nil {
			if _, ok := params.(ReplicaDiscoveryParams); !ok {
				return nil, fmt.Errorf("protocol: Start: FlowKindReplicaDiscovery requires ReplicaDiscoveryParams or nil, got %T", params)
			}
		}
		return json.Marshal(struct{}{})
	default:
		return nil, fmt.Errorf("protocol: Start: unknown FlowKind %d", flowKind)
	}
}

// Start kicks off flowKind with the matching params struct — PairingParams,
// DiscoveryParams, ProtectSecretParams, VerifySharesParams,
// RecoverSecretParams, UnpairParams, UpdateChannelInfoParams,
// ReplicaDiscoveryParams or UnpairReplicaParams. Passing a
// params value that doesn't match flowKind is a returned error, not a
// panic. Returns the per-target *Started / *Failed events describing what
// was dispatched.
func (p *DeRecProtocol) Start(flowKind FlowKind, params any) ([]Event, error) {
	if p.closed {
		return nil, errors.New("protocol: Start: protocol is closed")
	}
	paramsJSON, err := marshalFlowParams(flowKind, params)
	if err != nil {
		return nil, err
	}
	eventsJSON, err := p.instance.Start(uint32(flowKind), paramsJSON)
	if err != nil {
		return nil, err
	}
	return decodeEvents(eventsJSON)
}

// Accept accepts a pending action carried by an ActionRequired event's
// Action field, passed verbatim. Returns the events produced by resuming
// the suspended flow (e.g. PairingCompleted).
//
// When the action completes a pairing, the publish that follows reuses the
// stored helper weights. If one is no longer valid under the round's
// threshold, that publish fails with derec.CodeInvalidWeight before anything
// is sent and Accept returns that error: the pairing has completed and its
// response was sent, but PairingCompleted is not returned. Call
// Start(FlowKindProtectSecret, ...) with valid weights to publish.
func (p *DeRecProtocol) Accept(action []byte) ([]Event, error) {
	if p.closed {
		return nil, errors.New("protocol: Accept: protocol is closed")
	}
	eventsJSON, err := p.instance.Accept(action)
	if err != nil {
		return nil, err
	}
	return decodeEvents(eventsJSON)
}

// Reject rejects a pending action carried by an ActionRequired event's
// Action field, with a status + memo. status is the StatusEnum the peer
// receives in the response. A RequestFailed event's Action is passed the same
// way and sends the one response that request is owed. Resolve each token
// once: the library is stateless, so rejecting the same token twice sends two
// responses.
func (p *DeRecProtocol) Reject(action []byte, status derecpb.StatusEnum, memo string) error {
	if p.closed {
		return errors.New("protocol: Reject: protocol is closed")
	}
	return p.instance.Reject(action, int32(status), memo)
}

// Restore rebuilds this protocol's secret_id namespace from a recovered
// Secret — the same typed snapshot carried by SecretRecoveredEvent.Secret
// (and ReplicaSecretReceivedEvent.Secret); pass it verbatim along with the
// version it was recovered at and newestVersion, the newest version any
// helper reported in Discovery (version itself when that is the newest).
// The next publish is newestVersion+1: a helper ignores a version older than
// the newest it stores (IgnoreReasonSuperseded). A newestVersion below
// version fails with derec.CodeInvalidInput.
//
// Recovery and restore are separate steps on purpose: the SecretRecovered
// event writes nothing. Show the user what was recovered, or ask them, before
// calling Restore, which commits it to this device.
//
// A helper whose Transports is empty (or nil) gets no channel: it
// is reported as an EventTypePeerNotRestored event in the returned slice and
// the rest of the roster is restored.
//
// When channels already exist at ids Restore is about to write, Restore
// fails with a *derec.Error whose Code is derec.CodeRestoreConflict and
// whose ConflictingChannelIDs lists exactly those ids, so the application
// can clear them and retry.
//
// Restore never carries a recovered replica group forward: each member is
// reported as an EventTypePeerNotRestored event with
// NotRestoredReasonReplicaGroupDropped, and the follow-up publish goes out
// as a lone owner's. Devices the owner still has join again by pairing.
//
// Each pair in keepRecoveryChannels makes Restore keep a recovery channel in
// place of its roster helper's old channel: the old channel is not written,
// and the recovery channel stays Paired with its own endpoint and key, takes
// the roster entry's weight, and is not unpaired. Every other channel at no
// roster id whose peer is a helper is unpaired; a channel on which this device
// is a helper for another owner is left alone. Under UnpairAckRequired each
// one is Unpairing until its helper answers (Process) or the acknowledgement
// window elapses (Tick); a helper's refusal is reported as
// EventTypeUnpairRejected and the channel is unpaired anyway. Only this
// device holds a
// recovery channel's key, while every lost device still holds the old one,
// so keeping it is what lets the owner cut the lost devices off: publish
// once on the kept channels, then retire each old channel with
// Start(FlowKindUnpair) and UnpairParams.LinkedChannelID. The ChannelID of
// each DiscoveredVersion names the channel its share is stored on, which is
// how the application learns which old channel a recovery channel replaces.
// Helpers not named in any pair are restored on their old channel; pass an
// empty (or nil) slice to keep none. A pair naming a roster id that is not a
// helper in the roster, a recovery id that is not a Paired channel to a
// Helper outside the roster, or an id another pair names fails with
// derec.CodeInvalidInput.
func (p *DeRecProtocol) Restore(secret Secret, version, newestVersion uint32, keepRecoveryChannels []KeepRecoveryChannel) ([]Event, error) {
	if p.closed {
		return nil, errors.New("protocol: Restore: protocol is closed")
	}
	paramsJSON, err := marshalRestoreParams(secret, version, newestVersion, keepRecoveryChannels)
	if err != nil {
		return nil, fmt.Errorf("protocol: Restore: marshal params: %w", err)
	}
	eventsJSON, err := p.instance.Restore(paramsJSON)
	if err != nil {
		return nil, err
	}
	return decodeEvents(eventsJSON)
}

// marshalRestoreParams builds Restore's FFI params JSON. The kept pairs
// always cross as an array, empty when none are kept.
func marshalRestoreParams(secret Secret, version, newestVersion uint32, keepRecoveryChannels []KeepRecoveryChannel) ([]byte, error) {
	keep := make([]keepRecoveryChannelWire, 0, len(keepRecoveryChannels))
	for _, k := range keepRecoveryChannels {
		keep = append(keep, keepRecoveryChannelWire{
			RosterChannelID:   strconv.FormatUint(k.RosterChannelID, 10),
			RecoveryChannelID: strconv.FormatUint(k.RecoveryChannelID, 10),
		})
	}
	return json.Marshal(restoreParamsWire{
		Version:              version,
		NewestVersion:        newestVersion,
		RecoveredSecret:      secret,
		KeepRecoveryChannels: keep,
	})
}

// restoreParamsWire carries the versions alongside Secret's own MarshalJSON
// output (see events.go) — no separate wire mirror is needed since Secret
// already encodes to the byte-array-as-number-array shape Restore's FFI
// params require.
type restoreParamsWire struct {
	Version              uint32                    `json:"version"`
	NewestVersion        uint32                    `json:"newest_version"`
	RecoveredSecret      Secret                    `json:"recovered_secret"`
	KeepRecoveryChannels []keepRecoveryChannelWire `json:"keep_recovery_channels"`
}

// KeepRecoveryChannel is a recovery channel a Restore keeps in place of a
// roster helper's channel.
//
// After recovering, an owner holds two channels to each helper that served a
// share: the old one named in the recovered roster, whose key every lost
// device still holds, and the recovery channel it paired on, whose key only
// this device holds. Naming the pair makes Restore keep the recovery channel
// for that helper instead of writing the old one back. The old channel is
// then retired with a linked unpair (UnpairParams.LinkedChannelID) once a
// round is stored on the kept one.
type KeepRecoveryChannel struct {
	// RosterChannelID is the helper's channel in the recovered roster.
	RosterChannelID uint64
	// RecoveryChannelID is the recovery channel paired with the same
	// helper, kept in its place.
	RecoveryChannelID uint64
}

type keepRecoveryChannelWire struct {
	RosterChannelID   string `json:"roster_channel_id"`
	RecoveryChannelID string `json:"recovery_channel_id"`
}

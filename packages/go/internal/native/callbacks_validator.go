// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package native

import (
	"encoding/json"
	"errors"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

// CommunicationInfoOrigin names the message that carried a peer's
// communication info, as the library spells it on the wire.
type CommunicationInfoOrigin string

const (
	// CommunicationInfoOriginPairRequest is a PairRequest for a contact this
	// device created: the peer scanned it.
	CommunicationInfoOriginPairRequest CommunicationInfoOrigin = "pair_request"
	// CommunicationInfoOriginPairResponse is a PairResponse to a contact
	// this device scanned.
	CommunicationInfoOriginPairResponse CommunicationInfoOrigin = "pair_response"
	// CommunicationInfoOriginUpdateChannelInfo is an UpdateChannelInfo
	// request on a paired channel.
	CommunicationInfoOriginUpdateChannelInfo CommunicationInfoOrigin = "update_channel_info"
)

// ReceivedCommunicationInfo is a peer's communication info, as handed to a
// communication-info validator.
type ReceivedCommunicationInfo struct {
	// ChannelID is the channel it arrived on: the pairing channel for a
	// PairRequest or PairResponse, the paired channel for an
	// UpdateChannelInfo.
	ChannelID uint64
	// PeerKind is the role the peer pairs or is paired as.
	PeerKind SenderKind
	// Origin is the message that carried it.
	Origin CommunicationInfoOrigin
	// Entries are the peer's free-form entries. The reserved derec.*
	// entries are not included: the library reads and stores those itself.
	Entries map[string]string
}

// CommunicationInfoRejected is the error a communication-info validator
// returns to refuse a peer. Reason is sent to the peer as the memo of the
// refusal, so it should say what the peer can change, and nothing the peer
// should not learn.
type CommunicationInfoRejected struct {
	Reason string
}

// Error implements the error interface.
func (e *CommunicationInfoRejected) Error() string {
	return "communication info rejected: " + e.Reason
}

// communicationInfoJudge mirrors protocol.CommunicationInfoValidator's
// method set — see the storeSet doc comment in callbacks.go.
type communicationInfoJudge interface {
	Validate(received ReceivedCommunicationInfo) (map[string]string, error)
}

// CommunicationInfoValidatorCallbacks mirrors #[repr(C)] struct
// CommunicationInfoValidatorCallbacks in
// interop/src/ffi/protocol/stores/validator.rs field-for-field.
type CommunicationInfoValidatorCallbacks struct {
	UserData   uintptr
	Validate   uintptr
	FreeBuffer uintptr
}

// receivedWire is the JSON object the library hands the validator.
type receivedWire struct {
	ChannelID uint64                  `json:"channel_id,string"`
	PeerKind  int32                   `json:"peer_kind"`
	Origin    CommunicationInfoOrigin `json:"origin"`
	Entries   map[string]string       `json:"entries"`
}

// verdictKeep and verdictRejected are the two answers the library reads
// back: the entries to keep, or the reason the peer is refused.
type verdictKeep struct {
	Entries map[string]string `json:"entries"`
}

type verdictRejected struct {
	Rejected string `json:"rejected"`
}

// --- Dispatch ---------------------------------------------------------------

func dispatchCommunicationInfoValidate(s *storeSet, receivedJSON []byte) (status int32, out []byte) {
	defer recoverInto(&status)
	if s.communicationInfoValidator == nil {
		return ffiStatusFailure, nil
	}
	var wire receivedWire
	if err := json.Unmarshal(receivedJSON, &wire); err != nil {
		return ffiStatusFailure, nil
	}
	entries, err := s.communicationInfoValidator.Validate(ReceivedCommunicationInfo{
		ChannelID: wire.ChannelID,
		PeerKind:  SenderKind(wire.PeerKind),
		Origin:    wire.Origin,
		Entries:   wire.Entries,
	})
	var answer any
	var rejected *CommunicationInfoRejected
	switch {
	case errors.As(err, &rejected):
		answer = verdictRejected{Rejected: rejected.Reason}
	case err != nil:
		return ffiStatusFailure, nil
	default:
		if entries == nil {
			entries = map[string]string{}
		}
		answer = verdictKeep{Entries: entries}
	}
	encoded, err := json.Marshal(answer)
	if err != nil {
		return ffiStatusFailure, nil
	}
	return ffiStatusOK, encoded
}

// --- C-facing callback -------------------------------------------------------

func communicationInfoValidateCallback(userData uintptr, receivedPtr *byte, receivedLen uintptr, outPtr, outLen *uintptr) (status int32) {
	defer recoverInto(&status)
	s, ok := lookupStores(storeHandle(userData))
	if !ok {
		return ffiStatusFailure
	}
	st, out := dispatchCommunicationInfoValidate(s, unsafe.Slice(receivedPtr, receivedLen))
	if st != ffiStatusOK {
		return st
	}
	writeOutBuffer(out, outPtr, outLen)
	return ffiStatusOK
}

// communicationInfoValidateCallbackPtr holds the purego.NewCallback address
// for communicationInfoValidateCallback, registered once per process — see
// registerChannelCallbacks in callbacks_channel.go for why.
var (
	communicationInfoValidatorCallbacksOnce sync.Once
	communicationInfoValidateCallbackPtr    uintptr
)

func registerCommunicationInfoValidatorCallbacks() {
	communicationInfoValidatorCallbacksOnce.Do(func() {
		communicationInfoValidateCallbackPtr = purego.NewCallback(communicationInfoValidateCallback)
	})
}

// buildCommunicationInfoValidatorCallbacks assembles
// CommunicationInfoValidatorCallbacks for h. The fn-pointer fields are
// registered once per process; only UserData varies per call.
func buildCommunicationInfoValidatorCallbacks(h storeHandle) CommunicationInfoValidatorCallbacks {
	registerCommunicationInfoValidatorCallbacks()
	return CommunicationInfoValidatorCallbacks{
		UserData:   uintptr(h),
		Validate:   communicationInfoValidateCallbackPtr,
		FreeBuffer: sharedFreeBufferCallback(),
	}
}

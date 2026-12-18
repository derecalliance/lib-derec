// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

package protocol

import "github.com/derecalliance/lib-derec/packages/go/internal/native"

type (
	// ReceivedCommunicationInfo is a peer's communication info, as handed
	// to a CommunicationInfoValidator: the channel it arrived on
	// (ChannelID), the role the peer pairs or is paired as (PeerKind), the
	// message that carried it (Origin) and the peer's free-form entries
	// (Entries). The reserved derec.* entries are not included: the
	// library reads and stores those itself.
	ReceivedCommunicationInfo = native.ReceivedCommunicationInfo
	// CommunicationInfoOrigin names the message that carried a peer's
	// communication info.
	CommunicationInfoOrigin = native.CommunicationInfoOrigin
	// CommunicationInfoRejected is the error a CommunicationInfoValidator
	// returns to refuse a peer. Reason is sent to the peer as the memo of
	// the refusal, so it should say what the peer can change, and nothing
	// the peer should not learn.
	CommunicationInfoRejected = native.CommunicationInfoRejected
)

const (
	// CommunicationInfoOriginPairRequest: a PairRequest for a contact this
	// device created — the peer scanned it.
	CommunicationInfoOriginPairRequest = native.CommunicationInfoOriginPairRequest
	// CommunicationInfoOriginPairResponse: a PairResponse to a contact this
	// device scanned.
	CommunicationInfoOriginPairResponse = native.CommunicationInfoOriginPairResponse
	// CommunicationInfoOriginUpdateChannelInfo: an UpdateChannelInfo
	// request on a paired channel.
	CommunicationInfoOriginUpdateChannelInfo = native.CommunicationInfoOriginUpdateChannelInfo
)

// CommunicationInfoValidator checks, and may trim, the communication info a
// peer sends. Mirrors derec_library::protocol::DeRecCommunicationInfoValidator.
//
// A peer's communication info is free-form: the protocol sets no limit on
// how many entries it holds or how long they are, and what it holds is the
// peer's word. An owner stores each helper's entries and puts them in every
// share it sends, so a helper can make every share as large as its entries.
// A validator is how an application holds them to its own rules.
//
// It is optional: install one with DeRecProtocol.SetCommunicationInfoValidator.
// Without one, every peer's entries are stored as received.
//
// # When it is called
//
// Whenever a peer's communication info arrives, before it is stored or
// offered to the application:
//
//   - a PairRequest for a contact this device created, when it arrives and
//     again when the pairing is accepted;
//   - a PairResponse to a contact this device scanned, before the peer is
//     stored;
//   - an UpdateChannelInfo that carries communication info, when it arrives
//     and again when it is accepted.
//
// The second call on accept is what the stored record follows, so a
// validator should give the same answer for the same input.
//
// # What it returns
//
// The entries to keep, with a nil error: those received, or fewer, or
// shortened ones. What it returns is what the application is shown and what
// is stored. A reserved derec.* key in what it returns is dropped.
//
// A *CommunicationInfoRejected error refuses the peer, which is answered
// with status REJECTED and Reason as memo whatever the AutoRespondOnFailure
// setting. The refusal is reported with the error code
// communication_info_rejected (derec.CodeCommunicationInfoRejected):
//
//   - a PairRequest: as an EventTypePairingRefused event; no record of the
//     peer is kept;
//   - a PairResponse: as the error Process returns; the pairing is
//     abandoned and the peer asked to drop its side;
//   - an UpdateChannelInfo: as an EventTypeRequestFailed event that has
//     already responded, or as the error of Accept; the stored record is
//     left as it was.
//
// Any other error, or a panic, also refuses the peer, with a reason the
// library chooses: it cannot tell which entries were meant to be kept.
type CommunicationInfoValidator interface {
	// Validate judges received: the entries to keep, or a
	// *CommunicationInfoRejected error.
	Validate(received ReceivedCommunicationInfo) (map[string]string, error)
}

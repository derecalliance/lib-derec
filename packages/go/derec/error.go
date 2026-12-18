// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

// Package derec holds the public DeRec SDK vocabulary: the typed [Error]
// returned by every fallible primitive, the Category*/Code* constants it
// carries, and the core's [ProtocolVersion].
//
// The Category*/Code* constants mirror, one-for-one and with the same
// integer values, the DEREC_CATEGORY_*/DEREC_CODE_* constants declared in
// interop/src/ffi/error.rs, which remains the source of truth.
package derec

import "github.com/derecalliance/lib-derec/packages/go/internal/native"

// Error is the typed error returned by every fallible DeRec primitive. It
// carries the FFI category/code plus the structured fields that are only
// meaningful for specific codes:
//
//   - PeerStatus / PeerMemo are valid when Code == CodeNonOKStatus.
//   - Expected / Got are valid when Code == CodeVersionMismatch.
//   - ConflictingChannelIDs is set by protocol Restore when
//     Code == CodeRestoreConflict: the existing channel ids that collide
//     with the recovered Secret. Empty otherwise.
//   - ChannelID is the channel the error is about: set for
//     CodeChannelAlreadyPaired, CodeContactInUse, CodeCommunicationInfoRejected,
//     CodeFingerprintMismatch and CodeRoleMismatch,
//     and on a failed protocol Process to the channel the failing message
//     arrived on. Nil otherwise.
//
// Message is human-readable only — branch on Code, never parse Message.
// CategoryName and CodeName return the library's stable names for Category
// and Code ("unknown" for values it does not define), and Error() includes
// both names alongside the numbers.
//
// Declared in the internal binding, which constructs it, so this package can
// import the binding without an import cycle.
type Error = native.Error

// ShareStoreRefusal is the reason a ShareStoreRefusedError refuses a
// protocol.ShareStore Save or RecordVerification call. Declared in the
// internal binding (alongside Error, for the same reason) so this package
// can alias it without an import cycle; package protocol re-aliases it in
// turn.
type ShareStoreRefusal = native.ShareStoreRefusal

const (
	RefusalTooFrequent       = native.RefusalTooFrequent
	RefusalSizeLimitExceeded = native.RefusalSizeLimitExceeded
	RefusalRejected          = native.RefusalRejected
)

// ShareStoreRefusedError is returned from a protocol.ShareStore's Save or
// RecordVerification method to refuse the write or verification with
// Refusal, rather than reporting an ordinary backend failure. The library
// maps each Refusal to the matching protocol status answered to the owner.
type ShareStoreRefusedError = native.ShareStoreRefusedError

// Categories identify the protocol phase or layer that produced an [Error].
// They mirror the DEREC_CATEGORY_* constants in interop/src/ffi/error.rs.
const (
	CategoryOK           int32 = 0
	CategoryFFI          int32 = 1
	CategoryPairing      int32 = 2
	CategorySharing      int32 = 3
	CategoryRecovery     int32 = 4
	CategoryVerification int32 = 5
	CategoryDiscovery    int32 = 6
	CategoryUnpairing    int32 = 7
	CategoryDeRecMessage int32 = 8
	CategorySecretStore  int32 = 9
	CategoryChannelStore int32 = 10
	CategoryShareStore   int32 = 11
	CategoryInvalidInput int32 = 12
	CategoryProtobuf     int32 = 13
	CategoryInvariant    int32 = 14
	CategoryStateStore   int32 = 15
	CategoryTransport    int32 = 16
)

// Codes give the specific reason an [Error] occurred. Codes are global — the
// same value means the same thing regardless of Category. They mirror the
// DEREC_CODE_* constants in interop/src/ffi/error.rs.
const (
	CodeOK                     int32 = 0
	CodeNonOKStatus            int32 = 1
	CodeVersionMismatch        int32 = 2
	CodeInvariant              int32 = 3
	CodeInvalidInput           int32 = 4
	CodeProtobufDecode         int32 = 5
	CodeProtobufEncode         int32 = 6
	CodeProtocolViolation      int32 = 7
	CodeStoreError             int32 = 8
	CodeBuilderError           int32 = 9
	CodeMissingSharedKey       int32 = 10
	CodeRoleMismatch           int32 = 11
	CodeReplicaIDNotConfigured int32 = 12
	CodeChannelAlreadyPaired   int32 = 13
	CodeAlreadyRestored        int32 = 14
	CodeRestoreConflict        int32 = 15
	// CodeReplicaIDConflict: a replica pairing named a replica_id already
	// held by another member of the group, this device included. Assignment
	// is the application's, so this is a configuration fault: assign a
	// distinct id and pair again.
	CodeReplicaIDConflict int32 = 16
	// CodeFingerprintMismatch: VerifyFingerprint was given a fingerprint that
	// does not match the channel key — a possible man-in-the-middle. A
	// Pending pairing has been revoked; pair again.
	CodeFingerprintMismatch int32 = 17
	// CodeIncompatibleProtocolVersion: an authenticated message came from a
	// peer whose protocol major version this device does not accept. A
	// request from it was answered with INCOMPATIBLE_PROTOCOL_VERSION; a
	// response from it is not answered.
	CodeIncompatibleProtocolVersion int32 = 18
	// CodeUnsupportedByPeer: the operation needs a capability the peer's
	// stored communication info does not advertise. Nothing was sent; the
	// error names the channel.
	CodeUnsupportedByPeer int32 = 19

	CodeEncryption             int32 = 20
	CodeKeygen                 int32 = 21
	CodeFinishPairingInitiator int32 = 22
	CodeFinishPairingResponder int32 = 23
	// CodeContactInUse: Start(Pairing) was given a contact whose channel id
	// is the one this device's own unfinished contact uses. Nothing is
	// written or sent; ask the peer for a fresh contact. ChannelID names the
	// channel.
	CodeContactInUse int32 = 24
	// CodeCommunicationInfoRejected: the application's
	// CommunicationInfoValidator refused a peer's communication info. The
	// peer was answered with status REJECTED and the validator's reason as
	// memo. ChannelID names the channel.
	CodeCommunicationInfoRejected int32 = 25

	CodeEmptyTransportURI          int32 = 40
	CodeInvalidContactMessage      int32 = 41
	CodeInvalidPairRequestMessage  int32 = 42
	CodeInvalidPairResponseMessage int32 = 43
	CodePrepairHashMismatch        int32 = 44
	CodeMissingReplicaID           int32 = 45
	CodeUnexpectedReplicaID        int32 = 46
	CodeIncompatibleParameterRange int32 = 47
	// CodeFingerprintCommitmentMismatch: the fingerprint nonce in a pairing
	// response does not open the commitment the contact creator published
	// with its keys, so the response or the keys did not come from the
	// party that made the commitment — a possible man-in-the-middle. The
	// pairing does not complete.
	CodeFingerprintCommitmentMismatch int32 = 48
	// CodePairingExpired: the pairing outlived Timeouts.PairingSecs — the
	// contact, or the pairing request answering it, is older than the
	// window. Raised by the scanner on an expired contact and by the
	// creator's Accept on a late pairing request. Nothing was sent; the
	// remedy is to scan or share a fresh contact.
	CodePairingExpired int32 = 49
	// CodeIncompatibleKeyRotation: this device refused the pairing because
	// it requires key rotation and the peer cannot follow it, or because the
	// peer is a replica below 1.0 joining a group whose keys have moved past
	// epoch 0. When the peer refuses instead, this device sees
	// CodeNonOKStatus with peer status 16. The pairing does not
	// complete.
	CodeIncompatibleKeyRotation int32 = 50

	CodeEmptyChannels      int32 = 60
	CodeDuplicateChannelID int32 = 61
	CodeInvalidThreshold   int32 = 62
	CodeEmptySecretData    int32 = 63
	CodeVSSShareFailed     int32 = 64
	// CodeInvalidWeight: a weight given to start(ProtectSecret) or
	// Sharing.Request.Split is invalid. Every weight must satisfy
	// 1 <= weight < threshold and name a channel the secret is being
	// shared with.
	CodeInvalidWeight int32 = 65
	// CodeTooManySubshares: a sharing round's weights total more subshares
	// than the cap set with protocol.Config.MaxSubshares. Raised by
	// Start(ProtectSecret) before anything is sent.
	CodeTooManySubshares int32 = 66
	// CodeInvalidKeepVersion: the keepVersion of a sharing round is equal
	// to or greater than the version being shared (0 keeps no other
	// version and is always valid). Raised by Sharing.Request.Produce
	// before anything is sent.
	CodeInvalidKeepVersion int32 = 67
	// CodeVersionExhausted: the latest version is math.MaxUint32, so no
	// version is left to publish. Raised by Start(ProtectSecret) before
	// anything is sent. An honest device never gets there; only another
	// party can set the version that high. The way forward is a new vault,
	// under a new secret id.
	CodeVersionExhausted int32 = 68

	CodeEmptyResponses            int32 = 80
	CodeEmptyCommittedDeRecShare  int32 = 81
	CodeDecodeCommittedDeRecShare int32 = 82
	CodeDecodeDeRecShare          int32 = 83
	CodeSecretIDMismatch          int32 = 84
	CodeReconstructionFailed      int32 = 85
	CodeMalformedRecoveredSecret  int32 = 86

	CodeFFINullPtr      int32 = 100
	CodeFFIBadLength    int32 = 101
	CodeFFIBadUTF8      int32 = 102
	CodeFFIBadProto     int32 = 103
	CodeFFIInvalidEnum  int32 = 104
	CodeFFIBadSharedKey int32 = 105
	CodeFFINulInString  int32 = 106

	CodeTransportInvalid int32 = 120
	// CodeNoUsableEndpoint: no transport is shared with the peer — its
	// offered endpoints and this application's served endpoints intersect to
	// nothing. Always a local, terminal error: push-only delivery means an
	// unreachable peer also cannot be told.
	CodeNoUsableEndpoint int32 = 121
	// 122 is retired; never reassign it.

	// CodeTransportSendFailed: the application's transport delivered a
	// message to none of the peer's endpoints. Category is CategoryTransport.
	CodeTransportSendFailed int32 = 123
)

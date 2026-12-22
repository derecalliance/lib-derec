// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

// Package pairing wraps the DeRec pairing flow: the out-of-band
// ContactMessage exchange and the pair-request/pair-response handshake that
// establishes a shared symmetric key between two parties.
//
// For ContactModeInlineKeys, the ContactMessage carries the public keys
// directly and the handshake proceeds straight to Request.Produce /
// Response.Produce / Response.Process. For ContactModeHashedKeys, the
// ContactMessage carries only a SHA-384 binding hash; the real keys are
// obtained first via the plaintext PrePair exchange (Request.ProducePrePair
// / Request.ExtractPrePair / Response.ProducePrePair /
// Response.ExtractPrePair / Response.ProcessPrePair), after which the
// caller republishes the validated keys and the creator's fingerprint
// commitment into an INLINE_KEYS-shaped contact and proceeds with the normal handshake. ContactModeNoKeys runs the same
// PrePair exchange with Response.ProducePrePairNoKeys and
// Response.ProcessPrePairNoKeys; nothing binds those keys to the contact, so
// the resulting pairing MUST be confirmed by comparing Fingerprint out of
// band before use.
package pairing

import (
	"encoding/json"

	"github.com/derecalliance/lib-derec/packages/go/internal/native"
)

// Endpoint is a transport endpoint: a URI and the protocol discriminant that
// says how to reach it (see derecpb.Protocol: 0 = HTTPS, 1 = GRPC).
//
// Aliased rather than redeclared so it is the same type the protocol package
// exposes to a Transport implementation, without a conversion between layers.
type Endpoint = native.Endpoint

// ContactMode selects how the public encryption material is delivered in a
// ContactMessage. Mirrors org.derecalliance.derec.protobuf.ContactMode.
type ContactMode int32

const (
	// ContactModeInlineKeys inlines both the ML-KEM encapsulation key and the
	// ECIES public key in the contact. The recipient may proceed directly to
	// a pair request.
	ContactModeInlineKeys ContactMode = 0
	// ContactModeHashedKeys inlines only a SHA-384 binding hash; keys are
	// obtained via a separate PrePair exchange (not covered by this package).
	ContactModeHashedKeys ContactMode = 1
	// ContactModeNoKeys carries no key material or hash; the contact creator
	// generates keys on the fly when a PrePairRequest arrives
	// (Response.ProducePrePairNoKeys).
	ContactModeNoKeys ContactMode = 2
)

// SenderKind identifies the logical role of the sender of a
// PairRequestMessage. Mirrors org.derecalliance.derec.protobuf.SenderKind.
//
// Aliased rather than redeclared so it is the same type the protocol package
// exposes (PairingParams.Kind, Event.Kind, ChannelRecord.PeerRole), without a
// conversion between layers.
type SenderKind = native.SenderKind

const (
	// SenderKindOwner marks the sender as an Owner (normal or recovery mode).
	SenderKindOwner = native.SenderKindOwner
	// SenderKindHelper marks the sender as acting as a Helper.
	SenderKindHelper = native.SenderKindHelper
	// SenderKindReplicaSource marks the sender as the Source side of a
	// replica pair.
	SenderKindReplicaSource = native.SenderKindReplicaSource
	// SenderKindReplicaDestination marks the sender as the Destination side
	// of a replica pair.
	SenderKindReplicaDestination = native.SenderKindReplicaDestination
)

// Timestamp is a point in time as seconds and nanoseconds since the Unix
// epoch, mirroring google.protobuf.Timestamp.
type Timestamp struct {
	Seconds int64
	Nanos   int32
}

// ContactMessage is the decoded out-of-band contact a scanner pairs
// against: what Request.DecodeContact returns and Request.EncodeContact
// serializes. Mirrors org.derecalliance.derec.protobuf.ContactMessage.
//
// The key fields present depend on ContactMode: ContactModeInlineKeys
// carries MlkemEncapsulationKey, EciesPublicKey and FingerprintCommitment,
// ContactModeHashedKeys carries ContactBindingHash and
// PrePairFingerprintCommitment, and ContactModeNoKeys carries none of them.
// A nil slice is an absent field.
type ContactMessage struct {
	ChannelID             uint64
	Nonce                 uint64
	ContactMode           ContactMode
	MlkemEncapsulationKey []byte
	EciesPublicKey        []byte
	ContactBindingHash    []byte
	// FingerprintCommitment is the creator's 32-byte commitment to the
	// fingerprint nonce its pairing response reveals. For
	// ContactModeHashedKeys and ContactModeNoKeys it arrives with the keys in
	// the PrePair response (ProcessedPrePair.FingerprintCommitment) and MUST
	// be copied into the INLINE_KEYS-shaped contact alongside them.
	FingerprintCommitment []byte
	// PrePairFingerprintCommitment is the creator's 32-byte fingerprint
	// commitment on a ContactModeHashedKeys contact: a PrePair response
	// carrying any other is refused. Nil on a contact created before the
	// field was defined. A contact rebuilt from its parts must carry it.
	PrePairFingerprintCommitment []byte
	// Timestamp is when the creator produced the contact; nil if unset.
	Timestamp *Timestamp
	// SupportedTransports is every endpoint the creator can be reached on,
	// in its own preference order.
	SupportedTransports []Endpoint
}

// contactMessageWire is the JSON shape encode_contact_message reads and
// decode_contact_message writes. ChannelID and Nonce cross as decimal
// strings; byte fields as arrays of small integers.
type contactMessageWire struct {
	ChannelID                    uint64                `json:"channel_id,string"`
	Nonce                        uint64                `json:"nonce,string"`
	ContactMode                  int32                 `json:"contact_mode"`
	MlkemEncapsulationKey        *native.JSONByteArray `json:"mlkem_encapsulation_key,omitempty"`
	EciesPublicKey               *native.JSONByteArray `json:"ecies_public_key,omitempty"`
	ContactBindingHash           *native.JSONByteArray `json:"contact_binding_hash,omitempty"`
	FingerprintCommitment        *native.JSONByteArray `json:"fingerprint_commitment,omitempty"`
	PrePairFingerprintCommitment *native.JSONByteArray `json:"pre_pair_fingerprint_commitment,omitempty"`
	Timestamp                    *timestampWire        `json:"timestamp"`
	SupportedTransports          []endpointWire        `json:"supported_transports"`
}

type timestampWire struct {
	Seconds int64 `json:"seconds"`
	Nanos   int32 `json:"nanos"`
}

type endpointWire struct {
	URI      string `json:"uri"`
	Protocol int32  `json:"protocol"`
}

func optionalBytesWire(b []byte) *native.JSONByteArray {
	if b == nil {
		return nil
	}
	v := native.JSONByteArray(b)
	return &v
}

func (c ContactMessage) toWire() contactMessageWire {
	w := contactMessageWire{
		ChannelID:                    c.ChannelID,
		Nonce:                        c.Nonce,
		ContactMode:                  int32(c.ContactMode),
		MlkemEncapsulationKey:        optionalBytesWire(c.MlkemEncapsulationKey),
		EciesPublicKey:               optionalBytesWire(c.EciesPublicKey),
		ContactBindingHash:           optionalBytesWire(c.ContactBindingHash),
		FingerprintCommitment:        optionalBytesWire(c.FingerprintCommitment),
		PrePairFingerprintCommitment: optionalBytesWire(c.PrePairFingerprintCommitment),
		SupportedTransports:          make([]endpointWire, 0, len(c.SupportedTransports)),
	}
	if c.Timestamp != nil {
		w.Timestamp = &timestampWire{Seconds: c.Timestamp.Seconds, Nanos: c.Timestamp.Nanos}
	}
	for _, e := range c.SupportedTransports {
		w.SupportedTransports = append(w.SupportedTransports, endpointWire{URI: e.URI, Protocol: e.Protocol})
	}
	return w
}

func (w contactMessageWire) toContact() ContactMessage {
	c := ContactMessage{
		ChannelID:   w.ChannelID,
		Nonce:       w.Nonce,
		ContactMode: ContactMode(w.ContactMode),
	}
	if w.MlkemEncapsulationKey != nil {
		c.MlkemEncapsulationKey = []byte(*w.MlkemEncapsulationKey)
	}
	if w.EciesPublicKey != nil {
		c.EciesPublicKey = []byte(*w.EciesPublicKey)
	}
	if w.ContactBindingHash != nil {
		c.ContactBindingHash = []byte(*w.ContactBindingHash)
	}
	if w.FingerprintCommitment != nil {
		c.FingerprintCommitment = []byte(*w.FingerprintCommitment)
	}
	if w.PrePairFingerprintCommitment != nil {
		c.PrePairFingerprintCommitment = []byte(*w.PrePairFingerprintCommitment)
	}
	if w.Timestamp != nil {
		c.Timestamp = &Timestamp{Seconds: w.Timestamp.Seconds, Nanos: w.Timestamp.Nanos}
	}
	for _, e := range w.SupportedTransports {
		c.SupportedTransports = append(c.SupportedTransports, Endpoint{URI: e.URI, Protocol: e.Protocol})
	}
	return c
}

// CreatedContact is the result of creating an out-of-band ContactMessage.
type CreatedContact struct {
	// ContactWireBytes is the encoded ContactMessage to share out-of-band.
	ContactWireBytes []byte
	// SecretKeyMaterial is the opaque pairing secret key material. Persist it
	// and feed it back into Request.Extract / Response.Produce. Empty for
	// ContactModeNoKeys (no keys exist at contact-creation time).
	SecretKeyMaterial []byte
}

// ProducedRequest is a produced pairing request.
type ProducedRequest struct {
	// Envelope is the wire-encoded pairing request, ready to send over
	// transport.
	Envelope []byte
	// InitiatorContactMessage is the initiator's ContactMessage wire bytes,
	// republished here for the responder to retain and later pass to
	// Response.Process.
	InitiatorContactMessage []byte
	// SecretKeyMaterial is the requester's opaque pairing secret key
	// material. Persist it and feed it back into Response.Extract /
	// Response.Process.
	SecretKeyMaterial []byte
}

// ExtractedRequest is a decrypted pairing request: the channel it arrived on
// and the inner PairRequestMessage proto bytes, which chain into
// Response.Produce.
type ExtractedRequest struct {
	ChannelID    uint64
	RequestProto []byte
}

// ProducedResponse is a produced pairing response.
type ProducedResponse struct {
	// Envelope is the wire-encoded pairing response, ready to send over
	// transport.
	Envelope []byte
	// PeerTransports is every endpoint the requester advertised, in the order
	// it offered them, filtered to those the library will record. Never empty.
	// Choosing which to dial, and failing over when one is unreachable,
	// belongs to the caller.
	PeerTransports []Endpoint
	// SharedKey is the pairing shared key derived by the responder.
	SharedKey []byte
	// ChannelID is the post-handshake rekey channel id the responder is
	// committing to. Callers MUST atomically rename their local channel
	// record from the pre-rekey id (the one passed to Response.Produce) to
	// this value as part of accepting the response.
	ChannelID uint64
}

// ExtractedResponse is a decrypted pairing response: the (pre-rekey) channel
// it arrived on and the inner PairResponseMessage proto bytes, which chain
// into Response.Process.
type ExtractedResponse struct {
	ChannelID     uint64
	ResponseProto []byte
}

// ProcessedResponse is the result of processing a pairing response.
type ProcessedResponse struct {
	// SharedKey is the pairing shared key derived by the requester.
	SharedKey []byte
	// ChannelID is the post-handshake rekey channel id, already validated
	// against the caller's own derivation. Callers MUST atomically rename
	// their local channel record from the pre-rekey id (the one in the
	// contact) to this value.
	ChannelID uint64
}

// ProducedPrePairRequest is a produced PrePair request.
type ProducedPrePairRequest struct {
	// Envelope is the wire-encoded plaintext PrePair request envelope,
	// ready to send over transport.
	Envelope []byte
}

// ExtractedPrePairRequest is a decoded PrePair request: the channel it
// arrived on and the inner PrePairRequestMessage proto bytes, which chain
// into Response.ProducePrePair.
type ExtractedPrePairRequest struct {
	ChannelID    uint64
	RequestProto []byte
}

// ProducedPrePairResponse is a produced PrePair response.
type ProducedPrePairResponse struct {
	// Envelope is the wire-encoded plaintext PrePair response envelope,
	// ready to send over transport.
	Envelope []byte
}

// ProducedPrePairNoKeysResponse is a produced NO_KEYS PrePair response.
type ProducedPrePairNoKeysResponse struct {
	// Envelope is the wire-encoded plaintext PrePair response envelope
	// carrying the freshly generated public keys, ready to send over
	// transport.
	Envelope []byte
	// SecretKeyMaterial is the key material generated for this pairing. The
	// caller MUST persist it: the pair request that follows is encrypted to
	// it, and it is the secretKeyMaterial for Request.Extract and
	// Response.Produce.
	SecretKeyMaterial []byte
}

// ExtractedPrePairResponse is a decoded PrePair response: the channel it
// arrived on and the inner PrePairResponseMessage proto bytes, which chain
// into Response.ProcessPrePair.
type ExtractedPrePairResponse struct {
	ChannelID     uint64
	ResponseProto []byte
}

// ProcessedPrePair is the result of processing a PrePair response: validated
// against the originating ContactMessage's binding hash (HASHED_KEYS), or
// accepted unbound (NO_KEYS).
type ProcessedPrePair struct {
	// MlkemEncapsulationKey is the contact creator's validated ML-KEM
	// encapsulation key.
	MlkemEncapsulationKey []byte
	// EciesPublicKey is the contact creator's validated ECIES public key.
	EciesPublicKey []byte
	// Nonce is echoed from the original ContactMessage.
	Nonce uint64
	// FingerprintCommitment is the contact creator's 32-byte commitment to
	// the fingerprint nonce its pairing response reveals. Copy it into the
	// INLINE_KEYS-shaped contact the pair request is built from, alongside
	// the two keys: Response.Process refuses a response whose nonce does not
	// open it.
	FingerprintCommitment []byte
}

type requestAPI struct{}

// Request groups the pairing operations performed by the party that creates
// the contact and later requests pairing, mirroring the Rust
// primitives::pairing::request module.
var Request requestAPI

// CreateContact builds an out-of-band ContactMessage bootstrapping pairing on
// channelID, advertising transportProtocol (serialized TransportProtocol
// proto bytes). nonce == nil lets the library generate a fresh random nonce;
// pass a non-nil value for ContactModeNoKeys, where callers typically pick a
// small human-typable value.
func (requestAPI) CreateContact(channelID uint64, contactMode ContactMode, transportProtocol []byte, nonce *uint64) (CreatedContact, error) {
	contactWireBytes, secretKeyMaterial, err := native.CreateContact(channelID, int32(contactMode), transportProtocol, nonce)
	if err != nil {
		return CreatedContact{}, err
	}
	return CreatedContact{ContactWireBytes: contactWireBytes, SecretKeyMaterial: secretKeyMaterial}, nil
}

// EncodeContact serializes contactMessage to the protobuf bytes delivered
// out of band (typically as a QR code). A contact that violates the
// invariants of its ContactMode, or advertises no endpoint, is refused with
// derec.CodeInvalidContactMessage.
func (requestAPI) EncodeContact(contactMessage ContactMessage) ([]byte, error) {
	contactJSON, err := json.Marshal(contactMessage.toWire())
	if err != nil {
		return nil, err
	}
	return native.EncodeContact(contactJSON)
}

// DecodeContact parses out-of-band contact bytes back into the
// ContactMessage a scanner pairs against. Bytes that are not a contact, or a
// contact that violates the invariants of its ContactMode, are refused.
func (requestAPI) DecodeContact(contactMessage []byte) (ContactMessage, error) {
	contactJSON, err := native.DecodeContact(contactMessage)
	if err != nil {
		return ContactMessage{}, err
	}
	var wire contactMessageWire
	if err := json.Unmarshal(contactJSON, &wire); err != nil {
		return ContactMessage{}, err
	}
	return wire.toContact(), nil
}

// Produce builds a pairing request envelope addressed to the creator of
// contactMessage (the ContactWireBytes returned by CreateContact), sent by a
// party of senderKind reachable at transportProtocol. communicationInfo and
// parameterRange are optional serialized proto bytes (nil for none).
func (requestAPI) Produce(senderKind SenderKind, transportProtocol, contactMessage, communicationInfo, parameterRange []byte) (ProducedRequest, error) {
	envelope, initiatorContactMessage, secretKeyMaterial, err := native.ProducePairRequest(
		int32(senderKind), transportProtocol, contactMessage, communicationInfo, parameterRange)
	if err != nil {
		return ProducedRequest{}, err
	}
	return ProducedRequest{
		Envelope:                envelope,
		InitiatorContactMessage: initiatorContactMessage,
		SecretKeyMaterial:       secretKeyMaterial,
	}, nil
}

// Extract decrypts a pairing request envelope (the Envelope returned by
// Produce) using secretKeyMaterial (the contact creator's SecretKeyMaterial
// from CreateContact) and returns its channel id and inner proto bytes.
// parameterRange is the optional serialized ParameterRange this side accepts
// (nil for none); a request advertising a range that does not overlap it is
// refused with derec.CodeIncompatibleParameterRange.
func (requestAPI) Extract(request, secretKeyMaterial, parameterRange []byte) (ExtractedRequest, error) {
	channelID, requestProto, err := native.ExtractPairRequest(request, secretKeyMaterial, parameterRange)
	if err != nil {
		return ExtractedRequest{}, err
	}
	return ExtractedRequest{ChannelID: channelID, RequestProto: requestProto}, nil
}

// ProducePrePair builds a plaintext PrePair request envelope addressed to
// the creator of contactMessage (a ContactModeHashedKeys or
// ContactModeNoKeys contact), sent by a scanner reachable at
// transportProtocols: a length-delimited sequence of serialized
// TransportProtocol protos (each entry preceded by its varint byte length),
// in the scanner's own preference order. Because no shared key exists yet,
// the envelope is plaintext, so these MUST be ephemeral endpoints.
func (requestAPI) ProducePrePair(transportProtocols, contactMessage []byte) (ProducedPrePairRequest, error) {
	envelope, err := native.ProducePrePairRequest(transportProtocols, contactMessage)
	if err != nil {
		return ProducedPrePairRequest{}, err
	}
	return ProducedPrePairRequest{Envelope: envelope}, nil
}

// ExtractPrePair decodes a plaintext PrePair request envelope (the Envelope
// returned by ProducePrePair) and returns its channel id and inner proto
// bytes.
func (requestAPI) ExtractPrePair(envelope []byte) (ExtractedPrePairRequest, error) {
	channelID, requestProto, err := native.ExtractPrePairRequest(envelope)
	if err != nil {
		return ExtractedPrePairRequest{}, err
	}
	return ExtractedPrePairRequest{ChannelID: channelID, RequestProto: requestProto}, nil
}

type responseAPI struct{}

// Response groups the pairing operations performed by the contact creator
// when responding to a pairing request, mirroring the Rust
// primitives::pairing::response module.
var Response responseAPI

// Produce builds a pairing response envelope acknowledging requestProto (the
// RequestProto returned by Request.Extract), derives the pairing shared key,
// and returns the rekeyed channel id the responder commits to.
// communicationInfo and parameterRange are optional serialized proto bytes
// (nil for none). A request advertising a range that does not overlap
// parameterRange is refused with derec.CodeIncompatibleParameterRange and no
// key is derived.
//
// The handshake key combines the ML-KEM and ECDH shared secrets by binding
// the ciphertexts. A requester that speaks a protocol version before 1.0
// knows only the XOR combiner: answer it with ProduceLegacy.
//
// unsafeConnection accepts plaintext peer endpoints (http://, grpc://) and is
// development-only.
func (responseAPI) Produce(channelID uint64, requestProto, secretKeyMaterial, communicationInfo, parameterRange []byte, unsafeConnection bool) (ProducedResponse, error) {
	envelope, peerTransports, sharedKey, rekeyedChannelID, err := native.ProducePairResponse(
		channelID, requestProto, secretKeyMaterial, communicationInfo, parameterRange, unsafeConnection)
	if err != nil {
		return ProducedResponse{}, err
	}
	return ProducedResponse{
		Envelope:       envelope,
		PeerTransports: peerTransports,
		SharedKey:      sharedKey,
		ChannelID:      rekeyedChannelID,
	}, nil
}

// ProduceLegacy is Produce for a requester that speaks a protocol version
// before 1.0: the handshake key is the ML-KEM shared secret XOR the ECDH
// shared secret, the only combiner those versions know. Same parameters and
// result as Produce. The requester must finish with ProcessLegacy; one that
// finishes with Process is refused with derec.CodeProtocolViolation.
//
// Deprecated: Pairs with peers before protocol version 1.0 through the XOR
// combiner, which does not bind the ciphertexts; removed once those versions
// are no longer supported. Use Produce.
func (responseAPI) ProduceLegacy(channelID uint64, requestProto, secretKeyMaterial, communicationInfo, parameterRange []byte, unsafeConnection bool) (ProducedResponse, error) {
	envelope, peerTransports, sharedKey, rekeyedChannelID, err := native.ProducePairResponseLegacy(
		channelID, requestProto, secretKeyMaterial, communicationInfo, parameterRange, unsafeConnection)
	if err != nil {
		return ProducedResponse{}, err
	}
	return ProducedResponse{
		Envelope:       envelope,
		PeerTransports: peerTransports,
		SharedKey:      sharedKey,
		ChannelID:      rekeyedChannelID,
	}, nil
}

// Extract decrypts a pairing response envelope (the Envelope returned by
// Produce) using secretKeyMaterial (the requester's SecretKeyMaterial from
// Request.Produce) and returns its (pre-rekey) channel id and inner proto
// bytes.
func (responseAPI) Extract(response, secretKeyMaterial []byte) (ExtractedResponse, error) {
	channelID, responseProto, err := native.ExtractPairResponse(response, secretKeyMaterial)
	if err != nil {
		return ExtractedResponse{}, err
	}
	return ExtractedResponse{ChannelID: channelID, ResponseProto: responseProto}, nil
}

// Process validates a pairing response (the ResponseProto returned by
// Extract) against contactMessage (the InitiatorContactMessage returned by
// Request.Produce), derives the pairing shared key, and returns the
// validated rekeyed channel id. parameterRange is the optional serialized
// ParameterRange this side accepts (nil for none); a response advertising a
// range that does not overlap it is refused with
// derec.CodeIncompatibleParameterRange before any key is derived. A response
// whose fingerprint nonce does not open contactMessage's
// FingerprintCommitment is refused with
// derec.CodeFingerprintCommitmentMismatch.
//
// The handshake key combines the ML-KEM and ECDH shared secrets by binding
// the ciphertexts. A contact creator that speaks a protocol version before
// 1.0 answers with the XOR combiner: finish that pairing with ProcessLegacy.
// A response produced with the other combiner is refused with
// derec.CodeProtocolViolation.
func (responseAPI) Process(contactMessage, responseProto, secretKeyMaterial, parameterRange []byte) (ProcessedResponse, error) {
	sharedKey, channelID, err := native.ProcessPairResponse(contactMessage, responseProto, secretKeyMaterial, parameterRange)
	if err != nil {
		return ProcessedResponse{}, err
	}
	return ProcessedResponse{SharedKey: sharedKey, ChannelID: channelID}, nil
}

// ProcessLegacy is Process for a contact creator that speaks a protocol
// version before 1.0: the handshake key is the ML-KEM shared secret XOR the
// ECDH shared secret, the only combiner those versions know. Same parameters
// and result as Process. A response produced with Produce instead of
// ProduceLegacy is refused with derec.CodeProtocolViolation.
//
// Deprecated: Pairs with peers before protocol version 1.0 through the XOR
// combiner, which does not bind the ciphertexts; removed once those versions
// are no longer supported. Use Process.
func (responseAPI) ProcessLegacy(contactMessage, responseProto, secretKeyMaterial, parameterRange []byte) (ProcessedResponse, error) {
	sharedKey, channelID, err := native.ProcessPairResponseLegacy(contactMessage, responseProto, secretKeyMaterial, parameterRange)
	if err != nil {
		return ProcessedResponse{}, err
	}
	return ProcessedResponse{SharedKey: sharedKey, ChannelID: channelID}, nil
}

// ProducePrePair builds a plaintext PrePair response envelope republishing
// the contact creator's public keys from secretKeyMaterial (the
// SecretKeyMaterial returned by Request.CreateContact), acknowledging
// requestProto (the RequestProto returned by Request.ExtractPrePair).
func (responseAPI) ProducePrePair(channelID uint64, requestProto, secretKeyMaterial []byte) (ProducedPrePairResponse, error) {
	envelope, err := native.ProducePrePairResponse(channelID, requestProto, secretKeyMaterial)
	if err != nil {
		return ProducedPrePairResponse{}, err
	}
	return ProducedPrePairResponse{Envelope: envelope}, nil
}

// ExtractPrePair decodes a plaintext PrePair response envelope (the
// Envelope returned by ProducePrePair) and returns its channel id and inner
// proto bytes.
func (responseAPI) ExtractPrePair(envelope []byte) (ExtractedPrePairResponse, error) {
	channelID, responseProto, err := native.ExtractPrePairResponse(envelope)
	if err != nil {
		return ExtractedPrePairResponse{}, err
	}
	return ExtractedPrePairResponse{ChannelID: channelID, ResponseProto: responseProto}, nil
}

// ProcessPrePair validates a PrePair response (the ResponseProto returned by
// ExtractPrePair) against contactMessage (the ContactModeHashedKeys
// ContactWireBytes returned by Request.CreateContact), recomputing its
// SHA-384 binding hash over the republished keys and returning them once
// verified, along with the echoed nonce. If the recomputed hash does not
// match contactMessage's binding hash, the returned error's Code is
// derec.CodePrepairHashMismatch — the caller MUST NOT proceed to build an
// INLINE_KEYS contact from unvalidated keys.
func (responseAPI) ProcessPrePair(contactMessage, responseProto []byte) (ProcessedPrePair, error) {
	mlkemEncapsulationKey, eciesPublicKey, nonce, fingerprintCommitment, err := native.ProcessPrePairResponse(contactMessage, responseProto)
	if err != nil {
		return ProcessedPrePair{}, err
	}
	return ProcessedPrePair{
		MlkemEncapsulationKey: mlkemEncapsulationKey,
		EciesPublicKey:        eciesPublicKey,
		Nonce:                 nonce,
		FingerprintCommitment: fingerprintCommitment,
	}, nil
}

// ProducePrePairNoKeys is the contact-creator side of a ContactModeNoKeys
// pairing: it generates fresh key material and builds a plaintext PrePair
// response envelope publishing its public keys, acknowledging requestProto
// (the RequestProto returned by Request.ExtractPrePair). The caller MUST
// first match the request's nonce against the contact it issued — the only
// thing that authenticates a NO_KEYS request — and MUST persist the returned
// SecretKeyMaterial.
func (responseAPI) ProducePrePairNoKeys(channelID uint64, requestProto []byte) (ProducedPrePairNoKeysResponse, error) {
	envelope, secretKeyMaterial, err := native.ProducePrePairNoKeysResponse(channelID, requestProto)
	if err != nil {
		return ProducedPrePairNoKeysResponse{}, err
	}
	return ProducedPrePairNoKeysResponse{Envelope: envelope, SecretKeyMaterial: secretKeyMaterial}, nil
}

// ProcessPrePairNoKeys is the scanner side of a ContactModeNoKeys pairing:
// it accepts the contact creator's public keys from responseProto (the
// ResponseProto returned by ExtractPrePair) for contactMessage (the
// ContactModeNoKeys contact), returning them with the echoed nonce. Nothing
// binds these keys to the contact, so the resulting pairing MUST be
// confirmed by comparing Fingerprint out of band before use.
func (responseAPI) ProcessPrePairNoKeys(contactMessage, responseProto []byte) (ProcessedPrePair, error) {
	mlkemEncapsulationKey, eciesPublicKey, nonce, fingerprintCommitment, err := native.ProcessPrePairNoKeysResponse(contactMessage, responseProto)
	if err != nil {
		return ProcessedPrePair{}, err
	}
	return ProcessedPrePair{
		MlkemEncapsulationKey: mlkemEncapsulationKey,
		EciesPublicKey:        eciesPublicKey,
		Nonce:                 nonce,
		FingerprintCommitment: fingerprintCommitment,
	}, nil
}

// Fingerprint returns the human-readable fingerprint of a pairing's
// sharedKey, the same value the protocol's GetFingerprint derives. Both ends
// derive the same value from the same key; a ContactModeNoKeys pairing MUST
// be confirmed by comparing it out of band before use.
func Fingerprint(sharedKey []byte) (string, error) {
	return native.PairingFingerprint(sharedKey)
}

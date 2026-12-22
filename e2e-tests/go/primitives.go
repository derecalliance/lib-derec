// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

// Primitive-level e2e tests: exercises the low-level produce/extract/
// process surface for pairing, sharing, verification, recovery, discovery,
// and unpairing, plus the cross-cutting envelope trace-id helpers. Mirrors
// e2e-tests/rust/src/primitives.rs. Imports only the public
// packages/go/primitives/* packages, packages/go/derec, and
// packages/go/derecpb — the same surface an external consumer has.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/derecalliance/lib-derec/packages/go/derec"
	"github.com/derecalliance/lib-derec/packages/go/derecpb"
	"github.com/derecalliance/lib-derec/packages/go/primitives/channelkey"
	"github.com/derecalliance/lib-derec/packages/go/primitives/discovery"
	"github.com/derecalliance/lib-derec/packages/go/primitives/envelope"
	"github.com/derecalliance/lib-derec/packages/go/primitives/pairing"
	"github.com/derecalliance/lib-derec/packages/go/primitives/recovery"
	"github.com/derecalliance/lib-derec/packages/go/primitives/sharing"
	"github.com/derecalliance/lib-derec/packages/go/primitives/unpairing"
	"github.com/derecalliance/lib-derec/packages/go/primitives/verification"
)

func runPrimitives() {
	runProtocolVersion()
	runPairingFlow()
	runNoKeysPairingFlow()
	runFingerprintCommitmentHandshake()
	runFingerprintNonceTampered()
	runLegacyPairing()
	runAlteredPairingEnvelope()
	runPrePairWithoutCommitment()
	runPrePairKeysSplitAtAnotherPoint()
	runPrePairWithAnotherCommitment()
	runNoKeysRelayCopiesCommitment()
	runSharingFlow()
	runWeightedSplit()
	runVerificationFlow()
	runRecoveryFlow()
	runDiscoveryFlow()
	runEnvelopeTraceID()
	runRotatedChannelPrimitives()
	runRequestReplyTo()
	runUnpairingFlow()
	runLinkedUnpair()
}

// runProtocolVersion prints the core's protocol version and checks it is the
// version the core stamps on the envelopes it produces.
func runProtocolVersion() {
	fmt.Println("=== Protocol version test ===")
	version := derec.CurrentProtocolVersion()
	fmt.Printf("protocol version = %d.%d\n", version.Major, version.Minor)

	wire, err := unpairing.Request.Produce(1, "", sharedKeyFill(1), 0, nil, 1)
	must(err, "unpair request produce")
	var msg derecpb.DeRecMessage
	must(proto.Unmarshal(wire, &msg), "decode envelope")
	assertTrue(int64(version.Major) == int64(msg.GetProtocolVersionMajor()) &&
		int64(version.Minor) == int64(msg.GetProtocolVersionMinor()),
		"protocol version %d.%d differs from envelope stamp %d.%d",
		version.Major, version.Minor, msg.GetProtocolVersionMajor(), msg.GetProtocolVersionMinor())
	fmt.Println("Protocol version test passed.")
}

// runRequestReplyTo checks that a request carries the reply-to endpoints it
// was produced with, in order.
func runRequestReplyTo() {
	fmt.Println("=== Request reply-to test ===")
	key := sharedKeyFill(2)
	replyTo := []unpairing.Endpoint{
		{URI: "https://owner.example/derec", Protocol: int32(derecpb.Protocol_HTTPS)},
		{URI: "https://owner-backup.example/derec", Protocol: int32(derecpb.Protocol_HTTPS)},
	}
	wire, err := unpairing.Request.Produce(3, "bye", key, 0, replyTo, 3)
	must(err, "unpair request produce with reply-to")
	extracted, err := unpairing.Request.Extract(wire, key)
	must(err, "unpair request extract")
	var inner derecpb.UnpairRequestMessage
	must(proto.Unmarshal(extracted.RequestProto, &inner), "decode unpair request")
	got := inner.GetReplyToTransports()
	assertTrue(len(got) == len(replyTo), "reply-to: want %d endpoints got %d", len(replyTo), len(got))
	for i, tp := range got {
		assertTrue(tp.GetUri() == replyTo[i].URI && int32(tp.GetProtocol()) == replyTo[i].Protocol,
			"reply-to[%d]: want %+v got %v", i, replyTo[i], tp)
	}
	fmt.Println("Request reply-to test passed.")
}

// runUnpairingFlow runs an ordinary unpair: the request names the channel it
// travels on, and the answer names it back.
func runUnpairingFlow() {
	fmt.Println("=== Unpairing flow test ===")
	const channelID = uint64(99)
	const memo = "goodbye"
	key := sharedKeyFill(0x22)

	requestWire, err := unpairing.Request.Produce(channelID, memo, key, 0, nil, channelID)
	must(err, "unpair request produce")
	request, err := unpairing.Request.Extract(requestWire, key)
	must(err, "unpair request extract")
	assertTrue(request.ChannelID == channelID, "unpair request: channel id %d, want %d", request.ChannelID, channelID)
	assertTrue(request.UnpairChannelID == channelID,
		"unpair request: unpair channel id %d, want %d", request.UnpairChannelID, channelID)
	assertTrue(request.Memo == memo, "unpair request: memo %q, want %q", request.Memo, memo)

	responseWire, err := unpairing.Response.Produce(channelID, key, 0, request.UnpairChannelID)
	must(err, "unpair response produce")
	response, err := unpairing.Response.Extract(responseWire, key)
	must(err, "unpair response extract")
	assertTrue(response.ChannelID == channelID, "unpair response: channel id %d, want %d", response.ChannelID, channelID)
	assertTrue(response.UnpairChannelID == channelID,
		"unpair response: unpair channel id %d, want %d", response.UnpairChannelID, channelID)
	must(unpairing.Response.Process(response.ResponseProto), "unpair response process")
	fmt.Println("Unpairing flow test passed.")
}

// runLinkedUnpair runs a linked unpair: the request travels on one channel
// and names a channel linked to it, and the answer names that channel back.
func runLinkedUnpair() {
	fmt.Println("=== Linked unpair test ===")
	const channelID = uint64(7)
	const linkedID = uint64(9)
	key := sharedKeyFill(0x24)

	requestWire, err := unpairing.Request.Produce(channelID, "leaving", key, 0, nil, linkedID)
	must(err, "linked unpair request produce")
	request, err := unpairing.Request.Extract(requestWire, key)
	must(err, "linked unpair request extract")
	assertTrue(request.ChannelID == channelID,
		"linked unpair request: channel id %d, want %d", request.ChannelID, channelID)
	assertTrue(request.UnpairChannelID == linkedID,
		"linked unpair request: unpair channel id %d, want %d", request.UnpairChannelID, linkedID)

	responseWire, err := unpairing.Response.Produce(channelID, key, 0, request.UnpairChannelID)
	must(err, "linked unpair response produce")
	response, err := unpairing.Response.Extract(responseWire, key)
	must(err, "linked unpair response extract")
	assertTrue(response.ChannelID == channelID,
		"linked unpair response: channel id %d, want %d", response.ChannelID, channelID)
	assertTrue(response.UnpairChannelID == linkedID,
		"linked unpair response: unpair channel id %d, want %d", response.UnpairChannelID, linkedID)
	must(unpairing.Response.Process(response.ResponseProto), "linked unpair response process")
	fmt.Println("Linked unpair test passed.")
}

// transportListBytes frames a preference-ordered endpoint list the way
// CreateContact and Request.Produce take it: each proto-encoded
// derecpb.TransportProtocol preceded by its varint byte length, the same
// framing protobuf uses for a repeated embedded message field. The SDK makes
// no assumption about how the application constructs these, so they cross as
// raw bytes.
func transportListBytes(uris ...string) []byte {
	var out []byte
	for _, uri := range uris {
		entry, err := proto.Marshal(&derecpb.TransportProtocol{
			Uri:      uri,
			Protocol: derecpb.Protocol_HTTPS,
		})
		if err != nil {
			fail("marshal TransportProtocol: %v", err)
		}
		out = binary.AppendUvarint(out, uint64(len(entry)))
		out = append(out, entry...)
	}
	return out
}

func sharedKeyFill(fill byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = fill
	}
	return key
}

// runPairingFlow mirrors run_pairing_flow_test in e2e-tests/rust/src/primitives.rs:
// a full INLINE_KEYS handshake, asserting both sides derive the same shared
// key and the same rekeyed channel id, which must differ from the original.
func runPairingFlow() {
	fmt.Println("=== Pairing flow test ===")

	const channelID = uint64(1)

	aliceTransport := transportListBytes("https://example.com/alice")
	created, err := pairing.Request.CreateContact(channelID, pairing.ContactModeInlineKeys, aliceTransport, nil)
	must(err, "pairing.Request.CreateContact")
	assertTrue(len(created.ContactWireBytes) != 0, "contact wire bytes must not be empty")
	assertTrue(len(created.SecretKeyMaterial) != 0, "contact secret key material must not be empty")

	_, err = pairing.Request.DecodeContact(created.ContactWireBytes)
	must(err, "pairing.Request.DecodeContact")

	bobTransport := transportListBytes("https://example.com/helper")
	producedReq, err := pairing.Request.Produce(pairing.SenderKindHelper, bobTransport, created.ContactWireBytes, nil, nil)
	must(err, "pairing.Request.Produce")
	assertTrue(len(producedReq.Envelope) != 0, "pair request envelope must not be empty")
	assertTrue(len(producedReq.SecretKeyMaterial) != 0, "pair request secret key material must not be empty")

	extractedReq, err := pairing.Request.Extract(producedReq.Envelope, created.SecretKeyMaterial, nil)
	must(err, "pairing.Request.Extract")
	assertTrue(len(extractedReq.RequestProto) != 0, "extracted pair request proto must not be empty")

	producedResp, err := pairing.Response.Produce(channelID, extractedReq.RequestProto, created.SecretKeyMaterial, nil, nil, false)
	must(err, "pairing.Response.Produce")
	assertTrue(len(producedResp.Envelope) != 0, "pair response envelope must not be empty")
	assertTrue(len(producedResp.PeerTransports) != 0, "peer transports must not be empty")
	assertTrue(len(producedResp.SharedKey) != 0, "initiator shared key must not be empty")

	extractedResp, err := pairing.Response.Extract(producedResp.Envelope, producedReq.SecretKeyMaterial)
	must(err, "pairing.Response.Extract")
	assertTrue(len(extractedResp.ResponseProto) != 0, "extracted pair response proto must not be empty")

	processed, err := pairing.Response.Process(producedReq.InitiatorContactMessage, extractedResp.ResponseProto, producedReq.SecretKeyMaterial, nil)
	must(err, "pairing.Response.Process")
	assertTrue(len(processed.SharedKey) != 0, "responder shared key must not be empty")

	assertTrue(bytes.Equal(producedResp.SharedKey, processed.SharedKey), "shared keys derived by both sides must match")
	assertTrue(producedResp.ChannelID == processed.ChannelID, "both sides must derive the same rekeyed channel id")
	assertTrue(producedResp.ChannelID != channelID, "rekeyed channel id must differ from the pre-rekey id")

	fmt.Println("Pairing flow test passed.")
}

// runNoKeysPairingFlow drives a complete NO_KEYS pairing through primitives
// only: the creator authenticates the PrePair request by nonce and generates
// keys on the spot, the scanner accepts them unbound and finishes the
// handshake against an INLINE_KEYS-shaped contact, and both ends confirm the
// pairing by comparing fingerprints.
func runNoKeysPairingFlow() {
	fmt.Println("=== Pairing flow test (NO_KEYS + PrePair) ===")

	const channelID = uint64(4)
	nonce := uint64(424242)

	aliceContact, err := pairing.Request.CreateContact(channelID, pairing.ContactModeNoKeys, transportListBytes("https://example.com/alice/ephemeral"), &nonce)
	must(err, "pairing.Request.CreateContact (NO_KEYS)")
	_, err = pairing.Request.DecodeContact(aliceContact.ContactWireBytes)
	must(err, "pairing.Request.DecodeContact (NO_KEYS)")

	prepairReq, err := pairing.Request.ProducePrePair(transportListBytes("https://example.com/helper/ephemeral"), aliceContact.ContactWireBytes)
	must(err, "pairing.Request.ProducePrePair")

	extractedReq, err := pairing.Request.ExtractPrePair(prepairReq.Envelope)
	must(err, "pairing.Request.ExtractPrePair")
	var reqMsg derecpb.PrePairRequestMessage
	must(proto.Unmarshal(extractedReq.RequestProto, &reqMsg), "decode PrePairRequestMessage")
	assertTrue(reqMsg.GetNonce() == nonce, "PrePair request nonce %d must match the issued contact nonce %d", reqMsg.GetNonce(), nonce)

	prepairResp, err := pairing.Response.ProducePrePairNoKeys(channelID, extractedReq.RequestProto)
	must(err, "pairing.Response.ProducePrePairNoKeys")
	assertTrue(len(prepairResp.SecretKeyMaterial) != 0, "NO_KEYS PrePair response must carry secret key material")

	extractedResp, err := pairing.Response.ExtractPrePair(prepairResp.Envelope)
	must(err, "pairing.Response.ExtractPrePair")

	processed, err := pairing.Response.ProcessPrePairNoKeys(aliceContact.ContactWireBytes, extractedResp.ResponseProto)
	must(err, "pairing.Response.ProcessPrePairNoKeys")
	assertTrue(len(processed.MlkemEncapsulationKey) != 0 && len(processed.EciesPublicKey) != 0, "NO_KEYS PrePair must return both public keys")
	assertTrue(processed.Nonce == nonce, "NO_KEYS PrePair must echo the contact nonce")
	assertTrue(len(processed.FingerprintCommitment) == 32, "NO_KEYS PrePair must return a 32-byte fingerprint commitment")

	filledIn := inlineKeysContact(aliceContact.ContactWireBytes, processed)

	pairReq, err := pairing.Request.Produce(pairing.SenderKindHelper, transportListBytes("https://example.com/helper"), filledIn, nil, nil)
	must(err, "pairing.Request.Produce")
	extractedPairReq, err := pairing.Request.Extract(pairReq.Envelope, prepairResp.SecretKeyMaterial, nil)
	must(err, "pairing.Request.Extract")
	produced, err := pairing.Response.Produce(channelID, extractedPairReq.RequestProto, prepairResp.SecretKeyMaterial, nil, nil, false)
	must(err, "pairing.Response.Produce")
	extractedPairResp, err := pairing.Response.Extract(produced.Envelope, pairReq.SecretKeyMaterial)
	must(err, "pairing.Response.Extract")
	processedPair, err := pairing.Response.Process(pairReq.InitiatorContactMessage, extractedPairResp.ResponseProto, pairReq.SecretKeyMaterial, nil)
	must(err, "pairing.Response.Process")

	assertTrue(bytes.Equal(produced.SharedKey, processedPair.SharedKey), "shared keys derived by both sides must match (NO_KEYS path)")
	assertTrue(produced.ChannelID == processedPair.ChannelID, "both sides must derive the same rekeyed channel id (NO_KEYS path)")

	aliceFP, err := pairing.Fingerprint(produced.SharedKey)
	must(err, "pairing.Fingerprint (creator)")
	bobFP, err := pairing.Fingerprint(processedPair.SharedKey)
	must(err, "pairing.Fingerprint (scanner)")
	assertTrue(aliceFP != "" && aliceFP == bobFP, "fingerprints must be equal and non-empty: creator=%q scanner=%q", aliceFP, bobFP)
	fmt.Printf("  fingerprints match: %s\n", aliceFP)

	_, err = pairing.Fingerprint(make([]byte, 31))
	assertTrue(err != nil, "pairing.Fingerprint must refuse a 31-byte shared key")

	fmt.Println("Pairing flow test (NO_KEYS + PrePair) passed.")
}

// runSharingFlow mirrors run_sharing_flow_test in e2e-tests/rust/src/primitives.rs:
// split a secret into committed shares across three channels, then walk the
// full store-share request/response/process round trip for each.
func runSharingFlow() {
	fmt.Println("=== Sharing flow test ===")

	const secretID = uint64(0x0102_0304_05ff)
	secretData := []byte{5, 6, 7, 8, 255}
	channelIDs := []uint64{1, 2, 3}
	const threshold = 2
	const version = uint32(1)

	channels := []sharing.WeightedChannel{{ChannelID: 1, Weight: 1}, {ChannelID: 2, Weight: 1}, {ChannelID: 3, Weight: 1}}
	shares, err := sharing.Request.Split(secretID, secretData, channels, threshold, version)
	must(err, "sharing.Request.Split")
	assertTrue(len(shares) == len(channelIDs), "expected one share per channel, got %d", len(shares))

	sharedKey := sharedKeyFill(42)

	for _, channelID := range channelIDs {
		committedShare, ok := shares[channelID]
		assertTrue(ok, "missing share for channel %d", channelID)
		assertTrue(len(committedShare) != 0, "empty committed share for channel %d", channelID)

		requestWire, err := sharing.Request.Produce(channelID, version, secretID, committedShare, 0, "", sharedKey, 0, nil)
		must(err, fmt.Sprintf("sharing.Request.Produce channel %d", channelID))
		assertTrue(len(requestWire) != 0, "empty store share request envelope for channel %d", channelID)

		extractedReq, err := sharing.Request.Extract(requestWire, sharedKey)
		must(err, fmt.Sprintf("sharing.Request.Extract channel %d", channelID))

		respResult, err := sharing.Response.Produce(channelID, extractedReq.RequestProto, sharedKey, 0)
		must(err, fmt.Sprintf("sharing.Response.Produce channel %d", channelID))
		assertTrue(len(respResult.Envelope) != 0, "empty store share response envelope for channel %d", channelID)
		assertTrue(len(respResult.CommittedShare) != 0, "empty committed_share for channel %d", channelID)
		assertTrue(respResult.SecretID == secretID, "secret_id mismatch for channel %d", channelID)
		assertTrue(respResult.Version == version, "version mismatch for channel %d", channelID)

		extractedResp, err := sharing.Response.Extract(respResult.Envelope, sharedKey)
		must(err, fmt.Sprintf("sharing.Response.Extract channel %d", channelID))

		must(sharing.Response.Process(version, extractedResp.ResponseProto), fmt.Sprintf("sharing.Response.Process channel %d", channelID))
	}

	fmt.Println("Sharing flow test passed.")
}

// runWeightedSplit mirrors a weighted Split call: channel 1 gets two
// subshares, channel 2 gets three, and channel 3 (weight 1) gets the
// unweighted default of one, decoded from the committed share's
// DeRecShare.subshares count.
func runWeightedSplit() {
	fmt.Println("=== Weighted split test ===")

	const secretID = uint64(0x0102_0304_05ff)
	secretData := []byte{5, 6, 7, 8, 255}
	channelIDs := []uint64{1, 2, 3}
	const threshold = 4
	const version = uint32(1)
	channels := []sharing.WeightedChannel{{ChannelID: 1, Weight: 2}, {ChannelID: 2, Weight: 3}, {ChannelID: 3, Weight: 1}}

	shares, err := sharing.Request.Split(secretID, secretData, channels, threshold, version)
	must(err, "sharing.Request.Split (weighted)")

	wantSubshares := map[uint64]int{1: 2, 2: 3, 3: 1}
	for _, id := range channelIDs {
		var committed derecpb.CommittedDeRecShare
		must(proto.Unmarshal(shares[id], &committed), fmt.Sprintf("decode CommittedDeRecShare channel %d", id))
		var share derecpb.DeRecShare
		must(proto.Unmarshal(committed.GetDeRecShare(), &share), fmt.Sprintf("decode DeRecShare channel %d", id))
		assertTrue(len(share.GetSubshares()) == wantSubshares[id], "channel %d: expected %d subshares, got %d", id, wantSubshares[id], len(share.GetSubshares()))
	}

	fmt.Println("Weighted split test passed.")
}

// runVerificationFlow mirrors run_verification_flow_test in
// e2e-tests/rust/src/primitives.rs: challenge channel 1 for its share of a
// split secret, confirm a response proving possession of the exact share
// validates, and confirm a response checked against a different channel's
// share content does not.
func runVerificationFlow() {
	fmt.Println("=== Verification flow test ===")

	const secretID = uint64(0x0102_0304_05ff)
	secretData := []byte{5, 6, 7, 8, 255}
	channels := []sharing.WeightedChannel{{ChannelID: 1, Weight: 1}, {ChannelID: 2, Weight: 1}, {ChannelID: 3, Weight: 1}}
	const threshold = 2
	const version = uint32(1)
	const channel1, channel2 = uint64(1), uint64(2)

	sharedKey := sharedKeyFill(1)

	shares, err := sharing.Request.Split(secretID, secretData, channels, threshold, version)
	must(err, "sharing.Request.Split")
	shareContent1 := shares[channel1]
	shareContent2 := shares[channel2]

	challengeEnvelope, err := verification.Request.Produce(channel1, secretID, version, sharedKey, 0, nil)
	must(err, "verification.Request.Produce")

	extractedReq, err := verification.Request.Extract(challengeEnvelope, sharedKey)
	must(err, "verification.Request.Extract")
	assertTrue(extractedReq.ChannelID == channel1, "channel_id mismatch in verification request: got %d want %d", extractedReq.ChannelID, channel1)

	respEnvelope, err := verification.Response.Produce(channel1, extractedReq.RequestProto, sharedKey, 0, shareContent1)
	must(err, "verification.Response.Produce")
	assertTrue(len(respEnvelope) != 0, "verification response envelope must not be empty")

	extractedResp, err := verification.Response.Extract(respEnvelope, sharedKey)
	must(err, "verification.Response.Extract")
	assertTrue(extractedResp.ChannelID == channel1, "channel_id mismatch in verification response")

	valid, err := verification.Response.Process(extractedReq.RequestProto, extractedResp.ResponseProto, shareContent1)
	must(err, "verification.Response.Process (valid case)")
	assertTrue(valid, "expected a valid verification response")

	respEnvelope2, err := verification.Response.Produce(channel1, extractedReq.RequestProto, sharedKey, 0, shareContent1)
	must(err, "second verification.Response.Produce")
	extractedResp2, err := verification.Response.Extract(respEnvelope2, sharedKey)
	must(err, "second verification.Response.Extract")

	invalid, err := verification.Response.Process(extractedReq.RequestProto, extractedResp2.ResponseProto, shareContent2)
	must(err, "verification.Response.Process (invalid case)")
	assertTrue(!invalid, "expected an invalid verification response for the wrong share")

	fmt.Println("Verification flow test passed.")
}

// runRecoveryFlow mirrors run_recovery_flow_test in e2e-tests/rust/src/primitives.rs:
// store committed shares with two of three channels, walk the get-share
// request/response exchange with each, and reconstruct the original secret.
func runRecoveryFlow() {
	fmt.Println("=== Recovery flow test ===")

	const secretID = uint64(0x0102_0304_05ff)
	secretData := []byte{5, 6, 7, 8, 255}
	channels := []sharing.WeightedChannel{{ChannelID: 1, Weight: 1}, {ChannelID: 2, Weight: 1}, {ChannelID: 3, Weight: 1}}
	const threshold = 2
	const version = uint32(1)

	shares, err := sharing.Request.Split(secretID, secretData, channels, threshold, version)
	must(err, "sharing.Request.Split")

	keys := map[uint64][]byte{1: sharedKeyFill(1), 2: sharedKeyFill(2), 3: sharedKeyFill(3)}

	storedRequests := make(map[uint64][]byte)
	for _, channelID := range []uint64{1, 2} {
		key := keys[channelID]

		requestWire, err := sharing.Request.Produce(channelID, version, secretID, shares[channelID], 0, "", key, 0, nil)
		must(err, fmt.Sprintf("sharing.Request.Produce channel %d", channelID))

		extracted, err := sharing.Request.Extract(requestWire, key)
		must(err, fmt.Sprintf("sharing.Request.Extract channel %d", channelID))

		storedRequests[channelID] = extracted.RequestProto
	}

	var responses []recovery.ShareResponse
	for _, channelID := range []uint64{1, 2} {
		key := keys[channelID]

		getRequestWire, err := recovery.Request.Produce(channelID, secretID, version, key, 0, nil)
		must(err, fmt.Sprintf("recovery.Request.Produce channel %d", channelID))

		extractedReq, err := recovery.Request.Extract(getRequestWire, key)
		must(err, fmt.Sprintf("recovery.Request.Extract channel %d", channelID))
		assertTrue(extractedReq.ChannelID == channelID, "recovery request channel_id mismatch for channel %d", channelID)

		getResponseWire, err := recovery.Response.Produce(channelID, extractedReq.RequestProto, storedRequests[channelID], key, 0)
		must(err, fmt.Sprintf("recovery.Response.Produce channel %d", channelID))

		extractedResp, err := recovery.Response.Extract(getResponseWire, key)
		must(err, fmt.Sprintf("recovery.Response.Extract channel %d", channelID))
		assertTrue(extractedResp.ChannelID == channelID, "recovery response channel_id mismatch for channel %d", channelID)

		responses = append(responses, recovery.ShareResponse{Response: getResponseWire, SharedKey: key})
	}

	recovered, err := recovery.Response.Recover(responses, secretID, version)
	must(err, "recovery.Response.Recover")
	assertTrue(bytes.Equal(recovered, secretData), "recovered secret does not match the original: got %x want %x", recovered, secretData)

	fmt.Println("Recovery flow test passed.")
}

// runDiscoveryFlow mirrors run_discovery_flow_test in e2e-tests/rust/src/primitives.rs:
// a discovery request/response round trip advertising a small secret-id/
// version list, asserting it decodes unchanged.
func runDiscoveryFlow() {
	fmt.Println("=== Discovery flow test ===")

	const channelID = uint64(7)
	sharedKey := sharedKeyFill(11)

	requestWire, err := discovery.Request.Produce(channelID, sharedKey, 0, nil)
	must(err, "discovery.Request.Produce")
	assertTrue(len(requestWire) != 0, "discovery request envelope must not be empty")

	_, err = discovery.Request.Extract(requestWire, sharedKey)
	must(err, "discovery.Request.Extract")

	secretList := []discovery.SecretVersionEntry{
		{
			SecretID: 0xABCD,
			Versions: []discovery.VersionEntry{
				{Version: 1, Description: "wallet seed", ChannelID: channelID},
				{Version: 2, Description: "wallet seed v2", ChannelID: channelID},
			},
		},
	}

	responseWire, err := discovery.Response.Produce(channelID, secretList, sharedKey, 0)
	must(err, "discovery.Response.Produce")

	extractedResp, err := discovery.Response.Extract(responseWire, sharedKey)
	must(err, "discovery.Response.Extract")

	processed, err := discovery.Response.Process(extractedResp.ResponseProto)
	must(err, "discovery.Response.Process")

	assertTrue(len(processed) == len(secretList), "discovery secret list must round-trip unchanged: got %d entries want %d", len(processed), len(secretList))
	assertTrue(processed[0].SecretID == secretList[0].SecretID, "secret_id mismatch: got %d want %d", processed[0].SecretID, secretList[0].SecretID)
	assertTrue(len(processed[0].Versions) == len(secretList[0].Versions), "versions count mismatch")
	for i := range secretList[0].Versions {
		assertTrue(processed[0].Versions[i].Version == secretList[0].Versions[i].Version, "version mismatch at index %d", i)
		assertTrue(processed[0].Versions[i].Description == secretList[0].Versions[i].Description, "description mismatch at index %d", i)
		assertTrue(processed[0].Versions[i].ChannelID == secretList[0].Versions[i].ChannelID, "channel_id mismatch at index %d", i)
	}

	fmt.Println("Discovery flow test passed.")
}

// runEnvelopeTraceID mirrors run_envelope_trace_id_test in
// e2e-tests/rust/src/primitives.rs: the trace_id helpers round-trip a value
// through an envelope's outer field without disturbing the encrypted inner
// payload — Extract still succeeds after re-stamping, and EncryptedPayload
// reads the same bytes off the re-stamped copy and different bytes off
// another message.
func runEnvelopeTraceID() {
	fmt.Println("=== Envelope trace_id helpers test ===")

	const channelID = uint64(42)
	sharedKey := sharedKeyFill(9)

	result, err := discovery.Request.Produce(channelID, sharedKey, 0, nil)
	must(err, "discovery.Request.Produce")

	traceBefore, err := envelope.ReadTraceID(result)
	must(err, "envelope.ReadTraceID (before)")
	assertTrue(traceBefore == 0, "primitive default trace_id must be 0, got %d", traceBefore)

	const traceID = uint64(0xDEAD_BEEF_F00D_CAFE)
	stamped, err := envelope.ApplyTraceID(result, traceID)
	must(err, "envelope.ApplyTraceID")

	traceAfter, err := envelope.ReadTraceID(stamped)
	must(err, "envelope.ReadTraceID (after)")
	assertTrue(traceAfter == traceID, "trace_id must round-trip through apply + read: got %d want %d", traceAfter, traceID)

	_, err = discovery.Request.Extract(stamped, sharedKey)
	must(err, "discovery.Request.Extract on re-stamped envelope")

	original, err := envelope.EncryptedPayload(result)
	must(err, "envelope.EncryptedPayload (original)")
	restamped, err := envelope.EncryptedPayload(stamped)
	must(err, "envelope.EncryptedPayload (re-stamped)")
	assertTrue(len(original) > 0 && bytes.Equal(original, restamped), "a re-stamped copy must carry the same encrypted payload")

	other, err := discovery.Request.Produce(channelID, sharedKey, 0, nil)
	must(err, "discovery.Request.Produce (second message)")
	otherPayload, err := envelope.EncryptedPayload(other)
	must(err, "envelope.EncryptedPayload (second message)")
	assertTrue(!bytes.Equal(original, otherPayload), "two messages must carry different encrypted payloads")

	fmt.Println("Envelope trace_id helpers test passed.")
}

// runRotatedChannelPrimitives checks the primitives on a channel whose key has
// advanced: the producer stamps the key's epoch into the envelope sequence,
// the receiver reads it, derives the key at that epoch, and extracts.
func runRotatedChannelPrimitives() {
	fmt.Println("=== Primitives on a rotated channel test ===")

	const channelID, secretID, version = uint64(42), uint64(7), uint32(1)
	k0 := sharedKeyFill(9)

	k3, err := channelkey.Derive(k0, 0, 3)
	must(err, "channelkey.Derive(k0, 0, 3)")
	assertTrue(len(k3) == 32 && !bytes.Equal(k3, k0), "derived key must be 32 bytes and differ from k0")

	wire, err := verification.Request.Produce(channelID, secretID, version, k3, 3, nil)
	must(err, "verification.Request.Produce at epoch 3")

	seq, err := envelope.ReadSequence(wire)
	must(err, "envelope.ReadSequence")
	assertTrue(seq == 3, "envelope sequence must be 3, got %d", seq)

	receiverKey, err := channelkey.Derive(k0, 0, seq)
	must(err, "channelkey.Derive(k0, 0, seq)")
	assertTrue(bytes.Equal(receiverKey, k3), "receiver-derived key must equal the sender's key at epoch 3")
	_, err = verification.Request.Extract(wire, receiverKey)
	must(err, "verification.Request.Extract with the derived key")

	_, err = verification.Request.Extract(wire, k0)
	assertTrue(err != nil, "Extract with the epoch-0 key must fail on an epoch-3 envelope")

	assertInvalidInput := func(err error, context string) {
		var derr *derec.Error
		assertTrue(errors.As(err, &derr) && derr.Code == derec.CodeInvalidInput,
			"%s: want invalid-input code %d, got %#v", context, derec.CodeInvalidInput, err)
	}
	_, err = channelkey.Derive(k3, 3, 2)
	assertInvalidInput(err, "backward derive")
	_, err = channelkey.Derive(k0, 0, 513)
	assertInvalidInput(err, "derive beyond 512 steps")
	_, err = channelkey.Derive(k0, 0, 512)
	must(err, "channelkey.Derive(k0, 0, 512)")

	fmt.Println("Primitives on a rotated channel test passed.  ✓")
}

// inlineKeysContact rewrites a HASHED_KEYS or NO_KEYS contact into the
// INLINE_KEYS shape Request.Produce requires, carrying the keys and the
// fingerprint commitment the PrePair leg returned.
func inlineKeysContact(contactWireBytes []byte, keys pairing.ProcessedPrePair) []byte {
	var contact derecpb.ContactMessage
	must(proto.Unmarshal(contactWireBytes, &contact), "decode ContactMessage")
	contact.ContactMode = derecpb.ContactMode_INLINE_KEYS
	contact.MlkemEncapsulationKey = keys.MlkemEncapsulationKey
	contact.EciesPublicKey = keys.EciesPublicKey
	contact.FingerprintCommitment = keys.FingerprintCommitment
	contact.ContactBindingHash = nil
	filledIn, err := proto.Marshal(&contact)
	must(err, "encode filled-in ContactMessage")
	return filledIn
}

// assertPairingCode fails unless err is a *derec.Error in the pairing
// category carrying code.
func assertPairingCode(err error, code int32, context string) {
	var derr *derec.Error
	assertTrue(errors.As(err, &derr) && derr.Code == code && derr.Category == derec.CategoryPairing,
		"%s: want pairing error code %d, got %#v", context, code, err)
}

// inlineKeysHandshakeResult is one INLINE_KEYS handshake up to the scanner
// holding the decrypted pair response, plus the key the creator derived.
type inlineKeysHandshakeResult struct {
	initiatorContact []byte
	responseProto    []byte
	scannerSecret    []byte
	creatorKey       []byte
	creatorChannelID uint64
}

// producePairResponse is the creator's side of a pairing:
// pairing.Response.Produce or its legacy twin.
type producePairResponse func(channelID uint64, requestProto, secretKeyMaterial, communicationInfo, parameterRange []byte, unsafeConnection bool) (pairing.ProducedResponse, error)

func inlineKeysHandshake() inlineKeysHandshakeResult {
	return inlineKeysHandshakeWith(pairing.Response.Produce)
}

// inlineKeysHandshakeWith is inlineKeysHandshake with the creator answering
// through produce.
func inlineKeysHandshakeWith(produce producePairResponse) inlineKeysHandshakeResult {
	const channelID = uint64(42)
	created, err := pairing.Request.CreateContact(channelID, pairing.ContactModeInlineKeys, transportListBytes("https://relay.example/alice"), nil)
	must(err, "pairing.Request.CreateContact")
	contact, err := pairing.Request.DecodeContact(created.ContactWireBytes)
	must(err, "pairing.Request.DecodeContact")
	assertTrue(len(contact.FingerprintCommitment) == 32, "an INLINE_KEYS contact must carry a 32-byte fingerprint commitment")

	req, err := pairing.Request.Produce(pairing.SenderKindHelper, transportListBytes("https://relay.example/bob"), created.ContactWireBytes, nil, nil)
	must(err, "pairing.Request.Produce")
	extractedReq, err := pairing.Request.Extract(req.Envelope, created.SecretKeyMaterial, nil)
	must(err, "pairing.Request.Extract")
	produced, err := produce(channelID, extractedReq.RequestProto, created.SecretKeyMaterial, nil, nil, false)
	must(err, "pairing.Response.Produce")
	extractedResp, err := pairing.Response.Extract(produced.Envelope, req.SecretKeyMaterial)
	must(err, "pairing.Response.Extract")
	return inlineKeysHandshakeResult{
		initiatorContact: req.InitiatorContactMessage,
		responseProto:    extractedResp.ResponseProto,
		scannerSecret:    req.SecretKeyMaterial,
		creatorKey:       produced.SharedKey,
		creatorChannelID: produced.ChannelID,
	}
}

// runLegacyPairing: a peer before protocol 1.0 combines the pairing secrets
// by XOR only. Both sides of a pairing with it use the legacy functions, and
// a pairing that mixes the two combiners is refused.
func runLegacyPairing() {
	fmt.Println("=== Legacy pairing test ===")
	h := inlineKeysHandshakeWith(pairing.Response.ProduceLegacy)

	processed, err := pairing.Response.ProcessLegacy(h.initiatorContact, h.responseProto, h.scannerSecret, nil)
	must(err, "pairing.Response.ProcessLegacy")
	assertTrue(bytes.Equal(processed.SharedKey, h.creatorKey), "both sides of a legacy pairing must derive the same shared key")
	assertTrue(processed.ChannelID == h.creatorChannelID, "both sides of a legacy pairing must derive the same rekeyed channel id")

	_, err = pairing.Response.Process(h.initiatorContact, h.responseProto, h.scannerSecret, nil)
	assertPairingCode(err, derec.CodeProtocolViolation, "pairing.Response.Process (legacy response)")

	fmt.Println("Legacy pairing test passed.")
}

// withMessage is envelope with its `message` field (number 6) replaced by
// message: a field repeated later in the bytes overrides the earlier one.
func withMessage(env, message []byte) []byte {
	out := append([]byte{}, env...)
	out = append(out, 6<<3|2)
	n := len(message)
	for n >= 0x80 {
		out = append(out, byte(n&0x7F)|0x80)
		n >>= 7
	}
	out = append(out, byte(n))
	return append(out, message...)
}

// runAlteredPairingEnvelope: a pair request whose encrypted payload was
// altered in transit is refused with an encryption error.
func runAlteredPairingEnvelope() {
	fmt.Println("=== Altered pairing envelope is refused ===")
	created, err := pairing.Request.CreateContact(33, pairing.ContactModeInlineKeys, transportListBytes("https://example.com/alice"), nil)
	must(err, "pairing.Request.CreateContact")
	req, err := pairing.Request.Produce(pairing.SenderKindHelper, transportListBytes("https://example.com/helper"), created.ContactWireBytes, nil, nil)
	must(err, "pairing.Request.Produce")

	payload, err := envelope.EncryptedPayload(req.Envelope)
	must(err, "envelope.EncryptedPayload")
	_, err = pairing.Request.Extract(withMessage(req.Envelope, payload), created.SecretKeyMaterial, nil)
	must(err, "pairing.Request.Extract (unaltered copy)")

	// A length prefix of u32::MAX with nothing after it.
	_, err = pairing.Request.Extract(withMessage(req.Envelope, []byte{0xFF, 0xFF, 0xFF, 0xFF}), created.SecretKeyMaterial, nil)
	assertPairingCode(err, derec.CodeEncryption, "pairing.Request.Extract (bare length prefix)")

	// One unused flag bit of the ephemeral key flipped: the same point,
	// another encoding.
	reencoded, err := envelope.EncryptedPayload(req.Envelope)
	must(err, "envelope.EncryptedPayload")
	reencoded[4+64] ^= 0x02
	_, err = pairing.Request.Extract(withMessage(req.Envelope, reencoded), created.SecretKeyMaterial, nil)
	assertPairingCode(err, derec.CodeEncryption, "pairing.Request.Extract (ephemeral key in another encoding)")

	fmt.Println("Altered pairing envelope is refused passed.")
}

// runFingerprintCommitmentHandshake: an honest INLINE_KEYS handshake reveals
// a 32-byte fingerprint nonce, and both sides derive the same channel key and
// fingerprint from it.
func runFingerprintCommitmentHandshake() {
	fmt.Println("=== Fingerprint commitment test (honest InlineKeys) ===")
	h := inlineKeysHandshake()

	var resp derecpb.PairResponseMessage
	must(proto.Unmarshal(h.responseProto, &resp), "decode PairResponseMessage")
	assertTrue(len(resp.GetFingerprintNonce()) == 32, "the pair response must reveal a 32-byte fingerprint nonce, got %d bytes", len(resp.GetFingerprintNonce()))

	processed, err := pairing.Response.Process(h.initiatorContact, h.responseProto, h.scannerSecret, nil)
	must(err, "pairing.Response.Process")
	assertTrue(bytes.Equal(processed.SharedKey, h.creatorKey), "both sides must derive the same channel key")
	creatorFP, err := pairing.Fingerprint(h.creatorKey)
	must(err, "pairing.Fingerprint (creator)")
	scannerFP, err := pairing.Fingerprint(processed.SharedKey)
	must(err, "pairing.Fingerprint (scanner)")
	assertTrue(creatorFP == scannerFP, "fingerprints must match: creator=%q scanner=%q", creatorFP, scannerFP)

	fmt.Println("Fingerprint commitment test (honest InlineKeys) passed.")
}

// runFingerprintNonceTampered: a pair response whose fingerprint nonce does
// not open the contact's commitment is refused.
func runFingerprintNonceTampered() {
	fmt.Println("=== Fingerprint commitment test (tampered nonce) ===")
	h := inlineKeysHandshake()

	var resp derecpb.PairResponseMessage
	must(proto.Unmarshal(h.responseProto, &resp), "decode PairResponseMessage")
	resp.FingerprintNonce[0] ^= 1
	tampered, err := proto.Marshal(&resp)
	must(err, "encode tampered PairResponseMessage")

	_, err = pairing.Response.Process(h.initiatorContact, tampered, h.scannerSecret, nil)
	assertPairingCode(err, derec.CodeFingerprintCommitmentMismatch, "pairing.Response.Process (tampered nonce)")

	fmt.Println("Fingerprint commitment test (tampered nonce) passed.")
}

// prePairLeg runs the PrePair exchange for a fresh contact of mode, returning
// the contact, the PrePair request proto, and the creator's response proto.
func prePairLeg(mode pairing.ContactMode) (contact, requestProto, responseProto []byte) {
	const channelID = uint64(7)
	nonce := uint64(4321)
	created, err := pairing.Request.CreateContact(channelID, mode, transportListBytes("https://relay.example/alice"), &nonce)
	must(err, "pairing.Request.CreateContact")
	req, err := pairing.Request.ProducePrePair(transportListBytes("https://relay.example/bob"), created.ContactWireBytes)
	must(err, "pairing.Request.ProducePrePair")
	extractedReq, err := pairing.Request.ExtractPrePair(req.Envelope)
	must(err, "pairing.Request.ExtractPrePair")
	var envelope []byte
	if mode == pairing.ContactModeNoKeys {
		answer, err := pairing.Response.ProducePrePairNoKeys(channelID, extractedReq.RequestProto)
		must(err, "pairing.Response.ProducePrePairNoKeys")
		envelope = answer.Envelope
	} else {
		answer, err := pairing.Response.ProducePrePair(channelID, extractedReq.RequestProto, created.SecretKeyMaterial)
		must(err, "pairing.Response.ProducePrePair")
		envelope = answer.Envelope
	}
	extractedResp, err := pairing.Response.ExtractPrePair(envelope)
	must(err, "pairing.Response.ExtractPrePair")
	return created.ContactWireBytes, extractedReq.RequestProto, extractedResp.ResponseProto
}

// runPrePairWithoutCommitment: a HASHED_KEYS or NO_KEYS PrePair response
// with its fingerprint commitment removed is refused.
func runPrePairWithoutCommitment() {
	fmt.Println("=== Fingerprint commitment test (PrePair without commitment) ===")
	for _, mode := range []pairing.ContactMode{pairing.ContactModeHashedKeys, pairing.ContactModeNoKeys} {
		contact, _, responseProto := prePairLeg(mode)
		var resp derecpb.PrePairResponseMessage
		must(proto.Unmarshal(responseProto, &resp), "decode PrePairResponseMessage")
		assertTrue(len(resp.GetFingerprintCommitment()) == 32, "mode %d: the PrePair response must carry a 32-byte fingerprint commitment", mode)
		resp.FingerprintCommitment = nil
		stripped, err := proto.Marshal(&resp)
		must(err, "encode stripped PrePairResponseMessage")

		if mode == pairing.ContactModeNoKeys {
			_, err = pairing.Response.ProcessPrePairNoKeys(contact, stripped)
			assertPairingCode(err, derec.CodeInvalidPairResponseMessage, "pairing.Response.ProcessPrePairNoKeys (no commitment)")
		} else {
			_, err = pairing.Response.ProcessPrePair(contact, stripped)
			assertPairingCode(err, derec.CodeInvalidPairResponseMessage, "pairing.Response.ProcessPrePair (no commitment)")
		}
	}
	fmt.Println("Fingerprint commitment test (PrePair without commitment) passed.")
}

// runPrePairKeysSplitAtAnotherPoint: moving the last byte of the ML-KEM key
// to the front of the ECIES key leaves the concatenated keys, and so the
// binding hash input, unchanged; the scanner refuses the split anyway.
func runPrePairKeysSplitAtAnotherPoint() {
	fmt.Println("=== Binding hash test (keys split at another point) ===")
	contact, _, responseProto := prePairLeg(pairing.ContactModeHashedKeys)
	var resp derecpb.PrePairResponseMessage
	must(proto.Unmarshal(responseProto, &resp), "decode PrePairResponseMessage")
	mlkem := resp.GetMlkemEncapsulationKey()
	moved := mlkem[len(mlkem)-1]
	resp.MlkemEncapsulationKey = mlkem[:len(mlkem)-1]
	resp.EciesPublicKey = append([]byte{moved}, resp.GetEciesPublicKey()...)
	split, err := proto.Marshal(&resp)
	must(err, "encode split PrePairResponseMessage")

	_, err = pairing.Response.ProcessPrePair(contact, split)
	assertPairingCode(err, derec.CodePrepairHashMismatch, "pairing.Response.ProcessPrePair (keys split at another point)")
	fmt.Println("Binding hash test (keys split at another point) passed.")
}

// runPrePairWithAnotherCommitment: the binding hash covers the keys but not
// the commitment; the contact carries the creator's, so an answer with
// another one is refused.
func runPrePairWithAnotherCommitment() {
	fmt.Println("=== Binding hash test (another commitment) ===")
	contact, _, responseProto := prePairLeg(pairing.ContactModeHashedKeys)
	var carried derecpb.ContactMessage
	must(proto.Unmarshal(contact, &carried), "decode ContactMessage")
	var resp derecpb.PrePairResponseMessage
	must(proto.Unmarshal(responseProto, &resp), "decode PrePairResponseMessage")
	assertTrue(
		len(carried.GetPrePairFingerprintCommitment()) == 32 &&
			bytes.Equal(carried.GetPrePairFingerprintCommitment(), resp.GetFingerprintCommitment()),
		"the contact must carry the commitment its creator answers with",
	)
	commitment := append([]byte(nil), resp.GetFingerprintCommitment()...)
	commitment[0] ^= 0xff
	resp.FingerprintCommitment = commitment
	recommitted, err := proto.Marshal(&resp)
	must(err, "encode recommitted PrePairResponseMessage")

	_, err = pairing.Response.ProcessPrePair(contact, recommitted)
	assertPairingCode(err, derec.CodePrepairHashMismatch, "pairing.Response.ProcessPrePair (another commitment)")
	fmt.Println("Binding hash test (another commitment) passed.")
}

// runNoKeysRelayCopiesCommitment: a relay answers a NO_KEYS PrePair with its
// own keys but copies the creator's commitment. That commitment covers the
// creator's keys and opens only with the creator's nonce, so the scanner
// refuses the relay's pairing response.
func runNoKeysRelayCopiesCommitment() {
	fmt.Println("=== Fingerprint commitment test (NO_KEYS relay) ===")
	const channelID = uint64(7)
	contact, requestProto, creatorAnswer := prePairLeg(pairing.ContactModeNoKeys)
	var creatorResp derecpb.PrePairResponseMessage
	must(proto.Unmarshal(creatorAnswer, &creatorResp), "decode creator PrePairResponseMessage")

	relay, err := pairing.Response.ProducePrePairNoKeys(channelID, requestProto)
	must(err, "relay pairing.Response.ProducePrePairNoKeys")
	relayedResp, err := pairing.Response.ExtractPrePair(relay.Envelope)
	must(err, "pairing.Response.ExtractPrePair (relayed)")
	var relayed derecpb.PrePairResponseMessage
	must(proto.Unmarshal(relayedResp.ResponseProto, &relayed), "decode relayed PrePairResponseMessage")
	relayed.FingerprintCommitment = creatorResp.GetFingerprintCommitment()
	relayedProto, err := proto.Marshal(&relayed)
	must(err, "encode relayed PrePairResponseMessage")

	validated, err := pairing.Response.ProcessPrePairNoKeys(contact, relayedProto)
	must(err, "pairing.Response.ProcessPrePairNoKeys accepts unbound NO_KEYS keys")
	filledIn := inlineKeysContact(contact, validated)

	req, err := pairing.Request.Produce(pairing.SenderKindHelper, transportListBytes("https://relay.example/bob"), filledIn, nil, nil)
	must(err, "pairing.Request.Produce")
	extractedReq, err := pairing.Request.Extract(req.Envelope, relay.SecretKeyMaterial, nil)
	must(err, "relay pairing.Request.Extract")
	produced, err := pairing.Response.Produce(channelID, extractedReq.RequestProto, relay.SecretKeyMaterial, nil, nil, false)
	must(err, "relay pairing.Response.Produce")
	extractedResp, err := pairing.Response.Extract(produced.Envelope, req.SecretKeyMaterial)
	must(err, "pairing.Response.Extract")

	_, err = pairing.Response.Process(req.InitiatorContactMessage, extractedResp.ResponseProto, req.SecretKeyMaterial, nil)
	assertPairingCode(err, derec.CodeFingerprintCommitmentMismatch, "pairing.Response.Process (relayed keys)")

	fmt.Println("Fingerprint commitment test (NO_KEYS relay) passed.")
}

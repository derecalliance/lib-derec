// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.
// Primitive e2e tests: exercises the low-level produce/extract/process
// surface for each flow (pairing, sharing, verification, recovery,
// discovery, unpairing) plus the cross-cutting envelope/replyTo helpers.
// Mirrors `e2e-tests/nodejs/primitives.ts` and `e2e-tests/web/src/primitives.ts`.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using DeRec.Library;
using DeRec.Library.Primitives;
using Proto = Org.Derecalliance.Derec.Protobuf;

namespace DeRec.Bindings.Smoke;

internal static class Primitives
{
    public static void RunAll()
    {
        RunProtocolVersionTest();
        RunPairingFlowTest();
        RunLegacyPairingTest();
        RunAlteredPairingEnvelopeTest();
        RunPairingRefusesIncompatibleParameterRangeTest();
        RunContactOfferListRoundTripTest();
        RunPairingFlowHashedKeysTest();
        RunPairingFlowNoKeysTest();
        RunFingerprintCommitmentHonestHandshakeTest();
        RunFingerprintNonceTamperedTest();
        RunPrePairWithoutFingerprintCommitmentTest();
        RunRelayCopiedFingerprintCommitmentTest();
        RunSharingFlowTest();
        RunWeightedSharingSplitTest();
        RunVerificationFlowTest();
        RunRecoveryFlowTest();
        RunDiscoveryFlowTest();
        RunUnpairingFlowTest();
        RunLinkedUnpairTest();
        RunUnpairingNonAsciiMemoTest();
        RunEnvelopeAndReplyToTest();
        RunRotatedChannelPrimitivesTest();
    }

    private static void RunProtocolVersionTest()
    {
        Console.WriteLine("=== Protocol version test ===");
        var version = ProtocolVersion.Current();
        Console.WriteLine($"protocol version = {version}");
        Console.WriteLine("Protocol version test passed.");
    }

    /// <summary>
    /// A contact carrying several endpoints must still carry all of them after
    /// this SDK has decoded it and re-encoded it.
    /// </summary>
    /// <remarks>
    /// <see cref="ContactMessage"/> is the only place in any binding where a
    /// contact is decoded into a hand-written type and later serialized back:
    /// Go and the TypeScript SDKs pass the wire bytes through untouched. When
    /// the record had no <c>SupportedTransports</c> member, every contact an
    /// application round-tripped through <c>Request.Produce</c> silently lost
    /// its offer list and advertised a single endpoint. Nothing detected it,
    /// because every other test builds contacts with one endpoint, for which
    /// the lossy and correct paths agree.
    /// </remarks>
    private static void RunContactOfferListRoundTripTest()
    {
        Console.WriteLine("=== Contact offer-list round trip ===");

        var offered = new[]
        {
            new TransportProtocol("https://alice.example.com/derec"),
            new TransportProtocol("grpcs://alice.example.com:443", DeRec.Library.Protocol.Grpc),
        };

        var contact = Pairing.Request.CreateContact(channelId: 7, ContactMode.InlineKeys, offered);

        // Decode side: the library advertised both, so the record must hold both.
        if (contact.ContactMessage.SupportedTransports.Count != offered.Length)
            throw new InvalidOperationException(
                $"Contact offer-list test failed: decoded {contact.ContactMessage.SupportedTransports.Count} "
                + $"supported transports, expected {offered.Length}.");

        if (contact.ContactMessage.AdvertisedEndpoints().Count != offered.Length)
            throw new InvalidOperationException(
                "Contact offer-list test failed: AdvertisedEndpoints() did not return the offer list.");

        // Encode side: Produce serializes the record back to wire bytes and the
        // library echoes the contact it was handed. Both entries must survive.
        var pairRequest = Pairing.Request.Produce(
            Pairing.SenderKind.Helper,
            new[] { new TransportProtocol("https://bob.example.com/derec") },
            contact.ContactMessage
        );

        var echoed = pairRequest.InitiatorContactMessage.SupportedTransports;
        if (echoed.Count != offered.Length)
            throw new InvalidOperationException(
                $"Contact offer-list test failed: offer list lost on re-encode — {echoed.Count} "
                + $"survived of {offered.Length}.");

        for (int i = 0; i < offered.Length; i++)
        {
            if (echoed[i].Uri != offered[i].Uri || echoed[i].Protocol != offered[i].Protocol)
                throw new InvalidOperationException(
                    $"Contact offer-list test failed: entry {i} changed across the round trip "
                    + $"({offered[i].Uri} -> {echoed[i].Uri}).");
        }

        Console.WriteLine("Contact offer-list round trip passed.");
    }

    private static void RunPairingFlowTest()
    {
        Console.WriteLine("=== Pairing flow test (INLINE_KEYS) ===");

        ulong channelId = 1;

        // Contact carries the keys inline — no PrePair round-trip is needed.
        var contact = Pairing.Request.CreateContact(
            channelId,
            ContactMode.InlineKeys,
            new[] { new TransportProtocol("https://example.com/alice") }
        );

        if (contact.SecretKeyMaterial.Length == 0)
            throw new InvalidOperationException("Pairing test failed: empty contact secret key material.");
        if (contact.ContactMessage.FingerprintCommitment is not { Length: 32 })
            throw new InvalidOperationException("Pairing test failed: INLINE_KEYS contact must carry a 32-byte fingerprint commitment.");

        var pairRequest = Pairing.Request.Produce(
            Pairing.SenderKind.Helper,
            new[] { new TransportProtocol("https://example.com/helper") },
            contact.ContactMessage
        );

        if (pairRequest.SecretKeyMaterial.Length == 0)
            throw new InvalidOperationException("Pairing test failed: empty pair request secret key material.");

        // Contact-initiator side: extract then produce the response
        var extractedRequest = Pairing.Request.Extract(pairRequest.Envelope, contact.SecretKeyMaterial);
        if (extractedRequest.ChannelId != channelId)
            throw new InvalidOperationException("Pairing test failed: channel_id mismatch on extract.");

        var produced = Pairing.Response.Produce(
            channelId,
            extractedRequest.RequestProtoBytes,
            contact.SecretKeyMaterial
        );

        if (produced.SharedKey.Length == 0)
            throw new InvalidOperationException("Pairing test failed: empty shared key.");

        // Contact-responder side: extract then process
        var extractedResponse = Pairing.Response.Extract(produced.Envelope, pairRequest.SecretKeyMaterial);
        if (extractedResponse.ChannelId != channelId)
            throw new InvalidOperationException("Pairing test failed: channel_id mismatch on response extract.");

        var processed = Pairing.Response.Process(
            pairRequest.InitiatorContactMessage,
            extractedResponse.ResponseProtoBytes,
            pairRequest.SecretKeyMaterial
        );

        if (!produced.SharedKey.SequenceEqual(processed.SharedKey))
            throw new InvalidOperationException("Pairing test failed: shared keys do not match.");
        if (produced.ChannelId != processed.ChannelId)
            throw new InvalidOperationException($"Pairing test failed: rekeyed channel id mismatch (produce={produced.ChannelId} process={processed.ChannelId}).");
        if (produced.ChannelId == channelId)
            throw new InvalidOperationException("Pairing test failed: rekeyed channel id must differ from the pre-rekey id.");
        Console.WriteLine($"  channel id rekeyed: {channelId} → {produced.ChannelId}");

        Console.WriteLine("Pairing flow test (INLINE_KEYS) passed.");
    }

    /// <summary>
    /// The legacy twins pair with a peer before protocol version 1.0 through
    /// the XOR combiner. Both sides must use the same combiner: a response
    /// produced with the legacy twin does not process with the current one.
    /// </summary>
    private static void RunLegacyPairingTest()
    {
        Console.WriteLine("=== Legacy pairing (XOR combiner) ===");

        const ulong channelId = 21;
        var transports = new[] { new TransportProtocol("https://example.com/creator") };
        var scannerTransports = new[] { new TransportProtocol("https://example.com/scanner") };

#pragma warning disable CS0618
        var contact = Pairing.Request.CreateContact(channelId, ContactMode.InlineKeys, transports);
        var request = Pairing.Request.Produce(Pairing.SenderKind.Helper, scannerTransports, contact.ContactMessage);
        var extracted = Pairing.Request.Extract(request.Envelope, contact.SecretKeyMaterial);
        var produced = Pairing.Response.ProduceLegacy(
            channelId, extracted.RequestProtoBytes, contact.SecretKeyMaterial);
        var response = Pairing.Response.Extract(produced.Envelope, request.SecretKeyMaterial);
        var processed = Pairing.Response.ProcessLegacy(
            request.InitiatorContactMessage, response.ResponseProtoBytes, request.SecretKeyMaterial);

        if (!produced.SharedKey.SequenceEqual(processed.SharedKey))
            throw new InvalidOperationException("Legacy pairing failed: shared keys do not match.");
        if (produced.ChannelId != processed.ChannelId)
            throw new InvalidOperationException($"Legacy pairing failed: rekeyed channel id mismatch (produce={produced.ChannelId} process={processed.ChannelId}).");
        Console.WriteLine("  legacy produce + legacy process agree  ✓");

        var mixedContact = Pairing.Request.CreateContact(channelId, ContactMode.InlineKeys, transports);
        var mixedRequest = Pairing.Request.Produce(Pairing.SenderKind.Helper, scannerTransports, mixedContact.ContactMessage);
        var mixedExtracted = Pairing.Request.Extract(mixedRequest.Envelope, mixedContact.SecretKeyMaterial);
        var mixedProduced = Pairing.Response.ProduceLegacy(
            channelId, mixedExtracted.RequestProtoBytes, mixedContact.SecretKeyMaterial);
#pragma warning restore CS0618
        var mixedResponse = Pairing.Response.Extract(mixedProduced.Envelope, mixedRequest.SecretKeyMaterial);
        try
        {
            Pairing.Response.Process(
                mixedRequest.InitiatorContactMessage, mixedResponse.ResponseProtoBytes, mixedRequest.SecretKeyMaterial);
        }
        catch (DeRecException e) when (e.Code == DeRecCode.ProtocolViolation)
        {
            Console.WriteLine($"  legacy produce + current process refused ({e.CategoryName}/{e.CodeName})  ✓");
            Console.WriteLine("Legacy pairing test passed.");
            return;
        }
        throw new InvalidOperationException("Legacy pairing failed: mixing combiners must fail with protocol_violation.");
    }

    /// <summary>
    /// <paramref name="envelope"/> with its <c>message</c> field (number 6)
    /// replaced by <paramref name="message"/>: a field repeated later in the
    /// bytes overrides the earlier one.
    /// </summary>
    private static DeRecMessage WithMessage(DeRecMessage envelope, byte[] message)
    {
        var output = new List<byte>(envelope.ToProtoBytes()) { 6 << 3 | 2 };
        var length = message.Length;
        while (length >= 0x80)
        {
            output.Add((byte)((length & 0x7F) | 0x80));
            length >>= 7;
        }
        output.Add((byte)length);
        output.AddRange(message);
        return DeRecMessage.FromProtoBytes(output.ToArray());
    }

    /// <summary>
    /// A pair request whose encrypted payload was altered in transit is
    /// refused with an encryption error.
    /// </summary>
    private static void RunAlteredPairingEnvelopeTest()
    {
        Console.WriteLine("=== Altered pairing envelope is refused ===");

        var contact = Pairing.Request.CreateContact(
            33, ContactMode.InlineKeys, new[] { new TransportProtocol("https://example.com/alice") });
        var request = Pairing.Request.Produce(
            Pairing.SenderKind.Helper,
            new[] { new TransportProtocol("https://example.com/helper") },
            contact.ContactMessage);

        var rebuilt = WithMessage(request.Envelope, Envelope.EncryptedPayload(request.Envelope));
        Pairing.Request.Extract(rebuilt, contact.SecretKeyMaterial);
        Console.WriteLine("  an unaltered copy still decrypts  ✓");

        // A length prefix of u32::MAX with nothing after it.
        ExpectEncryptionError(
            WithMessage(request.Envelope, new byte[] { 0xFF, 0xFF, 0xFF, 0xFF }),
            contact.SecretKeyMaterial,
            "a bare length prefix");

        // One unused flag bit of the ephemeral key flipped: the same point,
        // another encoding.
        var payload = Envelope.EncryptedPayload(request.Envelope);
        payload[4 + 64] ^= 0x02;
        ExpectEncryptionError(
            WithMessage(request.Envelope, payload),
            contact.SecretKeyMaterial,
            "an ephemeral key in another encoding");

        Console.WriteLine("Altered pairing envelope is refused passed.");
    }

    private static void ExpectEncryptionError(DeRecMessage envelope, byte[] secretKeyMaterial, string what)
    {
        try
        {
            Pairing.Request.Extract(envelope, secretKeyMaterial);
        }
        catch (DeRecException e) when (e.Code == DeRecCode.Encryption)
        {
            Console.WriteLine($"  {what} is refused ({e.CategoryName}/{e.CodeName})  ✓");
            return;
        }
        throw new InvalidOperationException($"Altered pairing envelope failed: {what} must fail with encryption.");
    }

    private static byte[] ShareSizeRange(long min, long max) =>
        Google.Protobuf.MessageExtensions.ToByteArray(new Proto.ParameterRange
        {
            MinShareSize = min,
            MaxShareSize = max,
            MinTimeBetweenVerifications = 0,
            MaxTimeBetweenVerifications = long.MaxValue,
            MinTimeBetweenShareUpdates = 0,
            MaxTimeBetweenShareUpdates = long.MaxValue,
            MinUnresponsiveDeletionTimeout = 0,
            MaxUnresponsiveDeletionTimeout = long.MaxValue,
            MinUnresponsiveDeactivationTimeout = 0,
            MaxUnresponsiveDeactivationTimeout = long.MaxValue,
        });

    private static void ExpectIncompatibleRange(Action action, string what)
    {
        try
        {
            action();
        }
        catch (DeRecException e) when (e.Code == DeRecCode.IncompatibleParameterRange)
        {
            Console.WriteLine($"  {what} refused ({e.CategoryName}/{e.CodeName})  ✓");
            return;
        }
        throw new InvalidOperationException($"{what} must refuse a disjoint parameter range.");
    }

    /// <summary>
    /// Ranges that cannot overlap are refused by the primitives themselves, on
    /// both sides, without the application calling any separate check.
    /// </summary>
    private static void RunPairingRefusesIncompatibleParameterRangeTest()
    {
        Console.WriteLine("=== Pairing refuses an incompatible parameter range ===");

        const ulong channelId = 11;
        byte[] creatorRange = ShareSizeRange(1_000_000_000, 5_000_000_000);
        byte[] scannerRange = ShareSizeRange(10_000_000, 500_000_000);

        var contact = Pairing.Request.CreateContact(
            channelId,
            ContactMode.InlineKeys,
            new[] { new TransportProtocol("https://example.com/creator") });

        var refusedRequest = Pairing.Request.Produce(
            Pairing.SenderKind.Helper,
            new[] { new TransportProtocol("https://example.com/scanner") },
            contact.ContactMessage,
            parameterRange: scannerRange);
        ExpectIncompatibleRange(
            () => Pairing.Request.Extract(refusedRequest.Envelope, contact.SecretKeyMaterial, creatorRange),
            "Request.Extract");
        var unchecked_ = Pairing.Request.Extract(refusedRequest.Envelope, contact.SecretKeyMaterial);
        ExpectIncompatibleRange(
            () => Pairing.Response.Produce(
                channelId, unchecked_.RequestProtoBytes, contact.SecretKeyMaterial, parameterRange: creatorRange),
            "Response.Produce");

        var request = Pairing.Request.Produce(
            Pairing.SenderKind.Helper,
            new[] { new TransportProtocol("https://example.com/scanner") },
            contact.ContactMessage);
        var extracted = Pairing.Request.Extract(request.Envelope, contact.SecretKeyMaterial, creatorRange);
        var produced = Pairing.Response.Produce(
            channelId, extracted.RequestProtoBytes, contact.SecretKeyMaterial, parameterRange: creatorRange);
        var response = Pairing.Response.Extract(produced.Envelope, request.SecretKeyMaterial);
        ExpectIncompatibleRange(
            () => Pairing.Response.Process(
                request.InitiatorContactMessage, response.ResponseProtoBytes, request.SecretKeyMaterial, scannerRange),
            "Response.Process");

        var processed = Pairing.Response.Process(
            request.InitiatorContactMessage,
            response.ResponseProtoBytes,
            request.SecretKeyMaterial,
            ShareSizeRange(1_000_000_000, 2_000_000_000));
        if (!processed.SharedKey.SequenceEqual(produced.SharedKey))
            throw new InvalidOperationException("overlapping ranges must pair to the same shared key.");
        Console.WriteLine("  overlapping ranges pair normally  ✓");

        Console.WriteLine("Incompatible parameter range test passed.");
    }

    private static void RunPairingFlowHashedKeysTest()
    {
        Console.WriteLine("=== Pairing flow test (HASHED_KEYS + PrePair) ===");

        ulong channelId = 2;

        // Alice creates a HASHED_KEYS contact. The transport MUST be ephemeral
        // because the PrePair messages cross the wire as plaintext.
        var aliceContact = Pairing.Request.CreateContact(
            channelId,
            ContactMode.HashedKeys,
            new[] { new TransportProtocol("https://example.com/alice/ephemeral") }
        );

        if (aliceContact.ContactMessage.ContactMode != ContactMode.HashedKeys)
            throw new InvalidOperationException("HASHED_KEYS contact must advertise contact_mode = HashedKeys.");
        if (aliceContact.ContactMessage.MlkemEncapsulationKey is not null)
            throw new InvalidOperationException("HASHED_KEYS contact must NOT carry the ML-KEM key inline.");
        if (aliceContact.ContactMessage.EciesPublicKey is not null)
            throw new InvalidOperationException("HASHED_KEYS contact must NOT carry the ECIES key inline.");
        if (aliceContact.ContactMessage.ContactBindingHash is not { Length: 48 })
            throw new InvalidOperationException("HASHED_KEYS contact must carry a 48-byte SHA-384 binding hash.");
        if (aliceContact.ContactMessage.FingerprintCommitment is not null)
            throw new InvalidOperationException("HASHED_KEYS contact must NOT carry the fingerprint commitment; it arrives with the keys.");
        Console.WriteLine("  contact carries 48-byte binding hash, no inline keys");


        // Bob (the scanner) sends a plaintext PrePair request asking for the keys.
        var prePairRequestEnvelope = Pairing.Request.ProducePrePair(
            new[] { new TransportProtocol("https://example.com/helper/ephemeral") },
            aliceContact.ContactMessage
        );

        // Alice decodes the inbound plaintext request.
        var extractedPrePairReq = Pairing.Request.ExtractPrePair(prePairRequestEnvelope.Envelope);
        if (extractedPrePairReq.ChannelId != channelId)
            throw new InvalidOperationException("PrePair request envelope must route to the contact's channel.");

        // Alice publishes the public keys back to Bob.
        var prePairResponseEnvelope = Pairing.Response.ProducePrePair(
            channelId,
            extractedPrePairReq.RequestProtoBytes,
            aliceContact.SecretKeyMaterial
        );

        // Bob decodes the inbound plaintext response.
        var extractedPrePairResp = Pairing.Response.ExtractPrePair(prePairResponseEnvelope.Envelope);
        if (extractedPrePairResp.ChannelId != channelId)
            throw new InvalidOperationException("PrePair response envelope must route to the contact's channel.");

        // Bob recomputes the SHA-384 binding hash and validates it against the
        // commitment from the original contact. Any tampering on the plaintext
        // PrePair leg surfaces here.
        var validated = Pairing.Response.ProcessPrePair(
            aliceContact.ContactMessage,
            extractedPrePairResp.ResponseProtoBytes
        );
        if (validated.MlkemEncapsulationKey.Length == 0)
            throw new InvalidOperationException("PrePair validation must return Alice's ML-KEM encapsulation key.");
        if (validated.EciesPublicKey.Length == 0)
            throw new InvalidOperationException("PrePair validation must return Alice's ECIES public key.");
        if (validated.Nonce != aliceContact.ContactMessage.Nonce)
            throw new InvalidOperationException("PrePair validation must echo the contact's nonce.");
        if (validated.FingerprintCommitment is not { Length: 32 })
            throw new InvalidOperationException("PrePair validation must return Alice's 32-byte fingerprint commitment.");
        Console.WriteLine($"  PrePair validated (mlkem={validated.MlkemEncapsulationKey.Length}B, ecies={validated.EciesPublicKey.Length}B, nonce echoed)");


        // Bob synthesizes a "filled-in" contact by copying the validated keys
        // into the HASHED_KEYS contact, then flips ContactMode to InlineKeys
        // and drops the binding hash. `Produce` enforces the InlineKeys
        // invariant, so this rewrite is required — it mirrors the protocol
        // orchestrator's `on_pre_pair_response` logic.
        var filledInContact = aliceContact.ContactMessage with
        {
            ContactMode = ContactMode.InlineKeys,
            MlkemEncapsulationKey = validated.MlkemEncapsulationKey,
            EciesPublicKey = validated.EciesPublicKey,
            ContactBindingHash = null,
            FingerprintCommitment = validated.FingerprintCommitment,
        };

        var pairRequest = Pairing.Request.Produce(
            Pairing.SenderKind.Helper,
            new[] { new TransportProtocol("https://example.com/helper") },
            filledInContact
        );

        var extractedRequest = Pairing.Request.Extract(pairRequest.Envelope, aliceContact.SecretKeyMaterial);
        if (extractedRequest.ChannelId != channelId)
            throw new InvalidOperationException("HASHED_KEYS pairing: channel_id mismatch on extract.");

        var produced = Pairing.Response.Produce(
            channelId,
            extractedRequest.RequestProtoBytes,
            aliceContact.SecretKeyMaterial
        );
        if (produced.SharedKey.Length == 0)
            throw new InvalidOperationException("HASHED_KEYS pairing: empty shared key.");

        var extractedResponse = Pairing.Response.Extract(produced.Envelope, pairRequest.SecretKeyMaterial);
        var processed = Pairing.Response.Process(
            pairRequest.InitiatorContactMessage,
            extractedResponse.ResponseProtoBytes,
            pairRequest.SecretKeyMaterial
        );

        if (!produced.SharedKey.SequenceEqual(processed.SharedKey))
            throw new InvalidOperationException("HASHED_KEYS pairing: shared keys do not match.");
        if (produced.ChannelId != processed.ChannelId)
            throw new InvalidOperationException($"HASHED_KEYS pairing: rekeyed channel id mismatch (produce={produced.ChannelId} process={processed.ChannelId}).");
        if (produced.ChannelId == channelId)
            throw new InvalidOperationException("HASHED_KEYS pairing: rekeyed channel id must differ from the pre-rekey id.");

        Console.WriteLine($"  shared keys match ({produced.SharedKey.Length}B)");
        Console.WriteLine($"  channel id rekeyed: {channelId} → {produced.ChannelId}");


        // Negative: tampering the binding hash before validation must surface
        // PrePairHashMismatch. This is the security-relevant guarantee of
        // HASHED_KEYS — the scanner refuses keys that don't match the
        // commitment they originally accepted, even when the published keys
        // are otherwise well-formed.
        Console.WriteLine("  -- Negative: tampered binding hash --");

        ulong tamperedChannelId = 3;
        var tamperedAlice = Pairing.Request.CreateContact(
            tamperedChannelId,
            ContactMode.HashedKeys,
            new[] { new TransportProtocol("https://example.com/alice/ephemeral") }
        );

        if (tamperedAlice.ContactMessage.ContactBindingHash is not { Length: 48 } originalHash)
            throw new InvalidOperationException("tampered-hash test: contact_binding_hash must be present.");
        var corruptedHash = (byte[])originalHash.Clone();
        corruptedHash[0] ^= 0xff;
        var tamperedContact = tamperedAlice.ContactMessage with
        {
            ContactBindingHash = corruptedHash,
        };

        // Alice still produces a valid PrePairResponse — the tampering
        // happens on Bob's stored contact, so the error surfaces on Bob's
        // side when validating the real keys against the tampered commitment.
        var tamperedPrePairRequest = Pairing.Request.ProducePrePair(
            new[] { new TransportProtocol("https://example.com/helper/ephemeral") },
            tamperedContact
        );
        var tamperedExtractedReq = Pairing.Request.ExtractPrePair(tamperedPrePairRequest.Envelope);
        var tamperedPrePairResponse = Pairing.Response.ProducePrePair(
            tamperedChannelId,
            tamperedExtractedReq.RequestProtoBytes,
            tamperedAlice.SecretKeyMaterial
        );
        var tamperedExtractedResp = Pairing.Response.ExtractPrePair(tamperedPrePairResponse.Envelope);

        DeRecException? caught = null;
        try
        {
            Pairing.Response.ProcessPrePair(
                tamperedContact,
                tamperedExtractedResp.ResponseProtoBytes
            );
        }
        catch (DeRecException e)
        {
            caught = e;
        }
        if (caught is null)
            throw new InvalidOperationException("tampered binding hash must cause ProcessPrePair to throw.");
        if (caught.Category != DeRecCategory.Pairing)
            throw new InvalidOperationException(
                $"tampered binding hash must throw DeRecCategory.Pairing, got category={caught.Category} code={caught.Code} message={caught.Message}");
        if (caught.Code != DeRecCode.PrePairHashMismatch)
            throw new InvalidOperationException(
                $"tampered binding hash must throw DeRecCode.PrePairHashMismatch ({DeRecCode.PrePairHashMismatch}), got category={caught.Category} code={caught.Code} message={caught.Message}");
        Console.WriteLine($"  ProcessPrePair threw category={caught.Category} code={caught.Code} ✓");

        // Moving the last byte of the ML-KEM key to the front of the ECIES
        // key leaves the concatenated keys, and so the binding hash input,
        // unchanged; the scanner refuses the split anyway.
        var split = Proto.PrePairResponseMessage.Parser.ParseFrom(extractedPrePairResp.ResponseProtoBytes);
        var mlkem = split.MlkemEncapsulationKey.ToByteArray();
        split.MlkemEncapsulationKey = Google.Protobuf.ByteString.CopyFrom(mlkem, 0, mlkem.Length - 1);
        split.EciesPublicKey = Google.Protobuf.ByteString.CopyFrom(
            new[] { mlkem[^1] }.Concat(split.EciesPublicKey.ToByteArray()).ToArray());
        DeRecException? splitCaught = null;
        try
        {
            Pairing.Response.ProcessPrePair(
                aliceContact.ContactMessage,
                Google.Protobuf.MessageExtensions.ToByteArray(split)
            );
        }
        catch (DeRecException e)
        {
            splitCaught = e;
        }
        if (splitCaught?.Code != DeRecCode.PrePairHashMismatch)
            throw new InvalidOperationException(
                $"keys split at another point must throw DeRecCode.PrePairHashMismatch, got code={splitCaught?.Code}");
        Console.WriteLine("  keys split at another point refused (PrePairHashMismatch) ✓");

        // The binding hash covers the keys but not the commitment; the
        // contact carries the creator's, so an answer with another one is
        // refused.
        var recommitted = Proto.PrePairResponseMessage.Parser.ParseFrom(extractedPrePairResp.ResponseProtoBytes);
        byte[] answeredCommitment = recommitted.FingerprintCommitment.ToByteArray();
        if (aliceContact.ContactMessage.PrePairFingerprintCommitment is not { } carriedCommitment
            || !carriedCommitment.SequenceEqual(answeredCommitment))
            throw new InvalidOperationException("the contact must carry the commitment its creator answers with.");
        answeredCommitment[0] ^= 0xff;
        recommitted.FingerprintCommitment = Google.Protobuf.ByteString.CopyFrom(answeredCommitment);
        DeRecException? recommitCaught = null;
        try
        {
            Pairing.Response.ProcessPrePair(
                aliceContact.ContactMessage,
                Google.Protobuf.MessageExtensions.ToByteArray(recommitted)
            );
        }
        catch (DeRecException e)
        {
            recommitCaught = e;
        }
        if (recommitCaught?.Code != DeRecCode.PrePairHashMismatch)
            throw new InvalidOperationException(
                $"a response with another commitment must throw DeRecCode.PrePairHashMismatch, got code={recommitCaught?.Code}");
        Console.WriteLine("  response with another commitment refused (PrePairHashMismatch) ✓");

        Console.WriteLine("Pairing flow test (HASHED_KEYS + PrePair) passed.");
    }

    private static void RunPairingFlowNoKeysTest()
    {
        Console.WriteLine("=== Pairing flow test (NO_KEYS + PrePair + fingerprint) ===");

        ulong channelId = 4;
        ulong nonce = 424242;

        // Alice creates a NO_KEYS contact: no keys, no commitment, only the
        // nonce authenticates the PrePair request that follows.
        var aliceContact = Pairing.Request.CreateContact(
            channelId,
            ContactMode.NoKeys,
            new[] { new TransportProtocol("https://example.com/alice/ephemeral") },
            nonce
        );

        if (aliceContact.ContactMessage.ContactMode != ContactMode.NoKeys)
            throw new InvalidOperationException("NO_KEYS contact must advertise contact_mode = NoKeys.");
        if (aliceContact.ContactMessage.Nonce != nonce)
            throw new InvalidOperationException("NO_KEYS contact must carry the explicit nonce.");
        if (aliceContact.ContactMessage.MlkemEncapsulationKey is not null
            || aliceContact.ContactMessage.EciesPublicKey is not null
            || aliceContact.ContactMessage.ContactBindingHash is not null
            || aliceContact.ContactMessage.FingerprintCommitment is not null)
            throw new InvalidOperationException("NO_KEYS contact must carry neither keys, a binding hash, nor a fingerprint commitment.");
        if (aliceContact.SecretKeyMaterial.Length != 0)
            throw new InvalidOperationException("NO_KEYS contact must not produce secret key material.");

        // Bob (the scanner) asks for keys.
        var prePairRequestEnvelope = Pairing.Request.ProducePrePair(
            new[] { new TransportProtocol("https://example.com/helper/ephemeral") },
            aliceContact.ContactMessage
        );

        // Alice decodes the request and matches its nonce against the contact
        // she issued before generating any keys.
        var extractedPrePairReq = Pairing.Request.ExtractPrePair(prePairRequestEnvelope.Envelope);
        if (extractedPrePairReq.ChannelId != channelId)
            throw new InvalidOperationException("NO_KEYS PrePair request envelope must route to the contact's channel.");
        var requestNonce = Proto.PrePairRequestMessage.Parser
            .ParseFrom(extractedPrePairReq.RequestProtoBytes).Nonce;
        if (requestNonce != nonce)
            throw new InvalidOperationException($"NO_KEYS PrePair request nonce mismatch (got {requestNonce}, issued {nonce}).");

        var prePairResponse = Pairing.Response.ProducePrePairNoKeys(
            channelId,
            extractedPrePairReq.RequestProtoBytes
        );
        if (prePairResponse.SecretKeyMaterial.Length == 0)
            throw new InvalidOperationException("ProducePrePairNoKeys must return secret key material.");
        var aliceSecretKeyMaterial = prePairResponse.SecretKeyMaterial;

        // Bob decodes and accepts the freshly generated keys.
        var extractedPrePairResp = Pairing.Response.ExtractPrePair(prePairResponse.Envelope);
        if (extractedPrePairResp.ChannelId != channelId)
            throw new InvalidOperationException("NO_KEYS PrePair response envelope must route to the contact's channel.");

        var accepted = Pairing.Response.ProcessPrePairNoKeys(
            aliceContact.ContactMessage,
            extractedPrePairResp.ResponseProtoBytes
        );
        if (accepted.MlkemEncapsulationKey.Length == 0 || accepted.EciesPublicKey.Length == 0)
            throw new InvalidOperationException("ProcessPrePairNoKeys must return Alice's public keys.");
        if (accepted.Nonce != nonce)
            throw new InvalidOperationException("ProcessPrePairNoKeys must echo the contact's nonce.");
        if (accepted.FingerprintCommitment is not { Length: 32 })
            throw new InvalidOperationException("ProcessPrePairNoKeys must return Alice's 32-byte fingerprint commitment.");
        Console.WriteLine($"  PrePair accepted (mlkem={accepted.MlkemEncapsulationKey.Length}B, ecies={accepted.EciesPublicKey.Length}B, nonce echoed)");

        // From here the flow continues exactly as HASHED_KEYS does after
        // ProcessPrePair.
        var filledInContact = aliceContact.ContactMessage with
        {
            ContactMode = ContactMode.InlineKeys,
            MlkemEncapsulationKey = accepted.MlkemEncapsulationKey,
            EciesPublicKey = accepted.EciesPublicKey,
            ContactBindingHash = null,
            FingerprintCommitment = accepted.FingerprintCommitment,
        };

        var pairRequest = Pairing.Request.Produce(
            Pairing.SenderKind.Helper,
            new[] { new TransportProtocol("https://example.com/helper") },
            filledInContact
        );

        var extractedRequest = Pairing.Request.Extract(pairRequest.Envelope, aliceSecretKeyMaterial);
        if (extractedRequest.ChannelId != channelId)
            throw new InvalidOperationException("NO_KEYS pairing: channel_id mismatch on extract.");

        var produced = Pairing.Response.Produce(
            channelId,
            extractedRequest.RequestProtoBytes,
            aliceSecretKeyMaterial
        );

        var extractedResponse = Pairing.Response.Extract(produced.Envelope, pairRequest.SecretKeyMaterial);
        var processed = Pairing.Response.Process(
            pairRequest.InitiatorContactMessage,
            extractedResponse.ResponseProtoBytes,
            pairRequest.SecretKeyMaterial
        );

        if (produced.SharedKey.Length == 0 || !produced.SharedKey.SequenceEqual(processed.SharedKey))
            throw new InvalidOperationException("NO_KEYS pairing: shared keys do not match.");
        if (produced.ChannelId != processed.ChannelId)
            throw new InvalidOperationException($"NO_KEYS pairing: rekeyed channel id mismatch (produce={produced.ChannelId} process={processed.ChannelId}).");
        Console.WriteLine($"  shared keys match ({produced.SharedKey.Length}B)");

        // Out-of-band confirmation: both sides derive the same fingerprint.
        var aliceFingerprint = Pairing.Fingerprint(produced.SharedKey);
        var bobFingerprint = Pairing.Fingerprint(processed.SharedKey);
        if (string.IsNullOrEmpty(aliceFingerprint))
            throw new InvalidOperationException("NO_KEYS pairing: empty fingerprint.");
        if (aliceFingerprint != bobFingerprint)
            throw new InvalidOperationException($"NO_KEYS pairing: fingerprints differ ({aliceFingerprint} vs {bobFingerprint}).");
        Console.WriteLine($"  fingerprints match: {aliceFingerprint}");

        // Negative: a 31-byte key is not a shared key.
        DeRecException? caught = null;
        try
        {
            Pairing.Fingerprint(new byte[31]);
        }
        catch (DeRecException e)
        {
            caught = e;
        }
        if (caught is null)
            throw new InvalidOperationException("Fingerprint must refuse a 31-byte key.");
        Console.WriteLine($"  Fingerprint(31B) threw category={caught.Category} code={caught.Code} ✓");

        Console.WriteLine("Pairing flow test (NO_KEYS + PrePair + fingerprint) passed.");
    }

    private static TransportProtocol[] EndpointAt(string uri) => new[] { new TransportProtocol(uri) };

    private static DeRecException ExpectPairingError(Action action, int code, string what)
    {
        try
        {
            action();
        }
        catch (DeRecException e)
        {
            if (e.Category != DeRecCategory.Pairing || e.Code != code)
                throw new InvalidOperationException(
                    $"{what}: expected Pairing/{DeRecCode.Name(code)}, got category={e.CategoryName} code={e.CodeName} message={e.Message}");
            Console.WriteLine($"  {what} refused ({e.CategoryName}/{e.CodeName})  ✓");
            return e;
        }
        throw new InvalidOperationException($"{what} must be refused with {DeRecCode.Name(code)}.");
    }

    /// <summary>
    /// One <c>InlineKeys</c> handshake up to the scanner holding the decrypted
    /// pair response, plus the key the creator derived.
    /// </summary>
    private static (ContactMessage Contact, byte[] ResponseProtoBytes, byte[] ScannerSecret, byte[] CreatorKey)
        InlineKeysHandshake()
    {
        const ulong channelId = 42;
        var contact = Pairing.Request.CreateContact(
            channelId, ContactMode.InlineKeys, EndpointAt("https://relay.example/alice"));
        var request = Pairing.Request.Produce(
            Pairing.SenderKind.Helper, EndpointAt("https://relay.example/bob"), contact.ContactMessage);
        var extractedRequest = Pairing.Request.Extract(request.Envelope, contact.SecretKeyMaterial);
        var produced = Pairing.Response.Produce(
            channelId, extractedRequest.RequestProtoBytes, contact.SecretKeyMaterial);
        var extractedResponse = Pairing.Response.Extract(produced.Envelope, request.SecretKeyMaterial);
        return (request.InitiatorContactMessage, extractedResponse.ResponseProtoBytes,
            request.SecretKeyMaterial, produced.SharedKey);
    }

    /// <summary>
    /// The creator reveals, in its <c>PairResponse</c>, the fingerprint nonce
    /// its contact committed to, and both sides derive the same channel key
    /// and fingerprint from it.
    /// </summary>
    private static void RunFingerprintCommitmentHonestHandshakeTest()
    {
        Console.WriteLine("=== Fingerprint commitment: honest INLINE_KEYS handshake ===");

        var (contact, responseBytes, scannerSecret, creatorKey) = InlineKeysHandshake();

        if (contact.FingerprintCommitment is not { Length: 32 })
            throw new InvalidOperationException("INLINE_KEYS contact must carry a 32-byte fingerprint commitment.");
        var response = Proto.PairResponseMessage.Parser.ParseFrom(responseBytes);
        if (!response.HasFingerprintNonce || response.FingerprintNonce.Length != 32)
            throw new InvalidOperationException("an accepted PairResponse must reveal a 32-byte fingerprint nonce.");
        Console.WriteLine("  PairResponse reveals a 32-byte fingerprint nonce  ✓");

        var processed = Pairing.Response.Process(contact, responseBytes, scannerSecret);
        if (!processed.SharedKey.SequenceEqual(creatorKey))
            throw new InvalidOperationException("both sides must derive the same channel key.");
        if (Pairing.Fingerprint(processed.SharedKey) != Pairing.Fingerprint(creatorKey))
            throw new InvalidOperationException("both sides must derive the same fingerprint.");
        Console.WriteLine("  both sides derive the same channel key and fingerprint  ✓");

        Console.WriteLine("Fingerprint commitment honest handshake test passed.");
    }

    /// <summary>
    /// A <c>PairResponse</c> whose fingerprint nonce does not open the
    /// contact's commitment, or that carries none, is refused.
    /// </summary>
    private static void RunFingerprintNonceTamperedTest()
    {
        Console.WriteLine("=== Fingerprint commitment: tampered or missing PairResponse nonce ===");

        var (contact, responseBytes, scannerSecret, _) = InlineKeysHandshake();

        var tampered = Proto.PairResponseMessage.Parser.ParseFrom(responseBytes);
        byte[] nonce = tampered.FingerprintNonce.ToByteArray();
        nonce[0] ^= 1;
        tampered.FingerprintNonce = Google.Protobuf.ByteString.CopyFrom(nonce);
        byte[] tamperedBytes = Google.Protobuf.MessageExtensions.ToByteArray(tampered);
        ExpectPairingError(
            () => Pairing.Response.Process(contact, tamperedBytes, scannerSecret),
            DeRecCode.FingerprintCommitmentMismatch,
            "Process(tampered fingerprint nonce)");

        var stripped = Proto.PairResponseMessage.Parser.ParseFrom(responseBytes);
        stripped.ClearFingerprintNonce();
        byte[] strippedBytes = Google.Protobuf.MessageExtensions.ToByteArray(stripped);
        ExpectPairingError(
            () => Pairing.Response.Process(contact, strippedBytes, scannerSecret),
            DeRecCode.InvalidPairResponseMessage,
            "Process(no fingerprint nonce)");

        Console.WriteLine("Fingerprint nonce tampering test passed.");
    }

    /// <summary>
    /// A HASHED_KEYS or NO_KEYS <c>PrePair</c> response without the creator's
    /// fingerprint commitment is refused.
    /// </summary>
    private static void RunPrePairWithoutFingerprintCommitmentTest()
    {
        Console.WriteLine("=== Fingerprint commitment: PrePair response without a commitment ===");

        static byte[] StripCommitment(byte[] responseBytes)
        {
            var response = Proto.PrePairResponseMessage.Parser.ParseFrom(responseBytes);
            if (!response.HasFingerprintCommitment || response.FingerprintCommitment.Length != 32)
                throw new InvalidOperationException("an OK PrePair response must carry a 32-byte fingerprint commitment.");
            response.ClearFingerprintCommitment();
            return Google.Protobuf.MessageExtensions.ToByteArray(response);
        }

        const ulong hashedChannelId = 42;
        var hashed = Pairing.Request.CreateContact(
            hashedChannelId, ContactMode.HashedKeys, EndpointAt("https://relay.example/alice"));
        var hashedRequest = Pairing.Request.ExtractPrePair(
            Pairing.Request.ProducePrePair(EndpointAt("https://relay.example/bob"), hashed.ContactMessage).Envelope);
        var hashedAnswer = Pairing.Response.ExtractPrePair(
            Pairing.Response.ProducePrePair(hashedChannelId, hashedRequest.RequestProtoBytes, hashed.SecretKeyMaterial).Envelope);
        byte[] hashedStripped = StripCommitment(hashedAnswer.ResponseProtoBytes);
        ExpectPairingError(
            () => Pairing.Response.ProcessPrePair(hashed.ContactMessage, hashedStripped),
            DeRecCode.InvalidPairResponseMessage,
            "ProcessPrePair(HASHED_KEYS, no commitment)");

        var (noKeysContact, noKeysAnswer) = NoKeysPrePairLeg();
        byte[] noKeysStripped = StripCommitment(noKeysAnswer);
        ExpectPairingError(
            () => Pairing.Response.ProcessPrePairNoKeys(noKeysContact, noKeysStripped),
            DeRecCode.InvalidPairResponseMessage,
            "ProcessPrePairNoKeys(no commitment)");

        Console.WriteLine("PrePair without fingerprint commitment test passed.");
    }

    /// <summary>
    /// The NO_KEYS contact and the creator's decoded <c>PrePair</c> answer.
    /// </summary>
    private static (ContactMessage Contact, byte[] ResponseProtoBytes) NoKeysPrePairLeg()
    {
        const ulong channelId = 7;
        var contact = Pairing.Request.CreateContact(
            channelId, ContactMode.NoKeys, EndpointAt("https://relay.example/alice"), 4321);
        var request = Pairing.Request.ExtractPrePair(
            Pairing.Request.ProducePrePair(EndpointAt("https://relay.example/bob"), contact.ContactMessage).Envelope);
        var answer = Pairing.Response.ProducePrePairNoKeys(channelId, request.RequestProtoBytes);
        var extracted = Pairing.Response.ExtractPrePair(answer.Envelope);
        return (contact.ContactMessage, extracted.ResponseProtoBytes);
    }

    /// <summary>
    /// A relay on the NO_KEYS <c>PrePair</c> leg answers the scanner with its
    /// own keys and copies the creator's commitment. That commitment covers the
    /// creator's keys and opens only with the creator's nonce, so the relay's
    /// own <c>PairResponse</c> is refused.
    /// </summary>
    private static void RunRelayCopiedFingerprintCommitmentTest()
    {
        Console.WriteLine("=== Fingerprint commitment: relay copies the creator's commitment ===");

        const ulong channelId = 7;
        var (contact, creatorAnswer) = NoKeysPrePairLeg();
        var creatorCommitment = Proto.PrePairResponseMessage.Parser.ParseFrom(creatorAnswer).FingerprintCommitment;

        var request = Pairing.Request.ExtractPrePair(
            Pairing.Request.ProducePrePair(EndpointAt("https://relay.example/bob"), contact).Envelope);
        var relay = Pairing.Response.ProducePrePairNoKeys(channelId, request.RequestProtoBytes);
        var relayed = Proto.PrePairResponseMessage.Parser.ParseFrom(
            Pairing.Response.ExtractPrePair(relay.Envelope).ResponseProtoBytes);
        relayed.FingerprintCommitment = creatorCommitment;
        byte[] relayedBytes = Google.Protobuf.MessageExtensions.ToByteArray(relayed);

        // Nothing binds NO_KEYS keys to the contact, so the scanner accepts them.
        var validated = Pairing.Response.ProcessPrePairNoKeys(contact, relayedBytes);
        var filledIn = contact with
        {
            ContactMode = ContactMode.InlineKeys,
            MlkemEncapsulationKey = validated.MlkemEncapsulationKey,
            EciesPublicKey = validated.EciesPublicKey,
            ContactBindingHash = null,
            FingerprintCommitment = validated.FingerprintCommitment,
        };
        Console.WriteLine("  scanner accepts the relay's keys with the copied commitment");

        var pairRequest = Pairing.Request.Produce(
            Pairing.SenderKind.Helper, EndpointAt("https://relay.example/bob"), filledIn);
        var extractedRequest = Pairing.Request.Extract(pairRequest.Envelope, relay.SecretKeyMaterial);
        var produced = Pairing.Response.Produce(
            channelId, extractedRequest.RequestProtoBytes, relay.SecretKeyMaterial);
        var extractedResponse = Pairing.Response.Extract(produced.Envelope, pairRequest.SecretKeyMaterial);

        ExpectPairingError(
            () => Pairing.Response.Process(
                pairRequest.InitiatorContactMessage, extractedResponse.ResponseProtoBytes, pairRequest.SecretKeyMaterial),
            DeRecCode.FingerprintCommitmentMismatch,
            "Process(relay PairResponse)");

        Console.WriteLine("Relay copied fingerprint commitment test passed.");
    }

    private static void RunSharingFlowTest()
    {
        Console.WriteLine("=== Sharing flow test ===");

        ulong secretId = 0xCAFEBABEUL;
        byte[] secretData = new byte[] { 5, 6, 7, 8, 255 };
        ulong[] channelIds = new ulong[] { 1, 2, 3 };
        ulong threshold = 2;
        uint version = 1;
        var channels = Array.ConvertAll(channelIds, id => new Sharing.WeightedChannel(id, 1));

        var splitResult = Sharing.Request.Split(secretId, secretData, channels, threshold, version);
        var shares = splitResult.DeserializeShares();

        if (shares.Count != channelIds.Length)
            throw new InvalidOperationException($"Sharing test failed: expected {channelIds.Length} shares but got {shares.Count}.");

        var sharedKeys = CreateChannelSharedKeys(channelIds);

        foreach (var entry in shares)
        {
            ulong channel = entry.Key;
            byte[] shareBytes = entry.Value;

            if (shareBytes.Length == 0)
                throw new InvalidOperationException($"Sharing test failed: empty share bytes for channel {channel}.");

            DeRecMessage requestEnvelope = Sharing.Request.Produce(
                channel, version, secretId, shareBytes,
                0u, string.Empty, sharedKeys[channel], 0u
            );

            // Helper side: extract then produce response
            var extractedRequest = Sharing.Request.Extract(requestEnvelope, sharedKeys[channel]);

            var storeResponse = Sharing.Response.Produce(
                channel,
                extractedRequest.RequestProtoBytes,
                sharedKeys[channel],
                0u
            );

            if (storeResponse.CommittedShareBytes.Length == 0)
                throw new InvalidOperationException($"Sharing test failed: empty committed_share_bytes for channel {channel}.");
            if (storeResponse.SecretId != secretId)
                throw new InvalidOperationException($"Sharing test failed: secret_id mismatch for channel {channel}.");
            if (storeResponse.Version != version)
                throw new InvalidOperationException($"Sharing test failed: version mismatch for channel {channel}.");

            var committedShare = Proto.CommittedDeRecShare.Parser.ParseFrom(storeResponse.CommittedShareBytes);
            var deRecShare = Proto.DeRecShare.Parser.ParseFrom(committedShare.DeRecShare.ToByteArray());
            if (deRecShare.Version != version)
                throw new InvalidOperationException("Sharing test failed: inner DeRecShare version mismatch.");

            // Owner side: extract then process
            var extractedResponse = Sharing.Response.Extract(storeResponse.Envelope, sharedKeys[channel]);
            Sharing.Response.Process(version, extractedResponse.ResponseProtoBytes);
        }

        // The channel key is a 32-byte symmetric key; the library refuses
        // any other length on both sides of the exchange.
        ulong firstChannel = channelIds[0];
        byte[] shortKey = new byte[31];
        int requestCode = -1;
        try
        {
            Sharing.Request.Produce(
                firstChannel, version, secretId, shares[firstChannel],
                0u, string.Empty, shortKey, 0u);
        }
        catch (DeRecException e)
        {
            requestCode = e.Code;
        }
        if (requestCode != DeRecCode.FfiBadSharedKey)
            throw new InvalidOperationException(
                $"Sharing test failed: short key on request must be refused by the library with FfiBadSharedKey, got {requestCode}.");

        int responseCode = -1;
        try
        {
            Sharing.Response.Produce(firstChannel, Array.Empty<byte>(), shortKey, 0u);
        }
        catch (DeRecException e)
        {
            responseCode = e.Code;
        }
        if (responseCode != DeRecCode.FfiBadSharedKey)
            throw new InvalidOperationException(
                $"Sharing test failed: short key on response must be refused by the library with FfiBadSharedKey, got {responseCode}.");

        Console.WriteLine("Sharing flow test passed.");
    }

    /// <summary>
    /// A channel listed in <c>Split</c>'s <c>channels</c> with weight 2 gets
    /// that many subshares in its committed share; a channel with weight 1
    /// gets exactly one. Channel 3 sorts last among the inputs, which
    /// exercises weight assignment by channel ID rather than slice position.
    /// </summary>
    private static void RunWeightedSharingSplitTest()
    {
        Console.WriteLine("=== Weighted sharing split test ===");

        ulong secretId = 1;
        byte[] secretData = Encoding.UTF8.GetBytes("super_secret_value");
        ulong threshold = 3;
        uint version = 1;
        var channels = new[]
        {
            new Sharing.WeightedChannel(3UL, 2),
            new Sharing.WeightedChannel(1UL, 1),
            new Sharing.WeightedChannel(2UL, 1),
        };

        var shares = Sharing.Request.Split(secretId, secretData, channels, threshold, version)
            .DeserializeShares();

        static int SubshareCount(byte[] committedShareBytes)
        {
            var committed = Proto.CommittedDeRecShare.Parser.ParseFrom(committedShareBytes);
            var inner = Proto.DeRecShare.Parser.ParseFrom(committed.DeRecShare.ToByteArray());
            return inner.Subshares.Count;
        }

        var expectedSubshares = new Dictionary<ulong, int> { [3UL] = 2, [1UL] = 1, [2UL] = 1 };
        foreach (var (channelId, expected) in expectedSubshares)
        {
            int actual = SubshareCount(shares[channelId]);
            if (actual != expected)
                throw new InvalidOperationException(
                    $"channel {channelId} must hold {expected} subshare(s), got {actual}");
        }
        Console.WriteLine("  weighted channel holds 2 subshares, unweighted channels hold 1 each  ✓");

        Console.WriteLine("Weighted sharing split test passed.");
    }

    private static void RunVerificationFlowTest()
    {
        Console.WriteLine("=== Verification flow test ===");

        ulong secretId = 0xCAFEBABEUL;
        byte[] secretData = new byte[] { 5, 6, 7, 8, 255 };
        ulong[] channels = new ulong[] { 1, 2, 3 };
        ulong threshold = 2;
        uint version = 1;

        var sharedKeys = CreateChannelSharedKeys(channels);

        var weightedChannels = Array.ConvertAll(channels, id => new Sharing.WeightedChannel(id, 1));
        var shares = Sharing.Request.Split(secretId, secretData, weightedChannels, threshold, version)
            .DeserializeShares();

        ulong channel1 = 1;
        ulong channel2 = 2;
        byte[] sharedKey1 = sharedKeys[channel1];

        // Helper's stored share is the *extracted* inner StoreShareRequestMessage
        DeRecMessage storeEnv1 = Sharing.Request.Produce(
            channel1, version, secretId, shares[channel1], 0u, string.Empty, sharedKey1, 0u
        );
        DeRecMessage storeEnv2 = Sharing.Request.Produce(
            channel2, version, secretId, shares[channel2], 0u, string.Empty, sharedKey1, 0u
        );
        byte[] storedShare1 = Sharing.Request.Extract(storeEnv1, sharedKey1).RequestProtoBytes;
        byte[] storedShare2 = Sharing.Request.Extract(storeEnv2, sharedKey1).RequestProtoBytes;

        // Owner side: produce request
        DeRecMessage requestEnvelope = Verification.Request.Produce(channel1, secretId, version, sharedKey1, 0u);

        // Helper side: extract request, then produce response
        var req = Verification.Request.Extract(requestEnvelope, sharedKey1);
        if (req.ChannelId != channel1)
            throw new InvalidOperationException("Verification test failed: channel_id mismatch.");

        DeRecMessage responseEnvelope = Verification.Response.Produce(
            channel1, req.RequestProtoBytes, sharedKey1, 0u, storedShare1
        );

        // Owner side: extract response, then process against correct share (valid) and wrong share (invalid)
        var extractedResponse = Verification.Response.Extract(responseEnvelope, sharedKey1);

        bool valid = Verification.Response.Process(
            req.RequestProtoBytes,
            extractedResponse.ResponseProtoBytes,
            storedShare1
        );
        if (!valid)
            throw new InvalidOperationException("Verification test failed: expected valid for matching share.");

        bool invalid = Verification.Response.Process(
            req.RequestProtoBytes,
            extractedResponse.ResponseProtoBytes,
            storedShare2
        );
        if (invalid)
            throw new InvalidOperationException("Verification test failed: expected invalid for wrong share.");

        Console.WriteLine("Verification flow test passed.");
    }

    private static void RunRecoveryFlowTest()
    {
        Console.WriteLine("=== Recovery flow test ===");

        ulong secretId = 0xCAFEBABEUL;
        byte[] secretData = new byte[] { 5, 6, 7, 8, 255 };
        ulong[] channels = new ulong[] { 1, 2, 3 };
        ulong threshold = 2;
        uint version = 1;

        var sharedKeys = CreateChannelSharedKeys(channels);

        var weightedChannels = Array.ConvertAll(channels, id => new Sharing.WeightedChannel(id, 1));
        var shares = Sharing.Request.Split(secretId, secretData, weightedChannels, threshold, version)
            .DeserializeShares();

        ulong channel1 = 1;
        ulong channel2 = 2;
        byte[] sharedKey1 = sharedKeys[channel1];
        byte[] sharedKey2 = sharedKeys[channel2];

        // Helper-side persisted store-share inner request bytes
        byte[] storedShare1 = Sharing.Request.Extract(
            Sharing.Request.Produce(channel1, version, secretId, shares[channel1], 0u, string.Empty, sharedKey1, 0u),
            sharedKey1
        ).RequestProtoBytes;
        byte[] storedShare2 = Sharing.Request.Extract(
            Sharing.Request.Produce(channel2, version, secretId, shares[channel2], 0u, string.Empty, sharedKey2, 0u),
            sharedKey2
        ).RequestProtoBytes;

        // Helper 1
        DeRecMessage shareRequest1 = Recovery.Request.Produce(channel1, secretId, version, sharedKey1, 0u);
        byte[] extractedReq1 = Recovery.Request.Extract(shareRequest1, sharedKey1).RequestProtoBytes;
        DeRecMessage shareResponse1 = Recovery.Response.Produce(channel1, extractedReq1, storedShare1, sharedKey1, 0u);

        // Helper 2
        DeRecMessage shareRequest2 = Recovery.Request.Produce(channel2, secretId, version, sharedKey2, 0u);
        byte[] extractedReq2 = Recovery.Request.Extract(shareRequest2, sharedKey2).RequestProtoBytes;
        DeRecMessage shareResponse2 = Recovery.Response.Produce(channel2, extractedReq2, storedShare2, sharedKey2, 0u);

        // Owner side: extract both responses
        byte[] extractedResp1 = Recovery.Response.Extract(shareResponse1, sharedKey1).ResponseProtoBytes;
        byte[] extractedResp2 = Recovery.Response.Extract(shareResponse2, sharedKey2).ResponseProtoBytes;

        byte[] recovered = Recovery.Response.Recover(
            new[] { extractedResp1, extractedResp2 },
            secretId,
            version
        );

        if (!recovered.SequenceEqual(secretData))
            throw new InvalidOperationException("Recovery test failed: recovered secret does not match original.");

        Console.WriteLine("Recovery flow test passed.");
    }

    private static void RunDiscoveryFlowTest()
    {
        Console.WriteLine("=== Discovery flow test ===");

        ulong channelId = 42;
        byte[] sharedKey = Make32(0x11);

        // Owner side: produce request
        DeRecMessage requestEnvelope = Discovery.Request.Produce(channelId, sharedKey, 0u);

        // Helper side: extract request
        var extractedRequest = Discovery.Request.Extract(requestEnvelope, sharedKey);
        if (extractedRequest.ChannelId != channelId)
            throw new InvalidOperationException("Discovery test failed: channel_id mismatch on extract request.");

        // Helper side: produce response with a known secret list
        var secretList = new List<Discovery.SecretVersionEntry>
        {
            new Discovery.SecretVersionEntry
            {
                SecretId = 0xAABBCCDDUL,
                Versions = new List<Discovery.VersionEntry>
                {
                    new Discovery.VersionEntry { Version = 1, Description = "first", ChannelId = channelId },
                    new Discovery.VersionEntry { Version = 2, Description = "second", ChannelId = channelId },
                },
            },
            new Discovery.SecretVersionEntry
            {
                SecretId = 0x11223344UL,
                Versions = new List<Discovery.VersionEntry>
                {
                    new Discovery.VersionEntry { Version = 5, Description = "fifth", ChannelId = ulong.MaxValue },
                },
            },
        };

        DeRecMessage responseEnvelope = Discovery.Response.Produce(channelId, secretList, sharedKey, 0u);

        // Owner side: extract response, then process
        var extractedResponse = Discovery.Response.Extract(responseEnvelope, sharedKey);
        if (extractedResponse.ChannelId != channelId)
            throw new InvalidOperationException("Discovery test failed: channel_id mismatch on extract response.");

        var parsed = Discovery.Response.Process(extractedResponse.ResponseProtoBytes);
        if (parsed.Count != 2)
            throw new InvalidOperationException($"Discovery test failed: expected 2 entries but got {parsed.Count}.");
        if (parsed[0].SecretId != 0xAABBCCDDUL || parsed[0].Versions.Count != 2)
            throw new InvalidOperationException("Discovery test failed: first entry mismatch.");
        if (parsed[0].Versions[0].Description != "first" || parsed[0].Versions[1].Description != "second")
            throw new InvalidOperationException("Discovery test failed: first entry descriptions mismatch.");
        if (parsed[1].SecretId != 0x11223344UL || parsed[1].Versions.Count != 1 || parsed[1].Versions[0].Version != 5)
            throw new InvalidOperationException("Discovery test failed: second entry mismatch.");
        if (parsed[0].Versions[0].ChannelId != channelId
            || parsed[0].Versions[1].ChannelId != channelId
            || parsed[1].Versions[0].ChannelId != ulong.MaxValue)
            throw new InvalidOperationException("Discovery test failed: version channel_id mismatch.");

        Console.WriteLine("Discovery flow test passed.");
    }

    /// <summary>
    /// The memo crosses the FFI as UTF-8 in both directions, so non-ASCII text
    /// survives produce → extract unchanged.
    /// </summary>
    private static void RunUnpairingNonAsciiMemoTest()
    {
        Console.WriteLine("=== Unpairing non-ASCII memo test ===");

        byte[] sharedKey = Make32(0x23);
        const string Memo = "adiós — ✓";

        var extracted = Unpairing.Request.Extract(Unpairing.Request.Produce(7, Memo, sharedKey, 0u, 7), sharedKey);
        if (extracted.Memo != Memo)
            throw new InvalidOperationException($"non-ASCII memo must round-trip unchanged; got '{extracted.Memo}'");

        Console.WriteLine("Unpairing non-ASCII memo test passed.");
    }

    private static void RunUnpairingFlowTest()
    {
        Console.WriteLine("=== Unpairing flow test ===");

        ulong channelId = 99;
        byte[] sharedKey = Make32(0x22);
        const string Memo = "goodbye";

        // Initiator side: produce request
        DeRecMessage requestEnvelope = Unpairing.Request.Produce(channelId, Memo, sharedKey, 0u, channelId);

        // Responder side: extract request
        var extractedRequest = Unpairing.Request.Extract(requestEnvelope, sharedKey);
        if (extractedRequest.ChannelId != channelId)
            throw new InvalidOperationException("Unpairing test failed: channel_id mismatch on extract request.");
        if (extractedRequest.UnpairChannelId != channelId)
            throw new InvalidOperationException("Unpairing test failed: unpair channel_id mismatch on extract request.");
        if (extractedRequest.Memo != Memo)
            throw new InvalidOperationException($"Unpairing test failed: memo mismatch (got '{extractedRequest.Memo}').");

        // Responder side: produce ack response
        DeRecMessage responseEnvelope = Unpairing.Response.Produce(channelId, sharedKey, 0u, extractedRequest.UnpairChannelId);

        // Initiator side: extract response then process
        var extractedResponse = Unpairing.Response.Extract(responseEnvelope, sharedKey);
        if (extractedResponse.ChannelId != channelId)
            throw new InvalidOperationException("Unpairing test failed: channel_id mismatch on extract response.");
        if (extractedResponse.UnpairChannelId != channelId)
            throw new InvalidOperationException("Unpairing test failed: unpair channel_id mismatch on extract response.");

        Unpairing.Response.Process(extractedResponse.ResponseProtoBytes);

        Console.WriteLine("Unpairing flow test passed.");
    }

    /// <summary>
    /// A linked unpair travels on one channel and names a channel linked to
    /// it; the request carries the named channel and the answer names it back.
    /// </summary>
    private static void RunLinkedUnpairTest()
    {
        Console.WriteLine("=== Linked unpair test ===");

        const ulong ChannelId = 7;
        const ulong LinkedId = 9;
        byte[] sharedKey = Make32(0x24);

        var request = Unpairing.Request.Extract(
            Unpairing.Request.Produce(ChannelId, "leaving", sharedKey, 0u, LinkedId), sharedKey);
        if (request.ChannelId != ChannelId)
            throw new InvalidOperationException($"Linked unpair test failed: request channel_id {request.ChannelId}, want {ChannelId}.");
        if (request.UnpairChannelId != LinkedId)
            throw new InvalidOperationException($"Linked unpair test failed: request unpair channel_id {request.UnpairChannelId}, want {LinkedId}.");

        var response = Unpairing.Response.Extract(
            Unpairing.Response.Produce(ChannelId, sharedKey, 0u, request.UnpairChannelId), sharedKey);
        if (response.ChannelId != ChannelId)
            throw new InvalidOperationException($"Linked unpair test failed: response channel_id {response.ChannelId}, want {ChannelId}.");
        if (response.UnpairChannelId != LinkedId)
            throw new InvalidOperationException($"Linked unpair test failed: response unpair channel_id {response.UnpairChannelId}, want {LinkedId}.");

        Unpairing.Response.Process(response.ResponseProtoBytes);

        Console.WriteLine("Linked unpair test passed.");
    }

    /// <summary>
    /// Exercises the two cross-cutting envelope features added alongside the
    /// primitive surface:
    /// <list type="bullet">
    ///   <item><description>The optional <c>replyTo</c> parameter on
    ///   <c>Discovery.Request.Produce</c> (and the other four request types)
    ///   must accept a <see cref="TransportProtocol"/> without crashing, and
    ///   the resulting envelope must still extract cleanly.</description></item>
    ///   <item><description>The <c>Envelope.ApplyTraceId</c> /
    ///   <c>Envelope.ReadTraceId</c> helpers round-trip the trace_id field
    ///   on the outer envelope without touching the encrypted inner
    ///   payload — <c>Extract</c> still succeeds after re-stamping.</description></item>
    ///   <item><description><c>Envelope.EncryptedPayload</c> returns the
    ///   envelope's encrypted <c>message</c> field: the same across a
    ///   re-stamped copy, different between two messages, and refused on
    ///   bytes that are not an envelope.</description></item>
    /// </list>
    /// </summary>
    private static void RunEnvelopeAndReplyToTest()
    {
        Console.WriteLine("=== Envelope + replyTo helpers test ===");

        ulong channelId = 99;
        byte[] sharedKey = Make32(0x99);
        // The reply-to is a list now: a requester names every endpoint it can
        // be answered on for the exchange, in its own order.
        var replyTo = new[] { new TransportProtocol("https://replica.example.com") };

        // Primitive produce defaults to trace_id = 0 and reply_to = null.
        DeRecMessage envWithout = Discovery.Request.Produce(channelId, sharedKey, 0u);
        if (Envelope.ReadTraceId(envWithout) != 0)
            throw new InvalidOperationException(
                "Envelope test failed: primitive-default trace_id must be 0.");

        // Produce again, this time stamping reply_to into the inner body.
        // The encrypted inner now carries the TransportProtocol; verify the
        // call accepts replyTo without throwing and the resulting envelope
        // still extracts cleanly via the channel's shared key.
        DeRecMessage envWith = Discovery.Request.Produce(channelId, sharedKey, 0u, replyTo);

        // Round-trip a trace_id over the envelope with replyTo set.
        const ulong token = 0xDEADBEEF_F00DCAFEUL;
        DeRecMessage stamped = Envelope.ApplyTraceId(envWith, token);
        if (Envelope.ReadTraceId(stamped) != token)
            throw new InvalidOperationException(
                "Envelope test failed: trace_id did not round-trip through ApplyTraceId.");

        // The encrypted inner is untouched — Extract still succeeds after
        // re-stamping, proving the helper only rewrote the outer field.
        var extracted = Discovery.Request.Extract(stamped, sharedKey);
        if (extracted.ChannelId != channelId)
            throw new InvalidOperationException(
                "Envelope test failed: channel_id mismatch on extract after ApplyTraceId.");

        // EncryptedPayload reads the envelope's encrypted `message` field.
        byte[] payload = Envelope.EncryptedPayload(envWith);
        byte[] parsedMessage = Proto.DeRecMessage.Parser
            .ParseFrom(envWith.ToProtoBytes()).Message.ToByteArray();
        if (!payload.SequenceEqual(parsedMessage))
            throw new InvalidOperationException(
                "Envelope test failed: EncryptedPayload differs from the envelope's message field.");

        // The cleartext fields are not authenticated, so a copy can arrive with
        // a different traceId or sequence; the encrypted payload stays the same.
        var restamped = Proto.DeRecMessage.Parser.ParseFrom(stamped.ToProtoBytes());
        restamped.Sequence += 7;
        byte[] restampedBytes = Google.Protobuf.MessageExtensions.ToByteArray(restamped);
        if (restampedBytes.SequenceEqual(envWith.ToProtoBytes()))
            throw new InvalidOperationException(
                "Envelope test failed: re-stamped copy must differ on the wire.");
        if (!Envelope.EncryptedPayload(restampedBytes).SequenceEqual(payload))
            throw new InvalidOperationException(
                "Envelope test failed: EncryptedPayload changed across a re-stamped copy.");

        // Every message is sealed under a fresh nonce, so a second message with
        // the same body has a different payload.
        DeRecMessage envAgain = Discovery.Request.Produce(channelId, sharedKey, 0u, replyTo);
        if (Envelope.EncryptedPayload(envAgain).SequenceEqual(payload))
            throw new InvalidOperationException(
                "Envelope test failed: two messages share an EncryptedPayload.");

        try
        {
            Envelope.EncryptedPayload(new byte[] { 0xFF, 0xFF, 0xFF });
            throw new InvalidOperationException(
                "Envelope test failed: EncryptedPayload accepted non-envelope bytes.");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.FfiBadProto)
        {
        }

        Console.WriteLine("Envelope + replyTo helpers test passed.");
    }

    private static int DeriveCode(byte[] key, uint epoch, uint toEpoch)
    {
        try
        {
            ChannelKey.Derive(key, epoch, toEpoch);
            return -1;
        }
        catch (DeRecException e)
        {
            return e.Code;
        }
    }

    private static void RunRotatedChannelPrimitivesTest()
    {
        Console.WriteLine("=== Primitives on a rotated channel test ===");

        ulong channelId = 42;
        ulong secretId = 7;
        uint version = 1;
        byte[] k0 = Make32(0x09);

        byte[] k3 = ChannelKey.Derive(k0, 0, 3);
        if (k3.Length != 32 || k3.AsSpan().SequenceEqual(k0))
            throw new InvalidOperationException(
                "Rotated channel test failed: derived key must be 32 bytes and differ from the epoch-0 key.");

        DeRecMessage envelope = Verification.Request.Produce(channelId, secretId, version, k3, 3u);
        uint sequence = Envelope.ReadSequence(envelope);
        if (sequence != 3)
            throw new InvalidOperationException(
                $"Rotated channel test failed: envelope sequence must be 3, got {sequence}.");

        byte[] receiverKey = ChannelKey.Derive(k0, 0, sequence);
        if (!receiverKey.AsSpan().SequenceEqual(k3))
            throw new InvalidOperationException(
                "Rotated channel test failed: receiver-derived key must equal the sender's key at epoch 3.");
        var extracted = Verification.Request.Extract(envelope, receiverKey);
        if (extracted.ChannelId != channelId)
            throw new InvalidOperationException(
                "Rotated channel test failed: channel_id mismatch on extract with the derived key.");

        bool extractedWithK0 = true;
        try
        {
            Verification.Request.Extract(envelope, k0);
        }
        catch (DeRecException)
        {
            extractedWithK0 = false;
        }
        if (extractedWithK0)
            throw new InvalidOperationException(
                "Rotated channel test failed: Extract with the epoch-0 key must fail on an epoch-3 envelope.");

        int backward = DeriveCode(k3, 3, 2);
        if (backward != DeRecCode.InvalidInput)
            throw new InvalidOperationException(
                $"Rotated channel test failed: backward derive must be refused as InvalidInput, got {backward}.");
        int tooFar = DeriveCode(k0, 0, 513);
        if (tooFar != DeRecCode.InvalidInput)
            throw new InvalidOperationException(
                $"Rotated channel test failed: derive beyond 512 steps must be refused as InvalidInput, got {tooFar}.");
        ChannelKey.Derive(k0, 0, 512);

        Console.WriteLine("Primitives on a rotated channel test passed.  ✓");
    }

    private static Dictionary<ulong, byte[]> CreateChannelSharedKeys(ulong[] channelIds)
    {
        var keys = new Dictionary<ulong, byte[]>();
        for (int i = 0; i < channelIds.Length; i++)
        {
            keys[channelIds[i]] = Make32((byte)(i + 1));
        }
        return keys;
    }

    private static byte[] Make32(byte fill)
    {
        var key = new byte[32];
        Array.Fill(key, fill);
        return key;
    }
}

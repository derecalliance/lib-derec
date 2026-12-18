// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

using System;

namespace DeRec.Library.Primitives;

public static partial class Pairing
{
    public static class Response
    {
        public sealed class ProduceResult
        {
            public required DeRecMessage Envelope { get; init; }
            /// <summary>
            /// Every endpoint the requester advertised, in the order it
            /// offered them, filtered to those the library will record. Never
            /// empty. Choosing which to dial, and failing over when one is
            /// unreachable, belongs to the caller.
            /// </summary>
            public required IReadOnlyList<TransportProtocol> PeerTransports { get; init; }
            public required byte[] SharedKey { get; init; }
            /// <summary>
            /// Post-handshake rekey channel id the responder is committing to.
            /// Callers MUST atomically rename their local channel record from the
            /// pre-rekey id (the one passed to <see cref="Produce"/>) to this
            /// value as part of accepting the response.
            /// </summary>
            public required ulong ChannelId { get; init; }
        }

        public sealed class ExtractResult
        {
            /// <summary>
            /// Channel id taken from the outer envelope's routing field. This
            /// is the <em>pre-rekey</em> id used to look up the in-flight
            /// pairing session locally. The post-rekey id lives in the inner
            /// response and is surfaced by <see cref="Process"/>.
            /// </summary>
            public required ulong ChannelId { get; init; }
            /// <summary>
            /// Inner <c>PairResponseMessage</c> proto bytes for chaining into
            /// <see cref="Process"/>.
            /// </summary>
            public required byte[] ResponseProtoBytes { get; init; }
        }

        public sealed class ProcessResult
        {
            public required byte[] SharedKey { get; init; }
            /// <summary>
            /// Post-handshake rekey channel id — already validated against the
            /// caller's own derivation. Callers MUST atomically rename their
            /// local channel record from the pre-rekey id (the one in the
            /// contact) to this value.
            /// </summary>
            public required ulong ChannelId { get; init; }
        }

        public sealed class ProducePrePairResult
        {
            /// <summary>
            /// Serialized outer plaintext <see cref="DeRecMessage"/> envelope
            /// carrying a <c>PrePairResponseMessage</c>. Ready to send over
            /// transport.
            /// </summary>
            public required DeRecMessage Envelope { get; init; }
        }

        public sealed class ProducePrePairNoKeysResult
        {
            /// <summary>
            /// Serialized outer plaintext <see cref="DeRecMessage"/> envelope
            /// carrying a <c>PrePairResponseMessage</c> with freshly generated
            /// public keys. Ready to send over transport.
            /// </summary>
            public required DeRecMessage Envelope { get; init; }
            /// <summary>
            /// Secret key material generated for this pairing. The caller MUST
            /// persist it: the <c>PairRequestMessage</c> that follows is
            /// encrypted to it.
            /// </summary>
            public required byte[] SecretKeyMaterial { get; init; }
        }

        public sealed class ExtractPrePairResult
        {
            public required ulong ChannelId { get; init; }
            /// <summary>
            /// Inner <c>PrePairResponseMessage</c> proto bytes for chaining into
            /// <see cref="ProcessPrePair"/>.
            /// </summary>
            public required byte[] ResponseProtoBytes { get; init; }
        }

        public sealed class ProcessPrePairResult
        {
            /// <summary>
            /// Initiator's ML-KEM-1024 encapsulation key. Validated against the
            /// contact's <c>contactBindingHash</c> by <see cref="ProcessPrePair"/>;
            /// unbound for <see cref="ProcessPrePairNoKeys"/>.
            /// </summary>
            public required byte[] MlkemEncapsulationKey { get; init; }
            /// <summary>
            /// Initiator's ECIES public key. Validated against the contact's
            /// <c>contactBindingHash</c> by <see cref="ProcessPrePair"/>;
            /// unbound for <see cref="ProcessPrePairNoKeys"/>.
            /// </summary>
            public required byte[] EciesPublicKey { get; init; }
            /// <summary>Nonce echoed from the original <see cref="ContactMessage"/>.</summary>
            public required ulong Nonce { get; init; }
            /// <summary>
            /// The contact creator's 32-byte commitment to the fingerprint
            /// nonce its <c>PairResponse</c> reveals, covering the two keys
            /// above. Copy it into
            /// <see cref="ContactMessage.FingerprintCommitment"/>, alongside the
            /// keys, on the filled-in contact the pair request is built from.
            /// </summary>
            public required byte[] FingerprintCommitment { get; init; }
        }

        /// <summary>
        /// Produces a pairing response envelope and derives the shared key.
        /// <paramref name="communicationInfo"/> and <paramref name="parameterRange"/>
        /// are optional and may be null. Both must be serialized proto
        /// bytes (<c>CommunicationInfo</c> and <c>ParameterRange</c>
        /// respectively). A request advertising a range that does not overlap
        /// <paramref name="parameterRange"/> is refused with
        /// <see cref="DeRecCode.IncompatibleParameterRange"/> and no key is
        /// derived.
        /// </summary>
        /// <remarks>
        /// The handshake key combines the ML-KEM and ECDH shared secrets by
        /// binding the ciphertexts. A requester that speaks a protocol version
        /// before 1.0 knows only the XOR combiner: answer it with
        /// <see cref="ProduceLegacy"/>.
        /// </remarks>
        /// <param name="unsafeConnection">Accept plaintext peer endpoints
        /// (<c>http://</c>, <c>grpc://</c>). Development only.</param>
        public static ProduceResult Produce(
            ulong channelId,
            byte[] requestProtoBytes,
            byte[] secretKeyMaterial,
            byte[]? communicationInfo = null,
            byte[]? parameterRange = null,
            bool unsafeConnection = false
        ) => ToProduceResult(
            Native.Pairing.produce_pair_response_message(
                channelId,
                requestProtoBytes,
                (UIntPtr)requestProtoBytes.Length,
                secretKeyMaterial,
                (UIntPtr)secretKeyMaterial.Length,
                communicationInfo,
                (UIntPtr)(communicationInfo?.Length ?? 0),
                parameterRange,
                (UIntPtr)(parameterRange?.Length ?? 0),
                unsafeConnection ? 1u : 0u
            )
        );

        /// <summary>
        /// <see cref="Produce"/> for a requester that speaks a protocol
        /// version before 1.0: the handshake key is the ML-KEM shared secret
        /// XOR the ECDH shared secret, the only combiner those versions know.
        /// Both sides of a pairing must use the same combiner.
        /// </summary>
        /// <param name="unsafeConnection">Accept plaintext peer endpoints
        /// (<c>http://</c>, <c>grpc://</c>). Development only.</param>
        [Obsolete("Pairs with peers before protocol version 1.0 through the XOR combiner, which does not bind the ciphertexts; removed once those versions are no longer supported. Use Produce.")]
        public static ProduceResult ProduceLegacy(
            ulong channelId,
            byte[] requestProtoBytes,
            byte[] secretKeyMaterial,
            byte[]? communicationInfo = null,
            byte[]? parameterRange = null,
            bool unsafeConnection = false
        ) => ToProduceResult(
            Native.Pairing.produce_pair_response_message_legacy(
                channelId,
                requestProtoBytes,
                (UIntPtr)requestProtoBytes.Length,
                secretKeyMaterial,
                (UIntPtr)secretKeyMaterial.Length,
                communicationInfo,
                (UIntPtr)(communicationInfo?.Length ?? 0),
                parameterRange,
                (UIntPtr)(parameterRange?.Length ?? 0),
                unsafeConnection ? 1u : 0u
            )
        );

        private static ProduceResult ToProduceResult(
            Native.Pairing.ProducePairResponseMessageResult nativeResult
        )
        {
            try
            {
                Utils.ThrowIfError(nativeResult.Error);
                return new ProduceResult
                {
                    Envelope = DeRecMessage.FromProtoBytes(Utils.CopyBuffer(nativeResult.ResponseWireBytes)),
                    PeerTransports = TransportProtocol.FromProtoBytesList(Utils.CopyBuffer(nativeResult.PeerTransports)),
                    SharedKey = Utils.CopyBuffer(nativeResult.SharedKey),
                    ChannelId = nativeResult.ChannelId,
                };
            }
            finally
            {
                Utils.FreeBuffer(nativeResult.ResponseWireBytes);
                Utils.FreeBuffer(nativeResult.PeerTransports);
                Utils.FreeBuffer(nativeResult.SharedKey);
            }
        }

        public static ExtractResult Extract(DeRecMessage response, byte[] secretKeyMaterial)
        {
            byte[] responseBytes = response.ToProtoBytes();

            Native.Pairing.ExtractPairResponseResult nativeResult =
                Native.Pairing.extract_pair_response(
                    responseBytes,
                    (UIntPtr)responseBytes.Length,
                    secretKeyMaterial,
                    (UIntPtr)secretKeyMaterial.Length
                );

            try
            {
                Utils.ThrowIfError(nativeResult.Error);
                return new ExtractResult
                {
                    ChannelId = nativeResult.ChannelId,
                    ResponseProtoBytes = Utils.CopyBuffer(nativeResult.ResponseProtoBytes),
                };
            }
            finally
            {
                Utils.FreeBuffer(nativeResult.ResponseProtoBytes);
            }
        }

        /// <summary>
        /// Processes a pairing response and derives the shared key. Throws
        /// <see cref="DeRecException"/> on peer rejection.
        /// <paramref name="parameterRange"/> is the serialized
        /// <c>ParameterRange</c> this side accepts, or null for none; a
        /// response advertising a range that does not overlap it is refused
        /// with <see cref="DeRecCode.IncompatibleParameterRange"/> before any
        /// key is derived. A response whose fingerprint nonce does not open the
        /// contact's <see cref="ContactMessage.FingerprintCommitment"/> is
        /// refused with <see cref="DeRecCode.FingerprintCommitmentMismatch"/>;
        /// one carrying no nonce with
        /// <see cref="DeRecCode.InvalidPairResponseMessage"/>.
        /// </summary>
        /// <remarks>
        /// The handshake key combines the ML-KEM and ECDH shared secrets by
        /// binding the ciphertexts. A contact creator that speaks a protocol
        /// version before 1.0 knows only the XOR combiner: finish the pairing
        /// with <see cref="ProcessLegacy"/>. Mixing the two combiners fails
        /// with <see cref="DeRecCode.ProtocolViolation"/>, because the rekeyed
        /// channel ids no longer agree.
        /// </remarks>
        public static ProcessResult Process(
            ContactMessage contactMessage,
            byte[] responseProtoBytes,
            byte[] secretKeyMaterial,
            byte[]? parameterRange = null
        )
        {
            byte[] contactMessageBytes = Request.EncodeContact(contactMessage);

            return ToProcessResult(
                Native.Pairing.process_pair_response_message(
                    contactMessageBytes,
                    (UIntPtr)contactMessageBytes.Length,
                    responseProtoBytes,
                    (UIntPtr)responseProtoBytes.Length,
                    secretKeyMaterial,
                    (UIntPtr)secretKeyMaterial.Length,
                    parameterRange,
                    (UIntPtr)(parameterRange?.Length ?? 0)
                )
            );
        }

        /// <summary>
        /// <see cref="Process"/> for a contact creator that speaks a protocol
        /// version before 1.0: the handshake key is the ML-KEM shared secret
        /// XOR the ECDH shared secret, the only combiner those versions know.
        /// Both sides of a pairing must use the same combiner.
        /// </summary>
        [Obsolete("Pairs with peers before protocol version 1.0 through the XOR combiner, which does not bind the ciphertexts; removed once those versions are no longer supported. Use Process.")]
        public static ProcessResult ProcessLegacy(
            ContactMessage contactMessage,
            byte[] responseProtoBytes,
            byte[] secretKeyMaterial,
            byte[]? parameterRange = null
        )
        {
            byte[] contactMessageBytes = Request.EncodeContact(contactMessage);

            return ToProcessResult(
                Native.Pairing.process_pair_response_message_legacy(
                    contactMessageBytes,
                    (UIntPtr)contactMessageBytes.Length,
                    responseProtoBytes,
                    (UIntPtr)responseProtoBytes.Length,
                    secretKeyMaterial,
                    (UIntPtr)secretKeyMaterial.Length,
                    parameterRange,
                    (UIntPtr)(parameterRange?.Length ?? 0)
                )
            );
        }

        private static ProcessResult ToProcessResult(
            Native.Pairing.ProcessPairResponseMessageResult nativeResult
        )
        {
            try
            {
                Utils.ThrowIfError(nativeResult.Error);
                return new ProcessResult
                {
                    SharedKey = Utils.CopyBuffer(nativeResult.SharedKey),
                    ChannelId = nativeResult.ChannelId,
                };
            }
            finally
            {
                Utils.FreeBuffer(nativeResult.SharedKey);
            }
        }

        /// <summary>
        /// Contact-creator side: publishes the actual public keys back to the
        /// scanner in response to a <c>PrePairRequest</c>.
        /// </summary>
        public static ProducePrePairResult ProducePrePair(
            ulong channelId,
            byte[] requestProtoBytes,
            byte[] secretKeyMaterial
        )
        {
            Native.Pairing.ProducePrePairResponseMessageResult nativeResult =
                Native.Pairing.produce_pre_pair_response_message(
                    channelId,
                    requestProtoBytes,
                    (UIntPtr)requestProtoBytes.Length,
                    secretKeyMaterial,
                    (UIntPtr)secretKeyMaterial.Length
                );

            try
            {
                Utils.ThrowIfError(nativeResult.Error);
                return new ProducePrePairResult
                {
                    Envelope = DeRecMessage.FromProtoBytes(Utils.CopyBuffer(nativeResult.EnvelopeWireBytes)),
                };
            }
            finally
            {
                Utils.FreeBuffer(nativeResult.EnvelopeWireBytes);
            }
        }

        /// <summary>
        /// Scanner-side: decodes an inbound plaintext <c>PrePairResponse</c>
        /// envelope.
        /// </summary>
        public static ExtractPrePairResult ExtractPrePair(DeRecMessage envelope)
        {
            byte[] envelopeBytes = envelope.ToProtoBytes();

            Native.Pairing.ExtractPrePairResponseResult nativeResult =
                Native.Pairing.extract_pre_pair_response(
                    envelopeBytes,
                    (UIntPtr)envelopeBytes.Length
                );

            try
            {
                Utils.ThrowIfError(nativeResult.Error);
                return new ExtractPrePairResult
                {
                    ChannelId = nativeResult.ChannelId,
                    ResponseProtoBytes = Utils.CopyBuffer(nativeResult.ResponseProtoBytes),
                };
            }
            finally
            {
                Utils.FreeBuffer(nativeResult.ResponseProtoBytes);
            }
        }

        /// <summary>
        /// Scanner-side: validates the <c>PrePairResponse</c> against the
        /// contact's SHA-384 binding hash. Returns the validated public keys,
        /// echoed nonce and fingerprint commitment on success; throws
        /// <see cref="DeRecException"/> on non-Ok status, nonce mismatch, hash
        /// mismatch, a missing fingerprint commitment, or malformed fields.
        /// </summary>
        public static ProcessPrePairResult ProcessPrePair(
            ContactMessage contactMessage,
            byte[] responseProtoBytes
        )
        {
            byte[] contactMessageBytes = Request.EncodeContact(contactMessage);

            Native.Pairing.ProcessPrePairResponseMessageResult nativeResult =
                Native.Pairing.process_pre_pair_response_message(
                    contactMessageBytes,
                    (UIntPtr)contactMessageBytes.Length,
                    responseProtoBytes,
                    (UIntPtr)responseProtoBytes.Length
                );

            try
            {
                Utils.ThrowIfError(nativeResult.Error);
                return new ProcessPrePairResult
                {
                    MlkemEncapsulationKey = Utils.CopyBuffer(nativeResult.MlkemEncapsulationKey),
                    EciesPublicKey = Utils.CopyBuffer(nativeResult.EciesPublicKey),
                    Nonce = nativeResult.Nonce,
                    FingerprintCommitment = Utils.CopyBuffer(nativeResult.FingerprintCommitment),
                };
            }
            finally
            {
                Utils.FreeBuffer(nativeResult.MlkemEncapsulationKey);
                Utils.FreeBuffer(nativeResult.EciesPublicKey);
                Utils.FreeBuffer(nativeResult.FingerprintCommitment);
            }
        }
    
        /// <summary>
        /// Contact-creator side of a <see cref="ContactMode.NoKeys"/> pairing:
        /// generates key material and answers the <c>PrePairRequest</c> with
        /// its public half.
        /// </summary>
        /// <remarks>
        /// The caller MUST first match the request's <c>nonce</c> against the
        /// contact it issued (the only thing that authenticates a
        /// <c>NoKeys</c> request), MUST persist
        /// <see cref="ProducePrePairNoKeysResult.SecretKeyMaterial"/>, and MUST
        /// keep the resulting channel unusable until both sides confirm
        /// <see cref="Pairing.Fingerprint"/> out of band.
        /// </remarks>
        /// <param name="requestProtoBytes">
        /// <see cref="Request.ExtractPrePairResult.RequestProtoBytes"/>.
        /// </param>
        public static ProducePrePairNoKeysResult ProducePrePairNoKeys(
            ulong channelId,
            byte[] requestProtoBytes
        )
        {
            Native.Pairing.ProducePrePairNoKeysResponseMessageResult nativeResult =
                Native.Pairing.produce_pre_pair_no_keys_response_message(
                    channelId,
                    requestProtoBytes,
                    (UIntPtr)requestProtoBytes.Length
                );

            try
            {
                Utils.ThrowIfError(nativeResult.Error);
                return new ProducePrePairNoKeysResult
                {
                    Envelope = DeRecMessage.FromProtoBytes(Utils.CopyBuffer(nativeResult.EnvelopeWireBytes)),
                    SecretKeyMaterial = Utils.CopyBuffer(nativeResult.SecretKeyMaterial),
                };
            }
            finally
            {
                Utils.FreeBuffer(nativeResult.EnvelopeWireBytes);
                Utils.FreeBuffer(nativeResult.SecretKeyMaterial);
            }
        }

        /// <summary>
        /// Scanner side of a <see cref="ContactMode.NoKeys"/> pairing: accepts
        /// the contact creator's public keys, echoed nonce and fingerprint
        /// commitment. Throws <see cref="DeRecException"/> on non-Ok status,
        /// nonce mismatch, a missing fingerprint commitment, or malformed
        /// fields.
        /// </summary>
        /// <remarks>
        /// There is no binding hash to check the keys against, so the channel
        /// this leads to MUST stay unusable until both sides confirm
        /// <see cref="Pairing.Fingerprint"/> out of band.
        /// </remarks>
        public static ProcessPrePairResult ProcessPrePairNoKeys(
            ContactMessage contactMessage,
            byte[] responseProtoBytes
        )
        {
            byte[] contactMessageBytes = Request.EncodeContact(contactMessage);

            Native.Pairing.ProcessPrePairResponseMessageResult nativeResult =
                Native.Pairing.process_pre_pair_no_keys_response_message(
                    contactMessageBytes,
                    (UIntPtr)contactMessageBytes.Length,
                    responseProtoBytes,
                    (UIntPtr)responseProtoBytes.Length
                );

            try
            {
                Utils.ThrowIfError(nativeResult.Error);
                return new ProcessPrePairResult
                {
                    MlkemEncapsulationKey = Utils.CopyBuffer(nativeResult.MlkemEncapsulationKey),
                    EciesPublicKey = Utils.CopyBuffer(nativeResult.EciesPublicKey),
                    Nonce = nativeResult.Nonce,
                    FingerprintCommitment = Utils.CopyBuffer(nativeResult.FingerprintCommitment),
                };
            }
            finally
            {
                Utils.FreeBuffer(nativeResult.MlkemEncapsulationKey);
                Utils.FreeBuffer(nativeResult.EciesPublicKey);
                Utils.FreeBuffer(nativeResult.FingerprintCommitment);
            }
        }
    }
}

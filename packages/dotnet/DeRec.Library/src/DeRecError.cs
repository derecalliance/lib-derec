// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

using System.Runtime.InteropServices;

namespace DeRec.Library;

/// <summary>
/// Identifies the protocol phase or layer that produced an error. Mirrors the
/// <c>DEREC_CATEGORY_*</c> constants from the C FFI. The same value means the
/// same thing across all language bindings.
/// </summary>
public static class DeRecCategory
{
    public const int Ok = 0;
    public const int Ffi = 1;
    public const int Pairing = 2;
    public const int Sharing = 3;
    public const int Recovery = 4;
    public const int Verification = 5;
    public const int Discovery = 6;
    public const int Unpairing = 7;
    public const int DeRecMessage = 8;
    public const int SecretStore = 9;
    public const int ChannelStore = 10;
    public const int ShareStore = 11;
    public const int InvalidInput = 12;
    public const int Protobuf = 13;
    public const int Invariant = 14;
    public const int StateStore = 15;
    public const int Transport = 16;

    /// <summary>
    /// Stable name of a category value, e.g. <c>"pairing"</c>, or
    /// <c>"unknown"</c> for a value the library does not define.
    /// </summary>
    public static string Name(int category) =>
        Marshal.PtrToStringUTF8(Native.Utils.derec_error_category_name(category)) ?? "unknown";
}

/// <summary>
/// Identifies the specific reason an operation failed. Mirrors the
/// <c>DEREC_CODE_*</c> constants from the C FFI. Codes are global — the same
/// value means the same thing regardless of <see cref="DeRecCategory"/>.
/// </summary>
public static class DeRecCode
{
    public const int Ok = 0;
    public const int NonOkStatus = 1;
    public const int VersionMismatch = 2;
    public const int Invariant = 3;
    public const int InvalidInput = 4;
    public const int ProtobufDecode = 5;
    public const int ProtobufEncode = 6;
    public const int ProtocolViolation = 7;
    public const int StoreError = 8;
    public const int BuilderError = 9;
    /// <summary>
    /// Returned when <see cref="ISecretStore.LoadMany"/> answers <c>null</c> for
    /// one or more channels whose <c>SharedKey</c> the operation requires. The formatted
    /// <see cref="DeRecException.Message"/> carries the missing channel ids
    /// (e.g. <c>"secret store: missing SharedKey entries for channel(s): [42, 7]"</c>).
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.SecretStore"/>.
    /// </summary>
    public const int MissingSharedKey = 10;

    /// <summary>
    /// A message arrived on a channel whose peer holds a different role than
    /// the message requires — an owner-only request from a helper, or the
    /// reverse. <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.InvalidInput"/>.
    /// </summary>
    public const int RoleMismatch = 11;

    /// <summary>
    /// The protocol was built without a local replica id but a replica-mode
    /// flow was attempted. Returned by every entry point that requires local
    /// replica identity.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.InvalidInput"/>.
    /// </summary>
    public const int ReplicaIdNotConfigured = 12;

    /// <summary>
    /// <c>start(Pairing)</c> was called for a channel id that already has a
    /// <c>Paired</c> channel record. Skip the call at the session layer or
    /// unpair first.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.InvalidInput"/>.
    /// </summary>
    public const int ChannelAlreadyPaired = 13;

    /// <summary>
    /// <c>DeRecProtocol.RestoreAsync</c> precondition: a user-secret snapshot
    /// already exists for this protocol's <c>secret_id</c>. The application
    /// must clear it before retrying.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.InvalidInput"/>.
    /// </summary>
    public const int AlreadyRestored = 14;

    /// <summary>
    /// <c>DeRecProtocol.RestoreAsync</c> precondition: one or more channels
    /// live at canonical helper / replica ids carried by the recovered
    /// <c>Secret</c>. <see cref="DeRecException.Message"/> formats the
    /// collision list as <c>"restore conflict: channel(s) [a, b, ...]"</c>.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.InvalidInput"/>.
    /// </summary>
    public const int RestoreConflict = 15;

    /// <summary>
    /// A replica pairing named a <c>replicaId</c> already held by another
    /// member of the group, this device included. Assignment is the
    /// application's, so this is a configuration fault: assign a distinct id
    /// and pair again. <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.InvalidInput"/>.
    /// </summary>
    public const int ReplicaIdConflict = 16;

    /// <summary>
    /// <c>VerifyFingerprintAsync</c>: the fingerprint compared out of band does
    /// not match the channel key — a possible man-in-the-middle. A
    /// <c>Pending</c> pairing has been revoked; pair again.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Pairing"/>.
    /// </summary>
    public const int FingerprintMismatch = 17;

    /// <summary>
    /// An authenticated message came from a peer whose protocol major version
    /// this device does not accept. A request from it was answered with
    /// <c>INCOMPATIBLE_PROTOCOL_VERSION</c>; a response from it is not
    /// answered. <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.InvalidInput"/>.
    /// </summary>
    public const int IncompatibleProtocolVersion = 18;

    /// <summary>
    /// The operation needs a feature the peer does not support: its stored
    /// channel info shows a protocol version below the one the feature
    /// arrived in. Nothing was sent; the remedy is for the peer to upgrade.
    /// <see cref="DeRecException.ChannelId"/> names the channel.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.InvalidInput"/>.
    /// </summary>
    public const int UnsupportedByPeer = 19;

    public const int Encryption = 20;
    public const int Keygen = 21;
    public const int FinishPairingInitiator = 22;
    public const int FinishPairingResponder = 23;

    /// <summary>
    /// <c>start(Pairing)</c> was given a contact whose channel id is the one
    /// this device's own unfinished contact uses. The scanned contact would
    /// replace this device's own, so nothing is written or sent. Ask the
    /// peer for a fresh contact. <see cref="DeRecException.ChannelId"/> names
    /// the channel. <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.InvalidInput"/>.
    /// </summary>
    public const int ContactInUse = 24;

    /// <summary>
    /// The application's <c>ICommunicationInfoValidator</c> refused a peer's
    /// communication info, or could not judge it. The peer was answered with
    /// status <c>REJECTED</c> and the validator's reason as memo; nothing of
    /// it was stored. <see cref="DeRecException.ChannelId"/> names the
    /// channel. <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.InvalidInput"/>.
    /// </summary>
    public const int CommunicationInfoRejected = 25;

    public const int EmptyTransportUri = 40;
    public const int InvalidContactMessage = 41;
    public const int InvalidPairRequestMessage = 42;
    public const int InvalidPairResponseMessage = 43;
    /// <summary>
    /// Returned by <c>Pairing.Response.ProcessPrePair</c> when the public keys
    /// published by the contact creator don't hash to the
    /// <see cref="ContactMessage.ContactBindingHash"/> carried by the original
    /// <see cref="ContactMessage"/>. Cryptographically distinguishable from a
    /// normal rejection — surfaces as a typed error so applications can flag
    /// it specifically (the contact the user scanned does not match the keys
    /// they would pair with).
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Pairing"/>.
    /// </summary>
    public const int PrePairHashMismatch = 44;

    /// <summary>
    /// A replica-mode pairing arrived without the reserved
    /// <c>derec.replica_id</c> key in <c>CommunicationInfo</c>. Replica
    /// pairings cannot proceed without a peer-side identity to record on
    /// the channel; the orchestrator refuses the pairing rather than
    /// completing it with a missing field.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Pairing"/>.
    /// </summary>
    public const int MissingReplicaId = 45;

    /// <summary>
    /// A non-replica pairing carried the reserved <c>derec.replica_id</c>
    /// key in <c>CommunicationInfo</c>. The reserved key is only valid for
    /// replica-mode pairings; its presence on an Owner/Helper pairing
    /// indicates either a misconfigured peer or a downgrade attempt.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Pairing"/>.
    /// </summary>
    public const int UnexpectedReplicaId = 46;

    /// <summary>
    /// The peer's <c>ParameterRange</c> does not overlap the locally-configured
    /// one on some field (e.g. local <c>minShareSize</c> &gt; peer
    /// <c>maxShareSize</c>). <see cref="DeRecException.Message"/> carries the
    /// field name and both <c>(min, max)</c> pairs.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Pairing"/>.
    /// </summary>
    public const int IncompatibleParameterRange = 47;

    /// <summary>
    /// Returned by <c>Pairing.Response.Process</c> when the fingerprint nonce
    /// revealed in the <c>PairResponse</c> does not open the fingerprint
    /// commitment the contact creator published with its keys
    /// (<see cref="ContactMessage.FingerprintCommitment"/>, or the one returned
    /// by <c>Pairing.Response.ProcessPrePair</c> /
    /// <c>ProcessPrePairNoKeys</c>). The response did not come from the party
    /// that committed to those keys; the would-be channel MUST be dropped.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Pairing"/>.
    /// </summary>
    public const int FingerprintCommitmentMismatch = 48;

    /// <summary>
    /// The pairing outlived <see cref="Protocol.Timeouts.Pairing"/>: the
    /// contact, or the pairing request answering it, is older than the
    /// window. Raised by the scanner on an expired contact and by the
    /// creator's <c>Accept</c> on a late pairing request. Nothing was sent;
    /// the remedy is to scan or share a fresh contact.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Pairing"/>.
    /// </summary>
    public const int PairingExpired = 49;

    /// <summary>
    /// This device refused the pairing: it requires key rotation and the
    /// peer cannot follow it, or the peer is a replica below 1.0 joining a
    /// group whose keys have moved past epoch 0. The peer is told with
    /// <c>INCOMPATIBLE_KEY_ROTATION</c>; when the peer refuses instead, this
    /// device sees <see cref="NonOkStatus"/> with peer status 16.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Pairing"/>.
    /// </summary>
    public const int IncompatibleKeyRotation = 50;

    public const int EmptyChannels = 60;
    public const int DuplicateChannelId = 61;
    public const int InvalidThreshold = 62;
    public const int EmptySecretData = 63;
    public const int VssShareFailed = 64;

    /// <summary>
    /// A weight given to <c>start(ProtectSecret)</c> or
    /// <c>Sharing.Request.Split</c> is invalid: every weight must satisfy
    /// <c>1 &lt;= weight &lt; threshold</c> and name a channel the secret is
    /// being shared with. <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Sharing"/>.
    /// </summary>
    public const int InvalidWeight = 65;

    /// <summary>
    /// A sharing round's weights total more subshares than the cap set with
    /// <c>DeRecProtocolBuilder.WithMaxSubshares</c>. Raised by
    /// <c>start(ProtectSecret)</c> before anything is sent.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Sharing"/>.
    /// </summary>
    public const int TooManySubshares = 66;

    /// <summary>
    /// The <c>keepVersion</c> of a store-share request is equal to or
    /// greater than the version being shared (and not <c>0</c>). Raised by
    /// <c>Sharing.Request.Produce</c> before anything is sent.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Sharing"/>.
    /// </summary>
    public const int InvalidKeepVersion = 67;

    /// <summary>
    /// The latest version is <c>uint.MaxValue</c>, so no version is left to
    /// publish. Raised by <c>start(ProtectSecret)</c> before anything is
    /// sent. An honest device never gets there; only another party can set
    /// the version that high. The way forward is a new vault, under a new
    /// <c>secretId</c>. <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Sharing"/>.
    /// </summary>
    public const int VersionExhausted = 68;

    public const int EmptyResponses = 80;
    public const int EmptyCommittedDeRecShare = 81;
    public const int DecodeCommittedDeRecShare = 82;
    public const int DecodeDeRecShare = 83;
    public const int SecretIdMismatch = 84;
    public const int ReconstructionFailed = 85;

    /// <summary>
    /// The secret reconstructed from the collected shares did not decode —
    /// the shares combined, but into something that is not a valid secret.
    /// <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.Recovery"/>.
    /// </summary>
    public const int MalformedRecoveredSecret = 86;

    public const int FfiNullPtr = 100;
    public const int FfiBadLength = 101;
    public const int FfiBadUtf8 = 102;
    public const int FfiBadProto = 103;
    public const int FfiInvalidEnum = 104;
    public const int FfiBadSharedKey = 105;
    public const int FfiNulInString = 106;

    /// <summary>
    /// A transport endpoint failed validation — malformed URI, unknown
    /// scheme, a scheme inconsistent with the declared protocol, or plaintext
    /// where policy does not allow it. <see cref="DeRecException.Category"/>
    /// is <see cref="DeRecCategory.InvalidInput"/>.
    /// </summary>
    public const int TransportInvalid = 120;

    /// <summary>
    /// No transport is shared with the peer — its offered endpoints and this
    /// application's served endpoints intersect to nothing. Always a local,
    /// terminal error: push-only delivery means an unreachable peer also
    /// cannot be told. <see cref="DeRecException.Category"/> is
    /// <see cref="DeRecCategory.InvalidInput"/>.
    /// </summary>
    public const int NoUsableEndpoint = 121;

    // 122 is retired (formerly the conflicting plaintext opt-in); never reassign it.

    /// <summary>
    /// The application's transport delivered a message to none of the peer's
    /// endpoints: <see cref="ITransport"/> failed the send.
    /// <see cref="DeRecException.Category"/> is <see cref="DeRecCategory.Transport"/>.
    /// </summary>
    public const int TransportSendFailed = 123;

    /// <summary>
    /// Stable name of a code value, e.g. <c>"no_usable_endpoint"</c>, or
    /// <c>"unknown"</c> for a value the library does not define.
    /// </summary>
    public static string Name(int code) =>
        Marshal.PtrToStringUTF8(Native.Utils.derec_error_code_name(code)) ?? "unknown";
}

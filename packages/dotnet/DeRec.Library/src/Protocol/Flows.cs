// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

using DeRec.Library.Primitives;

namespace DeRec.Library.Orchestrator;

/// <summary>
/// Numeric flow-kind discriminator passed to
/// <see cref="DeRecProtocol.StartAsync"/>. Values MUST match the
/// Rust-side constants in <c>interop/src/ffi/protocol/flow.rs</c>.
/// </summary>
public enum FlowKind : uint
{
    Pairing = 0,
    Discovery = 1,
    ProtectSecret = 2,
    VerifyShares = 3,
    RecoverSecret = 4,
    Unpair = 5,
    UpdateChannelInfo = 6,
    /// <summary>
    /// Ask the replica group whether this device is behind, and catch up if
    /// it is. Replica-only; takes no parameters.
    /// </summary>
    ReplicaDiscovery = 7,
    /// <summary>
    /// Remove a member from the replica group. Replica-only. Naming this
    /// device is a voluntary departure; naming another is an eviction.
    /// </summary>
    UnpairReplica = 8,
}

/// <summary>
/// Selects which channels a flow targets. Construct via the
/// <see cref="All"/>, <see cref="One"/>, or <see cref="Many"/> factory
/// members; the wire shape (<c>null</c>, decimal-string, or
/// string-array) is handled automatically by the JSON converter when
/// the value is attached to a flow params record. Mirrors the Target
/// convention used by every other DeRec SDK.
/// </summary>
[JsonConverter(typeof(TargetJsonConverter))]
public abstract record Target
{
    public static Target All { get; } = new AllTarget();
    public static Target One(ulong channelId) => new SingleTarget(channelId);
    public static Target Many(params ulong[] channelIds) => new ManyTarget(channelIds);

    internal sealed record AllTarget : Target;
    internal sealed record SingleTarget(ulong ChannelId) : Target;
    internal sealed record ManyTarget(ulong[] ChannelIds) : Target;
}

/// <summary>
/// Serializes a <see cref="Target"/> as the on-the-wire shape that
/// the Rust orchestrator expects: <c>null</c> for
/// <see cref="Target.All"/>, a decimal-string for
/// <see cref="Target.One"/>, and an array of decimal-strings for
/// <see cref="Target.Many"/>.
/// </summary>
public sealed class TargetJsonConverter : JsonConverter<Target?>
{
    public override Target? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        throw new NotSupportedException("Target is write-only on the SDK boundary.");
    }

    public override void Write(Utf8JsonWriter writer, Target? value, JsonSerializerOptions options)
    {
        switch (value)
        {
            case null:
            case Target.AllTarget:
                writer.WriteNullValue();
                break;
            case Target.SingleTarget s:
                writer.WriteStringValue(s.ChannelId.ToString());
                break;
            case Target.ManyTarget m:
                writer.WriteStartArray();
                foreach (ulong id in m.ChannelIds)
                    writer.WriteStringValue(id.ToString());
                writer.WriteEndArray();
                break;
            default:
                throw new JsonException($"unknown Target variant: {value.GetType()}");
        }
    }
}

/// <summary>
/// Params for <see cref="FlowKind.Pairing"/>. Mirrors the Rust
/// <c>PairingParamsJson</c> wire shape.
/// </summary>
public sealed record PairingParams
{
    [JsonPropertyName("kind")]
    public required Pairing.SenderKind Kind { get; init; }

    /// <summary>prost-encoded <c>ContactMessage</c> bytes.</summary>
    [JsonPropertyName("contact")]
    public required byte[] Contact { get; init; }

    [JsonPropertyName("peer_communication_info")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<string, string>? PeerCommunicationInfo { get; init; }
}

/// <summary>Params for <see cref="FlowKind.Discovery"/>.</summary>
public sealed record DiscoveryParams
{
    [JsonPropertyName("target")] public Target? Target { get; init; }
}

/// <summary>
/// Per-secret payload inside <see cref="ProtectSecretParams.Secrets"/>.
/// <see cref="Id"/> is an app-defined identifier; <see cref="Data"/> is
/// the raw bytes to distribute.
/// </summary>
public sealed record UserSecret
{
    [JsonPropertyName("id")] public required byte[] Id { get; init; }
    [JsonPropertyName("name")] public required string Name { get; init; }
    [JsonPropertyName("data")] public required byte[] Data { get; init; }
}

/// <summary>
/// Params for <see cref="FlowKind.ProtectSecret"/>.
///
/// The secret identifier comes from
/// <see cref="DeRecProtocol.SecretId"/> (set at construction) and the
/// target set is the protocol's full roster of paired Owner→Helper +
/// Source→ReplicaDestination channels — neither field is carried on the
/// flow params anymore.
/// </summary>
public sealed record ProtectSecretParams
{
    [JsonPropertyName("secrets")] public required UserSecret[] Secrets { get; init; }
    [JsonPropertyName("description")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Description { get; init; }

    /// <summary>
    /// Channel ID to how many subshares that channel should hold. The map is
    /// the full assignment, not a patch: a paired helper absent from it holds
    /// one subshare. The resolved weights are stored on each
    /// <see cref="HelperChannel.Weight"/>.
    /// <para>
    /// Weights are the user's choice. Before <c>StartAsync</c>, show the user
    /// each paired helper's current weight, pre-filled from your channel store
    /// (the stored <see cref="HelperChannel.Weight"/>), and pass the user's
    /// final choice as the whole map. Reading the stored weights first is the
    /// normal flow. Every other <c>StartAsync</c> the app makes, such as a
    /// republish after editing the secrets or the follow-up after
    /// <c>RestoreAsync</c>, must pass the stored weights unchanged: a helper
    /// left out returns to 1, which silently undoes the user's choice. Only
    /// the publishes the library starts on its own (after pairing, after a
    /// fingerprint is confirmed) reuse the stored weights by themselves.
    /// </para>
    /// <para>
    /// A stored weight the round's threshold does not allow fails the
    /// publishes the library starts on its own with
    /// <see cref="DeRecCode.InvalidWeight"/>, before anything is sent:
    /// <c>ProcessAsync</c> throws a <see cref="DeRecException"/> whose
    /// <c>Events</c> keep the message's events, <see cref="PairingCompletedEvent"/>
    /// included; <c>AcceptAsync</c> throws after the pairing has completed and
    /// its response was sent, without returning <c>PairingCompletedEvent</c>;
    /// <c>VerifyFingerprintAsync</c> throws after the promotion, which stands,
    /// and a retry returns <c>true</c> and publishes nothing. Call
    /// <c>StartAsync</c> with valid weights to publish.
    /// </para>
    /// <para>
    /// When the paired helpers' resolved total is below the round's
    /// threshold (see <see cref="Threshold"/>), <c>StartAsync</c> skips the split: no helper is sent
    /// anything, so no <c>ProtectSecretStartedEvent</c> / <c>ProtectSecretFailedEvent</c>
    /// is returned for one, and any paired replica still gets its usual
    /// secret-only copy and events. With no replica paired either,
    /// <c>StartAsync</c> returns an empty event list; this is not an error.
    /// The version still advances and the secrets/description are saved as
    /// the latest snapshot, so the next publish that reaches threshold
    /// shares it. Compare the weights you are about to assign against the
    /// threshold beforehand, or count the returned helper events
    /// afterward, to detect the case.
    /// </para>
    /// </summary>
    [JsonPropertyName("weights")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyDictionary<ulong, uint>? Weights { get; init; }

    /// <summary>
    /// The threshold this round splits at: the number of distinct subshares
    /// that reconstruct this version. <c>null</c> keeps the stored threshold
    /// (<see cref="UserSecrets.Threshold"/>), or the builder's
    /// <c>WithThreshold</c> when none is stored; a value changes it, and the
    /// new threshold is stored with this round. Leave it <c>null</c> on the
    /// follow-up after <c>RestoreAsync</c>, which has already put the
    /// recovered threshold back. Publishes the library starts on its own
    /// always use the stored threshold.
    /// <para>
    /// The resolved threshold must be at least 2
    /// (<see cref="DeRecCode.InvalidThreshold"/>), above every resolved
    /// weight (<see cref="DeRecCode.InvalidWeight"/>), and no greater than a
    /// <c>WithMaxSubshares</c> cap (<see cref="DeRecCode.InvalidInput"/>).
    /// Each check runs before anything is written or sent.
    /// </para>
    /// </summary>
    [JsonPropertyName("threshold")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public uint? Threshold { get; init; }
}

/// <summary>Params for <see cref="FlowKind.VerifyShares"/>.</summary>
public sealed record VerifySharesParams
{
    [JsonPropertyName("secret_id"), JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)] public required ulong SecretId { get; init; }
    [JsonPropertyName("version")] public required uint Version { get; init; }
    [JsonPropertyName("target")] public Target? Target { get; init; }
}

/// <summary>Params for <see cref="FlowKind.RecoverSecret"/>.</summary>
public sealed record RecoverSecretParams
{
    [JsonPropertyName("secret_id"), JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)] public required ulong SecretId { get; init; }
    [JsonPropertyName("version")] public required uint Version { get; init; }
}

/// <summary>Params for <see cref="FlowKind.Unpair"/>.</summary>
/// <remarks>
/// With <see cref="LinkedChannelId"/> set, the request still travels on
/// <see cref="ChannelId"/> but asks the helper to unpair that older channel
/// instead, keeping <see cref="ChannelId"/>. This is how a restored owner that
/// kept its recovery channel retires the channel it used before: the helper
/// accepts only when the older channel is linked to <see cref="ChannelId"/>
/// and a share is already stored on <see cref="ChannelId"/>, so publish on the
/// kept channel first. Every event of the flow —
/// <see cref="UnpairStartedEvent"/>, <see cref="UnpairedEvent"/>,
/// <see cref="UnpairRejectedEvent"/> — names the older channel, and
/// <see cref="ChannelId"/> is never set to <c>Unpairing</c>.
/// </remarks>
public sealed record UnpairParams
{
    /// <summary>The channel the request travels on.</summary>
    [JsonPropertyName("channel_id"), JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)] public required ulong ChannelId { get; init; }
    [JsonPropertyName("memo")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Memo { get; init; }
    /// <summary>
    /// The older channel to unpair instead of <see cref="ChannelId"/>, or
    /// <c>null</c> to unpair <see cref="ChannelId"/> itself. Naming
    /// <see cref="ChannelId"/> here is <see cref="DeRecCode.InvalidInput"/>.
    /// </summary>
    [JsonPropertyName("linked_channel_id"), JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ulong? LinkedChannelId { get; init; }
}

/// <summary>Params for <see cref="FlowKind.UpdateChannelInfo"/>.</summary>
public sealed record UpdateChannelInfoParams
{
    [JsonPropertyName("target")] public Target? Target { get; init; }
    [JsonPropertyName("communication_info")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<string, string>? CommunicationInfo { get; init; }
    /// <summary>
    /// Every endpoint this node now serves, in its own preference order.
    /// Empty leaves the target(s)' stored set untouched.
    /// </summary>
    [JsonPropertyName("own_transports")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public IReadOnlyList<TransportProtocolDto>? OwnTransports { get; init; }

    public sealed record TransportProtocolDto
    {
        [JsonPropertyName("uri")] public required string Uri { get; init; }
        [JsonPropertyName("protocol")] public required int Protocol { get; init; }
    }
}

/// <summary>
/// Params for <see cref="FlowKind.ReplicaDiscovery"/>.
/// </summary>
/// <remarks>
/// The flow takes none: the group and this device's own version are both read
/// from the stores. Present so every flow kind has a params type and
/// <see cref="DeRecProtocol.StartAsync"/> reads uniformly at the call site.
/// </remarks>
public sealed record ReplicaDiscoveryParams;

/// <summary>
/// Params for <see cref="FlowKind.UnpairReplica"/>.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="ReplicaId"/> is the member's <c>replica_id</c>, as
/// <c>ReplicaPairedEvent.PeerReplicaId</c> hands it back. Naming no current
/// member is rejected, not silently ignored.
/// </para>
/// <para>
/// <see cref="DeRecProtocol.StartAsync"/> tells every member, the departing
/// one included, and then:
/// </para>
/// <list type="bullet">
/// <item><description><b>Removing another member:</b> drops it on this device
/// at once, with any key only it used, and emits
/// <see cref="ReplicaRemovedEvent"/>.</description></item>
/// <item><description><b>Removing this device:</b> keeps its own row out of
/// the roster for the publish below, then drops this device's whole
/// <c>secret_id</c> partition and emits
/// <see cref="SelfRemovedFromGroupEvent"/>.</description></item>
/// </list>
/// <para>
/// Either way it then publishes the latest snapshot, or an empty payload when
/// there is none, with a roster that omits the member: the events of that round
/// follow, as for <see cref="FlowKind.ProtectSecret"/>. The application does
/// not publish anything itself to complete a removal. The round runs only
/// when it reaches someone: with no member left to sync and the helpers below
/// the threshold, nothing is published and no version is consumed.
/// </para>
/// <para>
/// The publish can fail like any other, for example when a stored weight no
/// longer fits the threshold, and <see cref="DeRecProtocol.StartAsync"/> then
/// throws. A member removed by this device is already dropped here, and the
/// next <see cref="FlowKind.ProtectSecret"/> publishes the roster without it;
/// a device removing itself keeps its partition until the removal is started
/// again.
/// </para>
/// <para>
/// The departing member is on no distribution list from then on: it receives
/// nothing more. Every other member flags it when told and drops it, with
/// <see cref="ReplicaRemovedEvent"/>, once that roster arrives. Absence from a
/// roster alone never removes anyone, since a device may hold members a roster
/// has not caught up with yet.
/// </para>
/// <para>
/// When this device removes itself, the remaining members acknowledge the
/// publish after it has dropped the group channel;
/// <see cref="DeRecProtocol.ProcessAsync"/> fails those acknowledgements with
/// an unknown-channel error, which the application can disregard.
/// </para>
/// <para>
/// Any member may remove any member, the source included: a lost or stolen
/// source must be removable by the devices that remain, and the library checks
/// no role. Ask the user before starting this flow, above all when it names the
/// source. Removing the source promotes the first remaining member in the order
/// <c>IChannelStore.ListReplicas</c> returns; the device running this flow
/// decides, and every other member reads the result from the roster. Removing a
/// sole source dissolves the group.
/// </para>
/// <para>
/// The removed member is not asked. When the notice naming it arrives, it drops
/// its whole <c>secret_id</c> partition automatically and emits
/// <see cref="SelfRemovedFromGroupEvent"/>. If the notice is lost, it keeps
/// what it held, but it is sent nothing new and the remaining members refuse
/// its messages once the roster without it has reached them. The secret
/// survives on the remaining members and the helpers.
/// </para>
/// <para>
/// Removal does not replace the group key. The remaining members keep
/// publishing under it, and nothing more is sent to the removed member, but
/// removal still relies on the removed device's library deleting its copy. That covers a lost or stolen device
/// whose storage was not read. Whoever read a device's storage keeps the group
/// key and can decrypt every later publication it obtains, the one completing
/// the removal included.
/// </para>
/// </remarks>
public sealed record UnpairReplicaParams
{
    [JsonPropertyName("replica_id"), JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)] public required ulong ReplicaId { get; init; }

    [JsonPropertyName("memo")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Memo { get; init; }
}

/// <summary>
/// Common parent for every <see cref="DeRecEvent"/> the orchestrator
/// can emit. Concrete variants are differentiated by their
/// <see cref="EventType"/> discriminator — produced by the
/// <see cref="DeRecEventConverter"/> based on the <c>"type"</c> field
/// in the wire JSON.
/// </summary>
[JsonConverter(typeof(DeRecEventConverter))]
public abstract record DeRecEvent
{
    /// <summary>Discriminator value matching the Rust <c>"type"</c> field.</summary>
    public abstract string EventType { get; }
}

/// <summary>
/// Fired by the orchestrator on both sides of a completed pair
/// handshake. <see cref="Kind"/> is the *peer's* role on the channel.
/// </summary>
public sealed record PairingCompletedEvent : DeRecEvent
{
    public override string EventType => "PairingCompleted";

    /// <summary>
    /// Long-term <c>channel_id</c> both peers atomically rotated to at the end
    /// of the handshake. All post-pairing traffic and library state keys on
    /// this value.
    /// </summary>
    public required ulong ChannelId { get; init; }

    /// <summary>
    /// Transient <c>channel_id</c> that traveled on the <c>ContactMessage</c>
    /// and the pairing envelopes. No longer resolves in library state after
    /// this event fires — provided so applications that persisted it can
    /// rekey their own records.
    /// </summary>
    public required ulong PairingChannelId { get; init; }
    public required Pairing.SenderKind Kind { get; init; }
    public Dictionary<string, string> PeerCommunicationInfo { get; init; } = new();
}

/// <summary>
/// Fired alongside <see cref="PairingCompletedEvent"/> on replica-mode
/// pairings. Carries the peer's <c>replica_id</c>.
/// </summary>
public sealed record ReplicaPairedEvent : DeRecEvent
{
    public override string EventType => "ReplicaPaired";

    public required ulong ChannelId { get; init; }
    public required ulong PeerReplicaId { get; init; }
}

/// <summary>
/// Surfaced for every inbound request that needs the app's explicit
/// consent before the orchestrator acts (responder side of Pairing,
/// PrePair, StoreShare, etc.). Pass <see cref="Action"/> verbatim to
/// <see cref="DeRecProtocol.AcceptAsync"/> or
/// <see cref="DeRecProtocol.RejectAsync"/>.
/// </summary>
public sealed record ActionRequiredEvent : DeRecEvent
{
    public override string EventType => "ActionRequired";

    public required ulong ChannelId { get; init; }

    /// <summary>Opaque PendingAction bytes — round-trip verbatim.</summary>
    public required byte[] Action { get; init; }

    /// <summary>Which request is awaiting consent; one of the
    /// <see cref="PendingActionKind"/> constants.</summary>
    public required string ActionKind { get; init; }

    /// <summary>Correlation token of the inbound request.
    /// Matches the peer's <c>*Started</c> event for the same round.</summary>
    public required ulong TraceId { get; init; }

    /// <summary>The peer's communication info (Pairing only; empty otherwise).</summary>
    public Dictionary<string, string> PeerCommunicationInfo { get; init; } = new();

    /// <summary>The peer's role from its pair request (Pairing only).</summary>
    public Pairing.SenderKind? SenderKind { get; init; }

    /// <summary>Share version (StoreShare, VerifyShare, GetShare).</summary>
    public uint? Version { get; init; }

    /// <summary>Description of the secret version (StoreShare only).</summary>
    public string? ShareDescription { get; init; }

    /// <summary>Secret identifier (StoreShare, VerifyShare,
    /// GetShare). On GetShare, with <see cref="Version"/>, it names the share
    /// being asked for.</summary>
    public ulong? ShareSecretId { get; init; }

    /// <summary>Length in bytes of the share the helper would store
    /// (StoreShare only) — what a size or quota decision is made on.</summary>
    public ulong? ShareSize { get; init; }

    /// <summary>The peer's memo (Unpair only).</summary>
    public string? UnpairMemo { get; init; }

    /// <summary>The communication info accepting would replace the stored map
    /// with (UpdateChannelInfo only). <c>null</c> leaves it unchanged; an
    /// empty map clears it.</summary>
    public Dictionary<string, string>? UpdatedCommunicationInfo { get; init; }

    /// <summary>The endpoints accepting would move the peer to
    /// (UpdateChannelInfo only). <c>null</c> leaves them unchanged.</summary>
    public IReadOnlyList<TransportProtocol>? UpdatedTransports { get; init; }
}

/// <summary>
/// The label vocabulary for <see cref="ActionRequiredEvent.ActionKind"/>,
/// <see cref="AutoAcceptedEvent.ActionKind"/> and
/// <see cref="RequestFailedEvent.ActionKind"/>. Matches the Rust
/// <c>PendingActionKind</c> discriminants one-for-one.
/// </summary>
public static class PendingActionKind
{
    public const string Pairing = "Pairing";
    public const string PrePair = "PrePair";
    public const string StoreShare = "StoreShare";
    public const string VerifyShare = "VerifyShare";
    public const string Discovery = "Discovery";
    public const string GetShare = "GetShare";
    public const string Unpair = "Unpair";
    public const string UpdateChannelInfo = "UpdateChannelInfo";
    /// <summary>A body that could not be decoded or a request the channel
    /// cannot carry (<see cref="RequestFailedEvent.ActionKind"/> only).</summary>
    public const string Failed = "Failed";
}

public sealed record ShareStoredEvent : DeRecEvent
{
    public override string EventType => "ShareStored";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }
}

/// <summary>
/// The library refused an inbound share (helper side): nothing was stored, no
/// stored version was removed, and the owner was answered with
/// <see cref="Status"/> and <see cref="Memo"/>, which it observes as
/// <see cref="ShareRejectedEvent"/> with the same values.
/// </summary>
/// <remarks>
/// Raised instead of <see cref="ActionRequiredEvent"/> for a share that does
/// not decode (<c>FormatError</c>), does not verify against its commitment
/// (<c>VerificationFailed</c>), is outside the helper's size range
/// (<c>SizeLimitExceeded</c>), or differs from the share already stored at
/// its version (<c>VersionConflict</c>). A refusal from the application's own
/// share store does not raise it.
/// </remarks>
public sealed record ShareRefusedEvent : DeRecEvent
{
    public override string EventType => "ShareRefused";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }
    public required string Memo { get; init; }
}

public sealed record ShareConfirmedEvent : DeRecEvent
{
    public override string EventType => "ShareConfirmed";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }
}

/// <summary>
/// A helper rejected or failed to store our share. <see cref="Reason"/> is a
/// <see cref="ShareRejectReason"/> constant: <see cref="ShareRejectReason.Refused"/>
/// when the helper answered with a non-<c>Ok</c> status, in which case
/// <see cref="Status"/> and <see cref="Memo"/> are its answer, or
/// <see cref="ShareRejectReason.TimedOut"/> when it did not answer within
/// <c>Timeouts.SharingRound</c>, in which case <c>TickAsync</c> reports it
/// and <see cref="Status"/> and <see cref="Memo"/> carry no answer from it.
/// </summary>
public sealed record ShareRejectedEvent : DeRecEvent
{
    public override string EventType => "ShareRejected";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }
    public required string Reason { get; init; }
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }
    public required string Memo { get; init; }
}

/// <summary>
/// The label vocabulary for <see cref="ShareRejectedEvent.Reason"/>.
/// Matches the Rust <c>ShareRejectReason</c> discriminants one-for-one.
/// </summary>
public static class ShareRejectReason
{
    public const string Refused = "Refused";
    public const string TimedOut = "TimedOut";
}

/// <summary>
/// A publishing round finished — every targeted helper confirmed, rejected,
/// or timed out.
/// </summary>
/// <remarks>
/// <para>
/// <b>A mixed round waits for the replica leg.</b> The counts here describe
/// helpers only and are known the instant the helpers answer, but the event is
/// withheld until every replica member has also acknowledged, refused, or
/// timed out. One unreachable member therefore delays it by up to the
/// configured timeout, which is easy to mistake for a hang. Nothing is lost —
/// the round always terminates, and a silent member is reported in
/// <c>ReplicaSyncCompleteEvent.Behind</c> rather than failing it.
/// </para>
/// <para>
/// Drive per-helper progress from <c>ShareConfirmedEvent</c> instead: those
/// land as each helper answers, with no cross-population wait. A helpers-only
/// round is unaffected.
/// </para>
/// </remarks>
public sealed record SharingCompleteEvent : DeRecEvent
{
    public override string EventType => "SharingComplete";
    public required uint Version { get; init; }
    public required uint ConfirmedCount { get; init; }
    public required uint FailedCount { get; init; }
    public required bool ThresholdMet { get; init; }
}

/// <summary>
/// A helper's verification proof checked out (owner side).
/// </summary>
/// <remarks>
/// To judge whether <see cref="Version"/> is recoverable, sum
/// <see cref="Subshares"/> over the <c>ShareVerified</c> events for that
/// version and compare the sum with their <see cref="Threshold"/>. If either
/// value is <c>null</c> on any of those events, the result is unknown: a
/// <c>null</c> count is not <c>0</c> or <c>1</c>.
/// </remarks>
public sealed record ShareVerifiedEvent : DeRecEvent
{
    public override string EventType => "ShareVerified";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }
    /// <summary>
    /// How many subshares this helper holds for <see cref="Version"/>: the
    /// <see cref="Share.Subshares"/> of the owner's stored share for this
    /// channel and version, not the helper's current weight. <c>null</c> when
    /// that share was stored before the count was recorded.
    /// </summary>
    public uint? Subshares { get; init; }
    /// <summary>
    /// The threshold <see cref="Version"/> was split with: the
    /// <see cref="Share.Threshold"/> of the same owner share, not the current
    /// threshold. <c>null</c> when that share was stored before the threshold
    /// was recorded.
    /// </summary>
    public uint? Threshold { get; init; }
}

/// <summary>
/// A helper answered a verification challenge, but its proof does not match
/// the share this device stored. The challenge is spent; a new
/// <c>VerifyShares</c> round challenges the helper again.
/// </summary>
public sealed record ShareVerifyInvalidEvent : DeRecEvent
{
    public override string EventType => "ShareVerifyInvalid";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }
}

/// <summary>
/// A helper refused a verification challenge: its response carried a non-OK
/// <c>Status</c> instead of a proof. The challenge is spent; a new
/// <c>VerifyShares</c> round challenges the helper again.
/// </summary>
public sealed record ShareVerifyRejectedEvent : DeRecEvent
{
    public override string EventType => "ShareVerifyRejected";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }
    public required string Memo { get; init; }
}

/// <summary>
/// One version a helper reported. <c>ChannelId</c> is the channel its share
/// is stored on: after recovery, the roster channel a recovery channel
/// replaces (see <see cref="KeepRecoveryChannel"/>).
/// </summary>
public sealed record DiscoveredSecretVersion(uint Version, string Description, ulong ChannelId);

public sealed record DiscoveredSecret(ulong SecretId, IReadOnlyList<DiscoveredSecretVersion> Versions);

public sealed record SecretsDiscoveredEvent : DeRecEvent
{
    public override string EventType => "SecretsDiscovered";
    public required ulong ChannelId { get; init; }
    public required IReadOnlyList<DiscoveredSecret> Secrets { get; init; }
}

/// <summary>
/// A helper's share was collected for a recovery. Nothing is reconstructed
/// until every helper asked has answered or the recovery times out; the
/// recovery then decides exactly once, as <see cref="SecretRecoveredEvent"/>,
/// <see cref="RecoveryDisputedEvent"/>, <see cref="RecoveryConflictEvent"/> or
/// <see cref="RecoveryIncompleteEvent"/>.
/// </summary>
public sealed record RecoveryShareReceivedEvent : DeRecEvent
{
    public override string EventType => "RecoveryShareReceived";
    public required ulong ChannelId { get; init; }
    public required uint SharesReceived { get; init; }

    /// <summary>
    /// Size in bytes of the share this helper sent. No size limit applies to
    /// a recovery: a share carries the whole encrypted secret, which grows
    /// with the owner's secrets and with every helper's communication info.
    /// Show it to the owner when a share is larger than expected — for
    /// example before asking the owner to confirm the recovered secret and
    /// restore it — together with the helpers' communication info the
    /// recovered secret carries.
    /// </summary>
    public required ulong ShareSize { get; init; }
}

/// <summary>
/// A helper refused a recovery share request: its response carried a non-OK
/// <c>Status</c> (e.g. <c>UnknownShareVersion</c>) instead of a share. The
/// refusal is not collected and does not count towards
/// <c>SharesReceived</c>, but it is that helper's answer: it answers the
/// helper's <see cref="RecoverSecretStartedEvent"/>, and when it is the last
/// answer due the recovery decides on the shares it holds.
/// </summary>
public sealed record RecoveryShareRefusedEvent : DeRecEvent
{
    public override string EventType => "RecoveryShareRefused";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }
    public required string Memo { get; init; }
}

/// <summary>
/// A helper answered a recovery share request with a share that cannot be
/// part of the secret. <see cref="Reason"/> is one of the
/// <see cref="CorruptionReason"/> constants.
/// </summary>
/// <remarks>
/// The share is set aside: it does not count towards <c>SharesReceived</c>
/// and never blocks the recovery — the other helpers' shares still complete
/// it. <see cref="CorruptionReason.Malformed"/> and
/// <see cref="CorruptionReason.InvalidProof"/> are reported as the share
/// arrives, and count as that helper's answer;
/// <see cref="CorruptionReason.Forged"/> with the recovery's decision, once
/// per helper. An honest helper never sends a corrupted share, so the
/// application may treat this as a sign of a damaged or compromised helper —
/// for example by offering to unpair it. It also answers that helper's
/// <see cref="RecoverSecretStartedEvent"/>. A share that only disagrees with
/// the others is never reported here: it is a dispute, named in
/// <see cref="RecoveryDisputedEvent.DisputedBy"/> or
/// <see cref="RecoveryConflictEvent.DisputedBy"/>, not evidence against its
/// helper.
/// </remarks>
public sealed record RecoveryShareCorruptedEvent : DeRecEvent
{
    public override string EventType => "RecoveryShareCorrupted";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }
    public required string Reason { get; init; }
}

/// <summary>
/// The label vocabulary for <see cref="RecoveryShareCorruptedEvent.Reason"/>.
/// Matches the Rust <c>CorruptionReason</c> discriminants one-for-one.
/// </summary>
public static class CorruptionReason
{
    /// <summary>The response carries no decodable share for the requested secret and version.</summary>
    public const string Malformed = "Malformed";
    /// <summary>The share fails its own Merkle proof, e.g. a value altered after it was split.</summary>
    public const string InvalidProof = "InvalidProof";
    /// <summary>
    /// The share belongs to a group of shares that reconstructs under one
    /// key, but what it reconstructs is not a secret: it does not decode, or
    /// it does not fit the threshold it declares; or a single share
    /// reconstructs alone. An honest split never produces that, so every
    /// helper in the group is reported, with the recovery's decision.
    /// </summary>
    public const string Forged = "Forged";
}

/// <summary>
/// Recovery completed — one secret reconstructed and every collected share is
/// part of it; the reconstructed <see cref="Secret"/> is returned exactly
/// once. Mirrors
/// <see cref="ReplicaSecretReceivedEvent.Secret"/>: the nested
/// <see cref="Secret"/> carries the typed
/// <c>secrets: IReadOnlyList&lt;UserSecret&gt;</c> the owner originally
/// protected, plus the roster snapshot (<c>helpers</c>,
/// <c>replicas</c>, <c>ownerReplicaId</c>) captured at distribution
/// time. The library handles the two-stage <c>DeRecSecret</c> →
/// <c>Secret</c> protobuf decode internally.
/// </summary>
public sealed record SecretRecoveredEvent : DeRecEvent
{
    public override string EventType => "SecretRecovered";
    public required Secret Secret { get; init; }
}

/// <summary>
/// A helper as the recovering owner knows it, named in
/// <see cref="RecoveryConflictEvent"/> and <see cref="RecoveryDisputedEvent"/>
/// so the application can tell the owner who is on which side.
/// <see cref="ChannelId"/> is the channel the helper answered on;
/// <see cref="CommunicationInfo"/> is what the helper advertised about itself
/// when it paired, as stored on its channel — empty when the channel is no
/// longer stored.
/// </summary>
public sealed record RecoveryHelper(ulong ChannelId, Dictionary<string, string> CommunicationInfo);

/// <summary>
/// One secret a recovery reconstructed, reported in
/// <see cref="RecoveryConflictEvent"/>. <see cref="Secret"/> has the shape of
/// <see cref="SecretRecoveredEvent.Secret"/>, so a chosen candidate is passed
/// to <see cref="DeRecProtocol.RestoreAsync"/> the same way;
/// <see cref="SupportedBy"/> are the helpers whose shares reconstruct it, in
/// the order their shares were collected.
/// </summary>
public sealed record RecoveryCandidate(Secret Secret, IReadOnlyList<RecoveryHelper> SupportedBy);

/// <summary>
/// A recovery reconstructed two or more different secrets for
/// <see cref="Version"/>, so it cannot tell which is the owner's.
/// </summary>
/// <remarks>
/// Each candidate is a complete, self-consistent secret, rebuilt from the
/// shares of the helpers it names. Fewer than the threshold of colluding
/// helpers can forge one, so the library never picks: involve the owner —
/// for example by showing what each candidate holds and who backs it — and
/// pass the one the owner confirms to <see cref="DeRecProtocol.RestoreAsync"/>,
/// exactly as the <see cref="SecretRecoveredEvent.Secret"/> would be. The
/// helpers backing a rejected candidate are suspect.
/// <see cref="DisputedBy"/> names the helpers holding valid shares of yet
/// another split that does not reconstruct, so no helper's answer goes
/// unshown. The recovery is closed when this is emitted.
/// </remarks>
public sealed record RecoveryConflictEvent : DeRecEvent
{
    public override string EventType => "RecoveryConflict";
    public required uint Version { get; init; }
    public required IReadOnlyList<RecoveryCandidate> Candidates { get; init; }
    public required IReadOnlyList<RecoveryHelper> DisputedBy { get; init; }
}

/// <summary>
/// A recovery reconstructed one secret for <see cref="Version"/>, but other
/// helpers hold valid shares of a different split that does not reconstruct.
/// </summary>
/// <remarks>
/// <see cref="Secret"/> is complete and self-consistent, rebuilt from the
/// shares of <see cref="SupportedBy"/>. The shares of <see cref="DisputedBy"/>
/// each pass their own proof but belong to another split at the same
/// version, which an honest sharing never produces. Either side can be the
/// owner's: colluding helpers can forge a complete split, and the honest
/// helpers may be too few to reconstruct theirs. The library never picks:
/// involve the owner — for example by showing what <see cref="Secret"/>
/// holds and who stands on each side — and pass <see cref="Secret"/> to
/// <see cref="DeRecProtocol.RestoreAsync"/> only once the owner confirms it.
/// The recovery is closed when this is emitted.
/// </remarks>
public sealed record RecoveryDisputedEvent : DeRecEvent
{
    public override string EventType => "RecoveryDisputed";
    public required uint Version { get; init; }
    public required Secret Secret { get; init; }
    public required IReadOnlyList<RecoveryHelper> SupportedBy { get; init; }
    public required IReadOnlyList<RecoveryHelper> DisputedBy { get; init; }
}

/// <summary>
/// A recovery of <see cref="SecretId"/> at <see cref="Version"/> closed
/// without reconstructing a secret: every helper asked has answered, or the
/// rest timed out, and no collected shares reconstruct. <see cref="SecretId"/>
/// and <see cref="Version"/> name the recovery that closed, since recoveries
/// of several secrets can be open at once. <see cref="SharesReceived"/> is the number of
/// helpers whose shares were collected. Start the recovery again to retry,
/// for example once more helpers are reachable.
/// </summary>
public sealed record RecoveryIncompleteEvent : DeRecEvent
{
    public override string EventType => "RecoveryIncomplete";
    public required ulong SecretId { get; init; }
    public required uint Version { get; init; }
    public required uint SharesReceived { get; init; }
}

/// <summary>
/// The local channel state for <see cref="ChannelId"/> was dropped by an
/// unpair flow. Reported on both sides of the flow.
/// </summary>
public sealed record UnpairedEvent : DeRecEvent
{
    public override string EventType => "Unpaired";
    public required ulong ChannelId { get; init; }

    /// <summary>Whether both sides agreed to the unpair: the peer answered
    /// <c>Ok</c> on the initiator, or this device answered <c>Ok</c> on the
    /// responder. <c>false</c> when no acknowledgement was asked for, when it
    /// timed out, or when the peer refused the teardown of a recovery channel
    /// by <c>RestoreAsync</c>.</summary>
    public required bool Acknowledged { get; init; }
}

public sealed record UnpairRejectedEvent : DeRecEvent
{
    public override string EventType => "UnpairRejected";
    public required ulong ChannelId { get; init; }
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }
    public required string Memo { get; init; }
}

public sealed record PrePairRejectedEvent : DeRecEvent
{
    public override string EventType => "PrePairRejected";
    public required ulong ChannelId { get; init; }
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }
    public required string Memo { get; init; }
}

/// <summary>
/// The peer answered a message from this device with an
/// <c>ErrorResponseMessage</c>: it could not process it, typically because the
/// body could not be decoded (<c>FORMAT_ERROR</c>). It is never answered.
/// </summary>
public sealed record ErrorResponseReceivedEvent : DeRecEvent
{
    public override string EventType => "ErrorResponseReceived";
    public required ulong ChannelId { get; init; }
    /// <summary>The <c>StatusEnum</c> value from the peer's response.</summary>
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }
    /// <summary>Human-readable reason from the peer.</summary>
    public required string Memo { get; init; }
}

/// <summary>
/// This device refused an inbound <c>PairRequest</c> under a protocol rule
/// (<c>INCOMPATIBLE_PARAMETER_RANGE</c>, <c>REPLICA_ID_CONFLICT</c> or
/// <c>INCOMPATIBLE_PROTOCOL_VERSION</c>), whatever the
/// <see cref="AutoAcceptPolicy"/> or the <c>auto_respond_on_failure</c>
/// setting, and sent the requester a <c>PairResponse</c> carrying
/// <see cref="Status"/> and <see cref="Memo"/>. No channel was created. A
/// <c>PrePairRequest</c> from a peer whose protocol major version this device
/// does not accept is refused the same way, with a <c>PrePairResponse</c>. It
/// is returned by <c>ProcessAsync</c>, not thrown.
/// <see cref="Memo"/> is what the requester reads, written from its side; the
/// local reason is carried by <see cref="ErrorCode"/> and <see cref="Message"/>,
/// in the same shape as <see cref="RequestFailedEvent"/>.
/// </summary>
public sealed record PairingRefusedEvent : DeRecEvent
{
    public override string EventType => "PairingRefused";
    public required ulong ChannelId { get; init; }
    /// <summary>The <c>StatusEnum</c> value sent to the requester.</summary>
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }
    /// <summary>Human-readable reason sent to the requester.</summary>
    public required string Memo { get; init; }
    /// <summary>The refusal's stable code name, as
    /// <see cref="DeRecException.CodeName"/> reports it:
    /// <c>incompatible_parameter_range</c>, <c>replica_id_conflict</c> or
    /// <c>incompatible_protocol_version</c>.</summary>
    public required string ErrorCode { get; init; }
    /// <summary>Local description of the refusal. Never sent to the peer.</summary>
    public required string Message { get; init; }
}

/// <summary>
/// One helper of the recovered roster.
/// </summary>
/// <param name="Weight">
/// The number of Shamir subshares this helper received in the round that
/// wrote the roster. <see cref="DeRecProtocol.RestoreAsync"/> writes it into
/// the helper's <see cref="HelperChannel.Weight"/>, so the next publish gives
/// it the same count. A roster entry written before weights existed reads as
/// <c>1</c>.
/// </param>
/// <param name="KeyEpoch">
/// The epoch of <c>SharedKey</c> on the helper's channel.
/// <see cref="DeRecProtocol.RestoreAsync"/> rebuilds the channel's key at this
/// epoch. A roster entry written before epochs existed reads as <c>0</c>.
/// </param>
public sealed record HelperInfo(
    [property: JsonPropertyName("channel_id"), JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)] ulong ChannelId,
    [property: JsonPropertyName("transports"), JsonConverter(typeof(TransportEndpointListJsonConverter))] IReadOnlyList<TransportProtocol> Transports,
    [property: JsonPropertyName("shared_key")] byte[] SharedKey,
    [property: JsonPropertyName("communication_info"), OmitWhenEmpty] Dictionary<string, string>? CommunicationInfo,
    [property: JsonPropertyName("weight")] uint Weight = 1,
    [property: JsonPropertyName("key_epoch"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] uint KeyEpoch = 0);

/// <summary>
/// One member of the replica group. Exactly one member of a group has
/// <c>Role</c> <see cref="ReplicaRole.Source"/>, and that member is the one
/// the secret originated from.
/// </summary>
public sealed record ReplicaInfo(
    [property: JsonPropertyName("replica_id"), JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)] ulong ReplicaId,
    [property: JsonPropertyName("transports"), JsonConverter(typeof(TransportEndpointListJsonConverter))] IReadOnlyList<TransportProtocol> Transports,
    [property: JsonPropertyName("role")] ReplicaRole Role,
    [property: JsonPropertyName("communication_info"), OmitWhenEmpty] Dictionary<string, string>? CommunicationInfo);

public sealed record Secret(
    [property: JsonPropertyName("helpers")] IReadOnlyList<HelperInfo> Helpers,
    [property: JsonPropertyName("secrets")] IReadOnlyList<UserSecret> Secrets)
{
    /// <summary>
    /// The replica group: every member (including the writer), the one
    /// channel they share, and the 32-byte group key. <c>null</c> when this
    /// <c>secret_id</c> has no replica setup.
    /// <see cref="DeRecProtocol.RestoreAsync"/> never carries the group
    /// forward: it reports each member as a <see cref="PeerNotRestoredEvent"/>
    /// with <see cref="NotRestoredReason.ReplicaGroupDropped"/>.
    /// </summary>
    [JsonPropertyName("replicas")]
    public Replicas? Replicas { get; init; }

    /// <summary>
    /// The threshold the secret was split with. <c>null</c> when the roster
    /// records none. <see cref="DeRecProtocol.RestoreAsync"/> writes it into
    /// <see cref="UserSecrets.Threshold"/>, so the next publish splits at the
    /// same threshold; to change it, pass
    /// <see cref="ProtectSecretParams.Threshold"/> on <c>StartAsync</c>.
    /// </summary>
    [JsonPropertyName("threshold")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public uint? Threshold { get; init; }
}

public sealed record Replicas(
    [property: JsonPropertyName("channel_id"), JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)] ulong ChannelId,
    [property: JsonPropertyName("members")] IReadOnlyList<ReplicaInfo> Members,
    [property: JsonPropertyName("shared_key")] byte[] SharedKey,
    [property: JsonPropertyName("key_epoch"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] uint KeyEpoch = 0);

/// <summary>
/// A helper reached on two channels after recovery, both holding its share:
/// the old one named in the recovered roster, whose key every lost device
/// still holds, and the recovery channel it paired on, whose key only this
/// device holds. Naming the pair in <see cref="DeRecProtocol.RestoreAsync"/>
/// keeps the recovery channel for that helper instead of writing the old one
/// back. The old channel is then retired with a linked unpair
/// (<see cref="UnpairParams.LinkedChannelId"/>) once a round is stored on the
/// kept one.
/// </summary>
/// <remarks>
/// Discovery tells the application which old channel each recovery channel
/// replaces: every version a helper reports names the channel its share is
/// stored on (<see cref="DiscoveredSecretVersion.ChannelId"/>).
/// </remarks>
/// <param name="RosterChannelId">The helper's channel in the recovered roster.</param>
/// <param name="RecoveryChannelId">The recovery channel paired with the same helper, kept in its place.</param>
public sealed record KeepRecoveryChannel(
    [property: JsonPropertyName("roster_channel_id"), JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)] ulong RosterChannelId,
    [property: JsonPropertyName("recovery_channel_id"), JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)] ulong RecoveryChannelId);

public sealed record ChannelShare(
    [property: JsonPropertyName("channel_id"), JsonNumberHandling(JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.WriteAsString)] ulong ChannelId,
    [property: JsonPropertyName("committed_share")] byte[] CommittedShare);

public sealed record ReplicaSecretReceivedEvent : DeRecEvent
{
    public override string EventType => "ReplicaSecretReceived";
    public required ulong ChannelId { get; init; }
    /// <summary>
    /// The member this copy came from: the publisher on a push, the member
    /// that answered on a catch-up.
    /// </summary>
    public required ulong FromReplicaId { get; init; }
    /// <summary>
    /// The member that published <see cref="Version"/>, now stored with it.
    /// Equal to <see cref="FromReplicaId"/> on a push; on a catch-up it names
    /// the original publisher, or <c>null</c> when the serving
    /// member's snapshot records no author.
    /// </summary>
    public ulong? AuthorReplicaId { get; init; }
    public required ulong SecretId { get; init; }
    public required uint Version { get; init; }
    public required Secret Secret { get; init; }
    public required IReadOnlyList<ChannelShare> Shares { get; init; }
}

/// <summary>
/// A member was removed from the group and its roster row dropped. Fires on
/// the device that ran the removal, when it starts it, and on every other
/// remaining member when the roster without the member arrives. The departing
/// device instead emits <see cref="SelfRemovedFromGroupEvent"/>.
/// </summary>
/// <remarks>
/// The group key is unchanged, so a removed device whose storage was read can
/// still decrypt later publications; see <see cref="UnpairReplicaParams"/>.
/// </remarks>
public sealed record ReplicaRemovedEvent : DeRecEvent
{
    public override string EventType => "ReplicaRemoved";
    public required ulong ReplicaId { get; init; }
}

/// <summary>
/// The group's source role moved to another member because the previous
/// source is leaving. Fires on the device that chose the successor — which it
/// does by the order its channel store returns members in — and on the
/// successor itself when the roster promoting it arrives.
/// </summary>
public sealed record ReplicaSourceChangedEvent : DeRecEvent
{
    public override string EventType => "ReplicaSourceChanged";
    public required ulong ReplicaId { get; init; }
}

/// <summary>
/// This device left the group and dropped its whole <c>SecretId</c>
/// partition: group channel, helper channels, shares, secrets and the
/// user-secret snapshot. Fires when this device is told to leave, when it
/// removes itself after publishing the roster without it, or when a roster
/// excluding it arrives after it was told to leave by a device on an earlier
/// release. The teardown is automatic: this device is not asked first and gets
/// no earlier event. The secret survives on the remaining members and the
/// helpers.
/// </summary>
public sealed record SelfRemovedFromGroupEvent : DeRecEvent
{
    public override string EventType => "SelfRemovedFromGroup";
    public required uint Version { get; init; }
}

/// <summary>
/// A replica catch-up finished. <c>FetchedFrom</c> is null when this device
/// was already current, in which case no hydration event follows.
/// </summary>
public sealed record ReplicaDiscoveryCompleteEvent : DeRecEvent
{
    public override string EventType => "ReplicaDiscoveryComplete";
    public required uint LocalVersion { get; init; }
    public required uint GroupVersion { get; init; }
    public ulong? FetchedFrom { get; init; }
}

/// <summary>
/// The first sync for a <c>SecretId</c> this device had no snapshot for —
/// the secret now exists here. Distinguished from
/// <see cref="ReplicaSecretReceivedEvent"/>, which reports a later version of
/// a secret the device already held. Both are written to the stores by the
/// library before the event is surfaced.
/// </summary>
public sealed record ReplicaSecretInstalledEvent : DeRecEvent
{
    public override string EventType => "ReplicaSecretInstalled";
    public required ulong ChannelId { get; init; }
    /// <summary>
    /// The member this copy came from, as on
    /// <see cref="ReplicaSecretReceivedEvent.FromReplicaId"/>.
    /// </summary>
    public required ulong FromReplicaId { get; init; }
    /// <summary>
    /// The member that published <see cref="Version"/>, as on
    /// <see cref="ReplicaSecretReceivedEvent.AuthorReplicaId"/>.
    /// </summary>
    public ulong? AuthorReplicaId { get; init; }
    public required ulong SecretId { get; init; }
    public required uint Version { get; init; }
    public required Secret Secret { get; init; }
    public required IReadOnlyList<ChannelShare> Shares { get; init; }
}

/// <summary>
/// A member offered a different copy of the version this device holds.
/// <para>
/// Two members published the same version independently — each derives the
/// next version from what it held, so concurrent changes collide. Nothing was
/// written; this device keeps its own copy and refused the incoming one with
/// <c>VERSION_CONFLICT</c>, so the publisher sees
/// <see cref="ReplicaSyncRejectedEvent"/>.
/// </para>
/// <para>
/// The application resolves the conflict. The held copy is in the local
/// stores; the incoming one is <see cref="Secret"/>. Publishing the resolved
/// state with <c>FlowKind.ProtectSecret</c> writes the next version, which
/// supersedes both on every member and helper.
/// </para>
/// <para>
/// Until then, do not publish from this device: any further
/// <c>ProtectSecret</c> is a higher version that every other member applies
/// over its own copy, losing the change it never merged.
/// </para>
/// </summary>
public sealed record ReplicaVersionConflictEvent : DeRecEvent
{
    public override string EventType => "ReplicaVersionConflict";
    /// <summary>The channel the copy arrived on.</summary>
    public required ulong ChannelId { get; init; }
    /// <summary>The member this copy came from.</summary>
    public required ulong FromReplicaId { get; init; }
    /// <summary><c>secret_id</c> of the incoming copy.</summary>
    public required ulong SecretId { get; init; }
    /// <summary>The contested version.</summary>
    public required uint Version { get; init; }
    /// <summary>
    /// Who published the copy this device holds, or <c>null</c> when its
    /// snapshot records no author.
    /// </summary>
    public ulong? HeldAuthorReplicaId { get; init; }
    /// <summary>
    /// Who published the incoming copy, or <c>null</c> when
    /// the serving member's snapshot records no author.
    /// </summary>
    public ulong? IncomingAuthorReplicaId { get; init; }
    /// <summary>The incoming copy's full state: secrets, helpers and replicas.</summary>
    public required Secret Secret { get; init; }
}

/// <summary>
/// This device's library refused a group member's copy of the secret.
/// <c>FORMAT_ERROR</c>: the payload does not decode or is not
/// self-consistent. <c>VERIFICATION_FAILED</c>: a share map entry does not
/// verify against its commitment. Nothing was written. On a push the
/// publisher was answered with this <c>Status</c> and <c>Memo</c>, which it
/// observes as <see cref="ReplicaSyncRejectedEvent"/>; a copy served by a
/// catch-up is not answered.
/// </summary>
public sealed record ReplicaSecretRefusedEvent : DeRecEvent
{
    public override string EventType => "ReplicaSecretRefused";
    /// <summary>The channel the copy arrived on.</summary>
    public required ulong ChannelId { get; init; }
    /// <summary>The member the copy came from.</summary>
    public required ulong FromReplicaId { get; init; }
    /// <summary><c>secret_id</c> echoed from the inbound request.</summary>
    public required ulong SecretId { get; init; }
    /// <summary><c>version</c> echoed from the inbound request.</summary>
    public required uint Version { get; init; }
    /// <summary>The status sent to the publisher.</summary>
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }
    /// <summary>Human-readable reason sent to the publisher.</summary>
    public required string Memo { get; init; }
}

/// <summary>
/// A group member refused a secret sync. Keyed by <c>ReplicaId</c>, not
/// <c>ChannelId</c>: every member answers on the one group channel.
/// A <c>VERSION_CONFLICT</c> status means another member holds a different
/// copy of this version: do not publish from this device again until the
/// conflict is resolved. Run <c>FlowKind.ReplicaDiscovery</c> to receive the
/// group's copy as <see cref="ReplicaVersionConflictEvent"/>, merge, and
/// publish the result once with <c>FlowKind.ProtectSecret</c>.
/// </summary>
public sealed record ReplicaSyncRejectedEvent : DeRecEvent
{
    public override string EventType => "ReplicaSyncRejected";
    public required ulong ReplicaId { get; init; }
    public required ulong SecretId { get; init; }
    public required uint Version { get; init; }
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }
    public required string Memo { get; init; }
}

/// <summary>
/// A secret sync could not be delivered to a member, or the member did not
/// acknowledge it within <c>Timeouts.SharingRound</c> — distinct from
/// <see cref="ReplicaSyncRejectedEvent"/>, which is the member answering "no".
/// <see cref="Reason"/> is a <see cref="ReplicaSyncFailureReason"/> constant:
/// <see cref="ReplicaSyncFailureReason.TimedOut"/> when the member did not
/// acknowledge in time (reported by <c>TickAsync</c>), or
/// <see cref="ReplicaSyncFailureReason.DispatchFailed"/> when nothing could be
/// sent to it. <see cref="Error"/> is the failure, rendered for display.
/// </summary>
public sealed record ReplicaSyncFailedEvent : DeRecEvent
{
    public override string EventType => "ReplicaSyncFailed";
    public required ulong ReplicaId { get; init; }
    public required uint Version { get; init; }
    public required string Reason { get; init; }
    public required string Error { get; init; }
}

/// <summary>
/// The label vocabulary for <see cref="ReplicaSyncFailedEvent.Reason"/>.
/// Matches the Rust <c>ReplicaSyncFailureReason</c> discriminants one-for-one.
/// </summary>
public static class ReplicaSyncFailureReason
{
    public const string DispatchFailed = "DispatchFailed";
    public const string TimedOut = "TimedOut";
}

/// <summary>
/// The replica leg of a publishing round finished. Reported separately from
/// <see cref="SharingCompleteEvent"/>: replicas are best-effort, so a member
/// in <c>Behind</c> does not fail the round. <c>Behind</c> is the
/// application's retry list — the library keeps no durable per-member sync
/// state.
/// </summary>
public sealed record ReplicaSyncCompleteEvent : DeRecEvent
{
    public override string EventType => "ReplicaSyncComplete";
    public required uint Version { get; init; }
    public required IReadOnlyList<ulong> Synced { get; init; }
    public required IReadOnlyList<ulong> Behind { get; init; }
}

public sealed record ReplicaSecretAckedEvent : DeRecEvent
{
    public override string EventType => "ReplicaSecretAcked";
    public required ulong ChannelId { get; init; }
    public required ulong FromReplicaId { get; init; }
    public required ulong SecretId { get; init; }
    public required uint Version { get; init; }
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }
    public required string Memo { get; init; }
}

public sealed record ChannelInfoUpdatedEvent : DeRecEvent
{
    public override string EventType => "ChannelInfoUpdated";
    public required ulong ChannelId { get; init; }
}

public sealed record ChannelInfoUpdateRejectedEvent : DeRecEvent
{
    public override string EventType => "ChannelInfoUpdateRejected";
    public required ulong ChannelId { get; init; }
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }
    public required string Memo { get; init; }
}

public sealed record NoOpEvent : DeRecEvent
{
    public override string EventType => "NoOp";
}

/// <summary>
/// An inbound message was dropped untouched: no store was written and nothing
/// was sent back. <see cref="Reason"/> is one of the <see cref="IgnoreReason"/>
/// constants.
/// </summary>
/// <remarks>
/// <see cref="IgnoreReason.PendingVerification"/> means the peer sent it before
/// this device confirmed the channel's fingerprint — typically a replica source
/// pushing its first copy while this destination still shows the code.
/// Confirming does not replay it: after <c>VerifyFingerprintAsync</c> succeeds,
/// a replica destination starts <see cref="FlowKind.ReplicaDiscovery"/> to pull
/// the copy itself. <see cref="TraceId"/> matches the peer's <c>*Started</c>
/// event for the same round (<c>0</c> when the sender set none).
/// </remarks>
public sealed record MessageIgnoredEvent : DeRecEvent
{
    public override string EventType => "MessageIgnored";
    public required ulong ChannelId { get; init; }
    public required string Reason { get; init; }
    public required ulong TraceId { get; init; }
}

/// <summary>
/// The label vocabulary for <see cref="MessageIgnoredEvent.Reason"/>. Matches
/// the Rust <c>IgnoreReason</c> discriminants one-for-one.
/// </summary>
public static class IgnoreReason
{
    public const string PendingVerification = "PendingVerification";
    public const string Expired = "Expired";
    public const string TimestampMismatch = "TimestampMismatch";
    public const string StaleResponse = "StaleResponse";

    /// <summary>
    /// A <c>StoreShareRequest</c> for a version older than the newest one this
    /// helper stores on the channel, and not stored itself. It is not stored
    /// and not answered.
    /// </summary>
    public const string Superseded = "Superseded";

    /// <summary>
    /// The envelope names a protocol version older than the minimum this
    /// device accepts (<see cref="DeRecProtocolBuilder.WithMinProtocolVersion"/>).
    /// Checked before anything else, so nothing is decrypted, stored or
    /// answered.
    /// </summary>
    public const string ProtocolVersionTooOld = "ProtocolVersionTooOld";

    /// <summary>
    /// The envelope's protocol version and the copy inside the encrypted
    /// payload differ: the envelope was altered, or built by a non-conforming
    /// peer. A payload from a release that writes no version reads as 0.0,
    /// the version such a release puts on its envelope. Checked after
    /// decryption and before dispatch, like <see cref="TimestampMismatch"/>.
    /// </summary>
    public const string ProtocolVersionMismatch = "ProtocolVersionMismatch";

    public const string KeyUnavailable = "KeyUnavailable";
}

/// <summary>
/// Returned by <c>RestoreAsync</c>: a roster entry got no channel, so this
/// device cannot reach that peer. Every other entry and the user-secret
/// snapshot were restored; <see cref="Reason"/> is one of the
/// <see cref="NotRestoredReason"/> constants.
/// </summary>
/// <remarks>
/// For a helper, <see cref="ChannelId"/> is its channel and
/// <see cref="ReplicaId"/> is null. For a replica group member,
/// <see cref="ChannelId"/> is the group's channel and <see cref="ReplicaId"/>
/// names the member. The peer itself is untouched — a helper still holds its
/// share — and pairing with it again makes it reachable.
/// </remarks>
public sealed record PeerNotRestoredEvent : DeRecEvent
{
    public override string EventType => "PeerNotRestored";
    public required ulong ChannelId { get; init; }
    public ulong? ReplicaId { get; init; }
    public required string Reason { get; init; }
}

/// <summary>
/// The stored protocol version of a peer was raised: a message from it showed
/// a newer version than the one on record. Versions are only ever raised.
/// </summary>
/// <remarks>
/// For a helper, <see cref="ChannelId"/> is its channel and
/// <see cref="ReplicaId"/> is null. For a replica group member,
/// <see cref="ChannelId"/> is the group's channel and <see cref="ReplicaId"/>
/// names the member.
/// </remarks>
public sealed record PeerVersionChangedEvent : DeRecEvent
{
    public override string EventType => "PeerVersionChanged";
    public required ulong ChannelId { get; init; }
    public ulong? ReplicaId { get; init; }
    /// <summary>The version on record before, <c>"major.minor"</c>.</summary>
    public required string From { get; init; }
    /// <summary>The version on record now, <c>"major.minor"</c>.</summary>
    public required string To { get; init; }
}

/// <summary>
/// The label vocabulary for <see cref="PeerNotRestoredEvent.Reason"/>.
/// Matches the Rust <c>NotRestoredReason</c> discriminants one-for-one.
/// </summary>
public static class NotRestoredReason
{
    /// <summary>The recovered roster names no endpoint for the peer.</summary>
    public const string NoTransports = "NoTransports";
    /// <summary>
    /// The entry is a member of the recovered replica group, and restore
    /// never carries a group forward. Restoring means the owner lost its
    /// devices; any it still has join this one again by pairing, and the
    /// rest are cut off from the helpers when the old helper channels are
    /// retired. The member's name and role are in the recovered
    /// <see cref="Secret"/>'s replicas, from the communication info it
    /// advertised when it paired.
    /// </summary>
    public const string ReplicaGroupDropped = "ReplicaGroupDropped";
}

/// <summary>
/// Fired by <see cref="DeRecProtocol.StartAsync"/> when a pairing
/// handshake was dispatched successfully. <see cref="Kind"/> is the
/// local party's role in the flow (same value that will land on the
/// subsequent <see cref="PairingCompletedEvent.Kind"/>).
/// </summary>
public sealed record PairingStartedEvent : DeRecEvent
{
    public override string EventType => "PairingStarted";
    public required ulong ChannelId { get; init; }
    public required Pairing.SenderKind Kind { get; init; }

    /// <summary>The token identifying the round this request belongs to.
    /// One is drawn per <c>Start</c> call, so a fan-out shares it across all
    /// of its targets, and the peer echoes it on the response.</summary>
    public required ulong TraceId { get; init; }
}

public sealed record DiscoveryStartedEvent : DeRecEvent
{
    public override string EventType => "DiscoveryStarted";
    public required ulong ChannelId { get; init; }

    /// <summary>The token identifying the round this request belongs to.
    /// One is drawn per <c>Start</c> call, so a fan-out shares it across all
    /// of its targets, and the peer echoes it on the response.</summary>
    public required ulong TraceId { get; init; }
}

public sealed record DiscoveryFailedEvent : DeRecEvent
{
    public override string EventType => "DiscoveryFailed";
    public required ulong ChannelId { get; init; }
    public required string Error { get; init; }
}

public sealed record ProtectSecretStartedEvent : DeRecEvent
{
    public override string EventType => "ProtectSecretStarted";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }

    /// <summary>The token identifying the round this request belongs to.
    /// One is drawn per <c>Start</c> call, so a fan-out shares it across all
    /// of its targets, and the peer echoes it on the response.</summary>
    public required ulong TraceId { get; init; }

    /// <summary>Number of subshares sent to this channel, which is also the
    /// weight now stored for it: its <see cref="ProtectSecretParams.Weights"/>
    /// entry, 1 when the map does not name it, or the stored weight on a
    /// publish the library starts on its own.</summary>
    public required uint Weight { get; init; }
}

public sealed record ProtectSecretFailedEvent : DeRecEvent
{
    public override string EventType => "ProtectSecretFailed";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }
    public required string Error { get; init; }

    /// <summary>Number of subshares that were to be sent to this
    /// channel; see <see cref="ProtectSecretStartedEvent.Weight"/>.</summary>
    public required uint Weight { get; init; }
}

public sealed record VerifySharesStartedEvent : DeRecEvent
{
    public override string EventType => "VerifySharesStarted";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }

    /// <summary>The token identifying the round this request belongs to.
    /// One is drawn per <c>Start</c> call, so a fan-out shares it across all
    /// of its targets, and the peer echoes it on the response.</summary>
    public required ulong TraceId { get; init; }
}

public sealed record VerifySharesFailedEvent : DeRecEvent
{
    public override string EventType => "VerifySharesFailed";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }
    public required string Reason { get; init; }
    public required string Error { get; init; }
}

/// <summary>
/// The label vocabulary for <see cref="VerifySharesFailedEvent.Reason"/>.
/// Matches the Rust <c>VerifyFailureReason</c> discriminants one-for-one.
/// </summary>
public static class VerifyFailureReason
{
    public const string NoSharedKey = "NoSharedKey";
    public const string NoProof = "NoProof";
    public const string DispatchFailed = "DispatchFailed";
}

public sealed record RecoverSecretStartedEvent : DeRecEvent
{
    public override string EventType => "RecoverSecretStarted";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }

    /// <summary>The token identifying the round this request belongs to.
    /// One is drawn per <c>Start</c> call, so a fan-out shares it across all
    /// of its targets, and the peer echoes it on the response.</summary>
    public required ulong TraceId { get; init; }
}

/// <summary>
/// A recovery share request could not be dispatched to
/// <see cref="ChannelId"/>, or the helper did not answer it within
/// <see cref="Timeouts.GetShareResponse"/>. <see cref="Reason"/> is a
/// <see cref="RecoverFailureReason"/> constant:
/// <see cref="RecoverFailureReason.TimedOut"/> for a helper that did not
/// answer in time, reported by <c>TickAsync</c>; otherwise the request was
/// never sent. <see cref="Error"/> is the failure, rendered for display.
/// </summary>
public sealed record RecoverSecretFailedEvent : DeRecEvent
{
    public override string EventType => "RecoverSecretFailed";
    public required ulong ChannelId { get; init; }
    public required uint Version { get; init; }
    public required string Reason { get; init; }
    public required string Error { get; init; }
}

/// <summary>
/// The label vocabulary for <see cref="RecoverSecretFailedEvent.Reason"/>.
/// Matches the Rust <c>RecoverFailureReason</c> discriminants one-for-one.
/// </summary>
public static class RecoverFailureReason
{
    public const string NoSharedKey = "NoSharedKey";
    public const string DispatchFailed = "DispatchFailed";
    public const string TimedOut = "TimedOut";
}

public sealed record UnpairFailedEvent : DeRecEvent
{
    public override string EventType => "UnpairFailed";
    public required ulong ChannelId { get; init; }
    public required string Error { get; init; }
}

public sealed record UnpairStartedEvent : DeRecEvent
{
    public override string EventType => "UnpairStarted";
    public required ulong ChannelId { get; init; }

    /// <summary>The token identifying the round this request belongs to.
    /// One is drawn per <c>Start</c> call, so a fan-out shares it across all
    /// of its targets, and the peer echoes it on the response.</summary>
    public required ulong TraceId { get; init; }
}

public sealed record UpdateChannelInfoStartedEvent : DeRecEvent
{
    public override string EventType => "UpdateChannelInfoStarted";
    public required ulong ChannelId { get; init; }

    /// <summary>The token identifying the round this request belongs to.
    /// One is drawn per <c>Start</c> call, so a fan-out shares it across all
    /// of its targets, and the peer echoes it on the response.</summary>
    public required ulong TraceId { get; init; }
}

public sealed record UpdateChannelInfoFailedEvent : DeRecEvent
{
    public override string EventType => "UpdateChannelInfoFailed";
    public required ulong ChannelId { get; init; }
    public required string Error { get; init; }
}

/// <summary>
/// Emitted by <see cref="DeRecProtocol.ProcessAsync"/> in place of
/// <see cref="ActionRequiredEvent"/> when the configured
/// <see cref="AutoAcceptPolicy"/> opts in to the inbound action's flow.
/// The same event vec also carries the flow's completion events
/// (<see cref="ShareStoredEvent"/>, <see cref="PairingCompletedEvent"/>,
/// etc.); use this event purely for observability/audit logging.
/// </summary>
public sealed record AutoAcceptedEvent : DeRecEvent
{
    public override string EventType => "AutoAccepted";
    public required ulong ChannelId { get; init; }
    /// <summary>
    /// Same label vocabulary as
    /// <see cref="ActionRequiredEvent"/>'s underlying action kind
    /// (<c>"Pairing"</c>, <c>"StoreShare"</c>, …).
    /// </summary>
    public required string ActionKind { get; init; }
}

/// <summary>
/// A request that arrived on an authenticated channel failed while it was
/// being handled. Every such request is owed exactly one response.
/// </summary>
/// <remarks>
/// When the library sent it, <see cref="Responded"/> is <c>true</c> and
/// <see cref="Action"/> is <c>null</c>. Otherwise <see cref="Responded"/> is
/// <c>false</c> and <see cref="Action"/> holds the same opaque token
/// <see cref="ActionRequiredEvent.Action"/> carries: pass it to
/// <c>RejectAsync</c> to send the response (<c>AcceptAsync</c> refuses it).
/// <see cref="Action"/> is also <c>null</c> when <c>RejectAsync</c> could never
/// answer it: a request on a replica group channel that names no member,
/// which has no reply target, or, with <c>auto_respond_on_failure</c> off, a
/// replica copy that hands this device the group key and fails before that
/// key is stored. Resolve each token once: the library is stateless, so
/// rejecting the same token twice sends two responses. Reported instead of an
/// exception from <c>ProcessAsync</c> or <c>AcceptAsync</c>, so the call's
/// other events are kept.
/// </remarks>
public sealed record RequestFailedEvent : DeRecEvent
{
    public override string EventType => "RequestFailed";

    /// <summary>The channel the request arrived on.</summary>
    public required ulong ChannelId { get; init; }

    /// <summary>The type of the request that failed; one of the
    /// <see cref="PendingActionKind"/> constants,
    /// <see cref="PendingActionKind.Failed"/> for a body that could not be
    /// decoded or a request the channel cannot carry.</summary>
    public required string ActionKind { get; init; }

    /// <summary><c>true</c> when the response was handed to the transport.</summary>
    public required bool Responded { get; init; }

    /// <summary>The <c>StatusEnum</c> value that was sent, or would have been.</summary>
    public required Org.Derecalliance.Derec.Protobuf.StatusEnum Status { get; init; }

    /// <summary>The memo sent with <see cref="Status"/>, or that would have
    /// been: wire-safe, never the local error text. Passing
    /// <see cref="Action"/>, <see cref="Status"/> and <see cref="Memo"/> to
    /// <c>RejectAsync</c> sends the response <c>auto_respond_on_failure</c>
    /// would have sent.</summary>
    public required string Memo { get; init; }

    /// <summary>The error's stable code name, as
    /// <see cref="DeRecException.CodeName"/> reports it.</summary>
    public required string ErrorCode { get; init; }

    /// <summary>Local description of the failure. Never sent to the peer.</summary>
    public required string Message { get; init; }

    /// <summary>Opaque PendingAction bytes that answer the request, present
    /// only when <see cref="Responded"/> is <c>false</c> and the request can
    /// still be answered. Round-trip verbatim to <c>RejectAsync</c>.</summary>
    public byte[]? Action { get; init; }
}

/// <summary>
/// Placeholder for any DeRecEvent variant not yet fully marshaled
/// across the FFI. <see cref="Variant"/> carries the Rust discriminant
/// name so the app can still log "unknown event" cleanly.
/// </summary>
public sealed record UnmappedEvent : DeRecEvent
{
    public override string EventType => "Unmapped";

    public required string Variant { get; init; }
}

/// <summary>
/// <see cref="System.Text.Json"/> converter that dispatches on the
/// <c>"type"</c> JSON field to the right <see cref="DeRecEvent"/>
/// subclass.
/// </summary>
public sealed class DeRecEventConverter : JsonConverter<DeRecEvent>
{
    public override DeRecEvent Read(ref System.Text.Json.Utf8JsonReader reader, Type typeToConvert, System.Text.Json.JsonSerializerOptions options)
    {
        using var doc = System.Text.Json.JsonDocument.ParseValue(ref reader);
        var root = doc.RootElement;
        string type = root.GetProperty("type").GetString()
            ?? throw new System.Text.Json.JsonException("DeRecEvent missing \"type\" field");
        return type switch
        {
            "PairingCompleted" => ParsePairingCompleted(root),
            "ReplicaPaired" => ParseReplicaPaired(root),
            "ActionRequired" => ParseActionRequired(root),
            "ShareStored" => new ShareStoredEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
            },
            "ShareRefused" => new ShareRefusedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString() ?? string.Empty,
            },
            "ShareConfirmed" => new ShareConfirmedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
            },
            "ShareRejected" => new ShareRejectedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Reason = root.GetProperty("reason").GetString() ?? string.Empty,
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString() ?? string.Empty,
            },
            "SharingComplete" => new SharingCompleteEvent
            {
                Version = root.GetProperty("version").GetUInt32(),
                ConfirmedCount = root.GetProperty("confirmed_count").GetUInt32(),
                FailedCount = root.GetProperty("failed_count").GetUInt32(),
                ThresholdMet = root.GetProperty("threshold_met").GetBoolean(),
            },
            "ShareVerified" => new ShareVerifiedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Subshares = root.TryGetProperty("subshares", out var ss)
                    && ss.ValueKind != JsonValueKind.Null
                    ? ss.GetUInt32()
                    : null,
                Threshold = root.TryGetProperty("threshold", out var st)
                    && st.ValueKind != JsonValueKind.Null
                    ? st.GetUInt32()
                    : null,
            },
            "ShareVerifyInvalid" => new ShareVerifyInvalidEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
            },
            "ShareVerifyRejected" => new ShareVerifyRejectedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString() ?? string.Empty,
            },
            "SecretsDiscovered" => ParseSecretsDiscovered(root),
            "RecoveryShareReceived" => new RecoveryShareReceivedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                SharesReceived = root.GetProperty("shares_received").GetUInt32(),
                ShareSize = root.GetProperty("share_size").GetUInt64(),
            },
            "RecoveryShareRefused" => new RecoveryShareRefusedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString() ?? string.Empty,
            },
            "RecoveryShareCorrupted" => new RecoveryShareCorruptedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Reason = root.GetProperty("reason").GetString() ?? string.Empty,
            },
            "SecretRecovered" => new SecretRecoveredEvent
            {
                Secret = ParseSecretObject(root.GetProperty("secret")),
            },
            "RecoveryConflict" => new RecoveryConflictEvent
            {
                Version = root.GetProperty("version").GetUInt32(),
                Candidates = root.GetProperty("candidates").EnumerateArray()
                    .Select(c => new RecoveryCandidate(
                        ParseSecretObject(c.GetProperty("secret")),
                        ReadRecoveryHelpers(c.GetProperty("supported_by"))))
                    .ToList(),
                DisputedBy = ReadRecoveryHelpers(root.GetProperty("disputed_by")),
            },
            "RecoveryDisputed" => new RecoveryDisputedEvent
            {
                Version = root.GetProperty("version").GetUInt32(),
                Secret = ParseSecretObject(root.GetProperty("secret")),
                SupportedBy = ReadRecoveryHelpers(root.GetProperty("supported_by")),
                DisputedBy = ReadRecoveryHelpers(root.GetProperty("disputed_by")),
            },
            "RecoveryIncomplete" => new RecoveryIncompleteEvent
            {
                SecretId = ReadId(root.GetProperty("secret_id")),
                Version = root.GetProperty("version").GetUInt32(),
                SharesReceived = root.GetProperty("shares_received").GetUInt32(),
            },
            "Unpaired" => new UnpairedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Acknowledged = root.GetProperty("acknowledged").GetBoolean(),
            },
            "UnpairRejected" => new UnpairRejectedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString() ?? string.Empty,
            },
            "PrePairRejected" => new PrePairRejectedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString() ?? string.Empty,
            },
            "ErrorResponseReceived" => new ErrorResponseReceivedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString() ?? string.Empty,
            },
            "PairingRefused" => new PairingRefusedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString() ?? string.Empty,
                ErrorCode = root.GetProperty("error_code").GetString() ?? string.Empty,
                Message = root.GetProperty("message").GetString() ?? string.Empty,
            },
            "ReplicaSecretReceived" => ParseReplicaSecretReceived(root),
            "ReplicaSecretInstalled" => ParseReplicaSecretInstalled(root),
            "ReplicaVersionConflict" => new ReplicaVersionConflictEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                FromReplicaId = ReadId(root.GetProperty("from_replica_id")),
                SecretId = ReadId(root.GetProperty("secret_id")),
                Version = root.GetProperty("version").GetUInt32(),
                HeldAuthorReplicaId = ReadOptionalId(root.GetProperty("held_author_replica_id")),
                IncomingAuthorReplicaId = ReadOptionalId(root.GetProperty("incoming_author_replica_id")),
                Secret = ParseSecretObject(root.GetProperty("secret")),
            },
            "ReplicaSecretRefused" => new ReplicaSecretRefusedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                FromReplicaId = ReadId(root.GetProperty("from_replica_id")),
                SecretId = ReadId(root.GetProperty("secret_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString() ?? string.Empty,
            },
            "ReplicaSyncRejected" => new ReplicaSyncRejectedEvent
            {
                ReplicaId = ReadId(root.GetProperty("replica_id")),
                SecretId = ReadId(root.GetProperty("secret_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString()!,
            },
            "ReplicaSyncFailed" => new ReplicaSyncFailedEvent
            {
                ReplicaId = ReadId(root.GetProperty("replica_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Reason = root.GetProperty("reason").GetString() ?? string.Empty,
                Error = root.GetProperty("error").GetString() ?? string.Empty,
            },
            "ReplicaRemoved" => new ReplicaRemovedEvent
            {
                ReplicaId = ReadId(root.GetProperty("replica_id")),
            },
            "ReplicaSourceChanged" => new ReplicaSourceChangedEvent
            {
                ReplicaId = ReadId(root.GetProperty("replica_id")),
            },
            "SelfRemovedFromGroup" => new SelfRemovedFromGroupEvent
            {
                Version = root.GetProperty("version").GetUInt32(),
            },
            "ReplicaDiscoveryComplete" => new ReplicaDiscoveryCompleteEvent
            {
                LocalVersion = root.GetProperty("local_version").GetUInt32(),
                GroupVersion = root.GetProperty("group_version").GetUInt32(),
                FetchedFrom = root.TryGetProperty("fetched_from", out var ff)
                    ? ReadId(ff)
                    : null,
            },
            "ReplicaSyncComplete" => new ReplicaSyncCompleteEvent
            {
                Version = root.GetProperty("version").GetUInt32(),
                Synced = ReadIdList(root.GetProperty("synced")),
                Behind = ReadIdList(root.GetProperty("behind")),
            },
            "ReplicaSecretAcked" => new ReplicaSecretAckedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                FromReplicaId = ReadId(root.GetProperty("from_replica_id")),
                SecretId = ReadId(root.GetProperty("secret_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString() ?? string.Empty,
            },
            "ChannelInfoUpdated" => new ChannelInfoUpdatedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
            },
            "ChannelInfoUpdateRejected" => new ChannelInfoUpdateRejectedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString() ?? string.Empty,
            },
            "AutoAccepted" => new AutoAcceptedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                ActionKind = root.GetProperty("action_kind").GetString() ?? string.Empty,
            },
            "RequestFailed" => new RequestFailedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                ActionKind = root.GetProperty("action_kind").GetString() ?? string.Empty,
                Responded = root.GetProperty("responded").GetBoolean(),
                Status = (Org.Derecalliance.Derec.Protobuf.StatusEnum)root.GetProperty("status").GetInt32(),
                Memo = root.GetProperty("memo").GetString() ?? string.Empty,
                ErrorCode = root.GetProperty("error_code").GetString() ?? string.Empty,
                Message = root.GetProperty("message").GetString() ?? string.Empty,
                Action = root.TryGetProperty("action", out var rfa) ? ReadByteArray(rfa) : null,
            },
            "NoOp" => new NoOpEvent(),
            "MessageIgnored" => new MessageIgnoredEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Reason = root.GetProperty("reason").GetString() ?? string.Empty,
                TraceId = ReadId(root.GetProperty("trace_id")),
            },
            "PeerNotRestored" => new PeerNotRestoredEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                ReplicaId = root.TryGetProperty("replica_id", out var rid)
                    ? ReadId(rid)
                    : null,
                Reason = root.GetProperty("reason").GetString() ?? string.Empty,
            },
            "PeerVersionChanged" => new PeerVersionChangedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                ReplicaId = root.TryGetProperty("replica_id", out var vrid)
                    ? ReadId(vrid)
                    : null,
                From = root.GetProperty("from").GetString() ?? string.Empty,
                To = root.GetProperty("to").GetString() ?? string.Empty,
            },
            "PairingStarted" => new PairingStartedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Kind = (Pairing.SenderKind)root.GetProperty("kind").GetInt32(),
                TraceId = ReadId(root.GetProperty("trace_id")),
            },
            "DiscoveryStarted" => new DiscoveryStartedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                TraceId = ReadId(root.GetProperty("trace_id")),
            },
            "DiscoveryFailed" => new DiscoveryFailedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Error = root.GetProperty("error").GetString() ?? string.Empty,
            },
            "ProtectSecretStarted" => new ProtectSecretStartedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
                TraceId = ReadId(root.GetProperty("trace_id")),
                Weight = root.GetProperty("weight").GetUInt32(),
            },
            "ProtectSecretFailed" => new ProtectSecretFailedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Error = root.GetProperty("error").GetString() ?? string.Empty,
                Weight = root.GetProperty("weight").GetUInt32(),
            },
            "VerifySharesStarted" => new VerifySharesStartedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
                TraceId = ReadId(root.GetProperty("trace_id")),
            },
            "VerifySharesFailed" => new VerifySharesFailedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Reason = root.GetProperty("reason").GetString() ?? string.Empty,
                Error = root.GetProperty("error").GetString() ?? string.Empty,
            },
            "RecoverSecretStarted" => new RecoverSecretStartedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
                TraceId = ReadId(root.GetProperty("trace_id")),
            },
            "RecoverSecretFailed" => new RecoverSecretFailedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Version = root.GetProperty("version").GetUInt32(),
                Reason = root.GetProperty("reason").GetString() ?? string.Empty,
                Error = root.GetProperty("error").GetString() ?? string.Empty,
            },
            "UnpairFailed" => new UnpairFailedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Error = root.GetProperty("error").GetString() ?? string.Empty,
            },
            "UnpairStarted" => new UnpairStartedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                TraceId = ReadId(root.GetProperty("trace_id")),
            },
            "UpdateChannelInfoStarted" => new UpdateChannelInfoStartedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                TraceId = ReadId(root.GetProperty("trace_id")),
            },
            "UpdateChannelInfoFailed" => new UpdateChannelInfoFailedEvent
            {
                ChannelId = ReadId(root.GetProperty("channel_id")),
                Error = root.GetProperty("error").GetString() ?? string.Empty,
            },
            "Unmapped" => new UnmappedEvent
            {
                Variant = root.GetProperty("variant").GetString() ?? "unknown",
            },
            _ => new UnmappedEvent { Variant = type },
        };
    }

    private static byte[] ReadByteArray(System.Text.Json.JsonElement el)
    {
        var bytes = new List<byte>(el.GetArrayLength());
        foreach (var b in el.EnumerateArray()) bytes.Add(b.GetByte());
        return bytes.ToArray();
    }

    private static ulong ReadId(System.Text.Json.JsonElement el) =>
        ulong.TryParse(el.GetString(), System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out ulong id)
            ? id
            : throw new System.Text.Json.JsonException($"expected a decimal u64 id, got {el.GetRawText()}");

    private static ulong? ReadOptionalId(System.Text.Json.JsonElement el) =>
        el.ValueKind == System.Text.Json.JsonValueKind.Null ? null : ReadId(el);

    private static List<ulong> ReadIdList(System.Text.Json.JsonElement el)
    {
        var out_ = new List<ulong>(el.GetArrayLength());
        foreach (var item in el.EnumerateArray()) out_.Add(ReadId(item));
        return out_;
    }

    private static List<RecoveryHelper> ReadRecoveryHelpers(System.Text.Json.JsonElement el)
    {
        var out_ = new List<RecoveryHelper>(el.GetArrayLength());
        foreach (var h in el.EnumerateArray())
            out_.Add(new RecoveryHelper(
                ReadId(h.GetProperty("channel_id")),
                h.TryGetProperty("communication_info", out var ci) ? ReadStringMap(ci) : new()));
        return out_;
    }

    private static IReadOnlyList<TransportProtocol> ReadEndpoints(System.Text.Json.JsonElement member)
    {
        var endpoints = new List<TransportProtocol>();
        foreach (var t in member.GetProperty("transports").EnumerateArray())
            endpoints.Add(TransportProtocol.FromWireEndpoint(t));
        return endpoints;
    }

    private static Dictionary<string, string> ReadStringMap(System.Text.Json.JsonElement el)
    {
        var dict = new Dictionary<string, string>();
        if (el.ValueKind == System.Text.Json.JsonValueKind.Object)
        {
            foreach (var prop in el.EnumerateObject())
                dict[prop.Name] = prop.Value.GetString() ?? string.Empty;
        }
        return dict;
    }

    private static SecretsDiscoveredEvent ParseSecretsDiscovered(System.Text.Json.JsonElement root)
    {
        var secrets = new List<DiscoveredSecret>();
        if (root.TryGetProperty("secrets", out var secretsArr) &&
            secretsArr.ValueKind == System.Text.Json.JsonValueKind.Array)
        {
            foreach (var s in secretsArr.EnumerateArray())
            {
                var versions = new List<DiscoveredSecretVersion>();
                if (s.TryGetProperty("versions", out var vArr))
                {
                    foreach (var v in vArr.EnumerateArray())
                    {
                        versions.Add(new DiscoveredSecretVersion(
                            v.GetProperty("version").GetUInt32(),
                            v.GetProperty("description").GetString() ?? string.Empty,
                            ReadId(v.GetProperty("channel_id"))));
                    }
                }
                secrets.Add(new DiscoveredSecret(
                    ReadId(s.GetProperty("secret_id")),
                    versions));
            }
        }
        return new SecretsDiscoveredEvent
        {
            ChannelId = ReadId(root.GetProperty("channel_id")),
            Secrets = secrets,
        };
    }

    /// <summary>
    /// Parse the nested <c>secret</c> JSON object common to
    /// <see cref="ReplicaSecretReceivedEvent"/>,
    /// <see cref="ReplicaSecretInstalledEvent"/>,
    /// <see cref="ReplicaVersionConflictEvent"/> and
    /// <see cref="SecretRecoveredEvent"/>. All expose the
    /// identical wire shape — the typed
    /// <see cref="DeRec.Library.Orchestrator.Secret"/> the owner
    /// originally protected.
    /// </summary>
    private static Secret ParseSecretObject(System.Text.Json.JsonElement secretEl)
    {
        var helpers = new List<HelperInfo>();
        foreach (var h in secretEl.GetProperty("helpers").EnumerateArray())
        {
            helpers.Add(new HelperInfo(
                ReadId(h.GetProperty("channel_id")),
                ReadEndpoints(h),
                ReadByteArray(h.GetProperty("shared_key")),
                h.TryGetProperty("communication_info", out var hci) ? ReadStringMap(hci) : new(),
                h.GetProperty("weight").GetUInt32(),
                h.TryGetProperty("key_epoch", out var hke) ? hke.GetUInt32() : 0));
        }
        var secrets = new List<UserSecret>();
        foreach (var s in secretEl.GetProperty("secrets").EnumerateArray())
        {
            secrets.Add(new UserSecret
            {
                Id = ReadByteArray(s.GetProperty("id")),
                Name = s.GetProperty("name").GetString()!,
                Data = ReadByteArray(s.GetProperty("data")),
            });
        }
        Replicas? replicas = null;
        if (secretEl.TryGetProperty("replicas", out var replicasEl)
            && replicasEl.ValueKind == System.Text.Json.JsonValueKind.Object)
        {
            var members = new List<ReplicaInfo>();
            foreach (var r in replicasEl.GetProperty("members").EnumerateArray())
            {
                members.Add(new ReplicaInfo(
                    ReadId(r.GetProperty("replica_id")),
                    ReadEndpoints(r),
                    ReplicaRoleJsonConverter.Parse(r.GetProperty("role").GetString()),
                    r.TryGetProperty("communication_info", out var rci) ? ReadStringMap(rci) : new()));
            }
            var sharedKey = ReadByteArray(replicasEl.GetProperty("shared_key"));
            replicas = new Replicas(
                ReadId(replicasEl.GetProperty("channel_id")),
                members,
                sharedKey,
                replicasEl.TryGetProperty("key_epoch", out var rke) ? rke.GetUInt32() : 0);
        }
        return new Secret(helpers, secrets)
        {
            Replicas = replicas,
            Threshold = secretEl.TryGetProperty("threshold", out var t)
                && t.ValueKind != JsonValueKind.Null
                ? t.GetUInt32()
                : null,
        };
    }

    private static ReplicaSecretReceivedEvent ParseReplicaSecretReceived(System.Text.Json.JsonElement root)
    {
        var container = ParseSecretObject(root.GetProperty("secret"));

        var shares = new List<ChannelShare>();
        foreach (var s in root.GetProperty("shares").EnumerateArray())
        {
            shares.Add(new ChannelShare(
                ReadId(s.GetProperty("channel_id")),
                ReadByteArray(s.GetProperty("committed_share"))));
        }

        return new ReplicaSecretReceivedEvent
        {
            ChannelId = ReadId(root.GetProperty("channel_id")),
            FromReplicaId = ReadId(root.GetProperty("from_replica_id")),
            AuthorReplicaId = ReadOptionalId(root.GetProperty("author_replica_id")),
            SecretId = ReadId(root.GetProperty("secret_id")),
            Version = root.GetProperty("version").GetUInt32(),
            Secret = container,
            Shares = shares,
        };
    }

    private static ReplicaSecretInstalledEvent ParseReplicaSecretInstalled(System.Text.Json.JsonElement root)
    {
        var container = ParseSecretObject(root.GetProperty("secret"));

        var shares = new List<ChannelShare>();
        foreach (var s in root.GetProperty("shares").EnumerateArray())
        {
            shares.Add(new ChannelShare(
                ReadId(s.GetProperty("channel_id")),
                ReadByteArray(s.GetProperty("committed_share"))));
        }

        return new ReplicaSecretInstalledEvent
        {
            ChannelId = ReadId(root.GetProperty("channel_id")),
            FromReplicaId = ReadId(root.GetProperty("from_replica_id")),
            AuthorReplicaId = ReadOptionalId(root.GetProperty("author_replica_id")),
            SecretId = ReadId(root.GetProperty("secret_id")),
            Version = root.GetProperty("version").GetUInt32(),
            Secret = container,
            Shares = shares,
        };
    }

    private static ActionRequiredEvent ParseActionRequired(System.Text.Json.JsonElement root)
    {
        var actionEl = root.GetProperty("action");
        var bytes = new List<byte>(actionEl.GetArrayLength());
        foreach (var b in actionEl.EnumerateArray()) bytes.Add(b.GetByte());

        List<TransportProtocol>? updatedTransports = null;
        if (root.TryGetProperty("updated_transports", out var ut))
        {
            updatedTransports = new List<TransportProtocol>(ut.GetArrayLength());
            foreach (var t in ut.EnumerateArray())
                updatedTransports.Add(TransportProtocol.FromWireEndpoint(t));
        }

        return new ActionRequiredEvent
        {
            ChannelId = ReadId(root.GetProperty("channel_id")),
            Action = bytes.ToArray(),
            ActionKind = root.GetProperty("action_kind").GetString()!,
            TraceId = ReadId(root.GetProperty("trace_id")),
            PeerCommunicationInfo = root.TryGetProperty("peer_communication_info", out var pci)
                ? ReadStringMap(pci)
                : new(),
            SenderKind = root.TryGetProperty("sender_kind", out var sk)
                ? (Pairing.SenderKind)sk.GetInt32()
                : null,
            Version = root.TryGetProperty("version", out var v) ? v.GetUInt32() : null,
            ShareDescription = root.TryGetProperty("share_description", out var sd) ? sd.GetString() : null,
            ShareSecretId = root.TryGetProperty("share_secret_id", out var ssi) ? ReadId(ssi) : null,
            ShareSize = root.TryGetProperty("share_size", out var ss) ? ss.GetUInt64() : null,
            UnpairMemo = root.TryGetProperty("unpair_memo", out var um) ? um.GetString() : null,
            UpdatedCommunicationInfo = root.TryGetProperty("updated_communication_info", out var uci)
                ? ReadStringMap(uci)
                : null,
            UpdatedTransports = updatedTransports,
        };
    }

    public override void Write(System.Text.Json.Utf8JsonWriter writer, DeRecEvent value, System.Text.Json.JsonSerializerOptions options)
    {
        throw new NotSupportedException("DeRecEvent is read-only from the FFI side.");
    }

    private static PairingCompletedEvent ParsePairingCompleted(System.Text.Json.JsonElement root)
    {
        var ev = new PairingCompletedEvent
        {
            ChannelId = ReadId(root.GetProperty("channel_id")),
            PairingChannelId = ReadId(root.GetProperty("pairing_channel_id")),
            Kind = (Pairing.SenderKind)root.GetProperty("kind").GetInt32(),
        };
        if (root.TryGetProperty("peer_communication_info", out var pci) &&
            pci.ValueKind == System.Text.Json.JsonValueKind.Object)
        {
            foreach (var prop in pci.EnumerateObject())
                ev.PeerCommunicationInfo[prop.Name] = prop.Value.GetString() ?? string.Empty;
        }
        return ev;
    }

    private static ReplicaPairedEvent ParseReplicaPaired(System.Text.Json.JsonElement root) => new()
    {
        ChannelId = ReadId(root.GetProperty("channel_id")),
        PeerReplicaId = ReadId(root.GetProperty("peer_replica_id")),
    };
}

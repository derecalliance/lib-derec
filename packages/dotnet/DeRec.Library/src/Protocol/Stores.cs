// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;

using DeRec.Library.Primitives;

namespace DeRec.Library.Orchestrator;

/// <summary>
/// Lifecycle status of a paired channel.
/// </summary>
/// <remarks>
/// A channel starts as <see cref="Pending"/> after pairing and transitions
/// to <see cref="Paired"/> once fingerprint verification succeeds. Two
/// cases take that path: every replica channel, and every channel paired
/// over <c>ContactMode.NoKeys</c> — that mode commits to nothing, so the
/// fingerprint is the only check that catches a key substituted on its
/// plaintext <c>PrePair</c> leg. Helper / Owner channels paired over
/// <c>InlineKeys</c> or <c>HashedKeys</c> are <see cref="Paired"/>
/// immediately after pairing. Names match the Rust-side
/// <c>ChannelStatus</c> variants verbatim — the bridge round-trips
/// them as strings on the FFI boundary.
/// </remarks>
public enum ChannelStatus
{
    Pending,
    Paired,

    /// <summary>
    /// Being torn down. A helper channel is <c>Unpairing</c> from the moment
    /// an unpair that awaits acknowledgement is sent until the helper answers
    /// or the acknowledgement window elapses; a rejection returns it to
    /// <c>Paired</c>. A replica-group member is <c>Unpairing</c> once told to
    /// leave, until the roster version that completes its removal. Not a
    /// publish target, not a recovery source, and not a target of any new
    /// request, but inbound messages on it are still processed.
    /// </summary>
    Unpairing,
}

/// <summary>
/// A member's role within a replica group.
/// </summary>
/// <remarks>
/// Exactly one member of a group is the <c>Source</c>. This is a property of
/// <em>membership</em>, not of a channel: all members share one channel, so
/// the channel cannot carry it. The value is absolute — every member records
/// the same role for a given peer, regardless of who is reading.
/// </remarks>
[JsonConverter(typeof(ReplicaRoleJsonConverter))]
public enum ReplicaRole
{
    Source,
    Destination,
}

/// <summary>
/// JSON form of <see cref="ReplicaRole"/>: exactly <c>"Source"</c> or
/// <c>"Destination"</c>, the names the Rust core reads and writes.
/// </summary>
internal sealed class ReplicaRoleJsonConverter : JsonConverter<ReplicaRole>
{
    /// <summary>Decode the wire name of a role; any other value is a <see cref="JsonException"/>.</summary>
    public static ReplicaRole Parse(string? name) => name switch
    {
        nameof(ReplicaRole.Source) => ReplicaRole.Source,
        nameof(ReplicaRole.Destination) => ReplicaRole.Destination,
        _ => throw new JsonException($"replica role must be \"Source\" or \"Destination\", got \"{name}\""),
    };

    public override ReplicaRole Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        reader.TokenType == JsonTokenType.String
            ? Parse(reader.GetString())
            : throw new JsonException($"replica role must be a JSON string, got {reader.TokenType}");

    public override void Write(Utf8JsonWriter writer, ReplicaRole value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value.ToString());
}

/// <summary>
/// A channel to a single helper, or to the owner from a helper's side.
/// </summary>
/// <remarks>
/// Mirrors the Rust-side <c>crate::protocol::types::HelperChannel</c> shape
/// 1:1. Keyed by <c>(secretId, channelId)</c>.
/// </remarks>
/// <param name="ChannelId">Channel identifier; opaque on this side.</param>
/// <param name="Transports">
/// Every endpoint the peer advertised, in the order it offered them. The
/// library does not rank them; a transport chooses which to dial and may
/// fall back between them.
/// </param>
/// <param name="CommunicationInfo">App-level identity metadata for the peer.</param>
/// <param name="Status">Lifecycle state (<see cref="ChannelStatus"/>).</param>
/// <param name="CreatedAt">Unix timestamp (seconds) when the channel was created.</param>
/// <param name="PeerRole">
/// The <em>peer's</em> role on the channel, fixed at pairing time. A
/// channel row describes the participant on the other end, so a
/// helper-pairing held by an Owner carries <c>Helper</c> here, and the
/// Helper's own row for the same channel carries <c>Owner</c>.
/// </param>
/// <param name="Weight">
/// The number of Shamir subshares this helper receives: the weight the last
/// <c>ProtectSecret</c> resolved for it, reused by every publish the library
/// starts on its own. Written by the library; read it here to pre-fill an
/// edit of the weights, since a <c>ProtectSecret</c> weights map replaces
/// every helper's weight. <c>1</c> for a new pairing. The core reads a record
/// stored without it, or with <c>0</c>, as <c>1</c>.
/// </param>
public sealed record HelperChannel(
    ulong ChannelId,
    IReadOnlyList<TransportProtocol> Transports,
    Dictionary<string, string> CommunicationInfo,
    ChannelStatus Status,
    ulong CreatedAt,
    Pairing.SenderKind PeerRole,
    uint Weight = 1);

/// <summary>
/// One member of a replica group, including this device itself.
/// </summary>
/// <remarks>
/// Mirrors the Rust-side <c>crate::protocol::types::ReplicaMember</c> shape
/// 1:1. Keyed by <c>(secretId, replicaId)</c>: every member shares one
/// <c>ChannelId</c>, so the channel cannot be the key. Storing this device's
/// own row is what makes the roster reconstructible from stores alone.
/// </remarks>
/// <param name="ChannelId">The group channel. Identical for every member.</param>
/// <param name="ReplicaId">This member's identity — the primary key within the group.</param>
/// <param name="Transports">
/// Every endpoint this member advertised, in the order it offered them.
/// </param>
/// <param name="CommunicationInfo">App-level identity metadata for the member.</param>
/// <param name="Role">This member's role (<see cref="ReplicaRole"/>).</param>
/// <param name="Status">Lifecycle state (<see cref="ChannelStatus"/>).</param>
/// <param name="CreatedAt">Unix timestamp (seconds) when the row was created.</param>
/// <param name="HandoverChannel">
/// The channel this member handed the group over to this device on, while it
/// is still in use: set on the device that joined through this member, and
/// cleared once the member reaches it on the group channel. <c>null</c> on
/// every other row.
/// </param>
public sealed record ReplicaMember(
    ulong ChannelId,
    ulong ReplicaId,
    IReadOnlyList<TransportProtocol> Transports,
    Dictionary<string, string> CommunicationInfo,
    ReplicaRole Role,
    ChannelStatus Status,
    ulong CreatedAt,
    ulong? HandoverChannel = null);

/// <summary>
/// A record held by <see cref="IChannelStore"/>: either a helper channel or
/// one replica-group member. Exactly one of the two properties is non-null.
/// </summary>
public sealed record ChannelRecord(HelperChannel? Helper, ReplicaMember? Replica)
{
    public static ChannelRecord Of(HelperChannel helper) => new(helper, null);
    public static ChannelRecord Of(ReplicaMember member) => new(null, member);

    /// <summary>The channel this record names, whichever variant it is.</summary>
    public ulong ChannelId => Helper?.ChannelId ?? Replica?.ChannelId
        ?? throw new InvalidOperationException("ChannelRecord holds neither variant");

    /// <summary>
    /// The replica id this record is keyed by, or <c>0</c> for a helper
    /// channel — the value the Rust side reserves as "absent".
    /// </summary>
    public ulong ReplicaId => Replica?.ReplicaId ?? 0;

    /// <summary>Lifecycle state, whichever variant it is.</summary>
    public ChannelStatus Status => Helper?.Status ?? Replica?.Status
        ?? throw new InvalidOperationException("ChannelRecord holds neither variant");
}

/// <summary>
/// Kind selector for <see cref="ISecretStore"/>. Numeric values must
/// match the Rust-side <c>SecretKind</c>.
/// </summary>
public enum SecretKind : uint
{
    SharedKey = 0,
    PairingSecret = 1,
    PairingContact = 2,
    KeyRing = 3,
}

/// <summary>
/// Opaque secret payload stored alongside a channel id and
/// <see cref="SecretKind"/>. The <c>Bytes</c> wire format depends on
/// kind — apps treat it as opaque.
/// </summary>
public sealed record SecretValue(SecretKind Kind, byte[] Bytes);

/// <summary>
/// Narrows a listing from <see cref="IChannelStore"/>.
/// </summary>
/// <remarks>
/// <para>
/// Every property is a restriction, and every property's empty value means
/// "do not restrict on this" — an all-empty filter selects everything.
/// Restrictions combine with AND, and <c>Exclude</c> is applied last,
/// overriding <c>Ids</c>.
/// </para>
/// <para>
/// <b>Returning everything under the <c>secretId</c> and ignoring the filter is
/// correct</b>, and the implementation to write unless there is a measured
/// reason not to. The library re-applies the filter to whatever you return and
/// drops what it excludes, so a superset is trimmed to the right set before
/// anything acts on it.
/// </para>
/// <para>
/// Pushing the filter into your query — a <c>WHERE</c> clause, a key-condition
/// expression — is an optimization you opt into. It saves transferring rows the
/// caller discards, which costs bandwidth everywhere and real money on a
/// metered backing that bills by bytes read. It also moves these semantics into
/// a query language by hand, and the error that matters is asymmetric: the
/// library's re-check can drop rows but cannot recover one that was never
/// returned, so a pushdown selecting too <em>few</em> is undetectable at
/// runtime — no exception, no event, just a share that was never published.
/// Verify one against <c>library/tests/fixtures/channel_filter.json</c>.
/// </para>
/// </remarks>
/// <param name="Ids">Restrict to these ids. Empty selects every record.</param>
/// <param name="Status">Restrict to these statuses. Empty selects any status.</param>
/// <param name="Role">Restrict to this role. <c>null</c> selects any role.</param>
/// <param name="Exclude">Omit these ids, applied after <c>Ids</c>. Empty omits nothing.</param>
public abstract record ChannelFilter<TRole>(
    IReadOnlyList<ulong> Ids,
    IReadOnlyList<ChannelStatus> Status,
    TRole? Role,
    IReadOnlyList<ulong> Exclude)
    where TRole : struct
{
    /// <summary>
    /// Whether a record with these attributes survives the filter. A store
    /// whose backing cannot express the restrictions as a query can list and
    /// call this, which is correct but transfers the rows the filter was meant
    /// to leave behind.
    /// </summary>
    public bool Matches(ulong id, ChannelStatus status, TRole role)
        => (Ids.Count == 0 || Ids.Contains(id))
           && (Status.Count == 0 || Status.Contains(status))
           && (Role is null || EqualityComparer<TRole>.Default.Equals(Role.Value, role))
           && !Exclude.Contains(id);
}

/// <summary>
/// Narrows <see cref="IChannelStore.ListHelpers"/>. Ids are
/// <see cref="HelperChannel.ChannelId"/> and the role is the <em>peer's</em>
/// <see cref="HelperChannel.PeerRole"/>.
/// </summary>
public sealed record HelperFilter(
    IReadOnlyList<ulong> Ids,
    IReadOnlyList<ChannelStatus> Status,
    Pairing.SenderKind? Role,
    IReadOnlyList<ulong> Exclude)
    : ChannelFilter<Pairing.SenderKind>(Ids, Status, Role, Exclude)
{
    /// <summary>An empty filter: selects every channel.</summary>
    public static HelperFilter Any =>
        new(Array.Empty<ulong>(), Array.Empty<ChannelStatus>(), null, Array.Empty<ulong>());
}

/// <summary>
/// Narrows <see cref="IChannelStore.ListReplicas"/>. Ids are
/// <see cref="ReplicaMember.ReplicaId"/> and the role is
/// <see cref="ReplicaMember.Role"/>.
/// </summary>
public sealed record ReplicaFilter(
    IReadOnlyList<ulong> Ids,
    IReadOnlyList<ChannelStatus> Status,
    ReplicaRole? Role,
    IReadOnlyList<ulong> Exclude)
    : ChannelFilter<ReplicaRole>(Ids, Status, Role, Exclude)
{
    /// <summary>An empty filter: selects every member.</summary>
    public static ReplicaFilter Any =>
        new(Array.Empty<ulong>(), Array.Empty<ChannelStatus>(), null, Array.Empty<ulong>());
}

/// <summary>
/// Channel-record persistence for the protocol. Implementations MUST
/// be safe to read/write across multiple calls, but never see
/// overlapping calls (the protocol holds the store by <c>&amp;mut self</c>
/// on the Rust side, serialising access).
/// </summary>
/// <remarks>
/// A record is addressed by <c>(channelId, replicaId)</c>. A <c>replicaId</c>
/// of <c>0</c> — the value the protocol reserves as "absent" — addresses the
/// helper channel at <c>channelId</c>.
/// <para>
/// Any other value addresses that member of the replica group, and the member
/// is keyed by <b><c>replicaId</c> alone</b>. The accompanying
/// <c>channelId</c> is context, not part of the key: a member moves between
/// channels during an admission handover while remaining the same member, and
/// a lookup that required both to match would miss it exactly when the move
/// needs to be observed. Keep two maps — helpers by <c>channelId</c>, members
/// by <c>replicaId</c> — not one keyed by the pair.
/// </para>
/// </remarks>
public interface IChannelStore
{
    ChannelRecord? Load(ulong secretId, ulong channelId, ulong replicaId);
    void Save(ulong secretId, ChannelRecord record);

    /// <summary>
    /// Save every record in <paramref name="records"/>, in one call.
    /// </summary>
    /// <remarks>
    /// <see cref="Save"/> applied to each entry: each record replaces
    /// whatever is stored under the same key, and an empty list writes
    /// nothing. The library calls it when it saves several records at once,
    /// so a backend that can write them in one statement or transaction
    /// should.
    /// </remarks>
    void SaveMany(ulong secretId, IReadOnlyList<ChannelRecord> records);

    bool Remove(ulong secretId, ulong channelId, ulong replicaId);

    /// <summary>
    /// Remove every record <paramref name="queries"/> addresses, in one call.
    /// </summary>
    /// <remarks>
    /// Each entry addresses one record the way <see cref="Remove"/>'s
    /// arguments do: a <c>ReplicaId</c> of <c>0</c> is the helper channel at
    /// <c>ChannelId</c>, any other value removes that member only. Idempotent:
    /// an entry that names no record is skipped, not an error. The library
    /// calls it when it removes several records at once, so a backend that can
    /// delete them in one statement or transaction should.
    /// </remarks>
    void RemoveMany(ulong secretId, IReadOnlyList<(ulong ChannelId, ulong ReplicaId)> queries);

    /// <summary>
    /// The helper channels stored under <paramref name="secretId"/> that
    /// <paramref name="filter"/> selects.
    /// </summary>
    /// <remarks>
    /// The filter addresses records by <see cref="HelperChannel.ChannelId"/>,
    /// and its <c>Role</c> is the <em>peer's</em>
    /// <see cref="HelperChannel.PeerRole"/>. Apply it in your query; see
    /// <see cref="ChannelFilter{TRole}"/>.
    /// </remarks>
    IEnumerable<HelperChannel> ListHelpers(ulong secretId, HelperFilter filter);

    /// <summary>
    /// Every replica-group member stored under <paramref name="secretId"/>,
    /// including this device's own row.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The order is significant in exactly one situation. A group has one
    /// member holding the <c>Source</c> role; when it is removed, the protocol
    /// promotes the first element returned for a filter that already excludes
    /// the departing member. Ordering this sequence is
    /// therefore how an application chooses its succession policy. The choice
    /// is read once, on the single device running the removal, and is then
    /// published in the roster, so implementations on different devices need
    /// not agree on order. Nothing else consults it.
    /// </para>
    /// <para>
    /// Returning an arbitrary order is correct and simply delegates the choice
    /// to the storage — note that a SQL <c>SELECT</c> without <c>ORDER BY</c>
    /// and <c>Dictionary</c> enumeration are both arbitrary. Order explicitly
    /// to make succession predictable.
    /// </para>
    /// </remarks>
    /// <para>
    /// The filter addresses records by <see cref="ReplicaMember.ReplicaId"/>,
    /// and its <c>Role</c> is <see cref="ReplicaMember.Role"/>. Apply it in
    /// your query; see <see cref="ChannelFilter{TRole}"/>.
    /// </para>
    IEnumerable<ReplicaMember> ListReplicas(ulong secretId, ReplicaFilter filter);
    void LinkChannel(ulong secretId, ulong a, ulong b);
    IEnumerable<ulong> LinkedChannels(ulong secretId, ulong channelId);
}

/// <summary>
/// Secret-record persistence. Same per-call-isolation contract as
/// <see cref="IChannelStore"/>.
/// </summary>
public interface ISecretStore
{
    SecretValue? Load(ulong secretId, ulong channelId, SecretKind kind);
    /// <summary>
    /// Records of <paramref name="kind"/> for several channels within
    /// <paramref name="secretId"/>: exactly one entry per id in
    /// <paramref name="channelIds"/>, in the same order, <c>null</c> where
    /// nothing of <paramref name="kind"/> is stored. Whether a missing entry
    /// is an error is decided by the library, not the store.
    /// </summary>
    IReadOnlyList<SecretValue?> LoadMany(ulong secretId, ulong[] channelIds, SecretKind kind);
    void Save(ulong secretId, ulong channelId, SecretValue value);

    /// <summary>
    /// Save every secret in <paramref name="entries"/>, in one call.
    /// </summary>
    /// <remarks>
    /// <see cref="Save"/> applied to each entry: each value replaces whatever
    /// is stored for the same channel and kind, and an empty list writes
    /// nothing. The library calls it when it saves several secrets at once,
    /// so a backend that can write them in one statement or transaction
    /// should.
    /// </remarks>
    void SaveMany(ulong secretId, IReadOnlyList<(ulong ChannelId, SecretValue Value)> entries);

    void Remove(ulong secretId, ulong channelId, SecretKind kind);

    /// <summary>
    /// Remove every secret <paramref name="entries"/> names, in one call.
    /// </summary>
    /// <remarks>
    /// Each entry names one secret the way <see cref="Remove"/>'s arguments
    /// do. Idempotent: an entry with nothing stored is skipped, not an error.
    /// The library calls it when it removes several secrets at once, so a
    /// backend that can delete them in one statement or transaction should.
    /// </remarks>
    void RemoveMany(ulong secretId, IReadOnlyList<(ulong ChannelId, SecretKind Kind)> entries);
}

/// <summary>
/// Stored share — opaque protobuf bytes. The byte format depends on
/// which side stored it (helper: <c>StoreShareRequestMessage</c>; owner:
/// <c>CommittedDeRecShare</c>); the store treats them as opaque.
/// <para>
/// <see cref="SecretId"/> names the secret the bytes belong to, which on
/// a helper is the owner's id — it is <b>not</b> the partition the row is
/// keyed under. See <see cref="IShareStore.Save"/>.
/// </para>
/// <para>
/// <see cref="Subshares"/> is the number of subshares the share carries,
/// recorded on the owner side only: the library sets it on every share the
/// owner saves (including a replica Destination's mirrored copies) and
/// leaves it <c>null</c> on a helper's share. Owner shares stored before the
/// field existed read back as <c>null</c>; the library never backfills them.
/// Persist it as given and return it unchanged.
/// </para>
/// <para>
/// <see cref="Threshold"/> is the threshold this version was split with,
/// recorded on the owner side only, on the same shares as
/// <see cref="Subshares"/>: a later round may change the threshold, so this is
/// the only record of the one an older version needs to be recoverable. It is
/// <c>null</c> on a helper's share and on owner shares stored before the field
/// existed. Persist it as given and return it unchanged.
/// </para>
/// </summary>
public sealed record Share(ulong SecretId, uint Version, byte[] Bytes, uint? Subshares = null, uint? Threshold = null);

/// <summary>
/// Share-record persistence. Same per-call-isolation contract as
/// <see cref="IChannelStore"/>. The orchestrator funnels every share
/// access through this interface — discovery/recovery/verification all
/// hit one of the <c>Load*</c> overloads.
/// </summary>
public interface IShareStore
{
    /// <summary>
    /// Shares for a single channel within <paramref name="secretId"/>.
    /// Pass an empty <paramref name="versions"/> array for all versions.
    /// </summary>
    IEnumerable<Share> Load(ulong secretId, ulong channelId, uint[] versions);
    /// <summary>
    /// Shares across several channels within <paramref name="secretId"/>,
    /// each paired with the channel it is stored under. Pass an empty
    /// <paramref name="versions"/> array for all versions.
    /// </summary>
    IEnumerable<(ulong ChannelId, Share Share)> LoadMany(ulong secretId, ulong[] channelIds, uint[] versions);
    /// <summary>
    /// Every share stored under <paramref name="secretId"/> across the
    /// given channels (used by Discovery for this secret).
    /// </summary>
    IEnumerable<Share> LoadAll(ulong secretId, ulong[] channelIds);
    /// <summary>
    /// Highest version stored for <paramref name="secretId"/>, or
    /// <c>null</c> if no shares exist yet for this secret.
    /// </summary>
    uint? LatestVersion(ulong secretId);
    /// <summary>
    /// Insert or replace the share at
    /// <c>(secretId, channelId, share.Version)</c> — the
    /// <paramref name="secretId"/> argument, which is the partition every
    /// <c>Load*</c> filters by.
    /// <para>
    /// <see cref="Share.SecretId"/> routinely differs from it: a helper
    /// holds shares belonging to other people's secrets, and that field is
    /// the only thing distinguishing them. Carry it alongside as data.
    /// Keying on it instead makes writes invisible to every read, and
    /// asserting the two are equal fires on the ordinary case of a helper
    /// holding someone else's share.
    /// </para>
    /// </summary>
    void Save(ulong secretId, ulong channelId, Share share);

    /// <summary>
    /// Save every share in <paramref name="entries"/>, in one call.
    /// </summary>
    /// <remarks>
    /// <see cref="Save"/> applied to each entry: each share is keyed by the
    /// <paramref name="secretId"/> argument and its entry's <c>ChannelId</c>,
    /// refused the same way, and an empty list writes nothing. The library
    /// calls it when it saves several shares at once, so a backend that can
    /// write them in one statement or transaction should.
    /// </remarks>
    void SaveMany(ulong secretId, IReadOnlyList<(ulong ChannelId, Share Share)> entries);

    void RemoveChannel(ulong secretId, ulong channelId);
    /// <summary>
    /// Drop the shares stored under <c>(secretId, channelId)</c> at each of
    /// <paramref name="versions"/>. Idempotent: a version that is not stored
    /// is skipped, and an empty array is a no-op.
    /// <para>
    /// A helper calls this to apply <c>StoreShareRequestMessage.keepVersion</c>:
    /// once the incoming share is persisted, every version stored on the
    /// channel other than the incoming one and <c>keepVersion</c> is removed.
    /// Shares under other channels or partitions must be left untouched.
    /// </para>
    /// <para>
    /// An owner uses it the same way on its own rows: once a helper confirms
    /// a version, the owner removes its rows for that channel other than the
    /// confirmed version and the round's <c>keepVersion</c>, since the helper
    /// no longer holds them. The library chooses <c>keepVersion</c>: the
    /// newest older version whose round did not fall short of its threshold.
    /// </para>
    /// </summary>
    void RemoveVersions(ulong secretId, ulong channelId, uint[] versions);

    /// <summary>
    /// <see cref="RemoveVersions"/> for several channels in one call.
    /// </summary>
    /// <remarks>
    /// Each entry drops the listed versions under its channel the way
    /// <see cref="RemoveVersions"/>'s arguments do. Idempotent: a version that
    /// is not stored is skipped, not an error. The library calls it when it
    /// removes versions across several channels at once, so a backend that can
    /// delete them in one statement or transaction should.
    /// </remarks>
    void RemoveVersionsMany(ulong secretId, IReadOnlyList<(ulong ChannelId, uint[] Versions)> entries);
    /// <summary>
    /// Records that the helper has seen a verification challenge for the
    /// share at <c>(secretId, channelId, version)</c>, called once per
    /// accepted challenge, after the challenged share is found and before
    /// the helper answers. Throw <see cref="ShareStoreRefusedException"/>
    /// to refuse the verification; any other exception is an ordinary
    /// backend failure.
    /// </summary>
    void RecordVerification(ulong secretId, ulong channelId, uint version);
}

/// <summary>
/// The reason a <see cref="ShareStoreRefusedException"/> refuses a
/// <see cref="IShareStore.Save"/>, <see cref="IShareStore.SaveMany"/> or
/// <see cref="IShareStore.RecordVerification"/> call. The library maps each variant to the matching protocol status
/// answered to the owner.
/// </summary>
public enum ShareStoreRefusal
{
    TooFrequent,
    SizeLimitExceeded,
    Rejected,
}

/// <summary>
/// Thrown from <see cref="IShareStore.Save"/>, <see cref="IShareStore.SaveMany"/>
/// or <see cref="IShareStore.RecordVerification"/> to refuse the write or
/// verification with <see cref="Refusal"/>. The library turns this into the
/// matching protocol status answered to the owner, rather than treating it
/// as a backend failure.
/// </summary>
public sealed class ShareStoreRefusedException(ShareStoreRefusal refusal, string? message = null)
    : Exception(message)
{
    public ShareStoreRefusal Refusal { get; } = refusal;
}

/// <summary>
/// One user-secret entry inside the secret. Wire-equivalent to the Rust
/// <c>UserSecret</c> — <see cref="Id"/> is an app-defined identifier,
/// <see cref="Name"/> is a human-readable label, <see cref="Data"/> is
/// the raw bytes.
/// </summary>
public sealed record UserSecretEntry(byte[] Id, string Name, byte[] Data);

/// <summary>
/// Snapshot of the user-facing secret contents written every time the
/// application calls <c>start(FlowKind.ProtectSecret)</c>. The
/// pair-completion auto-publish hook reads it back so freshly-paired
/// peers receive the current secret without an explicit re-publish.
/// <para>
/// <see cref="AuthorReplicaId"/> is the replica member that published
/// <see cref="Version"/>, or <c>null</c> when the snapshot records no author.
/// Persist it with the snapshot and return it unchanged: a replica compares
/// it against incoming copies of the same version to detect conflicts.
/// </para>
/// <para>
/// <see cref="Threshold"/> is the threshold the next publish splits at unless
/// <see cref="ProtectSecretParams.Threshold"/> passes its own. Every publish
/// writes the threshold it used, and restore and replica hydration write the
/// recovered roster's. <c>null</c> on a snapshot written before the threshold
/// was recorded, or restored from a roster that carries none; the builder's
/// <c>WithThreshold</c> then applies. Persist it as given and return it
/// unchanged.
/// </para>
/// </summary>
public sealed record UserSecrets(uint Version, UserSecretEntry[] Secrets, string? Description, ulong? AuthorReplicaId = null, uint? Threshold = null);

/// <summary>
/// Persistence for the user-facing secret contents, keyed by
/// <c>secret_id</c>. One <c>secret_id</c> maps to at most one stored
/// <see cref="UserSecrets"/> entry — the most recent snapshot.
/// </summary>
public interface IUserSecretStore
{
    /// <summary>
    /// Return the latest snapshot for <paramref name="secretId"/>, or
    /// <c>null</c> if the application has never published for this id
    /// on this instance.
    /// </summary>
    UserSecrets? LoadLatest(ulong secretId);
    /// <summary>
    /// Overwrite the snapshot for <paramref name="secretId"/>.
    /// </summary>
    void SaveLatest(ulong secretId, UserSecrets value);
    /// <summary>
    /// Drop the snapshot for <paramref name="secretId"/>. Idempotent.
    /// </summary>
    void Remove(ulong secretId);
}

/// <summary>
/// Outbound message delivery — the protocol hands the application
/// the encoded envelope bytes plus the destination endpoint and the
/// application is responsible for shipping them over the wire.
/// </summary>
/// <remarks>
/// <para>
/// This is a <b>mailbox</b>, not a request/response channel: every peer has
/// an address, and a reply is posted to that address rather than returned
/// from <c>ProcessAsync</c>. Where both sides are reachable services, a
/// one-way push is all that is needed.
/// </para>
/// <para>
/// A peer that cannot be addressed — a phone, a browser, anything behind NAT
/// — breaks that silently: the reply is handed to <c>Send</c>, goes nowhere,
/// and nothing reports an error. Such a service must answer on the connection
/// the request arrived on, by building the protocol per request with an
/// <c>ITransport</c> that collects into a buffer instead of sending, then
/// returning the collected message whose trace id matches the inbound
/// envelope's (<see cref="DeRec.Library.Envelope.ReadTraceId(byte[])"/>).
/// One call can emit several messages, so the rest of the buffer is genuine
/// fan-out and still has to be delivered. See "Serving DeRec over
/// request/response transports" in the Rust SDK README for the full pattern.
/// </para>
/// </remarks>
public interface ITransport
{
    /// <summary>
    /// Delivers <paramref name="message"/> to a peer reachable at any of
    /// <paramref name="endpoints"/>.
    /// </summary>
    /// <param name="endpoints">
    /// Every address that peer advertised, in the order it offered them,
    /// already filtered to those the library will record. The library does
    /// not rank them: which to dial, and whether to fall back when one is
    /// unreachable, is this implementation's choice. Never empty.
    /// </param>
    /// <remarks>
    /// <para>
    /// Delivery to any one endpoint is success. Throw only when the message
    /// reached none of them.
    /// </para>
    /// <para>
    /// <b>Deliver once.</b> Every entry addresses the same peer, so sending to
    /// all of them delivers one authenticated message several times. Stop at
    /// the first success. The protocol's handlers are idempotent, so a
    /// duplicate does not corrupt state, but it is still a duplicate to
    /// anything counting messages, and a peer entitled to treat re-delivery as
    /// a replay will.
    /// </para>
    /// </remarks>
    void Send(IReadOnlyList<TransportProtocol> endpoints, byte[] message);
}

/// <summary>
/// Which message carried a peer's communication info.
/// </summary>
public enum CommunicationInfoOrigin
{
    /// <summary>A <c>PairRequest</c> for a contact this device created: the peer scanned it.</summary>
    PairRequest,
    /// <summary>A <c>PairResponse</c> to a contact this device scanned.</summary>
    PairResponse,
    /// <summary>An <c>UpdateChannelInfo</c> request on a paired channel.</summary>
    UpdateChannelInfo,
}

/// <summary>
/// A peer's communication info, as handed to an
/// <see cref="ICommunicationInfoValidator"/>.
/// </summary>
/// <param name="ChannelId">
/// The channel it arrived on: the pairing channel for
/// <see cref="CommunicationInfoOrigin.PairRequest"/> and
/// <see cref="CommunicationInfoOrigin.PairResponse"/>, the paired channel for
/// <see cref="CommunicationInfoOrigin.UpdateChannelInfo"/>.
/// </param>
/// <param name="PeerKind">The role the peer pairs or is paired as.</param>
/// <param name="Origin">Which message carried it.</param>
/// <param name="Entries">
/// The peer's free-form entries. The reserved <c>derec.*</c> entries are not
/// included: the library reads and stores those itself.
/// </param>
public sealed record ReceivedCommunicationInfo(
    ulong ChannelId,
    Pairing.SenderKind PeerKind,
    CommunicationInfoOrigin Origin,
    IReadOnlyDictionary<string, string> Entries);

/// <summary>
/// An <see cref="ICommunicationInfoValidator"/>'s answer: the entries to keep
/// (<see cref="Keep"/>), or a refusal of the peer (<see cref="Reject"/>).
/// </summary>
public sealed class CommunicationInfoVerdict
{
    /// <summary>The entries to keep; <c>null</c> for a refusal.</summary>
    public IReadOnlyDictionary<string, string>? Entries { get; }

    /// <summary>
    /// Why the peer is refused; <c>null</c> when entries are kept. It is sent
    /// to the peer as the memo of the refusal, so it should say what the peer
    /// can change, and nothing the peer should not learn.
    /// </summary>
    public string? Rejected { get; }

    private CommunicationInfoVerdict(IReadOnlyDictionary<string, string>? entries, string? rejected)
    {
        Entries = entries;
        Rejected = rejected;
    }

    /// <summary>
    /// Keep <paramref name="entries"/>: those received, or fewer, or shortened
    /// ones. They are what the application is shown and what is stored.
    /// </summary>
    public static CommunicationInfoVerdict Keep(IReadOnlyDictionary<string, string> entries) =>
        new(entries ?? throw new ArgumentNullException(nameof(entries)), null);

    /// <summary>Refuse the peer for <paramref name="reason"/>.</summary>
    public static CommunicationInfoVerdict Reject(string reason) =>
        new(null, reason ?? throw new ArgumentNullException(nameof(reason)));
}

/// <summary>
/// Checks, and may trim, the communication info a peer sends. Optional:
/// without one, every peer's entries are stored as received.
/// </summary>
/// <remarks>
/// <para>
/// A peer's communication info is free-form: the protocol sets no limit on how
/// many entries it holds or how long they are, and what it holds is the peer's
/// word. An owner stores each helper's entries and puts them in every share it
/// sends, so a helper can make every share as large as its entries. A
/// validator is how an application holds them to its own rules.
/// </para>
/// <para>
/// <b>When it is called.</b> Whenever a peer's communication info arrives,
/// before it is stored or offered to the application: a <c>PairRequest</c>
/// for a contact this device created, when it arrives and again when the
/// pairing is accepted; a <c>PairResponse</c> to a contact this device
/// scanned, before the peer is stored; an <c>UpdateChannelInfo</c> that
/// carries communication info, when it arrives and again when it is accepted.
/// The second call on accept is what the stored record follows, so a validator
/// should give the same answer for the same input.
/// </para>
/// <para>
/// <b>What it returns.</b> <see cref="CommunicationInfoVerdict.Keep"/> stores
/// the entries returned; a reserved <c>derec.*</c> key among them is dropped.
/// <see cref="CommunicationInfoVerdict.Reject"/> refuses the peer, which is
/// answered with status <c>REJECTED</c> and the reason as memo whatever the
/// <c>AutoRespondOnFailure</c> setting, and reported with
/// <see cref="DeRecCode.CommunicationInfoRejected"/>: as a
/// <c>PairingRefused</c> event for a <c>PairRequest</c>, as the exception
/// <c>ProcessAsync</c> throws for a <c>PairResponse</c>, and as a
/// <c>RequestFailed</c> event (or the exception of <c>AcceptAsync</c>) for an
/// <c>UpdateChannelInfo</c>, whose stored record is left as it was. A thrown
/// exception also refuses the peer.
/// </para>
/// </remarks>
public interface ICommunicationInfoValidator
{
    /// <summary>Judge <paramref name="received"/>: the entries to keep, or a refusal.</summary>
    CommunicationInfoVerdict Validate(ReceivedCommunicationInfo received);
}

/// <summary>
/// Tag identifying which category of in-flight orchestrator state a
/// <see cref="StateItem"/> belongs to. Numeric values must match the
/// Rust-side <c>StateKind</c>.
/// </summary>
public enum StateKind : uint
{
    /// <summary>Outstanding verify-share challenges, one per channel.</summary>
    PendingVerification = 0,
    /// <summary>Recovery accumulator, one per (secretId, version).</summary>
    PendingRecovery = 1,
    /// <summary>Outstanding unpair acknowledgements, one per channel.</summary>
    PendingUnpair = 2,
    /// <summary>
    /// Active sharing round, one row per in-flight version. Several can be
    /// open at once: publishes are started by the pair-completion hook and by
    /// the promotion inside <c>verify_fingerprint</c>, not only by
    /// <c>start(ProtectSecret)</c>.
    /// </summary>
    SharingRound = 3,
    /// <summary>
    /// Active replica catch-up, at most one row per <c>secretId</c>. Holds
    /// the versions members have reported so far.
    /// </summary>
    PendingReplicaDiscovery = 4,
}

/// <summary>
/// Secondary-key selector for one row inside a <see cref="StateKind"/>
/// under a <c>secretId</c>. Which field is populated is determined by
/// <see cref="Kind"/>.
/// </summary>
/// <param name="Kind">Row category.</param>
/// <param name="ChannelId">Set for <see cref="StateKind.PendingVerification"/> and <see cref="StateKind.PendingUnpair"/>.</param>
/// <param name="SecretId">
/// The secret being recovered, set for <see cref="StateKind.PendingRecovery"/>.
/// Not necessarily the <c>secretId</c> partitioning the store: a recovering
/// device runs an ephemeral instance whose own id owns the partition while
/// the target belongs to the wire.
/// </param>
/// <param name="Version">
/// Set for <see cref="StateKind.PendingRecovery"/> and
/// <see cref="StateKind.SharingRound"/>. A sharing round is scoped to the
/// version it distributes, so rounds for distinct versions accumulate
/// independently.
/// </param>
public sealed record StateKey(StateKind Kind, ulong? ChannelId, ulong? SecretId, uint? Version)
{
    public static StateKey PendingVerification(ulong channelId) =>
        new(StateKind.PendingVerification, channelId, null, null);
    public static StateKey PendingRecovery(ulong secretId, uint version) =>
        new(StateKind.PendingRecovery, null, secretId, version);
    public static StateKey PendingUnpair(ulong channelId) =>
        new(StateKind.PendingUnpair, channelId, null, null);
    public static StateKey SharingRound(uint version) =>
        new(StateKind.SharingRound, null, null, version);
    public static StateKey PendingReplicaDiscovery() =>
        new(StateKind.PendingReplicaDiscovery, null, null, null);
}

/// <summary>
/// Payload of one row in the state store. Which fields are populated
/// is determined by <see cref="Kind"/> — the FFI bridge validates and
/// normalises the JSON wire-form.
/// </summary>
/// <param name="Kind">Row category.</param>
/// <param name="ChannelId">Set for <see cref="StateKind.PendingVerification"/> and <see cref="StateKind.PendingUnpair"/>.</param>
/// <param name="SecretId">The secret being recovered, set for <see cref="StateKind.PendingRecovery"/>. See <see cref="StateKey"/>.</param>
/// <param name="Version">Set for <see cref="StateKind.PendingRecovery"/> and <see cref="StateKind.SharingRound"/>.</param>
/// <param name="StartedAt">Unix seconds when the operation was initiated (for <see cref="StateKind.PendingUnpair"/>, <see cref="StateKind.SharingRound"/> and <see cref="StateKind.PendingRecovery"/>).</param>
/// <param name="Bytes">
/// Prost-encoded <c>VerifyShareRequestMessage</c> for
/// <see cref="StateKind.PendingVerification"/>; otherwise null.
/// </param>
/// <param name="Shares">
/// Prost-encoded <c>GetShareResponseMessage</c> blobs, one per
/// received share, for <see cref="StateKind.PendingRecovery"/>;
/// otherwise null.
/// </param>
/// <param name="Pending">
/// Channel-id set of helpers yet to respond (for
/// <see cref="StateKind.SharingRound"/> and
/// <see cref="StateKind.PendingRecovery"/>). A recovery row without it, or
/// without <paramref name="StartedAt"/>, is read by the library as none
/// pending, sent at <c>0</c>, so the next sweep settles it on the shares it
/// holds.
/// </param>
/// <param name="Confirmed">Channel-id set of helpers that confirmed storage (only for <see cref="StateKind.SharingRound"/>).</param>
/// <param name="Failed">Channel-id set of helpers that rejected or timed out (only for <see cref="StateKind.SharingRound"/>).</param>
/// <param name="PendingReplicas">
/// Replica-id set of group members yet to respond (only for
/// <see cref="StateKind.SharingRound"/>). The replica leg is keyed by
/// <c>replicaId</c>, not <c>channelId</c>: every member of a group answers on
/// the one shared channel, so a channel-keyed set would collapse them.
/// </param>
/// <param name="SyncedReplicas">Replica-id set of members that acknowledged.</param>
/// <param name="BehindReplicas">Replica-id set of members that refused, timed out, or were unreachable.</param>
/// <param name="LocalVersion">
/// The version this device held when a catch-up started (only for
/// <see cref="StateKind.PendingReplicaDiscovery"/>).
/// </param>
/// <param name="Reported">
/// Version each group member reported so far, by <c>replicaId</c> (only for
/// <see cref="StateKind.PendingReplicaDiscovery"/>).
/// </param>
/// <param name="ShareChannels">
/// The channel each entry of <paramref name="Shares"/> arrived on,
/// index-aligned with it (only for <see cref="StateKind.PendingRecovery"/>).
/// A row without it is read by the library as no shares collected.
/// </param>
/// <param name="KeepVersion">
/// The <c>keepVersion</c> every Helper of the round received (only for
/// <see cref="StateKind.SharingRound"/>). Null when the round sent no
/// share.
/// </param>
/// <param name="Threshold">
/// The threshold the round split at (only for
/// <see cref="StateKind.SharingRound"/>). A row without it is judged against
/// the builder's threshold.
/// </param>
/// <param name="ThresholdMet">
/// The round's outcome (only for <see cref="StateKind.SharingRound"/>): null
/// while the round is open, and once it closes whether its confirmed Helpers
/// held the threshold. A closed round keeps its row so the library can
/// choose the <c>keepVersion</c> of later rounds; saving it back without
/// this field would reopen the round.
/// </param>
/// <param name="DropOnRejection">
/// <c>true</c> on a pending unpair whose channel is dropped whatever the
/// Helper answers (only for <see cref="StateKind.PendingUnpair"/>). Null when
/// unset; the library reads a row without it as <c>false</c>.
/// </param>
/// <remarks>
/// Fields are carried exactly as the library wrote them. A replica-id set
/// left null is read by the library as empty.
/// </remarks>
public sealed record StateItem(
    StateKind Kind,
    ulong? ChannelId,
    ulong? SecretId,
    uint? Version,
    ulong? StartedAt,
    byte[]? Bytes,
    byte[][]? Shares,
    ulong[]? Pending = null,
    ulong[]? Confirmed = null,
    ulong[]? Failed = null,
    ulong[]? PendingReplicas = null,
    ulong[]? SyncedReplicas = null,
    ulong[]? BehindReplicas = null,
    uint? LocalVersion = null,
    IReadOnlyDictionary<ulong, uint>? Reported = null,
    ulong[]? ShareChannels = null,
    uint? KeepVersion = null,
    uint? Threshold = null,
    bool? ThresholdMet = null,
    bool? DropOnRejection = null)
{
    public StateKey Key() => Kind switch
    {
        StateKind.PendingVerification => StateKey.PendingVerification(
            ChannelId ?? throw new InvalidOperationException("PendingVerification requires ChannelId")),
        StateKind.PendingRecovery => StateKey.PendingRecovery(
            SecretId ?? throw new InvalidOperationException("PendingRecovery requires SecretId"),
            Version ?? throw new InvalidOperationException("PendingRecovery requires Version")),
        StateKind.PendingUnpair => StateKey.PendingUnpair(
            ChannelId ?? throw new InvalidOperationException("PendingUnpair requires ChannelId")),
        StateKind.SharingRound => StateKey.SharingRound(
            Version ?? throw new InvalidOperationException("SharingRound requires Version")),
        StateKind.PendingReplicaDiscovery => StateKey.PendingReplicaDiscovery(),
        _ => throw new InvalidOperationException($"unknown StateKind: {Kind}"),
    };

    public static StateItem PendingVerification(ulong channelId, byte[] requestBytes) =>
        new(StateKind.PendingVerification, channelId, null, null, null, requestBytes, null);
    public static StateItem PendingRecovery(
        ulong secretId,
        uint version,
        byte[][] shares,
        ulong[] shareChannels,
        ulong[] pending,
        ulong startedAt) =>
        new(StateKind.PendingRecovery, null, secretId, version, startedAt, null, shares, pending,
            ShareChannels: shareChannels);
    public static StateItem PendingUnpair(ulong channelId, ulong startedAt, bool? dropOnRejection = null) =>
        new(StateKind.PendingUnpair, channelId, null, null, startedAt, null, null,
            DropOnRejection: dropOnRejection);
    public static StateItem SharingRound(
        uint version,
        ulong[] pending,
        ulong[] confirmed,
        ulong[] failed,
        ulong startedAt,
        ulong[]? pendingReplicas = null,
        ulong[]? syncedReplicas = null,
        ulong[]? behindReplicas = null,
        uint? keepVersion = null,
        uint? threshold = null,
        bool? thresholdMet = null) =>
        new(StateKind.SharingRound, null, null, version, startedAt, null, null, pending, confirmed, failed,
            pendingReplicas, syncedReplicas, behindReplicas, KeepVersion: keepVersion, Threshold: threshold,
            ThresholdMet: thresholdMet);
    public static StateItem PendingReplicaDiscovery(
        uint localVersion,
        ulong[] pendingReplicas,
        IReadOnlyDictionary<ulong, uint> reported,
        ulong startedAt) =>
        new(StateKind.PendingReplicaDiscovery, null, null, null, startedAt, null, null,
            PendingReplicas: pendingReplicas, LocalVersion: localVersion, Reported: reported);
}

/// <summary>
/// In-flight orchestrator state persistence. Same per-call-isolation
/// contract as <see cref="IChannelStore"/>. Backends are treated as
/// full-replacement upsert stores — accumulator-style state
/// (<see cref="StateKind.PendingRecovery"/> and
/// <see cref="StateKind.SharingRound"/>) grows via load-modify-save
/// cycles from the library.
/// </summary>
public interface IStateStore
{
    /// <summary>
    /// Insert or full-replace the row at <c>(secretId, item.Key())</c>.
    /// Idempotent.
    /// </summary>
    void Save(ulong secretId, StateItem item);

    /// <summary>
    /// Save every item in <paramref name="items"/>, in one call.
    /// </summary>
    /// <remarks>
    /// <see cref="Save"/> applied to each item: each replaces whatever row
    /// is stored under the same key, and an empty list writes nothing. The
    /// library calls it when it saves several rows at once, so a backend that
    /// can write them in one statement or transaction should.
    /// </remarks>
    void SaveMany(ulong secretId, IReadOnlyList<StateItem> items);

    /// <summary>
    /// Read the row at <c>(secretId, key)</c>. Return <c>null</c> when
    /// no row exists.
    /// </summary>
    StateItem? Load(ulong secretId, StateKey key);

    /// <summary>
    /// Remove the row at <c>(secretId, key)</c>. Returns <c>true</c> iff
    /// a row was actually removed. Idempotent — removing a missing
    /// entry returns <c>false</c>, not an error.
    /// </summary>
    bool Remove(ulong secretId, StateKey key);

    /// <summary>
    /// Remove every row <paramref name="keys"/> names under
    /// <paramref name="secretId"/>, in one call.
    /// </summary>
    /// <remarks>
    /// Idempotent: a key with no row is skipped, not an error. The library
    /// calls it when it removes several rows at once, so a backend that can
    /// delete them in one statement or transaction should.
    /// </remarks>
    void RemoveMany(ulong secretId, IReadOnlyList<StateKey> keys);

    /// <summary>
    /// Return every item of the given <paramref name="kind"/> under this
    /// <paramref name="secretId"/>.
    /// </summary>
    IEnumerable<StateItem> LoadAll(ulong secretId, StateKind kind);
}


// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.
// In-memory store + recording transport helpers used by the e2e
// tests. Lives here (not in the published `DeRec.Library` package) so
// the library surface stays free of test-only types.

using System;
using System.Collections.Generic;
using System.Linq;

using DeRec.Library;
using DeRec.Library.Orchestrator;

namespace DeRec.Bindings.Smoke;

internal sealed class InMemoryChannelStore : IChannelStore
{
    // Two maps, mirroring the two primary keys the interface defines: a
    // helper channel is unique per channelId, while a replica-group member is
    // unique per replicaId and moves between channels during an admission
    // handover.
    private readonly Dictionary<(ulong, ulong), HelperChannel> _helpers = new();
    private readonly Dictionary<(ulong, ulong), ReplicaMember> _members = new();
    private readonly Dictionary<(ulong, ulong), HashSet<ulong>> _links = new();

    /// <summary>
    /// When set, <see cref="ListHelpers"/> returns every row twice, the shape
    /// a store built on a join produces.
    /// </summary>
    public bool ListHelpersTwice { get; set; }

    /// <summary>
    /// When set, <see cref="ListReplicas"/> returns no row, the shape of a
    /// store that lost the group's member rows.
    /// </summary>
    public bool ListNoReplicas { get; set; }

    public ChannelRecord? Load(ulong secretId, ulong channelId, ulong replicaId)
    {
        if (replicaId == 0)
        {
            return _helpers.TryGetValue((secretId, channelId), out var h)
                ? ChannelRecord.Of(h)
                : null;
        }
        return _members.TryGetValue((secretId, replicaId), out var m)
            ? ChannelRecord.Of(m)
            : null;
    }

    public void Save(ulong secretId, ChannelRecord record)
    {
        if (record.Helper is { } h) _helpers[(secretId, h.ChannelId)] = h;
        if (record.Replica is { } m) _members[(secretId, m.ReplicaId)] = m;
    }

    public void SaveMany(ulong secretId, IReadOnlyList<ChannelRecord> records)
    {
        foreach (var record in records)
            Save(secretId, record);
    }

    public bool Remove(ulong secretId, ulong channelId, ulong replicaId) =>
        replicaId == 0
            ? _helpers.Remove((secretId, channelId))
            : _members.Remove((secretId, replicaId));

    public void RemoveMany(ulong secretId, IReadOnlyList<(ulong ChannelId, ulong ReplicaId)> queries)
    {
        foreach (var (channelId, replicaId) in queries)
            Remove(secretId, channelId, replicaId);
    }

    public IEnumerable<HelperChannel> ListHelpers(ulong secretId, HelperFilter filter)
    {
        var rows = _helpers
            .Where(kv => kv.Key.Item1 == secretId)
            .Select(kv => kv.Value)
            .Where(c => filter.Matches(c.ChannelId, c.Status, c.PeerRole))
            .ToList();
        return ListHelpersTwice ? rows.Concat(rows).ToList() : rows;
    }

    public IEnumerable<ReplicaMember> ListReplicas(ulong secretId, ReplicaFilter filter)
    {
        if (ListNoReplicas) return Enumerable.Empty<ReplicaMember>();
        return _members
            .Where(kv => kv.Key.Item1 == secretId)
            .Select(kv => kv.Value)
            .Where(m => filter.Matches(m.ReplicaId, m.Status, m.Role));
    }

    public void LinkChannel(ulong secretId, ulong a, ulong b)
    {
        if (a == b) return;
        var ka = (secretId, a);
        var kb = (secretId, b);
        if (!_links.TryGetValue(ka, out var sa)) { sa = new HashSet<ulong>(); _links[ka] = sa; }
        if (!_links.TryGetValue(kb, out var sb)) { sb = new HashSet<ulong>(); _links[kb] = sb; }
        sa.Add(b);
        sb.Add(a);
    }

    public IEnumerable<ulong> LinkedChannels(ulong secretId, ulong channelId)
    {
        var visited = new HashSet<ulong>();
        var queue = new Queue<ulong>();
        queue.Enqueue(channelId);
        while (queue.Count > 0)
        {
            var curr = queue.Dequeue();
            if (!visited.Add(curr)) continue;
            if (_links.TryGetValue((secretId, curr), out var nbrs))
            {
                foreach (var n in nbrs)
                    if (!visited.Contains(n)) queue.Enqueue(n);
            }
        }
        return visited;
    }
}

internal sealed class InMemorySecretStore : ISecretStore
{
    private readonly Dictionary<(ulong, ulong, SecretKind), SecretValue> _data = new();

    /// <summary>Every <see cref="LoadMany"/> call, in order.</summary>
    public List<(ulong SecretId, ulong[] ChannelIds, SecretKind Kind)> LoadManyCalls { get; } = new();

    /// <summary>
    /// Channels whose <see cref="SecretKind.SharedKey"/> requests are answered
    /// with a record of kind <see cref="SecretKind.PairingSecret"/>.
    /// </summary>
    public HashSet<ulong> PairingSecretFor { get; } = new();

    public SecretValue? Load(ulong secretId, ulong channelId, SecretKind kind)
    {
        if (!_data.TryGetValue((secretId, channelId, kind), out var v)) return null;
        return kind == SecretKind.SharedKey && PairingSecretFor.Contains(channelId)
            ? v with { Kind = SecretKind.PairingSecret }
            : v;
    }

    public IReadOnlyList<SecretValue?> LoadMany(ulong secretId, ulong[] channelIds, SecretKind kind)
    {
        LoadManyCalls.Add((secretId, channelIds, kind));
        return channelIds.Select(c => Load(secretId, c, kind)).ToList();
    }

    public void Save(ulong secretId, ulong channelId, SecretValue value) =>
        _data[(secretId, channelId, value.Kind)] = value;

    public void SaveMany(ulong secretId, IReadOnlyList<(ulong ChannelId, SecretValue Value)> entries)
    {
        foreach (var (channelId, value) in entries)
            Save(secretId, channelId, value);
    }

    public void Remove(ulong secretId, ulong channelId, SecretKind kind) =>
        _data.Remove((secretId, channelId, kind));

    public void RemoveMany(ulong secretId, IReadOnlyList<(ulong ChannelId, SecretKind Kind)> entries)
    {
        foreach (var (channelId, kind) in entries)
            Remove(secretId, channelId, kind);
    }
}

/// <summary>
/// Keyed by <c>(secretId, channelId, version)</c>. Tracks an optional
/// per-<c>secretId</c> <c>OwnerVersion</c> surfaced via
/// <see cref="LatestVersion"/>.
/// </summary>
internal sealed class InMemoryShareStore : IShareStore
{
    private readonly Dictionary<(ulong, ulong, uint), Share> _data = new();
    private readonly Dictionary<ulong, uint> _ownerVersions = new();

    public IEnumerable<Share> Load(ulong secretId, ulong channelId, uint[] versions)
    {
        var filter = versions.Length == 0 ? null : new HashSet<uint>(versions);
        return _data
            .Where(kv => kv.Key.Item1 == secretId && kv.Key.Item2 == channelId &&
                          (filter is null || filter.Contains(kv.Key.Item3)))
            .Select(kv => kv.Value)
            .ToArray();
    }

    public IEnumerable<(ulong ChannelId, Share Share)> LoadMany(ulong secretId, ulong[] channelIds, uint[] versions)
    {
        var cset = new HashSet<ulong>(channelIds);
        var filter = versions.Length == 0 ? null : new HashSet<uint>(versions);
        return _data
            .Where(kv => kv.Key.Item1 == secretId && cset.Contains(kv.Key.Item2) &&
                          (filter is null || filter.Contains(kv.Key.Item3)))
            .Select(kv => (kv.Key.Item2, kv.Value))
            .ToArray();
    }

    public IEnumerable<Share> LoadAll(ulong secretId, ulong[] channelIds)
    {
        var cset = new HashSet<ulong>(channelIds);
        return _data
            .Where(kv => kv.Key.Item1 == secretId && cset.Contains(kv.Key.Item2))
            .Select(kv => kv.Value)
            .ToArray();
    }

    public uint? LatestVersion(ulong secretId) =>
        _ownerVersions.TryGetValue(secretId, out var v) ? v : null;

    /// <summary>Refuse with <c>TooFrequent</c>, the way an app's rate limit would.</summary>
    public bool RefuseSaves { get; set; }

    public bool RefuseVerifications { get; set; }

    /// <summary>Fail every save, the way an unavailable storage backend would.</summary>
    public bool FailSaves { get; set; }

    public void Save(ulong secretId, ulong channelId, Share share)
    {
        if (RefuseSaves) throw new ShareStoreRefusedException(ShareStoreRefusal.TooFrequent);
        if (FailSaves) throw new InvalidOperationException("share backend unavailable");
        _data[(secretId, channelId, share.Version)] = share;
    }

    public void SaveMany(ulong secretId, IReadOnlyList<(ulong ChannelId, Share Share)> entries)
    {
        foreach (var (channelId, share) in entries)
            Save(secretId, channelId, share);
    }

    /// <summary>Fail the next <see cref="RemoveChannel"/>, once.</summary>
    public bool FailNextRemoveChannel { get; set; }

    public void RemoveChannel(ulong secretId, ulong channelId)
    {
        if (FailNextRemoveChannel)
        {
            FailNextRemoveChannel = false;
            throw new InvalidOperationException("share backend unavailable");
        }
        var keys = _data.Keys
            .Where(k => k.Item1 == secretId && k.Item2 == channelId)
            .ToList();
        foreach (var k in keys) _data.Remove(k);
    }

    public List<(ulong SecretId, ulong ChannelId, uint[] Versions)> RemoveVersionsCalls { get; } = new();

    public void RemoveVersions(ulong secretId, ulong channelId, uint[] versions)
    {
        RemoveVersionsCalls.Add((secretId, channelId, versions));
        foreach (var v in versions) _data.Remove((secretId, channelId, v));
    }

    public void RemoveVersionsMany(ulong secretId, IReadOnlyList<(ulong ChannelId, uint[] Versions)> entries)
    {
        foreach (var (channelId, versions) in entries)
        {
            RemoveVersionsCalls.Add((secretId, channelId, versions));
            foreach (var v in versions) _data.Remove((secretId, channelId, v));
        }
    }

    public void RecordVerification(ulong secretId, ulong channelId, uint version)
    {
        if (RefuseVerifications) throw new ShareStoreRefusedException(ShareStoreRefusal.TooFrequent);
    }

    public uint[] StoredVersions(ulong secretId) =>
        _data.Keys.Where(k => k.Item1 == secretId).Select(k => k.Item3).Distinct().OrderBy(v => v).ToArray();

    public void SetOwnerVersion(ulong secretId, uint version) =>
        _ownerVersions[secretId] = version;
}

/// <summary>
/// Keyed by <c>secretId</c>. Holds at most one
/// <see cref="UserSecrets"/> per id — the most recent
/// <c>start(ProtectSecret)</c> snapshot.
/// </summary>
internal sealed class InMemoryUserSecretStore : IUserSecretStore
{
    private readonly Dictionary<ulong, UserSecrets> _data = new();

    public UserSecrets? LoadLatest(ulong secretId) =>
        _data.TryGetValue(secretId, out var v) ? v : null;

    public void SaveLatest(ulong secretId, UserSecrets value) =>
        _data[secretId] = value;

    public void Remove(ulong secretId) => _data.Remove(secretId);
}

/// <summary>
/// Keyed by <c>(secretId, StateKey)</c>. Holds the full
/// <see cref="StateItem"/> payload — same load-modify-save contract as
/// the Rust-side in-memory implementation.
/// </summary>
internal sealed class InMemoryStateStore : IStateStore
{
    private readonly Dictionary<(ulong, StateKey), StateItem> _data = new();

    /// <summary>Every key the library passed to <see cref="Load"/> or <see cref="Remove"/>.</summary>
    public readonly List<StateKey> RequestedKeys = new();

    public void Save(ulong secretId, StateItem item) =>
        _data[(secretId, item.Key())] = item;

    public void SaveMany(ulong secretId, IReadOnlyList<StateItem> items)
    {
        foreach (var item in items)
            Save(secretId, item);
    }

    public StateItem? Load(ulong secretId, StateKey key)
    {
        RequestedKeys.Add(key);
        return _data.TryGetValue((secretId, key), out var v) ? v : null;
    }

    public bool Remove(ulong secretId, StateKey key)
    {
        RequestedKeys.Add(key);
        return _data.Remove((secretId, key));
    }

    public void RemoveMany(ulong secretId, IReadOnlyList<StateKey> keys)
    {
        foreach (var key in keys)
            Remove(secretId, key);
    }

    public IEnumerable<StateItem> LoadAll(ulong secretId, StateKind kind) =>
        _data
            .Where(kv => kv.Key.Item1 == secretId && kv.Key.Item2.Kind == kind)
            .Select(kv => kv.Value)
            .ToArray();
}

/// <summary>
/// Captures every outbound message in <see cref="Outbox"/> so tests can
/// hand-pump envelopes to the peer's
/// <see cref="DeRec.Library.Orchestrator.DeRecProtocol.ProcessAsync"/>.
/// </summary>
internal sealed class RecordingTransport : ITransport
{
    public readonly List<(string Uri, int Protocol, byte[] Bytes)> Outbox = new();

    /// <summary>
    /// Endpoints whose sends fail, the way a broken link to one peer would,
    /// while every other peer stays reachable.
    /// </summary>
    public readonly HashSet<string> FailingUris = new();

    /// <summary>
    /// Endpoints whose sends deliver the message and still fail, the way a
    /// send that timed out after the peer received it does.
    /// </summary>
    public readonly HashSet<string> DeliveredButFailingUris = new();

    /// <summary>How many endpoints each <see cref="Send"/> was offered, in send order.</summary>
    public readonly List<int> Offered = new();

    /// <summary>
    /// The library hands over every endpoint the peer advertised, filtered
    /// but unranked, and delivery to any one of them is success. A real
    /// transport would try them in order and fall back; recording the first
    /// is enough for an in-memory double.
    /// </summary>
    public void Send(IReadOnlyList<TransportProtocol> endpoints, byte[] message)
    {
        Offered.Add(endpoints.Count);
        if (endpoints.Count == 0)
            throw new InvalidOperationException("transport: Send called with no endpoints");
        if (FailingUris.Contains(endpoints[0].Uri))
            throw new InvalidOperationException($"transport: simulated failure sending to {endpoints[0].Uri}");
        Outbox.Add((endpoints[0].Uri, (int)endpoints[0].Protocol, message));
        if (DeliveredButFailingUris.Contains(endpoints[0].Uri))
            throw new InvalidOperationException($"transport: simulated failure after delivering to {endpoints[0].Uri}");
    }

    public List<(string Uri, int Protocol, byte[] Bytes)> DrainAll()
    {
        var copy = new List<(string, int, byte[])>(Outbox);
        Outbox.Clear();
        return copy;
    }

    /// <summary>How many endpoints each send since the last call was offered.</summary>
    public List<int> TakeOffered()
    {
        var copy = new List<int>(Offered);
        Offered.Clear();
        return copy;
    }

    public byte[] DrainOne()
    {
        if (Outbox.Count != 1)
            throw new InvalidOperationException(
                $"expected exactly one outbound message, got {Outbox.Count}");
        var msg = Outbox[0].Bytes;
        Outbox.Clear();
        return msg;
    }
}

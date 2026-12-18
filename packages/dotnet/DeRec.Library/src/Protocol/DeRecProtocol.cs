// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

using DeRec.Library.Native;
using NP = DeRec.Library.Native.Protocol;
using LibPairing = DeRec.Library.Primitives.Pairing;

namespace DeRec.Library.Orchestrator;

/// <summary>
/// Managed wrapper around the FFI <c>DeRecProtocol</c> handle. Each
/// instance owns an opaque pointer + a set of pinned managed delegates
/// that satisfy the store/transport trait callbacks on the Rust side.
///
/// Not thread-safe — callers MUST NOT invoke multiple methods on the
/// same instance concurrently.
/// </summary>
public sealed class DeRecProtocol : IDisposable
{
    private IntPtr _handle;

    // GC roots for managed delegates — must outlive the handle.
    // ReSharper disable NotAccessedField.Local
    private readonly NP.ChannelStoreLoadDelegate _channelLoad;
    private readonly NP.ChannelStoreSaveDelegate _channelSave;
    private readonly NP.ChannelStoreSaveManyDelegate _channelSaveMany;
    private readonly NP.ChannelStoreRemoveDelegate _channelRemove;
    private readonly NP.ChannelStoreRemoveManyDelegate _channelRemoveMany;
    private readonly NP.ChannelStoreListDelegate _channelListHelpers;
    private readonly NP.ChannelStoreListDelegate _channelListReplicas;
    private readonly NP.ChannelStoreLinkDelegate _channelLink;
    private readonly NP.ChannelStoreLinkedDelegate _channelLinked;
    private readonly NP.FreeBufferDelegate _channelFreeBuffer;
    private readonly NP.SecretStoreLoadDelegate _secretLoad;
    private readonly NP.SecretStoreLoadManyDelegate _secretLoadMany;
    private readonly NP.SecretStoreSaveDelegate _secretSave;
    private readonly NP.SecretStoreSaveManyDelegate _secretSaveMany;
    private readonly NP.SecretStoreRemoveDelegate _secretRemove;
    private readonly NP.SecretStoreRemoveManyDelegate _secretRemoveMany;
    private readonly NP.FreeBufferDelegate _secretFreeBuffer;
    private readonly NP.ShareStoreLoadDelegate _shareLoad;
    private readonly NP.ShareStoreLoadManyDelegate _shareLoadMany;
    private readonly NP.ShareStoreLoadAllDelegate _shareLoadAll;
    private readonly NP.ShareStoreLatestVersionDelegate _shareLatest;
    private readonly NP.ShareStoreSaveDelegate _shareSave;
    private readonly NP.ShareStoreSaveManyDelegate _shareSaveMany;
    private readonly NP.ShareStoreRemoveChannelDelegate _shareRemoveChannel;
    private readonly NP.ShareStoreRemoveVersionsDelegate _shareRemoveVersions;
    private readonly NP.ShareStoreRemoveVersionsManyDelegate _shareRemoveVersionsMany;
    private readonly NP.ShareStoreRecordVerificationDelegate _shareRecordVerification;
    private readonly NP.FreeBufferDelegate _shareFreeBuffer;
    private readonly NP.UserSecretStoreLoadLatestDelegate _userSecretLoadLatest;
    private readonly NP.UserSecretStoreSaveLatestDelegate _userSecretSaveLatest;
    private readonly NP.UserSecretStoreRemoveDelegate _userSecretRemove;
    private readonly NP.FreeBufferDelegate _userSecretFreeBuffer;
    private readonly NP.StateStoreSaveDelegate _stateSave;
    private readonly NP.StateStoreSaveManyDelegate _stateSaveMany;
    private readonly NP.StateStoreLoadDelegate _stateLoad;
    private readonly NP.StateStoreRemoveDelegate _stateRemove;
    private readonly NP.StateStoreRemoveManyDelegate _stateRemoveMany;
    private readonly NP.StateStoreLoadAllDelegate _stateLoadAll;
    private readonly NP.FreeBufferDelegate _stateFreeBuffer;
    private readonly NP.TransportSendDelegate _transportSend;
    private readonly NP.CommunicationInfoValidatorValidateDelegate _communicationInfoValidatorValidate;
    private readonly NP.FreeBufferDelegate _communicationInfoValidatorFreeBuffer;
    // ReSharper restore NotAccessedField.Local

    // Strong refs so the store/transport interfaces outlive any callback.
    private readonly IChannelStore _channelStore;
    private readonly ISecretStore _secretStore;
    // ReSharper disable PrivateFieldCanBeConvertedToLocalVariable
    private readonly IShareStore _shareStore;
    private readonly IUserSecretStore _userSecretStore;
    private readonly IStateStore _stateStore;
    private readonly ITransport _transport;
    // ReSharper restore PrivateFieldCanBeConvertedToLocalVariable
    // The installed validator, or null when none is.
    private ICommunicationInfoValidator? _communicationInfoValidator;

    private static JsonSerializerOptions JsonOpts => DeRecJsonOptions.Wire;

    /// <summary>
    /// Identifier of the single secret this protocol instance manages.
    /// Set at construction via <see cref="DeRecProtocolBuilder"/>.
    /// </summary>
    public ulong SecretId { get; }

    /// <summary>
    /// Construct a protocol instance. Internal — callers go through
    /// <see cref="DeRecProtocolBuilder"/> so the surface stays in step
    /// with the Rust / JS SDK builders.
    /// </summary>
    internal DeRecProtocol(
        ulong secretId,
        IChannelStore? channelStore,
        IShareStore? shareStore,
        ISecretStore? secretStore,
        IUserSecretStore? userSecretStore,
        IStateStore? stateStore,
        ITransport? transport,
        ICommunicationInfoValidator? communicationInfoValidator,
        DeRecProtocolConfig config)
    {
        SecretId = secretId;
        _channelStore = channelStore!;
        _shareStore = shareStore!;
        _secretStore = secretStore!;
        _userSecretStore = userSecretStore!;
        _stateStore = stateStore!;
        _transport = transport!;
        _communicationInfoValidator = communicationInfoValidator;

        _channelLoad = ChannelLoadImpl;
        _channelSave = ChannelSaveImpl;
        _channelSaveMany = ChannelSaveManyImpl;
        _channelRemove = ChannelRemoveImpl;
        _channelRemoveMany = ChannelRemoveManyImpl;
        _channelListHelpers = ChannelListHelpersImpl;
        _channelListReplicas = ChannelListReplicasImpl;
        _channelLink = ChannelLinkImpl;
        _channelLinked = ChannelLinkedImpl;
        _channelFreeBuffer = FreeBufferImpl;

        _secretLoad = SecretLoadImpl;
        _secretLoadMany = SecretLoadManyImpl;
        _secretSave = SecretSaveImpl;
        _secretSaveMany = SecretSaveManyImpl;
        _secretRemove = SecretRemoveImpl;
        _secretRemoveMany = SecretRemoveManyImpl;
        _secretFreeBuffer = FreeBufferImpl;

        _shareLoad = ShareLoadImpl;
        _shareLoadMany = ShareLoadManyImpl;
        _shareLoadAll = ShareLoadAllImpl;
        _shareLatest = ShareLatestVersionImpl;
        _shareSave = ShareSaveImpl;
        _shareSaveMany = ShareSaveManyImpl;
        _shareRemoveChannel = ShareRemoveChannelImpl;
        _shareRemoveVersions = ShareRemoveVersionsImpl;
        _shareRemoveVersionsMany = ShareRemoveVersionsManyImpl;
        _shareRecordVerification = ShareRecordVerificationImpl;
        _shareFreeBuffer = FreeBufferImpl;

        _userSecretLoadLatest = UserSecretLoadLatestImpl;
        _userSecretSaveLatest = UserSecretSaveLatestImpl;
        _userSecretRemove = UserSecretRemoveImpl;
        _userSecretFreeBuffer = FreeBufferImpl;

        _stateSave = StateSaveImpl;
        _stateSaveMany = StateSaveManyImpl;
        _stateLoad = StateLoadImpl;
        _stateRemove = StateRemoveImpl;
        _stateRemoveMany = StateRemoveManyImpl;
        _stateLoadAll = StateLoadAllImpl;
        _stateFreeBuffer = FreeBufferImpl;

        _transportSend = TransportSendImpl;

        _communicationInfoValidatorValidate = CommunicationInfoValidatorValidateImpl;
        _communicationInfoValidatorFreeBuffer = FreeBufferImpl;

        var channelCb = new NP.ChannelStoreCallbacks
        {
            UserData = IntPtr.Zero,
            Load = Marshal.GetFunctionPointerForDelegate(_channelLoad),
            Save = Marshal.GetFunctionPointerForDelegate(_channelSave),
            SaveMany = Marshal.GetFunctionPointerForDelegate(_channelSaveMany),
            Remove = Marshal.GetFunctionPointerForDelegate(_channelRemove),
            RemoveMany = Marshal.GetFunctionPointerForDelegate(_channelRemoveMany),
            ListHelpers = Marshal.GetFunctionPointerForDelegate(_channelListHelpers),
            ListReplicas = Marshal.GetFunctionPointerForDelegate(_channelListReplicas),
            LinkChannel = Marshal.GetFunctionPointerForDelegate(_channelLink),
            LinkedChannels = Marshal.GetFunctionPointerForDelegate(_channelLinked),
            FreeBuffer = Marshal.GetFunctionPointerForDelegate(_channelFreeBuffer),
        };
        var secretCb = new NP.SecretStoreCallbacks
        {
            UserData = IntPtr.Zero,
            Load = Marshal.GetFunctionPointerForDelegate(_secretLoad),
            LoadMany = Marshal.GetFunctionPointerForDelegate(_secretLoadMany),
            Save = Marshal.GetFunctionPointerForDelegate(_secretSave),
            SaveMany = Marshal.GetFunctionPointerForDelegate(_secretSaveMany),
            Remove = Marshal.GetFunctionPointerForDelegate(_secretRemove),
            RemoveMany = Marshal.GetFunctionPointerForDelegate(_secretRemoveMany),
            FreeBuffer = Marshal.GetFunctionPointerForDelegate(_secretFreeBuffer),
        };
        var shareCb = new NP.ShareStoreCallbacks
        {
            UserData = IntPtr.Zero,
            Load = Marshal.GetFunctionPointerForDelegate(_shareLoad),
            LoadMany = Marshal.GetFunctionPointerForDelegate(_shareLoadMany),
            LoadAll = Marshal.GetFunctionPointerForDelegate(_shareLoadAll),
            LatestVersion = Marshal.GetFunctionPointerForDelegate(_shareLatest),
            Save = Marshal.GetFunctionPointerForDelegate(_shareSave),
            SaveMany = Marshal.GetFunctionPointerForDelegate(_shareSaveMany),
            RemoveChannel = Marshal.GetFunctionPointerForDelegate(_shareRemoveChannel),
            RemoveVersions = Marshal.GetFunctionPointerForDelegate(_shareRemoveVersions),
            RemoveVersionsMany = Marshal.GetFunctionPointerForDelegate(_shareRemoveVersionsMany),
            RecordVerification = Marshal.GetFunctionPointerForDelegate(_shareRecordVerification),
            FreeBuffer = Marshal.GetFunctionPointerForDelegate(_shareFreeBuffer),
        };
        var userSecretCb = new NP.UserSecretStoreCallbacks
        {
            UserData = IntPtr.Zero,
            LoadLatest = Marshal.GetFunctionPointerForDelegate(_userSecretLoadLatest),
            SaveLatest = Marshal.GetFunctionPointerForDelegate(_userSecretSaveLatest),
            Remove = Marshal.GetFunctionPointerForDelegate(_userSecretRemove),
            FreeBuffer = Marshal.GetFunctionPointerForDelegate(_userSecretFreeBuffer),
        };
        var stateCb = new NP.StateStoreCallbacks
        {
            UserData = IntPtr.Zero,
            Save = Marshal.GetFunctionPointerForDelegate(_stateSave),
            SaveMany = Marshal.GetFunctionPointerForDelegate(_stateSaveMany),
            Load = Marshal.GetFunctionPointerForDelegate(_stateLoad),
            Remove = Marshal.GetFunctionPointerForDelegate(_stateRemove),
            RemoveMany = Marshal.GetFunctionPointerForDelegate(_stateRemoveMany),
            LoadAll = Marshal.GetFunctionPointerForDelegate(_stateLoadAll),
            FreeBuffer = Marshal.GetFunctionPointerForDelegate(_stateFreeBuffer),
        };
        var transportCb = new NP.TransportCallbacks
        {
            UserData = IntPtr.Zero,
            Send = Marshal.GetFunctionPointerForDelegate(_transportSend),
        };
        var validatorCb = CommunicationInfoValidatorCallbacks();

        // The canonical config JSON plus `secret_id`, which is per instance
        // and travels beside the config rather than inside it.
        var configJson = JsonSerializer.SerializeToNode(config, JsonOpts)!.AsObject();
        configJson["secret_id"] = secretId.ToString(System.Globalization.CultureInfo.InvariantCulture);
        byte[] configJsonBytes = JsonSerializer.SerializeToUtf8Bytes(configJson, JsonOpts);

        // An unset store or transport crosses as a null table; the library
        // refuses it with its own error.
        NP.DeRecProtocolNewResult result;
        unsafe
        {
            result = NP.derec_protocol_new(
                configJsonBytes, (UIntPtr)configJsonBytes.Length,
                // communication_info travels in configJsonBytes; the proto buffer stays empty.
                null, UIntPtr.Zero,
                channelStore is null ? null : &channelCb,
                secretStore is null ? null : &secretCb,
                shareStore is null ? null : &shareCb,
                userSecretStore is null ? null : &userSecretCb,
                stateStore is null ? null : &stateCb,
                transport is null ? null : &transportCb,
                communicationInfoValidator is null ? null : &validatorCb);
        }

        ThrowOnError(result.Error);
        _handle = result.Handle;
        if (_handle == IntPtr.Zero)
            throw new InvalidOperationException("derec_protocol_new returned a null handle without error.");
    }

    /// <summary>
    /// Derive the human-readable fingerprint for a paired channel — see
    /// <see cref="DeRecProtocol"/> on the Rust side for the canonical
    /// docs. Both sides of a replica pair derive the same fingerprint
    /// from the shared key.
    /// </summary>
    public Task<string> GetFingerprintAsync(ulong channelId)
    {
        EnsureNotDisposed();
        return Task.Run(() =>
        {
            var result = NP.derec_protocol_get_fingerprint(_handle, channelId);
            try
            {
                ThrowOnError(result.Error);
                if (result.Fingerprint == IntPtr.Zero)
                    throw new InvalidOperationException("get_fingerprint returned null without an error.");
                return Marshal.PtrToStringUTF8(result.Fingerprint)
                    ?? throw new InvalidOperationException("get_fingerprint returned an invalid UTF-8 string.");
            }
            finally
            {
                if (result.Fingerprint != IntPtr.Zero)
                    DeRec.Library.Native.Utils.derec_free_string(result.Fingerprint);
            }
        });
    }

    /// <summary>
    /// Verify <paramref name="fingerprint"/> against the locally-derived
    /// one. On match, transitions the channel from <c>Pending</c> to
    /// <c>Paired</c>.
    /// <para>
    /// A mismatch throws <see cref="DeRecException"/> with
    /// <see cref="DeRecCode.FingerprintMismatch"/> — a possible
    /// man-in-the-middle. A <c>Pending</c> pairing is revoked: its records,
    /// channel key and pairing material are deleted, so pair again. A channel
    /// already <c>Paired</c> is left as it is.
    /// </para>
    /// <para>
    /// On a replica destination, confirming is also the decision to adopt
    /// the group's vault: the source's publish is then installed as it
    /// arrives, with no further prompt. Ask the user before calling this; to
    /// decline, never confirm: expired-channel cleanup removes the channel
    /// and its key.
    /// </para>
    /// <para>
    /// On a promotion the current snapshot is published to the promoted peer,
    /// reusing the stored helper weights. If one is no longer valid under the
    /// current threshold, that publish fails with
    /// <see cref="DeRecCode.InvalidWeight"/> before anything is sent and this
    /// throws. The promotion stands: calling this again succeeds and
    /// publishes nothing, so call <see cref="StartAsync"/> with
    /// <see cref="ProtectSecretParams"/> and valid weights to reach the
    /// promoted peer.
    /// </para>
    /// </summary>
    public Task VerifyFingerprintAsync(ulong channelId, string fingerprint)
    {
        EnsureNotDisposed();
        ArgumentNullException.ThrowIfNull(fingerprint);
        byte[] fpBytes = Encoding.UTF8.GetBytes(fingerprint);
        return Task.Run(() =>
        {
            var err = NP.derec_protocol_verify_fingerprint(_handle, channelId, fpBytes, (UIntPtr)fpBytes.Length);
            ThrowOnError(err);
        });
    }

    /// <summary>
    /// Remove <c>Pending</c> channels older than <paramref name="olderThanSecs"/>,
    /// along with their channel keys and pairing keys, and return the ids
    /// removed.
    /// </summary>
    /// <remarks>
    /// Independent of the cleanup policy the protocol was constructed with —
    /// this sweeps at the threshold given even when that policy is disabled.
    /// The age comparison is strict, so a channel created within the current
    /// second survives even <c>0</c>.
    /// </remarks>
    public Task<IReadOnlyList<ulong>> RemoveExpiredChannelsAsync(ulong olderThanSecs)
    {
        EnsureNotDisposed();
        return Task.Run<IReadOnlyList<ulong>>(() =>
        {
            var result = NP.derec_protocol_remove_expired_channels(_handle, olderThanSecs);
            try
            {
                ThrowOnError(result.Error);
                byte[] json = DeRec.Library.Utils.CopyBuffer(result.Channels);
                var ids = JsonSerializer.Deserialize<List<string>>(json, JsonOpts)
                    ?? new List<string>();
                return ids.ConvertAll(id =>
                    ulong.Parse(id, System.Globalization.CultureInfo.InvariantCulture));
            }
            finally
            {
                DeRec.Library.Utils.FreeBuffer(result.Channels);
            }
        });
    }

    /// <summary>
    /// Generate an out-of-band contact message used to bootstrap pairing.
    /// Single entry point for all three <see cref="ContactMode"/> variants.
    /// </summary>
    /// <param name="channelId"><c>null</c> lets the library mint a random id;
    /// otherwise the supplied value is used verbatim.</param>
    /// <param name="contactMode">Mode-selects how the initiator's public
    /// pairing material is delivered.</param>
    /// <param name="nonce"><c>null</c> lets the library generate a fresh
    /// cryptographically-random <c>ulong</c>. Required for
    /// <see cref="ContactMode.NoKeys"/> where callers typically pick a small
    /// human-typable value; also valid on the other modes if the app wants
    /// deterministic control.</param>
    public Task<byte[]> CreateContactAsync(
        ulong? channelId,
        ContactMode contactMode,
        ulong? nonce = null)
    {
        EnsureNotDisposed();
        uint has = channelId.HasValue ? 1u : 0u;
        ulong id = channelId ?? 0ul;
        uint hasNonce = nonce.HasValue ? 1u : 0u;
        ulong nonceValue = nonce ?? 0ul;
        return Task.Run(() =>
        {
            var result = NP.derec_protocol_create_contact(
                _handle,
                has,
                id,
                (int)contactMode,
                hasNonce,
                nonceValue);
            try
            {
                ThrowOnError(result.Error);
                return DeRec.Library.Utils.CopyBuffer(result.ContactWireBytes);
            }
            finally
            {
                DeRec.Library.Utils.FreeBuffer(result.ContactWireBytes);
            }
        });
    }

    /// <summary>
    /// Kick off a new flow. Returns the per-target
    /// <c>*Started</c> / <c>*Failed</c> events describing what was
    /// dispatched — for <see cref="FlowKind.Pairing"/> a single
    /// <see cref="PairingStartedEvent"/> (its <c>ChannelId</c> is the
    /// freshly minted long-term id); for fan-out flows one event per
    /// targeted channel.
    /// </summary>
    public Task<IReadOnlyList<DeRecEvent>> StartAsync(FlowKind flowKind, object @params)
    {
        EnsureNotDisposed();
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(@params, JsonOpts);
        return Task.Run<IReadOnlyList<DeRecEvent>>(() =>
        {
            var result = NP.derec_protocol_start(_handle, (uint)flowKind, json, (UIntPtr)json.Length);
            try
            {
                ThrowOnError(result.Error);
                byte[] eventsJson = DeRec.Library.Utils.CopyBuffer(result.EventsJson);
                return JsonSerializer.Deserialize<List<DeRecEvent>>(eventsJson, JsonOpts)
                    ?? new List<DeRecEvent>();
            }
            finally
            {
                DeRec.Library.Utils.FreeBuffer(result.EventsJson);
            }
        });
    }

    /// <summary>
    /// Accept a pending action from an <see cref="ActionRequiredEvent"/>.
    /// Pass the action bytes from the event verbatim; the orchestrator
    /// resumes whichever flow was suspended and returns the resulting
    /// event stream (e.g. <see cref="PairingCompletedEvent"/>).
    /// </summary>
    /// <remarks>
    /// When the action completes a pairing, the publish that follows reuses
    /// the stored helper weights. If one is no longer valid under the round's
    /// threshold, that publish fails with <see cref="DeRecCode.InvalidWeight"/>
    /// before anything is sent and this throws: the pairing has completed and
    /// its response was sent, but the <see cref="PairingCompletedEvent"/> is
    /// not returned. Call <see cref="StartAsync"/> with
    /// <see cref="ProtectSecretParams"/> and valid weights to publish.
    /// </remarks>
    public Task<IReadOnlyList<DeRecEvent>> AcceptAsync(byte[] actionBytes)
    {
        EnsureNotDisposed();
        return Task.Run<IReadOnlyList<DeRecEvent>>(() =>
        {
            var result = NP.derec_protocol_accept(_handle, actionBytes, (UIntPtr)actionBytes.Length);
            try
            {
                ThrowOnError(result.Error);
                byte[] json = DeRec.Library.Utils.CopyBuffer(result.EventsJson);
                return JsonSerializer.Deserialize<List<DeRecEvent>>(json, JsonOpts)
                    ?? new List<DeRecEvent>();
            }
            finally
            {
                DeRec.Library.Utils.FreeBuffer(result.EventsJson);
            }
        });
    }

    /// <summary>
    /// Reject a pending action with a status + memo. <paramref name="status"/>
    /// is the <c>StatusEnum</c> the peer receives in the response. The action
    /// is the bytes of an <see cref="ActionRequiredEvent"/>, or of a
    /// <see cref="RequestFailedEvent"/> whose request was not answered; the
    /// latter sends that request's one response. Resolve each token once: the
    /// library is stateless, so rejecting the same token twice sends two
    /// responses.
    /// </summary>
    public Task RejectAsync(byte[] actionBytes, Org.Derecalliance.Derec.Protobuf.StatusEnum status, string memo)
    {
        EnsureNotDisposed();
        byte[]? memoBytes = string.IsNullOrEmpty(memo) ? null : Encoding.UTF8.GetBytes(memo);
        UIntPtr memoLen = (UIntPtr)(memoBytes?.Length ?? 0);
        return Task.Run(() =>
        {
            var err = NP.derec_protocol_reject(
                _handle, actionBytes, (UIntPtr)actionBytes.Length,
                (int)status, memoBytes, memoLen);
            ThrowOnError(err);
        });
    }

    /// <summary>
    /// Process an inbound envelope. Returns every <see cref="DeRecEvent"/>
    /// the orchestrator emits while handling it.
    /// </summary>
    /// <exception cref="DeRecException">
    /// The message failed. <see cref="DeRecException.ChannelId"/> names the
    /// channel it arrived on, and <see cref="DeRecException.Events"/> carries
    /// the events produced before the failure, which are not reported again.
    /// </exception>
    public Task<IReadOnlyList<DeRecEvent>> ProcessAsync(byte[] message)
    {
        EnsureNotDisposed();
        return Task.Run<IReadOnlyList<DeRecEvent>>(() =>
        {
            var result = NP.derec_protocol_process(_handle, message, (UIntPtr)message.Length);
            try
            {
                byte[] json = DeRec.Library.Utils.CopyBuffer(result.EventsJson);
                var events = json.Length == 0
                    ? new List<DeRecEvent>()
                    : JsonSerializer.Deserialize<List<DeRecEvent>>(json, JsonOpts) ?? new List<DeRecEvent>();
                DeRec.Library.Utils.ThrowIfError(
                    result.Error,
                    channelId: result.HasChannelId ? result.ChannelId : null,
                    events: events);
                return events;
            }
            finally
            {
                DeRec.Library.Utils.FreeBuffer(result.EventsJson);
            }
        });
    }

    /// <summary>
    /// Advance time-driven state without an inbound message.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Timeouts are otherwise only evaluated by <see cref="ProcessAsync"/>, so
    /// a publish whose helpers all go quiet has nothing left to close it: the
    /// round stays open and no <c>SharingComplete</c> is ever raised. A
    /// recovery waiting on a silent helper is likewise decided only here once
    /// its timeout has passed. Call this from a scheduler — a timer, a hosted background service, a cron
    /// trigger — at an interval shorter than the configured timeout.
    /// </para>
    /// <para>
    /// Safe to call at any time; with nothing in flight it returns an empty
    /// list. It mutates the same round state an inbound response does, so it
    /// must be serialized against <see cref="ProcessAsync"/> for the same
    /// <c>secret_id</c>.
    /// </para>
    /// </remarks>
    public Task<IReadOnlyList<DeRecEvent>> TickAsync()
    {
        EnsureNotDisposed();
        return Task.Run<IReadOnlyList<DeRecEvent>>(() =>
        {
            var result = NP.derec_protocol_tick(_handle);
            try
            {
                ThrowOnError(result.Error);
                byte[] json = DeRec.Library.Utils.CopyBuffer(result.EventsJson);
                return JsonSerializer.Deserialize<List<DeRecEvent>>(json, JsonOpts)
                    ?? new List<DeRecEvent>();
            }
            finally
            {
                DeRec.Library.Utils.FreeBuffer(result.EventsJson);
            }
        });
    }

    /// <summary>
    /// Rebuild this protocol's <c>secret_id</c> namespace from a recovered
    /// <see cref="Secret"/>. Mirrors the Rust <c>DeRecProtocol::restore</c>
    /// — see that method for the full contract. <paramref name="recoveredSecret"/>
    /// is the <see cref="Secret"/> carried by <see cref="SecretRecoveredEvent.Secret"/>;
    /// pass it verbatim. A helper or member whose transports list is empty
    /// gets no channel: it is reported as a <see cref="PeerNotRestoredEvent"/>
    /// in the returned list and the rest of the roster is restored. A
    /// helper's or member's <see cref="HelperInfo.CommunicationInfo"/> /
    /// <see cref="ReplicaInfo.CommunicationInfo"/> may be <c>null</c> or
    /// absent; both mean the same thing — no entries.
    /// <para>
    /// Restore never carries a recovered replica group forward: each member
    /// is reported as a <see cref="PeerNotRestoredEvent"/> with
    /// <see cref="NotRestoredReason.ReplicaGroupDropped"/>, in roster order,
    /// and the next publish goes out as a lone owner's. Devices the owner
    /// still has join again by pairing.
    /// </para>
    /// <para>
    /// Each pair in <paramref name="keepRecoveryChannels"/> keeps a recovery
    /// channel in place of its roster helper's old channel: the old channel
    /// is not written, and the recovery channel stays paired with its own
    /// endpoint and key, takes the roster entry's weight, and is not
    /// unpaired. Every other channel at no roster id whose peer is a helper
    /// is unpaired; a channel on which this device is a helper for another
    /// owner is left alone. Under <c>UnpairAck.Required</c> each one is
    /// unpairing until its helper answers (<c>ProcessAsync</c>) or the
    /// acknowledgement window elapses (<c>TickAsync</c>); a helper's refusal
    /// is reported as <see cref="UnpairRejectedEvent"/> and the channel is
    /// unpaired anyway. Only this device holds a recovery channel's key, while every
    /// lost device still holds the old one, so keeping it is what lets the
    /// owner cut the lost devices off: publish once on the kept channels,
    /// then retire each old channel with a linked unpair
    /// (<see cref="UnpairParams.LinkedChannelId"/>). Helpers not named in any
    /// pair are restored on their old channel; pass an empty list to keep
    /// none.
    /// </para>
    /// <para>
    /// Recovery and restore are separate steps on purpose:
    /// <see cref="SecretRecoveredEvent"/> writes nothing. Show the user what
    /// was recovered, or ask them, before calling this, which commits it to
    /// this device.
    /// </para>
    /// <para>
    /// <paramref name="version"/> is the version that was recovered and
    /// <paramref name="newestVersion"/> the newest one any helper reported in
    /// Discovery (<paramref name="version"/> itself when that is the newest).
    /// The next publish is <c>newestVersion + 1</c>: a helper ignores a
    /// version older than the newest it stores
    /// (<see cref="IgnoreReason.Superseded"/>). A
    /// <paramref name="newestVersion"/> below <paramref name="version"/> is
    /// <see cref="DeRecCode.InvalidInput"/>.
    /// </para>
    /// </summary>
    /// <exception cref="DeRecException">
    /// Thrown with <see cref="DeRecCode.AlreadyRestored"/>,
    /// <see cref="DeRecCode.RestoreConflict"/>, <see cref="DeRecCode.Invariant"/>,
    /// <see cref="DeRecCode.InvalidInput"/> (a <paramref name="newestVersion"/>
    /// below <paramref name="version"/>, or a pair in
    /// <paramref name="keepRecoveryChannels"/> naming a roster id that is not
    /// a helper in the roster, a recovery id that is not a paired channel to a
    /// helper outside the roster, or an id another pair names),
    /// or a store-category code on failure. On
    /// <see cref="DeRecCode.RestoreConflict"/>,
    /// <see cref="DeRecException.ConflictingChannelIds"/> lists the existing
    /// channels at ids restore is about to write; clear exactly those and
    /// retry.
    /// </exception>
    public Task<IReadOnlyList<DeRecEvent>> RestoreAsync(
        Secret recoveredSecret,
        uint version,
        uint newestVersion,
        IReadOnlyList<KeepRecoveryChannel> keepRecoveryChannels)
    {
        EnsureNotDisposed();
        var dto = new RestoreParamsDto
        {
            Version = version,
            NewestVersion = newestVersion,
            RecoveredSecret = recoveredSecret,
            KeepRecoveryChannels = keepRecoveryChannels,
        };
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(dto, JsonOpts);
        return Task.Run<IReadOnlyList<DeRecEvent>>(() =>
        {
            var result = NP.derec_protocol_restore(_handle, json, (UIntPtr)json.Length);
            try
            {
                DeRec.Library.Utils.ThrowIfError(
                    result.Error,
                    DeRec.Library.Utils.ParseChannelIdList(result.ConflictingChannelIdsJson));
                byte[] eventsJson = DeRec.Library.Utils.CopyBuffer(result.EventsJson);
                return JsonSerializer.Deserialize<List<DeRecEvent>>(eventsJson, JsonOpts)
                    ?? new List<DeRecEvent>();
            }
            finally
            {
                DeRec.Library.Utils.FreeBuffer(result.EventsJson);
                DeRec.Library.Utils.FreeBuffer(result.ConflictingChannelIdsJson);
            }
        });
    }

    private sealed record RestoreParamsDto
    {
        [JsonPropertyName("version")] public required uint Version { get; init; }
        [JsonPropertyName("newest_version")] public required uint NewestVersion { get; init; }
        [JsonPropertyName("recovered_secret")] public required Secret RecoveredSecret { get; init; }
        [JsonPropertyName("keep_recovery_channels")] public required IReadOnlyList<KeepRecoveryChannel> KeepRecoveryChannels { get; init; }
    }

    /// <summary>
    /// Replace this node's local <c>communication_info</c> map. Does
    /// not contact peers — follow up with
    /// <c>StartAsync(FlowKind.UpdateChannelInfo, ...)</c> to propagate.
    /// </summary>
    public void SetCommunicationInfo(Dictionary<string, string> info)
    {
        EnsureNotDisposed();
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(info, JsonOpts);
        var err = NP.derec_protocol_set_communication_info(_handle, json, (UIntPtr)json.Length);
        ThrowOnError(err);
    }

    /// <summary>
    /// Install, replace or, with <c>null</c>, remove the check on the
    /// communication info every peer sends — the runtime counterpart to
    /// <see cref="DeRecProtocolBuilder.WithCommunicationInfoValidator"/>. See
    /// <see cref="ICommunicationInfoValidator"/> for when it is called and
    /// what its answer does.
    /// </summary>
    public void SetCommunicationInfoValidator(ICommunicationInfoValidator? validator)
    {
        EnsureNotDisposed();
        DeRecError err;
        if (validator is null)
        {
            unsafe { err = NP.derec_protocol_set_communication_info_validator(_handle, null); }
            ThrowOnError(err);
            _communicationInfoValidator = null;
            return;
        }
        var previous = _communicationInfoValidator;
        _communicationInfoValidator = validator;
        var cb = CommunicationInfoValidatorCallbacks();
        unsafe { err = NP.derec_protocol_set_communication_info_validator(_handle, &cb); }
        if (err.Category != 0)
            _communicationInfoValidator = previous;
        ThrowOnError(err);
    }

    private NP.CommunicationInfoValidatorCallbacks CommunicationInfoValidatorCallbacks() => new()
    {
        UserData = IntPtr.Zero,
        Validate = Marshal.GetFunctionPointerForDelegate(_communicationInfoValidatorValidate),
        FreeBuffer = Marshal.GetFunctionPointerForDelegate(_communicationInfoValidatorFreeBuffer),
    };

    /// <summary>
    /// Replace every endpoint this node advertises, in preference order —
    /// the runtime counterpart to the <c>ownTransports</c> constructor
    /// argument.
    ///
    /// A node serves at most one endpoint per protocol, so this list is a
    /// preference order over distinct protocols. Two entries of the same
    /// protocol are rejected.
    /// </summary>
    /// <remarks>
    /// Every entry is validated before any is stored, so a malformed URI
    /// leaves the previous set intact. An empty list is rejected. IMPORTANT:
    /// keep the old endpoints operational during the changeover (see the
    /// Rust docs on the matching setter for the discipline).
    /// </remarks>
    public void SetOwnTransports(IReadOnlyList<TransportProtocol> transports)
    {
        EnsureNotDisposed();
        ArgumentNullException.ThrowIfNull(transports);
        var dto = transports.Select(t => new TransportOfferDto(t.Uri, (int)t.Protocol)).ToList();
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(dto, JsonOpts);
        var err = NP.derec_protocol_set_own_transports(_handle, json, (UIntPtr)json.Length);
        ThrowOnError(err);
    }

    /// <summary>
    /// The lowest protocol version this node advertises to its peers: the
    /// configured <see cref="DeRecProtocolBuilder.WithMinProtocolVersion"/>
    /// floor, raised to what the library itself supports.
    /// </summary>
    public ProtocolVersion EffectiveMinProtocolVersion()
    {
        EnsureNotDisposed();
        var result = DeRec.Library.Native.ProtocolVersion.derec_protocol_effective_min_protocol_version(_handle);
        ThrowOnError(result.Error);
        return new ProtocolVersion(result.Version.Major, result.Version.Minor);
    }

    public void Dispose()
    {
        if (_handle != IntPtr.Zero)
        {
            NP.derec_protocol_free(_handle);
            _handle = IntPtr.Zero;
        }
        GC.SuppressFinalize(this);
    }

    private void EnsureNotDisposed()
    {
        if (_handle == IntPtr.Zero)
            throw new ObjectDisposedException(nameof(DeRecProtocol));
    }

    private static void ThrowOnError(DeRecError err) =>
        DeRec.Library.Utils.ThrowIfError(err);

    private static int WriteOut(byte[]? bytes, out IntPtr outPtr, out UIntPtr outLen)
    {
        if (bytes is null || bytes.Length == 0)
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return 0;
        }
        IntPtr p = Marshal.AllocCoTaskMem(bytes.Length);
        Marshal.Copy(bytes, 0, p, bytes.Length);
        outPtr = p;
        outLen = (UIntPtr)bytes.Length;
        return 0;
    }

    private static void FreeBufferImpl(IntPtr userData, IntPtr ptr, UIntPtr len)
    {
        if (ptr != IntPtr.Zero)
            Marshal.FreeCoTaskMem(ptr);
    }

    private static HelperChannelDto ToDto(HelperChannel h) => new(
        ChannelRecordSchemaVersion,
        h.ChannelId,
        h.Transports.Select(t => new TransportDto(t.Uri, (int)t.Protocol)).ToList(),
        h.CommunicationInfo,
        h.PeerRole.ToString(),
        h.Status.ToString(),
        h.CreatedAt,
        h.Weight);

    private static ReplicaMemberDto ToDto(ReplicaMember m) => new(
        ChannelRecordSchemaVersion,
        m.ChannelId,
        m.ReplicaId,
        m.Transports.Select(t => new TransportDto(t.Uri, (int)t.Protocol)).ToList(),
        m.CommunicationInfo,
        m.Role.ToString(),
        m.Status.ToString(),
        m.CreatedAt,
        m.HandoverChannel);

    private static HelperChannel FromDto(HelperChannelDto d) => new(
        d.channel_id,
        d.transports.Select(t => new TransportProtocol(t.uri, (Protocol)t.protocol)).ToList(),
        d.communication_info ?? new(),
        Enum.Parse<ChannelStatus>(
            d.status ?? throw new InvalidOperationException("HelperChannel JSON is missing `status`")),
        d.created_at,
        Enum.Parse<LibPairing.SenderKind>(d.peer_role),
        d.weight);

    private static ReplicaMember FromDto(ReplicaMemberDto d) => new(
        d.channel_id,
        d.replica_id,
        d.transports.Select(t => new TransportProtocol(t.uri, (Protocol)t.protocol)).ToList(),
        d.communication_info ?? new(),
        Enum.Parse<ReplicaRole>(d.role),
        Enum.Parse<ChannelStatus>(
            d.status ?? throw new InvalidOperationException("ReplicaMember JSON is missing `status`")),
        d.created_at,
        d.handover_channel);

    private int ChannelLoadImpl(IntPtr userData, ulong secretId, ulong channelId, ulong replicaId, out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            var record = _channelStore.Load(secretId, channelId, replicaId);
            if (record is null)
            {
                outPtr = IntPtr.Zero;
                outLen = UIntPtr.Zero;
                return 1;
            }
            var dto = new ChannelRecordDto(
                record.Helper is null ? null : ToDto(record.Helper),
                record.Replica is null ? null : ToDto(record.Replica));
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(dto, JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    private int ChannelSaveImpl(IntPtr userData, ulong secretId, ulong channelId, ulong replicaId, IntPtr bytes, UIntPtr len)
    {
        try
        {
            byte[] buf = new byte[(int)len];
            Marshal.Copy(bytes, buf, 0, buf.Length);
            var dto = JsonSerializer.Deserialize<ChannelRecordDto>(buf, JsonOpts)
                ?? throw new InvalidOperationException("null ChannelRecord JSON");
            _channelStore.Save(secretId, FromDto(dto));
            return 0;
        }
        catch { return -1; }
    }

    private static ChannelRecord FromDto(ChannelRecordDto dto) => (dto.Helper, dto.Replica) switch
    {
        ({ } h, null) => ChannelRecord.Of(FromDto(h)),
        (null, { } r) => ChannelRecord.Of(FromDto(r)),
        _ => throw new InvalidOperationException(
            "ChannelRecord JSON must carry exactly one of Helper / Replica"),
    };

    private int ChannelSaveManyImpl(IntPtr userData, ulong secretId, IntPtr records, UIntPtr recordsLen)
    {
        try
        {
            var bytes = new byte[(int)recordsLen];
            if (bytes.Length > 0)
                Marshal.Copy(records, bytes, 0, bytes.Length);
            var triples = JsonSerializer.Deserialize<List<string[]>>(bytes, JsonOpts)
                          ?? new List<string[]>();
            var parsed = triples
                .Select(t =>
                {
                    ulong.Parse(t[0], System.Globalization.CultureInfo.InvariantCulture);
                    ulong.Parse(t[1], System.Globalization.CultureInfo.InvariantCulture);
                    return FromDto(
                        JsonSerializer.Deserialize<ChannelRecordDto>(t[2], JsonOpts)
                        ?? throw new InvalidOperationException("null ChannelRecord JSON"));
                })
                .ToList();
            _channelStore.SaveMany(secretId, parsed);
            return 0;
        }
        catch { return -1; }
    }

    private int ChannelRemoveImpl(IntPtr userData, ulong secretId, ulong channelId, ulong replicaId, out uint outExisted)
    {
        try
        {
            outExisted = _channelStore.Remove(secretId, channelId, replicaId) ? 1u : 0u;
            return 0;
        }
        catch
        {
            outExisted = 0;
            return -1;
        }
    }

    private int ChannelRemoveManyImpl(IntPtr userData, ulong secretId, IntPtr queries, UIntPtr queriesLen)
    {
        try
        {
            var bytes = new byte[(int)queriesLen];
            if (bytes.Length > 0)
                Marshal.Copy(queries, bytes, 0, bytes.Length);
            var pairs = JsonSerializer.Deserialize<List<string[]>>(bytes, JsonOpts)
                        ?? new List<string[]>();
            var parsed = pairs
                .Select(p => (
                    ChannelId: ulong.Parse(p[0], System.Globalization.CultureInfo.InvariantCulture),
                    ReplicaId: ulong.Parse(p[1], System.Globalization.CultureInfo.InvariantCulture)))
                .ToList();
            _channelStore.RemoveMany(secretId, parsed);
            return 0;
        }
        catch { return -1; }
    }

    private int ChannelListHelpersImpl(
        IntPtr userData, ulong secretId, IntPtr filter, UIntPtr filterLen,
        out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            var f = ReadFilter<Primitives.Pairing.SenderKind>(filter, filterLen);
            var dtos = new List<HelperChannelDto>();
            foreach (var h in _channelStore.ListHelpers(
                         secretId, new HelperFilter(f.Ids, f.Status, f.Role, f.Exclude)))
                dtos.Add(ToDto(h));
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(dtos, JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    private int ChannelListReplicasImpl(
        IntPtr userData, ulong secretId, IntPtr filter, UIntPtr filterLen,
        out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            var f = ReadFilter<ReplicaRole>(filter, filterLen);
            var dtos = new List<ReplicaMemberDto>();
            foreach (var m in _channelStore.ListReplicas(
                         secretId, new ReplicaFilter(f.Ids, f.Status, f.Role, f.Exclude)))
                dtos.Add(ToDto(m));
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(dtos, JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    /// <summary>
    /// Decode the listing filter the native side passed as JSON. An absent or
    /// empty buffer is an unrestricted filter, not an error.
    /// </summary>
    /// <remarks>
    /// Statuses and the role cross as Rust variant names, matching how the
    /// same two enums travel on <see cref="HelperChannel"/> and
    /// <see cref="ReplicaMember"/>.
    /// </remarks>
    private static (IReadOnlyList<ulong> Ids, IReadOnlyList<ChannelStatus> Status, TRole? Role,
                    IReadOnlyList<ulong> Exclude)
        ReadFilter<TRole>(IntPtr filter, UIntPtr filterLen)
        where TRole : struct, Enum
    {
        var empty = (
            (IReadOnlyList<ulong>)Array.Empty<ulong>(),
            (IReadOnlyList<ChannelStatus>)Array.Empty<ChannelStatus>(),
            (TRole?)null,
            (IReadOnlyList<ulong>)Array.Empty<ulong>());
        if (filter == IntPtr.Zero || (ulong)filterLen == 0)
            return empty;

        var bytes = new byte[(int)filterLen];
        Marshal.Copy(filter, bytes, 0, bytes.Length);
        var dto = JsonSerializer.Deserialize<ChannelFilterDto>(bytes, JsonOpts);
        if (dto is null)
            return empty;

        var status = (dto.status ?? new List<string>())
            .Select(Enum.Parse<ChannelStatus>)
            .ToList();
        TRole? role = dto.role is null ? null : Enum.Parse<TRole>(dto.role);

        static IReadOnlyList<ulong> ids(List<string>? raw) =>
            (raw ?? new List<string>())
                .Select(v => ulong.Parse(v, System.Globalization.CultureInfo.InvariantCulture))
                .ToList();

        return (ids(dto.ids), status, role, ids(dto.exclude));
    }

    private int ChannelLinkImpl(IntPtr userData, ulong secretId, ulong a, ulong b)
    {
        try { _channelStore.LinkChannel(secretId, a, b); return 0; }
        catch { return -1; }
    }

    private int ChannelLinkedImpl(IntPtr userData, ulong secretId, ulong channelId, out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            var ids = new List<ulong>(_channelStore.LinkedChannels(secretId, channelId));
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(ids, JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    private int SecretLoadImpl(IntPtr userData, ulong secretId, ulong channelId, uint kind, out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            var sv = _secretStore.Load(secretId, channelId, (SecretKind)kind);
            if (sv is null)
            {
                outPtr = IntPtr.Zero;
                outLen = UIntPtr.Zero;
                return 1;
            }
            var rec = new SecretValueDto((uint)sv.Kind, sv.Bytes);
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(rec, JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    private int SecretLoadManyImpl(
        IntPtr userData, ulong secretId,
        IntPtr channelIdsJsonPtr, UIntPtr channelIdsJsonLen, uint kind,
        out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            ulong[] channelIds = DeserializeJsonArray<ulong>(channelIdsJsonPtr, channelIdsJsonLen) ?? Array.Empty<ulong>();
            var records = _secretStore.LoadMany(secretId, channelIds, (SecretKind)kind)
                .Select(sv => sv is null ? null : new SecretValueDto((uint)sv.Kind, sv.Bytes))
                .ToList();
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(records, JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    private int SecretSaveImpl(IntPtr userData, ulong secretId, ulong channelId, uint kind, IntPtr bytes, UIntPtr len)
    {
        try
        {
            byte[] buf = new byte[(int)len];
            Marshal.Copy(bytes, buf, 0, buf.Length);
            var rec = JsonSerializer.Deserialize<SecretValueDto>(buf, JsonOpts)
                ?? throw new InvalidOperationException("null SecretValue");
            _secretStore.Save(secretId, channelId, new SecretValue((SecretKind)rec.kind, rec.bytes));
            return 0;
        }
        catch { return -1; }
    }

    private int SecretSaveManyImpl(IntPtr userData, ulong secretId, IntPtr entries, UIntPtr entriesLen)
    {
        try
        {
            var bytes = new byte[(int)entriesLen];
            if (bytes.Length > 0)
                Marshal.Copy(entries, bytes, 0, bytes.Length);
            var triples = bytes.Length == 0
                ? new List<JsonElement[]>()
                : JsonSerializer.Deserialize<List<JsonElement[]>>(bytes, JsonOpts)
                  ?? new List<JsonElement[]>();
            var parsed = triples
                .Select(t =>
                {
                    var rec = JsonSerializer.Deserialize<SecretValueDto>(
                                  t[2].GetString() ?? throw new InvalidOperationException("null SecretValue"),
                                  JsonOpts)
                              ?? throw new InvalidOperationException("null SecretValue");
                    return (
                        ChannelId: ulong.Parse(
                            t[0].GetString() ?? throw new InvalidOperationException("null channel id"),
                            System.Globalization.CultureInfo.InvariantCulture),
                        Value: new SecretValue((SecretKind)rec.kind, rec.bytes));
                })
                .ToList();
            _secretStore.SaveMany(secretId, parsed);
            return 0;
        }
        catch { return -1; }
    }

    private int SecretRemoveImpl(IntPtr userData, ulong secretId, ulong channelId, uint kind)
    {
        try { _secretStore.Remove(secretId, channelId, (SecretKind)kind); return 0; }
        catch { return -1; }
    }

    private int SecretRemoveManyImpl(IntPtr userData, ulong secretId, IntPtr entries, UIntPtr entriesLen)
    {
        try
        {
            var bytes = new byte[(int)entriesLen];
            if (bytes.Length > 0)
                Marshal.Copy(entries, bytes, 0, bytes.Length);
            var pairs = bytes.Length == 0
                ? new List<JsonElement[]>()
                : JsonSerializer.Deserialize<List<JsonElement[]>>(bytes, JsonOpts)
                  ?? new List<JsonElement[]>();
            var parsed = pairs
                .Select(p => (
                    ChannelId: ulong.Parse(
                        p[0].GetString() ?? throw new InvalidOperationException("null channel id"),
                        System.Globalization.CultureInfo.InvariantCulture),
                    Kind: (SecretKind)p[1].GetUInt32()))
                .ToList();
            _secretStore.RemoveMany(secretId, parsed);
            return 0;
        }
        catch { return -1; }
    }

    private int ShareLoadImpl(
        IntPtr userData, ulong secretId, ulong channelId,
        IntPtr versionsJsonPtr, UIntPtr versionsJsonLen,
        out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            uint[] versions = DeserializeJsonArray<uint>(versionsJsonPtr, versionsJsonLen) ?? Array.Empty<uint>();
            var records = _shareStore.Load(secretId, channelId, versions)
                .Select(s => new ShareRecordDto(s.SecretId.ToString(), s.Version, s.Bytes, s.Subshares, s.Threshold))
                .ToList();
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(records, JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    private int ShareLoadManyImpl(
        IntPtr userData, ulong secretId,
        IntPtr channelIdsJsonPtr, UIntPtr channelIdsJsonLen,
        IntPtr versionsJsonPtr, UIntPtr versionsJsonLen,
        out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            ulong[] channelIds = DeserializeJsonArray<ulong>(channelIdsJsonPtr, channelIdsJsonLen) ?? Array.Empty<ulong>();
            uint[] versions = DeserializeJsonArray<uint>(versionsJsonPtr, versionsJsonLen) ?? Array.Empty<uint>();
            var records = _shareStore.LoadMany(secretId, channelIds, versions)
                .Select(e => new object[]
                {
                    e.ChannelId.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    new ShareRecordDto(e.Share.SecretId.ToString(), e.Share.Version, e.Share.Bytes, e.Share.Subshares, e.Share.Threshold),
                })
                .ToList();
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(records, JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    private int ShareLoadAllImpl(
        IntPtr userData, ulong secretId,
        IntPtr channelIdsJsonPtr, UIntPtr channelIdsJsonLen,
        out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            ulong[] channelIds = DeserializeJsonArray<ulong>(channelIdsJsonPtr, channelIdsJsonLen) ?? Array.Empty<ulong>();
            var records = _shareStore.LoadAll(secretId, channelIds)
                .Select(s => new ShareRecordDto(s.SecretId.ToString(), s.Version, s.Bytes, s.Subshares, s.Threshold))
                .ToList();
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(records, JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    private int ShareLatestVersionImpl(IntPtr userData, ulong secretId, out uint outHasVersion, out uint outVersion)
    {
        try
        {
            var v = _shareStore.LatestVersion(secretId);
            if (v.HasValue) { outHasVersion = 1; outVersion = v.Value; }
            else { outHasVersion = 0; outVersion = 0; }
            return 0;
        }
        catch
        {
            outHasVersion = 0; outVersion = 0;
            return -1;
        }
    }

    private int ShareSaveImpl(IntPtr userData, ulong secretId, ulong channelId, IntPtr shareJsonPtr, UIntPtr shareJsonLen)
    {
        try
        {
            byte[] buf = new byte[(int)shareJsonLen];
            Marshal.Copy(shareJsonPtr, buf, 0, buf.Length);
            var rec = JsonSerializer.Deserialize<ShareRecordDto>(buf, JsonOpts)
                ?? throw new InvalidOperationException("null ShareRecord");
            _shareStore.Save(secretId, channelId, new Share(ulong.Parse(rec.secret_id), rec.version, rec.bytes, rec.subshares, rec.threshold));
            return 0;
        }
        catch (ShareStoreRefusedException ex) { return RefusalCode(ex.Refusal); }
        catch { return -1; }
    }

    private int ShareSaveManyImpl(IntPtr userData, ulong secretId, IntPtr entries, UIntPtr entriesLen)
    {
        try
        {
            var bytes = new byte[(int)entriesLen];
            if (bytes.Length > 0)
                Marshal.Copy(entries, bytes, 0, bytes.Length);
            var pairs = bytes.Length == 0
                ? new List<JsonElement[]>()
                : JsonSerializer.Deserialize<List<JsonElement[]>>(bytes, JsonOpts)
                  ?? new List<JsonElement[]>();
            var parsed = pairs
                .Select(p =>
                {
                    var rec = p[1].Deserialize<ShareRecordDto>(JsonOpts)
                              ?? throw new InvalidOperationException("null ShareRecord");
                    return (
                        ChannelId: ulong.Parse(
                            p[0].GetString() ?? throw new InvalidOperationException("null channel id"),
                            System.Globalization.CultureInfo.InvariantCulture),
                        Share: new Share(
                            ulong.Parse(rec.secret_id, System.Globalization.CultureInfo.InvariantCulture),
                            rec.version, rec.bytes, rec.subshares, rec.threshold));
                })
                .ToList();
            _shareStore.SaveMany(secretId, parsed);
            return 0;
        }
        catch (ShareStoreRefusedException ex) { return RefusalCode(ex.Refusal); }
        catch { return -1; }
    }

    private int ShareRecordVerificationImpl(IntPtr userData, ulong secretId, ulong channelId, uint version)
    {
        try
        {
            _shareStore.RecordVerification(secretId, channelId, version);
            return 0;
        }
        catch (ShareStoreRefusedException ex) { return RefusalCode(ex.Refusal); }
        catch { return -1; }
    }

    /// <summary>
    /// Maps a <see cref="ShareStoreRefusal"/> to the FFI return code the
    /// Rust core reads as a <c>StatusEnum</c> number — see
    /// <c>DEREC_SHARE_STORE_REFUSED_*</c> in <c>interop/src/ffi/error.rs</c>.
    /// </summary>
    private static int RefusalCode(ShareStoreRefusal refusal) => refusal switch
    {
        ShareStoreRefusal.SizeLimitExceeded => 3,
        ShareStoreRefusal.TooFrequent => 4,
        ShareStoreRefusal.Rejected => 10,
        _ => -1,
    };

    private int ShareRemoveChannelImpl(IntPtr userData, ulong secretId, ulong channelId)
    {
        try { _shareStore.RemoveChannel(secretId, channelId); return 0; }
        catch { return -1; }
    }

    private int ShareRemoveVersionsImpl(
        IntPtr userData, ulong secretId, ulong channelId,
        IntPtr versionsJsonPtr, UIntPtr versionsJsonLen)
    {
        try
        {
            uint[] versions = DeserializeJsonArray<uint>(versionsJsonPtr, versionsJsonLen) ?? Array.Empty<uint>();
            _shareStore.RemoveVersions(secretId, channelId, versions);
            return 0;
        }
        catch { return -1; }
    }

    private int ShareRemoveVersionsManyImpl(IntPtr userData, ulong secretId, IntPtr entries, UIntPtr entriesLen)
    {
        try
        {
            var bytes = new byte[(int)entriesLen];
            if (bytes.Length > 0)
                Marshal.Copy(entries, bytes, 0, bytes.Length);
            var pairs = bytes.Length == 0
                ? new List<JsonElement[]>()
                : JsonSerializer.Deserialize<List<JsonElement[]>>(bytes, JsonOpts)
                  ?? new List<JsonElement[]>();
            var parsed = pairs
                .Select(p => (
                    ChannelId: ulong.Parse(
                        p[0].GetString() ?? throw new InvalidOperationException("null channel id"),
                        System.Globalization.CultureInfo.InvariantCulture),
                    Versions: p[1].EnumerateArray().Select(v => v.GetUInt32()).ToArray()))
                .ToList();
            _shareStore.RemoveVersionsMany(secretId, parsed);
            return 0;
        }
        catch { return -1; }
    }

    private int UserSecretLoadLatestImpl(
        IntPtr userData, ulong secretId,
        out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            var value = _userSecretStore.LoadLatest(secretId);
            if (value is null) { outPtr = IntPtr.Zero; outLen = UIntPtr.Zero; return 0; }
            var dto = new UserSecretsDto(
                value.Version,
                value.Secrets.Select(s => new UserSecretDto(s.Id, s.Name, s.Data)).ToArray(),
                value.Description,
                value.AuthorReplicaId?.ToString(System.Globalization.CultureInfo.InvariantCulture),
                value.Threshold);
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(dto, JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    private int UserSecretSaveLatestImpl(
        IntPtr userData, ulong secretId, IntPtr valueJsonPtr, UIntPtr valueJsonLen)
    {
        try
        {
            byte[] buf = new byte[(int)valueJsonLen];
            Marshal.Copy(valueJsonPtr, buf, 0, buf.Length);
            var dto = JsonSerializer.Deserialize<UserSecretsDto>(buf, JsonOpts)
                ?? throw new InvalidOperationException("null UserSecrets");
            var entries = (dto.secrets ?? Array.Empty<UserSecretDto>())
                .Select(s => new UserSecretEntry(s.id ?? Array.Empty<byte>(), s.name ?? string.Empty, s.data ?? Array.Empty<byte>()))
                .ToArray();
            _userSecretStore.SaveLatest(secretId, new UserSecrets(
                dto.version,
                entries,
                dto.description,
                dto.author_replica_id is null
                    ? null
                    : ulong.Parse(dto.author_replica_id, System.Globalization.CultureInfo.InvariantCulture),
                dto.threshold));
            return 0;
        }
        catch { return -1; }
    }

    private int UserSecretRemoveImpl(IntPtr userData, ulong secretId)
    {
        try { _userSecretStore.Remove(secretId); return 0; }
        catch { return -1; }
    }

    // Wire shape matches Rust `UserSecretsRecord`; `author_replica_id` is a
    // decimal string, omitted when null, and so is `threshold`.
    private sealed record UserSecretsDto(uint version, UserSecretDto[] secrets, string? description, string? author_replica_id, uint? threshold);
    private sealed record UserSecretDto(byte[] id, string name, byte[] data);

    // Wire shape matches Rust `StateItemRecord` — snake_case field names, byte[]
    // as JSON number arrays via ByteArrayJsonNumberConverter.
    private sealed record StateItemDto(
        uint kind,
        string? channel_id,
        string? secret_id,
        uint? version,
        string? started_at,
        byte[]? bytes,
        byte[][]? shares,
        string[]? pending,
        string[]? confirmed,
        string[]? failed,
        string[]? pending_replicas,
        string[]? synced_replicas,
        string[]? behind_replicas,
        uint? local_version,
        ReplicaDiscoveryReportDto[]? reported,
        string[]? share_channels,
        uint? keep_version,
        uint? threshold,
        bool? threshold_met,
        bool? drop_on_rejection);

    private sealed record ReplicaDiscoveryReportDto(string replica_id, uint version);

    // Wire shape matches Rust `StateKeyRecord`.
    private sealed record StateKeyDto(
        uint kind,
        string? channel_id,
        string? secret_id,
        uint? version);

    private static StateItemDto ToDto(StateItem item) => new(
        (uint)item.Kind,
        item.ChannelId?.ToString(),
        item.SecretId?.ToString(),
        item.Version,
        item.StartedAt?.ToString(),
        item.Bytes,
        item.Shares,
        item.Pending?.Select(c => c.ToString()).ToArray(),
        item.Confirmed?.Select(c => c.ToString()).ToArray(),
        item.Failed?.Select(c => c.ToString()).ToArray(),
        item.PendingReplicas?.Select(r => r.ToString()).ToArray(),
        item.SyncedReplicas?.Select(r => r.ToString()).ToArray(),
        item.BehindReplicas?.Select(r => r.ToString()).ToArray(),
        item.LocalVersion,
        item.Reported?
            .OrderBy(r => r.Key)
            .Select(r => new ReplicaDiscoveryReportDto(r.Key.ToString(), r.Value))
            .ToArray(),
        item.ShareChannels?.Select(c => c.ToString()).ToArray(),
        item.KeepVersion,
        item.Threshold,
        item.ThresholdMet,
        item.DropOnRejection);

    private static StateItem FromDto(StateItemDto dto)
    {
        var kind = (StateKind)dto.kind;
        ulong? channelId = dto.channel_id is null
            ? null
            : ulong.Parse(dto.channel_id, System.Globalization.CultureInfo.InvariantCulture);
        ulong? secretId = dto.secret_id is null
            ? null
            : ulong.Parse(dto.secret_id, System.Globalization.CultureInfo.InvariantCulture);
        ulong? startedAt = dto.started_at is null
            ? null
            : ulong.Parse(dto.started_at, System.Globalization.CultureInfo.InvariantCulture);
        ulong[]? pending = dto.pending?
            .Select(s => ulong.Parse(s, System.Globalization.CultureInfo.InvariantCulture))
            .ToArray();
        ulong[]? confirmed = dto.confirmed?
            .Select(s => ulong.Parse(s, System.Globalization.CultureInfo.InvariantCulture))
            .ToArray();
        ulong[]? failed = dto.failed?
            .Select(s => ulong.Parse(s, System.Globalization.CultureInfo.InvariantCulture))
            .ToArray();
        ulong[]? pendingReplicas = dto.pending_replicas?
            .Select(s => ulong.Parse(s, System.Globalization.CultureInfo.InvariantCulture))
            .ToArray();
        ulong[]? syncedReplicas = dto.synced_replicas?
            .Select(s => ulong.Parse(s, System.Globalization.CultureInfo.InvariantCulture))
            .ToArray();
        ulong[]? behindReplicas = dto.behind_replicas?
            .Select(s => ulong.Parse(s, System.Globalization.CultureInfo.InvariantCulture))
            .ToArray();
        ulong[]? shareChannels = dto.share_channels?
            .Select(s => ulong.Parse(s, System.Globalization.CultureInfo.InvariantCulture))
            .ToArray();
        var reported = dto.reported?.ToDictionary(
            r => ulong.Parse(r.replica_id, System.Globalization.CultureInfo.InvariantCulture),
            r => r.version);
        return new StateItem(
            kind, channelId, secretId, dto.version, startedAt, dto.bytes, dto.shares,
            pending, confirmed, failed, pendingReplicas, syncedReplicas, behindReplicas,
            dto.local_version, reported, shareChannels, dto.keep_version, dto.threshold,
            dto.threshold_met, dto.drop_on_rejection);
    }

    private static StateKey ParseKeyBuffer(IntPtr ptr, UIntPtr len)
    {
        byte[] buf = new byte[(int)len];
        Marshal.Copy(ptr, buf, 0, buf.Length);
        var dto = JsonSerializer.Deserialize<StateKeyDto>(buf, JsonOpts)
            ?? throw new InvalidOperationException("null StateKey");
        return FromKeyDto(dto);
    }

    private static List<StateKey> ParseKeyListBuffer(IntPtr ptr, UIntPtr len)
    {
        byte[] buf = new byte[(int)len];
        if (buf.Length == 0)
            return new List<StateKey>();
        Marshal.Copy(ptr, buf, 0, buf.Length);
        var dtos = JsonSerializer.Deserialize<List<StateKeyDto>>(buf, JsonOpts)
            ?? throw new InvalidOperationException("null StateKey list");
        return dtos
            .Select(d => FromKeyDto(d ?? throw new InvalidOperationException("null StateKey")))
            .ToList();
    }

    private static StateKey FromKeyDto(StateKeyDto dto)
    {
        var kind = (StateKind)dto.kind;
        return kind switch
        {
            StateKind.PendingVerification => StateKey.PendingVerification(
                ulong.Parse(dto.channel_id
                    ?? throw new InvalidOperationException("PendingVerification requires channel_id"),
                    System.Globalization.CultureInfo.InvariantCulture)),
            StateKind.PendingRecovery => StateKey.PendingRecovery(
                ulong.Parse(dto.secret_id
                    ?? throw new InvalidOperationException("PendingRecovery requires secret_id"),
                    System.Globalization.CultureInfo.InvariantCulture),
                dto.version
                    ?? throw new InvalidOperationException("PendingRecovery requires version")),
            StateKind.PendingUnpair => StateKey.PendingUnpair(
                ulong.Parse(dto.channel_id
                    ?? throw new InvalidOperationException("PendingUnpair requires channel_id"),
                    System.Globalization.CultureInfo.InvariantCulture)),
            StateKind.SharingRound => StateKey.SharingRound(
                dto.version
                    ?? throw new InvalidOperationException("SharingRound requires version")),
            StateKind.PendingReplicaDiscovery => StateKey.PendingReplicaDiscovery(),
            _ => throw new InvalidOperationException($"unknown StateKind: {dto.kind}"),
        };
    }

    private int StateSaveImpl(
        IntPtr userData, ulong secretId, IntPtr itemJsonPtr, UIntPtr itemJsonLen)
    {
        try
        {
            byte[] buf = new byte[(int)itemJsonLen];
            Marshal.Copy(itemJsonPtr, buf, 0, buf.Length);
            var dto = JsonSerializer.Deserialize<StateItemDto>(buf, JsonOpts)
                ?? throw new InvalidOperationException("null StateItem");
            _stateStore.Save(secretId, FromDto(dto));
            return 0;
        }
        catch { return -1; }
    }

    private int StateSaveManyImpl(
        IntPtr userData, ulong secretId, IntPtr itemsJsonPtr, UIntPtr itemsJsonLen)
    {
        try
        {
            byte[] buf = new byte[(int)itemsJsonLen];
            var items = new List<StateItem>();
            if (buf.Length > 0)
            {
                Marshal.Copy(itemsJsonPtr, buf, 0, buf.Length);
                var dtos = JsonSerializer.Deserialize<List<StateItemDto>>(buf, JsonOpts)
                    ?? throw new InvalidOperationException("null StateItem list");
                items = dtos
                    .Select(d => FromDto(d ?? throw new InvalidOperationException("null StateItem")))
                    .ToList();
            }
            _stateStore.SaveMany(secretId, items);
            return 0;
        }
        catch { return -1; }
    }

    private int StateLoadImpl(
        IntPtr userData, ulong secretId,
        IntPtr keyJsonPtr, UIntPtr keyJsonLen,
        out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            var key = ParseKeyBuffer(keyJsonPtr, keyJsonLen);
            var item = _stateStore.Load(secretId, key);
            if (item is null)
            {
                outPtr = IntPtr.Zero;
                outLen = UIntPtr.Zero;
                return 1;
            }
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(ToDto(item), JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    private int StateRemoveImpl(
        IntPtr userData, ulong secretId,
        IntPtr keyJsonPtr, UIntPtr keyJsonLen,
        out uint outRemoved)
    {
        try
        {
            var key = ParseKeyBuffer(keyJsonPtr, keyJsonLen);
            outRemoved = _stateStore.Remove(secretId, key) ? 1u : 0u;
            return 0;
        }
        catch
        {
            outRemoved = 0;
            return -1;
        }
    }

    private int StateRemoveManyImpl(
        IntPtr userData, ulong secretId,
        IntPtr keysJsonPtr, UIntPtr keysJsonLen)
    {
        try
        {
            _stateStore.RemoveMany(secretId, ParseKeyListBuffer(keysJsonPtr, keysJsonLen));
            return 0;
        }
        catch { return -1; }
    }

    private int StateLoadAllImpl(
        IntPtr userData, ulong secretId, uint kind,
        out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            var items = _stateStore.LoadAll(secretId, (StateKind)kind)
                .Select(ToDto)
                .ToArray();
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(items, JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    private static T[]? DeserializeJsonArray<T>(IntPtr ptr, UIntPtr len)
    {
        if (ptr == IntPtr.Zero || (int)len == 0) return null;
        byte[] buf = new byte[(int)len];
        Marshal.Copy(ptr, buf, 0, buf.Length);
        return JsonSerializer.Deserialize<T[]>(buf, JsonOpts);
    }

    // Mirrors ShareRecord in stores.rs. A null subshares or threshold is
    // omitted on write (DeRecJsonOptions.Wire), matching the Rust side.
    private sealed record ShareRecordDto(string secret_id, uint version, byte[] bytes, uint? subshares, uint? threshold);

    private int TransportSendImpl(IntPtr userData, IntPtr endpointsPtr, UIntPtr endpointsLen, IntPtr bytes, UIntPtr len)
    {
        try
        {
            byte[] framed = new byte[(int)endpointsLen];
            Marshal.Copy(endpointsPtr, framed, 0, framed.Length);
            byte[] msg = new byte[(int)len];
            Marshal.Copy(bytes, msg, 0, msg.Length);
            _transport.Send(TransportProtocol.FromProtoBytesList(framed), msg);
            return 0;
        }
        catch { return -1; }
    }

    private int CommunicationInfoValidatorValidateImpl(
        IntPtr userData, IntPtr receivedPtr, UIntPtr receivedLen,
        out IntPtr outPtr, out UIntPtr outLen)
    {
        try
        {
            byte[] buf = new byte[(int)receivedLen];
            Marshal.Copy(receivedPtr, buf, 0, buf.Length);
            var dto = JsonSerializer.Deserialize<ReceivedCommunicationInfoDto>(buf, JsonOpts)
                ?? throw new InvalidOperationException("communication info validator received null");
            var received = new ReceivedCommunicationInfo(
                ulong.Parse(dto.channel_id, System.Globalization.CultureInfo.InvariantCulture),
                (LibPairing.SenderKind)dto.peer_kind,
                ParseCommunicationInfoOrigin(dto.origin),
                dto.entries);
            if (_communicationInfoValidator is null)
                throw new InvalidOperationException("no communication info validator is installed");
            var verdict = _communicationInfoValidator.Validate(received)
                ?? throw new InvalidOperationException("communication info validator returned null");
            byte[] json = verdict.Rejected is not null
                ? JsonSerializer.SerializeToUtf8Bytes(new RejectedVerdictDto(verdict.Rejected), JsonOpts)
                : JsonSerializer.SerializeToUtf8Bytes(new KeepVerdictDto(verdict.Entries!), JsonOpts);
            return WriteOut(json, out outPtr, out outLen);
        }
        catch
        {
            outPtr = IntPtr.Zero;
            outLen = UIntPtr.Zero;
            return -1;
        }
    }

    private static CommunicationInfoOrigin ParseCommunicationInfoOrigin(string origin) => origin switch
    {
        "pair_request" => CommunicationInfoOrigin.PairRequest,
        "pair_response" => CommunicationInfoOrigin.PairResponse,
        "update_channel_info" => CommunicationInfoOrigin.UpdateChannelInfo,
        _ => throw new InvalidOperationException($"unknown communication info origin `{origin}`"),
    };

    // The JSON a validator is given and answers; see
    // `CommunicationInfoValidatorCallbacks` in derec_ffi.h.
    private sealed record ReceivedCommunicationInfoDto(
        string channel_id, int peer_kind, string origin, Dictionary<string, string> entries);

    private sealed record KeepVerdictDto(IReadOnlyDictionary<string, string> entries);

    private sealed record RejectedVerdictDto(string rejected);

    // Mirror the Rust-side `crate::protocol::types::ChannelRecord` /
    // `HelperChannel` / `ReplicaMember` / `TransportProtocol` shapes produced
    // by serde's default derives. Wire field names are snake_case to match
    // serde; `status`, `peer_role` and `role` are variant-name strings
    // ("Pending" / "Paired", "Owner" / "Helper" / "ReplicaSource" /
    // "ReplicaDestination", "Source" / "Destination"). `ChannelRecord` is an
    // externally tagged enum, so exactly one of `Helper` / `Replica` is
    // present. The public records on the dotnet side use native types and the
    // bridge translates in `ChannelLoadImpl` / `ChannelSaveImpl`.

    private sealed record TransportDto(string uri, int protocol);

    /// <summary>
    /// Mirrors <c>CHANNEL_RECORD_SCHEMA_VERSION</c> in
    /// <c>types/src/models/channel/mod.rs</c>. Stamped on every record this
    /// bridge encodes.
    /// </summary>
    /// <remarks>
    /// Stamping rather than echoing what was decoded is correct because this
    /// package ships in lockstep with the core it mirrors — verify-versions.sh
    /// refuses a release where they disagree — so this build knows exactly the
    /// field set of the core it calls. The marker describes the shape being
    /// written, which is the shape of these DTOs.
    /// </remarks>
    internal const byte ChannelRecordSchemaVersion = 4;

    // `schema_version` leads both records because the Rust struct declares it
    // first and serde emits fields in declaration order.
    private sealed record HelperChannelDto(
        byte schema_version,
        ulong channel_id,
        List<TransportDto> transports,
        Dictionary<string, string>? communication_info,
        string peer_role,
        string? status,
        ulong created_at,
        uint weight);

    private sealed record ReplicaMemberDto(
        byte schema_version,
        ulong channel_id,
        ulong replica_id,
        List<TransportDto> transports,
        Dictionary<string, string>? communication_info,
        string role,
        string? status,
        ulong created_at,
        ulong? handover_channel = null);

    /// <summary>
    /// Wire shape of a listing filter. Field names and the null/empty
    /// conventions match the Rust <c>ChannelFilter</c> exactly.
    /// </summary>
    /// <remarks>
    /// Ids are decimal strings, not numbers: the same JSON reaches the React
    /// Native bridge, where `JSON.parse` cannot hold a u64.
    /// </remarks>
    private sealed record ChannelFilterDto(
        List<string>? ids,
        List<string>? status,
        string? role,
        List<string>? exclude);

    private sealed record ChannelRecordDto(
        HelperChannelDto? Helper,
        ReplicaMemberDto? Replica);

    private sealed record SecretValueDto(uint kind, byte[] bytes);

    // One entry of `derec_protocol_set_own_transports`' JSON array, the same
    // `{uri, protocol}` shape as an `own_transports` entry of the canonical
    // config JSON. `Protocol` is the `derec_proto::Protocol` `i32`
    // discriminant.
    private sealed record TransportOfferDto(
        [property: JsonPropertyName("uri")] string Uri,
        [property: JsonPropertyName("protocol")] int Protocol);
}

/// <summary>
/// Unpair-acknowledgement mode. See
/// <c>DeRecProtocolBuilder::with_unpair_ack</c> on the Rust side.
/// Integer values must match the Rust-side enum.
/// </summary>
public enum UnpairAck
{
    Required = 0,
    NotRequired = 1,
}

/// <summary>
/// Whether this node advances channel keys. See
/// <c>DeRecProtocolBuilder::with_key_rotation</c> on the Rust side.
/// Integer values must match the Rust-side enum.
/// </summary>
public enum KeyRotation
{
    /// <summary>Keys are never advanced, and the peer is told rotation is disabled.</summary>
    Off = 0,
    /// <summary>Keys advance on every channel whose peer also rotates.</summary>
    Preferred = 1,
    /// <summary>Like <see cref="Preferred"/>, and a peer that does not rotate is refused at pairing.</summary>
    Required = 2,
}

/// <summary>
/// Per-flow auto-accept policy. Mirrors the Rust
/// <c>AutoAcceptPolicy</c> struct. When a flow's property is
/// <c>true</c>, <see cref="DeRecProtocol.ProcessAsync"/> internally
/// runs the equivalent of <see cref="DeRecProtocol.AcceptAsync"/> for
/// that flow and emits an <see cref="AutoAcceptedEvent"/> in place of
/// <see cref="ActionRequiredEvent"/>.
///
/// <para>
/// Default = all properties <c>false</c> (no flow auto-accepted —
/// every incoming request surfaces as <see cref="ActionRequiredEvent"/>
/// like today).
/// </para>
///
/// <para>
/// Per-flow caveats (read these before enabling):
/// <list type="bullet">
/// <item><see cref="Pairing"/> covers standard and replica pairing.
/// Replica pairing remains <c>Pending</c> until both sides run
/// <see cref="DeRecProtocol.VerifyFingerprintAsync"/>, so auto-accept
/// is safe there. Standard pairing transitions to <c>Paired</c>
/// immediately.</item>
/// <item><see cref="PrePair"/> turns this initiator into a
/// request-amplification oracle (anyone with the contact's nonce can
/// elicit a key-publish). Keep off unless you control both ends of
/// the transport.</item>
/// <item><see cref="StoreShare"/> is the helper's admission-control point
/// for inbound shares beyond what the library already checks: this
/// device's own configured <c>minShareSize</c>/<c>maxShareSize</c> is
/// enforced against every inbound share's actual length regardless of
/// this flag, before <see cref="ActionRequiredEvent"/> is ever
/// considered — an out-of-range share is refused with
/// <c>StatusEnum.SizeLimitExceeded</c> either way, and this flag has no
/// say in it. While this is <c>false</c>, the
/// <see cref="ActionRequiredEvent"/> carries the decoded request, which
/// is where a tighter or per-user size limit, storage quota, or any
/// other app-specific decline belongs — call
/// <see cref="DeRecProtocol.RejectAsync"/> for that. Setting it
/// <c>true</c> removes that opportunity: every in-range share from
/// every paired Owner is stored unconditionally, unless the share store
/// refuses it. Keep off in any deployment with per-user storage limits
/// tighter than this device's own configured range.</item>
/// <item><see cref="Unpair"/> is destructive — accepting deletes the
/// local channel record before any UI confirmation.</item>
/// <item><see cref="UpdateChannelInfo"/> silently overwrites the
/// channel record with the peer's announced transport / communication
/// info.</item>
/// </list>
/// </para>
/// </summary>
/// <summary>
/// Automatic removal of expired <c>Pending</c> channels during
/// <see cref="DeRecProtocol.ProcessAsync"/>.
/// </summary>
/// <remarks>
/// <para>
/// Pass <c>null</c> (the default) to leave the library's own default in
/// force. Both properties are always sent to the library, including when
/// <see cref="Enabled"/> is <c>false</c> — the library decides that a
/// disabled policy ignores its timeout.
/// </para>
/// <para>
/// <c>Pending</c> covers both an in-flight pairing handshake and a
/// replica channel awaiting out-of-band fingerprint verification, and one
/// timeout governs both. Fingerprint verification is paced by a human, so
/// deployments that pair replicas should raise
/// <see cref="TimeoutInSecs"/> or set <see cref="Enabled"/> to
/// <c>false</c> and call
/// <see cref="DeRecProtocol.RemoveExpiredChannelsAsync"/> on their own
/// schedule.
/// </para>
/// </remarks>
public sealed record RemoveExpiredChannelsPolicy(bool Enabled, ulong TimeoutInSecs);

/// <summary>
/// How long the protocol waits on each thing that can keep it waiting. A
/// <c>null</c> property means "use the library default"; the defaults live in
/// the Rust library, not here. A set value must be a whole, non-negative
/// number of seconds; the library refuses any other value at construction.
/// </summary>
/// <remarks>
/// <para>
/// These were one setting until it became clear they answer different
/// questions. <see cref="InboundMessage"/> is a <b>security</b> boundary — it
/// bounds how stale a message may be and still be accepted, so it must
/// tolerate transport latency and clock skew. The others are
/// <b>liveness</b> budgets: how long to keep hoping a peer will answer.
/// </para>
/// </remarks>
/// <param name="InboundMessage">
/// Staleness boundary for inbound envelopes — the replay-defence window. Any
/// message older than this is discarded on receipt, whatever the flow.
/// Lowering it starts refusing legitimately old messages from slow transports
/// or skewed clocks. Library default: 300s.
/// </param>
/// <param name="SharingRound">
/// How long a publishing round waits on a peer that has not answered. This
/// bounds how long <c>SharingCompleteEvent</c> can be delayed by one
/// unreachable peer. Library default: 60s.
/// </param>
/// <param name="UnpairAck">
/// How long to wait for an unpair acknowledgement before dropping local
/// channel state anyway. Library default: 60s.
/// </param>
/// <param name="GetShareResponse">
/// How long a recovery waits for a helper to answer its share request. A
/// recovery decides only once every helper it asked has answered or this has
/// elapsed since the requests went out; on expiry each silent helper is
/// reported as <c>RecoverSecretFailedEvent</c> with error <c>"timeout"</c>.
/// The budget is a <b>human</b> one when helpers approve share requests by
/// hand. The same budget bounds a replica version check
/// (<c>FlowKind.ReplicaDiscovery</c>): once it elapses, the check concludes on
/// the versions already reported. Library default: 300s.
/// </param>
/// <param name="Pairing">
/// How long a pairing stays possible: how old a contact may be when it is
/// scanned or answered, and how old a pairing request may be when it is
/// accepted. Both sides enforce it and nothing is sent on expiry: the scanner
/// refuses an expired contact, and the creator ignores a request on one and
/// refuses a late accept, with <see cref="DeRecCode.PairingExpired"/>. The
/// remedy is to scan or share a fresh contact. A scanner's
/// <see cref="ExpiredChannels"/> timeout should be at least this plus the
/// time a response takes to arrive. Library default: 30s.
/// </param>
/// <param name="ExpiredChannels">
/// Removal of channels still awaiting out-of-band fingerprint confirmation.
/// Unlike the others this can be disabled. The budget is a <b>human</b> one —
/// someone comparing a fingerprint, possibly over the phone. Library default:
/// enabled at 300s.
/// </param>
public sealed record Timeouts(
    TimeSpan? InboundMessage = null,
    TimeSpan? SharingRound = null,
    TimeSpan? UnpairAck = null,
    TimeSpan? GetShareResponse = null,
    TimeSpan? Pairing = null,
    RemoveExpiredChannelsPolicy? ExpiredChannels = null);

public sealed class AutoAcceptPolicy
{
    public bool Pairing { get; set; } = false;
    public bool PrePair { get; set; } = false;
    public bool StoreShare { get; set; } = false;
    public bool VerifyShare { get; set; } = false;
    public bool Discovery { get; set; } = false;
    public bool GetShare { get; set; } = false;
    public bool Unpair { get; set; } = false;
    public bool UpdateChannelInfo { get; set; } = false;

    /// <summary>
    /// Convenience constructor that flips every flow on. Read the
    /// per-property caveats above before using in production.
    /// </summary>
    public static AutoAcceptPolicy All() => new()
    {
        Pairing = true,
        PrePair = true,
        StoreShare = true,
        VerifyShare = true,
        Discovery = true,
        GetShare = true,
        Unpair = true,
        UpdateChannelInfo = true,
    };
}

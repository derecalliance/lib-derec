// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

using System;
using System.Collections.Generic;

namespace DeRec.Library.Orchestrator;

/// <summary>
/// The five stores <see cref="DeRecProtocolBuilder.Build"/> requires,
/// bundled for <see cref="DeRecProtocolBuilder.WithStores"/>.
/// </summary>
public sealed record DeRecStores(
    IChannelStore ChannelStore,
    IShareStore ShareStore,
    ISecretStore SecretStore,
    IUserSecretStore UserSecretStore,
    IStateStore StateStore);

/// <summary>
/// Fluent builder for <see cref="DeRecProtocol"/>. Mirrors the Rust
/// <c>DeRecProtocolBuilder</c> method-for-method so a developer who
/// already knows one SDK can move between them without reaching for
/// reference docs.
///
/// <para>
/// Required setters: <see cref="WithChannelStore"/>,
/// <see cref="WithShareStore"/>, <see cref="WithSecretStore"/>,
/// <see cref="WithUserSecretStore"/>, <see cref="WithStateStore"/>, and
/// <see cref="WithTransport"/>. Calling <see cref="Build"/> without one of
/// these six throws <see cref="InvalidOperationException"/>. Own transports
/// come from <see cref="WithOwnTransports"/> or a config applied with
/// <see cref="WithConfig"/>; without at least one own transport, the
/// library refuses the build with a <see cref="DeRecException"/>
/// (<c>InvalidInput</c>), since a node with no endpoint cannot be reached
/// by any peer.
/// </para>
///
/// <para>
/// Optional setters left uncalled take the library's defaults: <see cref="WithThreshold"/> (3),
/// <see cref="WithTimeouts"/> (library defaults), <see cref="WithCommunicationInfo"/> (empty),
/// <see cref="WithAutoRespondOnFailure"/> (false), <see cref="WithKeyRotation"/> (<see cref="KeyRotation.Off"/>),
/// <see cref="WithSharingAfterPairing"/> (true), <see cref="WithDiscoveryAfterPairing"/> (false),
/// <see cref="WithUnpairAck"/> (<see cref="UnpairAck.Required"/>),
/// <see cref="WithAutoReplyTo"/> (false), <see cref="WithReplicaId"/> (unset),
/// <see cref="WithMaxSubshares"/> (unset, no cap),
/// <see cref="WithMinProtocolVersion"/> (0.0),
/// <see cref="WithCommunicationInfoValidator"/> (none: every peer's entries are stored as received).
/// </para>
/// </summary>
public sealed class DeRecProtocolBuilder
{
    private readonly ulong _secretId;
    private IChannelStore? _channelStore;
    private IShareStore? _shareStore;
    private ISecretStore? _secretStore;
    private IUserSecretStore? _userSecretStore;
    private IStateStore? _stateStore;
    private ITransport? _transport;
    private ICommunicationInfoValidator? _communicationInfoValidator;
    private DeRecProtocolConfig _config = new();

    /// <summary>
    /// Construct a builder bound to a specific secret.
    ///
    /// <paramref name="secretId"/> identifies the single secret this
    /// protocol instance manages. Apps that juggle multiple secrets
    /// instantiate one <see cref="DeRecProtocol"/> per id.
    /// </summary>
    public DeRecProtocolBuilder(ulong secretId)
    {
        _secretId = secretId;
    }

    /// <summary>Set the channel-store implementation. Required.</summary>
    public DeRecProtocolBuilder WithChannelStore(IChannelStore store)
    {
        _channelStore = store ?? throw new ArgumentNullException(nameof(store));
        return this;
    }

    /// <summary>Set the share-store implementation. Required.</summary>
    public DeRecProtocolBuilder WithShareStore(IShareStore store)
    {
        _shareStore = store ?? throw new ArgumentNullException(nameof(store));
        return this;
    }

    /// <summary>Set the secret-store implementation. Required.</summary>
    public DeRecProtocolBuilder WithSecretStore(ISecretStore store)
    {
        _secretStore = store ?? throw new ArgumentNullException(nameof(store));
        return this;
    }

    /// <summary>Set the user-secret-store implementation. Required.</summary>
    public DeRecProtocolBuilder WithUserSecretStore(IUserSecretStore store)
    {
        _userSecretStore = store ?? throw new ArgumentNullException(nameof(store));
        return this;
    }

    /// <summary>Set the state-store implementation. Required.</summary>
    public DeRecProtocolBuilder WithStateStore(IStateStore store)
    {
        _stateStore = store ?? throw new ArgumentNullException(nameof(store));
        return this;
    }

    /// <summary>
    /// Set every store in one call. Forwards to <see cref="WithChannelStore"/>,
    /// <see cref="WithShareStore"/>, <see cref="WithSecretStore"/>,
    /// <see cref="WithUserSecretStore"/> and <see cref="WithStateStore"/> in
    /// turn, so calling one of them again afterwards replaces just that
    /// store.
    /// </summary>
    public DeRecProtocolBuilder WithStores(DeRecStores stores)
    {
        if (stores is null) throw new ArgumentNullException(nameof(stores));
        return WithChannelStore(stores.ChannelStore)
            .WithShareStore(stores.ShareStore)
            .WithSecretStore(stores.SecretStore)
            .WithUserSecretStore(stores.UserSecretStore)
            .WithStateStore(stores.StateStore);
    }

    /// <summary>Set the transport implementation. Required.</summary>
    public DeRecProtocolBuilder WithTransport(ITransport transport)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        return this;
    }

    /// <summary>
    /// Check, and trim, the communication info every peer sends, before it
    /// is stored or offered to the application. Optional.
    /// </summary>
    /// <remarks>
    /// A peer's entries are its own word and the protocol sets no limit on
    /// them; an owner puts every helper's entries in each share it sends. See
    /// <see cref="ICommunicationInfoValidator"/> for when it is called and
    /// what its answer does. Default: none — every peer's entries are stored
    /// as received.
    /// </remarks>
    public DeRecProtocolBuilder WithCommunicationInfoValidator(ICommunicationInfoValidator validator)
    {
        _communicationInfoValidator = validator ?? throw new ArgumentNullException(nameof(validator));
        return this;
    }

    /// <summary>
    /// Set every transport endpoint this application serves, in the order
    /// given. Required.
    /// </summary>
    /// <remarks>
    /// The order is this application's own preference and decides which of
    /// a peer's offered endpoints gets used — it is not sorted, deduplicated,
    /// or reordered. Every listed transport must actually be served, because
    /// delivery is push-only: listing an endpoint this application does not
    /// serve makes pairing succeed and replies vanish.
    /// </remarks>
    public DeRecProtocolBuilder WithOwnTransports(IEnumerable<TransportProtocol> transports)
    {
        if (transports is null) throw new ArgumentNullException(nameof(transports));
        _config = _config with { OwnTransports = new List<TransportProtocol>(transports) };
        return this;
    }

    /// <summary>
    /// The starting threshold: the minimum number of subshares required to
    /// reconstruct the secret, for a secret with no threshold stored.
    /// Not calling this leaves the Rust library's default (3) in force.
    /// </summary>
    /// <remarks>
    /// Every publish stores the threshold it used
    /// (<see cref="UserSecrets.Threshold"/>), the roster carries it, and
    /// <c>RestoreAsync</c> and replica hydration put it back. A round splits
    /// at <see cref="ProtectSecretParams.Threshold"/>, otherwise at the stored
    /// threshold, and only otherwise at this value, so changing it later does
    /// not change a stored threshold.
    /// </remarks>
    public DeRecProtocolBuilder WithThreshold(int threshold)
    {
        _config = _config with { Threshold = threshold };
        return this;
    }

    /// <summary>
    /// Configure how long the protocol waits on each thing that can keep it
    /// waiting. Not calling this leaves every library default in force, as
    /// does leaving any individual field of <see cref="Timeouts"/> null.
    /// </summary>
    /// <remarks>
    /// These were one setting until it became clear they answer different
    /// questions. <see cref="Timeouts.InboundMessage"/> is a security
    /// boundary — how stale a message may be and still be accepted — so it
    /// must tolerate transport latency and clock skew. The other three are
    /// liveness budgets. Values are forwarded verbatim; clamping and
    /// defaulting are library decisions.
    /// </remarks>
    public DeRecProtocolBuilder WithTimeouts(Timeouts timeouts)
    {
        _config = _config with { Timeouts = timeouts };
        return this;
    }

    /// <summary>
    /// Accept plaintext <c>http://</c> and <c>grpc://</c> transport endpoints.
    /// <b>Development only.</b> Default: <c>false</c>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// With <c>false</c>, plaintext is accepted in exactly one situation: an
    /// endpoint this device configured for <em>itself</em> that names loopback
    /// (<c>localhost</c>, <c>127.0.0.1</c>, <c>::1</c>). A local dev server
    /// therefore needs no configuration at all.
    /// </para>
    /// <para>
    /// With <c>true</c>, plaintext is accepted for any host on any path,
    /// including endpoints a peer supplies. That is what makes the LAN case
    /// work — a phone talking to a laptop, where neither side is loopback —
    /// and why the name is blunt.
    /// </para>
    /// <para>
    /// This is a guardrail, not transport security. The SDK opens no sockets;
    /// delivery is your <c>ITransport</c>. Nothing here stops an application
    /// sending plaintext — it governs which endpoints the protocol will
    /// record, propagate to peers, and reply to.
    /// </para>
    /// </remarks>
    public DeRecProtocolBuilder WithUnsafeConnection(bool allow)
    {
        _config = _config with { UnsafeConnection = allow };
        return this;
    }

    /// <summary>
    /// Key/value pairs included in pairing-request and pairing-response
    /// <c>CommunicationInfo</c>. Default: empty.
    /// </summary>
    public DeRecProtocolBuilder WithCommunicationInfo(Dictionary<string, string> info)
    {
        if (info is null) throw new ArgumentNullException(nameof(info));
        _config = _config with { CommunicationInfo = info };
        return this;
    }

    /// <summary>
    /// Who answers an inbound request whose handling failed. <c>true</c>: the
    /// library sends the response itself. <c>false</c>: nothing is sent, and
    /// the <see cref="RequestFailedEvent"/> carries a token to pass to
    /// <c>RejectAsync</c>. Default: false.
    /// </summary>
    public DeRecProtocolBuilder WithAutoRespondOnFailure(bool enabled)
    {
        _config = _config with { AutoRespondOnFailure = enabled };
        return this;
    }

    /// <summary>
    /// The oldest protocol version whose messages this device still accepts.
    /// A message whose envelope names an older version is reported as
    /// <see cref="MessageIgnoredEvent"/> with
    /// <see cref="IgnoreReason.ProtocolVersionTooOld"/>: nothing is decrypted,
    /// stored or answered. Pairing messages are included, so a device on an
    /// older version can no longer pair either. Default: 0.0, accepting every
    /// version.
    /// </summary>
    /// <remarks>
    /// The envelope's version is authenticated: a copy inside the encrypted
    /// payload is checked against it, and a message whose copy differs is
    /// ignored with <see cref="IgnoreReason.ProtocolVersionMismatch"/>. A
    /// message from an earlier release carries no copy, which reads as 0.0.
    /// Raising the minimum to 0.1 once every peer runs 0.1.0 or later stops
    /// accepting older releases.
    /// </remarks>
    public DeRecProtocolBuilder WithMinProtocolVersion(uint major, uint minor)
    {
        _config = _config with { MinProtocolVersion = new ProtocolVersion(major, minor) };
        return this;
    }

    /// <summary>
    /// Whether the owner advances channel keys: each helper channel one epoch
    /// in every sharing round that reaches the threshold, and the replica
    /// group channel one epoch on every publish to replicas. A channel
    /// advances only when both ends rotate and every other replica group
    /// member follows rotation too. <see cref="KeyRotation.Off"/> keeps the
    /// current key; <see cref="KeyRotation.Required"/> also refuses to pair
    /// with a peer that does not rotate. Default:
    /// <see cref="KeyRotation.Off"/>.
    /// </summary>
    public DeRecProtocolBuilder WithKeyRotation(KeyRotation keyRotation)
    {
        _config = _config with { KeyRotation = keyRotation };
        return this;
    }

    /// <summary>
    /// Whether a completed pairing with a helper starts a sharing round on
    /// its own: when <c>PairingCompletedEvent</c> reports a paired helper
    /// channel, or when <c>VerifyFingerprintAsync</c> confirms a
    /// <c>NoKeys</c> pairing. Off, nothing is published, and the application
    /// starts <c>FlowKind.ProtectSecret</c> when it decides. A pairing the
    /// helper has not confirmed is not to be trusted: confirm it with
    /// <see cref="WithDiscoveryAfterPairing"/> and share once
    /// <c>SecretsDiscoveredEvent</c> arrives from that helper. Replica
    /// pairings and the publish after an unpair are not affected.
    /// Default: true.
    /// </summary>
    public DeRecProtocolBuilder WithSharingAfterPairing(bool enabled)
    {
        _config = _config with { SharingAfterPairing = enabled };
        return this;
    }

    /// <summary>
    /// Whether a completed pairing with a helper sends it a Discovery
    /// request on its own, at the same moments
    /// <see cref="WithSharingAfterPairing"/> would share. The helper's answer
    /// confirms the channel; a request that cannot be sent is reported as
    /// <c>DiscoveryFailedEvent</c>. Independent of
    /// <see cref="WithSharingAfterPairing"/>: with both on, the sharing round
    /// does not wait for the answer. Default: false.
    /// </summary>
    public DeRecProtocolBuilder WithDiscoveryAfterPairing(bool enabled)
    {
        _config = _config with { DiscoveryAfterPairing = enabled };
        return this;
    }

    /// <summary>
    /// Whether the unpair initiator waits for the peer's ack before
    /// dropping local state. Default: <see cref="UnpairAck.Required"/>.
    /// </summary>
    public DeRecProtocolBuilder WithUnpairAck(UnpairAck ack)
    {
        _config = _config with { UnpairAck = ack };
        return this;
    }

    /// <summary>
    /// Whether outbound requests carry an ephemeral <c>replyTo</c>
    /// pointing at this node's own transport. Default: false.
    /// </summary>
    public DeRecProtocolBuilder WithAutoReplyTo(bool enabled)
    {
        _config = _config with { AutoReplyTo = enabled };
        return this;
    }

    /// <summary>
    /// Per-flow auto-accept policy. When a flow's property on the
    /// policy is <c>true</c>, <see cref="DeRecProtocol.ProcessAsync"/>
    /// internally accepts the inbound request and emits
    /// <see cref="AutoAcceptedEvent"/> in place of
    /// <see cref="ActionRequiredEvent"/>. Read the per-property
    /// caveats on <see cref="AutoAcceptPolicy"/> before enabling.
    /// Default: every property <c>false</c>.
    /// </summary>
    public DeRecProtocolBuilder WithAutoAccept(AutoAcceptPolicy policy)
    {
        if (policy is null) throw new ArgumentNullException(nameof(policy));
        _config = _config with { AutoAccept = policy };
        return this;
    }

    /// <summary>
    /// Configure this node's local <c>replica_id</c>. Required for any
    /// replica-mode pairing. Default: unset.
    /// </summary>
    /// <remarks>
    /// Obtain the id once per device from <see cref="GenerateReplicaId"/>,
    /// persist it, and pass the same value on every init.
    /// </remarks>
    public DeRecProtocolBuilder WithReplicaId(ulong id)
    {
        _config = _config with { ReplicaId = id };
        return this;
    }

    /// <summary>
    /// A fresh replica identity, never <c>0</c>. Mirrors the Rust
    /// <c>generate_replica_id</c>. Call it once per device, persist the
    /// result, and pass that same value to <see cref="WithReplicaId"/> on
    /// every init.
    /// </summary>
    public static ulong GenerateReplicaId() =>
        DeRec.Library.Native.Protocol.derec_generate_replica_id();

    /// <summary>
    /// Declare the bounds this node advertises during pair negotiation.
    /// </summary>
    /// <remarks>
    /// Embedded in outbound <c>PairRequest</c>/<c>PairResponse</c> envelopes
    /// and checked against the peer's range on inbound ones: a range that
    /// fails to intersect refuses the pairing. A responder answers with
    /// <c>INCOMPATIBLE_PARAMETER_RANGE</c> and reports a
    /// <see cref="PairingRefusedEvent"/>; an initiator fails, with
    /// <see cref="DeRecCode.IncompatibleParameterRange"/> when it finds the
    /// mismatch itself. Default: unset — no constraints advertised, every
    /// peer range accepted.
    /// </remarks>
    /// <remarks>
    /// Share size is enforced by the helper; frequency limits are enforced
    /// by the app's share store (refuse from <c>Save</c>/
    /// <c>RecordVerification</c>); the deletion and deactivation timeouts
    /// are checked at pairing only.
    /// </remarks>
    public DeRecProtocolBuilder WithParameterRange(ParameterRange range)
    {
        _config = _config with { ParameterRange = range };
        return this;
    }

    /// <summary>
    /// Cap the total number of subshares one sharing round may split the
    /// secret into — the sum of every helper's weight. Default: unset, no cap.
    /// </summary>
    /// <remarks>
    /// Checked only by <c>start(ProtectSecret)</c>, including the publishes
    /// the library starts itself: a round over the cap fails with
    /// <see cref="DeRecCode.TooManySubshares"/> before anything is sent.
    /// Recovery applies no cap. Recovering costs time that grows
    /// quadratically with the total number of subshares, so the cap bounds
    /// what a later recovery must do. A cap below the threshold makes
    /// <see cref="Build"/> throw a <see cref="DeRecException"/>
    /// (<c>InvalidInput</c>).
    /// </remarks>
    public DeRecProtocolBuilder WithMaxSubshares(ulong max)
    {
        _config = _config with { MaxSubshares = max };
        return this;
    }

    /// <summary>
    /// Apply every setting <paramref name="config"/> sets over this builder's
    /// current values; a setting it leaves unset is untouched. Mirrors the
    /// Rust <c>with_config</c>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Layering is last-write-wins per setting: a general config, then a
    /// per-user config, then individual <c>WithX</c> calls. Timeouts layer per
    /// timeout, so a later config that sets only
    /// <see cref="Timeouts.InboundMessage"/> keeps the
    /// <see cref="Timeouts.SharingRound"/> an earlier config or
    /// <see cref="WithTimeouts"/> set. Every other nested value replaces the
    /// current one as a whole.
    /// </para>
    /// <para>
    /// Nothing is validated here. The library checks the result at
    /// <see cref="Build"/>, exactly as it checks the same value set through
    /// its <c>WithX</c> method.
    /// </para>
    /// </remarks>
    public DeRecProtocolBuilder WithConfig(DeRecProtocolConfig config)
    {
        if (config is null) throw new ArgumentNullException(nameof(config));
        var current = _config;
        _config = new DeRecProtocolConfig
        {
            Threshold = config.Threshold ?? current.Threshold,
            MaxSubshares = config.MaxSubshares ?? current.MaxSubshares,
            Timeouts = (config.Timeouts, current.Timeouts) switch
            {
                (null, var held) => held,
                (var set, null) => set,
                (var set, var held) => new Timeouts(
                    InboundMessage: set.InboundMessage ?? held.InboundMessage,
                    SharingRound: set.SharingRound ?? held.SharingRound,
                    UnpairAck: set.UnpairAck ?? held.UnpairAck,
                    GetShareResponse: set.GetShareResponse ?? held.GetShareResponse,
                    Pairing: set.Pairing ?? held.Pairing,
                    ExpiredChannels: set.ExpiredChannels ?? held.ExpiredChannels),
            },
            ParameterRange = config.ParameterRange ?? current.ParameterRange,
            AutoAccept = config.AutoAccept ?? current.AutoAccept,
            AutoRespondOnFailure = config.AutoRespondOnFailure ?? current.AutoRespondOnFailure,
            KeyRotation = config.KeyRotation ?? current.KeyRotation,
            SharingAfterPairing = config.SharingAfterPairing ?? current.SharingAfterPairing,
            DiscoveryAfterPairing = config.DiscoveryAfterPairing ?? current.DiscoveryAfterPairing,
            AutoReplyTo = config.AutoReplyTo ?? current.AutoReplyTo,
            UnpairAck = config.UnpairAck ?? current.UnpairAck,
            UnsafeConnection = config.UnsafeConnection ?? current.UnsafeConnection,
            CommunicationInfo = config.CommunicationInfo ?? current.CommunicationInfo,
            OwnTransports = config.OwnTransports ?? current.OwnTransports,
            ReplicaId = config.ReplicaId ?? current.ReplicaId,
            MinProtocolVersion = config.MinProtocolVersion ?? current.MinProtocolVersion,
        };
        return this;
    }

    /// <summary>
    /// Finalize the configuration. Throws <see cref="DeRecException"/> with
    /// <see cref="DeRecCode.InvalidInput"/>, naming the missing dependency,
    /// if a store or the transport was not set.
    /// </summary>
    public DeRecProtocol Build()
    {
        return new DeRecProtocol(
            secretId: _secretId,
            channelStore: _channelStore,
            shareStore: _shareStore,
            secretStore: _secretStore,
            userSecretStore: _userSecretStore,
            stateStore: _stateStore,
            transport: _transport,
            communicationInfoValidator: _communicationInfoValidator,
            config: _config);
    }
}

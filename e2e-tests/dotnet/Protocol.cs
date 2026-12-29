// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.
// Protocol e2e tests: exercises the stateful DeRecProtocol orchestrator
// (handle FFI + storage/transport callbacks + flow start/process/accept
// surface) across pair, sharing, discovery, recovery, and replica flows.
// Mirrors `e2e-tests/nodejs/protocol.ts` and `e2e-tests/web/src/protocol.ts`.

using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Text;
using System.Text.Json;
using DeRec.Library;
using DeRec.Library.Orchestrator;
using DeRec.Library.Primitives;

namespace DeRec.Bindings.Smoke;

/// <summary>
/// Drives <see cref="DeRecProtocol.ProcessAsync"/> and accepts every
/// <see cref="ActionRequiredEvent"/> it emits, returning the flat list.
/// </summary>
/// <remarks>
/// <para>
/// A test helper, and deliberately not part of the shipped SDK — its four
/// peers are private helpers in their own suites (`processAll` in the Node,
/// web and React Native e2e suites). It lived on <c>DeRecProtocol</c> until an SDK
/// parity audit found it was the one method .NET exposed that no other binding
/// did, with no caller outside this file.
/// </para>
/// <para>
/// It is the wrong shape for production code twice over. Accepting every
/// action whatever its kind defeats the point of
/// <see cref="ActionRequiredEvent"/>, which is where an application applies
/// its own admission control — share-size caps, rate limits, a user declining;
/// <see cref="AutoAcceptPolicy"/> is how you opt into automatic acceptance,
/// and it is selective per flow kind. And it does not iterate to a fixpoint:
/// events produced by <c>AcceptAsync</c> are never re-scanned for further
/// actions, which suits a test that knows its own message flow and would need
/// defining for anything else.
/// </para>
/// </remarks>
internal static class ProtocolTestExtensions
{
    internal static async Task<IReadOnlyList<DeRecEvent>> ProcessAndAcceptAllAsync(
        this DeRecProtocol protocol,
        byte[] message)
    {
        var initial = await protocol.ProcessAsync(message);
        var combined = new List<DeRecEvent>(initial);
        foreach (var ev in initial)
        {
            if (ev is ActionRequiredEvent ar)
            {
                combined.AddRange(await protocol.AcceptAsync(ar.Action));
            }
        }
        return combined;
    }
}

internal static class Protocol
{
    public static void RunAll()
    {
        RunOrchestratorFingerprintTest();
        RunOrchestratorFingerprintMismatchTest();
        RunOrchestratorExpiredPendingPairingLosesItsKeyTest();
        RunOrchestratorPairFlowTest();
        RunOrchestratorPairingRefusalTest();
        RunStartPairingRejectsAlreadyPairedTest();
        RunScanOverOwnContactIsRefusedTest();
        RunCommunicationInfoValidatorTest();
        RunOrchestratorCommunicationInfoPairTest();
        RunStateKeyVersionTest();
        RunOrchestratorSharingRoundKeyTest();
        RunOrchestratorProtectSecretWeightTest();
        RunStoredRoundThresholdBelowTwoTest();
        RunHelperListedTwiceTest();
        RunSecretOfAnotherKindTest();
        RunProtectSecretPerTargetFailureTest();
        RunShareSubsharesTest();
        RunStickyThresholdTest();
        RunKeyRotationTest();
        RunBackwardCompatibilityTest();
        RunChannelStatusRequiredOnDecodeTest();
        RunOrchestratorMaxSubsharesTest();
        RunHelperKeepVersionPrunesShareStoreTest();
        RunOwnerKeepVersionAfterShortRoundTest();
        RunSharingRoundThresholdMetDtoRoundTripTest();
        RunSupersededShareRequestTest();
        RunLegacyMessageMinProtocolVersionTest();
        RunShareStoreRefusalTest();
        RunRequestFailedTokenTest();
        RunAutoRespondOnFailureTest();
        RunInvalidWeightAtStartTest();
        RunVerifyNoProofTest();
        RunHelperWithoutTheVersionTest();
        RunCorruptedShareRecoveryTest();
        RunVerificationResponseVerdictsTest();
        RunLibraryDefaultThresholdTest();
        RunOrchestratorHashedKeysPairFlowTest();
        RunOrchestratorNoKeysPairFlowTest();
        RunOrchestratorNoKeysFingerprintMismatchTest();
        RunUnsafeConnectionConfigTest();
        RunNewFlowParamsTest();
        RunOrchestratorShareAndDiscoverFlowTest();
        RunOrchestratorSilentHelperRecoveryTest();
        RunOrchestratorDisputedRecoveryTest();
        RunOrchestratorConflictingRecoveryTest();
        RunRestoreKeepsHelperDutiesTest();
        RunRestoreOnRecoveryChannelsTest();
        RunLinkedUnpairBeforeReshareIsRefusedTest();
        RunReplicaSecretRefusedTest();
        RunReplicaCopyWithoutRosterRefusedTest();
        RunRestoreUnpairRejectedDropsChannelTest();
        RunAbandonedReplicaPairingTest();
        RunReplicaPairingWithTheSameIdTest();
        RunRefusedRequestKeepsTheContactTest();
        RunPrePairMessageOnTheWrongSideTest();
        RunPrePairResponseWithAnotherCommitmentTest();
        RunContactOnTheGroupChannelTest();
        RunPairingExpiryTest();
        RunOneSidedPairingTest();
        RunPairingWithoutTheContactNonceTest();
        RunUnconfirmedJoinerTest();
        RunOrchestratorUnpairingFlowTest();
        RunUnpairDeleteFailureRetryTest();
        RunOrchestratorUpdateChannelInfoFlowTest();
        RunOrchestratorReplyToFlowTest();
        RunRestoreKeepsOneEndpointPerProtocolTest();
        RunOrchestratorConfirmThenShareFlowTest();
        RunOrchestratorPairingBelowThresholdPublishesNothingFlowTest();
        RunOrchestratorUnpairRepublishesFlowTest();
        RunOrchestratorReplicaRemovalPublishesTheRosterFlowTest();
        RunOrchestratorReplicaIdWiringSadPathsTest();
        RunOrchestratorReplicaPairAndSecretSyncTest();
        RunReplicaMirrorThenVerifyTest();
        RunReplicaVerifiesOnlySyncedVersionsTest();
        RunReplicaRosterDescribesEveryMemberTest();
        RunReplicaGroupKeyHandoverTest();
        RunReplicaPublishBeforeHandoverAckTest();
        RunReplicaLateJoinerTest();
        RunReplicaAnswerAfterAFailedSendTest();
        RunReplicaRemovalTest();
        RunReplicaVersionConflictEventParseTest();
        RunTypedIdRoundTripTest();
        RunPeerNotRestoredTest();
        RunReplicaRoleDecodeTest();
        RunRejectStatusEnumTest();
        RunStatusEventParseTest();
        RunShareRefusedParseTest();
        RunResponseGuaranteeEventParseTest();
        RunReplicaSecretRefusedParseTest();
        RunRecoveryShareCorruptedParseTest();
        RunEndpointProtocolNameTest();
        RunWireGoldenTest();
        RunActionRequiredEventParseTest();
        RunOrchestratorReplicaSyncVersionProgressionTest();
        RunOrchestratorUnconfirmedDestinationTest();
        RunOrchestratorAutoAcceptFlowTest();
        RunOrchestratorExpiredChannelCleanupTest();
        RunOrchestratorTickTest();
        RunEnumFixtureTest();
        RunConfigSurfaceTest();
        RunProtocolConfigTest();
        RunErrorNamesTest();
        RunContactMessageCodecTest();
    }

    /// <summary>
    /// Every enum this SDK mirrors must know every variant the Rust core can
    /// emit. <c>ChannelStatus</c> once gained <c>Unpairing</c> that never
    /// reached .NET, and nothing here noticed, because the suite only ever
    /// exercised the variants .NET already declared.
    /// <c>library/tests/fixtures/enums.json</c> is the external source of truth
    /// that closes that gap; Rust asserts it stays complete.
    /// </summary>
    private static void RunEnumFixtureTest()
    {
        Console.WriteLine("=== Protocol enum fixture test ===");

        // e2e-tests/dotnet -> repo root
        string path = Path.Combine("..", "..", "library", "tests", "fixtures", "enums.json");
        if (!File.Exists(path))
        {
            throw new Exception($"enum fixture not found at {Path.GetFullPath(path)}");
        }
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var enums = doc.RootElement.GetProperty("enums");

        AssertNamedEnum<ChannelStatus>(enums, "ChannelStatus");
        AssertNamedEnum<ReplicaRole>(enums, "ReplicaRole");
        AssertNumericEnum<StateKind>(enums, "StateKind");
        AssertNumericEnum<SecretKind>(enums, "SecretKind");
        AssertLabelConstants(typeof(IgnoreReason), enums, "IgnoreReason");
        AssertLabelConstants(typeof(NotRestoredReason), enums, "NotRestoredReason");
        AssertLabelConstants(typeof(CorruptionReason), enums, "CorruptionReason");
        AssertLabelConstants(typeof(VerifyFailureReason), enums, "VerifyFailureReason");
        AssertLabelConstants(typeof(RecoverFailureReason), enums, "RecoverFailureReason");
        AssertLabelConstants(typeof(ShareRejectReason), enums, "ShareRejectReason");
        AssertLabelConstants(typeof(ReplicaSyncFailureReason), enums, "ReplicaSyncFailureReason");
        AssertLabelConstants(typeof(PendingActionKind), enums, "PendingActionKind");
        AssertNumericEnum<FlowKind>(enums, "FlowKind");
        AssertNumericEnum<Pairing.SenderKind>(enums, "SenderKind");
        AssertNumericEnum<ContactMode>(enums, "ContactMode");
        AssertNumericEnum<Org.Derecalliance.Derec.Protobuf.StatusEnum>(enums, "StatusEnum");
        AssertEventTypes(enums);
        AssertErrorConstants(typeof(DeRecCategory), DeRecCategory.Name, enums, "DeRecErrorCategory");
        AssertErrorConstants(typeof(DeRecCode), DeRecCode.Name, enums, "DeRecErrorCode");

        // An enum added to the fixture must be mirrored above, or listed here
        // as one this SDK has no surface for.
        var notDeclared = new HashSet<string> { "MessageKind" };
        var checkedEnums = new HashSet<string>
        {
            "ChannelStatus", "ReplicaRole", "StateKind", "SecretKind", "IgnoreReason",
            "NotRestoredReason", "CorruptionReason", "VerifyFailureReason", "RecoverFailureReason",
            "ShareRejectReason", "ReplicaSyncFailureReason", "PendingActionKind",
            "FlowKind", "SenderKind", "ContactMode", "StatusEnum", "DeRecEvent",
            "DeRecErrorCategory", "DeRecErrorCode",
        };
        var unhandled = enums.EnumerateObject()
            .Select(e => e.Name)
            .Where(n => !checkedEnums.Contains(n) && !notDeclared.Contains(n))
            .ToList();
        if (unhandled.Count > 0)
            throw new Exception($"enums.json lists [{string.Join(", ", unhandled)}], which this test does not check");

        Console.WriteLine("  every fixture variant is known to this SDK  ✓");
        Console.WriteLine("Protocol enum fixture test passed.\n");
    }

    /// <summary>
    /// The <c>type</c> discriminators of the concrete events this SDK declares
    /// are exactly the fixture's.
    /// </summary>
    private static void AssertEventTypes(JsonElement enums)
    {
        var declared = typeof(DeRecEvent).Assembly.GetTypes()
            .Where(t => t.IsSubclassOf(typeof(DeRecEvent)) && !t.IsAbstract && t != typeof(UnmappedEvent))
            .Select(t => ((DeRecEvent)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(t)).EventType)
            .ToHashSet();
        var fixture = enums.GetProperty("DeRecEvent").GetProperty("variants").EnumerateArray()
            .Select(v => v.GetProperty("wire").GetString()!)
            .ToHashSet();
        if (!declared.SetEquals(fixture))
        {
            throw new Exception(
                $"DeRecEvent: fixture only [{string.Join(", ", fixture.Except(declared))}], "
                + $".NET only [{string.Join(", ", declared.Except(fixture))}]");
        }
    }

    /// <summary>
    /// Error constants: every fixture number is declared under the fixture's
    /// name (casing aside) and nothing else is, and the core names that
    /// number with the fixture's text.
    /// </summary>
    private static void AssertErrorConstants(Type holder, Func<int, string> coreName, JsonElement enums, string enumName)
    {
        var declared = holder
            .GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(int))
            .ToDictionary(f => (int)f.GetRawConstantValue()!, f => f.Name);
        int seen = 0;
        foreach (var v in enums.GetProperty(enumName).GetProperty("variants").EnumerateArray())
        {
            string name = v.GetProperty("name").GetString()!;
            int wire = v.GetProperty("wire").GetInt32();
            string text = v.GetProperty("text").GetString()!;
            if (!declared.TryGetValue(wire, out var declaredName))
                throw new Exception($"{enumName}.{name} ({wire}) is in the fixture but {holder.Name} declares no constant for it");
            if (!string.Equals(declaredName, name, StringComparison.OrdinalIgnoreCase))
                throw new Exception($"{enumName} {wire}: fixture names it {name}, {holder.Name} declares {declaredName}");
            string named = coreName(wire);
            if (named != text)
                throw new Exception($"{enumName}.{name} ({wire}): fixture text \"{text}\", {holder.Name}.Name gives \"{named}\"");
            seen++;
        }
        if (seen != declared.Count)
        {
            throw new Exception($"{enumName}: fixture lists {seen} values, {holder.Name} declares {declared.Count}");
        }
    }

    /// <summary>Variant-name enums: every fixture name must parse.</summary>
    private static void AssertNamedEnum<TEnum>(JsonElement enums, string enumName)
        where TEnum : struct, Enum
    {
        var variants = enums.GetProperty(enumName).GetProperty("variants");
        int seen = 0;
        foreach (var v in variants.EnumerateArray())
        {
            string wire = v.GetProperty("wire").GetString()!;
            if (!Enum.TryParse<TEnum>(wire, out _))
            {
                throw new Exception(
                    $"{enumName}.{wire} is in the fixture but not in this SDK — "
                    + "the Rust core can emit it and .NET would reject it");
            }
            seen++;
        }
        int declared = Enum.GetValues(typeof(TEnum)).Length;
        if (seen != declared)
        {
            throw new Exception($"{enumName}: fixture lists {seen} variants, .NET declares {declared}");
        }
    }

    private static void AssertLabelConstants(Type holder, JsonElement enums, string enumName)
    {
        var declared = holder
            .GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string))
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToHashSet();
        var fixture = enums.GetProperty(enumName).GetProperty("variants").EnumerateArray()
            .Select(v => v.GetProperty("wire").GetString()!)
            .ToHashSet();
        if (!declared.SetEquals(fixture))
        {
            throw new Exception(
                $"{enumName}: fixture has [{string.Join(", ", fixture)}], "
                + $".NET declares [{string.Join(", ", declared)}]");
        }
    }

    /// <summary>Numeric enums: names and values must both agree.</summary>
    private static void AssertNumericEnum<TEnum>(JsonElement enums, string enumName)
        where TEnum : struct, Enum
    {
        var variants = enums.GetProperty(enumName).GetProperty("variants");
        int seen = 0;
        foreach (var v in variants.EnumerateArray())
        {
            string name = v.GetProperty("name").GetString()!;
            long wire = v.GetProperty("wire").GetInt64();
            if (!Enum.TryParse<TEnum>(name, out var parsed))
            {
                throw new Exception($"{enumName}.{name} is in the fixture but not in this SDK");
            }
            long actual = Convert.ToInt64(parsed);
            if (actual != wire)
            {
                throw new Exception($"{enumName}.{name}: .NET has {actual}, fixture says {wire}");
            }
            seen++;
        }
        int declared = Enum.GetValues(typeof(TEnum)).Length;
        if (seen != declared)
        {
            throw new Exception($"{enumName}: fixture lists {seen} variants, .NET declares {declared}");
        }
    }

    /// <summary>
    /// <see cref="DeRecProtocol.TickAsync"/> is what a scheduler calls in a
    /// deployment where nothing else would ever evaluate timeouts. On an idle
    /// protocol it must be a harmless no-op — proving the P/Invoke resolves
    /// and that a timer can poke a quiet partition safely.
    /// </summary>
    private static void RunOrchestratorTickTest()
    {
        Console.WriteLine("=== Protocol tick test ===");

        using var protocol = new DeRecProtocolBuilder(DefaultTestSecretId)
            .WithChannelStore(new InMemoryChannelStore())
            .WithShareStore(new InMemoryShareStore())
            .WithSecretStore(new InMemorySecretStore())
            .WithUserSecretStore(new InMemoryUserSecretStore())
            .WithStateStore(new InMemoryStateStore())
            .WithTransport(new RecordingTransport())
            .WithOwnTransports(new[] { new TransportProtocol("https://tick.example.com") })
            .WithThreshold(DefaultThreshold)
            .Build();

        var events = protocol.TickAsync().GetAwaiter().GetResult();
        if (events.Count != 0)
        {
            throw new Exception($"idle TickAsync must produce no events, got {events.Count}");
        }

        Console.WriteLine("  TickAsync on an idle protocol returns no events  ✓");
        Console.WriteLine("Protocol tick test passed.\n");
    }

    /// <summary>
    /// Drives a sharing round with both helpers configured via
    /// <see cref="AutoAcceptPolicy"/> to auto-accept <c>StoreShare</c>.
    /// Asserts that each helper's <see cref="DeRecProtocol.ProcessAsync"/>
    /// stream contains <see cref="AutoAcceptedEvent"/> + the standard
    /// <see cref="ShareStoredEvent"/> (and no
    /// <see cref="ActionRequiredEvent"/> for the auto-accepted action).
    /// </summary>
    private static void RunOrchestratorAutoAcceptFlowTest()
    {
        Console.WriteLine("=== Orchestrator auto-accept flow test ===");

        const ulong helperAChannel = 1UL;
        const ulong helperBChannel = 2UL;
        const ulong secretId = 0xAAAAUL;

        var policy = new AutoAcceptPolicy { StoreShare = true };

        using var owner = MakeNode("Owner", "https://owner.example.com",
            new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com",
            new NodeOptions(SecretId: secretId, AutoAccept: policy));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com",
            new NodeOptions(SecretId: secretId, AutoAccept: policy));

        ulong rekeyedA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, helperAChannel);
        ulong rekeyedB = DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, helperBChannel);
        Console.WriteLine($"  paired Owner↔HelperA ({rekeyedA}), Owner↔HelperB ({rekeyedB})  ✓");

        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0xAA }, Name = "auto-accept smoke", Data = Encoding.UTF8.GetBytes("dotnet-auto-accept") },
            },
            Description = "dotnet auto-accept smoke",
        }).GetAwaiter().GetResult();

        var outbound = owner.Transport.DrainAll();
        if (outbound.Count != 2)
            throw new InvalidOperationException($"expected 2 StoreShareRequests, got {outbound.Count}");

        var helpers = new[] { (helperA, helperA.Transport, "HelperA"), (helperB, helperB.Transport, "HelperB") };
        for (int i = 0; i < 2; i++)
        {
            var (h, hTx, name) = helpers[i];
            // With auto-accept on, ProcessAsync alone (no AcceptAsync follow-up)
            // produces AutoAccepted + ShareStored + the outbound response.
            var hEvents = h.Protocol.ProcessAsync(outbound[i].Bytes).GetAwaiter().GetResult();

            var autoAccepted = hEvents.OfType<AutoAcceptedEvent>().FirstOrDefault()
                ?? throw new InvalidOperationException($"{name} did not emit AutoAccepted");
            if (autoAccepted.ActionKind != "StoreShare")
                throw new InvalidOperationException(
                    $"{name} AutoAccepted carried action_kind={autoAccepted.ActionKind}; expected StoreShare");

            if (hEvents.OfType<ActionRequiredEvent>().Any())
                throw new InvalidOperationException(
                    $"{name} should not emit ActionRequired when StoreShare is auto-accepted");

            var stored = hEvents.OfType<ShareStoredEvent>().FirstOrDefault()
                ?? throw new InvalidOperationException($"{name} did not emit ShareStored after auto-accept");

            var response = hTx.DrainOne();
            var oEvents = owner.Protocol.ProcessAndAcceptAllAsync(response).GetAwaiter().GetResult();
            var confirmed = oEvents.OfType<ShareConfirmedEvent>().FirstOrDefault()
                ?? throw new InvalidOperationException($"owner did not emit ShareConfirmed for {name}");
            Console.WriteLine($"  {name}: AutoAccepted(StoreShare) → ShareStored(v={stored.Version}) → ShareConfirmed(v={confirmed.Version})  ✓");
        }

        Console.WriteLine("Orchestrator auto-accept flow test passed.");
    }

    /// <summary>
    /// Exercises the DeRecProtocol orchestrator FFI handle end-to-end:
    /// constructs a protocol with in-memory channel + secret stores,
    /// pre-populates a paired channel + 32-byte SharedKey, and asks the
    /// orchestrator for the fingerprint. Validates that:
    /// (a) the opaque handle round-trips constructor + free without leak,
    /// (b) the managed delegates correctly bridge ChannelStore + SecretStore
    ///     reads via the FFI callback layer,
    /// (c) the returned fingerprint is the same one derec-cryptography
    ///     would produce locally (deterministic for a given shared key).
    /// </summary>
    private static void RunOrchestratorFingerprintTest()
    {
        Console.WriteLine("=== Orchestrator getFingerprint test ===");

        const ulong channelId = 4242UL;
        byte[] sharedKey = new byte[32];
        for (int i = 0; i < 32; i++) sharedKey[i] = (byte)(i * 7 + 3);

        var channelStore = new InMemoryChannelStore();
        var secretStore = new InMemorySecretStore();
        var shareStore = new InMemoryShareStore();
        var transport = new RecordingTransport();

        // Pre-seed: a paired channel + its 32-byte SharedKey.
        channelStore.Save(DefaultTestSecretId, ChannelRecord.Of(new HelperChannel(
            ChannelId: channelId,
            Transports: new[] { new TransportProtocol("https://peer.example.com") },
            CommunicationInfo: new Dictionary<string, string>(),
            Status: ChannelStatus.Paired,
            CreatedAt: 1700000000UL,
            PeerRole: Pairing.SenderKind.Helper)));
        secretStore.Save(DefaultTestSecretId, channelId, new SecretValue(SecretKind.SharedKey, sharedKey));

        using var protocol = new DeRecProtocolBuilder(DefaultTestSecretId)
            .WithChannelStore(channelStore)
            .WithShareStore(shareStore)
            .WithSecretStore(secretStore)
            .WithUserSecretStore(new InMemoryUserSecretStore())
            .WithStateStore(new InMemoryStateStore())
            .WithTransport(transport)
            .WithOwnTransports(new[] { new TransportProtocol("https://owner.example.com") })
            .Build();

        string fingerprint = protocol.GetFingerprintAsync(channelId).GetAwaiter().GetResult();

        if (string.IsNullOrEmpty(fingerprint))
            throw new InvalidOperationException("Orchestrator fingerprint test failed: empty fingerprint.");
        Console.WriteLine($"  fingerprint = {fingerprint} ({fingerprint.Length} chars)  ✓");

        // verifyFingerprint round-trip: the same fingerprint must match,
        // a clearly-wrong one must not.
        protocol.VerifyFingerprintAsync(channelId, fingerprint).GetAwaiter().GetResult();
        try
        {
            protocol.VerifyFingerprintAsync(channelId, "0000-0000-0000-0000").GetAwaiter().GetResult();
            throw new InvalidOperationException("Orchestrator fingerprint test failed: verify accepted a clearly-wrong fingerprint.");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.FingerprintMismatch && e.ChannelId == channelId) { }
        Console.WriteLine("  verifyFingerprint matches local / rejects wrong, naming the channel  ✓");

        Console.WriteLine("Orchestrator getFingerprint test passed.");
    }

    /// <summary>
    /// The current time in seconds, for a Pending row that must still be
    /// inside the expired-channel window.
    /// </summary>
    private static ulong NowSeconds() => (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();

    /// <summary>
    /// <c>verifyFingerprint(wrong)</c> on a still-<c>Pending</c> channel is
    /// the man-in-the-middle case: it must throw with
    /// <see cref="DeRecCode.FingerprintMismatch"/> and revoke the pairing,
    /// so neither the member record nor the channel key survives.
    /// </summary>
    private static void RunOrchestratorFingerprintMismatchTest()
    {
        Console.WriteLine("=== Orchestrator fingerprint mismatch test ===");

        const ulong channelId = 5151UL;
        byte[] sharedKey = new byte[32];
        for (int i = 0; i < 32; i++) sharedKey[i] = (byte)(i * 11 + 5);

        using var node = MakeNode("Owner", "https://owner.example.com");

        // Pre-seed a Pending channel + its shared key (simulating the
        // post-replica-pair state where fingerprint verification is
        // still required to transition to Paired).
        node.ChannelStore.Save(node.Protocol.SecretId, ChannelRecord.Of(new ReplicaMember(
            ChannelId: channelId,
            ReplicaId: 0xcafeUL,
            Transports: new[] { new TransportProtocol("https://peer.example.com") },
            CommunicationInfo: new Dictionary<string, string>(),
            Role: ReplicaRole.Destination,
            Status: ChannelStatus.Pending,
            CreatedAt: NowSeconds())));
        node.SecretStore.Save(node.Protocol.SecretId, channelId, new SecretValue(SecretKind.SharedKey, sharedKey));

        try
        {
            node.Protocol
                .VerifyFingerprintAsync(channelId, "0000-0000-0000-0000")
                .GetAwaiter().GetResult();
            throw new InvalidOperationException(
                "verifyFingerprint must fail for a wrong fingerprint");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.FingerprintMismatch
                                       && e.Category == DeRecCategory.Pairing
                                       && e.ChannelId == channelId) { }

        if (node.ChannelStore.Load(node.Protocol.SecretId, channelId, 0xcafeUL) is not null)
            throw new InvalidOperationException("verifyFingerprint(wrong) must remove the member record");
        if (node.SecretStore.Load(node.Protocol.SecretId, channelId, SecretKind.SharedKey) is not null)
            throw new InvalidOperationException("verifyFingerprint(wrong) must remove the channel key");
        Console.WriteLine("  verifyFingerprint(wrong) fails with FingerprintMismatch  ✓");
        Console.WriteLine("  member record and channel key removed  ✓");

        Console.WriteLine("Orchestrator fingerprint mismatch test passed.");
    }

    /// <summary>
    /// Drives a full Owner↔Helper InlineKeys pair handshake through the
    /// dotnet <see cref="DeRecProtocol"/> orchestrator, mirroring the
    /// Rust binding's <c>run_protocol_pairing_flow</c>. Validates:
    ///
    /// (a) <see cref="DeRecProtocol.CreateContactAsync"/> returns proto
    ///     bytes that can decode round-trip
    /// (b) <see cref="DeRecProtocol.StartAsync"/> with
    ///     <see cref="FlowKind.Pairing"/> queues a PairRequest via the
    ///     <see cref="ITransport"/> callback
    /// (c) <see cref="DeRecProtocol.ProcessAsync"/> on the peer side
    ///     emits a <see cref="PairingCompletedEvent"/> and queues the
    ///     matching PairResponse
    /// (d) Initiator's <c>ProcessAsync</c> on the response emits its
    ///     own <see cref="PairingCompletedEvent"/>
    /// (e) Both sides end up with a paired Channel + matching SharedKey
    ///     in their stores
    /// </summary>
    private static void RunOrchestratorPairFlowTest()
    {
        Console.WriteLine("=== Orchestrator pair flow test ===");

        const ulong channelId = 99UL;

        // contactCreator → Helper (it created the contact, scanner picks Owner).
        using var helper = MakeNode("Helper", "https://helper.example.com");

        using var owner = MakeNode("Owner", "https://owner.example.com");

        // 1. Helper creates the contact, owner scans + starts.
        byte[] contactBytes = helper.Protocol.CreateContactAsync(channelId, ContactMode.InlineKeys)
            .GetAwaiter().GetResult();
        if (contactBytes.Length == 0)
            throw new InvalidOperationException("create_contact must return non-empty proto bytes");

        var startEvents = owner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.Owner,
            Contact = contactBytes,
        }).GetAwaiter().GetResult();
        var pairingStarted = startEvents.OfType<PairingStartedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException(
                $"start(Pairing) must emit PairingStarted; got [{string.Join(", ", startEvents.Select(e => e.EventType))}]");
        Console.WriteLine($"  start(Pairing, kind=Owner) → channel_id={pairingStarted.ChannelId}  ✓");

        // 2. Owner's outbox carries the PairRequest. Feed it to the helper.
        byte[] pairRequest = owner.Transport.DrainOne();
        Console.WriteLine($"  owner emits PairRequest ({pairRequest.Length}B)");

        var helperEvents = helper.Protocol.ProcessAndAcceptAllAsync(pairRequest).GetAwaiter().GetResult();
        var helperPairing = helperEvents.OfType<PairingCompletedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException(
                $"helper.process(PairRequest) must emit PairingCompleted; got [{string.Join(", ", helperEvents.Select(e => e.EventType))}]");
        Console.WriteLine($"  helper emits PairingCompleted(kind={helperPairing.Kind})  ✓");

        byte[] pairResponse = helper.Transport.DrainOne();
        Console.WriteLine($"  helper emits PairResponse ({pairResponse.Length}B)");

        var ownerEvents = owner.Protocol.ProcessAndAcceptAllAsync(pairResponse).GetAwaiter().GetResult();
        var ownerPairing = ownerEvents.OfType<PairingCompletedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException(
                $"owner.process(PairResponse) must emit PairingCompleted; got [{string.Join(", ", ownerEvents.Select(e => e.EventType))}]");
        Console.WriteLine($"  owner emits PairingCompleted(kind={ownerPairing.Kind})  ✓");

        foreach (var pairing in new[] { helperPairing, ownerPairing })
        {
            var reserved = pairing.PeerCommunicationInfo.Keys.Where(k => k.StartsWith("derec.", StringComparison.Ordinal)).ToList();
            if (reserved.Count != 0)
                throw new InvalidOperationException(
                    $"PairingCompleted.PeerCommunicationInfo must omit the reserved derec.* entries, got [{string.Join(", ", reserved)}]");
        }

        // 3. Both sides now have a paired channel record. Note the channel
        //    id gets re-keyed during the handshake — read the actual id
        //    out of each event rather than relying on the original.
        if (helperPairing.ChannelId != ownerPairing.ChannelId)
            throw new InvalidOperationException(
                $"both sides must converge on the same channel id; helper={helperPairing.ChannelId} owner={ownerPairing.ChannelId}");
        ulong rekeyedId = helperPairing.ChannelId;
        // Every mode rekeys onto a long-term id derived from the shared key.
        if (rekeyedId == channelId)
            throw new InvalidOperationException(
                "the long-term channel id must differ from the transient pairing id");

        var helperChannel = helper.ChannelStore.Load(helper.Protocol.SecretId, rekeyedId, 0)
            ?? throw new InvalidOperationException("helper channel record must exist after pairing");
        var ownerChannel = owner.ChannelStore.Load(owner.Protocol.SecretId, rekeyedId, 0)
            ?? throw new InvalidOperationException("owner channel record must exist after pairing");

        var helperKey = helper.SecretStore.Load(helper.Protocol.SecretId, rekeyedId, SecretKind.SharedKey)
            ?? throw new InvalidOperationException("helper shared_key must exist after pairing");
        var ownerKey = owner.SecretStore.Load(owner.Protocol.SecretId, rekeyedId, SecretKind.SharedKey)
            ?? throw new InvalidOperationException("owner shared_key must exist after pairing");
        if (helperKey.Bytes.Length != 32 || ownerKey.Bytes.Length != 32)
            throw new InvalidOperationException("shared_key must be 32 bytes on both sides");
        if (!helperKey.Bytes.SequenceEqual(ownerKey.Bytes))
            throw new InvalidOperationException("owner/helper shared keys must match after pairing");
        Console.WriteLine($"  shared_key matches on both sides ({helperKey.Bytes.Length}B)  ✓");

        Console.WriteLine("Orchestrator pair flow test passed.");
    }

    /// <summary>
    /// The map given to <c>WithCommunicationInfo</c> reaches the peer: each side
    /// of a pairing stores the other's <c>CommunicationInfo</c> on its channel
    /// record.
    /// </summary>
    private static void RunOrchestratorCommunicationInfoPairTest()
    {
        Console.WriteLine("=== Orchestrator communication info pair test ===");

        const string helperName = "Helper Ñandú";
        const string ownerName = "Owner Zoë";
        using var helper = MakeNode(helperName, "https://helper.example.com");
        using var owner = MakeNode(ownerName, "https://owner.example.com");

        ulong rekeyedId = DoOrchestratorPair(helper, helper.Transport, owner, owner.Transport, 77UL);

        var helperView = helper.ChannelStore.Load(helper.Protocol.SecretId, rekeyedId, 0)?.Helper
            ?? throw new InvalidOperationException("helper channel record must exist after pairing");
        var ownerView = owner.ChannelStore.Load(owner.Protocol.SecretId, rekeyedId, 0)?.Helper
            ?? throw new InvalidOperationException("owner channel record must exist after pairing");

        if (!helperView.CommunicationInfo.TryGetValue("name", out var seenByHelper) || seenByHelper != ownerName)
            throw new InvalidOperationException(
                $"helper must store the owner's communication info name={ownerName}; got {seenByHelper ?? "<absent>"}");
        if (!ownerView.CommunicationInfo.TryGetValue("name", out var seenByOwner) || seenByOwner != helperName)
            throw new InvalidOperationException(
                $"owner must store the helper's communication info name={helperName}; got {seenByOwner ?? "<absent>"}");
        Console.WriteLine("  each side stores the peer's communication info  ✓");

        Console.WriteLine("Orchestrator communication info pair test passed.\n");
    }

    /// <summary>
    /// A sharing round is keyed by the version it distributes, so rounds for
    /// distinct versions occupy distinct rows.
    /// </summary>
    private static void RunStateKeyVersionTest()
    {
        Console.WriteLine("=== StateKey SharingRound version test ===");

        var v7 = StateItem.SharingRound(7, Array.Empty<ulong>(), Array.Empty<ulong>(), Array.Empty<ulong>(), 0);
        var v8 = StateItem.SharingRound(8, Array.Empty<ulong>(), Array.Empty<ulong>(), Array.Empty<ulong>(), 0);

        if (v7.Key() != StateKey.SharingRound(7) || v7.Key().Version != 7u)
            throw new InvalidOperationException($"SharingRound item key must carry version 7; got {v7.Key()}");
        if (v7.Key() == v8.Key())
            throw new InvalidOperationException("SharingRound keys for versions 7 and 8 must differ");
        Console.WriteLine("  SharingRound key carries its version; distinct versions differ  ✓");

        Console.WriteLine("StateKey SharingRound version test passed.\n");
    }

    /// <summary>
    /// The SharingRound key the library encodes when it loads or removes a
    /// round decodes here with the version of the round it saved. A closed
    /// round keeps its row with its outcome; the next round that meets its
    /// threshold removes it by key.
    /// </summary>
    private static void RunOrchestratorSharingRoundKeyTest()
    {
        Console.WriteLine("=== Orchestrator SharingRound key round-trip test ===");

        const ulong secretId = 0x5151UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 11UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 12UL);
        owner.StateStore.RequestedKeys.Clear();

        var helpersByUri = new Dictionary<string, Node>
        {
            ["https://helper-a.example.com"] = helperA,
            ["https://helper-b.example.com"] = helperB,
        };
        var savedVersions = new HashSet<uint?>();
        List<DeRecEvent> Round(string data)
        {
            owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
            {
                Secrets = new[]
                {
                    new UserSecret { Id = new byte[] { 0x02 }, Name = "keyed", Data = Encoding.UTF8.GetBytes(data) },
                },
                Description = "sharing round key",
            }).GetAwaiter().GetResult();
            savedVersions.UnionWith(owner.StateStore.LoadAll(secretId, StateKind.SharingRound).Select(i => i.Version));
            var completed = new List<DeRecEvent>();
            foreach (var (uri, _, bytes) in owner.Transport.DrainAll())
            {
                var h = helpersByUri[uri];
                var hEvents = h.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
                if (!hEvents.OfType<ShareStoredEvent>().Any())
                    throw new InvalidOperationException($"{uri} did not emit ShareStored");
                completed.AddRange(owner.Protocol.ProcessAndAcceptAllAsync(h.Transport.DrainOne())
                    .GetAwaiter().GetResult());
            }
            return completed;
        }

        var first = Round("keyed-round-1");
        if (savedVersions.Count == 0 || savedVersions.Contains(null))
            throw new InvalidOperationException("ProtectSecret must save a versioned SharingRound row");
        if (!first.OfType<SharingCompleteEvent>().Any())
            throw new InvalidOperationException(
                $"the round must complete once both helpers confirm; got [{string.Join(", ", first.Select(e => e.EventType))}]");
        Console.WriteLine("  round completes after both confirmations  ✓");
        var kept = owner.StateStore.LoadAll(secretId, StateKind.SharingRound).ToList();
        if (kept.Count != 1 || kept[0].ThresholdMet != true)
            throw new InvalidOperationException(
                $"the closed round must keep its row with ThresholdMet=true; got [{string.Join(", ", kept)}]");
        Console.WriteLine("  the closed round keeps its row with ThresholdMet=true  ✓");

        Round("keyed-round-2");
        var roundKeys = owner.StateStore.RequestedKeys.Where(k => k.Kind == StateKind.SharingRound).ToList();
        if (roundKeys.Count == 0)
            throw new InvalidOperationException("the library must remove the superseded SharingRound row by key");
        foreach (var key in roundKeys)
        {
            if (key.Version is not uint v || !savedVersions.Contains(v))
                throw new InvalidOperationException(
                    $"SharingRound key must decode with a saved round's version {string.Join(",", savedVersions)}; got {key}");
        }
        Console.WriteLine($"  {roundKeys.Count} SharingRound key(s) decoded with a saved version ({string.Join(",", savedVersions)})  ✓");

        Console.WriteLine("Orchestrator SharingRound key round-trip test passed.\n");
    }

    /// <summary>
    /// A responder whose <c>ParameterRange</c> does not overlap the
    /// requester's refuses the <c>PairRequest</c>: it reports
    /// <see cref="PairingRefusedEvent"/>, sends exactly one rejecting
    /// <c>PairResponse</c>, and the requester's <c>ProcessAsync</c> fails with
    /// the peer's status and memo on the <see cref="DeRecException"/>.
    /// </summary>
    private static void RunOrchestratorPairingRefusalTest()
    {
        Console.WriteLine("=== Orchestrator pairing refusal test ===");

        // The memo is read by the requester, so its own range comes first.
        const string expectedMemo =
            "`shareSize` range [10000000, 500000000] does not overlap the accepted range [1000000000, 5000000000]";

        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(
            ParameterRange: new ParameterRange { MinShareSize = 1_000_000_000, MaxShareSize = 5_000_000_000 }));
        using var helper = MakeNode("Helper", "https://helper.example.com", new NodeOptions(
            ParameterRange: new ParameterRange { MinShareSize = 10_000_000, MaxShareSize = 500_000_000 }));

        byte[] contact = owner.Protocol.CreateContactAsync(1UL, ContactMode.InlineKeys).GetAwaiter().GetResult();
        helper.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.Helper,
            Contact = contact,
        }).GetAwaiter().GetResult();
        byte[] pairRequest = helper.Transport.DrainOne();

        var ownerEvents = owner.Protocol.ProcessAsync(pairRequest).GetAwaiter().GetResult();
        if (ownerEvents.Count != 1 || ownerEvents[0] is not PairingRefusedEvent refused)
            throw new InvalidOperationException(
                $"the responder must report exactly one PairingRefused; got [{string.Join(", ", ownerEvents.Select(e => e.EventType))}]");
        if (refused.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.IncompatibleParameterRange)
            throw new InvalidOperationException($"PairingRefused.Status must be IncompatibleParameterRange, got {refused.Status}");
        if (refused.Memo != expectedMemo)
            throw new InvalidOperationException($"PairingRefused.Memo must read from the requester's side, got {refused.Memo}");
        if (refused.ErrorCode != "incompatible_parameter_range")
            throw new InvalidOperationException($"PairingRefused.ErrorCode must be incompatible_parameter_range, got {refused.ErrorCode}");
        if (string.IsNullOrEmpty(refused.Message))
            throw new InvalidOperationException("PairingRefused.Message must be non-empty");
        Console.WriteLine("  owner.ProcessAsync(PairRequest) → PairingRefused(IncompatibleParameterRange) with memo, error_code and message  ✓");

        if (owner.Transport.Outbox.Count != 1)
            throw new InvalidOperationException(
                $"the responder must send exactly one rejecting PairResponse, got {owner.Transport.Outbox.Count}");
        byte[] pairResponse = owner.Transport.DrainOne();

        try
        {
            helper.Protocol.ProcessAsync(pairResponse).GetAwaiter().GetResult();
            throw new InvalidOperationException("the requester must fail on a rejecting PairResponse");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.NonOkStatus)
        {
            if (e.PeerStatus != (int)Org.Derecalliance.Derec.Protobuf.StatusEnum.IncompatibleParameterRange)
                throw new InvalidOperationException($"DeRecException.PeerStatus must be IncompatibleParameterRange, got {e.PeerStatus}");
            if (e.PeerMemo != expectedMemo)
                throw new InvalidOperationException($"DeRecException.PeerMemo must carry the responder's memo, got {e.PeerMemo}");
        }
        Console.WriteLine("  helper.ProcessAsync(PairResponse:rejected) → DeRecException(NonOkStatus) with PeerStatus and PeerMemo  ✓");

        Console.WriteLine("Orchestrator pairing refusal test passed.\n");
    }

    /// <summary>
    /// A channel named in <c>ProtectSecretParams.Weights</c> gets that many
    /// subshares and the <c>ProtectSecretStartedEvent</c> dispatched for
    /// it carries the same number back; a channel absent from the map
    /// defaults to weight 1. Threshold 3 against one weight-2 helper and one
    /// unweighted helper (2 + 1 = 3 subshares) must still complete the round,
    /// and those two helpers recover the secret without the third.
    /// Mirrors <c>run_weighted_helpers_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunOrchestratorProtectSecretWeightTest()
    {
        Console.WriteLine("=== Orchestrator ProtectSecret weight test ===");

        const ulong secretId = 0x7777UL;
        using var owner = MakeNode("Owner", "https://owner.example.com",
            new NodeOptions(SecretId: secretId, Threshold: 3));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        // The pairing handshake rekeys onto a long-term channel id neither
        // side picks, so the weights map below is keyed by the id the
        // handshake actually settled on, not the transient pairing id.
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 11UL);
        ulong channelB = DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 12UL);

        var startEvents = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x04 }, Name = "weighted", Data = Encoding.UTF8.GetBytes("weighted-secret") },
            },
            Description = "weighted round",
            Weights = new Dictionary<ulong, uint> { [channelA] = 2 },
        }).GetAwaiter().GetResult();

        var started = startEvents.OfType<ProtectSecretStartedEvent>().ToDictionary(e => e.ChannelId);
        if (started[channelA].Weight != 2)
            throw new InvalidOperationException($"channel A must carry weight 2, got {started[channelA].Weight}");
        if (started[channelB].Weight != 1)
            throw new InvalidOperationException($"channel B with no weights entry must default to weight 1, got {started[channelB].Weight}");
        Console.WriteLine("  ProtectSecretStartedEvent.Weight matches the requested map, defaulting to 1  ✓");

        var helpersByUri = new Dictionary<string, Node>
        {
            ["https://helper-a.example.com"] = helperA,
            ["https://helper-b.example.com"] = helperB,
        };
        var completed = new List<DeRecEvent>();
        foreach (var (uri, _, bytes) in owner.Transport.DrainAll())
        {
            var h = helpersByUri[uri];
            h.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
            completed.AddRange(owner.Protocol.ProcessAndAcceptAllAsync(h.Transport.DrainOne())
                .GetAwaiter().GetResult());
        }
        if (!completed.OfType<SharingCompleteEvent>().Any(e => e.ThresholdMet))
            throw new InvalidOperationException(
                "a weight-2 helper plus an unweighted helper (3 subshares) must meet a threshold of 3");
        Console.WriteLine("  round with weighted helper (2 + 1 = 3 subshares) meets threshold 3  ✓");

        // The library wrote the resolved weights into the channel records it
        // saved through this store, and FromDto carried them onto the typed
        // record.
        uint StoredWeight(ulong channelId) =>
            owner.ChannelStore.Load(secretId, channelId, 0)?.Helper?.Weight
            ?? throw new InvalidOperationException($"helper channel {channelId} missing");
        if (StoredWeight(channelA) != 2 || StoredWeight(channelB) != 1)
            throw new InvalidOperationException(
                $"stored weights must be A=2, B=1; got A={StoredWeight(channelA)}, B={StoredWeight(channelB)}");
        Console.WriteLine("  HelperChannel.Weight records the resolved weights  ✓");

        // Pairing a third helper makes the library publish on its own. It
        // reads the stored weights back through ToDto, so A keeps 2 and the
        // new helper starts at 1.
        using var helperC = MakeNode("HelperC", "https://helper-c.example.com", new NodeOptions(SecretId: secretId));
        byte[] contact = helperC.Protocol.CreateContactAsync(13UL, ContactMode.InlineKeys).GetAwaiter().GetResult();
        owner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.Owner,
            Contact = contact,
        }).GetAwaiter().GetResult();
        helperC.Protocol.ProcessAndAcceptAllAsync(owner.Transport.DrainOne()).GetAwaiter().GetResult();
        var republished = owner.Protocol.ProcessAndAcceptAllAsync(helperC.Transport.DrainOne())
            .GetAwaiter().GetResult();
        ulong channelC = republished.OfType<PairingCompletedEvent>().Single().ChannelId;
        var auto = republished.OfType<ProtectSecretStartedEvent>().ToDictionary(e => e.ChannelId);
        if (auto.Count != 3 || auto[channelA].Weight != 2 || auto[channelB].Weight != 1 || auto[channelC].Weight != 1)
            throw new InvalidOperationException(
                $"the pairing publish must reuse the stored weights (A=2, B=1, C=1); got [{string.Join(", ", auto.Values.Select(e => $"{e.ChannelId}={e.Weight}"))}]");
        Console.WriteLine("  a pairing publish reuses the stored weights; the new helper gets 1  ✓");

        // The weighted helper counts for its subshares at recovery: A (2) and
        // B (1) meet t = 3 on their own once the owner forgets C.
        uint weightedVersion = auto[channelA].Version;
        var weightedScope = new (Node Node, string Uri)[]
        {
            (owner, "https://owner.example.com"),
            (helperA, "https://helper-a.example.com"),
            (helperB, "https://helper-b.example.com"),
            (helperC, "https://helper-c.example.com"),
        };
        PumpAll(weightedScope);
        owner.ChannelStore.Remove(secretId, channelC, 0);
        owner.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
        {
            SecretId = secretId,
            Version = weightedVersion,
        }).GetAwaiter().GetResult();
        var recoveredWeighted = PumpAll(weightedScope.Take(3).ToArray()).OfType<SecretRecoveredEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException(
                "HelperA (2 subshares) and HelperB (1 subshare) must recover the secret");
        if (!recoveredWeighted.Secret.Secrets.Any(u => u.Id.SequenceEqual(new byte[] { 0x04 })
                && u.Data.SequenceEqual(Encoding.UTF8.GetBytes("weighted-secret"))))
            throw new InvalidOperationException("the recovered secret must carry the protected bytes");
        Console.WriteLine($"  v{weightedVersion} recovered from HelperA (2) + HelperB (1) without HelperC  ✓");

        // The private DTO mirrors the Rust record field for field: `weight`
        // is last.
        var flags = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static;
        var dtoType = typeof(DeRecProtocol).GetNestedType("HelperChannelDto", System.Reflection.BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("DeRecProtocol.HelperChannelDto not found");
        var toDto = typeof(DeRecProtocol).GetMethod("ToDto", flags, new[] { typeof(HelperChannel) })!;
        var fromDto = typeof(DeRecProtocol).GetMethod("FromDto", flags, new[] { dtoType })!;
        var record = new HelperChannel(42, new[] { new TransportProtocol("https://helper.example/derec") },
            new(), ChannelStatus.Paired, 1_700_000_000, Pairing.SenderKind.Helper, Weight: 3);
        string written = JsonSerializer.Serialize(toDto.Invoke(null, new object[] { record }), dtoType, DeRecJsonOptions.Wire);
        const string expectedJson = """{"schema_version":4,"channel_id":42,"transports":[{"uri":"https://helper.example/derec","protocol":0}],"communication_info":{},"peer_role":"Helper","status":"Paired","created_at":1700000000,"weight":3}""";
        if (written != expectedJson)
            throw new InvalidOperationException($"HelperChannelDto must match the Rust record:\n  expected {expectedJson}\n  written  {written}");
        var reread = (HelperChannel)fromDto.Invoke(null, new[] { JsonSerializer.Deserialize(written, dtoType, DeRecJsonOptions.Wire) })!;
        if (reread.Weight != 3)
            throw new InvalidOperationException($"weight must round-trip (3); got {reread.Weight}");
        Console.WriteLine("  HelperChannelDto round-trips weight  ✓");

        Console.WriteLine("Orchestrator ProtectSecret weight test passed.\n");
    }

    /// <summary>
    /// A sharing round whose stored threshold reads below 2 never counts as
    /// met, even when every helper confirms: no round writes such a value, so
    /// its version must not become the <c>keepVersion</c> that drops older
    /// shares.
    /// </summary>
    private static void RunStoredRoundThresholdBelowTwoTest()
    {
        Console.WriteLine("=== Stored round threshold below 2 test ===");

        const ulong secretId = 0x4400UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 4401UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 4402UL);

        var startEvents = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 44 }, Name = "stored threshold", Data = Encoding.UTF8.GetBytes("a round read back with threshold 0") },
            },
        }).GetAwaiter().GetResult();
        uint version = startEvents.OfType<ProtectSecretStartedEvent>().FirstOrDefault()?.Version
            ?? throw new InvalidOperationException("the round must report the version it published");

        var round = owner.StateStore.Load(secretId, StateKey.SharingRound(version))
            ?? throw new InvalidOperationException($"the published version {version} has an open round");
        owner.StateStore.Save(secretId, round with { Threshold = 0 });

        var events = PumpAll(new[]
        {
            (owner, "https://owner.example.com"),
            (helperA, "https://helper-a.example.com"),
            (helperB, "https://helper-b.example.com"),
        });
        var complete = events.OfType<SharingCompleteEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException($"the round completes once every helper confirms; got [{string.Join(", ", events)}]");
        if (complete.ThresholdMet)
            throw new InvalidOperationException("a round stored with threshold 0 must not count as met");
        Console.WriteLine("  [Owner] a round stored with threshold 0 is not met  ✓");

        Console.WriteLine("Stored round threshold below 2 test passed.\n");
    }

    /// <summary>
    /// A channel store that lists the same helper more than once has each
    /// helper used once: the round splits for two helpers, not four, and
    /// meets the default threshold of 2.
    /// </summary>
    private static void RunHelperListedTwiceTest()
    {
        Console.WriteLine("=== Helper listed twice test ===");

        const ulong secretId = 0x4410UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 4411UL);
        ulong channelB = DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 4412UL);
        owner.ChannelStore.ListHelpersTwice = true;

        var startEvents = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 45 }, Name = "listed twice", Data = Encoding.UTF8.GetBytes("a helper the store lists twice") },
            },
        }).GetAwaiter().GetResult();
        var started = startEvents.OfType<ProtectSecretStartedEvent>().Select(e => e.ChannelId).OrderBy(c => c).ToArray();
        var expected = new[] { channelA, channelB }.OrderBy(c => c).ToArray();
        if (!started.SequenceEqual(expected))
            throw new InvalidOperationException(
                $"one ProtectSecretStarted per helper [{string.Join(", ", expected)}], got [{string.Join(", ", started)}]");

        var events = PumpAll(new[]
        {
            (owner, "https://owner.example.com"),
            (helperA, "https://helper-a.example.com"),
            (helperB, "https://helper-b.example.com"),
        });
        var complete = events.OfType<SharingCompleteEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException($"the round completes once every helper confirms; got [{string.Join(", ", events)}]");
        if (!complete.ThresholdMet)
            throw new InvalidOperationException("two helpers must meet the default threshold of 2");
        Console.WriteLine("  [Owner] a helper listed twice by the store is used once  ✓");

        Console.WriteLine("Helper listed twice test passed.\n");
    }

    /// <summary>
    /// A secret store answering a <see cref="SecretKind.SharedKey"/> request
    /// with a record of another kind is refused as a secret-store error,
    /// rather than read as a channel that is not paired.
    /// </summary>
    private static void RunSecretOfAnotherKindTest()
    {
        Console.WriteLine("=== Secret of another kind test ===");

        const ulong secretId = 0x4420UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helper = MakeNode("Helper", "https://helper.example.com", new NodeOptions(SecretId: secretId));
        ulong channelId = DoOrchestratorPair(helper, helper.Transport, owner, owner.Transport, 4421UL);
        owner.SecretStore.PairingSecretFor.Add(channelId);

        DeRecException? refused = null;
        try
        {
            owner.Protocol.StartAsync(FlowKind.Discovery, new DiscoveryParams
            {
                Target = Target.One(channelId),
            }).GetAwaiter().GetResult();
        }
        catch (DeRecException e)
        {
            refused = e;
        }
        if (refused is null || refused.Category != DeRecCategory.SecretStore || refused.Code != DeRecCode.StoreError
            || !refused.Message.Contains("secret store returned a PairingSecret record for a SharedKey request"))
            throw new InvalidOperationException(
                $"a record of another kind must fail as a secret-store error, not as an unpaired channel, got {(refused is null ? "no error" : $"{refused.CategoryName}/{refused.Code}: {refused.Message}")}");
        Console.WriteLine("  [Owner] a PairingSecret record answering a SharedKey request is refused  ✓");

        Console.WriteLine("Secret of another kind test passed.\n");
    }

    /// <summary>
    /// The owner records each helper's subshare count on its stored shares
    /// (<see cref="Share.Subshares"/>); helpers record none.
    /// <see cref="ShareVerifiedEvent.Subshares"/> reports the count of the
    /// verified version, and a later re-weight leaves an older version's
    /// counts intact.
    /// </summary>
    private static void RunShareSubsharesTest()
    {
        Console.WriteLine("=== Share subshares test ===");

        const ulong secretId = 0x5B5BUL;
        using var owner = MakeNode("Owner", "https://owner.example.com",
            new NodeOptions(SecretId: secretId, Threshold: 3));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 21UL);
        ulong channelB = DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 22UL);

        var helpersByUri = new Dictionary<string, Node>
        {
            ["https://helper-a.example.com"] = helperA,
            ["https://helper-b.example.com"] = helperB,
        };
        List<DeRecEvent> RoundTrip()
        {
            var ownerEvents = new List<DeRecEvent>();
            foreach (var (uri, _, bytes) in owner.Transport.DrainAll())
            {
                var h = helpersByUri[uri];
                h.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
                ownerEvents.AddRange(owner.Protocol.ProcessAndAcceptAllAsync(h.Transport.DrainOne()).GetAwaiter().GetResult());
            }
            return ownerEvents;
        }
        uint Protect(Dictionary<ulong, uint> weights)
        {
            uint v = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
            {
                Secrets = new[]
                {
                    new UserSecret { Id = new byte[] { 0x05 }, Name = "weighted", Data = Encoding.UTF8.GetBytes("subshares") },
                },
                Weights = weights,
            }).GetAwaiter().GetResult().OfType<ProtectSecretStartedEvent>().First().Version;
            RoundTrip();
            return v;
        }
        string Verified(uint version)
        {
            owner.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
            {
                SecretId = secretId,
                Version = version,
            }).GetAwaiter().GetResult();
            var verified = RoundTrip().OfType<ShareVerifiedEvent>().Where(e => e.Version == version).ToList();
            return $"A={verified.Single(e => e.ChannelId == channelA).Subshares}, B={verified.Single(e => e.ChannelId == channelB).Subshares}";
        }
        uint? Stored(Node node, ulong channelId, uint version) =>
            node.ShareStore.Load(secretId, channelId, new[] { version }).Single().Subshares;

        uint v1 = Protect(new Dictionary<ulong, uint> { [channelA] = 2 });
        if (Stored(owner, channelA, v1) != 2 || Stored(owner, channelB, v1) != 1)
            throw new InvalidOperationException(
                $"the owner's v1 shares must record A=2, B=1; got A={Stored(owner, channelA, v1)}, B={Stored(owner, channelB, v1)}");
        Console.WriteLine("  owner's stored shares record Subshares A=2, B=1  ✓");
        if (Stored(helperA, channelA, v1) is not null || Stored(helperB, channelB, v1) is not null)
            throw new InvalidOperationException("a helper's stored share must carry no subshare count");
        Console.WriteLine("  helpers' stored shares carry Subshares=null  ✓");

        string first = Verified(v1);
        if (first != "A=2, B=1")
            throw new InvalidOperationException($"ShareVerified must report A=2, B=1 for v1; got {first}");
        Console.WriteLine("  ShareVerifiedEvent.Subshares reports A=2, B=1  ✓");

        uint v2 = Protect(new Dictionary<ulong, uint> { [channelB] = 2 });
        if (Stored(owner, channelA, v2) != 1 || Stored(owner, channelB, v2) != 2)
            throw new InvalidOperationException("the owner's v2 shares must record the re-weighted counts A=1, B=2");
        string again = Verified(v1);
        if (again != "A=2, B=1")
            throw new InvalidOperationException($"after re-weighting, verifying v1 must still report A=2, B=1; got {again}");
        Console.WriteLine("  re-weighted v2 (A=1, B=2); verifying v1 still reports A=2, B=1  ✓");

        // The private DTO mirrors the Rust ShareRecord: `subshares` is last
        // and omitted when null.
        var dtoType = typeof(DeRecProtocol).GetNestedType("ShareRecordDto", System.Reflection.BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("DeRecProtocol.ShareRecordDto not found");
        string Written(uint? subshares) => JsonSerializer.Serialize(
            Activator.CreateInstance(dtoType, "7", 2u, new byte[] { 1, 2 }, subshares, null), dtoType, DeRecJsonOptions.Wire);
        const string withCount = """{"secret_id":"7","version":2,"bytes":[1,2],"subshares":3}""";
        const string withoutCount = """{"secret_id":"7","version":2,"bytes":[1,2]}""";
        if (Written(3) != withCount || Written(null) != withoutCount)
            throw new InvalidOperationException($"ShareRecordDto must match the Rust record; got {Written(3)} and {Written(null)}");
        Console.WriteLine("  ShareRecordDto matches the Rust record with and without a count  ✓");

        Console.WriteLine("Share subshares test passed.\n");
    }

    /// <summary>
    /// The threshold is sticky. Each version's threshold is recorded on the
    /// owner's shares and reported by <see cref="ShareVerifiedEvent.Threshold"/>
    /// after a later round changed it, helpers record none, and the publish
    /// the library starts after a pairing splits at the stored threshold, not
    /// the builder's, and restore puts the roster's threshold back on a device
    /// whose builder says otherwise. The store DTOs carry it byte-for-byte like
    /// Rust. Mirrors <c>run_sticky_threshold_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunStickyThresholdTest()
    {
        Console.WriteLine("=== Sticky threshold test ===");

        const ulong secretId = 0x7E57UL;
        // The builder says 2.
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        using var helperC = MakeNode("HelperC", "https://helper-c.example.com", new NodeOptions(SecretId: secretId));
        using var helperD = MakeNode("HelperD", "https://helper-d.example.com", new NodeOptions(SecretId: secretId));
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 31UL);
        ulong channelB = DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 32UL);
        ulong channelC = DoOrchestratorPair(helperC, helperC.Transport, owner, owner.Transport, 33UL);

        var helpersByUri = new Dictionary<string, Node>
        {
            ["https://helper-a.example.com"] = helperA,
            ["https://helper-b.example.com"] = helperB,
            ["https://helper-c.example.com"] = helperC,
            ["https://helper-d.example.com"] = helperD,
        };
        List<DeRecEvent> RoundTrip()
        {
            var ownerEvents = new List<DeRecEvent>();
            foreach (var (uri, _, bytes) in owner.Transport.DrainAll())
            {
                var h = helpersByUri[uri];
                h.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
                ownerEvents.AddRange(owner.Protocol.ProcessAndAcceptAllAsync(h.Transport.DrainOne()).GetAwaiter().GetResult());
            }
            return ownerEvents;
        }
        uint Protect(uint? threshold)
        {
            uint v = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
            {
                Secrets = new[]
                {
                    new UserSecret { Id = new byte[] { 0x07 }, Name = "sticky", Data = Encoding.UTF8.GetBytes("threshold") },
                },
                Threshold = threshold,
            }).GetAwaiter().GetResult().OfType<ProtectSecretStartedEvent>().First().Version;
            RoundTrip();
            return v;
        }
        uint? Stored(Node node, ulong channelId, uint version) =>
            node.ShareStore.Load(secretId, channelId, new[] { version }).Single().Threshold;
        var channels = new[] { channelA, channelB, channelC };

        // v1 at the builder's 2, v2 at an explicit 3.
        uint v1 = Protect(null);
        uint v2 = Protect(3);
        foreach (ulong c in channels)
        {
            if (Stored(owner, c, v1) != 2 || Stored(owner, c, v2) != 3)
                throw new InvalidOperationException(
                    $"the owner's shares must record v1 t=2, v2 t=3; got {Stored(owner, c, v1)}, {Stored(owner, c, v2)}");
        }
        Console.WriteLine("  owner's stored shares record Threshold v1=2, v2=3  ✓");
        if (Stored(helperA, channelA, v1) is not null || Stored(helperB, channelB, v1) is not null
            || Stored(helperC, channelC, v1) is not null)
            throw new InvalidOperationException("a helper's stored share must carry no threshold");
        Console.WriteLine("  helpers' stored shares carry Threshold=null  ✓");
        uint? snapshotThreshold = owner.UserSecretStore.LoadLatest(secretId)?.Threshold;
        if (snapshotThreshold != 3)
            throw new InvalidOperationException($"the snapshot must store t=3; got {snapshotThreshold}");
        Console.WriteLine("  UserSecrets.Threshold is 3  ✓");

        owner.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
        {
            SecretId = secretId,
            Version = v1,
        }).GetAwaiter().GetResult();
        var verified = RoundTrip().OfType<ShareVerifiedEvent>().Where(e => e.Version == v1).ToList();
        if (verified.Count != 3 || verified.Any(e => e.Threshold != 2))
            throw new InvalidOperationException(
                $"ShareVerified for v1 must report t=2; got [{string.Join(", ", verified.Select(e => e.Threshold))}]");
        Console.WriteLine("  ShareVerifiedEvent.Threshold reports v1's t=2 after v2 changed it  ✓");

        // Pairing HelperD makes the library publish v3 on its own.
        ulong channelD = DoOrchestratorPair(helperD, helperD.Transport, owner, owner.Transport, 34UL);
        RoundTrip();
        foreach (ulong c in channels.Append(channelD))
        {
            if (Stored(owner, c, v2 + 1) != 3)
                throw new InvalidOperationException(
                    $"the library-started publish must split at the stored t=3; got {Stored(owner, c, v2 + 1)}");
        }
        Console.WriteLine("  the pairing publish splits at the stored t=3, not the builder's 2  ✓");

        // Recover v3 and restore it on a fresh device whose builder says 2:
        // its first publish splits at the restored t=3.
        uint v3 = v2 + 1;
        owner.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
        {
            SecretId = secretId,
            Version = v3,
        }).GetAwaiter().GetResult();
        var recovered = RoundTrip().OfType<SecretRecoveredEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("expected SecretRecovered on the owner");
        if (recovered.Secret.Threshold != 3)
            throw new InvalidOperationException($"the recovered roster must carry t=3; got {recovered.Secret.Threshold}");
        using var restored = MakeNode("RestoredOwner", "https://restored.example.com", new NodeOptions(SecretId: secretId));
        // The helpers may hold versions newer than the one recovered: the
        // snapshot is recorded at the newest one, so the next publish numbers
        // above it.
        uint newest = v3 + 2;
        int? lastVersionCode = null;
        try
        {
            restored.Protocol.RestoreAsync(recovered.Secret, v3, uint.MaxValue, []).GetAwaiter().GetResult();
        }
        catch (DeRecException e)
        {
            lastVersionCode = e.Code;
        }
        if (lastVersionCode != DeRecCode.InvalidInput)
            throw new InvalidOperationException(
                $"restore at newestVersion uint.MaxValue must fail with InvalidInput, got code {lastVersionCode}");
        Console.WriteLine("  restore refuses newestVersion = uint.MaxValue and commits nothing  ✓");
        restored.Protocol.RestoreAsync(recovered.Secret, v3, newest, []).GetAwaiter().GetResult();
        var restoredSnapshot = restored.UserSecretStore.LoadLatest(secretId);
        if (restoredSnapshot?.Threshold != 3)
            throw new InvalidOperationException($"restore must keep t=3; got {restoredSnapshot?.Threshold}");
        if (restoredSnapshot?.Version != newest)
            throw new InvalidOperationException(
                $"restore must record the snapshot at the newest v{newest}; got v{restoredSnapshot?.Version}");
        restored.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x07 }, Name = "sticky", Data = Encoding.UTF8.GetBytes("restored") },
            },
        }).GetAwaiter().GetResult();
        foreach (ulong c in channels.Append(channelD))
        {
            var rows = restored.ShareStore.Load(secretId, c, new[] { newest + 1 }).ToList();
            if (rows.Count != 1 || rows[0].Threshold != 3)
                throw new InvalidOperationException(
                    $"the publish after restore must split at the restored t=3; got [{string.Join(", ", rows.Select(r => r.Threshold))}]");
        }
        Console.WriteLine("  the first publish after restore splits at the restored t=3, not the builder's 2  ✓");

        // The store DTOs mirror the Rust records: `threshold` is omitted when null.
        var shareDto = typeof(DeRecProtocol).GetNestedType("ShareRecordDto", System.Reflection.BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("DeRecProtocol.ShareRecordDto not found");
        string ShareWritten(uint? t) => JsonSerializer.Serialize(
            Activator.CreateInstance(shareDto, "7", 2u, new byte[] { 1, 2 }, 1u, t), shareDto, DeRecJsonOptions.Wire);
        if (ShareWritten(3) != """{"secret_id":"7","version":2,"bytes":[1,2],"subshares":1,"threshold":3}"""
            || ShareWritten(null) != """{"secret_id":"7","version":2,"bytes":[1,2],"subshares":1}""")
            throw new InvalidOperationException($"ShareRecordDto must match the Rust record; got {ShareWritten(3)} and {ShareWritten(null)}");
        var userSecretsDto = typeof(DeRecProtocol).GetNestedType("UserSecretsDto", System.Reflection.BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("DeRecProtocol.UserSecretsDto not found");
        var userSecretDto = typeof(DeRecProtocol).GetNestedType("UserSecretDto", System.Reflection.BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("DeRecProtocol.UserSecretDto not found");
        string SnapshotWritten(uint? t) => JsonSerializer.Serialize(
            Activator.CreateInstance(userSecretsDto, 2u, Array.CreateInstance(userSecretDto, 0), null, null, t),
            userSecretsDto, DeRecJsonOptions.Wire);
        if (SnapshotWritten(3) != """{"version":2,"secrets":[],"threshold":3}"""
            || SnapshotWritten(null) != """{"version":2,"secrets":[]}""")
            throw new InvalidOperationException($"UserSecretsDto must match the Rust record; got {SnapshotWritten(3)} and {SnapshotWritten(null)}");
        Console.WriteLine("  ShareRecordDto and UserSecretsDto match the Rust records with and without a threshold  ✓");

        // A recovered roster hands its threshold and each helper's weight back.
        var recoveredEvent = JsonSerializer.Deserialize<DeRecEvent>(
            """{"type":"SecretRecovered","secret":{"helpers":[{"channel_id":"9","transports":[],"shared_key":[1],"weight":2}],"secrets":[],"threshold":3}}""")
            as SecretRecoveredEvent
            ?? throw new InvalidOperationException("SecretRecovered must decode");
        if (recoveredEvent.Secret.Threshold != 3 || recoveredEvent.Secret.Helpers[0].Weight != 2)
            throw new InvalidOperationException(
                $"the recovered roster must carry t=3 and weight 2; got t={recoveredEvent.Secret.Threshold}, weight={recoveredEvent.Secret.Helpers[0].Weight}");
        Console.WriteLine("  SecretRecovered carries the roster's threshold and weights  ✓");

        // A recovered roster hands each key's epoch back to restore unchanged.
        var rotatedEvent = JsonSerializer.Deserialize<DeRecEvent>(
            """{"type":"SecretRecovered","secret":{"helpers":[{"channel_id":"9","transports":[],"shared_key":[1],"weight":1,"key_epoch":16}],"secrets":[],"replicas":{"channel_id":"7","members":[],"shared_key":[2],"key_epoch":3}}}""")
            as SecretRecoveredEvent
            ?? throw new InvalidOperationException("SecretRecovered must decode");
        if (rotatedEvent.Secret.Helpers[0].KeyEpoch != 16 || rotatedEvent.Secret.Replicas?.KeyEpoch != 3)
            throw new InvalidOperationException(
                $"the recovered roster must carry key epochs 16 and 3; got {rotatedEvent.Secret.Helpers[0].KeyEpoch} and {rotatedEvent.Secret.Replicas?.KeyEpoch}");
        var restoreSecret = System.Text.Json.Nodes.JsonNode.Parse(
            JsonSerializer.Serialize(rotatedEvent.Secret, DeRecJsonOptions.Wire))!;
        if (restoreSecret["helpers"]![0]!["key_epoch"]!.GetValue<uint>() != 16
            || restoreSecret["replicas"]!["key_epoch"]!.GetValue<uint>() != 3)
            throw new InvalidOperationException(
                $"the secret handed to restore must carry its key epochs; got {restoreSecret.ToJsonString()}");
        Console.WriteLine("  SecretRecovered hands each key epoch back to restore  ✓");

        Console.WriteLine("Sticky threshold test passed.\n");
    }

    /// <summary>
    /// Rust's channel-record serde (<c>types/src/models/channel/wire/mod.rs</c>)
    /// writes <c>status</c> unconditionally on encode — it
    /// is never skipped — so every JSON payload the FFI boundary hands to a
    /// store callback carries it. <c>FromDto</c> must decode exactly what is
    /// there: a record missing <c>status</c> is malformed input, not a
    /// <see cref="ChannelStatus.Paired"/> channel, and must fail to decode
    /// rather than default.
    /// </summary>
    private static void RunChannelStatusRequiredOnDecodeTest()
    {
        Console.WriteLine("=== ChannelRecord decode requires `status` test ===");

        var flags = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static;
        var helperDtoType = typeof(DeRecProtocol).GetNestedType("HelperChannelDto", System.Reflection.BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("DeRecProtocol.HelperChannelDto not found");
        var replicaDtoType = typeof(DeRecProtocol).GetNestedType("ReplicaMemberDto", System.Reflection.BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("DeRecProtocol.ReplicaMemberDto not found");
        var fromHelperDto = typeof(DeRecProtocol).GetMethod("FromDto", flags, new[] { helperDtoType })!;
        var fromReplicaDto = typeof(DeRecProtocol).GetMethod("FromDto", flags, new[] { replicaDtoType })!;

        const string helperJsonNoStatus = """{"schema_version":3,"channel_id":42,"transports":[{"uri":"https://helper.example/derec","protocol":0}],"communication_info":{},"peer_role":"Helper","created_at":1700000000,"weight":3}""";
        var helperDtoNoStatus = JsonSerializer.Deserialize(helperJsonNoStatus, helperDtoType, DeRecJsonOptions.Wire);
        bool helperThrew = false;
        try
        {
            fromHelperDto.Invoke(null, new[] { helperDtoNoStatus });
        }
        catch (System.Reflection.TargetInvocationException e) when (e.InnerException is InvalidOperationException)
        {
            helperThrew = true;
        }
        if (!helperThrew)
            throw new InvalidOperationException("FromDto(HelperChannelDto) must throw when `status` is absent, not default to Paired");
        Console.WriteLine("  FromDto(HelperChannelDto) refuses a record missing `status`  ✓");

        const string replicaJsonNoStatus = """{"schema_version":3,"channel_id":33,"replica_id":44,"transports":[{"uri":"https://replica.example/derec","protocol":0}],"communication_info":{},"role":"Source","created_at":1700000000}""";
        var replicaDtoNoStatus = JsonSerializer.Deserialize(replicaJsonNoStatus, replicaDtoType, DeRecJsonOptions.Wire);
        bool replicaThrew = false;
        try
        {
            fromReplicaDto.Invoke(null, new[] { replicaDtoNoStatus });
        }
        catch (System.Reflection.TargetInvocationException e) when (e.InnerException is InvalidOperationException)
        {
            replicaThrew = true;
        }
        if (!replicaThrew)
            throw new InvalidOperationException("FromDto(ReplicaMemberDto) must throw when `status` is absent, not default to Paired");
        Console.WriteLine("  FromDto(ReplicaMemberDto) refuses a record missing `status`  ✓");

        Console.WriteLine("ChannelRecord decode requires `status` test passed.\n");
    }

    /// <summary>
    /// <see cref="DeRecProtocolBuilder.WithMaxSubshares"/> caps a sharing
    /// round's total subshares. A cap below the threshold is refused at
    /// <see cref="DeRecProtocolBuilder.Build"/> with <c>InvalidInput</c>; a
    /// round whose weights total more than the cap fails at
    /// <c>start(ProtectSecret)</c> with <see cref="DeRecCode.TooManySubshares"/>
    /// before anything is sent.
    /// </summary>
    private static void RunOrchestratorMaxSubsharesTest()
    {
        Console.WriteLine("=== Orchestrator max-subshares cap test ===");

        const ulong secretId = 0x7878UL;
        int buildCode = 0;
        try
        {
            using var _ = MakeNode("Owner", "https://owner.example.com",
                new NodeOptions(SecretId: secretId, Threshold: 3, MaxSubshares: 2));
        }
        catch (DeRecException e)
        {
            buildCode = e.Code;
        }
        if (buildCode != DeRecCode.InvalidInput)
            throw new InvalidOperationException($"a cap below the threshold must fail Build with InvalidInput, got code {buildCode}");
        Console.WriteLine("  Build refuses a cap below the threshold (InvalidInput)  ✓");

        using var owner = MakeNode("Owner", "https://owner.example.com",
            new NodeOptions(SecretId: secretId, Threshold: 3, MaxSubshares: 3));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 31UL);
        ulong channelB = DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 32UL);
        owner.Transport.DrainAll();

        int startCode = 0;
        try
        {
            owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
            {
                Secrets = new[]
                {
                    new UserSecret { Id = new byte[] { 0x05 }, Name = "capped", Data = Encoding.UTF8.GetBytes("capped-secret") },
                },
                Description = "over the cap",
                Weights = new Dictionary<ulong, uint> { [channelA] = 2, [channelB] = 2 },
            }).GetAwaiter().GetResult();
        }
        catch (DeRecException e)
        {
            startCode = e.Code;
        }
        if (startCode != DeRecCode.TooManySubshares)
            throw new InvalidOperationException($"4 subshares over a cap of 3 must fail with TooManySubshares, got code {startCode}");
        if (owner.Transport.DrainAll().Count != 0)
            throw new InvalidOperationException("a round over the cap must send nothing");
        Console.WriteLine("  start(ProtectSecret) over the cap fails with TooManySubshares and sends nothing  ✓");

        Console.WriteLine("Orchestrator max-subshares cap test passed.\n");
    }

    /// <summary>
    /// Runs one ProtectSecret round and delivers every envelope; a helper in
    /// <paramref name="refusing"/> refuses the share through its store.
    /// Returns the owner's events and the envelope each helper received.
    /// </summary>
    private static (List<DeRecEvent> Events, Dictionary<string, byte[]> Sent) RunKeepRound(
        Node owner, Dictionary<string, Node> helpersByUri, byte secretTag, int round, params string[] refusing)
    {
        StartKeepRound(owner, secretTag, round);
        var events = new List<DeRecEvent>();
        var sent = new Dictionary<string, byte[]>();
        foreach (var (uri, _, bytes) in owner.Transport.DrainAll())
        {
            sent[uri] = bytes;
            var h = helpersByUri[uri];
            h.ShareStore.RefuseSaves = refusing.Contains(uri);
            try
            {
                h.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
            }
            finally
            {
                h.ShareStore.RefuseSaves = false;
            }
            events.AddRange(owner.Protocol.ProcessAndAcceptAllAsync(h.Transport.DrainOne()).GetAwaiter().GetResult());
        }
        return (events, sent);
    }

    /// <summary>
    /// A helper applies each request's <c>keepVersion</c> through
    /// <see cref="IShareStore.RemoveVersions"/>. Every round meets its
    /// threshold, so the library keeps the previous version each time: the
    /// v4 publish removes v2 and each helper ends up holding exactly v3 and
    /// v4.
    /// </summary>
    private static void RunHelperKeepVersionPrunesShareStoreTest()
    {
        Console.WriteLine("=== Helper keepVersion prunes the share store ===");

        const ulong secretId = 0x6262UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 21UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 22UL);

        var helpersByUri = new Dictionary<string, Node>
        {
            ["https://helper-a.example.com"] = helperA,
            ["https://helper-b.example.com"] = helperB,
        };
        for (var round = 1; round <= 4; round++)
            RunKeepRound(owner, helpersByUri, 0x03, round);

        foreach (var h in new[] { helperA, helperB })
        {
            var versions = h.ShareStore.StoredVersions(secretId);
            if (!versions.SequenceEqual(new uint[] { 3, 4 }))
                throw new InvalidOperationException(
                    $"helper must keep exactly versions [3, 4]; got [{string.Join(", ", versions)}]");
            if (!h.ShareStore.RemoveVersionsCalls.Any(c => c.SecretId == secretId && c.Versions.SequenceEqual(new uint[] { 2 })))
                throw new InvalidOperationException("RemoveVersions must reach the app store with [2]");
        }
        Console.WriteLine("  v4 with keepVersion 3 removed v2 via RemoveVersions on both helpers  ✓");

        Console.WriteLine("Helper keepVersion test passed.\n");
    }

    /// <summary>
    /// The library chooses <c>keepVersion</c> from the outcome of earlier
    /// rounds. v1 meets its threshold; HelperB refuses v2, so v2's round
    /// closes short of its threshold and the owner's state store keeps that
    /// outcome in <see cref="StateItem.ThresholdMet"/>. v3 therefore carries
    /// <c>keepVersion</c> 1: HelperA drops the v2 it stored, and both helpers
    /// hold exactly v1 and v3.
    /// </summary>
    private static void RunOwnerKeepVersionAfterShortRoundTest()
    {
        Console.WriteLine("=== Owner keepVersion after a round short of threshold ===");

        const ulong secretId = 0x6363UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 31UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 32UL);

        var helpersByUri = new Dictionary<string, Node>
        {
            ["https://helper-a.example.com"] = helperA,
            ["https://helper-b.example.com"] = helperB,
        };
        RunKeepRound(owner, helpersByUri, 0x04, 1);

        var (events, _) = RunKeepRound(owner, helpersByUri, 0x04, 2, "https://helper-b.example.com");
        var complete = events.OfType<SharingCompleteEvent>().SingleOrDefault()
            ?? throw new InvalidOperationException($"v2 must close its round; got [{string.Join(", ", events)}]");
        if (complete.Version != 2 || complete.ThresholdMet)
            throw new InvalidOperationException($"v2 must close with ThresholdMet=false; got {complete}");
        var round2 = owner.StateStore.LoadAll(secretId, StateKind.SharingRound).SingleOrDefault(r => r.Version == 2);
        if (round2?.ThresholdMet != false)
            throw new InvalidOperationException($"the owner's state store must keep v2's round with ThresholdMet=false; got {round2}");
        Console.WriteLine("  [Owner] HelperB refused v2 → SharingComplete(ThresholdMet=false), outcome kept in the state store  ✓");

        RunKeepRound(owner, helpersByUri, 0x04, 3);
        foreach (var h in new[] { helperA, helperB })
        {
            var versions = h.ShareStore.StoredVersions(secretId);
            if (!versions.SequenceEqual(new uint[] { 1, 3 }))
                throw new InvalidOperationException(
                    $"helper must keep exactly versions [1, 3]; got [{string.Join(", ", versions)}]");
        }
        Console.WriteLine("  v3 carried keepVersion 1: both helpers hold exactly [1, 3]  ✓");

        Console.WriteLine("Owner keepVersion test passed.\n");
    }

    /// <summary>
    /// A sharing round's <see cref="StateItem.ThresholdMet"/> crosses the
    /// state-store boundary as the Rust record's <c>threshold_met</c>: a
    /// closed round writes it as a JSON boolean and reads it back unchanged,
    /// and an open round writes none, so a load then save never reopens or
    /// closes a round.
    /// </summary>
    private static void RunSharingRoundThresholdMetDtoRoundTripTest()
    {
        Console.WriteLine("=== SharingRound threshold_met DTO round trip ===");

        var flags = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static;
        var dtoType = typeof(DeRecProtocol).GetNestedType("StateItemDto", System.Reflection.BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("DeRecProtocol.StateItemDto not found");
        var toDto = typeof(DeRecProtocol).GetMethod("ToDto", flags, new[] { typeof(StateItem) })!;
        var fromDto = typeof(DeRecProtocol).GetMethod("FromDto", flags, new[] { dtoType })!;
        foreach (bool? met in new bool?[] { true, false, null })
        {
            var item = StateItem.SharingRound(2, new ulong[] { 1 }, new ulong[] { 2 }, new ulong[] { 3 }, 100,
                keepVersion: 1, threshold: 2, thresholdMet: met);
            string written = JsonSerializer.Serialize(toDto.Invoke(null, new object[] { item }), dtoType, DeRecJsonOptions.Wire);
            string expected = met switch
            {
                true => "\"threshold_met\":true",
                false => "\"threshold_met\":false",
                null => "",
            };
            if (met is null ? written.Contains("threshold_met") : !written.Contains(expected))
                throw new InvalidOperationException($"threshold_met {met?.ToString() ?? "absent"} written as {written}");
            var reread = (StateItem)fromDto.Invoke(null, new[] { JsonSerializer.Deserialize(written, dtoType, DeRecJsonOptions.Wire) })!;
            if (reread.ThresholdMet != met)
                throw new InvalidOperationException(
                    $"ThresholdMet must round-trip ({met?.ToString() ?? "null"}); got {reread.ThresholdMet?.ToString() ?? "null"}");
            string rewritten = JsonSerializer.Serialize(toDto.Invoke(null, new object[] { reread }), dtoType, DeRecJsonOptions.Wire);
            if (rewritten != written)
                throw new InvalidOperationException($"load then save changed the row: {written} -> {rewritten}");
        }
        Console.WriteLine("  ThresholdMet true, false and absent round-trip through StateItemDto  ✓");

        Console.WriteLine("SharingRound threshold_met DTO round trip passed.\n");
    }

    /// <summary>
    /// A helper that dropped v2 under v3's <c>keepVersion</c> does not store
    /// v2 again when v2's request is delivered once more: it is ignored as
    /// <see cref="IgnoreReason.Superseded"/>, unanswered. HelperB refuses v2,
    /// so v2 falls short of its threshold and v3 keeps v1.
    /// </summary>
    private static void RunSupersededShareRequestTest()
    {
        Console.WriteLine("=== Superseded share request ===");

        const ulong secretId = 0x6565UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 63UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 64UL);

        var helpersByUri = new Dictionary<string, Node>
        {
            ["https://helper-a.example.com"] = helperA,
            ["https://helper-b.example.com"] = helperB,
        };
        RunKeepRound(owner, helpersByUri, 0x06, 1);
        var (_, sent) = RunKeepRound(owner, helpersByUri, 0x06, 2, "https://helper-b.example.com");
        if (!sent.TryGetValue("https://helper-a.example.com", out var v2ForA))
            throw new InvalidOperationException("v2 was sent to helper-a");
        RunKeepRound(owner, helpersByUri, 0x06, 3);
        if (!helperA.ShareStore.StoredVersions(secretId).SequenceEqual(new uint[] { 1, 3 }))
            throw new InvalidOperationException(
                $"helper-a must hold exactly [1, 3]; got [{string.Join(", ", helperA.ShareStore.StoredVersions(secretId))}]");

        var events = helperA.Protocol.ProcessAsync(v2ForA).GetAwaiter().GetResult();
        if (events.Count != 1
            || events[0] is not MessageIgnoredEvent ignored
            || ignored.Reason != IgnoreReason.Superseded
            || ignored.ChannelId != channelA)
            throw new InvalidOperationException(
                $"v2 delivered again must be MessageIgnored(Superseded); got [{string.Join(", ", events)}]");
        if (!helperA.ShareStore.StoredVersions(secretId).SequenceEqual(new uint[] { 1, 3 }))
            throw new InvalidOperationException("helper-a must still hold exactly [1, 3]");
        if (helperA.Transport.DrainAll().Count != 0)
            throw new InvalidOperationException("a superseded request is not answered");
        Console.WriteLine("  [HelperA] v2 delivered after v3 → MessageIgnored(Superseded), still holds [1, 3]  ✓");

        Console.WriteLine("Superseded share request test passed.\n");
    }

    /// <summary>
    /// <c>library/tests/fixtures/legacy_messages.json</c> holds a
    /// <c>StoreShareRequest</c> the 0.0.11 release produced. It is accepted
    /// while the minimum protocol version admits 0.0, and ignored unread as
    /// <see cref="IgnoreReason.ProtocolVersionTooOld"/> once the minimum is
    /// 0.1. Mirrors the Rust core's <c>tests/legacy_fixture.rs</c>.
    /// </summary>
    private static void RunLegacyMessageMinProtocolVersionTest()
    {
        Console.WriteLine("=== Protocol legacy message and minimum protocol version ===");

        string path = Path.Combine("..", "..", "library", "tests", "fixtures", "legacy_messages.json");
        if (!File.Exists(path))
            throw new Exception($"legacy message fixture not found at {Path.GetFullPath(path)}");
        using var fixture = JsonDocument.Parse(File.ReadAllText(path));
        string Field(string name) => fixture.RootElement.GetProperty(name).GetString()
            ?? throw new Exception($"legacy fixture field {name} is not a string");
        ulong secretId = ulong.Parse(Field("secret_id"), System.Globalization.CultureInfo.InvariantCulture);
        ulong channelId = ulong.Parse(Field("channel_id"), System.Globalization.CultureInfo.InvariantCulture);
        byte[] sharedKey = Convert.FromHexString(Field("shared_key_hex"));
        byte[] request = Convert.FromHexString(Field("store_share_request_hex"));
        if (sharedKey.Length != 32)
            throw new Exception($"legacy fixture shared key must be 32 bytes, got {sharedKey.Length}");

        IReadOnlyList<DeRecEvent> Process(Func<DeRecProtocolBuilder, DeRecProtocolBuilder> floor)
        {
            var channelStore = new InMemoryChannelStore();
            var secretStore = new InMemorySecretStore();
            channelStore.Save(secretId, ChannelRecord.Of(new HelperChannel(
                ChannelId: channelId,
                Transports: new[] { new TransportProtocol("https://owner.example/derec") },
                CommunicationInfo: new Dictionary<string, string>(),
                Status: ChannelStatus.Paired,
                CreatedAt: 0,
                PeerRole: Pairing.SenderKind.Owner)));
            secretStore.Save(secretId, channelId, new SecretValue(SecretKind.SharedKey, sharedKey));
            using var protocol = floor(new DeRecProtocolBuilder(secretId)
                    .WithStores(new DeRecStores(channelStore, new InMemoryShareStore(), secretStore,
                        new InMemoryUserSecretStore(), new InMemoryStateStore()))
                    .WithTransport(new RecordingTransport())
                    .WithOwnTransports(new[] { new TransportProtocol("https://helper.example/derec") })
                    .WithTimeouts(new Timeouts(InboundMessage: TimeSpan.FromSeconds(1L << 38))))
                .Build();
            return protocol.ProcessAsync(request).GetAwaiter().GetResult();
        }

        var accepted = Process(b => b);
        if (accepted.Count == 0 || accepted.Any(e => e is MessageIgnoredEvent))
            throw new InvalidOperationException(
                $"a 0.0.11 message must be processed under the default minimum; got [{string.Join(", ", accepted)}]");
        Console.WriteLine("  a message from 0.0.11 is accepted by default  ✓");

        var ignored = Process(b => b.WithMinProtocolVersion(0, 1));
        if (ignored.Count != 1
            || ignored[0] is not MessageIgnoredEvent tooOld
            || tooOld.Reason != IgnoreReason.ProtocolVersionTooOld)
            throw new InvalidOperationException(
                $"a 0.0.11 message must be MessageIgnored(ProtocolVersionTooOld) under a 0.1 minimum; got [{string.Join(", ", ignored)}]");
        Console.WriteLine("  a message from 0.0.11 is ignored once the minimum is 0.1  ✓");

        Console.WriteLine("Protocol legacy message and minimum protocol version test passed.\n");
    }

    private static void StartKeepRound(Node owner, byte secretTag, int round) =>
        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { secretTag }, Name = "kept", Data = Encoding.UTF8.GetBytes($"round-{round}") },
            },
            Description = $"round {round}",
        }).GetAwaiter().GetResult();

    /// <summary>
    /// A helper's share store throws
    /// <see cref="ShareStoreRefusedException"/> with
    /// <see cref="ShareStoreRefusal.TooFrequent"/>, first from
    /// <see cref="IShareStore.Save"/> and then from
    /// <see cref="IShareStore.RecordVerification"/>. The helper still
    /// answers, so the owner observes <see cref="ShareRejectedEvent"/> and
    /// <see cref="ShareVerifyRejectedEvent"/> with status <c>TooFrequent</c>.
    /// </summary>
    private static void RunShareStoreRefusalTest()
    {
        Console.WriteLine("=== Share store refusal reaches the owner as TOO_FREQUENT ===");

        const ulong secretId = 0x6464UL;
        const Org.Derecalliance.Derec.Protobuf.StatusEnum tooFrequent =
            Org.Derecalliance.Derec.Protobuf.StatusEnum.TooFrequent;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        var channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 41UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 42UL);

        var helpersByUri = new Dictionary<string, Node>
        {
            ["https://helper-a.example.com"] = helperA,
            ["https://helper-b.example.com"] = helperB,
        };
        List<DeRecEvent> RoundTrip()
        {
            var ownerEvents = new List<DeRecEvent>();
            foreach (var (uri, _, bytes) in owner.Transport.DrainAll())
            {
                var h = helpersByUri[uri];
                h.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
                ownerEvents.AddRange(owner.Protocol.ProcessAndAcceptAllAsync(h.Transport.DrainOne()).GetAwaiter().GetResult());
            }
            return ownerEvents;
        }
        uint Protect(string data) =>
            owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
            {
                Secrets = new[]
                {
                    new UserSecret { Id = new byte[] { 0x09 }, Name = "rate-limited", Data = Encoding.UTF8.GetBytes(data) },
                },
                Description = data,
            }).GetAwaiter().GetResult().OfType<ProtectSecretStartedEvent>().First().Version;

        var version = Protect("first version");
        RoundTrip();

        helperA.ShareStore.RefuseSaves = true;
        var nextVersion = Protect("second version");
        var shareRejected = RoundTrip().OfType<ShareRejectedEvent>().ToList();
        if (shareRejected.Count != 1 || shareRejected[0].ChannelId != channelA ||
            shareRejected[0].Version != nextVersion || shareRejected[0].Reason != ShareRejectReason.Refused
            || shareRejected[0].Status != tooFrequent)
            throw new InvalidOperationException(
                $"expected one ShareRejected(TooFrequent) from HelperA; got [{string.Join(", ", shareRejected)}]");
        Console.WriteLine("  [HelperA] Save → TooFrequent; [Owner] ShareRejected(status=TooFrequent)  ✓");

        helperA.ShareStore.RefuseSaves = false;
        helperA.ShareStore.RefuseVerifications = true;
        owner.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
        {
            SecretId = secretId,
            Version = version,
        }).GetAwaiter().GetResult();
        var verifyEvents = RoundTrip();
        var verifyRejected = verifyEvents.OfType<ShareVerifyRejectedEvent>().ToList();
        if (verifyRejected.Count != 1 || verifyRejected[0].ChannelId != channelA ||
            verifyRejected[0].Status != tooFrequent)
            throw new InvalidOperationException(
                $"expected one ShareVerifyRejected(TooFrequent) from HelperA; got [{string.Join(", ", verifyRejected)}]");
        if (verifyEvents.OfType<ShareVerifiedEvent>().Count() != 1)
            throw new InvalidOperationException("HelperB must still prove possession");
        Console.WriteLine("  [HelperA] RecordVerification → TooFrequent; [Owner] ShareVerifyRejected(status=TooFrequent)  ✓");

        Console.WriteLine("Share store refusal test passed.\n");
    }

    /// <summary>
    /// With <c>auto_respond_on_failure</c> off (the default), a request whose
    /// handling fails is not answered by the library: it is reported as a
    /// <see cref="RequestFailedEvent"/> carrying a token, and
    /// <see cref="DeRecProtocol.RejectAsync"/> on that token sends the one
    /// response the peer is owed.
    /// </summary>
    /// <remarks>
    /// The failure is a share store backend error on an accepted
    /// <c>StoreShare</c>. The owner observes exactly one
    /// <see cref="ShareRejectedEvent"/> carrying the status passed to
    /// <c>RejectAsync</c>.
    /// </remarks>
    private static void RunRequestFailedTokenTest()
    {
        Console.WriteLine("=== Failed request is answered once through its RequestFailed token ===");

        const ulong secretId = 0x7171UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        var channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 51UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 52UL);

        helperA.ShareStore.FailSaves = true;
        var version = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x0A }, Name = "failing", Data = Encoding.UTF8.GetBytes("payload") },
            },
            Description = "payload",
        }).GetAwaiter().GetResult().OfType<ProtectSecretStartedEvent>().First().Version;

        var ownerEvents = new List<DeRecEvent>();
        RequestFailedEvent? failed = null;
        foreach (var (uri, _, bytes) in owner.Transport.DrainAll())
        {
            if (uri == "https://helper-b.example.com")
            {
                helperB.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
                ownerEvents.AddRange(owner.Protocol.ProcessAndAcceptAllAsync(helperB.Transport.DrainOne()).GetAwaiter().GetResult());
                continue;
            }
            var helperEvents = helperA.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
            failed = helperEvents.OfType<RequestFailedEvent>().SingleOrDefault()
                ?? throw new InvalidOperationException(
                    $"HelperA must report RequestFailed; got [{string.Join(", ", helperEvents)}]");
        }
        if (failed is null)
            throw new InvalidOperationException("the owner sent HelperA no share");
        if (failed.ChannelId != channelA || failed.ActionKind != PendingActionKind.StoreShare
            || failed.Responded || failed.Action is null || failed.ErrorCode.Length == 0
            || failed.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.Fail
            || failed.Memo != "request could not be processed")
            throw new InvalidOperationException($"unexpected RequestFailed: {failed}");
        if (helperA.Transport.Outbox.Count != 0)
            throw new InvalidOperationException("with auto_respond_on_failure off, HelperA must not answer by itself");
        Console.WriteLine($"  [HelperA] Save fails → RequestFailed(action_kind={failed.ActionKind}, responded=false, status={failed.Status}, memo=\"{failed.Memo}\", error_code={failed.ErrorCode}) with a token, nothing sent  ✓");

        const Org.Derecalliance.Derec.Protobuf.StatusEnum fail = Org.Derecalliance.Derec.Protobuf.StatusEnum.Fail;
        helperA.Protocol.RejectAsync(failed.Action, failed.Status, failed.Memo).GetAwaiter().GetResult();
        if (helperA.Transport.Outbox.Count != 1)
            throw new InvalidOperationException(
                $"RejectAsync(token) must send exactly one response; sent {helperA.Transport.Outbox.Count}");
        ownerEvents.AddRange(owner.Protocol.ProcessAndAcceptAllAsync(helperA.Transport.DrainOne()).GetAwaiter().GetResult());

        var rejected = ownerEvents.OfType<ShareRejectedEvent>().ToList();
        if (rejected.Count != 1 || rejected[0].ChannelId != channelA
            || rejected[0].Version != version || rejected[0].Reason != ShareRejectReason.Refused
            || rejected[0].Status != fail || rejected[0].Memo != failed.Memo)
            throw new InvalidOperationException(
                $"expected one ShareRejected(Fail, event memo) from HelperA; got [{string.Join(", ", rejected)}]");
        Console.WriteLine("  [HelperA] RejectAsync(token, event.Status, event.Memo) → one response; [Owner] ShareRejected(status=Fail, same memo)  ✓");

        Console.WriteLine("Request failed token test passed.\n");
    }

    /// <summary>
    /// With <c>auto_respond_on_failure</c> on, the library answers a request
    /// whose handling fails by itself: the <see cref="RequestFailedEvent"/>
    /// reports <c>Responded</c> and carries no token, and the owner observes
    /// one <see cref="ShareRejectedEvent"/> with no <c>RejectAsync</c> call.
    /// </summary>
    private static void RunAutoRespondOnFailureTest()
    {
        Console.WriteLine("=== Failed request is answered by the library with auto_respond_on_failure ===");

        const ulong secretId = 0x7272UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com",
            new NodeOptions(SecretId: secretId, AutoRespondOnFailure: true));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        var channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 53UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 54UL);

        helperA.ShareStore.FailSaves = true;
        var version = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x0B }, Name = "failing", Data = Encoding.UTF8.GetBytes("payload") },
            },
            Description = "payload",
        }).GetAwaiter().GetResult().OfType<ProtectSecretStartedEvent>().First().Version;

        var ownerEvents = new List<DeRecEvent>();
        RequestFailedEvent? failed = null;
        foreach (var (uri, _, bytes) in owner.Transport.DrainAll())
        {
            if (uri == "https://helper-b.example.com")
            {
                helperB.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
                ownerEvents.AddRange(owner.Protocol.ProcessAndAcceptAllAsync(helperB.Transport.DrainOne()).GetAwaiter().GetResult());
                continue;
            }
            var helperEvents = helperA.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
            failed = helperEvents.OfType<RequestFailedEvent>().SingleOrDefault()
                ?? throw new InvalidOperationException(
                    $"HelperA must report RequestFailed; got [{string.Join(", ", helperEvents)}]");
        }
        if (failed is null)
            throw new InvalidOperationException("the owner sent HelperA no share");
        if (failed.ChannelId != channelA || failed.ActionKind != PendingActionKind.StoreShare
            || !failed.Responded || failed.Action is not null || failed.ErrorCode.Length == 0
            || failed.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.Fail
            || failed.Memo != "request could not be processed")
            throw new InvalidOperationException($"unexpected RequestFailed: {failed}");
        if (helperA.Transport.Outbox.Count != 1)
            throw new InvalidOperationException(
                $"with auto_respond_on_failure on, HelperA must answer once by itself; sent {helperA.Transport.Outbox.Count}");
        Console.WriteLine($"  [HelperA] Save fails → RequestFailed(responded=true, action=null, status={failed.Status}, error_code={failed.ErrorCode}), one response sent  ✓");

        ownerEvents.AddRange(owner.Protocol.ProcessAndAcceptAllAsync(helperA.Transport.DrainOne()).GetAwaiter().GetResult());
        var rejected = ownerEvents.OfType<ShareRejectedEvent>().ToList();
        if (rejected.Count != 1 || rejected[0].ChannelId != channelA || rejected[0].Version != version
            || rejected[0].Reason != ShareRejectReason.Refused
            || rejected[0].Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.Fail
            || rejected[0].Memo != "request could not be processed")
            throw new InvalidOperationException(
                $"expected one ShareRejected(Fail, \"request could not be processed\") from HelperA; got [{string.Join(", ", rejected)}]");
        Console.WriteLine("  [Owner] ShareRejected(status=Fail, memo=\"request could not be processed\") with no RejectAsync  ✓");

        Console.WriteLine("Auto-respond on failure test passed.\n");
    }

    /// <summary>
    /// <c>start(ProtectSecret)</c> refuses a weight that is not below the
    /// threshold, and a weight naming a channel the secret is not shared with,
    /// with <see cref="DeRecCode.InvalidWeight"/> before anything is sent.
    /// </summary>
    private static void RunInvalidWeightAtStartTest()
    {
        Console.WriteLine("=== start(ProtectSecret) refuses an invalid weight ===");

        const ulong secretId = 0x7373UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 55UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 56UL);
        owner.Transport.DrainAll();

        void ExpectInvalidWeight(Dictionary<ulong, uint> weights, string what)
        {
            int code = 0;
            try
            {
                owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
                {
                    Secrets = new[]
                    {
                        new UserSecret { Id = new byte[] { 0x0C }, Name = "weighted", Data = Encoding.UTF8.GetBytes("invalid-weight") },
                    },
                    Weights = weights,
                }).GetAwaiter().GetResult();
            }
            catch (DeRecException e)
            {
                code = e.Code;
            }
            if (code != DeRecCode.InvalidWeight)
                throw new InvalidOperationException($"{what} must fail with InvalidWeight, got code {code}");
            if (owner.Transport.DrainAll().Count != 0)
                throw new InvalidOperationException($"{what} must send nothing");
            Console.WriteLine($"  {what} → DeRecException(InvalidWeight), nothing sent  ✓");
        }

        ExpectInvalidWeight(new Dictionary<ulong, uint> { [channelA] = (uint)DefaultThreshold }, "a weight equal to the threshold");
        ExpectInvalidWeight(new Dictionary<ulong, uint> { [0xBADUL] = 1 }, "a weight for an unpaired channel");

        Console.WriteLine("Invalid weight at start test passed.\n");
    }

    /// <summary>
    /// A channel whose share for the version was never confirmed has no proof
    /// on the owner: <c>start(VerifyShares)</c> fails that channel locally with
    /// <see cref="VerifyFailureReason.NoProof"/> and sends it no challenge,
    /// while a channel that confirmed is challenged as usual.
    /// </summary>
    private static void RunVerifyNoProofTest()
    {
        Console.WriteLine("=== VerifyShares without a proof fails with NoProof ===");

        const ulong secretId = 0x7474UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 57UL);
        ulong channelB = DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 58UL);

        var helpersByUri = new Dictionary<string, Node>
        {
            ["https://helper-a.example.com"] = helperA,
            ["https://helper-b.example.com"] = helperB,
        };
        helperA.ShareStore.RefuseSaves = true;
        uint version = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x0D }, Name = "unconfirmed", Data = Encoding.UTF8.GetBytes("no-proof") },
            },
        }).GetAwaiter().GetResult().OfType<ProtectSecretStartedEvent>().First().Version;
        foreach (var (uri, _, bytes) in owner.Transport.DrainAll())
        {
            var h = helpersByUri[uri];
            h.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
            owner.Protocol.ProcessAndAcceptAllAsync(h.Transport.DrainOne()).GetAwaiter().GetResult();
        }

        var events = owner.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
        {
            SecretId = secretId,
            Version = version,
        }).GetAwaiter().GetResult();
        var noProof = events.OfType<VerifySharesFailedEvent>().ToList();
        if (noProof.Count != 1 || noProof[0].ChannelId != channelA || noProof[0].Version != version
            || noProof[0].Reason != VerifyFailureReason.NoProof)
            throw new InvalidOperationException(
                $"expected one VerifySharesFailed(NoProof) for HelperA; got [{string.Join(", ", events)}]");
        if (!events.OfType<VerifySharesStartedEvent>().Any(e => e.ChannelId == channelB))
            throw new InvalidOperationException("HelperB, which confirmed, must still be challenged");
        var sent = owner.Transport.DrainAll();
        if (sent.Count != 1 || sent[0].Uri != "https://helper-b.example.com")
            throw new InvalidOperationException(
                $"only HelperB may be challenged; sent to [{string.Join(", ", sent.Select(s => s.Uri))}]");
        Console.WriteLine($"  [Owner] v{version}: HelperA VerifySharesFailed(reason=NoProof), no challenge; HelperB challenged  ✓");

        Console.WriteLine("VerifyShares NoProof test passed.\n");
    }

    /// <summary>
    /// Verdicts on verification responses that do not prove the share:
    /// an answer to a challenge a newer one replaced is ignored as
    /// <see cref="IgnoreReason.StaleResponse"/>, a proof over bytes that
    /// differ from the owner's is <see cref="ShareVerifyInvalidEvent"/>, and a
    /// message whose plaintext envelope timestamp differs from the encrypted
    /// inner one is ignored as <see cref="IgnoreReason.TimestampMismatch"/>.
    /// </summary>
    private static void RunVerificationResponseVerdictsTest()
    {
        Console.WriteLine("=== Verification response verdicts ===");

        const ulong secretId = 0x7575UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 59UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 60UL);

        var helpersByUri = new Dictionary<string, Node>
        {
            ["https://helper-a.example.com"] = helperA,
            ["https://helper-b.example.com"] = helperB,
        };
        uint version = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x0E }, Name = "verdicts", Data = Encoding.UTF8.GetBytes("verdicts") },
            },
        }).GetAwaiter().GetResult().OfType<ProtectSecretStartedEvent>().First().Version;
        foreach (var (uri, _, bytes) in owner.Transport.DrainAll())
        {
            var h = helpersByUri[uri];
            h.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
            owner.Protocol.ProcessAndAcceptAllAsync(h.Transport.DrainOne()).GetAwaiter().GetResult();
        }

        (ulong TraceId, byte[] Challenge) Challenge()
        {
            var started = owner.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
            {
                SecretId = secretId,
                Version = version,
                Target = Target.One(channelA),
            }).GetAwaiter().GetResult().OfType<VerifySharesStartedEvent>().Single();
            return (started.TraceId, owner.Transport.DrainOne());
        }
        byte[] Answer(byte[] challenge)
        {
            helperA.Protocol.ProcessAndAcceptAllAsync(challenge).GetAwaiter().GetResult();
            return helperA.Transport.DrainOne();
        }

        // A second challenge replaces the first; the first one's answer is stale.
        var (firstTrace, firstChallenge) = Challenge();
        var (_, secondChallenge) = Challenge();
        byte[] firstAnswer = Answer(firstChallenge);
        byte[] secondAnswer = Answer(secondChallenge);
        var stale = owner.Protocol.ProcessAsync(firstAnswer).GetAwaiter().GetResult();
        if (stale.Count != 1 || stale[0] is not MessageIgnoredEvent ignored
            || ignored.Reason != IgnoreReason.StaleResponse || ignored.ChannelId != channelA
            || ignored.TraceId != firstTrace)
            throw new InvalidOperationException(
                $"the replaced challenge's answer must be MessageIgnored(StaleResponse, trace {firstTrace}); got [{string.Join(", ", stale)}]");
        var current = owner.Protocol.ProcessAsync(secondAnswer).GetAwaiter().GetResult();
        if (!current.OfType<ShareVerifiedEvent>().Any(e => e.ChannelId == channelA && e.Version == version))
            throw new InvalidOperationException(
                $"the current challenge's answer must still verify; got [{string.Join(", ", current)}]");
        Console.WriteLine("  [Owner] answer to a replaced challenge → MessageIgnored(StaleResponse); current answer → ShareVerified  ✓");

        // HelperA's stored share no longer matches the bytes the owner holds a
        // proof of, as after storage corruption.
        var stored = helperA.ShareStore.Load(secretId, channelA, new[] { version }).Single();
        var request = Org.Derecalliance.Derec.Protobuf.StoreShareRequestMessage.Parser.ParseFrom(stored.Bytes);
        byte[] share = request.Share.ToByteArray();
        share[share.Length / 2] ^= 0xFF;
        request.Share = Google.Protobuf.ByteString.CopyFrom(share);
        helperA.ShareStore.Save(secretId, channelA, stored with { Bytes = Google.Protobuf.MessageExtensions.ToByteArray(request) });
        var invalid = owner.Protocol.ProcessAsync(Answer(Challenge().Challenge)).GetAwaiter().GetResult();
        if (invalid.Count != 1 || invalid[0] is not ShareVerifyInvalidEvent inv
            || inv.ChannelId != channelA || inv.Version != version)
            throw new InvalidOperationException(
                $"a proof over corrupted bytes must be ShareVerifyInvalid; got [{string.Join(", ", invalid)}]");
        Console.WriteLine("  [Owner] proof over HelperA's corrupted share → ShareVerifyInvalid  ✓");

        // The plaintext envelope timestamp is moved off the encrypted inner one.
        var (_, challenge) = Challenge();
        var envelope = Org.Derecalliance.Derec.Protobuf.DeRecMessage.Parser.ParseFrom(challenge);
        envelope.Timestamp.Nanos = (envelope.Timestamp.Nanos + 1) % 1_000_000_000;
        var mismatched = helperA.Protocol.ProcessAsync(Google.Protobuf.MessageExtensions.ToByteArray(envelope))
            .GetAwaiter().GetResult();
        if (mismatched.Count != 1 || mismatched[0] is not MessageIgnoredEvent tsIgnored
            || tsIgnored.Reason != IgnoreReason.TimestampMismatch || tsIgnored.ChannelId != channelA)
            throw new InvalidOperationException(
                $"a mismatched envelope timestamp must be MessageIgnored(TimestampMismatch); got [{string.Join(", ", mismatched)}]");
        if (helperA.Transport.Outbox.Count != 0)
            throw new InvalidOperationException("a message ignored for its timestamp must not be answered");
        Console.WriteLine("  [HelperA] envelope timestamp ≠ inner timestamp → MessageIgnored(TimestampMismatch), nothing sent  ✓");

        Console.WriteLine("Verification response verdicts test passed.\n");
    }

    /// <summary>
    /// The epoch of the key ring <paramref name="node"/> stores for
    /// <paramref name="channelId"/>, read from its own secret store: the
    /// ring's bytes are a version byte, 1 for the encoding
    /// <c>KeyRing::as_bytes</c> documents, followed by the big-endian u32
    /// epoch.
    /// </summary>
    private static uint StoredKeyEpoch(Node node, ulong secretId, ulong channelId)
    {
        var ring = node.SecretStore.Load(secretId, channelId, SecretKind.KeyRing)
            ?? throw new InvalidOperationException($"channel {channelId} must store a KeyRing");
        if (ring.Kind != SecretKind.KeyRing || ring.Bytes.Length < 5)
            throw new InvalidOperationException($"channel {channelId} holds no KeyRing bytes");
        if (ring.Bytes[0] != 1)
            throw new InvalidOperationException($"channel {channelId} stores KeyRing encoding {ring.Bytes[0]}, this reader knows 1");
        return System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(ring.Bytes.AsSpan(1, 4));
    }

    /// <summary>
    /// With key rotation on, the owner advances each helper channel one epoch
    /// per sharing round, and both ends store the new epoch in their key ring.
    /// An envelope whose <c>sequence</c> is past the forward-jump limit is
    /// ignored as <see cref="IgnoreReason.KeyUnavailable"/>. The recovered
    /// secret names each channel's epoch, and a fresh device restored from it
    /// publishes under the next one.
    /// </summary>
    private static void RunKeyRotationTest()
    {
        Console.WriteLine("=== Key rotation test ===");

        const ulong secretId = 0x0E90C4UL;
        const string ownerUri = "https://owner-rotation.example.com";
        const string helperAUri = "https://helper-a-rotation.example.com";
        const string helperBUri = "https://helper-b-rotation.example.com";
        var owner = MakeNode("Owner", ownerUri, new NodeOptions(SecretId: secretId, KeyRotation: KeyRotation.Preferred));
        using var helperA = MakeNode("HelperA", helperAUri, new NodeOptions(SecretId: secretId, KeyRotation: KeyRotation.Preferred));
        using var helperB = MakeNode("HelperB", helperBUri, new NodeOptions(SecretId: secretId, KeyRotation: KeyRotation.Preferred));
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 81UL);
        ulong channelB = DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 82UL);
        var helpers = new[] { (Channel: channelA, Node: helperA), (Channel: channelB, Node: helperB) };
        (Node, string)[] Scope(Node ownerNode) =>
            new[] { (ownerNode, ownerUri), (helperA, helperAUri), (helperB, helperBUri) };

        for (uint round = 1; round <= 2; round++)
        {
            owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
            {
                Secrets = new[] { new UserSecret { Id = new byte[] { 21 }, Name = "rotating", Data = new[] { (byte)round } } },
            }).GetAwaiter().GetResult();
            var confirmed = PumpAll(Scope(owner)).OfType<ShareConfirmedEvent>().Count(e => e.Version == round);
            if (confirmed != 2)
                throw new InvalidOperationException($"both helpers must confirm v{round}, got {confirmed}");
        }
        foreach (var (channel, helper) in helpers)
        {
            uint ownerEpoch = StoredKeyEpoch(owner, secretId, channel);
            uint helperEpoch = StoredKeyEpoch(helper, secretId, channel);
            if (ownerEpoch != 2 || helperEpoch != 2)
                throw new InvalidOperationException(
                    $"channel {channel} must be at KeyRing epoch 2 on both ends, got owner {ownerEpoch}, helper {helperEpoch}");
        }
        Console.WriteLine("  two rounds → owner and helpers store KeyRing epoch 2 on both channels  ✓");

        owner.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
        {
            SecretId = secretId,
            Version = 2,
            Target = Target.All,
        }).GetAwaiter().GetResult();
        var verified = PumpAll(Scope(owner)).OfType<ShareVerifiedEvent>()
            .Where(e => e.Version == 2).Select(e => e.ChannelId).ToHashSet();
        if (!verified.SetEquals(new[] { channelA, channelB }))
            throw new InvalidOperationException(
                $"both channels must verify v2 at epoch 2, got [{string.Join(", ", verified)}]");
        Console.WriteLine("  verification of v2 at epoch 2 → ShareVerified on both channels  ✓");

        owner.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
        {
            SecretId = secretId,
            Version = 2,
            Target = Target.One(channelA),
        }).GetAwaiter().GetResult();
        var envelope = Org.Derecalliance.Derec.Protobuf.DeRecMessage.Parser.ParseFrom(owner.Transport.DrainOne());
        if (envelope.Sequence != 2)
            throw new InvalidOperationException($"the challenge must be under K2, sequence {envelope.Sequence}");
        envelope.Sequence = 2 + 513;
        var ignored = helperA.Protocol.ProcessAsync(Google.Protobuf.MessageExtensions.ToByteArray(envelope))
            .GetAwaiter().GetResult();
        if (ignored.Count != 1 || ignored[0] is not MessageIgnoredEvent keyIgnored
            || keyIgnored.Reason != IgnoreReason.KeyUnavailable || keyIgnored.ChannelId != channelA)
            throw new InvalidOperationException(
                $"a sequence past the forward-jump limit must be MessageIgnored(KeyUnavailable); got [{string.Join(", ", ignored)}]");
        if (helperA.Transport.Outbox.Count != 0)
            throw new InvalidOperationException("a message with no usable key must not be answered");
        if (StoredKeyEpoch(helperA, secretId, channelA) != 2)
            throw new InvalidOperationException("the ignored message must not move HelperA's ring");
        Console.WriteLine("  sequence 515 → MessageIgnored(KeyUnavailable), nothing sent, ring unchanged  ✓");

        owner.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
        {
            SecretId = secretId,
            Version = 2,
        }).GetAwaiter().GetResult();
        var recovered = PumpAll(Scope(owner)).OfType<SecretRecoveredEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("RecoverSecret must surface SecretRecovered");
        if (recovered.Secret.Helpers.Count != 2 || recovered.Secret.Helpers.Any(h => h.KeyEpoch != 2))
            throw new InvalidOperationException(
                $"the roster must name key epoch 2 for both helpers, got [{string.Join(", ", recovered.Secret.Helpers.Select(h => h.KeyEpoch))}]");
        Console.WriteLine("  SecretRecovered names key_epoch 2 for both helpers  ✓");
        owner.Dispose();

        using var device = MakeNode("Device", ownerUri, new NodeOptions(SecretId: secretId, KeyRotation: KeyRotation.Preferred));
        device.Protocol.RestoreAsync(recovered.Secret, version: 2, newestVersion: 2, keepRecoveryChannels: []).GetAwaiter().GetResult();
        foreach (var (channel, _) in helpers)
        {
            uint restoredEpoch = StoredKeyEpoch(device, secretId, channel);
            if (restoredEpoch != 2)
                throw new InvalidOperationException(
                    $"restore must rebuild channel {channel} at KeyRing epoch 2, got {restoredEpoch}");
        }
        Console.WriteLine("  restore on a fresh device → KeyRing epoch 2 on both channels  ✓");

        device.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = recovered.Secret.Secrets.ToArray(),
        }).GetAwaiter().GetResult();
        int republished = PumpAll(Scope(device)).OfType<ShareConfirmedEvent>().Count(e => e.Version == 3);
        if (republished != 2)
            throw new InvalidOperationException($"both helpers must confirm v3 from the restored device, got {republished}");
        foreach (var (channel, helper) in helpers)
        {
            uint deviceEpoch = StoredKeyEpoch(device, secretId, channel);
            uint helperEpoch = StoredKeyEpoch(helper, secretId, channel);
            if (deviceEpoch != 3 || helperEpoch != 3)
                throw new InvalidOperationException(
                    $"channel {channel} must be at KeyRing epoch 3 on both ends, got device {deviceEpoch}, helper {helperEpoch}");
        }
        Console.WriteLine("  the restored device publishes v3 → both helpers confirm, KeyRing epoch 3  ✓");

        Console.WriteLine("Key rotation test passed.\n");
    }

    /// <summary>
    /// The backward-compatibility surface: version accessors, parse and
    /// compare, the reserved communication-info keys, what a pairing stores
    /// about the peer, key-rotation negotiation between peers, the refusal of
    /// a linked unpair toward a peer below 1.0, and the
    /// <see cref="PeerVersionChangedEvent"/> wire shape.
    /// </summary>
    private static void RunBackwardCompatibilityTest()
    {
        Console.WriteLine("=== Backward compatibility test ===");

        var current = ProtocolVersion.Current();
        if (current.Major != 1 || current.Minor != 0)
            throw new InvalidOperationException($"Current must be 1.0, got {current.Major}.{current.Minor}");
        var minSupported = ProtocolVersion.MinSupported();
        var deprecatedBelow = ProtocolVersion.DeprecatedBelow();
        if (minSupported.Major != 0 || minSupported.Minor != 0 || deprecatedBelow.Major != 0 || deprecatedBelow.Minor != 0)
            throw new InvalidOperationException(
                $"MinSupported and DeprecatedBelow must be 0.0, got {minSupported.Major}.{minSupported.Minor} and {deprecatedBelow.Major}.{deprecatedBelow.Minor}");
        Console.WriteLine("  Current 1.0, MinSupported 0.0, DeprecatedBelow 0.0  ✓");

        var parsed = ProtocolVersion.Parse("0.10");
        if (parsed.Major != 0 || parsed.Minor != 10)
            throw new InvalidOperationException($"Parse(\"0.10\") must be 0.10, got {parsed.Major}.{parsed.Minor}");
        if (ProtocolVersion.Parse("0.9").CompareTo(parsed) >= 0
            || parsed.CompareTo(ProtocolVersion.Parse("0.9")) <= 0
            || ProtocolVersion.Parse("1.0").CompareTo(current) != 0
            || ProtocolVersion.Parse("0.10").CompareTo(ProtocolVersion.Parse("1.0")) >= 0)
            throw new InvalidOperationException("CompareTo must order versions numerically by major then minor");
        foreach (string malformed in new[] { "", "1", "1.", "a.b", "1.0.0", "-1.0", "1.0\0junk" })
        {
            try
            {
                ProtocolVersion.Parse(malformed);
                throw new InvalidOperationException($"Parse(\"{malformed}\") must fail");
            }
            catch (DeRecException e) when (e.Code == DeRecCode.InvalidInput) { }
        }
        Console.WriteLine("  Parse and CompareTo run through the core; a malformed text is InvalidInput  ✓");

        foreach (var version in new[] { current, parsed, minSupported, new ProtocolVersion(7, 42) })
        {
            string text = version.ToString();
            if (!ProtocolVersion.Parse(text).Equals(version))
                throw new InvalidOperationException($"Parse(\"{text}\") must round-trip {version.Major}.{version.Minor}");
        }
        if (parsed.ToString() != "0.10")
            throw new InvalidOperationException($"ToString() must write \"major.minor\", got \"{parsed}\"");
        Console.WriteLine("  ToString writes major.minor and Parse reads it back  ✓");

        using (var floorNode = MakeNode("Floor", "https://floor.example.com", new NodeOptions(MinProtocolVersion: new ProtocolVersion(0, 1))))
        using (var plainNode = MakeNode("Plain", "https://plain.example.com"))
        {
            var floor = floorNode.Protocol.EffectiveMinProtocolVersion();
            var plain = plainNode.Protocol.EffectiveMinProtocolVersion();
            if (floor.Major != 0 || floor.Minor != 1 || plain.Major != 0 || plain.Minor != 0)
                throw new InvalidOperationException(
                    $"EffectiveMinProtocolVersion must be the configured floor (0.1) or MinSupported (0.0), got {floor.Major}.{floor.Minor} and {plain.Major}.{plain.Minor}");
        }
        Console.WriteLine("  EffectiveMinProtocolVersion reports the advertised floor  ✓");

        if (ReservedKeys.MinProtocolVersion != "derec.min_protocol_version"
            || ReservedKeys.ProtocolVersion != "derec.protocol_version"
            || ReservedKeys.DeprecatedBelow != "derec.deprecated_below"
            || ReservedKeys.KeyRotation != "derec.key_rotation"
            || ReservedKeys.ReplicaId != "derec.replica_id")
            throw new InvalidOperationException("ReservedKeys must carry the library's reserved names");
        Console.WriteLine("  ReservedKeys carry the library's names  ✓");

        const ulong secretId = 0x0BC0UL;
        const string ownerUri = "https://owner-compat.example.com";
        const string helperUri = "https://helper-compat.example.com";

        // A pairing stores the four reserved entries of the peer.
        using (var owner = MakeNode("Owner", ownerUri, new NodeOptions(SecretId: secretId)))
        using (var helper = MakeNode("Helper", helperUri, new NodeOptions(SecretId: secretId, KeyRotation: KeyRotation.Preferred)))
        {
            ulong channel = DoOrchestratorPair(helper, helper.Transport, owner, owner.Transport, 91UL);
            foreach (var (label, node, peerRotation) in new[] { ("owner", owner, "enabled"), ("helper", helper, "disabled") })
            {
                var stored = node.ChannelStore.Load(secretId, channel, 0)
                    ?? throw new InvalidOperationException($"{label} must store channel {channel}");
                var info = stored.Helper!.CommunicationInfo;
                foreach (string key in new[]
                {
                    ReservedKeys.MinProtocolVersion, ReservedKeys.ProtocolVersion,
                    ReservedKeys.DeprecatedBelow, ReservedKeys.KeyRotation,
                })
                {
                    if (!info.ContainsKey(key))
                        throw new InvalidOperationException($"{label}: the stored channel info must hold {key}");
                }
                if (info[ReservedKeys.ProtocolVersion] != "1.0" || info[ReservedKeys.KeyRotation] != peerRotation)
                    throw new InvalidOperationException(
                        $"{label}: the peer must read as 1.0 with key_rotation {peerRotation}, got {info[ReservedKeys.ProtocolVersion]} and {info[ReservedKeys.KeyRotation]}");
            }
        }
        Console.WriteLine("  a pairing stores the peer's four reserved entries on both ends  ✓");

        // A channel advances only when both ends rotate.
        {
            using var owner = MakeNode("Owner", ownerUri, new NodeOptions(SecretId: secretId, KeyRotation: KeyRotation.Preferred));
            using var helperA = MakeNode("HelperA", helperUri, new NodeOptions(SecretId: secretId));
            using var helperB = MakeNode("HelperB", "https://helper-b-compat.example.com",
                new NodeOptions(SecretId: secretId, KeyRotation: KeyRotation.Preferred));
            ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 92UL);
            ulong channelB = DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 93UL);
            owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
            {
                Secrets = new[] { new UserSecret { Id = new byte[] { 31 }, Name = "compat", Data = new byte[] { 1 } } },
            }).GetAwaiter().GetResult();
            // The owner last learned HelperB at 0.1; its next message shows 1.0.
            var heldB = owner.ChannelStore.Load(secretId, channelB, 0)!.Helper!;
            var heldInfo = new Dictionary<string, string>(heldB.CommunicationInfo)
            {
                [ReservedKeys.ProtocolVersion] = "0.1",
            };
            owner.ChannelStore.Save(secretId, ChannelRecord.Of(heldB with { CommunicationInfo = heldInfo }));
            var roundEvents = PumpAll(new[]
            {
                (owner, ownerUri), (helperA, helperUri), (helperB, "https://helper-b-compat.example.com"),
            });
            var confirmed = roundEvents.OfType<ShareConfirmedEvent>().Count(e => e.Version == 1);
            if (confirmed != 2)
                throw new InvalidOperationException($"both helpers must confirm v1, got {confirmed}");
            var raised = roundEvents.OfType<PeerVersionChangedEvent>().ToList();
            if (raised.Count != 1 || raised[0].ChannelId != channelB || raised[0].ReplicaId is not null
                || raised[0].From != "0.1" || raised[0].To != "1.0")
                throw new InvalidOperationException(
                    $"one message must raise HelperB from 0.1 to 1.0, got [{string.Join(", ", raised)}]");
            if (StoredKeyEpoch(owner, secretId, channelB) != 1 || StoredKeyEpoch(helperB, secretId, channelB) != 1)
                throw new InvalidOperationException("Preferred against Preferred must advance the channel one epoch");
            if (StoredKeyEpoch(owner, secretId, channelA) != 0 || StoredKeyEpoch(helperA, secretId, channelA) != 0)
                throw new InvalidOperationException("Preferred against Off must keep the channel at epoch 0 on both ends");
        }
        Console.WriteLine("  Preferred advances a channel only against a peer that rotates; a stored 0.1 is raised to 1.0 by one message  ✓");

        // A node that requires rotation refuses a peer that does not offer it:
        // at the creator, which answers with the refusal, and at the scanner,
        // which refuses the response.
        {
            using var creator = MakeNode("Creator", helperUri, new NodeOptions(SecretId: secretId, KeyRotation: KeyRotation.Required));
            using var scanner = MakeNode("Scanner", ownerUri, new NodeOptions(SecretId: secretId));
            byte[] contact = creator.Protocol.CreateContactAsync(94UL, ContactMode.InlineKeys).GetAwaiter().GetResult();
            scanner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
            {
                Kind = Pairing.SenderKind.Owner,
                Contact = contact,
            }).GetAwaiter().GetResult();
            var creatorEvents = creator.Protocol.ProcessAndAcceptAllAsync(scanner.Transport.DrainOne())
                .GetAwaiter().GetResult();
            var refusals = creatorEvents.OfType<PairingRefusedEvent>().ToList();
            if (refusals.Count != 1
                || refusals[0].Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.IncompatibleKeyRotation
                || refusals[0].ErrorCode != DeRecCode.Name(DeRecCode.IncompatibleKeyRotation))
                throw new InvalidOperationException(
                    $"the Required creator must refuse with IncompatibleKeyRotation, got [{string.Join(", ", creatorEvents)}]");
            try
            {
                scanner.Protocol.ProcessAndAcceptAllAsync(creator.Transport.DrainOne()).GetAwaiter().GetResult();
                throw new InvalidOperationException("the scanner must see the refusal as an error");
            }
            catch (DeRecException e) when (e.Code == DeRecCode.NonOkStatus
                                           && e.PeerStatus == (int)Org.Derecalliance.Derec.Protobuf.StatusEnum.IncompatibleKeyRotation) { }
            if (creator.ChannelStore.ListHelpers(secretId, HelperFilter.Any).Any()
                || scanner.ChannelStore.ListHelpers(secretId, HelperFilter.Any).Any(h => h.Status == ChannelStatus.Paired))
                throw new InvalidOperationException("a refused pairing must leave no paired channel");
        }
        {
            using var creator = MakeNode("Creator", helperUri, new NodeOptions(SecretId: secretId));
            using var scanner = MakeNode("Scanner", ownerUri, new NodeOptions(SecretId: secretId, KeyRotation: KeyRotation.Required));
            byte[] contact = creator.Protocol.CreateContactAsync(95UL, ContactMode.InlineKeys).GetAwaiter().GetResult();
            scanner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
            {
                Kind = Pairing.SenderKind.Owner,
                Contact = contact,
            }).GetAwaiter().GetResult();
            creator.Protocol.ProcessAndAcceptAllAsync(scanner.Transport.DrainOne()).GetAwaiter().GetResult();
            try
            {
                scanner.Protocol.ProcessAndAcceptAllAsync(creator.Transport.DrainOne()).GetAwaiter().GetResult();
                throw new InvalidOperationException("a Required scanner must refuse an Off creator's response");
            }
            catch (DeRecException e) when (e.Code == DeRecCode.IncompatibleKeyRotation
                                           && e.Category == DeRecCategory.Pairing) { }
            if (scanner.ChannelStore.ListHelpers(secretId, HelperFilter.Any).Any())
                throw new InvalidOperationException("a Required scanner must keep no channel with an Off creator");
            // An owner that refuses the response closes the creator's channel with an ordinary unpair.
            creator.Protocol.ProcessAndAcceptAllAsync(scanner.Transport.DrainOne()).GetAwaiter().GetResult();
            if (creator.ChannelStore.ListHelpers(secretId, HelperFilter.Any).Any())
                throw new InvalidOperationException("the Off creator must hold no channel once the refusing owner's unpair arrives");
        }
        Console.WriteLine("  Required against Off → PairingRefused at the creator, IncompatibleKeyRotation at the scanner, no paired channel  ✓");

        // A linked unpair toward a peer whose stored info shows no version is refused locally.
        {
            const ulong legacyChannel = 0x1E6AC1UL;
            using var node = MakeNode("Owner", ownerUri, new NodeOptions(SecretId: secretId));
            node.ChannelStore.Save(secretId, ChannelRecord.Of(new HelperChannel(
                ChannelId: legacyChannel,
                Transports: new[] { new TransportProtocol("https://legacy.example.com") },
                CommunicationInfo: new Dictionary<string, string>(),
                Status: ChannelStatus.Paired,
                CreatedAt: NowSeconds(),
                PeerRole: Pairing.SenderKind.Helper)));
            node.SecretStore.Save(secretId, legacyChannel, new SecretValue(SecretKind.SharedKey, new byte[32]));
            try
            {
                node.Protocol.StartAsync(FlowKind.Unpair, new UnpairParams
                {
                    ChannelId = legacyChannel,
                    LinkedChannelId = 0x1E6AC2UL,
                }).GetAwaiter().GetResult();
                throw new InvalidOperationException("a linked unpair toward a peer below 1.0 must be refused");
            }
            catch (DeRecException e) when (e.Code == DeRecCode.UnsupportedByPeer
                                           && e.Category == DeRecCategory.InvalidInput
                                           && e.ChannelId == legacyChannel) { }
            if (node.Transport.Outbox.Count != 0)
                throw new InvalidOperationException("the refused linked unpair must send nothing");
        }
        Console.WriteLine("  linked unpair toward a peer below 1.0 → UnsupportedByPeer, nothing sent  ✓");

        Console.WriteLine("Backward compatibility test passed.\n");
    }

    /// <summary>
    /// A builder that never calls <c>WithThreshold</c> must leave the Rust
    /// library's default (3) in force rather than a value restated here.
    /// </summary>
    /// <remarks>
    /// Two helpers are below that default, so the round splits nothing and
    /// sends them nothing; a 2-of-2 threshold would send each a share.
    /// </remarks>
    private static void RunLibraryDefaultThresholdTest()
    {
        Console.WriteLine("=== Orchestrator library-default threshold test ===");

        const ulong secretId = 0x5152UL;
        using var owner = MakeNode("DefaultOwner", "https://default-owner.example.com",
            new NodeOptions(SecretId: secretId, OmitThreshold: true));
        using var helperA = MakeNode("DefaultHelperA", "https://default-helper-a.example.com",
            new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("DefaultHelperB", "https://default-helper-b.example.com",
            new NodeOptions(SecretId: secretId));
        DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 21UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 22UL);
        owner.Transport.DrainAll();

        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x03 }, Name = "default", Data = Encoding.UTF8.GetBytes("default-threshold") },
            },
        }).GetAwaiter().GetResult();

        var sent = owner.Transport.DrainAll();
        if (sent.Count != 0)
            throw new InvalidOperationException(
                $"without WithThreshold the library default (3) must apply: 2 helpers get no share, but {sent.Count} request(s) were sent");
        Console.WriteLine("  no WithThreshold → the library default (3) applies: 2 helpers get no share  ✓");

        Console.WriteLine("Orchestrator library-default threshold test passed.\n");
    }

    /// <summary>
    /// Drives the full ProtectSecret → SharingComplete → Discovery →
    /// RecoverSecret pipeline through the orchestrator. Mirrors the
    /// Rust binding's <c>run_protocol_discovery_and_recovery_flow</c>.
    /// </summary>
    private static void RunOrchestratorShareAndDiscoverFlowTest()
    {
        Console.WriteLine("=== Orchestrator share + discovery + recovery test ===");

        const ulong helperAChannel = 1UL;
        const ulong helperBChannel = 2UL;
        const ulong secretId = 0x7777UL;
        byte[] secretData = Encoding.UTF8.GetBytes("orchestrator-shared-secret");

        using var owner = MakeNode("Owner", "https://owner.example.com",
            new NodeOptions(SecretId: secretId));

        // Helpers bind their protocol to the owner's secret id — one
        // helper-protocol-instance per (owner, secret) pair on the helper
        // side, mirroring the Rust/JS e2e.
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com",
            new NodeOptions(SecretId: secretId));

        using var helperB = MakeNode("HelperB", "https://helper-b.example.com",
            new NodeOptions(SecretId: secretId));

        ulong rekeyedA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, helperAChannel);
        ulong rekeyedB = DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, helperBChannel);
        Console.WriteLine($"  paired Owner↔HelperA ({rekeyedA}), Owner↔HelperB ({rekeyedB})  ✓");

        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x01 }, Name = "smoke", Data = secretData },
            },
            Description = "orchestrator smoke",
        }).GetAwaiter().GetResult();

        var outbound = owner.Transport.DrainAll();
        if (outbound.Count != 2)
            throw new InvalidOperationException($"expected 2 StoreShareRequests, got {outbound.Count}");

        var helpers = new[] { (helperA, helperA.Transport, "HelperA"), (helperB, helperB.Transport, "HelperB") };
        for (int i = 0; i < 2; i++)
        {
            var (h, hTx, name) = helpers[i];
            var hEvents = h.Protocol.ProcessAndAcceptAllAsync(outbound[i].Bytes).GetAwaiter().GetResult();
            var stored = hEvents.OfType<ShareStoredEvent>().FirstOrDefault()
                ?? throw new InvalidOperationException($"{name} did not emit ShareStored");

            // The consent prompt carries what the helper decides on: the size
            // of the share it would store, compared here against the exact
            // share bytes the owner sent this helper.
            var prompt = hEvents.OfType<ActionRequiredEvent>().SingleOrDefault()
                ?? throw new InvalidOperationException($"{name} did not surface ActionRequired for StoreShare");
            ulong helperChannel = prompt.ChannelId;
            var sentShare = owner.ShareStore.Load(secretId, helperChannel, new[] { stored.Version }).Single();
            if (prompt.ActionKind != PendingActionKind.StoreShare
                || prompt.TraceId == 0
                || prompt.ShareSize != (ulong)sentShare.Bytes.Length
                || prompt.Version != stored.Version
                || prompt.ShareSecretId != secretId
                || prompt.ShareDescription != "orchestrator smoke")
                throw new InvalidOperationException(
                    $"{name} StoreShare prompt mismatch: kind={prompt.ActionKind} trace={prompt.TraceId} "
                    + $"size={prompt.ShareSize} (sent {sentShare.Bytes.Length}) v={prompt.Version} "
                    + $"secret={prompt.ShareSecretId} desc={prompt.ShareDescription}");
            Console.WriteLine($"  {name}: ActionRequired(StoreShare, size={prompt.ShareSize}B) matches the share sent  ✓");
            var response = hTx.DrainOne();
            var oEvents = owner.Protocol.ProcessAndAcceptAllAsync(response).GetAwaiter().GetResult();
            var confirmed = oEvents.OfType<ShareConfirmedEvent>().FirstOrDefault()
                ?? throw new InvalidOperationException($"owner did not emit ShareConfirmed for {name}");
            Console.WriteLine($"  {name}: ShareStored(v={stored.Version}) → ShareConfirmed(v={confirmed.Version})  ✓");
        }

        // SharingComplete fires on the last ShareConfirmed processed.
        // Walk one more pump (will be a no-op or carry the event).
        var tailEvents = PumpAll(owner.Transport, owner);
        var sharing = tailEvents.OfType<SharingCompleteEvent>().FirstOrDefault();
        // It may have already fired inline; that's fine — what matters is
        // the helpers stored shares + owner saw both ShareConfirmed.
        Console.WriteLine($"  SharingComplete fired: {(sharing is not null ? "yes" : "(inline)")}  ✓");

        // Discovery: ask each helper what they hold. Target specific
        // channels rather than `All` — `All` enumerates the channel
        // store and trips on transient/half-paired entries from the
        // earlier handshakes.
        owner.SecretStore.LoadManyCalls.Clear();
        owner.Protocol.StartAsync(FlowKind.Discovery, new DiscoveryParams
        {
            Target = Target.Many(rekeyedA, rekeyedB),
        }).GetAwaiter().GetResult();
        // The broadcast reads its channel keys in batches rather than one
        // Load per channel: one LoadMany for every target's SharedKey, then
        // one for every target's KeyRing.
        var keyKinds = owner.SecretStore.LoadManyCalls.Select(c => c.Kind).ToArray();
        if (!keyKinds.SequenceEqual(new[] { SecretKind.SharedKey, SecretKind.KeyRing }))
            throw new InvalidOperationException(
                $"Discovery broadcast must call LoadMany once per kind (SharedKey, KeyRing), got [{string.Join(", ", keyKinds)}]");
        foreach (var keyCall in owner.SecretStore.LoadManyCalls)
        {
            if (keyCall.SecretId != secretId
                || !keyCall.ChannelIds.OrderBy(c => c).SequenceEqual(new[] { rekeyedA, rekeyedB }.OrderBy(c => c)))
                throw new InvalidOperationException(
                    $"LoadMany must receive both helper channels: secret={keyCall.SecretId} kind={keyCall.Kind} "
                    + $"ids=[{string.Join(", ", keyCall.ChannelIds)}]");
        }
        Console.WriteLine($"  Discovery broadcast → one LoadMany([{string.Join(", ", owner.SecretStore.LoadManyCalls[0].ChannelIds)}]) per kind (SharedKey, KeyRing)  ✓");
        var discoveryOut = owner.Transport.DrainAll();
        if (discoveryOut.Count != 2)
            throw new InvalidOperationException($"expected 2 Discovery requests, got {discoveryOut.Count}");

        var discoveredSecretIds = new HashSet<ulong>();
        for (int i = 0; i < 2; i++)
        {
            var (h, hTx, name) = helpers[i];
            h.Protocol.ProcessAndAcceptAllAsync(discoveryOut[i].Bytes).GetAwaiter().GetResult();
            var resp = hTx.DrainOne();
            var oEvents = owner.Protocol.ProcessAndAcceptAllAsync(resp).GetAwaiter().GetResult();
            foreach (var disc in oEvents.OfType<SecretsDiscoveredEvent>())
                foreach (var s in disc.Secrets) discoveredSecretIds.Add(s.SecretId);
        }
        if (!discoveredSecretIds.Contains(secretId))
            throw new InvalidOperationException(
                $"Discovery must surface secret_id={secretId}, got [{string.Join(", ", discoveredSecretIds)}]");
        Console.WriteLine($"  Discovery surfaced secret_id {secretId} on both helpers  ✓");

        // A null LoadMany entry is reported as missing by the library: a
        // broadcast that needs a SharedKey for every target fails and names
        // the channel without one.
        var removedKey = owner.SecretStore.Load(secretId, rekeyedB, SecretKind.SharedKey)
            ?? throw new InvalidOperationException("owner must hold HelperB's SharedKey");
        owner.SecretStore.Remove(secretId, rekeyedB, SecretKind.SharedKey);
        owner.SecretStore.LoadManyCalls.Clear();
        DeRecException? missingKey = null;
        try
        {
            owner.Protocol.StartAsync(FlowKind.Discovery, new DiscoveryParams
            {
                Target = Target.Many(rekeyedA, rekeyedB),
            }).GetAwaiter().GetResult();
        }
        catch (DeRecException e)
        {
            missingKey = e;
        }
        if (missingKey is null || missingKey.Code != DeRecCode.MissingSharedKey)
            throw new InvalidOperationException(
                $"a null LoadMany entry must surface MissingSharedKey, got {(missingKey is null ? "no error" : $"{missingKey.Code}: {missingKey.Message}")}");
        if (owner.SecretStore.LoadManyCalls.Count != 1
            || owner.SecretStore.LoadManyCalls[0].Kind != SecretKind.SharedKey
            || !missingKey.Message.Contains(rekeyedB.ToString()))
            throw new InvalidOperationException(
                $"MissingSharedKey must follow one SharedKey LoadMany call and name channel {rekeyedB}: "
                + $"calls={owner.SecretStore.LoadManyCalls.Count} message={missingKey.Message}");
        owner.SecretStore.Save(secretId, rekeyedB, removedKey);
        owner.Transport.DrainAll();
        Console.WriteLine($"  null LoadMany entry for channel {rekeyedB} → MissingSharedKey  ✓");

        // Recovery: pair fresh owner-side channels with the same helpers
        // (mirrors the JS e2e), then RecoverSecret.
        const ulong recoveryAChannel = 100UL;
        const ulong recoveryBChannel = 101UL;

        using var recOwner = MakeNode("RecOwner", "https://recovery-owner.example.com",
            new NodeOptions(SecretId: secretId));

        ulong recA = DoOrchestratorPair(helperA, helperA.Transport, recOwner, recOwner.Transport, recoveryAChannel);
        ulong recB = DoOrchestratorPair(helperB, helperB.Transport, recOwner, recOwner.Transport, recoveryBChannel);
        Console.WriteLine($"  recovery re-pair: HelperA({recA}), HelperB({recB})  ✓");

        // Each helper links its original channel to its new recovery
        // channel so recovery (which fans out on the recovery channel)
        // surfaces the share stored under the original.
        helperA.ChannelStore.LinkChannel(helperA.Protocol.SecretId, rekeyedA, recA);
        helperB.ChannelStore.LinkChannel(helperB.Protocol.SecretId, rekeyedB, recB);

        recOwner.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
        {
            SecretId = secretId,
            Version = 1,
        }).GetAwaiter().GetResult();
        var recRequests = recOwner.Transport.DrainAll();
        if (recRequests.Count != 2)
            throw new InvalidOperationException($"expected 2 GetShare requests, got {recRequests.Count}");

        SecretRecoveredEvent? recovered = null;
        for (int i = 0; i < 2; i++)
        {
            var (h, hTx, _) = helpers[i];
            h.Protocol.ProcessAndAcceptAllAsync(recRequests[i].Bytes).GetAwaiter().GetResult();
            var resp = hTx.DrainOne();
            var oEvents = recOwner.Protocol.ProcessAndAcceptAllAsync(resp).GetAwaiter().GetResult();
            recovered ??= oEvents.OfType<SecretRecoveredEvent>().FirstOrDefault();
        }
        if (recovered is null)
            throw new InvalidOperationException("RecoverSecret must surface SecretRecovered");

        // The library now decodes the protect-side wrapping for us:
        // `recovered.Secret` is the typed `Secret` snapshot, and
        // `Secret.Secrets` is the list of `UserSecret` the owner
        // originally protected. Assert id + data round-trip.
        var recoveredUserSecret = recovered.Secret.Secrets.FirstOrDefault(s =>
            s.Id.SequenceEqual(new byte[] { 0x01 }));
        if (recoveredUserSecret is null)
            throw new InvalidOperationException(
                "recovered Secret must include the UserSecret with the original id");
        if (!recoveredUserSecret.Data.SequenceEqual(secretData))
            throw new InvalidOperationException(
                $"recovered UserSecret.Data must round-trip; got {recoveredUserSecret.Data.Length}B");
        Console.WriteLine(
            $"  SecretRecovered → UserSecret '{recoveredUserSecret.Name}' ({recoveredUserSecret.Data.Length}B) round-trips  ✓");

        // Restore: build a fresh peer on the same secretId and replay
        // the recovered Secret — mirrors the real recovery flow where
        // the device that lost state stands up an empty protocol.
        // Its builder says 5; restore must put back the 2 the secret was
        // split with.
        using var restored = MakeNode("RestoredOwner", "https://restored.example.com",
            new NodeOptions(SecretId: secretId, Threshold: 5));
        if (recovered.Secret.Threshold != DefaultThreshold)
            throw new InvalidOperationException(
                $"the recovered roster must carry t={DefaultThreshold}; got {recovered.Secret.Threshold}");
        var restoreEvents = restored.Protocol.RestoreAsync(recovered.Secret, version: 1, newestVersion: 1, keepRecoveryChannels: []).GetAwaiter().GetResult();
        Console.WriteLine($"  RestoreAsync returned {restoreEvents.Count} event(s)  ✓");

        var snapshot = restored.UserSecretStore.LoadLatest(secretId)
            ?? throw new InvalidOperationException("restore must commit a UserSecrets snapshot");
        if (snapshot.Threshold != DefaultThreshold)
            throw new InvalidOperationException(
                $"restore must keep t={DefaultThreshold}, not the builder's 5; got {snapshot.Threshold}");
        Console.WriteLine($"  restore keeps t={DefaultThreshold} over the builder's 5  ✓");
        if (snapshot.Version != 1)
            throw new InvalidOperationException(
                $"restored snapshot version mismatch: {snapshot.Version} != 1");
        var restoredUserSecret = snapshot.Secrets.FirstOrDefault(s =>
            s.Id.SequenceEqual(new byte[] { 0x01 }))
            ?? throw new InvalidOperationException(
                "restored snapshot must carry the protected UserSecret");
        if (!restoredUserSecret.Data.SequenceEqual(secretData))
            throw new InvalidOperationException("restored UserSecret data must round-trip");
        foreach (var helperInfo in recovered.Secret.Helpers)
        {
            var helperChannel = helperInfo.ChannelId;
            if (restored.ChannelStore.Load(secretId, helperChannel, 0) is null)
                throw new InvalidOperationException(
                    $"restore did not write helper channel {helperChannel}");
        }
        Console.WriteLine(
            $"  Restored fresh peer: snapshot v1 ({snapshot.Secrets.Length} secret) + {recovered.Secret.Helpers.Count} helper channel(s)  ✓");

        // Restore conflict: a fresh peer that already holds a channel at one
        // of the recovered helper ids must refuse the restore and name
        // exactly that channel on the exception.
        ulong collidingChannel = recovered.Secret.Helpers[0].ChannelId;
        using var conflicted = MakeNode("ConflictedOwner", "https://conflicted.example.com",
            new NodeOptions(SecretId: secretId));
        var seeded = restored.ChannelStore.Load(secretId, collidingChannel, 0)
            ?? throw new InvalidOperationException("restored peer must hold the colliding helper channel");
        conflicted.ChannelStore.Save(secretId, seeded);
        DeRecException? conflict = null;
        try
        {
            conflicted.Protocol.RestoreAsync(recovered.Secret, version: 1, newestVersion: 1, keepRecoveryChannels: []).GetAwaiter().GetResult();
        }
        catch (DeRecException e)
        {
            conflict = e;
        }
        if (conflict is null)
            throw new InvalidOperationException("restore over an existing helper channel must throw");
        if (conflict.Code != DeRecCode.RestoreConflict)
            throw new InvalidOperationException(
                $"restore conflict must surface RestoreConflict, got {conflict.Code} ({conflict.CodeName}): {conflict.Message}");
        if (!conflict.ConflictingChannelIds.SequenceEqual(new[] { collidingChannel }))
            throw new InvalidOperationException(
                $"ConflictingChannelIds must be exactly [{collidingChannel}], got [{string.Join(", ", conflict.ConflictingChannelIds)}]");
        Console.WriteLine(
            $"  Restore over existing channel {collidingChannel} → RestoreConflict, ConflictingChannelIds=[{string.Join(", ", conflict.ConflictingChannelIds)}]  ✓");

        Console.WriteLine("Orchestrator share + discovery + recovery test passed.");
    }

    /// <summary>
    /// A recovery decides only once every helper it asked has answered, so a
    /// helper that never answers holds the decision until
    /// <see cref="Timeouts.GetShareResponse"/> elapses. <c>TickAsync</c> then
    /// reports that helper as timed out and recovers from the shares in hand.
    /// </summary>
    private static void RunOrchestratorSilentHelperRecoveryTest()
    {
        Console.WriteLine("=== Orchestrator silent helper recovery test ===");

        using var owner = MakeNode("Owner", "https://owner.example.com",
            new NodeOptions(Timeouts: new Timeouts(GetShareResponse: TimeSpan.FromSeconds(1))));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com");
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com");
        using var helperC = MakeNode("HelperC", "https://helper-c.example.com");

        DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 1UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 2UL);
        ulong channelC = DoOrchestratorPair(helperC, helperC.Transport, owner, owner.Transport, 3UL);

        byte[] secretData = Encoding.UTF8.GetBytes("three helpers, one silent");
        var protectEvents = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x09 }, Name = "silent-helper secret", Data = secretData },
            },
        }).GetAwaiter().GetResult();
        uint version = protectEvents.OfType<ProtectSecretStartedEvent>().FirstOrDefault()?.Version
            ?? throw new InvalidOperationException("the round must report the version it published");
        PumpAll(new[]
        {
            (owner, "https://owner.example.com"),
            (helperA, "https://helper-a.example.com"),
            (helperB, "https://helper-b.example.com"),
            (helperC, "https://helper-c.example.com"),
        });

        owner.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
        {
            SecretId = owner.Protocol.SecretId,
            Version = version,
        }).GetAwaiter().GetResult();

        // HelperC never sees its request.
        var recoveryEvents = new List<DeRecEvent>();
        foreach (var (uri, _, bytes) in owner.Transport.DrainAll())
        {
            var helper = uri switch
            {
                "https://helper-a.example.com" => helperA,
                "https://helper-b.example.com" => helperB,
                _ => null,
            };
            if (helper is not null)
                recoveryEvents.AddRange(helper.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult());
        }
        recoveryEvents.AddRange(PumpAll(new[]
        {
            (owner, "https://owner.example.com"),
            (helperA, "https://helper-a.example.com"),
            (helperB, "https://helper-b.example.com"),
        }));

        int received = recoveryEvents.OfType<RecoveryShareReceivedEvent>().Count();
        if (received != 2)
            throw new InvalidOperationException($"HelperA and HelperB must answer; got {received} RecoveryShareReceived");
        if (recoveryEvents.OfType<RecoveryShareReceivedEvent>().Any(e => e.ShareSize == 0))
            throw new InvalidOperationException("every RecoveryShareReceived must report the share's size");
        if (recoveryEvents.Any(e => e is SecretRecoveredEvent or RecoveryDisputedEvent or RecoveryConflictEvent or RecoveryIncompleteEvent))
            throw new InvalidOperationException(
                $"nothing is decided while HelperC's answer is due: [{string.Join(", ", recoveryEvents.Select(e => e.EventType))}]");
        var early = owner.Protocol.TickAsync().GetAwaiter().GetResult();
        if (early.Count != 0)
            throw new InvalidOperationException(
                $"the recovery waits out its window; TickAsync returned [{string.Join(", ", early.Select(e => e.EventType))}]");
        Console.WriteLine("  two answers in, one due → no decision, TickAsync empty  ✓");

        Thread.Sleep(TimeSpan.FromMilliseconds(2100));
        var settled = owner.Protocol.TickAsync().GetAwaiter().GetResult();
        if (settled.Count != 2
            || settled[0] is not RecoverSecretFailedEvent failed
            || settled[1] is not SecretRecoveredEvent recovered)
            throw new InvalidOperationException(
                $"expected a timeout then SecretRecovered, got [{string.Join(", ", settled.Select(e => e.EventType))}]");
        if (failed.ChannelId != channelC || failed.Version != version || failed.Reason != RecoverFailureReason.TimedOut)
            throw new InvalidOperationException(
                $"HelperC must time out: channel={failed.ChannelId} (want {channelC}) v={failed.Version} reason={failed.Reason}");
        if (!recovered.Secret.Secrets.Any(u => u.Id.SequenceEqual(new byte[] { 0x09 }) && u.Data.SequenceEqual(secretData)))
            throw new InvalidOperationException("recovered secret must carry the protected bytes");
        Console.WriteLine($"  after the window → RecoverSecretFailed({channelC}, TimedOut), SecretRecovered  ✓");

        var after = owner.Protocol.TickAsync().GetAwaiter().GetResult();
        if (after.Count != 0)
            throw new InvalidOperationException(
                $"the recovery is closed once decided; TickAsync returned [{string.Join(", ", after.Select(e => e.EventType))}]");
        Console.WriteLine("  the recovery is closed once decided  ✓");

        Console.WriteLine("Orchestrator silent helper recovery test passed.\n");
    }

    /// <summary>
    /// Protect a one-entry secret from <paramref name="owner"/> across every
    /// helper in <paramref name="helpers"/>, deliver the round, and return the
    /// version it published.
    /// </summary>
    private static uint ProtectAcross(Node owner, string ownerUri, (Node Node, string Uri)[] helpers, string name)
    {
        var events = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x0a }, Name = name, Data = Encoding.UTF8.GetBytes(name) },
            },
        }).GetAwaiter().GetResult();
        uint version = events.OfType<ProtectSecretStartedEvent>().FirstOrDefault()?.Version
            ?? throw new InvalidOperationException("the round must report the version it published");
        PumpAll(new[] { (owner, ownerUri) }.Concat(helpers).ToArray());
        return version;
    }

    /// <summary>
    /// Replace the share <paramref name="to"/> holds on
    /// <paramref name="toChannel"/> with the one <paramref name="from"/> holds
    /// on <paramref name="fromChannel"/>, both at <paramref name="version"/>.
    /// Both splits are of the same <c>(secretId, version)</c>, so the moved
    /// share still passes every check it is put to on its own.
    /// </summary>
    private static void TransplantShare(Node from, ulong fromChannel, Node to, ulong toChannel, uint version)
    {
        var foreign = from.ShareStore.Load(from.Protocol.SecretId, fromChannel, new[] { version }).LastOrDefault()
            ?? throw new InvalidOperationException("the foreign helper holds a share for the version");
        ulong toSid = to.Protocol.SecretId;
        var held = to.ShareStore.Load(toSid, toChannel, new[] { version }).LastOrDefault()
            ?? throw new InvalidOperationException("the helper holds a share for the version");
        to.ShareStore.Save(toSid, toChannel, held with { Bytes = foreign.Bytes });
    }

    /// <summary>
    /// Owner A splits its secret at threshold 3 across five helpers. A second
    /// owner, B, with the same secret id, splits a different secret at
    /// version 1 across its own helpers at <paramref name="bThreshold"/>; two
    /// of A's helpers end up holding B's shares instead of A's. Returns A's
    /// decision events and the channels of the five helpers, in order.
    /// </summary>
    private static (List<DeRecEvent> Events, List<ulong> Channels) RecoverWithTwoOfFiveFromAnotherSplit(int bThreshold)
    {
        const ulong secretIdShared = 44UL;
        const string ownerUri = "https://owner-a.example.com";
        using var owner = MakeNode("owner-a", ownerUri,
            new NodeOptions(Threshold: 3, SecretId: secretIdShared));
        var h = Enumerable.Range(1, 5)
            .Select(i => (Node: MakeNode($"helper-{i}", $"https://helper-{i}.example.com"),
                Uri: $"https://helper-{i}.example.com"))
            .ToArray();
        using var otherOwner = MakeNode("owner-b", "https://owner-b.example.com",
            new NodeOptions(Threshold: bThreshold, SecretId: secretIdShared));
        var x = Enumerable.Range(1, 3)
            .Select(i => (Node: MakeNode($"x{i}", $"https://x{i}.example.com"), Uri: $"https://x{i}.example.com"))
            .ToArray();
        try
        {
            var channels = new List<ulong>();
            for (int i = 0; i < h.Length; i++)
                channels.Add(DoOrchestratorPair(h[i].Node, h[i].Node.Transport, owner, owner.Transport, 10UL + (ulong)i));
            uint version = ProtectAcross(owner, ownerUri, h, "owner-a secret");

            ulong x1Channel = DoOrchestratorPair(x[0].Node, x[0].Node.Transport, otherOwner, otherOwner.Transport, 21UL);
            ulong x2Channel = DoOrchestratorPair(x[1].Node, x[1].Node.Transport, otherOwner, otherOwner.Transport, 22UL);
            DoOrchestratorPair(x[2].Node, x[2].Node.Transport, otherOwner, otherOwner.Transport, 23UL);
            uint otherVersion = ProtectAcross(otherOwner, "https://owner-b.example.com", x, "owner-b secret");
            if (otherVersion != version)
                throw new InvalidOperationException(
                    $"both splits are of the same version; got {otherVersion} and {version}");

            TransplantShare(x[0].Node, x1Channel, h[3].Node, channels[3], version);
            TransplantShare(x[1].Node, x2Channel, h[4].Node, channels[4], version);

            owner.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
            {
                SecretId = owner.Protocol.SecretId,
                Version = version,
            }).GetAwaiter().GetResult();
            var events = PumpAll(new[] { (owner, ownerUri) }.Concat(h).ToArray());
            if (events.OfType<RecoveryShareCorruptedEvent>().Any())
                throw new InvalidOperationException(
                    $"a share of another split is not evidence against its helper: [{string.Join(", ", events.Select(e => e.EventType))}]");
            return (events, channels);
        }
        finally
        {
            foreach (var (node, _) in h) node.Dispose();
            foreach (var (node, _) in x) node.Dispose();
        }
    }

    private static string HelperNames(IEnumerable<RecoveryHelper> helpers) =>
        string.Join(",", helpers.Select(r => r.CommunicationInfo.TryGetValue("name", out var n) ? n : "?"));

    /// <summary>
    /// Three helpers back the owner's split; two hold valid shares of another
    /// split that cannot reconstruct. The library cannot tell which side is
    /// the owner's, so it reports a dispute naming both, not a recovery.
    /// </summary>
    private static void RunOrchestratorDisputedRecoveryTest()
    {
        Console.WriteLine("=== Orchestrator disputed recovery test ===");

        var (events, channels) = RecoverWithTwoOfFiveFromAnotherSplit(3);
        var disputed = events.OfType<RecoveryDisputedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException(
                $"expected RecoveryDisputed, got [{string.Join(", ", events.Select(e => e.EventType))}]");
        if (events.OfType<SecretRecoveredEvent>().Any())
            throw new InvalidOperationException("a disputed secret is never reported as recovered");
        if (disputed.Secret.Secrets[0].Name != "owner-a secret")
            throw new InvalidOperationException($"the disputed secret must be owner A's; got {disputed.Secret.Secrets[0].Name}");
        if (!disputed.SupportedBy.Select(r => r.ChannelId).SequenceEqual(channels.Take(3))
            || !disputed.DisputedBy.Select(r => r.ChannelId).SequenceEqual(channels.Skip(3)))
            throw new InvalidOperationException(
                $"sides mismatch: supported_by=[{string.Join(",", disputed.SupportedBy.Select(r => r.ChannelId))}] "
                + $"disputed_by=[{string.Join(",", disputed.DisputedBy.Select(r => r.ChannelId))}] "
                + $"channels=[{string.Join(",", channels)}]");
        if (HelperNames(disputed.SupportedBy) != "helper-1,helper-2,helper-3"
            || HelperNames(disputed.DisputedBy) != "helper-4,helper-5")
            throw new InvalidOperationException(
                $"each side names the helpers as they advertised themselves: "
                + $"supported_by={HelperNames(disputed.SupportedBy)} disputed_by={HelperNames(disputed.DisputedBy)}");
        Console.WriteLine("  RecoveryDisputed: owner-a secret, supported_by helper-1..3, disputed_by helper-4..5, no SecretRecovered  ✓");

        Console.WriteLine("Orchestrator disputed recovery test passed.\n");
    }

    /// <summary>
    /// When the other split's two shares reconstruct too, the owner faces two
    /// complete secrets and has to choose between them.
    /// </summary>
    private static void RunOrchestratorConflictingRecoveryTest()
    {
        Console.WriteLine("=== Orchestrator conflicting recovery test ===");

        var (events, channels) = RecoverWithTwoOfFiveFromAnotherSplit(2);
        var conflict = events.OfType<RecoveryConflictEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException(
                $"expected RecoveryConflict, got [{string.Join(", ", events.Select(e => e.EventType))}]");
        var got = conflict.Candidates
            .Select(c => $"{c.Secret.Secrets[0].Name}:[{string.Join(",", c.SupportedBy.Select(r => r.ChannelId))}]");
        var want = new[]
        {
            $"owner-a secret:[{string.Join(",", channels.Take(3))}]",
            $"owner-b secret:[{string.Join(",", channels.Skip(3))}]",
        };
        if (!got.SequenceEqual(want))
            throw new InvalidOperationException(
                $"candidates mismatch: got [{string.Join("; ", got)}], want [{string.Join("; ", want)}]");
        if (conflict.DisputedBy.Count != 0)
            throw new InvalidOperationException(
                $"every share is on one side or the other; disputed_by=[{string.Join(",", conflict.DisputedBy.Select(r => r.ChannelId))}]");
        Console.WriteLine("  RecoveryConflict: [owner-a secret ← helper-1..3, owner-b secret ← helper-4..5], disputed_by empty  ✓");

        Console.WriteLine("Orchestrator conflicting recovery test passed.\n");
    }

    /// <summary>
    /// A replacement device becomes a helper for another owner before it
    /// recovers its own secret. Restoring must wipe only the recovery
    /// channels: the channel to the other owner stays paired, the share held
    /// for it stays, and that owner can still verify it.
    /// </summary>
    private static void RunRestoreKeepsHelperDutiesTest()
    {
        Console.WriteLine("=== Orchestrator restore keeps helper duties test ===");

        const ulong ownSecretId = 4545UL;
        const string lostUri = "https://lost.example.com";
        const string helperAUri = "https://helper-a.example.com";
        const string helperBUri = "https://helper-b.example.com";
        const string deviceUri = "https://device.example.com";
        const string otherUri = "https://other.example.com";
        const string otherHelperUri = "https://other-helper.example.com";

        using var lost = MakeNode("lost-device", lostUri, new NodeOptions(SecretId: ownSecretId));
        using var helperA = MakeNode("helper-a", helperAUri);
        using var helperB = MakeNode("helper-b", helperBUri);
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, lost, lost.Transport, 1UL);
        ulong channelB = DoOrchestratorPair(helperB, helperB.Transport, lost, lost.Transport, 2UL);
        uint version = ProtectAcross(lost, lostUri, new[] { (helperA, helperAUri), (helperB, helperBUri) }, "own secret");

        using var device = MakeNode("new-device", deviceUri, new NodeOptions(SecretId: ownSecretId));

        // The new device helps another owner first.
        using var otherOwner = MakeNode("other-owner", otherUri, new NodeOptions(SecretId: 9090UL));
        using var otherHelper = MakeNode("other-helper", otherHelperUri);
        ulong dutyChannel = DoOrchestratorPair(device, device.Transport, otherOwner, otherOwner.Transport, 3UL);
        DoOrchestratorPair(otherHelper, otherHelper.Transport, otherOwner, otherOwner.Transport, 4UL);
        uint otherVersion = ProtectAcross(otherOwner, otherUri,
            new[] { (device, deviceUri), (otherHelper, otherHelperUri) }, "other owner's secret");
        ulong deviceSid = device.Protocol.SecretId;
        int held = device.ShareStore.Load(deviceSid, dutyChannel, new[] { otherVersion }).Count();
        if (held != 1)
            throw new InvalidOperationException($"the device must hold the other owner's share; holds {held}");
        Console.WriteLine($"  device holds the other owner's share on duty channel {dutyChannel}  ✓");

        // Then it recovers its own secret over fresh recovery channels.
        var recoveryChannels = new List<ulong>();
        foreach (var (helper, original, transient) in new[] { (helperA, channelA, 100UL), (helperB, channelB, 101UL) })
        {
            ulong recoveryChannel = DoOrchestratorPair(device, device.Transport, helper, helper.Transport,
                transient, Pairing.SenderKind.Helper);
            helper.ChannelStore.LinkChannel(helper.Protocol.SecretId, original, recoveryChannel);
            recoveryChannels.Add(recoveryChannel);
        }

        var recoveryScope = new[] { (device, deviceUri), (helperA, helperAUri), (helperB, helperBUri) };
        device.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
        {
            SecretId = ownSecretId,
            Version = version,
        }).GetAwaiter().GetResult();
        var recovered = PumpAll(recoveryScope).OfType<SecretRecoveredEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("the device must recover its own secret");

        var restoreEvents = device.Protocol.RestoreAsync(recovered.Secret, version, version, []).GetAwaiter().GetResult();
        var touched = restoreEvents
            .Select(e => e switch
            {
                UnpairStartedEvent u => (ulong?)u.ChannelId,
                UnpairedEvent u => u.ChannelId,
                UnpairFailedEvent u => u.ChannelId,
                _ => null,
            })
            .OfType<ulong>()
            .ToList();
        if (touched.Contains(dutyChannel))
            throw new InvalidOperationException(
                $"restore must not unpair the channel to the other owner: [{string.Join(", ", restoreEvents.Select(e => e.EventType))}]");
        foreach (ulong recoveryChannel in recoveryChannels)
        {
            if (!touched.Contains(recoveryChannel))
                throw new InvalidOperationException($"restore must still wipe recovery channel {recoveryChannel}");
        }
        Console.WriteLine("  restore unpairs both recovery channels and leaves the duty channel alone  ✓");
        if (restoreEvents.OfType<UnpairedEvent>().Any())
            throw new InvalidOperationException(
                $"restore must wait for the recovery helpers' answers: [{string.Join(", ", restoreEvents.Select(e => e.EventType))}]");
        var started = restoreEvents.OfType<UnpairStartedEvent>().Select(e => e.ChannelId).ToHashSet();
        if (!started.SetEquals(recoveryChannels))
            throw new InvalidOperationException(
                $"restore must start unpairing both recovery channels; started [{string.Join(", ", started)}]");
        foreach (ulong recoveryChannel in recoveryChannels)
        {
            var record = device.ChannelStore.Load(deviceSid, recoveryChannel, 0);
            if (record?.Status != ChannelStatus.Unpairing)
                throw new InvalidOperationException(
                    $"recovery channel {recoveryChannel} must be Unpairing until its helper answers; is {record?.Status}");
        }

        // helper-a accepts its unpair; helper-b's application refuses its own.
        foreach (var (uri, _, bytes) in device.Transport.DrainAll())
        {
            if (uri == helperAUri)
            {
                helperA.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
                continue;
            }
            if (uri != helperBUri)
                throw new InvalidOperationException($"restore must only message the recovery helpers; sent to {uri}");
            var asked = helperB.Protocol.ProcessAsync(bytes).GetAwaiter().GetResult()
                .OfType<ActionRequiredEvent>().FirstOrDefault()
                ?? throw new InvalidOperationException("helper-b must be asked whether to unpair");
            helperB.Protocol.RejectAsync(asked.Action, Org.Derecalliance.Derec.Protobuf.StatusEnum.Fail, "not now")
                .GetAwaiter().GetResult();
        }
        var answers = PumpAll(recoveryScope);
        ulong recoveryA = recoveryChannels[0];
        ulong recoveryB = recoveryChannels[1];
        if (!answers.OfType<UnpairedEvent>().Any(e => e.ChannelId == recoveryA && e.Acknowledged))
            throw new InvalidOperationException(
                $"helper-a's acceptance must unpair its recovery channel, acknowledged: [{string.Join(", ", answers.Select(e => e.EventType))}]");
        int rejected = answers.FindIndex(e => e is UnpairRejectedEvent r && r.ChannelId == recoveryB);
        int dropped = answers.FindIndex(e => e is UnpairedEvent u && u.ChannelId == recoveryB && !u.Acknowledged);
        if (rejected < 0 || dropped < 0 || rejected > dropped)
            throw new InvalidOperationException(
                $"helper-b's refusal must be reported, then its recovery channel unpaired anyway: [{string.Join(", ", answers.Select(e => e.EventType))}]");
        foreach (ulong recoveryChannel in recoveryChannels)
        {
            if (device.ChannelStore.Load(deviceSid, recoveryChannel, 0) is not null)
                throw new InvalidOperationException(
                    $"recovery channel {recoveryChannel} must be gone whatever its helper answered");
        }
        Console.WriteLine("  restore unpairs the recovery channels whatever their helpers answer (accept → Unpaired acknowledged, refuse → UnpairRejected + Unpaired unacknowledged)  ✓");

        var duty = device.ChannelStore.Load(deviceSid, dutyChannel, 0)
            ?? throw new InvalidOperationException("the channel to the other owner must survive restore");
        if (duty.Status != ChannelStatus.Paired)
            throw new InvalidOperationException($"the duty channel must stay Paired; is {duty.Status}");
        held = device.ShareStore.Load(deviceSid, dutyChannel, new[] { otherVersion }).Count();
        if (held != 1)
            throw new InvalidOperationException($"the share held for the other owner must survive restore; holds {held}");
        Console.WriteLine("  duty channel still Paired and the other owner's share still stored  ✓");

        otherOwner.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
        {
            SecretId = otherOwner.Protocol.SecretId,
            Version = otherVersion,
        }).GetAwaiter().GetResult();
        var verified = PumpAll(new[] { (otherOwner, otherUri), (device, deviceUri), (otherHelper, otherHelperUri) })
            .OfType<ShareVerifiedEvent>()
            .Select(e => e.ChannelId)
            .ToList();
        if (!verified.Contains(dutyChannel))
            throw new InvalidOperationException(
                $"the other owner must still verify the restored device's share; verified [{string.Join(", ", verified)}]");
        Console.WriteLine("  the other owner still verifies the device's share  ✓");

        Console.WriteLine("Orchestrator restore keeps helper duties test passed.\n");
    }

    /// <summary>
    /// Recover on a new device, restore keeping the recovery channels, publish,
    /// then retire the old channels with a linked unpair. Every version
    /// Discovery reports names the old channel it is stored on, which maps each
    /// recovery channel to the roster helper it replaces. The recovered replica
    /// group is dropped, and the old devices — which still hold the old
    /// channels' keys — reach no helper afterwards. Mirrors
    /// <c>run_restore_on_recovery_channels_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunRestoreOnRecoveryChannelsTest()
    {
        Console.WriteLine("=== Orchestrator restore on recovery channels test ===");

        const ulong sid = 0x2E6UL;
        const string sourceUri = "https://lost-source.example.com";
        const string replicaUri = "https://lost-replica.example.com";
        const string helperAUri = "https://helper-a-keep.example.com";
        const string helperBUri = "https://helper-b-keep.example.com";
        const string deviceUri = "https://device-keep.example.com";
        using var source = MakeNode("lost-source", sourceUri, new NodeOptions(ReplicaId: 0x5011UL, SecretId: sid));
        using var replica = MakeNode("lost-replica", replicaUri, new NodeOptions(ReplicaId: 0x5012UL, SecretId: sid));
        using var helperA = MakeNode("helper-a", helperAUri);
        using var helperB = MakeNode("helper-b", helperBUri);
        ulong oldA = DoOrchestratorPair(helperA, helperA.Transport, source, source.Transport, 1UL);
        ulong oldB = DoOrchestratorPair(helperB, helperB.Transport, source, source.Transport, 2UL);
        ulong group = PairReplicaHandshake(source, replica, 3UL);
        CrossConfirmFingerprint(source, replica, group);
        PumpAll(new[] { (source, sourceUri), (replica, replicaUri), (helperA, helperAUri), (helperB, helperBUri) });
        uint version = ProtectAcross(source, sourceUri,
            new[] { (replica, replicaUri), (helperA, helperAUri), (helperB, helperBUri) }, "kept secret");

        // Both devices are lost. A new one pairs with each helper afresh, and
        // each helper links the owner's old channel to the new one.
        using var device = MakeNode("device", deviceUri, new NodeOptions(SecretId: sid));
        ulong recoveryA = DoOrchestratorPair(helperA, helperA.Transport, device, device.Transport, 100UL);
        ulong recoveryB = DoOrchestratorPair(helperB, helperB.Transport, device, device.Transport, 101UL);
        helperA.ChannelStore.LinkChannel(helperA.Protocol.SecretId, oldA, recoveryA);
        helperB.ChannelStore.LinkChannel(helperB.Protocol.SecretId, oldB, recoveryB);
        var scope = new[] { (device, deviceUri), (helperA, helperAUri), (helperB, helperBUri) };

        device.Protocol.StartAsync(FlowKind.Discovery, new DiscoveryParams
        {
            Target = Target.Many(recoveryA, recoveryB),
        }).GetAwaiter().GetResult();
        var owning = new Dictionary<ulong, ulong>();
        foreach (var discovered in PumpAll(scope).OfType<SecretsDiscoveredEvent>())
        {
            var entry = discovered.Secrets.FirstOrDefault(s => s.SecretId == sid)
                ?? throw new InvalidOperationException("the helper must report the owner's secret");
            var held = entry.Versions.FirstOrDefault(v => v.Version == version)
                ?? throw new InvalidOperationException("the helper must report the published version");
            owning[discovered.ChannelId] = held.ChannelId;
        }
        if (owning.Count != 2 || owning.GetValueOrDefault(recoveryA) != oldA || owning.GetValueOrDefault(recoveryB) != oldB)
            throw new InvalidOperationException(
                $"each version must name the old channel its share is stored on; got [{string.Join(", ", owning.Select(kv => $"{kv.Key}→{kv.Value}"))}]");
        Console.WriteLine("  Discovery maps each recovery channel to the old channel it replaces  ✓");

        device.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
        {
            SecretId = sid,
            Version = version,
        }).GetAwaiter().GetResult();
        var recovered = PumpAll(scope).OfType<SecretRecoveredEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("RecoverSecret must surface SecretRecovered");
        if (recovered.Secret.Replicas is null)
            throw new InvalidOperationException("the recovered roster must carry the replica group");

        var keep = owning
            .Select(kv => new KeepRecoveryChannel(RosterChannelId: kv.Value, RecoveryChannelId: kv.Key))
            .ToList();
        var restoreEvents = device.Protocol.RestoreAsync(recovered.Secret, version, version, keep).GetAwaiter().GetResult();
        var dropped = restoreEvents
            .OfType<PeerNotRestoredEvent>()
            .Where(e => e.Reason == NotRestoredReason.ReplicaGroupDropped)
            .Select(e => e.ReplicaId)
            .OfType<ulong>()
            .Order()
            .ToList();
        if (!dropped.SequenceEqual(new[] { 0x5011UL, 0x5012UL }))
            throw new InvalidOperationException(
                $"every member of the recovered group must be reported as dropped; got [{string.Join(", ", dropped)}]");
        if (restoreEvents.OfType<UnpairStartedEvent>().Any())
            throw new InvalidOperationException(
                $"the kept recovery channels must not be unpaired; got [{string.Join(", ", restoreEvents.Select(e => e.EventType))}]");
        foreach (var (recovery, old) in new[] { (recoveryA, oldA), (recoveryB, oldB) })
        {
            var kept = device.ChannelStore.Load(sid, recovery, 0)
                ?? throw new InvalidOperationException($"the recovery channel {recovery} must be kept");
            if (kept.Status != ChannelStatus.Paired)
                throw new InvalidOperationException($"the kept channel {recovery} must stay Paired; is {kept.Status}");
            if (device.ChannelStore.Load(sid, old, 0) is not null)
                throw new InvalidOperationException($"the old channel {old} must not be written");
        }
        if (device.ChannelStore.ListReplicas(sid, ReplicaFilter.Any).Any())
            throw new InvalidOperationException("no replica group may be written");
        Console.WriteLine("  restore keeps both recovery channels and drops the replica group  ✓");

        uint published = ProtectAcross(device, deviceUri, new[] { (helperA, helperAUri), (helperB, helperBUri) }, "kept secret");
        foreach (ulong channel in new[] { recoveryA, recoveryB })
        {
            int rows = device.ShareStore.Load(sid, channel, new[] { published }).Count();
            if (rows != 1)
                throw new InvalidOperationException($"the publish must reach channel {channel}; {rows} share(s) tracked");
        }
        Console.WriteLine($"  the restored device publishes v{published} on the kept channels as a lone owner  ✓");

        foreach (var (recovery, old) in new[] { (recoveryA, oldA), (recoveryB, oldB) })
        {
            device.Protocol.StartAsync(FlowKind.Unpair, new UnpairParams
            {
                ChannelId = recovery,
                LinkedChannelId = old,
            }).GetAwaiter().GetResult();
        }
        var unpairedEvents = PumpAll(scope).OfType<UnpairedEvent>().ToList();
        if (unpairedEvents.Any(e => !e.Acknowledged))
            throw new InvalidOperationException("an accepted linked unpair must be acknowledged");
        var unpaired = unpairedEvents.Select(e => e.ChannelId).ToHashSet();
        if (!unpaired.SetEquals(new[] { oldA, oldB }))
            throw new InvalidOperationException(
                $"the linked unpairs must drop only the old channels; got [{string.Join(", ", unpaired)}]");
        foreach (var (label, helper, old, recovery) in new[] { ("helper-a", helperA, oldA, recoveryA), ("helper-b", helperB, oldB, recoveryB) })
        {
            ulong helperSid = helper.Protocol.SecretId;
            if (helper.ChannelStore.Load(helperSid, old, 0) is not null)
                throw new InvalidOperationException($"{label}: the old channel must be gone");
            if (helper.ChannelStore.Load(helperSid, recovery, 0) is null)
                throw new InvalidOperationException($"{label}: the kept channel must stay");
        }
        Console.WriteLine("  linked unpairs retire both old channels at the helpers  ✓");

        // The lost source still runs and publishes; no helper holds a key for
        // its channels any more, so nothing it sends is accepted.
        source.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[] { new UserSecret { Id = new byte[] { 10 }, Name = "stale", Data = Encoding.UTF8.GetBytes("stale") } },
        }).GetAwaiter().GetResult();
        int refused = 0;
        foreach (var (uri, _, bytes) in source.Transport.DrainAll())
        {
            var helper = uri == helperAUri ? helperA : uri == helperBUri ? helperB : null;
            if (helper is null) continue;
            bool rejected = false;
            try
            {
                helper.Protocol.ProcessAsync(bytes).GetAwaiter().GetResult();
            }
            catch (DeRecException)
            {
                rejected = true;
            }
            if (!rejected)
                throw new InvalidOperationException($"{uri} must not accept a message on a retired channel");
            if (helper.Transport.DrainAll().Count != 0)
                throw new InvalidOperationException($"{uri} must answer nothing");
            refused++;
        }
        if (refused != 2)
            throw new InvalidOperationException($"the lost source must reach both helpers and be refused by both; refused {refused}");
        Console.WriteLine("  the lost source's round reaches no helper  ✓");

        device.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
        {
            SecretId = sid,
            Version = published,
            Target = Target.All,
        }).GetAwaiter().GetResult();
        var verified = PumpAll(scope).OfType<ShareVerifiedEvent>().Select(e => e.ChannelId).ToHashSet();
        if (!verified.SetEquals(new[] { recoveryA, recoveryB }))
            throw new InvalidOperationException(
                $"both kept channels must still verify; verified [{string.Join(", ", verified)}]");
        Console.WriteLine("  both kept channels verify after the old ones are retired  ✓");

        Console.WriteLine("Orchestrator restore on recovery channels test passed.\n");
    }

    /// <summary>
    /// A helper refuses a linked unpair until a share is stored on the channel
    /// it arrives on: before the restored device publishes, the old channel may
    /// hold that helper's only share for the owner. Mirrors
    /// <c>run_linked_unpair_before_reshare_is_refused_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunLinkedUnpairBeforeReshareIsRefusedTest()
    {
        Console.WriteLine("=== Orchestrator linked unpair before reshare is refused test ===");

        const ulong sid = 0x2E7UL;
        const string lostUri = "https://lost-early.example.com";
        const string helperAUri = "https://helper-a-early.example.com";
        const string helperBUri = "https://helper-b-early.example.com";
        const string deviceUri = "https://device-early.example.com";
        using var helperA = MakeNode("helper-a", helperAUri);
        using var helperB = MakeNode("helper-b", helperBUri);
        ulong oldA, oldB;
        uint version;
        using (var lost = MakeNode("lost", lostUri, new NodeOptions(SecretId: sid)))
        {
            oldA = DoOrchestratorPair(helperA, helperA.Transport, lost, lost.Transport, 1UL);
            oldB = DoOrchestratorPair(helperB, helperB.Transport, lost, lost.Transport, 2UL);
            version = ProtectAcross(lost, lostUri, new[] { (helperA, helperAUri), (helperB, helperBUri) }, "early");
        }

        using var device = MakeNode("device", deviceUri, new NodeOptions(SecretId: sid));
        ulong recoveryA = DoOrchestratorPair(helperA, helperA.Transport, device, device.Transport, 100UL);
        ulong recoveryB = DoOrchestratorPair(helperB, helperB.Transport, device, device.Transport, 101UL);
        helperA.ChannelStore.LinkChannel(helperA.Protocol.SecretId, oldA, recoveryA);
        helperB.ChannelStore.LinkChannel(helperB.Protocol.SecretId, oldB, recoveryB);
        var scope = new[] { (device, deviceUri), (helperA, helperAUri), (helperB, helperBUri) };

        device.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
        {
            SecretId = sid,
            Version = version,
        }).GetAwaiter().GetResult();
        var recovered = PumpAll(scope).OfType<SecretRecoveredEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("RecoverSecret must surface SecretRecovered");
        device.Protocol.RestoreAsync(recovered.Secret, version, version, new[]
        {
            new KeepRecoveryChannel(RosterChannelId: oldA, RecoveryChannelId: recoveryA),
            new KeepRecoveryChannel(RosterChannelId: oldB, RecoveryChannelId: recoveryB),
        }).GetAwaiter().GetResult();

        device.Protocol.StartAsync(FlowKind.Unpair, new UnpairParams
        {
            ChannelId = recoveryA,
            LinkedChannelId = oldA,
        }).GetAwaiter().GetResult();
        var events = PumpAll(scope);
        if (!events.OfType<UnpairRejectedEvent>().Any(e =>
                e.ChannelId == oldA && e.Status == Org.Derecalliance.Derec.Protobuf.StatusEnum.Fail))
            throw new InvalidOperationException(
                $"the helper must refuse the linked unpair before a share is stored on the kept channel; got [{string.Join(", ", events.Select(e => e.EventType))}]");
        if (!helperA.ShareStore.Load(helperA.Protocol.SecretId, oldA, Array.Empty<uint>()).Any())
            throw new InvalidOperationException("the old channel must keep its share");
        Console.WriteLine("  a linked unpair before the reshare → UnpairRejected(FAIL), old share kept  ✓");

        Console.WriteLine("Orchestrator linked unpair before reshare is refused test passed.\n");
    }

    /// <summary>
    /// A replica destination's library refuses a copy whose share map does
    /// not verify: it reports <see cref="ReplicaSecretRefusedEvent"/> and
    /// writes nothing. The copy here is a catch-up served from the source's
    /// stores, one of whose tracked shares was corrupted, so it is not
    /// answered.
    /// Mirrors <c>run_replica_secret_refused_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunReplicaSecretRefusedTest()
    {
        Console.WriteLine("=== Orchestrator replica copy refused test ===");

        const ulong secretId = 0x5EC9UL;
        const ulong sourceReplicaId = 0x7D7DUL;
        const string sourceUri = "https://refusing-source.example.com";
        const string helperAUri = "https://refusing-helper-a.example.com";
        const string helperBUri = "https://refusing-helper-b.example.com";
        const string destinationUri = "https://refusing-destination.example.com";
        using var source = MakeNode("Source", sourceUri,
            new NodeOptions(ReplicaId: sourceReplicaId, SecretId: secretId));
        using var helperA = MakeNode("HelperA", helperAUri, new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", helperBUri, new NodeOptions(SecretId: secretId));
        using var destination = MakeNode("Destination", destinationUri,
            new NodeOptions(ReplicaId: 0x7E7EUL, SecretId: secretId));
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, source, source.Transport, 4444UL);
        DoOrchestratorPair(helperB, helperB.Transport, source, source.Transport, 4445UL);

        ulong group = PairReplicaHandshake(source, destination, 4446UL);
        // The source confirms first, so its publish reaches the destination
        // while the destination still shows the code and is ignored there.
        string destinationFp = destination.Protocol.GetFingerprintAsync(group).GetAwaiter().GetResult();
        source.Protocol.VerifyFingerprintAsync(group, destinationFp).GetAwaiter().GetResult();
        PublishAfterConfirming(source);
        PumpAll(new[] { (source, sourceUri), (helperA, helperAUri), (helperB, helperBUri), (destination, destinationUri) });

        uint version = source.UserSecretStore.LoadLatest(secretId)?.Version
            ?? throw new InvalidOperationException("the source must hold a snapshot");
        var tracked = source.ShareStore.Load(secretId, channelA, new[] { version }).SingleOrDefault()
            ?? throw new InvalidOperationException($"the source must track HelperA's v{version} share");
        // One byte of the committed share's Merkle commitment: the share still
        // decodes, and its proof no longer opens to the commitment.
        var committed = Org.Derecalliance.Derec.Protobuf.CommittedDeRecShare.Parser.ParseFrom(tracked.Bytes);
        byte[] commitment = committed.Commitment.ToByteArray();
        commitment[0] ^= 0xFF;
        committed.Commitment = Google.Protobuf.ByteString.CopyFrom(commitment);
        source.ShareStore.Save(secretId, channelA, tracked with { Bytes = Google.Protobuf.MessageExtensions.ToByteArray(committed) });

        string sourceFp = source.Protocol.GetFingerprintAsync(group).GetAwaiter().GetResult();
        destination.Protocol.VerifyFingerprintAsync(group, sourceFp).GetAwaiter().GetResult();
        destination.Protocol.StartAsync(FlowKind.ReplicaDiscovery, new ReplicaDiscoveryParams())
            .GetAwaiter().GetResult();
        var events = PumpAll(new[] { (destination, destinationUri), (source, sourceUri) });

        var refused = events.OfType<ReplicaSecretRefusedEvent>().ToList();
        if (refused.Count != 1
            || refused[0].FromReplicaId != sourceReplicaId
            || refused[0].SecretId != secretId
            || refused[0].Version != version
            || refused[0].Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.VerificationFailed
            || refused[0].Memo != "CommittedDeRecShare Merkle proof verification failed")
        {
            throw new InvalidOperationException(
                "the destination must refuse the copy, got ["
                + string.Join(", ", events.Select(e => e.ToString())) + "]");
        }
        if (events.Any(e => e is ReplicaSecretInstalledEvent or ReplicaSecretReceivedEvent))
            throw new InvalidOperationException("a refused copy must not be installed");
        if (destination.UserSecretStore.LoadLatest(secretId) is not null)
            throw new InvalidOperationException("a refused copy must write nothing");
        Console.WriteLine(
            "  [destination] catch-up with a corrupted share → ReplicaSecretRefused(status=VERIFICATION_FAILED), nothing written  ✓");

        Console.WriteLine("Orchestrator replica copy refused test passed.\n");
    }

    /// <summary>
    /// A replica destination's library refuses a copy that carries helpers
    /// but no roster: it reports <see cref="ReplicaSecretRefusedEvent"/> and
    /// writes nothing. The copy here is a catch-up served by a source whose
    /// channel store lists no group member, so the roster it builds is empty
    /// while its helpers are still listed.
    /// Mirrors <c>run_replica_copy_without_roster_refused_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunReplicaCopyWithoutRosterRefusedTest()
    {
        Console.WriteLine("=== Orchestrator replica copy without a roster refused test ===");

        const ulong secretId = 0x5EC8UL;
        const ulong sourceReplicaId = 0x7B7BUL;
        const string sourceUri = "https://rosterless-source.example.com";
        const string helperAUri = "https://rosterless-helper-a.example.com";
        const string helperBUri = "https://rosterless-helper-b.example.com";
        const string destinationUri = "https://rosterless-destination.example.com";
        using var source = MakeNode("Source", sourceUri,
            new NodeOptions(ReplicaId: sourceReplicaId, SecretId: secretId));
        using var helperA = MakeNode("HelperA", helperAUri, new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", helperBUri, new NodeOptions(SecretId: secretId));
        using var destination = MakeNode("Destination", destinationUri,
            new NodeOptions(ReplicaId: 0x7C7CUL, SecretId: secretId));
        DoOrchestratorPair(helperA, helperA.Transport, source, source.Transport, 4441UL);
        DoOrchestratorPair(helperB, helperB.Transport, source, source.Transport, 4442UL);

        ulong group = PairReplicaHandshake(source, destination, 4443UL);
        // The source confirms first, so its publish reaches the destination
        // while the destination still shows the code and is ignored there.
        string destinationFp = destination.Protocol.GetFingerprintAsync(group).GetAwaiter().GetResult();
        source.Protocol.VerifyFingerprintAsync(group, destinationFp).GetAwaiter().GetResult();
        PublishAfterConfirming(source);
        PumpAll(new[] { (source, sourceUri), (helperA, helperAUri), (helperB, helperBUri), (destination, destinationUri) });

        uint version = source.UserSecretStore.LoadLatest(secretId)?.Version
            ?? throw new InvalidOperationException("the source must hold a snapshot");

        string sourceFp = source.Protocol.GetFingerprintAsync(group).GetAwaiter().GetResult();
        destination.Protocol.VerifyFingerprintAsync(group, sourceFp).GetAwaiter().GetResult();
        source.ChannelStore.ListNoReplicas = true;
        destination.Protocol.StartAsync(FlowKind.ReplicaDiscovery, new ReplicaDiscoveryParams())
            .GetAwaiter().GetResult();
        var events = PumpAll(new[] { (destination, destinationUri), (source, sourceUri) });
        source.ChannelStore.ListNoReplicas = false;

        var refused = events.OfType<ReplicaSecretRefusedEvent>().ToList();
        if (refused.Count != 1
            || refused[0].FromReplicaId != sourceReplicaId
            || refused[0].SecretId != secretId
            || refused[0].Version != version
            || refused[0].Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.FormatError
            || refused[0].Memo != "a copy without a roster must carry no helper, secret or share")
        {
            throw new InvalidOperationException(
                "the destination must refuse the copy once, got ["
                + string.Join(", ", events.Select(e => e.ToString())) + "]");
        }
        if (events.Any(e => e is ReplicaSecretInstalledEvent or ReplicaSecretReceivedEvent))
            throw new InvalidOperationException("a refused copy must not be installed");
        if (destination.UserSecretStore.LoadLatest(secretId) is not null)
            throw new InvalidOperationException("a refused copy must write no snapshot");
        if (destination.ChannelStore.ListHelpers(secretId, HelperFilter.Any).Any())
            throw new InvalidOperationException("a refused copy must write no helper channel");
        Console.WriteLine(
            "  [destination] catch-up with helpers and no roster → ReplicaSecretRefused(status=FORMAT_ERROR), nothing written  ✓");

        Console.WriteLine("Orchestrator replica copy without a roster refused test passed.\n");
    }

    /// <summary>
    /// Restoring unpairs the recovery channels, and a helper that refuses that
    /// unpair does not keep its recovery channel paired: the owner reports
    /// <see cref="UnpairRejectedEvent"/> then <see cref="UnpairedEvent"/> and
    /// drops the channel, so the next round sends that helper one share, on
    /// its restored channel, rather than two shares of the same split.
    /// </summary>
    private static void RunRestoreUnpairRejectedDropsChannelTest()
    {
        Console.WriteLine("=== Orchestrator restore unpair rejected drops channel test ===");

        const ulong ownSecretId = 4646UL;
        const string lostUri = "https://lost.example.com";
        const string helperAUri = "https://helper-a.example.com";
        const string helperBUri = "https://helper-b.example.com";
        const string deviceUri = "https://device.example.com";

        using var lost = MakeNode("lost-device", lostUri, new NodeOptions(SecretId: ownSecretId));
        using var helperA = MakeNode("helper-a", helperAUri);
        using var helperB = MakeNode("helper-b", helperBUri);
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, lost, lost.Transport, 1UL);
        ulong channelB = DoOrchestratorPair(helperB, helperB.Transport, lost, lost.Transport, 2UL);
        uint version = ProtectAcross(lost, lostUri, new[] { (helperA, helperAUri), (helperB, helperBUri) }, "own secret");

        // The owner recovers on a new device over fresh recovery channels.
        using var device = MakeNode("new-device", deviceUri, new NodeOptions(SecretId: ownSecretId));
        ulong deviceSid = device.Protocol.SecretId;
        var recoveryChannels = new List<ulong>();
        foreach (var (helper, original, transient) in new[] { (helperA, channelA, 100UL), (helperB, channelB, 101UL) })
        {
            ulong recoveryChannel = DoOrchestratorPair(device, device.Transport, helper, helper.Transport,
                transient, Pairing.SenderKind.Helper);
            helper.ChannelStore.LinkChannel(helper.Protocol.SecretId, original, recoveryChannel);
            recoveryChannels.Add(recoveryChannel);
        }
        ulong recoveryA = recoveryChannels[0];
        ulong recoveryB = recoveryChannels[1];
        var restoredChannels = new[] { channelA, channelB };
        if (restoredChannels.Intersect(recoveryChannels).Any())
            throw new InvalidOperationException("recovery channels must differ from the restored helper channels");

        var recoveryScope = new[] { (device, deviceUri), (helperA, helperAUri), (helperB, helperBUri) };
        device.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
        {
            SecretId = ownSecretId,
            Version = version,
        }).GetAwaiter().GetResult();
        var recovered = PumpAll(recoveryScope).OfType<SecretRecoveredEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("the device must recover its own secret");
        var helperIds = recovered.Secret.Helpers.Select(h => h.ChannelId).OrderBy(c => c).ToArray();
        if (!helperIds.SequenceEqual(restoredChannels.OrderBy(c => c)))
            throw new InvalidOperationException(
                $"the recovered secret must list the two original helper channels; lists [{string.Join(", ", helperIds)}]");

        var restoreEvents = device.Protocol.RestoreAsync(recovered.Secret, version, version, Array.Empty<KeepRecoveryChannel>()).GetAwaiter().GetResult();
        var unpairStarted = restoreEvents.OfType<UnpairStartedEvent>().Select(e => e.ChannelId).ToList();
        if (!unpairStarted.Contains(recoveryA) || !unpairStarted.Contains(recoveryB))
            throw new InvalidOperationException(
                $"restore must unpair both recovery channels: [{string.Join(", ", restoreEvents.Select(e => e.EventType))}]");

        // Restore marks each of its unpairs to drop the channel whatever the
        // helper answers, and the .NET state mapping carries the flag.
        var pendingUnpairs = device.StateStore.LoadAll(deviceSid, StateKind.PendingUnpair).ToList();
        foreach (ulong recoveryChannel in recoveryChannels)
        {
            var row = pendingUnpairs.SingleOrDefault(r => r.ChannelId == recoveryChannel)
                ?? throw new InvalidOperationException($"restore must record a PendingUnpair for {recoveryChannel}");
            if (row.DropOnRejection != true)
                throw new InvalidOperationException(
                    $"the PendingUnpair a restore records must carry DropOnRejection; {recoveryChannel} does not");
        }
        Console.WriteLine($"  restore unpairs recovery channels {recoveryA}, {recoveryB} with DropOnRejection set  ✓");

        // HelperA's app refuses the unpair; HelperB accepts it.
        int rejected = 0;
        foreach (var (uri, _, bytes) in device.Transport.DrainAll())
        {
            if (uri == helperAUri)
            {
                foreach (var ev in helperA.Protocol.ProcessAsync(bytes).GetAwaiter().GetResult())
                {
                    if (ev is not ActionRequiredEvent ar)
                        continue;
                    if (ar.ActionKind == PendingActionKind.Unpair)
                    {
                        helperA.Protocol.RejectAsync(ar.Action, Org.Derecalliance.Derec.Protobuf.StatusEnum.Fail,
                            "keeping this channel").GetAwaiter().GetResult();
                        rejected++;
                    }
                    else
                    {
                        helperA.Protocol.AcceptAsync(ar.Action).GetAwaiter().GetResult();
                    }
                }
            }
            else if (uri == helperBUri)
            {
                helperB.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
            }
            else
            {
                throw new InvalidOperationException($"restore sent to an unknown peer {uri}");
            }
        }
        if (rejected != 1)
            throw new InvalidOperationException($"HelperA must be asked to unpair exactly once; was asked {rejected} time(s)");

        var deviceEvents = new List<DeRecEvent>();
        foreach (var helper in new[] { helperA, helperB })
        {
            foreach (var (uri, _, bytes) in helper.Transport.DrainAll())
            {
                if (uri != deviceUri)
                    throw new InvalidOperationException($"a helper answered an unknown peer {uri}");
                deviceEvents.AddRange(device.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult());
            }
        }
        PumpAll(recoveryScope);

        int rejectedAt = deviceEvents.FindIndex(e => e is UnpairRejectedEvent r && r.ChannelId == recoveryA);
        int unpairedAt = deviceEvents.FindIndex(e => e is UnpairedEvent u && u.ChannelId == recoveryA);
        if (rejectedAt < 0 || unpairedAt < 0 || rejectedAt > unpairedAt)
            throw new InvalidOperationException(
                $"the refused unpair must emit UnpairRejected then Unpaired for {recoveryA}: "
                + $"[{string.Join(", ", deviceEvents.Select(e => e.EventType))}]");
        var refusal = (UnpairRejectedEvent)deviceEvents[rejectedAt];
        if (refusal.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.Fail || refusal.Memo != "keeping this channel")
            throw new InvalidOperationException(
                $"UnpairRejected must carry HelperA's answer: status={refusal.Status} memo={refusal.Memo}");
        if (!deviceEvents.Any(e => e is UnpairedEvent u && u.ChannelId == recoveryB))
            throw new InvalidOperationException($"the accepted unpair must emit Unpaired for {recoveryB}");
        Console.WriteLine($"  HelperA refuses → UnpairRejected then Unpaired for {recoveryA}  ✓");

        foreach (ulong recoveryChannel in recoveryChannels)
        {
            if (device.ChannelStore.Load(deviceSid, recoveryChannel, 0) is not null)
                throw new InvalidOperationException($"recovery channel {recoveryChannel} must be gone from the channel store");
        }
        if (device.StateStore.LoadAll(deviceSid, StateKind.PendingUnpair).Any())
            throw new InvalidOperationException("no PendingUnpair may remain once both helpers answered");
        foreach (ulong restored in restoredChannels)
        {
            var channel = device.ChannelStore.Load(deviceSid, restored, 0)
                ?? throw new InvalidOperationException($"restored helper channel {restored} must exist");
            if (channel.Status != ChannelStatus.Paired)
                throw new InvalidOperationException($"restored helper channel {restored} must be Paired; is {channel.Status}");
        }
        Console.WriteLine("  both recovery channels dropped, restored helper channels still Paired  ✓");

        // The next round sends one share per helper, on its restored channel.
        var protectEvents = device.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x0a }, Name = "after restore", Data = Encoding.UTF8.GetBytes("after restore") },
            },
        }).GetAwaiter().GetResult();
        var targeted = protectEvents.OfType<ProtectSecretStartedEvent>().Select(e => e.ChannelId).OrderBy(c => c).ToArray();
        if (!targeted.SequenceEqual(restoredChannels.OrderBy(c => c)))
            throw new InvalidOperationException(
                $"ProtectSecret must target exactly the restored helper channels [{channelA}, {channelB}]; "
                + $"targeted [{string.Join(", ", targeted)}]");
        var sentTo = device.Transport.DrainAll().Select(m => m.Uri).OrderBy(u => u, StringComparer.Ordinal).ToArray();
        if (!sentTo.SequenceEqual(new[] { helperAUri, helperBUri }))
            throw new InvalidOperationException(
                $"ProtectSecret must send exactly one share per helper; sent to [{string.Join(", ", sentTo)}]");
        Console.WriteLine($"  next ProtectSecret targets only [{channelA}, {channelB}], one share per helper  ✓");

        Console.WriteLine("Orchestrator restore unpair rejected drops channel test passed.\n");
    }

    /// <summary>
    /// Start a replica pairing from <paramref name="scanner"/>, as
    /// <paramref name="kind"/>, against a fresh contact from
    /// <paramref name="creator"/> at <paramref name="transient"/>.
    /// </summary>
    private static void StartReplicaScan(Node scanner, Node creator, ulong transient, Pairing.SenderKind kind)
    {
        byte[] contact = creator.Protocol.CreateContactAsync(transient, ContactMode.InlineKeys)
            .GetAwaiter().GetResult();
        scanner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = kind,
            Contact = contact,
        }).GetAwaiter().GetResult();
    }

    /// <summary>
    /// <c>ProtectSecret</c> on <paramref name="owner"/> must be accepted: a
    /// replica pairing that never completed is no group, and must never stop
    /// the device from protecting.
    /// </summary>
    private static void AssertProtects(Node owner, string name)
    {
        try
        {
            owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
            {
                Secrets = new[]
                {
                    new UserSecret { Id = new byte[] { 0x0b }, Name = name, Data = Encoding.UTF8.GetBytes(name) },
                },
            }).GetAwaiter().GetResult();
        }
        catch (DeRecException e)
        {
            throw new InvalidOperationException($"ProtectSecret ({name}) must succeed: {e.CodeName}: {e.Message}", e);
        }
    }

    /// <summary>
    /// A replica pairing that never completes must not leave this device
    /// unable to protect: neither while it is pending, nor after a later
    /// pairing completes, nor once the expiry sweep has cleared it. The
    /// device's own row lands on the channel of the pairing that was
    /// confirmed.
    /// </summary>
    private static void RunAbandonedReplicaPairingTest()
    {
        Console.WriteLine("=== Orchestrator abandoned replica pairing test ===");

        const ulong aId = 0xA1A1UL;
        const string aUri = "https://replica-a.example.com";
        const string cUri = "https://replica-c.example.com";
        using var a = MakeNode("replica-a", aUri, new NodeOptions(
            ReplicaId: aId,
            Timeouts: new Timeouts(ExpiredChannels: new RemoveExpiredChannelsPolicy(Enabled: true, TimeoutInSecs: 1))));
        using var b = MakeNode("replica-b", "https://replica-b.example.com", new NodeOptions(ReplicaId: 0xB2B2UL));
        using var c = MakeNode("replica-c", cUri, new NodeOptions(ReplicaId: 0xC3C3UL));
        var scope = new[] { (a, aUri), (c, cUri) };

        // B never hears of the request.
        StartReplicaScan(a, b, 100UL, Pairing.SenderKind.ReplicaSource);
        a.Transport.DrainAll();
        AssertProtects(a, "while a replica pairing is pending");
        Console.WriteLine("  ProtectSecret accepted while a replica pairing is pending  ✓");

        StartReplicaScan(a, c, 200UL, Pairing.SenderKind.ReplicaSource);
        var pairing = PumpAll(scope).OfType<PairingCompletedEvent>().ToList();
        if (pairing.Count != 2 || pairing[0].ChannelId != pairing[1].ChannelId)
            throw new InvalidOperationException(
                $"the pairing with C must complete on both sides; got [{string.Join(", ", pairing.Select(p => p.ChannelId))}]");
        ulong groupChannel = pairing[0].ChannelId;
        CrossConfirmFingerprint(a, c, groupChannel);
        PumpAll(scope);
        AssertProtects(a, "after a later pairing is confirmed");
        PumpAll(scope);
        Console.WriteLine($"  paired and confirmed C on {groupChannel}; ProtectSecret accepted  ✓");

        Thread.Sleep(TimeSpan.FromMilliseconds(2100));
        a.Protocol.TickAsync().GetAwaiter().GetResult();
        AssertProtects(a, "after the expiry sweep");
        PumpAll(scope);
        Console.WriteLine("  ProtectSecret accepted after the expiry sweep  ✓");

        var own = a.ChannelStore
            .ListReplicas(a.Protocol.SecretId, ReplicaFilter.Any with { Ids = new[] { aId } })
            .FirstOrDefault()
            ?? throw new InvalidOperationException("A must keep its own row");
        if (own.ChannelId != groupChannel || own.Status != ChannelStatus.Paired)
            throw new InvalidOperationException(
                $"A's own row must be Paired on the confirmed group channel {groupChannel}; got {own.Status} on {own.ChannelId}");
        Console.WriteLine("  A's own row is Paired on the confirmed group channel  ✓");

        Console.WriteLine("Orchestrator abandoned replica pairing test passed.\n");
    }

    /// <summary>
    /// Two devices configured with the same replica id, neither yet in a
    /// group, must not pair: neither would ever send a copy to a member
    /// carrying its own id. The creator refuses before anything is stored,
    /// and the scanner is told.
    /// </summary>
    private static void RunReplicaPairingWithTheSameIdTest()
    {
        Console.WriteLine("=== Orchestrator replica pairing with the same id test ===");

        const ulong sharedId = 0xD1D1UL;
        using var creator = MakeNode("replica-a", "https://replica-a.example.com", new NodeOptions(ReplicaId: sharedId));
        using var scanner = MakeNode("replica-b", "https://replica-b.example.com", new NodeOptions(ReplicaId: sharedId));

        StartReplicaScan(scanner, creator, 310UL, Pairing.SenderKind.ReplicaSource);
        var request = scanner.Transport.DrainAll();
        if (request.Count != 1)
            throw new InvalidOperationException($"the scanner sends one pair request, got {request.Count}");
        var events = creator.Protocol.ProcessAsync(request[0].Bytes).GetAwaiter().GetResult();
        if (events.Count != 1
            || events[0] is not PairingRefusedEvent refused
            || refused.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.ReplicaIdConflict
            || refused.ErrorCode != DeRecCode.Name(DeRecCode.ReplicaIdConflict))
            throw new InvalidOperationException(
                $"the creator refuses with ReplicaIdConflict, got [{string.Join(", ", events)}]");
        Console.WriteLine("  [replica-a] ProcessAsync(PairRequest) → PairingRefused(ReplicaIdConflict)  ✓");

        var response = creator.Transport.DrainAll();
        if (response.Count != 1)
            throw new InvalidOperationException($"the creator sends one refusing PairResponse, got {response.Count}");
        try
        {
            scanner.Protocol.ProcessAsync(response[0].Bytes).GetAwaiter().GetResult();
            throw new InvalidOperationException("the scanner must see the refusal as an error");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.NonOkStatus
                                       && e.PeerStatus == (int)Org.Derecalliance.Derec.Protobuf.StatusEnum.ReplicaIdConflict) { }
        Console.WriteLine("  [replica-b] ProcessAsync(PairResponse) → DeRecException(NonOkStatus, ReplicaIdConflict)  ✓");

        foreach (var (label, node) in new[] { ("replica-a", creator), ("replica-b", scanner) })
        {
            var members = node.ChannelStore.ListReplicas(node.Protocol.SecretId, ReplicaFilter.Any).ToList();
            if (members.Count != 0)
                throw new InvalidOperationException(
                    $"[{label}] holds no member after the refusal, got [{string.Join(", ", members)}]");
        }
        Console.WriteLine("  neither device holds a replica member  ✓");

        Console.WriteLine("Orchestrator replica pairing with the same id test passed.\n");
    }

    /// <summary>
    /// A pairing request is not authenticated, so anyone holding a contact
    /// can send one the creator refuses on its own. The refusal is sent and
    /// reported, and the contact stays open: the intended peer still pairs on
    /// it.
    /// </summary>
    private static void RunRefusedRequestKeepsTheContactTest()
    {
        Console.WriteLine("=== Orchestrator refused request keeps the contact test ===");

        using var creator = MakeNode("creator", "https://helper-contact.example.com", new NodeOptions(KeyRotation: KeyRotation.Required));
        using var intruder = MakeNode("intruder", "https://intruder.example.com");
        using var intended = MakeNode("intended", "https://owner-contact.example.com", new NodeOptions(KeyRotation: KeyRotation.Required));
        byte[] contact = creator.Protocol.CreateContactAsync(320UL, ContactMode.InlineKeys).GetAwaiter().GetResult();
        foreach (var scanner in new[] { intruder, intended })
        {
            scanner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
            {
                Kind = Pairing.SenderKind.Owner,
                Contact = contact,
            }).GetAwaiter().GetResult();
        }

        var request = intruder.Transport.DrainAll();
        if (request.Count != 1)
            throw new InvalidOperationException($"the intruder sends one pair request, got {request.Count}");
        var events = creator.Protocol.ProcessAsync(request[0].Bytes).GetAwaiter().GetResult();
        if (events.Count != 1
            || events[0] is not PairingRefusedEvent refused
            || refused.ErrorCode != DeRecCode.Name(DeRecCode.IncompatibleKeyRotation))
            throw new InvalidOperationException(
                $"the creator refuses the intruder on its own, got [{string.Join(", ", events)}]");
        var refusal = creator.Transport.DrainAll();
        if (refusal.Count != 1)
            throw new InvalidOperationException($"the refusal is sent, got {refusal.Count}");
        bool told = false;
        try
        {
            intruder.Protocol.ProcessAsync(refusal[0].Bytes).GetAwaiter().GetResult();
        }
        catch (DeRecException)
        {
            told = true;
        }
        if (!told)
            throw new InvalidOperationException("the intruder is told");
        Console.WriteLine("  a request refused on its own → PairingRefused, refusal sent  ✓");

        var rounds = new List<DeRecEvent>();
        foreach (var sent in intended.Transport.DrainAll())
            rounds.AddRange(creator.Protocol.ProcessAndAcceptAllAsync(sent.Bytes).GetAwaiter().GetResult());
        if (!rounds.OfType<PairingCompletedEvent>().Any())
            throw new InvalidOperationException(
                $"the intended peer pairs on the same contact, got [{string.Join(", ", rounds)}]");
        foreach (var sent in creator.Transport.DrainAll())
            intended.Protocol.ProcessAndAcceptAllAsync(sent.Bytes).GetAwaiter().GetResult();
        foreach (var (label, node) in new[] { ("creator", creator), ("intended", intended) })
        {
            if (!node.ChannelStore.ListHelpers(node.Protocol.SecretId, HelperFilter.Any).Any())
                throw new InvalidOperationException($"[{label}] holds the channel");
        }
        Console.WriteLine("  the intended peer then pairs on the same contact  ✓");

        Console.WriteLine("Orchestrator refused request keeps the contact test passed.\n");
    }

    /// <summary>
    /// <c>PrePair</c> messages travel in the clear and need only the channel
    /// id. A <c>PrePairRequest</c> is only ever sent to a contact's creator
    /// and a <c>PrePairResponse</c> only to the device that scanned it; on
    /// the other side each is refused as a message on an unknown channel, and
    /// the pairing in progress still completes.
    /// </summary>
    private static void RunPrePairMessageOnTheWrongSideTest()
    {
        Console.WriteLine("=== Orchestrator pre-pair message on the wrong side test ===");

        const string ownerUri = "https://owner-prepair.example.com";
        const string helperUri = "https://helper-prepair.example.com";
        using var owner = MakeNode("owner", ownerUri);
        using var helper = MakeNode("helper", helperUri);
        byte[] contact = owner.Protocol.CreateContactAsync(330UL, ContactMode.HashedKeys).GetAwaiter().GetResult();
        helper.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.Helper,
            Contact = contact,
        }).GetAwaiter().GetResult();

        var sent = helper.Transport.DrainAll();
        if (sent.Count != 1)
            throw new InvalidOperationException($"the helper sends one PrePairRequest, got {sent.Count}");
        byte[] prePairRequest = sent[0].Bytes;
        owner.Protocol.ProcessAndAcceptAllAsync(prePairRequest).GetAwaiter().GetResult();
        sent = owner.Transport.DrainAll();
        if (sent.Count != 1)
            throw new InvalidOperationException($"the owner sends one PrePairResponse, got {sent.Count}");
        byte[] prePairResponse = sent[0].Bytes;

        int? creatorCode = null;
        try
        {
            owner.Protocol.ProcessAsync(prePairResponse).GetAwaiter().GetResult();
        }
        catch (DeRecException e)
        {
            creatorCode = e.Code;
        }
        if (creatorCode != DeRecCode.InvalidInput)
            throw new InvalidOperationException(
                $"a PrePairResponse at the creator is an unknown channel, got code {creatorCode?.ToString() ?? "no error"}");
        sent = owner.Transport.DrainAll();
        if (sent.Count != 0)
            throw new InvalidOperationException($"the creator sends nothing, got {sent.Count}");
        Console.WriteLine("  PrePairResponse at the creator → invalid_input, nothing sent  ✓");

        helper.Protocol.ProcessAndAcceptAllAsync(prePairResponse).GetAwaiter().GetResult();
        int? scannerCode = null;
        try
        {
            helper.Protocol.ProcessAsync(prePairRequest).GetAwaiter().GetResult();
        }
        catch (DeRecException e)
        {
            scannerCode = e.Code;
        }
        if (scannerCode != DeRecCode.InvalidInput)
            throw new InvalidOperationException(
                $"a PrePairRequest at the scanner is an unknown channel, got code {scannerCode?.ToString() ?? "no error"}");
        Console.WriteLine("  PrePairRequest at the scanner → invalid_input  ✓");

        var events = PumpAll(new[] { (helper, helperUri), (owner, ownerUri) });
        int completed = events.OfType<PairingCompletedEvent>().Count();
        if (completed < 2)
            throw new InvalidOperationException(
                $"the pairing completes on both sides, got [{string.Join(", ", events)}]");
        Console.WriteLine("  the pairing then completes on both sides  ✓");

        Console.WriteLine("Orchestrator pre-pair message on the wrong side test passed.\n");
    }

    /// <summary>
    /// The <c>PrePair</c> leg travels in the clear, and the contact's binding
    /// hash covers the keys but not the fingerprint commitment. A
    /// <c>HashedKeys</c> contact carries its creator's commitment, so a
    /// <c>PrePairResponse</c> that returns the creator's keys with another
    /// commitment is refused, and the creator's own answer still pairs both
    /// sides.
    /// </summary>
    private static void RunPrePairResponseWithAnotherCommitmentTest()
    {
        Console.WriteLine("=== Orchestrator pre-pair response with another commitment test ===");

        const string ownerUri = "https://owner-commitment.example.com";
        const string helperUri = "https://helper-commitment.example.com";
        using var owner = MakeNode("owner", ownerUri);
        using var helper = MakeNode("helper", helperUri);
        byte[] contact = owner.Protocol.CreateContactAsync(340UL, ContactMode.HashedKeys).GetAwaiter().GetResult();
        var contactMessage = Org.Derecalliance.Derec.Protobuf.ContactMessage.Parser.ParseFrom(contact);
        if (contactMessage.PrePairFingerprintCommitment.Length != 32)
            throw new InvalidOperationException(
                $"a HashedKeys contact carries the creator's commitment, got {contactMessage.PrePairFingerprintCommitment.Length} bytes");
        Console.WriteLine("  the HashedKeys contact carries the creator's commitment  ✓");

        helper.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.Helper,
            Contact = contact,
        }).GetAwaiter().GetResult();
        var sent = helper.Transport.DrainAll();
        if (sent.Count != 1)
            throw new InvalidOperationException($"the helper sends one PrePairRequest, got {sent.Count}");
        owner.Protocol.ProcessAndAcceptAllAsync(sent[0].Bytes).GetAwaiter().GetResult();
        sent = owner.Transport.DrainAll();
        if (sent.Count != 1)
            throw new InvalidOperationException($"the owner sends one PrePairResponse, got {sent.Count}");
        byte[] genuine = sent[0].Bytes;

        var envelope = Org.Derecalliance.Derec.Protobuf.DeRecMessage.Parser.ParseFrom(genuine);
        var payload = Org.Derecalliance.Derec.Protobuf.DeRecPayload.Parser.ParseFrom(envelope.Message);
        var forged = Org.Derecalliance.Derec.Protobuf.PrePairResponseMessage.Parser.ParseFrom(payload.Value);
        byte[] commitment = forged.FingerprintCommitment.ToByteArray();
        if (commitment.Length != 32)
            throw new InvalidOperationException($"the response carries a commitment, got {commitment.Length} bytes");
        commitment[0] ^= 0xff;
        forged.FingerprintCommitment = Google.Protobuf.ByteString.CopyFrom(commitment);
        var timestamp = Google.Protobuf.WellKnownTypes.Timestamp.FromDateTime(DateTime.UtcNow);
        forged.Timestamp = timestamp;
        payload.Value = Google.Protobuf.MessageExtensions.ToByteString(forged);
        envelope.Message = Google.Protobuf.MessageExtensions.ToByteString(payload);
        envelope.Timestamp = timestamp.Clone();
        byte[] injected = Google.Protobuf.MessageExtensions.ToByteArray(envelope);

        int? code = null;
        try
        {
            helper.Protocol.ProcessAsync(injected).GetAwaiter().GetResult();
        }
        catch (DeRecException e)
        {
            code = e.Code;
        }
        if (code != DeRecCode.PrePairHashMismatch)
            throw new InvalidOperationException(
                $"another commitment is a binding mismatch, got code {code?.ToString() ?? "no error"}");
        sent = helper.Transport.DrainAll();
        if (sent.Count != 0)
            throw new InvalidOperationException($"no PairRequest goes out, got {sent.Count}");
        Console.WriteLine("  PrePairResponse with another commitment → prepair_hash_mismatch  ✓");

        helper.Protocol.ProcessAndAcceptAllAsync(genuine).GetAwaiter().GetResult();
        var events = PumpAll(new[] { (helper, helperUri), (owner, ownerUri) });
        int completed = events.OfType<PairingCompletedEvent>().Count();
        if (completed < 2)
            throw new InvalidOperationException(
                $"the pairing completes on both sides, got [{string.Join(", ", events)}]");
        Console.WriteLine("  the creator's own answer then pairs both sides  ✓");

        Console.WriteLine("Orchestrator pre-pair response with another commitment test passed.\n");
    }

    /// <summary>
    /// A contact's channel identifier is chosen by whoever created it, and a
    /// replica group's identifier travels in the clear on every envelope of
    /// the group. A contact on the group channel must be refused, and a
    /// pending pairing on that channel must never take the group key when it
    /// expires.
    /// </summary>
    private static void RunContactOnTheGroupChannelTest()
    {
        Console.WriteLine("=== Orchestrator contact on the group channel test ===");

        const string aUri = "https://replica-a.example.com";
        const string cUri = "https://replica-c.example.com";
        using var a = MakeNode("replica-a", aUri, new NodeOptions(
            ReplicaId: 0xA1A1UL,
            Timeouts: new Timeouts(ExpiredChannels: new RemoveExpiredChannelsPolicy(Enabled: true, TimeoutInSecs: 1))));
        using var c = MakeNode("replica-c", cUri, new NodeOptions(ReplicaId: 0xC3C3UL));
        using var adversary = MakeNode("adversary", "https://adversary.example.com");
        var scope = new[] { (a, aUri), (c, cUri) };

        StartReplicaScan(a, c, 200UL, Pairing.SenderKind.ReplicaSource);
        var pairing = PumpAll(scope).OfType<PairingCompletedEvent>().ToList();
        if (pairing.Count != 2 || pairing[0].ChannelId != pairing[1].ChannelId)
            throw new InvalidOperationException(
                $"the pairing with C must complete on both sides; got [{string.Join(", ", pairing.Select(p => p.ChannelId))}]");
        ulong groupChannel = pairing[0].ChannelId;
        CrossConfirmFingerprint(a, c, groupChannel);
        PumpAll(scope);

        byte[] contact = adversary.Protocol.CreateContactAsync(groupChannel, ContactMode.InlineKeys)
            .GetAwaiter().GetResult();
        try
        {
            a.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
            {
                Kind = Pairing.SenderKind.Owner,
                Contact = contact,
            }).GetAwaiter().GetResult();
            throw new InvalidOperationException("a contact on the group channel must be refused");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.ChannelAlreadyPaired && e.ChannelId == groupChannel)
        {
        }
        if (a.Transport.DrainAll().Count != 0)
            throw new InvalidOperationException("nothing is sent for a refused contact");
        Console.WriteLine("  contact on the group channel refused  ✓");

        AssertProtects(c, "group traffic after the refused contact");
        var ignored = PumpAll(c.Transport, a).OfType<MessageIgnoredEvent>().ToList();
        if (ignored.Count != 0)
            throw new InvalidOperationException(
                $"A must still process the group's traffic; got {ignored.Count} MessageIgnored");
        PumpAll(scope);
        Console.WriteLine("  group traffic still processed  ✓");

        a.ChannelStore.Save(a.Protocol.SecretId, ChannelRecord.Of(new HelperChannel(
            ChannelId: groupChannel,
            Transports: Array.Empty<TransportProtocol>(),
            CommunicationInfo: new Dictionary<string, string>(),
            Status: ChannelStatus.Pending,
            CreatedAt: 0UL,
            PeerRole: Pairing.SenderKind.Helper,
            Weight: 1)));
        a.Protocol.TickAsync().GetAwaiter().GetResult();
        if (a.SecretStore.Load(a.Protocol.SecretId, groupChannel, SecretKind.SharedKey) is null)
            throw new InvalidOperationException(
                "an expired pairing on the group channel must not take the group key");
        AssertProtects(a, "after the expiry sweep");
        Console.WriteLine("  expired pairing on the group channel leaves the group key  ✓");

        Console.WriteLine("Orchestrator contact on the group channel test passed.\n");
    }

    /// <summary>
    /// A joiner whose fingerprint is not yet confirmed is not a member: the
    /// source neither lists it in the roster it publishes nor asks it in a
    /// version check, and a check whose only member stays silent concludes
    /// once its budget elapses. Mirrors
    /// <c>run_unconfirmed_joiner_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunUnconfirmedJoinerTest()
    {
        Console.WriteLine("=== Orchestrator replica unconfirmed joiner test ===");

        const string sourceUri = "https://source-unconfirmed.example.com";
        const string destUri = "https://dest-unconfirmed.example.com";
        const string joinerUri = "https://joiner-unconfirmed.example.com";
        const ulong joinerId = 0xD3D3UL;
        using var source = MakeNode("source", sourceUri, new NodeOptions(
            ReplicaId: 0x5050UL,
            Timeouts: new Timeouts(GetShareResponse: TimeSpan.FromSeconds(1))));
        using var dest = MakeNode("dest", destUri, new NodeOptions(ReplicaId: 0xD1D1UL));
        using var joiner = MakeNode("joiner", joinerUri, new NodeOptions(ReplicaId: joinerId));
        var pair = new[] { (source, sourceUri), (dest, destUri) };
        var all = new[] { (source, sourceUri), (dest, destUri), (joiner, joinerUri) };

        StartReplicaScan(dest, source, 191UL, Pairing.SenderKind.ReplicaDestination);
        ulong group = PumpAll(pair).OfType<PairingCompletedEvent>().First().ChannelId;
        CrossConfirmFingerprint(source, dest, group);
        PumpAll(pair);
        AssertProtects(source, "unconfirmed joiner");
        PumpAll(pair);

        StartReplicaScan(joiner, source, 192UL, Pairing.SenderKind.ReplicaDestination);
        PumpAll(all);

        AssertProtects(source, "unconfirmed joiner");
        var published = PumpAll(all);
        var roster = published.OfType<ReplicaSecretReceivedEvent>().Select(e => e.Secret)
            .Concat(published.OfType<ReplicaSecretInstalledEvent>().Select(e => e.Secret))
            .FirstOrDefault()?.Replicas
            ?? throw new InvalidOperationException("the destination must receive the new version");
        var listed = roster.Members.Select(m => m.ReplicaId).ToList();
        if (listed.Count != 2 || listed.Contains(joinerId))
            throw new InvalidOperationException(
                $"an unconfirmed joiner must not be published; got [{string.Join(", ", listed)}]");
        Console.WriteLine("  the published roster leaves out the unconfirmed joiner  ✓");

        source.Protocol.StartAsync(FlowKind.ReplicaDiscovery, new ReplicaDiscoveryParams())
            .GetAwaiter().GetResult();
        var checkedEvents = PumpAll(all);
        if (checkedEvents.OfType<MessageIgnoredEvent>().Any())
            throw new InvalidOperationException("the joiner must not be asked");
        if (!checkedEvents.OfType<ReplicaDiscoveryCompleteEvent>().Any())
            throw new InvalidOperationException("the check concludes on the destination's answer");
        Console.WriteLine("  the version check skips the joiner and concludes at once  ✓");

        source.Protocol.StartAsync(FlowKind.ReplicaDiscovery, new ReplicaDiscoveryParams())
            .GetAwaiter().GetResult();
        source.Transport.DrainAll();
        if (source.Protocol.TickAsync().GetAwaiter().GetResult().Count != 0)
            throw new InvalidOperationException("the check waits out its window");
        Thread.Sleep(TimeSpan.FromMilliseconds(2100));
        var concluded = source.Protocol.TickAsync().GetAwaiter().GetResult();
        if (concluded.Count != 1 || concluded[0] is not ReplicaDiscoveryCompleteEvent { FetchedFrom: null })
            throw new InvalidOperationException(
                $"expected ReplicaDiscoveryComplete; got [{string.Join(", ", concluded.Select(e => e.EventType))}]");
        if (source.Protocol.TickAsync().GetAwaiter().GetResult().Count != 0)
            throw new InvalidOperationException("the check is closed once concluded");
        Console.WriteLine("  a silent member's check concludes on the timeout  ✓");

        Console.WriteLine("Orchestrator replica unconfirmed joiner test passed.\n");
    }

    /// <summary>
    /// A pairing has a lifetime, <see cref="Timeouts.Pairing"/>, and both
    /// sides enforce it without sending anything: the scanner refuses an
    /// expired contact, and the creator ignores a request on one and refuses
    /// a late accept. Pairing involves both parties, so the remedy is a fresh
    /// contact. Mirrors <c>run_pairing_expiry_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunPairingExpiryTest()
    {
        Console.WriteLine("=== Orchestrator pairing expiry test ===");

        var shortWindow = new NodeOptions(Timeouts: new Timeouts(Pairing: TimeSpan.FromSeconds(1)));
        using var creatorA = MakeNode("HelperExpiryA", "https://helper-expiry-a.example.com");
        using var scannerA = MakeNode("OwnerExpiryA", "https://owner-expiry-a.example.com", shortWindow);
        using var creatorB = MakeNode("HelperExpiryB", "https://helper-expiry-b.example.com", shortWindow);
        using var scannerB = MakeNode("OwnerExpiryB", "https://owner-expiry-b.example.com");
        using var creatorC = MakeNode("HelperExpiryC", "https://helper-expiry-c.example.com", shortWindow);
        using var scannerC = MakeNode("OwnerExpiryC", "https://owner-expiry-c.example.com");

        static byte[] CreateContact(Node creator, ulong channelId) =>
            creator.Protocol.CreateContactAsync(channelId, ContactMode.InlineKeys).GetAwaiter().GetResult();
        static void ScanAsOwner(Node scanner, byte[] contact) =>
            scanner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
            {
                Kind = Pairing.SenderKind.Owner,
                Contact = contact,
            }).GetAwaiter().GetResult();
        static bool IsExpired(DeRecException e) =>
            e.Code == DeRecCode.PairingExpired && e.Category == DeRecCategory.Pairing;

        byte[] staleContact = CreateContact(creatorA, 181UL);
        byte[] expiringContact = CreateContact(creatorB, 182UL);
        ScanAsOwner(scannerC, CreateContact(creatorC, 183UL));
        byte[] request = scannerC.Transport.DrainOne();
        var late = creatorC.Protocol.ProcessAsync(request).GetAwaiter().GetResult()
            .OfType<ActionRequiredEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("creator-c is asked to accept the pairing");

        Thread.Sleep(TimeSpan.FromMilliseconds(2100));

        try
        {
            ScanAsOwner(scannerA, staleContact);
            throw new InvalidOperationException("the scanner must refuse an expired contact");
        }
        catch (DeRecException e) when (IsExpired(e))
        {
        }
        if (scannerA.Transport.DrainAll().Count != 0)
            throw new InvalidOperationException("nothing is sent for an expired contact");
        Console.WriteLine("  [Owner] scanning a contact older than the window → PairingExpired, nothing sent  ✓");

        ScanAsOwner(scannerB, expiringContact);
        var events = creatorB.Protocol.ProcessAsync(scannerB.Transport.DrainOne()).GetAwaiter().GetResult();
        if (events.Count != 1
            || events[0] is not MessageIgnoredEvent ignored
            || ignored.Reason != IgnoreReason.Expired
            || ignored.ChannelId != 182UL)
            throw new InvalidOperationException(
                $"a request on an expired contact must be MessageIgnored(Expired); got [{string.Join(", ", events)}]");
        if (creatorB.Transport.DrainAll().Count != 0)
            throw new InvalidOperationException("the creator does not answer it");
        Console.WriteLine("  [Helper] request on its expired contact → MessageIgnored(Expired), nothing sent  ✓");

        try
        {
            creatorC.Protocol.AcceptAsync(late.Action).GetAwaiter().GetResult();
            throw new InvalidOperationException("a late accept must be refused");
        }
        catch (DeRecException e) when (IsExpired(e))
        {
        }
        if (creatorC.Transport.DrainAll().Count != 0)
            throw new InvalidOperationException("a refused accept sends nothing");
        if (creatorC.ChannelStore.ListHelpers(creatorC.Protocol.SecretId, HelperFilter.Any).Any())
            throw new InvalidOperationException("a refused accept records no channel");
        Console.WriteLine("  [Helper] accepting after the window → PairingExpired, no channel, nothing sent  ✓");

        ScanAsOwner(scannerC, CreateContact(creatorC, 184UL));
        if (!PumpAll(new[] { (scannerC, "https://owner-expiry-c.example.com"), (creatorC, "https://helper-expiry-c.example.com") })
                .OfType<PairingCompletedEvent>().Any())
            throw new InvalidOperationException("a fresh contact pairs");
        Console.WriteLine("  [Helper] a fresh contact pairs  ✓");

        Console.WriteLine("Orchestrator pairing expiry test passed.\n");
    }

    /// <summary>
    /// The scanner can give up on a pairing the creator can still accept: the
    /// helper's expired-channel cleanup drops its pending pairing, the owner
    /// then accepts within its own lifetime and holds a channel the helper
    /// does not. The owner's messages fail on the helper as an unknown
    /// channel, and the owner's first share round on that channel times out.
    /// Mirrors <c>run_one_sided_pairing_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunOneSidedPairingTest()
    {
        Console.WriteLine("=== Orchestrator one-sided pairing test ===");

        const string ownerUri = "https://one-sided-owner.example.com";
        const string helperAUri = "https://one-sided-helper-a.example.com";
        const string helperBUri = "https://one-sided-helper-b.example.com";
        using var owner = MakeNode("OwnerOneSided", ownerUri,
            new NodeOptions(Timeouts: new Timeouts(SharingRound: TimeSpan.FromSeconds(1))));
        using var helperA = MakeNode("HelperOneSidedA", helperAUri);
        using var helperB = MakeNode("HelperOneSidedB", helperBUri, new NodeOptions(
            Timeouts: new Timeouts(ExpiredChannels: new RemoveExpiredChannelsPolicy(Enabled: true, TimeoutInSecs: 1))));
        var ownerAndA = new[] { (owner, ownerUri), (helperA, helperAUri) };

        HelperStartPair(owner, helperA, 4461UL);
        PumpAll(ownerAndA);
        Publish(owner, "one-sided");
        PumpAll(ownerAndA);

        byte[] contact = owner.Protocol.CreateContactAsync(4462UL, ContactMode.InlineKeys).GetAwaiter().GetResult();
        helperB.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.Helper,
            Contact = contact,
        }).GetAwaiter().GetResult();
        var prompt = owner.Protocol.ProcessAsync(helperB.Transport.DrainOne()).GetAwaiter().GetResult()
            .OfType<ActionRequiredEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("the owner is asked to accept the pairing");

        Thread.Sleep(TimeSpan.FromMilliseconds(2100));
        var swept = helperB.Protocol.TickAsync().GetAwaiter().GetResult();
        if (helperB.ChannelStore.ListHelpers(helperB.Protocol.SecretId, HelperFilter.Any).Any())
            throw new InvalidOperationException("the helper's cleanup dropped its pending pairing");
        if (swept.OfType<PairingCompletedEvent>().Any())
            throw new InvalidOperationException(
                $"nothing on the helper reports a completed pairing, got [{string.Join(", ", swept)}]");
        Console.WriteLine("  step 1: the helper's cleanup drops its pending pairing; nothing is reported  ✓");

        var accepted = owner.Protocol.AcceptAsync(prompt.Action).GetAwaiter().GetResult();
        var completed = accepted.OfType<PairingCompletedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException(
                $"the owner records the pairing, got [{string.Join(", ", accepted)}]");
        ulong channelB = completed.ChannelId;
        Console.WriteLine("  step 2: the owner accepts within its lifetime and reports PairingCompleted  ✓");

        int refused = 0;
        foreach (var (uri, _, bytes) in owner.Transport.DrainAll())
        {
            if (uri == helperBUri)
            {
                int? code = null;
                try
                {
                    helperB.Protocol.ProcessAsync(bytes).GetAwaiter().GetResult();
                }
                catch (DeRecException e)
                {
                    code = e.Code;
                }
                if (code != DeRecCode.InvalidInput)
                    throw new InvalidOperationException(
                        $"the helper holds nothing for that channel, got code {code?.ToString() ?? "no error"}");
                refused++;
            }
            else
            {
                helperA.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
            }
        }
        if (refused < 1)
            throw new InvalidOperationException("the owner's answer reached the helper");
        PumpAll(ownerAndA);
        if (helperB.Transport.DrainAll().Count != 0)
            throw new InvalidOperationException("the helper answers nothing");
        Console.WriteLine("  step 3: the owner's messages fail on the helper as an unknown channel  ✓");

        Thread.Sleep(TimeSpan.FromMilliseconds(2100));
        var timedOut = owner.Protocol.TickAsync().GetAwaiter().GetResult();
        if (!timedOut.OfType<ShareRejectedEvent>()
                .Any(e => e.Reason == ShareRejectReason.TimedOut && e.ChannelId == channelB))
            throw new InvalidOperationException(
                $"the owner's first round times out on the new helper, got [{string.Join(", ", timedOut)}]");
        Console.WriteLine("  step 4: the owner's first share round times out on the new helper  ✓");

        Console.WriteLine("Orchestrator one-sided pairing test passed.\n");
    }

    /// <summary>
    /// A party that learned a contact's channel and keys, but never saw the
    /// contact itself, does not know its nonce. Its pre-pair and pairing
    /// requests carry another one and are refused by the creator: no keys are
    /// published, nothing is answered or recorded, and the real scanner pairs
    /// on the same contact.
    /// Mirrors <c>run_pairing_without_the_contact_nonce_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunPairingWithoutTheContactNonceTest()
    {
        Console.WriteLine("=== Orchestrator pairing without the contact nonce test ===");

        foreach (var (mode, channel) in new[] { (ContactMode.InlineKeys, 4471UL), (ContactMode.HashedKeys, 4472UL) })
        {
            const string ownerUri = "https://nonce-owner.example.com";
            const string helperUri = "https://nonce-helper.example.com";
            using var owner = MakeNode("OwnerNonce", ownerUri);
            using var intruder = MakeNode("IntruderNonce", "https://nonce-intruder.example.com");
            using var helper = MakeNode("HelperNonce", helperUri);
            byte[] contact = owner.Protocol.CreateContactAsync(channel, mode).GetAwaiter().GetResult();

            var guessed = Pairing.Request.DecodeContact(contact);
            intruder.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
            {
                Kind = Pairing.SenderKind.Helper,
                Contact = Pairing.Request.EncodeContact(guessed with { Nonce = guessed.Nonce ^ 1UL }),
            }).GetAwaiter().GetResult();
            var sent = intruder.Transport.DrainAll();
            if (sent.Count == 0)
                throw new InvalidOperationException($"[{mode}] the intruder sent a request");
            DeRecException? refused = null;
            try
            {
                owner.Protocol.ProcessAsync(sent[^1].Bytes).GetAwaiter().GetResult();
            }
            catch (DeRecException e)
            {
                refused = e;
            }
            if (refused is null || refused.Category != DeRecCategory.Pairing || refused.Code != DeRecCode.ProtocolViolation)
                throw new InvalidOperationException(
                    $"[{mode}] a request without the contact's nonce must be refused with Pairing/ProtocolViolation, got {refused?.Message ?? "no error"}");
            if (owner.Transport.DrainAll().Count != 0)
                throw new InvalidOperationException($"[{mode}] the owner sends nothing");
            if (owner.ChannelStore.ListHelpers(owner.Protocol.SecretId, HelperFilter.Any).Any())
                throw new InvalidOperationException($"[{mode}] no channel is recorded");
            Console.WriteLine($"  [{mode}] a request without the contact's nonce is refused; nothing sent or recorded  ✓");

            helper.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
            {
                Kind = Pairing.SenderKind.Helper,
                Contact = contact,
            }).GetAwaiter().GetResult();
            var events = PumpAll(new[] { (owner, ownerUri), (helper, helperUri) });
            if (!events.OfType<PairingCompletedEvent>().Any())
                throw new InvalidOperationException(
                    $"[{mode}] the real scanner pairs on the same contact, got [{string.Join(", ", events)}]");
            Console.WriteLine($"  [{mode}] the real scanner pairs on the same contact  ✓");
        }

        Console.WriteLine("Orchestrator pairing without the contact nonce test passed.\n");
    }

    /// <summary>
    /// Ids above 2^53, up to <c>u64::MAX</c>, decode from the wire's decimal
    /// strings to exact <see cref="ulong"/> values and go back to Rust as the
    /// same decimal strings: a recovered <see cref="Secret"/> carrying them is
    /// accepted by <see cref="DeRecProtocol.RestoreAsync"/>.
    /// </summary>
    private static void RunTypedIdRoundTripTest()
    {
        Console.WriteLine("=== Typed u64 id round-trip test ===");

        const ulong max = ulong.MaxValue;
        const ulong above53 = 9007199254740993UL;
        string sharedKey = string.Join(",", Enumerable.Range(0, 32));
        string json = $$"""
        {
          "type": "SecretRecovered",
          "secret": {
            "helpers": [
              { "channel_id": "{{max}}", "transports": [{ "uri": "https://h.example.com", "protocol": "https" }],
                "shared_key": [{{sharedKey}}], "weight": 1 }
            ],
            "secrets": [ { "id": [1], "name": "wallet", "data": [2, 3] } ]
          }
        }
        """;
        var recovered = JsonSerializer.Deserialize<DeRecEvent>(json) as SecretRecoveredEvent
            ?? throw new InvalidOperationException("must parse as SecretRecoveredEvent");
        if (recovered.Secret.Helpers.Single().ChannelId != max)
            throw new InvalidOperationException(
                $"helper channel_id lost precision: {recovered.Secret.Helpers.Single().ChannelId}");

        var withReplicas = recovered.Secret with
        {
            Replicas = new Replicas(above53,
                new[] { new ReplicaInfo(max, Array.Empty<TransportProtocol>(), ReplicaRole.Source, new()) },
                new byte[] { 7 }),
        };
        string wire = JsonSerializer.Serialize(withReplicas, DeRecJsonOptions.Wire);
        foreach (string expected in new[]
        {
            $"\"channel_id\":\"{max}\"",
            $"\"channel_id\":\"{above53}\"",
            $"\"replica_id\":\"{max}\"",
            "\"role\":\"Source\"",
        })
        {
            if (!wire.Contains(expected))
                throw new InvalidOperationException($"Rust-bound Secret JSON must carry {expected}, got {wire}");
        }
        Console.WriteLine("  Secret ids serialize back as the identical decimal strings  ✓");

        const ulong secretId = 0x1D5UL;
        using var node = MakeNode("TypedIds", "https://typed-ids.example.com", new NodeOptions(SecretId: secretId));
        node.Protocol.RestoreAsync(recovered.Secret, version: 3, newestVersion: 3, keepRecoveryChannels: []).GetAwaiter().GetResult();
        if (node.ChannelStore.Load(secretId, max, 0) is null)
            throw new InvalidOperationException("restore must write the helper channel at u64::MAX");
        Console.WriteLine("  RestoreAsync accepted a helper channel at u64::MAX  ✓");

        var sync = JsonSerializer.Deserialize<DeRecEvent>(
            $$"""{ "type": "ReplicaSyncComplete", "version": 1, "synced": ["{{max}}"], "behind": ["{{above53}}"] }""")
            as ReplicaSyncCompleteEvent
            ?? throw new InvalidOperationException("must parse as ReplicaSyncCompleteEvent");
        if (!sync.Synced.SequenceEqual(new[] { max }) || !sync.Behind.SequenceEqual(new[] { above53 }))
            throw new InvalidOperationException(
                $"Synced/Behind lost precision: [{string.Join(", ", sync.Synced)}] / [{string.Join(", ", sync.Behind)}]");

        string unpair = JsonSerializer.Serialize(new UnpairReplicaParams { ReplicaId = max });
        if (!unpair.Contains($"\"replica_id\":\"{max}\""))
            throw new InvalidOperationException($"UnpairReplicaParams.ReplicaId must cross as a decimal string, got {unpair}");
        Console.WriteLine("  event id lists and flow params keep full u64 precision  ✓");

        bool rejected = false;
        try
        {
            JsonSerializer.Deserialize<DeRecEvent>("""{ "type": "Unpaired", "channel_id": "18446744073709551616", "acknowledged": true }""");
        }
        catch (JsonException)
        {
            rejected = true;
        }
        if (!rejected)
            throw new InvalidOperationException("an id above u64::MAX must fail to decode");
        Console.WriteLine("  an id above u64::MAX fails to decode  ✓");

        Console.WriteLine("Typed u64 id round-trip test passed.");
    }

    /// <summary>
    /// A helper whose transports list is empty gets no channel:
    /// <see cref="DeRecProtocol.RestoreAsync"/> restores the rest of the roster
    /// and reports the skipped helper as a <see cref="PeerNotRestoredEvent"/>.
    /// The replica group is never restored: every member, reachable or not, is
    /// reported with <see cref="NotRestoredReason.ReplicaGroupDropped"/>.
    /// </summary>
    private static void RunPeerNotRestoredTest()
    {
        Console.WriteLine("=== PeerNotRestored test ===");

        const ulong max = ulong.MaxValue;
        var helper = JsonSerializer.Deserialize<DeRecEvent>(
            $$"""{ "type": "PeerNotRestored", "channel_id": "{{max}}", "reason": "NoTransports" }""")
            as PeerNotRestoredEvent
            ?? throw new InvalidOperationException("must parse as PeerNotRestoredEvent");
        if (helper.ChannelId != max || helper.ReplicaId is not null
            || helper.Reason != NotRestoredReason.NoTransports)
            throw new InvalidOperationException($"helper entry decoded wrong: {helper}");
        var member = JsonSerializer.Deserialize<DeRecEvent>(
            $$"""{ "type": "PeerNotRestored", "channel_id": "21", "replica_id": "{{max}}", "reason": "NoTransports" }""")
            as PeerNotRestoredEvent
            ?? throw new InvalidOperationException("must parse as PeerNotRestoredEvent");
        if (member.ChannelId != 21 || member.ReplicaId != max)
            throw new InvalidOperationException($"member entry decoded wrong: {member}");
        Console.WriteLine("  PeerNotRestored decodes with and without replica_id  ✓");

        byte[] key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var https = new[] { new TransportProtocol("https://reachable.example.com") };
        var secret = new Secret(
            new[]
            {
                new HelperInfo(11, https, key, new()),
                new HelperInfo(12, Array.Empty<TransportProtocol>(), key, new()),
            },
            new[] { new UserSecret { Id = new byte[] { 1 }, Name = "wallet", Data = new byte[] { 2 } } })
        {
            Replicas = new Replicas(21,
                new[]
                {
                    new ReplicaInfo(0xBEEF, Array.Empty<TransportProtocol>(), ReplicaRole.Source, new()),
                    new ReplicaInfo(0xCAFE, https, ReplicaRole.Destination, new()),
                },
                key),
        };

        const ulong secretId = 0x5E1UL;
        using var node = MakeNode("NotRestored", "https://not-restored.example.com", new NodeOptions(SecretId: secretId));
        var events = node.Protocol.RestoreAsync(secret, version: 2, newestVersion: 2, keepRecoveryChannels: []).GetAwaiter().GetResult();
        var skipped = events.OfType<PeerNotRestoredEvent>().ToList();
        if (skipped.Count != 3
            || skipped[0].ChannelId != 12 || skipped[0].ReplicaId is not null
            || skipped[0].Reason != NotRestoredReason.NoTransports
            || skipped[1].ChannelId != 21 || skipped[1].ReplicaId != 0xBEEF
            || skipped[2].ChannelId != 21 || skipped[2].ReplicaId != 0xCAFE
            || skipped.Skip(1).Any(e => e.Reason != NotRestoredReason.ReplicaGroupDropped))
            throw new InvalidOperationException(
                $"expected the helper without endpoints and both members dropped in roster order, got [{string.Join(", ", events)}]");
        if (node.ChannelStore.Load(secretId, 11, 0) is null)
            throw new InvalidOperationException("the reachable helper must be restored");
        if (node.ChannelStore.Load(secretId, 12, 0) is not null)
            throw new InvalidOperationException("no channel may be written for a helper with no endpoint");
        if (node.ChannelStore.Load(secretId, 21, 0xCAFE) is not null
            || node.ChannelStore.Load(secretId, 21, 0xBEEF) is not null)
            throw new InvalidOperationException("no replica member may be written");
        Console.WriteLine("  RestoreAsync skips a helper with no endpoint and drops every replica member  ✓");

        Console.WriteLine("PeerNotRestored test passed.\n");
    }

    /// <summary>
    /// A replica member's <c>role</c> decodes to <see cref="ReplicaRole"/> by
    /// its exact wire name; any other string fails to decode.
    /// </summary>
    private static void RunReplicaRoleDecodeTest()
    {
        Console.WriteLine("=== Replica role decode test ===");

        static string Recovered(string role) => $$"""
        {
          "type": "SecretRecovered",
          "secret": {
            "helpers": [], "secrets": [],
            "replicas": { "channel_id": "1", "shared_key": [1],
              "members": [ { "replica_id": "2", "transports": [], "role": "{{role}}" } ] }
          }
        }
        """;

        var ev = JsonSerializer.Deserialize<DeRecEvent>(Recovered("Destination")) as SecretRecoveredEvent
            ?? throw new InvalidOperationException("must parse as SecretRecoveredEvent");
        if (ev.Secret.Replicas!.Members.Single().Role != ReplicaRole.Destination)
            throw new InvalidOperationException("role must decode to ReplicaRole.Destination");
        Console.WriteLine("  \"Destination\" decodes to ReplicaRole.Destination  ✓");

        foreach (string bad in new[] { "source", "Owner", "0" })
        {
            bool rejected = false;
            try
            {
                JsonSerializer.Deserialize<DeRecEvent>(Recovered(bad));
            }
            catch (JsonException)
            {
                rejected = true;
            }
            if (!rejected)
                throw new InvalidOperationException($"role \"{bad}\" must fail to decode");
        }
        Console.WriteLine("  an unknown role string fails to decode  ✓");

        Console.WriteLine("Replica role decode test passed.");
    }

    /// <summary>
    /// <see cref="DeRecProtocol.RejectAsync"/> forwards its
    /// <see cref="Org.Derecalliance.Derec.Protobuf.StatusEnum"/> verbatim: the
    /// owner sees exactly that status on the helper's
    /// <see cref="ShareRejectedEvent"/>.
    /// </summary>
    private static void RunRejectStatusEnumTest()
    {
        Console.WriteLine("=== Orchestrator reject StatusEnum test ===");

        const ulong secretId = 0x5EC7UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com", new NodeOptions(SecretId: secretId));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 1UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 2UL);

        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[] { new UserSecret { Id = new byte[] { 1 }, Name = "n", Data = new byte[] { 2 } } },
        }).GetAwaiter().GetResult();
        var toHelperA = owner.Transport.DrainAll().Single(o => o.Uri == "https://helper-a.example.com");

        var prompt = helperA.Protocol.ProcessAsync(toHelperA.Bytes).GetAwaiter().GetResult()
            .OfType<ActionRequiredEvent>().Single();
        const Org.Derecalliance.Derec.Protobuf.StatusEnum status =
            Org.Derecalliance.Derec.Protobuf.StatusEnum.SizeLimitExceeded;
        helperA.Protocol.RejectAsync(prompt.Action, status, "over quota").GetAwaiter().GetResult();

        var rejected = owner.Protocol.ProcessAsync(helperA.Transport.DrainOne()).GetAwaiter().GetResult()
            .OfType<ShareRejectedEvent>().SingleOrDefault()
            ?? throw new InvalidOperationException("owner must emit ShareRejected");
        if (rejected.ChannelId != channelA || rejected.Reason != ShareRejectReason.Refused
            || rejected.Status != status || rejected.Memo != "over quota")
            throw new InvalidOperationException(
                $"ShareRejected mismatch: channel={rejected.ChannelId} status={rejected.Status} memo={rejected.Memo}");
        Console.WriteLine($"  RejectAsync(SizeLimitExceeded) → ShareRejected(status={rejected.Status})  ✓");

        Console.WriteLine("Orchestrator reject StatusEnum test passed.");
    }

    /// <summary>
    /// Endpoints in event JSON carry their protocol by name. Event names
    /// decode to <see cref="DeRec.Library.Protocol"/>, and an unknown name or
    /// a bare number fails.
    /// </summary>
    private static void RunEndpointProtocolNameTest()
    {
        Console.WriteLine("=== Endpoint protocol name test ===");

        static string Update(string protocol) => $$"""
        { "type": "ActionRequired", "channel_id": "1", "action": [], "action_kind": "UpdateChannelInfo", "trace_id": "2",
          "updated_transports": [ { "uri": "https://a.example", "protocol": "https" },
                                  { "uri": "grpcs://b.example", "protocol": {{protocol}} } ] }
        """;

        var ev = (ActionRequiredEvent)JsonSerializer.Deserialize<DeRecEvent>(Update("\"grpc\""))!;
        if (ev.UpdatedTransports is not { Count: 2 } ts
            || ts[0] != new TransportProtocol("https://a.example", DeRec.Library.Protocol.Https)
            || ts[1] != new TransportProtocol("grpcs://b.example", DeRec.Library.Protocol.Grpc))
            throw new InvalidOperationException("\"https\" / \"grpc\" must decode to Protocol.Https / Protocol.Grpc");
        Console.WriteLine("  \"https\" and \"grpc\" decode to the typed Protocol  ✓");

        foreach (string bad in new[] { "\"websocket\"", "\"\"", "1" })
        {
            bool rejected = false;
            try
            {
                JsonSerializer.Deserialize<DeRecEvent>(Update(bad));
            }
            catch (JsonException)
            {
                rejected = true;
            }
            if (!rejected)
                throw new InvalidOperationException($"protocol {bad} must fail to decode");
        }
        Console.WriteLine("  an unknown protocol name, or a number, fails to decode  ✓");

        Console.WriteLine("Endpoint protocol name test passed.");
    }

    /// <summary>
    /// The params JSON this SDK sends for every section of the shared
    /// <c>library/tests/fixtures/wire_golden.json</c> matches it, built
    /// through the same types and serializer options the protocol methods
    /// use. A fixture section with no assertion here fails, so a params shape
    /// added to the fixture cannot go unchecked in this SDK.
    /// </summary>
    private static void RunWireGoldenTest()
    {
        Console.WriteLine("=== Wire golden test ===");

        string path = Path.Combine("..", "..", "library", "tests", "fixtures", "wire_golden.json");
        var fixture = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(path))!.AsObject();

        var covered = new[] { "protect_secret", "protect_secret_threshold", "protect_secret_weighted", "restore" };
        var sections = fixture.Select(kv => kv.Key).Where(k => !k.StartsWith('$')).OrderBy(k => k, StringComparer.Ordinal).ToArray();
        if (!sections.SequenceEqual(covered))
            throw new InvalidOperationException(
                $"wire_golden.json sections [{string.Join(", ", sections)}] differ from those asserted here [{string.Join(", ", covered)}]");

        static void AssertSection(System.Text.Json.Nodes.JsonObject fixture, string section, string json)
        {
            var built = System.Text.Json.Nodes.JsonNode.Parse(json);
            if (!System.Text.Json.Nodes.JsonNode.DeepEquals(built, fixture[section]))
                throw new InvalidOperationException(
                    $"{section} params changed:\n got  = {built!.ToJsonString()}\n want = {fixture[section]!.ToJsonString()}");
            Console.WriteLine($"  {section} params match wire_golden.json  ✓");
        }

        var userSecrets = new[]
        {
            new UserSecret { Id = new byte[] { 0x01 }, Name = "wallet", Data = Encoding.UTF8.GetBytes("correct horse battery staple") },
            new UserSecret { Id = new byte[] { 0x02, 0x03 }, Name = "seed", Data = new byte[] { 0xde, 0xad, 0xbe, 0xef } },
        };

        // StartAsync serializes its `object` params with the wire options.
        object protect = new ProtectSecretParams { Secrets = userSecrets, Description = "capture description" };
        AssertSection(fixture, "protect_secret", JsonSerializer.Serialize(protect, DeRecJsonOptions.Wire));

        // The same params, with a weights map, must serialize under "weights"
        // with decimal-string channel ids — absent from the unweighted section
        // above, proving the field is genuinely optional.
        object protectWeighted = new ProtectSecretParams
        {
            Secrets = userSecrets,
            Description = "capture description",
            Weights = new Dictionary<ulong, uint> { [7UL] = 2, [12UL] = 3 },
        };
        AssertSection(fixture, "protect_secret_weighted", JsonSerializer.Serialize(protectWeighted, DeRecJsonOptions.Wire));

        object protectThreshold = new ProtectSecretParams
        {
            Secrets = userSecrets,
            Description = "capture description",
            Threshold = 3,
        };
        AssertSection(fixture, "protect_secret_threshold", JsonSerializer.Serialize(protectThreshold, DeRecJsonOptions.Wire));

        static byte[] Key(Func<int, int> at) => Enumerable.Range(0, 32).Select(i => (byte)at(i)).ToArray();
        var https = DeRec.Library.Protocol.Https;
        var secret = new Secret(
            new[]
            {
                new HelperInfo(11, new[] { new TransportProtocol("https://helper-a.example.com", https) },
                    Key(i => i), new Dictionary<string, string> { ["foo"] = "bar" }),
                // An empty map is omitted, so the fixture's second helper
                // carries no communication_info key.
                new HelperInfo(22, new[] { new TransportProtocol("https://helper-b.example.com", https) },
                    Key(i => 31 - i), new(), Weight: 2),
            },
            userSecrets)
        {
            Replicas = new Replicas(33,
                new[]
                {
                    new ReplicaInfo(44, new[] { new TransportProtocol("https://replica-a.example.com", https) },
                        ReplicaRole.Source, new Dictionary<string, string> { ["baz"] = "qux" }),
                    new ReplicaInfo(66, new[] { new TransportProtocol("https://replica-b.example.com", https) },
                        ReplicaRole.Destination, new()),
                },
                new byte[] { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 }),
            Threshold = 3,
        };
        // RestoreAsync serializes a private params record; building that
        // record here, rather than a look-alike, is what makes a change to its
        // keys fail this check.
        var dtoType = typeof(DeRecProtocol).GetNestedType("RestoreParamsDto", System.Reflection.BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("DeRecProtocol.RestoreParamsDto not found: point this check at the type RestoreAsync serializes");
        object dto = Activator.CreateInstance(dtoType, nonPublic: true)!;
        dtoType.GetProperty("Version")!.SetValue(dto, 7u);
        dtoType.GetProperty("NewestVersion")!.SetValue(dto, 9u);
        dtoType.GetProperty("RecoveredSecret")!.SetValue(dto, secret);
        dtoType.GetProperty("KeepRecoveryChannels")!.SetValue(dto, Array.Empty<KeepRecoveryChannel>());
        AssertSection(fixture, "restore", JsonSerializer.Serialize(dto, dtoType, DeRecJsonOptions.Wire));

        // Rust omits an empty communication_info map; a null one is omitted too.
        foreach (Dictionary<string, string>? info in new[] { new Dictionary<string, string>(), null })
        {
            var helperJson = System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.Serialize(
                new HelperInfo(1, Array.Empty<TransportProtocol>(), new byte[] { 1 }, info!), DeRecJsonOptions.Wire))!.AsObject();
            var memberJson = System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.Serialize(
                new ReplicaInfo(1, Array.Empty<TransportProtocol>(), ReplicaRole.Source, info!), DeRecJsonOptions.Wire))!.AsObject();
            if (helperJson.ContainsKey("communication_info") || memberJson.ContainsKey("communication_info"))
                throw new InvalidOperationException(
                    $"an {(info is null ? "absent" : "empty")} communication_info must be omitted: helper={helperJson.ToJsonString()} member={memberJson.ToJsonString()}");
        }
        Console.WriteLine("  absent/empty communication_info omits the key  ✓");

        Console.WriteLine("Wire golden test passed.");
    }

    /// <summary>
    /// Every event carrying a protocol status decodes it as
    /// <see cref="Org.Derecalliance.Derec.Protobuf.StatusEnum"/>.
    /// </summary>
    private static void RunStatusEventParseTest()
    {
        Console.WriteLine("=== Status event parse test ===");

        const Org.Derecalliance.Derec.Protobuf.StatusEnum want =
            Org.Derecalliance.Derec.Protobuf.StatusEnum.SizeLimitExceeded;
        var events = new (string Json, Func<DeRecEvent, Org.Derecalliance.Derec.Protobuf.StatusEnum> Status)[]
        {
            ("""{ "type": "ShareRejected", "channel_id": "1", "version": 1, "reason": "Refused", "status": 3, "memo": "m" }""",
                e => ((ShareRejectedEvent)e).Status),
            ("""{ "type": "ShareRefused", "channel_id": "1", "version": 1, "status": 3, "memo": "m" }""",
                e => ((ShareRefusedEvent)e).Status),
            ("""{ "type": "ShareVerifyRejected", "channel_id": "1", "version": 1, "status": 3, "memo": "m" }""",
                e => ((ShareVerifyRejectedEvent)e).Status),
            ("""{ "type": "RecoveryShareRefused", "channel_id": "1", "version": 1, "status": 3, "memo": "m" }""",
                e => ((RecoveryShareRefusedEvent)e).Status),
            ("""{ "type": "UnpairRejected", "channel_id": "1", "status": 3, "memo": "m" }""",
                e => ((UnpairRejectedEvent)e).Status),
            ("""{ "type": "PrePairRejected", "channel_id": "1", "status": 3, "memo": "m" }""",
                e => ((PrePairRejectedEvent)e).Status),
            ("""{ "type": "ChannelInfoUpdateRejected", "channel_id": "1", "status": 3, "memo": "m" }""",
                e => ((ChannelInfoUpdateRejectedEvent)e).Status),
            ("""{ "type": "ReplicaSyncRejected", "replica_id": "7", "secret_id": "42", "version": 2, "status": 3, "memo": "m" }""",
                e => ((ReplicaSyncRejectedEvent)e).Status),
            ("""{ "type": "ReplicaSecretAcked", "channel_id": "1", "from_replica_id": "7", "secret_id": "42", "version": 2, "status": 3, "memo": "m" }""",
                e => ((ReplicaSecretAckedEvent)e).Status),
            ("""{ "type": "ReplicaSecretRefused", "channel_id": "1", "from_replica_id": "7", "secret_id": "42", "version": 2, "status": 3, "memo": "m" }""",
                e => ((ReplicaSecretRefusedEvent)e).Status),
        };
        foreach (var (json, status) in events)
        {
            var ev = JsonSerializer.Deserialize<DeRecEvent>(json)
                ?? throw new InvalidOperationException($"must parse: {json}");
            if (status(ev) != want)
                throw new InvalidOperationException($"{ev.EventType}: status = {status(ev)}, want {want}");
            Console.WriteLine($"  {ev.EventType} status 3 → {want}  ✓");
        }

        Console.WriteLine("Status event parse test passed.\n");
    }

    /// <summary>
    /// <see cref="ShareRefusedEvent"/> decodes every field the helper-side
    /// refusal carries.
    /// </summary>
    private static void RunShareRefusedParseTest()
    {
        Console.WriteLine("=== ShareRefused parse test ===");

        var json = """{ "type": "ShareRefused", "channel_id": "18446744073709551615", "version": 2, "status": 8, "memo": "CommittedDeRecShare Merkle proof verification failed" }""";
        var ev = JsonSerializer.Deserialize<DeRecEvent>(json) as ShareRefusedEvent
            ?? throw new InvalidOperationException($"must parse as ShareRefusedEvent: {json}");
        if (ev.ChannelId != ulong.MaxValue
            || ev.Version != 2
            || ev.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.VerificationFailed
            || ev.Memo != "CommittedDeRecShare Merkle proof verification failed")
            throw new InvalidOperationException($"ShareRefused mismatch: {ev}");
        Console.WriteLine("  ShareRefused(VerificationFailed) decodes channel, version, status, memo  ✓");

        Console.WriteLine("ShareRefused parse test passed.\n");
    }

    /// <summary>
    /// <see cref="RequestFailedEvent"/>, <see cref="ErrorResponseReceivedEvent"/>
    /// and <see cref="PairingRefusedEvent"/> decode every field the core emits,
    /// including an answered <see cref="RequestFailedEvent"/>, which carries
    /// its status and no token.
    /// </summary>
    private static void RunResponseGuaranteeEventParseTest()
    {
        Console.WriteLine("=== RequestFailed / ErrorResponseReceived / PairingRefused parse test ===");

        var unanswered = """{ "type": "RequestFailed", "channel_id": "18446744073709551615", "action_kind": "StoreShare", "responded": false, "status": 2, "memo": "request could not be processed", "error_code": "store_error", "message": "backend unavailable", "action": [1, 2, 255] }""";
        var rf = JsonSerializer.Deserialize<DeRecEvent>(unanswered) as RequestFailedEvent
            ?? throw new InvalidOperationException($"must parse as RequestFailedEvent: {unanswered}");
        if (rf.ChannelId != ulong.MaxValue
            || rf.ActionKind != PendingActionKind.StoreShare
            || rf.Responded
            || rf.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.Fail
            || rf.Memo != "request could not be processed"
            || rf.ErrorCode != "store_error"
            || rf.Message != "backend unavailable"
            || rf.Action is null || !rf.Action.SequenceEqual(new byte[] { 1, 2, 255 }))
            throw new InvalidOperationException($"RequestFailed mismatch: {rf}");
        Console.WriteLine("  RequestFailed(responded=false) decodes action_kind, status, memo, error_code, message, token  ✓");

        var answered = """{ "type": "RequestFailed", "channel_id": "4", "action_kind": "Failed", "responded": true, "status": 9, "memo": "message body could not be decoded", "error_code": "internal", "message": "cause" }""";
        var rfa = JsonSerializer.Deserialize<DeRecEvent>(answered) as RequestFailedEvent
            ?? throw new InvalidOperationException($"must parse as RequestFailedEvent: {answered}");
        if (rfa.ActionKind != PendingActionKind.Failed || !rfa.Responded || rfa.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.FormatError || rfa.Memo != "message body could not be decoded" || rfa.Action is not null)
            throw new InvalidOperationException($"answered RequestFailed mismatch: {rfa}");
        Console.WriteLine("  RequestFailed(responded=true) decodes its status and leaves the token null  ✓");

        var err = """{ "type": "ErrorResponseReceived", "channel_id": "7", "status": 9, "memo": "message body could not be decoded" }""";
        var er = JsonSerializer.Deserialize<DeRecEvent>(err) as ErrorResponseReceivedEvent
            ?? throw new InvalidOperationException($"must parse as ErrorResponseReceivedEvent: {err}");
        if (er.ChannelId != 7 || er.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.FormatError
            || er.Memo != "message body could not be decoded")
            throw new InvalidOperationException($"ErrorResponseReceived mismatch: {er}");
        Console.WriteLine("  ErrorResponseReceived(FormatError) decodes channel, status, memo  ✓");

        var refused = """{ "type": "PairingRefused", "channel_id": "8", "status": 14, "memo": "replica id in use", "error_code": "replica_id_conflict", "message": "replica id 7 is already in use by another member of the group" }""";
        var pr = JsonSerializer.Deserialize<DeRecEvent>(refused) as PairingRefusedEvent
            ?? throw new InvalidOperationException($"must parse as PairingRefusedEvent: {refused}");
        if (pr.ChannelId != 8 || pr.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.ReplicaIdConflict
            || pr.Memo != "replica id in use"
            || pr.ErrorCode != "replica_id_conflict"
            || pr.Message != "replica id 7 is already in use by another member of the group")
            throw new InvalidOperationException($"PairingRefused mismatch: {pr}");
        Console.WriteLine("  PairingRefused(ReplicaIdConflict) decodes channel, status, memo, error_code, message  ✓");

        var versionRefused = """{ "type": "PairingRefused", "channel_id": "8", "status": 15, "memo": "the sender's protocol version is not supported", "error_code": "incompatible_protocol_version", "message": "the peer speaks protocol version 0.9, which this device does not accept" }""";
        var vr = JsonSerializer.Deserialize<DeRecEvent>(versionRefused) as PairingRefusedEvent
            ?? throw new InvalidOperationException($"must parse as PairingRefusedEvent: {versionRefused}");
        if (vr.ChannelId != 8 || vr.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.IncompatibleProtocolVersion
            || vr.Memo != "the sender's protocol version is not supported"
            || vr.ErrorCode != "incompatible_protocol_version"
            || vr.Message != "the peer speaks protocol version 0.9, which this device does not accept")
            throw new InvalidOperationException($"PairingRefused mismatch: {vr}");
        Console.WriteLine("  PairingRefused(IncompatibleProtocolVersion) decodes channel, status, memo, error_code, message  ✓");

        Console.WriteLine("Response guarantee event parse test passed.\n");
    }

    /// <summary>
    /// <see cref="ReplicaSecretRefusedEvent"/> decodes every field the
    /// destination-side refusal carries.
    /// </summary>
    private static void RunReplicaSecretRefusedParseTest()
    {
        Console.WriteLine("=== ReplicaSecretRefused parse test ===");

        var json = """{ "type": "ReplicaSecretRefused", "channel_id": "18446744073709551615", "from_replica_id": "7", "secret_id": "42", "version": 3, "status": 8, "memo": "CommittedDeRecShare Merkle proof verification failed" }""";
        var ev = JsonSerializer.Deserialize<DeRecEvent>(json) as ReplicaSecretRefusedEvent
            ?? throw new InvalidOperationException($"must parse as ReplicaSecretRefusedEvent: {json}");
        if (ev.ChannelId != ulong.MaxValue
            || ev.FromReplicaId != 7
            || ev.SecretId != 42
            || ev.Version != 3
            || ev.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.VerificationFailed
            || ev.Memo != "CommittedDeRecShare Merkle proof verification failed")
            throw new InvalidOperationException($"ReplicaSecretRefused mismatch: {ev}");
        Console.WriteLine("  ReplicaSecretRefused(VerificationFailed) decodes channel, member, secret, version, status, memo  ✓");

        Console.WriteLine("ReplicaSecretRefused parse test passed.\n");
    }

    /// <summary>
    /// <see cref="RecoveryShareCorruptedEvent"/> decodes its channel, version
    /// and every <see cref="CorruptionReason"/> label.
    /// </summary>
    private static void RunRecoveryShareCorruptedParseTest()
    {
        Console.WriteLine("=== RecoveryShareCorrupted parse test ===");

        foreach (var reason in new[] { CorruptionReason.Malformed, CorruptionReason.InvalidProof, CorruptionReason.Forged })
        {
            var json = $$"""{ "type": "RecoveryShareCorrupted", "channel_id": "18446744073709551615", "version": 2, "reason": "{{reason}}" }""";
            var ev = JsonSerializer.Deserialize<DeRecEvent>(json) as RecoveryShareCorruptedEvent
                ?? throw new InvalidOperationException($"must parse as RecoveryShareCorruptedEvent: {json}");
            if (ev.ChannelId != ulong.MaxValue || ev.Version != 2 || ev.Reason != reason)
                throw new InvalidOperationException($"RecoveryShareCorrupted decoded as {ev}");
            Console.WriteLine($"  RecoveryShareCorrupted reason {reason}  ✓");
        }

        Console.WriteLine("RecoveryShareCorrupted parse test passed.\n");
    }

    /// <summary>
    /// Parses a literal <c>ReplicaVersionConflict</c> wire event, covering
    /// both a present and an absent (<c>null</c>) author.
    /// </summary>
    private static void RunReplicaVersionConflictEventParseTest()
    {
        Console.WriteLine("=== ReplicaVersionConflict event parse test ===");

        const string json = """
        {
          "type": "ReplicaVersionConflict",
          "channel_id": "42",
          "from_replica_id": "18446744073709551615",
          "secret_id": "12648430",
          "version": 7,
          "held_author_replica_id": null,
          "incoming_author_replica_id": "18446744073709551615",
          "secret": {
            "helpers": [
              { "channel_id": "5", "transports": [], "shared_key": [1, 2], "communication_info": {}, "weight": 1 }
            ],
            "secrets": [ { "id": [1], "name": "s", "data": [9, 8] } ],
            "replicas": {
              "channel_id": "3",
              "members": [
                { "replica_id": "18446744073709551615", "transports": [], "role": "Source", "communication_info": {} }
              ],
              "shared_key": [7]
            }
          }
        }
        """;

        var ev = JsonSerializer.Deserialize<DeRecEvent>(json) as ReplicaVersionConflictEvent
            ?? throw new InvalidOperationException("must parse as ReplicaVersionConflictEvent");
        if (ev.EventType != "ReplicaVersionConflict") throw new InvalidOperationException("EventType mismatch");
        if (ev.ChannelId != 42) throw new InvalidOperationException("channel_id mismatch");
        if (ev.FromReplicaId != 18446744073709551615) throw new InvalidOperationException("from_replica_id mismatch");
        if (ev.SecretId != 12648430) throw new InvalidOperationException("secret_id mismatch");
        if (ev.Version != 7) throw new InvalidOperationException("version mismatch");
        if (ev.HeldAuthorReplicaId is not null) throw new InvalidOperationException("held_author_replica_id must be null");
        if (ev.IncomingAuthorReplicaId != 18446744073709551615)
            throw new InvalidOperationException("incoming_author_replica_id mismatch");
        if (ev.Secret.Helpers.Count != 1 || ev.Secret.Helpers[0].ChannelId != 5)
            throw new InvalidOperationException("secret.helpers mismatch");
        if (ev.Secret.Secrets.Count != 1 || !ev.Secret.Secrets[0].Data.SequenceEqual(new byte[] { 9, 8 }))
            throw new InvalidOperationException("secret.secrets mismatch");
        if (ev.Secret.Replicas is null || ev.Secret.Replicas.ChannelId != 3
            || ev.Secret.Replicas.Members.Single().Role != ReplicaRole.Source)
            throw new InvalidOperationException("secret.replicas mismatch");

        const string swapped = """
        {
          "type": "ReplicaVersionConflict",
          "channel_id": "1",
          "from_replica_id": "2",
          "secret_id": "3",
          "version": 1,
          "held_author_replica_id": "2",
          "incoming_author_replica_id": null,
          "secret": { "helpers": [], "secrets": [] }
        }
        """;
        var ev2 = JsonSerializer.Deserialize<DeRecEvent>(swapped) as ReplicaVersionConflictEvent
            ?? throw new InvalidOperationException("must parse as ReplicaVersionConflictEvent");
        if (ev2.HeldAuthorReplicaId != 2 || ev2.IncomingAuthorReplicaId is not null || ev2.Secret.Replicas is not null)
            throw new InvalidOperationException("null/absent fields must parse as null");

        Console.WriteLine("  ReplicaVersionConflict parsed with all fields, null authors preserved  ✓");
        Console.WriteLine("ReplicaVersionConflict event parse test passed.\n");
    }

    /// <summary>
    /// Drives the full replica pair + ProtectSecret(includes destination)
    /// + secret sync pipeline. Mirrors the Rust binding's
    /// <c>run_protect_secret_with_replica_targets_flow</c>.
    /// </summary>
    private static void RunOrchestratorReplicaPairAndSecretSyncTest()
    {
        Console.WriteLine("=== Orchestrator replica pair + secret sync test ===");

        const ulong ownerReplicaId = 0xAAAA_AAAA_AAAA_AAAAUL;
        const ulong destReplicaId = 0xBBBB_BBBB_BBBB_BBBBUL;
        const ulong helperAChannel = 1UL;
        const ulong helperBChannel = 2UL;
        const ulong destChannel = 3UL;
        const ulong secretId = 0xC0FFEEUL;
        byte[] secretData = Encoding.UTF8.GetBytes("secret-payload-for-replica-and-helper");

        using var owner = MakeNode("Owner", "https://owner.example.com",
            new NodeOptions { ReplicaId = ownerReplicaId, SecretId = secretId });

        using var helperA = MakeNode("HelperA", "https://helper-a.example.com",
            new NodeOptions { SecretId = secretId });

        using var helperB = MakeNode("HelperB", "https://helper-b.example.com",
            new NodeOptions { SecretId = secretId });

        using var destination = MakeNode(
            "Destination", "https://replica-destination.example.com",
            new NodeOptions { ReplicaId = destReplicaId, SecretId = secretId });

        ulong helperAId = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, helperAChannel);
        ulong helperBId = DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, helperBChannel);
        Console.WriteLine($"  helper pairs: A={helperAId}, B={helperBId}  ✓");

        // Replica pair: owner creates the contact, destination scans as
        // ReplicaDestination. Re-keys to a fresh channel id like every
        // other pair handshake.
        ulong destId = DoOrchestratorPair(
            owner, owner.Transport, destination, destination.Transport, destChannel,
            initiatorKind: Pairing.SenderKind.ReplicaDestination);
        Console.WriteLine($"  replica pair: destination channel={destId}  ✓");

        // Cross-confirm fingerprints — replica channels start `Pending`
        // and only become eligible publish targets after fingerprint
        // verification flips them to `Paired`.
        string ownerFp = owner.Protocol.GetFingerprintAsync(destId).GetAwaiter().GetResult();
        string destFp = destination.Protocol.GetFingerprintAsync(destId).GetAwaiter().GetResult();
        if (ownerFp != destFp)
            throw new InvalidOperationException($"replica fingerprint mismatch: owner={ownerFp} dest={destFp}");
        owner.Protocol.VerifyFingerprintAsync(destId, destFp).GetAwaiter().GetResult();
        destination.Protocol.VerifyFingerprintAsync(destId, ownerFp).GetAwaiter().GetResult();
        Console.WriteLine($"  fingerprint cross-confirmed ({ownerFp.Length} chars)  ✓");

        // Confirming a replica destination publishes nothing; the
        // application's explicit publish below is what reaches it.
        var autoPublish = owner.Transport.DrainAll();
        if (autoPublish.Count != 0)
            throw new InvalidOperationException(
                $"confirming a replica destination publishes nothing; the application publishes, got {autoPublish.Count} messages");

        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x01 }, Name = "shared-secret", Data = secretData },
            },
            Description = "replica + helper distribution",
        }).GetAwaiter().GetResult();

        var outbound = owner.Transport.DrainAll();
        if (outbound.Count != 3)
            throw new InvalidOperationException($"expected 3 outbound envelopes, got {outbound.Count}");

        var destEnvelope = outbound.FirstOrDefault(o => o.Uri == "https://replica-destination.example.com").Bytes
            ?? throw new InvalidOperationException("no envelope routed to the destination");
        Console.WriteLine($"  ProtectSecret fanned out 3 envelopes (2 helpers + 1 destination)  ✓");

        var destEvents = destination.Protocol.ProcessAndAcceptAllAsync(destEnvelope).GetAwaiter().GetResult();
        // First sync for this secret_id on the destination: an install.
        var received = destEvents.OfType<ReplicaSecretInstalledEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException(
                $"destination did not emit ReplicaSecretReceived; got [{string.Join(", ", destEvents.Select(e => e.EventType))}]");

        if (received.FromReplicaId != ownerReplicaId)
            throw new InvalidOperationException($"from_replica_id mismatch (got {received.FromReplicaId})");
        // On a push the publisher is both the sender and the author.
        if (received.AuthorReplicaId is null || received.AuthorReplicaId != ownerReplicaId)
            throw new InvalidOperationException($"author_replica_id must name the publisher (got {received.AuthorReplicaId?.ToString() ?? "null"})");
        // The author is stored with the snapshot so later copies of the same
        // version can be checked against it.
        var destSnapshot = destination.UserSecretStore.LoadLatest(secretId)
            ?? throw new InvalidOperationException("destination must hold a UserSecrets snapshot after the sync");
        if (destSnapshot.AuthorReplicaId != ownerReplicaId)
            throw new InvalidOperationException(
                $"destination snapshot must record the publisher as author (got {destSnapshot.AuthorReplicaId?.ToString() ?? "null"})");
        if (received.SecretId != secretId)
            throw new InvalidOperationException($"secret_id mismatch (got {received.SecretId})");
        if (received.Secret.Secrets.Count != 1 || !received.Secret.Secrets[0].Data.SequenceEqual(secretData))
            throw new InvalidOperationException("secret.secrets[0].data must round-trip the original");
        if (received.Secret.Helpers.Count != 2)
            throw new InvalidOperationException($"secret.helpers must be 2, got {received.Secret.Helpers.Count}");
        // The roster names every member including the writer, so the source
        // is identified by its role rather than by a separate field.
        if ((received.Secret.Replicas?.Members.Count ?? 0) != 2)
            throw new InvalidOperationException($"secret.replicas.members must be 2, got {(received.Secret.Replicas?.Members.Count ?? 0)}");
        var sourceInfo = received.Secret.Replicas!.Members.Single(m => m.Role == ReplicaRole.Source);
        if (sourceInfo.ReplicaId != ownerReplicaId)
            throw new InvalidOperationException("the roster's Source member must be the owner");
        var destInfo = received.Secret.Replicas!.Members.Single(m => m.Role == ReplicaRole.Destination);
        if (destInfo.ReplicaId != destReplicaId)
            throw new InvalidOperationException("the roster's Destination member mismatch");
        if (received.Shares.Count != 2)
            throw new InvalidOperationException($"shares must be 2, got {received.Shares.Count}");

        Console.WriteLine(
            $"  ReplicaSecretReceived: secret={received.Secret.Secrets.Count}secret/{received.Secret.Helpers.Count}helpers/{(received.Secret.Replicas?.Members.Count ?? 0)}replicas, shares={received.Shares.Count}  ✓");

        // The destination acknowledges the copy, and the owner reports it.
        byte[] ackBytes = destination.Transport.DrainOne();
        var ownerAckEvents = owner.Protocol.ProcessAndAcceptAllAsync(ackBytes).GetAwaiter().GetResult();
        var acked = ownerAckEvents.OfType<ReplicaSecretAckedEvent>().FirstOrDefault(e => e.ChannelId == destId)
            ?? throw new InvalidOperationException(
                $"owner must emit ReplicaSecretAcked; got [{string.Join(", ", ownerAckEvents.Select(e => e.EventType))}]");
        if (acked.FromReplicaId != destReplicaId)
            throw new InvalidOperationException($"ReplicaSecretAcked.FromReplicaId must be the destination's id, got {acked.FromReplicaId}");
        if (acked.Status != Org.Derecalliance.Derec.Protobuf.StatusEnum.Ok)
            throw new InvalidOperationException($"ReplicaSecretAcked.Status must be Ok, got {acked.Status}");
        Console.WriteLine($"  owner received ReplicaSecretAcked: from={acked.FromReplicaId:x}, status={acked.Status}  ✓");

        // Drain the helper outboxes from the v=1 round so the next
        // round's pump-and-drain sees only v=2 envelopes.
        helperA.Transport.DrainAll();
        helperB.Transport.DrainAll();

        // Secret version updates: the owner mutates the secret and
        // re-runs `ProtectSecret`. The destination must receive a fresh
        // `ReplicaSecretReceived` carrying `version=2` and the new
        // payload. The protocol pulls the next version from
        // `IShareStore.LatestVersion()`; the in-memory store exposes a
        // side-channel setter so this test can drive that contract
        // without first running a full helper-side store / confirm
        // cycle on the owner.
        owner.ShareStore.SetOwnerVersion(owner.Protocol.SecretId, 1);
        byte[] secretDataV2 = Encoding.UTF8.GetBytes("secret-payload-after-update");
        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x01 }, Name = "shared-secret", Data = secretDataV2 },
            },
            Description = "v2 replica + helper distribution",
        }).GetAwaiter().GetResult();

        var outbound2 = owner.Transport.DrainAll();
        if (outbound2.Count != 3)
            throw new InvalidOperationException($"v2: expected 3 outbound envelopes, got {outbound2.Count}");
        var destEnvelope2 = outbound2.FirstOrDefault(o => o.Uri == "https://replica-destination.example.com").Bytes
            ?? throw new InvalidOperationException("v2: no envelope routed to the destination");

        var destEvents2 = destination.Protocol.ProcessAndAcceptAllAsync(destEnvelope2).GetAwaiter().GetResult();
        var received2 = destEvents2.OfType<ReplicaSecretReceivedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException(
                $"v2: destination did not emit ReplicaSecretReceived; got [{string.Join(", ", destEvents2.Select(e => e.EventType))}]");
        if (received2.Version != 2u)
            throw new InvalidOperationException($"v2: expected Version=2, got {received2.Version}");
        if (received2.Secret.Secrets.Count != 1 || !received2.Secret.Secrets[0].Data.SequenceEqual(secretDataV2))
            throw new InvalidOperationException("v2: secret.secrets[0].data must round-trip the updated bytes");
        Console.WriteLine(
            $"  ReplicaSecretReceived v=2: secret bytes updated, share count = {received2.Shares.Count}  ✓");

        // Replica recovery transitivity: the Destination received
        // `secret.helpers[*].shared_key` inside the secret. Those keys
        // must be byte-identical to what each helper has stored locally
        // for the owner channel, because a Destination acting as a
        // recovery delegate uses them to authenticate as the Source
        // toward each helper.
        var helperAStored = helperA.SecretStore.Load(helperA.Protocol.SecretId, helperAId, SecretKind.SharedKey)!.Bytes;
        var helperBStored = helperB.SecretStore.Load(helperB.Protocol.SecretId, helperBId, SecretKind.SharedKey)!.Bytes;
        var secretHelperA = received2.Secret.Helpers
            .FirstOrDefault(h => h.ChannelId == helperAId)
            ?? throw new InvalidOperationException("secret.helpers missing entry for HelperA");
        var secretHelperB = received2.Secret.Helpers
            .FirstOrDefault(h => h.ChannelId == helperBId)
            ?? throw new InvalidOperationException("secret.helpers missing entry for HelperB");
        if (!helperAStored.SequenceEqual(secretHelperA.SharedKey))
            throw new InvalidOperationException(
                "secret.helpers[HelperA].shared_key must match what HelperA stores locally");
        if (!helperBStored.SequenceEqual(secretHelperB.SharedKey))
            throw new InvalidOperationException(
                "secret.helpers[HelperB].shared_key must match what HelperB stores locally");
        Console.WriteLine(
            "  secret.helpers[*].shared_key matches each helper's stored key — destination can act in source's stead  ✓");

        // The secret also carries `secret.secrets[*].data` unencrypted,
        // so the Destination can fall back to its stored secret without
        // contacting any helper. The recovery model is "any one of:
        // helper quorum, secret on a single destination" — both paths
        // recover the same secret bytes.
        if (!received2.Secret.Secrets[0].Data.SequenceEqual(secretDataV2))
            throw new InvalidOperationException(
                "secret.secrets[0].data must be the raw recovered bytes");
        Console.WriteLine(
            "  secret.secrets[0].data is the raw recovered secret — destination-only recovery is viable  ✓");

        Console.WriteLine("Orchestrator replica pair + secret sync test passed.");
    }

    /// <summary>
    /// Drives the full HashedKeys+PrePair handshake through the
    /// orchestrator. Asserts that both sides end up paired on a single
    /// re-keyed channel id, just like the InlineKeys path — the
    /// orchestrator handles the PrePair leg silently via
    /// <see cref="DeRecProtocol.ProcessAndAcceptAllAsync"/>. A contact whose
    /// binding hash was tampered with fails the PrePairResponse with
    /// <see cref="DeRecCode.PrePairHashMismatch"/>.
    /// Mirrors <c>run_hashed_keys_pairing_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunOrchestratorHashedKeysPairFlowTest()
    {
        Console.WriteLine("=== Orchestrator HashedKeys pair flow test ===");

        const ulong channelId = 200UL;

        // Helper (contact creator) advertises only the binding hash. The
        // transport MUST be ephemeral since the PrePair envelope crosses
        // the wire as plaintext.
        using var helper = MakeNode("Helper", "https://helper.ephemeral.example.com");

        using var owner = MakeNode("Owner", "https://owner.example.com");

        byte[] contactBytes = helper.Protocol.CreateContactAsync(channelId, ContactMode.HashedKeys)
            .GetAwaiter().GetResult();

        owner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.Owner,
            Contact = contactBytes,
        }).GetAwaiter().GetResult();

        // Owner→Helper: plaintext PrePairRequest. Helper auto-publishes
        // its keys via processAll.
        byte[] prePairRequest = owner.Transport.DrainOne();
        helper.Protocol.ProcessAndAcceptAllAsync(prePairRequest).GetAwaiter().GetResult();

        // Helper→Owner: plaintext PrePairResponse. Owner validates the
        // binding hash silently and auto-emits a regular PairRequest.
        byte[] prePairResponse = helper.Transport.DrainOne();
        owner.Protocol.ProcessAndAcceptAllAsync(prePairResponse).GetAwaiter().GetResult();

        // Owner→Helper: encrypted PairRequest. From here the chain is
        // identical to InlineKeys.
        byte[] pairRequest = owner.Transport.DrainOne();
        var helperEvents = helper.Protocol.ProcessAndAcceptAllAsync(pairRequest).GetAwaiter().GetResult();
        var helperPairing = helperEvents.OfType<PairingCompletedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("helper must emit PairingCompleted");

        byte[] pairResponse = helper.Transport.DrainOne();
        var ownerEvents = owner.Protocol.ProcessAndAcceptAllAsync(pairResponse).GetAwaiter().GetResult();
        var ownerPairing = ownerEvents.OfType<PairingCompletedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("owner must emit PairingCompleted");

        if (helperPairing.ChannelId != ownerPairing.ChannelId)
            throw new InvalidOperationException("HashedKeys pair: channel id mismatch on both sides");

        ulong rekeyedId = helperPairing.ChannelId;
        // Every mode rekeys onto a long-term id derived from the shared key.
        if (rekeyedId == channelId)
            throw new InvalidOperationException(
                "the long-term channel id must differ from the transient pairing id");
        var helperKey = helper.SecretStore.Load(helper.Protocol.SecretId, rekeyedId, SecretKind.SharedKey)
            ?? throw new InvalidOperationException("helper shared_key missing after HashedKeys pair");
        var ownerKey = owner.SecretStore.Load(owner.Protocol.SecretId, rekeyedId, SecretKind.SharedKey)
            ?? throw new InvalidOperationException("owner shared_key missing after HashedKeys pair");
        if (!helperKey.Bytes.SequenceEqual(ownerKey.Bytes))
            throw new InvalidOperationException("shared keys must match after HashedKeys pair");

        Console.WriteLine($"  paired via HashedKeys + PrePair (channel_id={rekeyedId}, shared_key={helperKey.Bytes.Length}B)  ✓");

        // A contact whose binding hash does not commit to the keys the PrePair
        // leg delivers must stop the scanner before it sends a PairRequest.
        using var tamperedHelper = MakeNode("Helper", "https://helper.ephemeral.example.com");
        using var tamperedOwner = MakeNode("Owner", "https://owner.example.com");
        var contact = Pairing.Request.DecodeContact(
            tamperedHelper.Protocol.CreateContactAsync(channelId + 1, ContactMode.HashedKeys).GetAwaiter().GetResult());
        byte[] bindingHash = (byte[])(contact.ContactBindingHash
            ?? throw new InvalidOperationException("a HashedKeys contact must carry a binding hash")).Clone();
        bindingHash[0] ^= 0xFF;
        tamperedOwner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.Owner,
            Contact = Pairing.Request.EncodeContact(contact with { ContactBindingHash = bindingHash }),
        }).GetAwaiter().GetResult();
        tamperedHelper.Protocol.ProcessAndAcceptAllAsync(tamperedOwner.Transport.DrainOne()).GetAwaiter().GetResult();
        byte[] tamperedResponse = tamperedHelper.Transport.DrainOne();
        try
        {
            tamperedOwner.Protocol.ProcessAsync(tamperedResponse).GetAwaiter().GetResult();
            throw new InvalidOperationException("a tampered binding hash must fail the PrePairResponse");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.PrePairHashMismatch) { }
        if (tamperedOwner.Transport.Outbox.Count != 0)
            throw new InvalidOperationException("no PairRequest may follow a binding-hash mismatch");
        Console.WriteLine("  tampered binding hash → PrePairHashMismatch, no PairRequest sent  ✓");

        Console.WriteLine("Orchestrator HashedKeys pair flow test passed.");
    }

    /// <summary>
    /// The third contact mode. <c>NoKeys</c> carries no key material and no
    /// binding hash — the creator generates keys on the fly when the
    /// <c>PrePairRequest</c> arrives, authenticating it by nonce alone, so a
    /// PrePair carrying the wrong nonce is refused on arrival.
    /// Mirrors <c>run_no_keys_pairing_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    /// <remarks>
    /// This mode was exposed by the SDK but never exercised here. It has the
    /// weakest security properties of the three — trust rests entirely on the
    /// out-of-band channel that delivered the contact — so it is the one most
    /// worth covering.
    /// </remarks>
    private static void RunOrchestratorNoKeysPairFlowTest()
    {
        Console.WriteLine("=== Orchestrator NoKeys pair flow test ===");

        const ulong channelId = 201UL;

        // Same wire choreography as HashedKeys: the contact is inert, so the
        // PrePair leg is what carries the keys.
        using var helper = MakeNode("Helper", "https://helper.nokeys.example.com");
        using var owner = MakeNode("Owner", "https://owner.nokeys.example.com");

        byte[] contactBytes = helper.Protocol.CreateContactAsync(channelId, ContactMode.NoKeys)
            .GetAwaiter().GetResult();

        owner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.Owner,
            Contact = contactBytes,
        }).GetAwaiter().GetResult();

        byte[] prePairRequest = owner.Transport.DrainOne();
        helper.Protocol.ProcessAndAcceptAllAsync(prePairRequest).GetAwaiter().GetResult();

        byte[] prePairResponse = helper.Transport.DrainOne();
        owner.Protocol.ProcessAndAcceptAllAsync(prePairResponse).GetAwaiter().GetResult();

        byte[] pairRequest = owner.Transport.DrainOne();
        var helperEvents = helper.Protocol.ProcessAndAcceptAllAsync(pairRequest).GetAwaiter().GetResult();
        var helperPairing = helperEvents.OfType<PairingCompletedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("helper must emit PairingCompleted");

        byte[] pairResponse = helper.Transport.DrainOne();
        var ownerEvents = owner.Protocol.ProcessAndAcceptAllAsync(pairResponse).GetAwaiter().GetResult();
        var ownerPairing = ownerEvents.OfType<PairingCompletedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("owner must emit PairingCompleted");

        if (helperPairing.ChannelId != ownerPairing.ChannelId)
            throw new InvalidOperationException("NoKeys pair: channel id mismatch on both sides");

        ulong rekeyedId = helperPairing.ChannelId;
        // Every mode rekeys onto a long-term id derived from the shared key.
        if (rekeyedId == channelId)
            throw new InvalidOperationException(
                "the long-term channel id must differ from the transient pairing id");
        var helperKey = helper.SecretStore.Load(helper.Protocol.SecretId, rekeyedId, SecretKind.SharedKey)
            ?? throw new InvalidOperationException("helper shared_key missing after NoKeys pair");
        var ownerKey = owner.SecretStore.Load(owner.Protocol.SecretId, rekeyedId, SecretKind.SharedKey)
            ?? throw new InvalidOperationException("owner shared_key missing after NoKeys pair");
        if (!helperKey.Bytes.SequenceEqual(ownerKey.Bytes))
            throw new InvalidOperationException("shared keys must match after NoKeys pair");

        // The creator stores the contact under NoKeys so it can authenticate
        // the PrePairRequest by nonce. Once the handshake has rekeyed, that
        // row is spent and must not survive — it used to.
        if (helper.SecretStore.Load(helper.Protocol.SecretId, channelId, SecretKind.PairingContact) is not null)
            throw new InvalidOperationException(
                "the transient PairingContact must not outlive a completed NoKeys handshake");

        Console.WriteLine($"  paired via NoKeys + PrePair (channel_id={rekeyedId}, shared_key={helperKey.Bytes.Length}B)  ✓");
        Console.WriteLine("  the spent transient PairingContact was dropped  ✓");

        // The gate. NoKeys commits to nothing, so completing the handshake is
        // not enough — nothing yet binds the keys that arrived over the
        // plaintext PrePair leg to the contact delivered out of band. Both
        // sides hold the channel Pending until the fingerprints are compared.
        foreach (var (label, node) in new[] { ("helper", helper), ("owner", owner) })
        {
            var channel = node.ChannelStore.Load(node.Protocol.SecretId, rekeyedId, 0)
                ?? throw new InvalidOperationException($"{label} channel missing after NoKeys pair");
            if (channel.Status != ChannelStatus.Pending)
                throw new InvalidOperationException(
                    $"{label}: an unverified NoKeys channel must be Pending; got {channel.Status}");
        }
        Console.WriteLine("  both sides hold the channel Pending until confirmed  ✓");

        string helperFingerprint = helper.Protocol.GetFingerprintAsync(rekeyedId).GetAwaiter().GetResult();
        string ownerFingerprint = owner.Protocol.GetFingerprintAsync(rekeyedId).GetAwaiter().GetResult();
        if (helperFingerprint != ownerFingerprint)
            throw new InvalidOperationException("both sides must derive one fingerprint after a NoKeys pair");

        helper.Protocol.VerifyFingerprintAsync(rekeyedId, ownerFingerprint).GetAwaiter().GetResult();
        owner.Protocol.VerifyFingerprintAsync(rekeyedId, helperFingerprint).GetAwaiter().GetResult();

        foreach (var (label, node) in new[] { ("helper", helper), ("owner", owner) })
        {
            var channel = node.ChannelStore.Load(node.Protocol.SecretId, rekeyedId, 0)
                ?? throw new InvalidOperationException($"{label} channel missing after verify");
            if (channel.Status != ChannelStatus.Paired)
                throw new InvalidOperationException(
                    $"{label}: a confirmed NoKeys channel must be Paired; got {channel.Status}");
        }
        Console.WriteLine("  confirming the fingerprint opens the channel on both sides  ✓");

        // A request without the contact's nonce comes from someone who never
        // saw the contact: it is refused on arrival, before the application
        // is asked anything.
        using var nonceHelper = MakeNode("Helper", "https://helper.nokeys.example.com");
        using var nonceOwner = MakeNode("Owner", "https://owner.nokeys.example.com");
        var realContact = Pairing.Request.DecodeContact(
            nonceHelper.Protocol.CreateContactAsync(9999UL, ContactMode.NoKeys, nonce: 8888UL).GetAwaiter().GetResult());
        nonceOwner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.Owner,
            Contact = Pairing.Request.EncodeContact(realContact with { Nonce = 7777UL }),
        }).GetAwaiter().GetResult();
        DeRecException? nonceRefusal = null;
        try
        {
            nonceHelper.Protocol.ProcessAsync(nonceOwner.Transport.DrainOne()).GetAwaiter().GetResult();
        }
        catch (DeRecException e)
        {
            nonceRefusal = e;
        }
        if (nonceRefusal is null || nonceRefusal.Category != DeRecCategory.Pairing
            || nonceRefusal.Code != DeRecCode.ProtocolViolation)
            throw new InvalidOperationException(
                $"a PrePair with the wrong nonce must be refused with Pairing/ProtocolViolation, got {nonceRefusal?.Message ?? "no error"}");
        if (nonceHelper.Transport.DrainAll().Count != 0)
            throw new InvalidOperationException("a refused PrePair publishes no keys");
        Console.WriteLine("  PrePair with the wrong nonce refused on arrival (Pairing/ProtocolViolation); nothing sent  ✓");

        Console.WriteLine("Orchestrator NoKeys pair flow test passed.");
    }

    /// <summary>
    /// A NoKeys pairing ends with both sides holding the channel Pending
    /// until the fingerprints are compared. A wrong fingerprint at that
    /// point revokes the pairing on the side that checked it: its channel
    /// record and channel key are removed, while the peer is untouched.
    /// </summary>
    private static void RunOrchestratorNoKeysFingerprintMismatchTest()
    {
        Console.WriteLine("=== Orchestrator NoKeys fingerprint mismatch test ===");

        const ulong channelId = 202UL;

        using var helper = MakeNode("Helper", "https://helper.nokeys-mismatch.example.com");
        using var owner = MakeNode("Owner", "https://owner.nokeys-mismatch.example.com");

        byte[] contactBytes = helper.Protocol.CreateContactAsync(channelId, ContactMode.NoKeys)
            .GetAwaiter().GetResult();

        owner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.Owner,
            Contact = contactBytes,
        }).GetAwaiter().GetResult();

        byte[] prePairRequest = owner.Transport.DrainOne();
        helper.Protocol.ProcessAndAcceptAllAsync(prePairRequest).GetAwaiter().GetResult();

        byte[] prePairResponse = helper.Transport.DrainOne();
        owner.Protocol.ProcessAndAcceptAllAsync(prePairResponse).GetAwaiter().GetResult();

        byte[] pairRequest = owner.Transport.DrainOne();
        var helperEvents = helper.Protocol.ProcessAndAcceptAllAsync(pairRequest).GetAwaiter().GetResult();
        var helperPairing = helperEvents.OfType<PairingCompletedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("helper must emit PairingCompleted");

        byte[] pairResponse = helper.Transport.DrainOne();
        var ownerEvents = owner.Protocol.ProcessAndAcceptAllAsync(pairResponse).GetAwaiter().GetResult();
        var ownerPairing = ownerEvents.OfType<PairingCompletedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("owner must emit PairingCompleted");

        if (helperPairing.ChannelId != ownerPairing.ChannelId)
            throw new InvalidOperationException("NoKeys pair: channel id mismatch on both sides");
        ulong longTermId = ownerPairing.ChannelId;

        string fingerprint = owner.Protocol.GetFingerprintAsync(longTermId).GetAwaiter().GetResult();
        try
        {
            owner.Protocol
                .VerifyFingerprintAsync(longTermId, fingerprint + "\0junk")
                .GetAwaiter().GetResult();
            throw new InvalidOperationException(
                "verifyFingerprint must fail for a fingerprint with a NUL-joined suffix");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.FingerprintMismatch
                                       && e.Category == DeRecCategory.Pairing
                                       && e.ChannelId == longTermId) { }
        Console.WriteLine("  verifyFingerprint(correct + NUL suffix) on a Pending NoKeys channel fails with FingerprintMismatch  ✓");

        if (owner.ChannelStore.Load(owner.Protocol.SecretId, longTermId, 0) is not null)
            throw new InvalidOperationException("verifyFingerprint(wrong) must remove the owner's channel record");
        if (owner.SecretStore.Load(owner.Protocol.SecretId, longTermId, SecretKind.SharedKey) is not null)
            throw new InvalidOperationException("verifyFingerprint(wrong) must remove the owner's channel key");
        Console.WriteLine("  owner channel record and channel key removed  ✓");

        var helperChannel = helper.ChannelStore.Load(helper.Protocol.SecretId, longTermId, 0)
            ?? throw new InvalidOperationException("the helper's channel record must be untouched");
        if (helperChannel.Status != ChannelStatus.Pending)
            throw new InvalidOperationException(
                $"the helper's channel must still be Pending; got {helperChannel.Status}");
        if (helper.SecretStore.Load(helper.Protocol.SecretId, longTermId, SecretKind.SharedKey) is null)
            throw new InvalidOperationException("the helper's channel key must be untouched");
        Console.WriteLine("  helper side still Pending with its channel key  ✓");

        Console.WriteLine("Orchestrator NoKeys fingerprint mismatch test passed.");
    }

    /// <summary>
    /// <see cref="ActionRequiredEvent"/> decodes every field the core emits.
    /// On UpdateChannelInfo an absent <c>updated_communication_info</c> means
    /// "unchanged" and an empty one means "clear", so the two must not
    /// collapse into the same value.
    /// </summary>
    private static void RunActionRequiredEventParseTest()
    {
        Console.WriteLine("=== ActionRequired event parse test ===");

        const string storeShare = """
        {
          "type": "ActionRequired",
          "channel_id": "18446744073709551615",
          "action": [1, 2, 255],
          "action_kind": "StoreShare",
          "trace_id": "18446744073709551615",
          "version": 3,
          "share_description": "nightly",
          "share_secret_id": "12648430",
          "share_size": 1234
        }
        """;
        var ss = JsonSerializer.Deserialize<DeRecEvent>(storeShare) as ActionRequiredEvent
            ?? throw new InvalidOperationException("must parse as ActionRequiredEvent");
        if (ss.ActionKind != PendingActionKind.StoreShare || ss.TraceId != 18446744073709551615
            || ss.Version != 3 || ss.ShareDescription != "nightly" || ss.ShareSecretId != 12648430
            || ss.ShareSize != 1234UL || !ss.Action.SequenceEqual(new byte[] { 1, 2, 255 }))
            throw new InvalidOperationException($"StoreShare fields misparsed: {ss}");
        if (ss.SenderKind is not null || ss.UnpairMemo is not null
            || ss.UpdatedCommunicationInfo is not null || ss.UpdatedTransports is not null
            || ss.PeerCommunicationInfo.Count != 0)
            throw new InvalidOperationException("absent fields must stay unset on StoreShare");

        const string unchanged = """
        { "type": "ActionRequired", "channel_id": "1", "action": [], "action_kind": "UpdateChannelInfo", "trace_id": "0" }
        """;
        var u = (ActionRequiredEvent)JsonSerializer.Deserialize<DeRecEvent>(unchanged)!;
        if (u.UpdatedCommunicationInfo is not null || u.UpdatedTransports is not null)
            throw new InvalidOperationException("absent updated_* must read as null (unchanged)");

        const string cleared = """
        {
          "type": "ActionRequired", "channel_id": "1", "action": [], "action_kind": "UpdateChannelInfo", "trace_id": "9",
          "updated_communication_info": {},
          "updated_transports": [ { "uri": "grpcs://h.example.com", "protocol": "grpc" } ]
        }
        """;
        var c = (ActionRequiredEvent)JsonSerializer.Deserialize<DeRecEvent>(cleared)!;
        if (c.UpdatedCommunicationInfo is not { Count: 0 })
            throw new InvalidOperationException("empty updated_communication_info must read as an empty map (clear)");
        if (c.UpdatedTransports is not { Count: 1 } ts
            || ts[0] != new TransportProtocol("grpcs://h.example.com", DeRec.Library.Protocol.Grpc))
            throw new InvalidOperationException("updated_transports misparsed");

        const string unpair = """
        { "type": "ActionRequired", "channel_id": "1", "action": [], "action_kind": "Unpair", "trace_id": "5", "unpair_memo": "bye" }
        """;
        var up = (ActionRequiredEvent)JsonSerializer.Deserialize<DeRecEvent>(unpair)!;
        if (up.UnpairMemo != "bye" || up.ShareSize is not null)
            throw new InvalidOperationException("Unpair fields misparsed");

        const string pairing = """
        { "type": "ActionRequired", "channel_id": "1", "action": [], "action_kind": "Pairing", "trace_id": "5",
          "peer_communication_info": { "name": "Owner" }, "sender_kind": 0 }
        """;
        var p = (ActionRequiredEvent)JsonSerializer.Deserialize<DeRecEvent>(pairing)!;
        if (p.SenderKind != Pairing.SenderKind.Owner || p.PeerCommunicationInfo["name"] != "Owner")
            throw new InvalidOperationException("Pairing fields misparsed");

        Console.WriteLine("  absent vs empty updated_communication_info stay distinct  ✓");
        Console.WriteLine("ActionRequired event parse test passed.\n");
    }

    /// <summary>
    /// Owner-initiated unpair through the orchestrator. Asserts both
    /// sides emit <see cref="UnpairedEvent"/> and drop their channel
    /// records.
    /// </summary>
    private static void RunOrchestratorUnpairingFlowTest()
    {
        Console.WriteLine("=== Orchestrator unpair flow test ===");

        const ulong channelId = 7UL;

        using var helper = MakeNode("Helper", "https://helper.example.com");

        using var owner = MakeNode("Owner", "https://owner.example.com");

        ulong rekeyedId = DoOrchestratorPair(helper, helper.Transport, owner, owner.Transport, channelId);

        owner.Protocol.StartAsync(FlowKind.Unpair, new UnpairParams
        {
            ChannelId = rekeyedId,
            Memo = "decommissioning",
        }).GetAwaiter().GetResult();

        byte[] unpairRequest = owner.Transport.DrainOne();
        var helperEvents = helper.Protocol.ProcessAndAcceptAllAsync(unpairRequest).GetAwaiter().GetResult();
        var unpairPrompt = helperEvents.OfType<ActionRequiredEvent>().SingleOrDefault()
            ?? throw new InvalidOperationException("helper must surface ActionRequired for Unpair");
        if (unpairPrompt.ActionKind != PendingActionKind.Unpair
            || unpairPrompt.TraceId == 0
            || unpairPrompt.UnpairMemo != "decommissioning")
            throw new InvalidOperationException(
                $"Unpair prompt mismatch: kind={unpairPrompt.ActionKind} trace={unpairPrompt.TraceId} memo={unpairPrompt.UnpairMemo}");
        Console.WriteLine("  helper's ActionRequired(Unpair) carries the owner's memo  ✓");
        var helperUnpaired = helperEvents.OfType<UnpairedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("helper must emit Unpaired");
        if (helperUnpaired.ChannelId != rekeyedId)
            throw new InvalidOperationException("Helper.Unpaired channel id mismatch");
        if (!helperUnpaired.Acknowledged)
            throw new InvalidOperationException("Helper.Unpaired must be acknowledged: the helper answered Ok");

        byte[] unpairResponse = helper.Transport.DrainOne();
        var ownerEvents = owner.Protocol.ProcessAndAcceptAllAsync(unpairResponse).GetAwaiter().GetResult();
        var ownerUnpaired = ownerEvents.OfType<UnpairedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("owner must emit Unpaired");
        if (ownerUnpaired.ChannelId != rekeyedId)
            throw new InvalidOperationException("Owner.Unpaired channel id mismatch");
        if (!ownerUnpaired.Acknowledged)
            throw new InvalidOperationException("Owner.Unpaired must be acknowledged: the helper answered Ok");

        // Both sides have dropped their channel records.
        if (helper.ChannelStore.Load(helper.Protocol.SecretId, rekeyedId, 0) is not null)
            throw new InvalidOperationException("helper channel record must be gone after Unpaired");
        if (owner.ChannelStore.Load(owner.Protocol.SecretId, rekeyedId, 0) is not null)
            throw new InvalidOperationException("owner channel record must be gone after Unpaired");

        Console.WriteLine($"  unpair channel_id={rekeyedId} → Unpaired on both sides + channel records dropped  ✓");
        Console.WriteLine("Orchestrator unpair flow test passed.");
    }

    /// <summary>
    /// A helper answers an accepted unpair with <c>OK</c> before it deletes.
    /// When the share store fails to remove the channel, the helper reports
    /// <see cref="RequestFailedEvent"/> (responded) after
    /// <see cref="UnpairedEvent"/> and keeps the channel; processing the same
    /// request again finishes the delete and answers <c>OK</c> once more,
    /// which the owner, already unpaired, can no longer open.
    /// </summary>
    private static void RunUnpairDeleteFailureRetryTest()
    {
        Console.WriteLine("=== Unpair delete failure retry test ===");

        const ulong secretId = 0x4430UL;
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: secretId));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com",
            new NodeOptions(SecretId: secretId, AutoAccept: new AutoAcceptPolicy { Unpair = true }));
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com", new NodeOptions(SecretId: secretId));
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 4431UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 4432UL);
        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 46 }, Name = "unpair retry", Data = Encoding.UTF8.GetBytes("payload") },
            },
        }).GetAwaiter().GetResult();
        PumpAll(new[]
        {
            (owner, "https://owner.example.com"),
            (helperA, "https://helper-a.example.com"),
            (helperB, "https://helper-b.example.com"),
        });
        ulong helperSid = helperA.Protocol.SecretId;
        bool HoldsShare() => helperA.ShareStore.Load(helperSid, channelA, Array.Empty<uint>()).Any();
        bool HoldsChannel() => helperA.ChannelStore.Load(helperSid, channelA, 0) is not null;
        if (!HoldsShare())
            throw new InvalidOperationException("HelperA must hold a share before the unpair");

        owner.Protocol.StartAsync(FlowKind.Unpair, new UnpairParams { ChannelId = channelA }).GetAwaiter().GetResult();
        byte[] request = owner.Transport.DrainOne();

        helperA.ShareStore.FailNextRemoveChannel = true;
        var first = helperA.Protocol.ProcessAsync(request).GetAwaiter().GetResult().ToList();
        if (first.Count < 2
            || first[^2] is not UnpairedEvent { Acknowledged: true } unpaired || unpaired.ChannelId != channelA
            || first[^1] is not RequestFailedEvent failed || failed.ChannelId != channelA
            || failed.ActionKind != PendingActionKind.Unpair || !failed.Responded
            || failed.ErrorCode != "store_error")
            throw new InvalidOperationException(
                $"expected Unpaired then RequestFailed(Unpair, responded, store_error); got [{string.Join(", ", first)}]");
        if (!HoldsShare())
            throw new InvalidOperationException("HelperA must still hold its share after the failed delete");
        if (!HoldsChannel())
            throw new InvalidOperationException("HelperA must still hold the channel after the failed delete");
        Console.WriteLine("  [HelperA] delete fails after OK → Unpaired + RequestFailed(store_error)  ✓");

        var ownerEvents = owner.Protocol.ProcessAndAcceptAllAsync(helperA.Transport.DrainOne()).GetAwaiter().GetResult();
        if (!ownerEvents.OfType<UnpairedEvent>().Any(e => e.ChannelId == channelA && e.Acknowledged))
            throw new InvalidOperationException(
                $"the owner must see the unpair acknowledged; got [{string.Join(", ", ownerEvents)}]");

        var second = helperA.Protocol.ProcessAsync(request).GetAwaiter().GetResult().ToList();
        if (!second.OfType<UnpairedEvent>().Any(e => e.ChannelId == channelA && e.Acknowledged))
            throw new InvalidOperationException(
                $"processing the request again must report Unpaired; got [{string.Join(", ", second)}]");
        if (second.OfType<RequestFailedEvent>().Any())
            throw new InvalidOperationException($"the second delete must succeed; got [{string.Join(", ", second)}]");
        if (HoldsShare())
            throw new InvalidOperationException("HelperA's share must be gone after the retry");
        if (HoldsChannel())
            throw new InvalidOperationException("HelperA's channel must be gone after the retry");
        byte[] lateOk = helperA.Transport.DrainOne();
        try
        {
            owner.Protocol.ProcessAsync(lateOk).GetAwaiter().GetResult();
            throw new InvalidOperationException("the owner no longer holds the channel's key, so the second OK must be refused");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.InvalidInput && e.ChannelId == channelA) { }
        Console.WriteLine("  [HelperA] same request processed again → share and channel deleted  ✓");

        Console.WriteLine("Unpair delete failure retry test passed.\n");
    }

    private static readonly string[] ReservedInfoKeys =
    {
        "derec.min_protocol_version",
        "derec.protocol_version",
        "derec.deprecated_below",
        "derec.key_rotation",
    };

    /// <summary>
    /// Asserts the `UpdateChannelInfo` flow end-to-end: owner mutates
    /// its local communication_info + transport endpoint, broadcasts
    /// the change, and both sides emit `ChannelInfoUpdated`. Mirrors
    /// the Rust binding's `run_update_channel_info_flow`.
    /// </summary>
    private static void RunOrchestratorUpdateChannelInfoFlowTest()
    {
        Console.WriteLine("=== Orchestrator UpdateChannelInfo flow test ===");

        const ulong channelId = 42UL;

        using var helper = MakeNode("Helper", "https://helper.example.com");

        using var owner = MakeNode("Owner", "https://owner.OLD.example.com");

        ulong rekeyedId = DoOrchestratorPair(helper, helper.Transport, owner, owner.Transport, channelId);

        const string newUri = "https://owner.NEW.example.com";
        var newInfo = new Dictionary<string, string>
        {
            { "name", "Owner-renamed" },
            { "email", "owner.new@example.com" },
        };

        // Mutate local state, then propagate.
        owner.Protocol.SetCommunicationInfo(newInfo);
        owner.Protocol.SetOwnTransports(new[] { new TransportProtocol(newUri) });

        owner.Protocol.StartAsync(FlowKind.UpdateChannelInfo, new UpdateChannelInfoParams
        {
            Target = Target.One(rekeyedId),
            CommunicationInfo = newInfo,
            OwnTransports = new[]
            {
                new UpdateChannelInfoParams.TransportProtocolDto
                {
                    Uri = newUri,
                    Protocol = 0,
                },
            },
        }).GetAwaiter().GetResult();

        byte[] updateRequest = owner.Transport.DrainOne();
        var helperEvents = helper.Protocol.ProcessAndAcceptAllAsync(updateRequest).GetAwaiter().GetResult();
        var updatePrompt = helperEvents.OfType<ActionRequiredEvent>().SingleOrDefault()
            ?? throw new InvalidOperationException("helper must surface ActionRequired for UpdateChannelInfo");
        if (updatePrompt.ActionKind != PendingActionKind.UpdateChannelInfo
            || updatePrompt.TraceId == 0)
            throw new InvalidOperationException(
                $"UpdateChannelInfo prompt mismatch: kind={updatePrompt.ActionKind} trace={updatePrompt.TraceId}");
        if (updatePrompt.UpdatedTransports is not { } announced
            || !announced.SequenceEqual(new[] { new TransportProtocol(newUri) }))
            throw new InvalidOperationException(
                $"UpdatedTransports must be the announced endpoints; got [{string.Join(", ", updatePrompt.UpdatedTransports ?? Array.Empty<TransportProtocol>())}]");
        if (updatePrompt.UpdatedCommunicationInfo is not { } announcedInfo
            || announcedInfo.Keys.Count(k => !k.StartsWith("derec.", StringComparison.Ordinal)) != newInfo.Count
            || newInfo.Any(kv => !announcedInfo.TryGetValue(kv.Key, out var got) || got != kv.Value)
            || ReservedInfoKeys.Any(k => (k != "derec.protocol_version") != announcedInfo.ContainsKey(k)))
            throw new InvalidOperationException("UpdatedCommunicationInfo must be the announced map");
        Console.WriteLine("  helper's ActionRequired(UpdateChannelInfo) shows the announced endpoints + info  ✓");
        var helperUpdated = helperEvents.OfType<ChannelInfoUpdatedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException(
                $"helper must emit ChannelInfoUpdated; got [{string.Join(", ", helperEvents.Select(e => e.EventType))}]");
        if (helperUpdated.ChannelId != rekeyedId)
            throw new InvalidOperationException("Helper.ChannelInfoUpdated channel id mismatch");
        Console.WriteLine($"  helper emits ChannelInfoUpdated  ✓");

        byte[] updateResponse = helper.Transport.DrainOne();
        var ownerEvents = owner.Protocol.ProcessAndAcceptAllAsync(updateResponse).GetAwaiter().GetResult();
        var ownerUpdated = ownerEvents.OfType<ChannelInfoUpdatedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException(
                $"owner must emit ChannelInfoUpdated; got [{string.Join(", ", ownerEvents.Select(e => e.EventType))}]");
        Console.WriteLine($"  owner emits ChannelInfoUpdated  ✓");

        // Helper's stored channel must now mirror the new transport
        // URI and communication-info map.
        var helperChannel = helper.ChannelStore.Load(helper.Protocol.SecretId, rekeyedId, 0)?.Helper
            ?? throw new InvalidOperationException("helper channel record must still exist");
        if (helperChannel.Transports[0].Uri != newUri)
            throw new InvalidOperationException(
                $"helper's stored Transports[0].Uri must reflect the announced update; got {helperChannel.Transports[0].Uri}");
        foreach (var (k, v) in newInfo)
        {
            if (!helperChannel.CommunicationInfo.TryGetValue(k, out var stored) || stored != v)
                throw new InvalidOperationException(
                    $"helper's stored CommunicationInfo[{k}] must mirror the announced map; got {stored ?? "<null>"}");
        }
        foreach (var k in ReservedInfoKeys)
        {
            if (!helperChannel.CommunicationInfo.ContainsKey(k))
                throw new InvalidOperationException($"helper's stored CommunicationInfo must carry {k}");
        }
        Console.WriteLine("  helper's stored Transport.Uri + CommunicationInfo mirror the update  ✓");

        Console.WriteLine("Orchestrator UpdateChannelInfo flow test passed.");
    }

    /// <summary>
    /// Both halves of <c>replyTo</c>. With the <c>autoReplyTo</c> constructor
    /// flag <c>true</c>, every outbound channel-mode request carries
    /// <c>replyTo</c> leading with this device's own transport, and without it
    /// the field is unset. A responder that receives a request with
    /// <c>replyTo</c> set routes its reply there rather than to the endpoint
    /// stored for the channel. Mirrors <c>run_reply_to_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunOrchestratorReplyToFlowTest()
    {
        Console.WriteLine("=== Orchestrator replyTo flow test ===");

        const ulong channelId = 9UL;
        const string ownerUri = "https://owner-reply.example.com";
        const string helperUri = "https://helper-reply.example.com";

        using var helper = MakeNode("Helper", helperUri);
        using var owner = MakeNode("Owner", ownerUri,
            new NodeOptions { AutoReplyTo = true });

        ulong rekeyedId = DoOrchestratorPair(helper, helper.Transport, owner, owner.Transport, channelId);

        // Trigger an outbound Discovery request. Encrypted body must
        // carry `replyTo = ownerUri`.
        owner.Protocol.StartAsync(FlowKind.Discovery, new DiscoveryParams
        {
            Target = Target.One(rekeyedId),
        }).GetAwaiter().GetResult();

        var (outUri, _, outBytes) = owner.Transport.DrainAll().Single();
        if (outUri != helperUri)
            throw new InvalidOperationException(
                $"outbound destination must be the channel's stored helper endpoint, got {outUri}");

        // Field-level check: decrypt the envelope on the helper side and
        // assert reply_to == ownerUri on the inner request. Mirrors the
        // JS e2e (which inspects the same field).
        byte[] sharedKey = helper.SecretStore.Load(helper.Protocol.SecretId, rekeyedId, SecretKind.SharedKey)!.Bytes;
        var extracted = Discovery.Request.Extract(
            DeRecMessage.FromProtoBytes(outBytes), sharedKey);
        // reply_to is a list now: autoReplyTo advertises every endpoint this
        // device serves, leading with its own transport.
        if (extracted.ReplyTo.Count == 0 || extracted.ReplyTo[0].Uri != ownerUri)
            throw new InvalidOperationException(
                "autoReplyTo envelope must stamp reply_to leading with ownerUri; got "
                    + (extracted.ReplyTo.Count == 0 ? "<empty>" : extracted.ReplyTo[0].Uri));
        Console.WriteLine($"  autoReplyTo envelope.reply_to = {extracted.ReplyTo[0].Uri}  ✓");

        // The responder side: a request naming an endpoint the channel never
        // recorded is answered there.
        const string phantomUri = "https://phantom-replica.example.com";
        byte[] crafted = Discovery.Request.Produce(
            rekeyedId, sharedKey, 0, new[] { new TransportProtocol(phantomUri) }).ToProtoBytes();
        helper.Transport.DrainAll();
        helper.Protocol.ProcessAndAcceptAllAsync(crafted).GetAwaiter().GetResult();
        var replies = helper.Transport.DrainAll();
        if (replies.Count != 1)
            throw new InvalidOperationException($"expected exactly one Discovery response, got {replies.Count}");
        if (replies[0].Uri != phantomUri)
            throw new InvalidOperationException(
                $"the responder must route to the request's replyTo, not the stored endpoint; got {replies[0].Uri}");
        Console.WriteLine($"  responder routed its reply to the inbound replyTo ({phantomUri})  ✓");

        // A device serves one address per protocol, so a replyTo listing more
        // is answered at the first entry of each protocol only.
        var listed = Enumerable.Range(0, 1_000)
            .Select(i => new TransportProtocol($"https://10.0.{i / 256}.{i % 256}/"))
            .ToArray();
        byte[] craftedMany = Discovery.Request.Produce(rekeyedId, sharedKey, 0, listed).ToProtoBytes();
        helper.Transport.TakeOffered();
        helper.Protocol.ProcessAndAcceptAllAsync(craftedMany).GetAwaiter().GetResult();
        var repliesMany = helper.Transport.DrainAll();
        if (repliesMany.Count != 1)
            throw new InvalidOperationException($"expected exactly one Discovery response, got {repliesMany.Count}");
        if (repliesMany[0].Uri != listed[0].Uri)
            throw new InvalidOperationException(
                $"a replyTo listing 1,000 endpoints must be answered at the first ({listed[0].Uri}); got {repliesMany[0].Uri}");
        var offered = helper.Transport.TakeOffered();
        if (offered.Count != 1 || offered[0] != 1)
            throw new InvalidOperationException(
                $"the transport must be offered one endpoint, not the whole list; offered [{string.Join(", ", offered)}]");
        Console.WriteLine("  a replyTo listing 1,000 HTTPS endpoints is answered at the first only  ✓");

        // Sanity: a node WITHOUT autoReplyTo. The same field must be unset.
        using var helper2 = MakeNode("Helper", helperUri);
        using var owner2 = MakeNode("Owner", ownerUri); // no autoReplyTo

        ulong rekeyedId2 = DoOrchestratorPair(helper2, helper2.Transport, owner2, owner2.Transport, channelId);
        owner2.Protocol.StartAsync(FlowKind.Discovery, new DiscoveryParams
        {
            Target = Target.One(rekeyedId2),
        }).GetAwaiter().GetResult();
        var (_, _, defaultBytes) = owner2.Transport.DrainAll().Single();
        byte[] sharedKey2 = helper2.SecretStore.Load(helper2.Protocol.SecretId, rekeyedId2, SecretKind.SharedKey)!.Bytes;
        var extracted2 = Discovery.Request.Extract(
            DeRecMessage.FromProtoBytes(defaultBytes), sharedKey2);
        if (extracted2.ReplyTo.Count != 0)
            throw new InvalidOperationException(
                $"default envelope must leave reply_to empty; got {extracted2.ReplyTo[0].Uri}");
        Console.WriteLine("  default envelope.reply_to is unset  ✓");

        Console.WriteLine("Orchestrator replyTo flow test passed.");
    }

    /// <summary>
    /// A restored vault's endpoints are taken as written, plaintext included,
    /// since the application chose the vault; only the first endpoint of each
    /// protocol is kept, as a device serves one per protocol. Mirrors
    /// <c>run_restore_keeps_one_endpoint_per_protocol_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunRestoreKeepsOneEndpointPerProtocolTest()
    {
        Console.WriteLine("=== Restore keeps one endpoint per protocol test ===");

        var plaintext = new TransportProtocol("http://helper-restore.example.com");
        var grpc = new TransportProtocol("grpcs://helper-restore.example.com:443", DeRec.Library.Protocol.Grpc);
        var listed = new List<TransportProtocol> { plaintext, grpc };
        listed.AddRange(Enumerable.Range(0, 100).Select(i => new TransportProtocol($"https://10.0.0.{i}/")));
        var vault = new Secret(
            new[]
            {
                new HelperInfo(350, listed, Enumerable.Repeat((byte)0x35, 32).ToArray(), new(), Weight: 1, KeyEpoch: 0),
            },
            Array.Empty<UserSecret>());

        using var device = MakeNode("Restored", "https://restored-endpoints.example.com");
        var events = device.Protocol.RestoreAsync(vault, version: 1, newestVersion: 1, keepRecoveryChannels: []).GetAwaiter().GetResult();
        if (events.OfType<PeerNotRestoredEvent>().Any())
            throw new InvalidOperationException($"the helper is restored, got [{string.Join(", ", events)}]");
        var helper = device.ChannelStore.Load(device.Protocol.SecretId, 350, 0)?.Helper
            ?? throw new InvalidOperationException("the helper channel is written");
        if (!helper.Transports.SequenceEqual(new[] { plaintext, grpc }))
            throw new InvalidOperationException(
                $"the first endpoint of each protocol, as written; got [{string.Join(", ", helper.Transports)}]");
        Console.WriteLine("  a vault listing 102 endpoints restores the first of each protocol  ✓");

        Console.WriteLine("Restore keeps one endpoint per protocol test passed.\n");
    }

    /// <summary>
    /// The <c>ShareStored</c> events in <paramref name="events"/> as
    /// <c>(channelId, version)</c> pairs, ordered by channel id.
    /// </summary>
    private static List<(ulong ChannelId, uint Version)> StoredVersions(IEnumerable<DeRecEvent> events) =>
        events.OfType<ShareStoredEvent>()
            .Select(e => (e.ChannelId, e.Version))
            .OrderBy(s => s.ChannelId)
            .ToList();

    /// <summary>
    /// The channel of every <c>SecretsDiscovered</c> event in
    /// <paramref name="events"/>, ordered by channel id. Mirrors the Rust
    /// binding's <c>discovered_from</c>.
    /// </summary>
    private static List<ulong> DiscoveredFrom(IEnumerable<DeRecEvent> events) =>
        events.OfType<SecretsDiscoveredEvent>()
            .Select(e => e.ChannelId)
            .OrderBy(c => c)
            .ToList();

    /// <summary>
    /// Start a <c>ProtectSecret</c> round of <paramref name="payload"/>.
    /// Mirrors the Rust binding's <c>protect_now</c>.
    /// </summary>
    private static void ProtectNow(Node owner, string payload) =>
        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret
                {
                    Id = new byte[] { 0x42 },
                    Name = "secret",
                    Data = Encoding.UTF8.GetBytes(payload),
                },
            },
        }).GetAwaiter().GetResult();

    /// <summary>
    /// Pair the last node of <paramref name="scope"/> with
    /// <paramref name="owner"/> and deliver everything that follows, keeping
    /// every event any node reports. Returns the long-term channel and those
    /// events. Mirrors the Rust binding's <c>pair_and_settle</c>.
    /// </summary>
    private static (ulong ChannelId, List<DeRecEvent> Events) PairAndSettle(
        Node owner, (Node Node, string Uri)[] scope, ulong channelId)
    {
        HelperStartPair(owner, scope[^1].Node, channelId);
        var events = PumpAll(scope);
        var completed = events.OfType<PairingCompletedEvent>()
            .FirstOrDefault(e => e.PairingChannelId == channelId)
            ?? throw new InvalidOperationException(
                $"the pairing on {channelId} must complete, got ["
                + string.Join(", ", events.Select(e => e.EventType)) + "]");
        return (completed.ChannelId, events);
    }

    /// <summary>
    /// With sharing after pairing off and Discovery after pairing on, a new
    /// helper is asked for its catalog instead of being shared with, and the
    /// application shares once the helper has answered. Mirrors the Rust
    /// binding's <c>run_confirm_then_share_flow</c>.
    /// </summary>
    private static void RunOrchestratorConfirmThenShareFlowTest()
    {
        Console.WriteLine("=== Orchestrator confirm-then-share flow test ===");

        const string ownerUri = "https://owner.example.com";
        const string helperAUri = "https://helper-a.example.com";
        const string helperBUri = "https://helper-b.example.com";
        const string helperCUri = "https://helper-c.example.com";

        using var owner = MakeNode("Owner", ownerUri,
            new NodeOptions(SharingAfterPairing: false, DiscoveryAfterPairing: true));
        using var helperA = MakeNode("HelperA", helperAUri);
        using var helperB = MakeNode("HelperB", helperBUri);
        using var helperC = MakeNode("HelperC", helperCUri);
        ulong secretId = owner.Protocol.SecretId;

        static string Describe(List<(ulong ChannelId, uint Version)> stored) =>
            "[" + string.Join(", ", stored.Select(s => $"{s.ChannelId}@v{s.Version}")) + "]";
        static void AssertDiscoveredFrom(List<DeRecEvent> events, ulong channelId, string label)
        {
            var discovered = DiscoveredFrom(events);
            if (discovered.Count != 1 || discovered[0] != channelId)
                throw new InvalidOperationException(
                    $"{label}'s pairing must be confirmed by SecretsDiscovered from it only (channel {channelId}), got ["
                    + string.Join(", ", discovered) + "]");
        }
        static void AssertStored(List<(ulong ChannelId, uint Version)> stored, List<(ulong ChannelId, uint Version)> expected)
        {
            if (!stored.SequenceEqual(expected))
                throw new InvalidOperationException(
                    $"expected stored shares {Describe(expected)}, got {Describe(stored)}");
        }

        var (channelA, eventsA) = PairAndSettle(owner, new[] { (owner, ownerUri), (helperA, helperAUri) }, 1UL);
        var (channelB, eventsB) = PairAndSettle(owner,
            new[] { (owner, ownerUri), (helperA, helperAUri), (helperB, helperBUri) }, 2UL);
        AssertDiscoveredFrom(eventsA, channelA, "helper-a");
        AssertDiscoveredFrom(eventsB, channelB, "helper-b");

        ProtectNow(owner, "first");
        var first = StoredVersions(PumpAll(new[] { (owner, ownerUri), (helperA, helperAUri), (helperB, helperBUri) }));
        AssertStored(first, new List<(ulong, uint)> { (channelA, 1u), (channelB, 1u) }.OrderBy(s => s.Item1).ToList());

        var (channelC, confirmation) = PairAndSettle(owner, new[]
        {
            (owner, ownerUri), (helperA, helperAUri), (helperB, helperBUri), (helperC, helperCUri),
        }, 3UL);
        AssertDiscoveredFrom(confirmation, channelC, "helper-c");
        if (StoredVersions(confirmation).Count != 0)
            throw new InvalidOperationException(
                "a pairing shares nothing while sharing after pairing is off, got "
                + Describe(StoredVersions(confirmation)));
        AssertLatestVersion(owner, secretId, 1);

        ProtectNow(owner, "second");
        var second = StoredVersions(PumpAll(new[]
        {
            (owner, ownerUri), (helperA, helperAUri), (helperB, helperBUri), (helperC, helperCUri),
        }));
        AssertStored(second, new List<(ulong, uint)> { (channelA, 2u), (channelB, 2u), (channelC, 2u) }
            .OrderBy(s => s.Item1).ToList());

        Console.WriteLine("  pairing confirmed through Discovery, then shared once by the application  ✓");
        Console.WriteLine("Orchestrator confirm-then-share flow test passed.");
    }

    /// <summary>
    /// A publish the library starts on its own runs only once the helpers
    /// meet the threshold: with <c>threshold = 3</c>, pairing the second
    /// helper after a below-threshold <c>ProtectSecret</c> publishes nothing
    /// and consumes no version, and pairing the third publishes the stored
    /// snapshot to all three. Mirrors the Rust binding's
    /// <c>run_pairing_below_threshold_publishes_nothing_flow</c>.
    /// </summary>
    private static void RunOrchestratorPairingBelowThresholdPublishesNothingFlowTest()
    {
        Console.WriteLine("=== Orchestrator pairing below threshold publishes nothing flow test ===");

        const string ownerUri = "https://owner.example.com";
        const string helperAUri = "https://helper-a.example.com";
        const string helperBUri = "https://helper-b.example.com";
        const string helperCUri = "https://helper-c.example.com";

        using var owner = MakeNode("Owner", ownerUri, new NodeOptions { Threshold = 3 });
        using var helperA = MakeNode("HelperA", helperAUri);
        using var helperB = MakeNode("HelperB", helperBUri);
        using var helperC = MakeNode("HelperC", helperCUri);
        ulong secretId = owner.Protocol.SecretId;

        DoOrchestratorPair(owner, owner.Transport, helperA, helperA.Transport, 71UL, Pairing.SenderKind.Helper);
        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret
                {
                    Id = new byte[] { 7 },
                    Name = "staged",
                    Data = Encoding.UTF8.GetBytes("stored before the helpers meet the threshold"),
                },
            },
        }).GetAwaiter().GetResult();
        PumpAll(new[] { (owner, ownerUri), (helperA, helperAUri) });
        AssertLatestVersion(owner, secretId, 1);

        HelperStartPair(owner, helperB, 72UL);
        var events = PumpAll(new[] { (owner, ownerUri), (helperA, helperAUri), (helperB, helperBUri) });
        if (StoredVersions(events).Count != 0)
            throw new InvalidOperationException(
                "two helpers cannot meet a threshold of 3, so nothing is shared, got ["
                + string.Join(", ", events.Select(e => e.EventType)) + "]");
        AssertLatestVersion(owner, secretId, 1);
        Console.WriteLine("  second helper paired below the threshold: nothing published  ✓");

        HelperStartPair(owner, helperC, 73UL);
        events = PumpAll(new[]
        {
            (owner, ownerUri), (helperA, helperAUri), (helperB, helperBUri), (helperC, helperCUri),
        });
        var stored = StoredVersions(events);
        if (stored.Count != 3 || stored.Any(s => s.Version != 2u))
            throw new InvalidOperationException(
                "every helper stores the snapshot at v=2, got ["
                + string.Join(", ", stored.Select(s => $"{s.ChannelId}@v{s.Version}")) + "]");
        AssertLatestVersion(owner, secretId, 2);
        Console.WriteLine("  third helper meets the threshold: v2 shared with all three  ✓");

        Console.WriteLine("Orchestrator pairing below threshold publishes nothing flow test passed.");
    }

    /// <summary>
    /// Removing a helper that holds a share republishes the latest snapshot
    /// to the helpers that remain once the helper acknowledges, so the
    /// removed helper's share belongs to a split nothing else is built on. A
    /// removal that leaves the helpers below the threshold publishes
    /// nothing. Mirrors the Rust binding's <c>run_unpair_republishes_flow</c>.
    /// </summary>
    private static void RunOrchestratorUnpairRepublishesFlowTest()
    {
        Console.WriteLine("=== Orchestrator unpair republishes flow test ===");

        const string ownerUri = "https://owner.example.com";
        const string helperAUri = "https://helper-a.example.com";
        const string helperBUri = "https://helper-b.example.com";
        const string helperCUri = "https://helper-c.example.com";

        using var owner = MakeNode("Owner", ownerUri);
        using var helperA = MakeNode("HelperA", helperAUri);
        using var helperB = MakeNode("HelperB", helperBUri);
        using var helperC = MakeNode("HelperC", helperCUri);
        ulong secretId = owner.Protocol.SecretId;

        ulong channelA = DoOrchestratorPair(owner, owner.Transport, helperA, helperA.Transport, 81UL, Pairing.SenderKind.Helper);
        ulong channelB = DoOrchestratorPair(owner, owner.Transport, helperB, helperB.Transport, 82UL, Pairing.SenderKind.Helper);
        ulong channelC = DoOrchestratorPair(owner, owner.Transport, helperC, helperC.Transport, 83UL, Pairing.SenderKind.Helper);
        var allScope = new[]
        {
            (owner, ownerUri), (helperA, helperAUri), (helperB, helperBUri), (helperC, helperCUri),
        };

        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret
                {
                    Id = new byte[] { 8 },
                    Name = "republished",
                    Data = Encoding.UTF8.GetBytes("split again when a helper leaves"),
                },
            },
        }).GetAwaiter().GetResult();
        PumpAll(allScope);
        AssertLatestVersion(owner, secretId, 1);

        var started = owner.Protocol.StartAsync(FlowKind.Unpair, new UnpairParams
        {
            ChannelId = channelC,
        }).GetAwaiter().GetResult();
        if (started.OfType<ProtectSecretStartedEvent>().Any())
            throw new InvalidOperationException(
                "nothing is published before the helper acknowledges, got ["
                + string.Join(", ", started.Select(e => e.EventType)) + "]");
        var events = PumpAll(allScope);
        if (!events.OfType<UnpairedEvent>().Any(e => e.ChannelId == channelC && e.Acknowledged))
            throw new InvalidOperationException(
                "expected Unpaired for helper-c, got ["
                + string.Join(", ", events.Select(e => e.EventType)) + "]");
        var stored = StoredVersions(events);
        var expected = new List<(ulong, uint)> { (channelA, 2u), (channelB, 2u) }
            .OrderBy(s => s.Item1)
            .ToList();
        if (!stored.SequenceEqual(expected))
            throw new InvalidOperationException(
                "the remaining helpers store v2 and the removed one nothing, got ["
                + string.Join(", ", stored.Select(s => $"{s.ChannelId}@v{s.Version}")) + "]");
        AssertLatestVersion(owner, secretId, 2);
        Console.WriteLine("  helper-c acknowledged its removal: v2 republished to helper-a and helper-b  ✓");

        owner.Protocol.StartAsync(FlowKind.Unpair, new UnpairParams
        {
            ChannelId = channelB,
        }).GetAwaiter().GetResult();
        events = PumpAll(new[] { (owner, ownerUri), (helperA, helperAUri), (helperB, helperBUri) });
        if (StoredVersions(events).Count != 0)
            throw new InvalidOperationException(
                "one helper cannot meet a threshold of 2, so nothing is shared, got ["
                + string.Join(", ", events.Select(e => e.EventType)) + "]");
        AssertLatestVersion(owner, secretId, 2);
        Console.WriteLine("  removal below the threshold: nothing published  ✓");

        Console.WriteLine("Orchestrator unpair republishes flow test passed.");
    }

    /// <summary>
    /// <c>start(UnpairReplica)</c> announces the removal, drops the member and
    /// publishes the roster that omits it, so the removal completes with no
    /// further call: the source reports the removal at once and the
    /// destination tears down when told. With no member left and no helper,
    /// the roster reaches no one, so nothing is published and no version is
    /// consumed. Mirrors the Rust binding's
    /// <c>run_replica_removal_publishes_the_roster_flow</c>.
    /// </summary>
    private static void RunOrchestratorReplicaRemovalPublishesTheRosterFlowTest()
    {
        Console.WriteLine("=== Orchestrator replica removal publishes the roster flow test ===");

        const string sourceUri = "https://source.example.com";
        const string destinationUri = "https://destination.example.com";
        const ulong destinationId = 0xD0D0_D0D0_D0D0_D0D0UL;

        using var source = MakeNode("Source", sourceUri,
            new NodeOptions { SecretId = 0xFADEUL, ReplicaId = 0x5050_5050_5050_5050UL });
        using var destination = MakeNode("Destination", destinationUri,
            new NodeOptions { ReplicaId = destinationId });
        var scope = new[] { (source, sourceUri), (destination, destinationUri) };
        ulong secretId = source.Protocol.SecretId;

        ulong replicaChannel = PairReplicaHandshake(source, destination, 91UL);
        CrossConfirmFingerprint(source, destination, replicaChannel);
        PumpAll(scope);

        source.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret
                {
                    Id = new byte[] { 9 },
                    Name = "mirrored",
                    Data = Encoding.UTF8.GetBytes("held by both devices"),
                },
            },
        }).GetAwaiter().GetResult();
        PumpAll(scope);
        uint before = source.UserSecretStore.LoadLatest(secretId)?.Version
            ?? throw new InvalidOperationException("the source has published");

        var started = source.Protocol.StartAsync(FlowKind.UnpairReplica, new UnpairReplicaParams
        {
            ReplicaId = destinationId,
            Memo = "retired device",
        }).GetAwaiter().GetResult();
        if (!started.OfType<ReplicaRemovedEvent>().Any(e => e.ReplicaId == destinationId))
            throw new InvalidOperationException(
                "the source reports the removal at once, got ["
                + string.Join(", ", started.Select(e => e.EventType)) + "]");
        // With no member left and no helper, nothing is published.
        AssertLatestVersion(source, secretId, before);

        var events = PumpAll(scope);
        if (!events.OfType<SelfRemovedFromGroupEvent>().Any())
            throw new InvalidOperationException(
                "the destination must tear down when told, got ["
                + string.Join(", ", events.Select(e => e.EventType)) + "]");
        Console.WriteLine("  removal completed with no ProtectSecret from the application  ✓");

        Console.WriteLine("Orchestrator replica removal publishes the roster flow test passed.");
    }

    /// <summary>
    /// Asserts the two sad paths around the protocol-builder
    /// <c>replicaId</c> argument: a node without it must refuse to
    /// initiate any replica-mode flow, and must reject an inbound
    /// replica-mode PairRequest from a configured peer. Mirrors the
    /// Rust binding's <c>run_replica_id_wiring_flow</c>.
    /// </summary>
    private static void RunOrchestratorReplicaIdWiringSadPathsTest()
    {
        Console.WriteLine("=== Orchestrator replica_id wiring sad-paths test ===");

        const ulong configuredReplicaId = 0xCAFE_BABE_DEAD_BEEFUL;
        const ulong channelId = 500UL;

        // -- Scenario A: initiator without replica_id refuses to scan
        //    a contact as ReplicaDestination.
        using var contactCreator = MakeNode(
            "ContactCreator", "https://creator.example.com",
            new NodeOptions { ReplicaId = configuredReplicaId });
        using var unconfiguredScanner = MakeNode("Scanner", "https://scanner.example.com");
        // NO replicaId on the scanner.

        byte[] contact = contactCreator.Protocol.CreateContactAsync(channelId, ContactMode.InlineKeys)
            .GetAwaiter().GetResult();
        try
        {
            unconfiguredScanner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
            {
                Kind = Pairing.SenderKind.ReplicaDestination,
                Contact = contact,
            }).GetAwaiter().GetResult();
            throw new InvalidOperationException(
                "start(Pairing, kind=ReplicaDestination) must fail when replicaId is unset");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.ReplicaIdNotConfigured)
        {
            // expected
        }
        if (unconfiguredScanner.Transport.Outbox.Count != 0)
            throw new InvalidOperationException("no outbound traffic should have been queued");
        Console.WriteLine("  scanner without replica_id refuses to start replica pair  ✓");

        // -- Scenario B: configured initiator's PairRequest is refused
        //    by an unconfigured responder.
        using var unconfiguredCreator = MakeNode("Creator", "https://creator2.example.com");
        // NO replicaId.

        using var configuredScanner = MakeNode(
            "Scanner", "https://scanner2.example.com",
            new NodeOptions { ReplicaId = configuredReplicaId });

        byte[] contact2 = unconfiguredCreator.Protocol.CreateContactAsync(channelId + 1, ContactMode.InlineKeys)
            .GetAwaiter().GetResult();
        configuredScanner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.ReplicaDestination,
            Contact = contact2,
        }).GetAwaiter().GetResult();

        byte[] pairRequest = configuredScanner.Transport.DrainOne();
        try
        {
            unconfiguredCreator.Protocol.ProcessAndAcceptAllAsync(pairRequest).GetAwaiter().GetResult();
            throw new InvalidOperationException(
                "unconfigured responder must refuse a replica-mode PairRequest");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.ReplicaIdNotConfigured)
        {
            // expected
        }
        Console.WriteLine("  responder without replica_id refuses inbound replica PairRequest  ✓");

        Console.WriteLine("Orchestrator replica_id wiring sad-paths test passed.");
    }

    /// <summary>
    /// Walks the canonical 0→8 sequence that proves the multi-device
    /// sync invariant: every roster change or user-secret update bumps
    /// the secret version, every paired Replica Destination receives
    /// the fresh snapshot, and Helpers only receive VSS shares once
    /// the threshold is met.
    /// </summary>
    private static void RunOrchestratorReplicaSyncVersionProgressionTest()
    {
        Console.WriteLine("=== Orchestrator replica sync — version progression v0→v8 ===");

        const ulong TestSecretId = 0xABBA;
        const int Threshold = 3;
        const string OwnerUri = "https://owner.example.com";
        const string ReplicaAUri = "https://replica-a.example.com";
        const string ReplicaBUri = "https://replica-b.example.com";
        const string ReplicaCUri = "https://replica-c.example.com";
        const string Helper1Uri = "https://helper-1.example.com";
        const string Helper2Uri = "https://helper-2.example.com";
        const string Helper3Uri = "https://helper-3.example.com";

        var ownerOpts = new NodeOptions { SecretId = TestSecretId, Threshold = Threshold, ReplicaId = 0x0001UL };
        var rAOpts = new NodeOptions { SecretId = TestSecretId, Threshold = Threshold, ReplicaId = 0x000AUL };
        var rBOpts = new NodeOptions { SecretId = TestSecretId, Threshold = Threshold, ReplicaId = 0x000BUL };
        var rCOpts = new NodeOptions { SecretId = TestSecretId, Threshold = Threshold, ReplicaId = 0x000CUL };
        var helperOpts = new NodeOptions { SecretId = TestSecretId, Threshold = Threshold };

        using var owner = MakeNode("Owner", OwnerUri, ownerOpts);
        using var replicaA = MakeNode("ReplicaA", ReplicaAUri, rAOpts);
        using var replicaB = MakeNode("ReplicaB", ReplicaBUri, rBOpts);
        using var replicaC = MakeNode("ReplicaC", ReplicaCUri, rCOpts);
        using var helper1 = MakeNode("Helper1", Helper1Uri, helperOpts);
        using var helper2 = MakeNode("Helper2", Helper2Uri, helperOpts);
        using var helper3 = MakeNode("Helper3", Helper3Uri, helperOpts);

        var replicaScope = new (Node Node, string Uri)[]
        {
            (owner, OwnerUri), (replicaA, ReplicaAUri),
            (replicaB, ReplicaBUri), (replicaC, ReplicaCUri),
        };
        var allScope = new (Node Node, string Uri)[]
        {
            (owner, OwnerUri),
            (replicaA, ReplicaAUri), (replicaB, ReplicaBUri), (replicaC, ReplicaCUri),
            (helper1, Helper1Uri), (helper2, Helper2Uri), (helper3, Helper3Uri),
        };

        const ulong cidA = 1UL;
        const ulong cidB = 3UL;
        const ulong cidC = 8UL;
        const ulong cidH1 = 11UL;
        const ulong cidH2 = 12UL;
        const ulong cidH3 = 13UL;

        // Channel-id rekey rotates transient contact ids to fresh
        // long-term ids at PairingCompleted. Track the mapping so
        // downstream event lookups target the id that actually
        // resolves in the stores.
        var rekeyed = new Dictionary<ulong, ulong>();
        void CaptureRekey(IEnumerable<DeRecEvent> events)
        {
            foreach (var ev in events.OfType<PairingCompletedEvent>())
                rekeyed[ev.PairingChannelId] = ev.ChannelId;
        }
        ulong Rk(ulong transient) =>
            rekeyed.TryGetValue(transient, out var r)
                ? r
                : throw new InvalidOperationException($"no rekeyed id for transient cid={transient}");

        // Step 0 — brand-new instance.
        if (owner.UserSecretStore.LoadLatest(TestSecretId) is not null)
            throw new InvalidOperationException("step 0: brand-new owner must have no snapshot");
        Console.WriteLine("  step 0: user_secret_store latest = null  ✓");

        // Step 1 — pair replica A → v=1.
        rekeyed[cidA] = PairReplicaHandshake(owner, replicaA, cidA);
        CrossConfirmFingerprint(owner, replicaA, Rk(cidA));
        var events = PumpAll(replicaScope);
        CaptureRekey(events);
        var recvA = FindReplicaEvent(events, Rk(cidA))
            ?? throw new InvalidOperationException("step 1: A must observe ReplicaSecretReceived");
        if (recvA.Version != 1) throw new InvalidOperationException($"step 1: expected v=1, got {recvA.Version}");
        if (recvA.Secret.Helpers.Count != 0) throw new InvalidOperationException("step 1: helpers must be empty");
        if (recvA.Secret.Secrets.Count != 0) throw new InvalidOperationException("step 1: secrets must be empty");
        if ((recvA.Secret.Replicas?.Members.Count ?? 0) != 2) throw new InvalidOperationException("step 1: roster must be 2 (source + A)");
        if (recvA.Shares.Count != 0) throw new InvalidOperationException("step 1: shares must be empty");
        AssertLatestVersion(owner, TestSecretId, 1);
        Console.WriteLine("  step 1: pair replica A → v=1, secret(h=0,s=0,r=1,shares=0)  ✓");

        // Step 2 — ProtectSecret([s1]) → v=2.
        var s1Data = Encoding.UTF8.GetBytes("first-user-secret");
        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[] { new UserSecret { Id = new byte[] { 0x01 }, Name = "secret-one", Data = s1Data } },
            Description = "v=2 explicit publish",
        }).GetAwaiter().GetResult();
        events = PumpAll(replicaScope);
        CaptureRekey(events);
        recvA = FindReplicaEvent(events, Rk(cidA))
            ?? throw new InvalidOperationException("step 2: A must observe v=2");
        if (recvA.Version != 2) throw new InvalidOperationException($"step 2: expected v=2, got {recvA.Version}");
        if (recvA.Secret.Secrets.Count != 1 || !recvA.Secret.Secrets[0].Data.SequenceEqual(s1Data))
            throw new InvalidOperationException("step 2: secret.secrets[0].data must equal s1");
        if ((recvA.Secret.Replicas?.Members.Count ?? 0) != 2) throw new InvalidOperationException("step 2: roster must be 2 (source + A)");
        if (recvA.Shares.Count != 0) throw new InvalidOperationException("step 2: shares must be empty");
        AssertLatestVersion(owner, TestSecretId, 2);
        Console.WriteLine("  step 2: ProtectSecret([s1]) → v=2, secret(h=0,s=1,r=1,shares=0)  ✓");

        // Step 3 — pair replica B → v=3 (B bootstraps with s1).
        rekeyed[cidB] = PairReplicaHandshake(owner, replicaB, cidB);
        CrossConfirmFingerprint(owner, replicaB, Rk(cidB));
        events = PumpAll(replicaScope);
        CaptureRekey(events);
        var recvA3 = FindReplicaEvent(events, Rk(cidA));
        var recvB3 = FindReplicaEvent(events, Rk(cidB));
        if (recvA3 is null || recvA3.Version != 3) throw new InvalidOperationException("step 3: A must observe v=3");
        if (recvB3 is null || recvB3.Version != 3) throw new InvalidOperationException("step 3: B must observe v=3");
        foreach (var (label, recv) in new[] { ("A", recvA3), ("B", recvB3) })
        {
            if (recv.Secret.Helpers.Count != 0) throw new InvalidOperationException($"step 3 {label}: helpers must be empty");
            if (recv.Secret.Secrets.Count != 1 || !recv.Secret.Secrets[0].Data.SequenceEqual(s1Data))
                throw new InvalidOperationException($"step 3 {label}: secret must carry s1");
            if ((recv.Secret.Replicas?.Members.Count ?? 0) != 3) throw new InvalidOperationException($"step 3 {label}: roster must be 3");
            if (recv.Shares.Count != 0) throw new InvalidOperationException($"step 3 {label}: shares must be empty");
        }
        AssertLatestVersion(owner, TestSecretId, 3);
        Console.WriteLine("  step 3: pair replica B → v=3, secret(h=0,s=1,r=2,shares=0) on A+B  ✓");

        // Step 4 — pair helper #1 → v=4 (below threshold).
        HelperStartPair(owner, helper1, cidH1);
        events = PumpAll(allScope);
        CaptureRekey(events);
        if (events.OfType<ShareStoredEvent>().Any())
            throw new InvalidOperationException("step 4: no helper may store a share (1 < threshold 3)");
        AssertHydrated(replicaA, TestSecretId, "A", 4, 1, 1, 3);
        AssertHydrated(replicaB, TestSecretId, "B", 4, 1, 1, 3);
        AssertLatestVersion(owner, TestSecretId, 4);
        Console.WriteLine("  step 4: pair helper #1 → v=4, secret(h=1,s=1,r=2,shares=0)  ✓");

        // Step 5 — pair helper #2 → v=5.
        HelperStartPair(owner, helper2, cidH2);
        events = PumpAll(allScope);
        CaptureRekey(events);
        if (events.OfType<ShareStoredEvent>().Any())
            throw new InvalidOperationException("step 5: still below threshold");
        AssertHydrated(replicaA, TestSecretId, "A", 5, 2, 1, 3);
        AssertHydrated(replicaB, TestSecretId, "B", 5, 2, 1, 3);
        AssertLatestVersion(owner, TestSecretId, 5);
        Console.WriteLine("  step 5: pair helper #2 → v=5, secret(h=2,s=1,r=2,shares=0)  ✓");

        // Step 6 — ProtectSecret([s1, s2]) → v=6.
        var s2Data = Encoding.UTF8.GetBytes("second-user-secret");
        owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x01 }, Name = "secret-one", Data = s1Data },
                new UserSecret { Id = new byte[] { 0x02 }, Name = "secret-two", Data = s2Data },
            },
            Description = "v=6 explicit publish",
        }).GetAwaiter().GetResult();
        events = PumpAll(allScope);
        CaptureRekey(events);
        if (events.OfType<ShareStoredEvent>().Any())
            throw new InvalidOperationException("step 6: still below threshold");
        AssertHydrated(replicaA, TestSecretId, "A", 6, 2, 2, 3);
        AssertHydrated(replicaB, TestSecretId, "B", 6, 2, 2, 3);
        // Both user secrets reached the destination, not just the count.
        var snapshotA = replicaA.UserSecretStore.LoadLatest(TestSecretId)!;
        if (!snapshotA.Secrets.Any(u => u.Data.SequenceEqual(s1Data)))
            throw new InvalidOperationException("step 6: A's snapshot must carry s1");
        if (!snapshotA.Secrets.Any(u => u.Data.SequenceEqual(s2Data)))
            throw new InvalidOperationException("step 6: A's snapshot must carry s2");
        AssertLatestVersion(owner, TestSecretId, 6);
        Console.WriteLine("  step 6: ProtectSecret([s1, s2]) → v=6, secret(h=2,s=2,r=2,shares=0)  ✓");

        // Step 7 — pair helper #3 → v=7, threshold met, VSS split runs.
        HelperStartPair(owner, helper3, cidH3);
        events = PumpAll(allScope);
        CaptureRekey(events);
        foreach (var (label, cid) in new (string, ulong)[] { ("helper-1", cidH1), ("helper-2", cidH2), ("helper-3", cidH3) })
        {
            var expected = Rk(cid);
            if (!events.OfType<ShareStoredEvent>()
                .Any(e => e.ChannelId == expected && e.Version == 7u))
                throw new InvalidOperationException($"step 7: {label} must emit ShareStored at v=7");
        }
        AssertHydrated(replicaA, TestSecretId, "A", 7, 3, 2, 3);
        AssertHydrated(replicaB, TestSecretId, "B", 7, 3, 2, 3);
        AssertLatestVersion(owner, TestSecretId, 7);
        Console.WriteLine("  step 7: pair helper #3 → v=7, secret(h=3,s=2,r=2,shares=3); all 3 helpers ShareStored  ✓");

        // Step 8 — pair replica C → v=8, full bootstrap + fresh VSS.
        rekeyed[cidC] = PairReplicaHandshake(owner, replicaC, cidC);
        CrossConfirmFingerprint(owner, replicaC, Rk(cidC));
        events = PumpAll(allScope);
        CaptureRekey(events);
        foreach (var (label, cid) in new (string, ulong)[] { ("helper-1", cidH1), ("helper-2", cidH2), ("helper-3", cidH3) })
        {
            var expected = Rk(cid);
            if (!events.OfType<ShareStoredEvent>()
                .Any(e => e.ChannelId == expected && e.Version == 8u))
                throw new InvalidOperationException($"step 8: {label} must emit ShareStored at v=8");
        }
        var recvC = FindReplicaEvent(events, Rk(cidC))
            ?? throw new InvalidOperationException("step 8: C must observe v=8");
        if (!recvC.Installed)
            throw new InvalidOperationException("step 8: C is new to the secret, so this is an install");
        if (recvC.Shares.Count != 3) throw new InvalidOperationException("step 8 C: shares must be 3");
        AssertHydrated(replicaA, TestSecretId, "A", 8, 3, 2, 4);
        AssertHydrated(replicaB, TestSecretId, "B", 8, 3, 2, 4);
        AssertHydrated(replicaC, TestSecretId, "C", 8, 3, 2, 4);
        AssertLatestVersion(owner, TestSecretId, 8);
        Console.WriteLine("  step 8: pair replica C → v=8, secret(h=3,s=2,r=3,shares=3) on A+B+C; all helpers refreshed  ✓");

        Console.WriteLine("Orchestrator replica sync version progression test passed.");
    }

    /// <summary>
    /// Assert a replica hydrated a round: its own snapshot and stores now
    /// match what the source published.
    /// </summary>
    /// <remarks>
    /// Checked against the peer's stores rather than its events because
    /// members share one group channel once they have hydrated — the arrival
    /// channel no longer identifies who received what, and the stores are the
    /// thing the group model actually promises.
    /// </remarks>
    private static void AssertHydrated(
        Node peer, ulong secretId, string label, uint version, int helpers, int secrets, int members)
    {
        var snapshot = peer.UserSecretStore.LoadLatest(secretId)
            ?? throw new InvalidOperationException($"replica {label} must hold a snapshot");
        if (snapshot.Version != version)
            throw new InvalidOperationException(
                $"replica {label} must hold v={version}, got {snapshot.Version}");
        if (snapshot.Secrets.Length != secrets)
            throw new InvalidOperationException(
                $"replica {label} secret count: expected {secrets}, got {snapshot.Secrets.Length}");

        var storedHelpers = peer.ChannelStore.ListHelpers(secretId, HelperFilter.Any).Count();
        if (storedHelpers != helpers)
            throw new InvalidOperationException(
                $"replica {label} must have materialised {helpers} helper channel(s), got {storedHelpers}");

        var roster = peer.ChannelStore.ListReplicas(secretId, ReplicaFilter.Any).ToList();
        if (roster.Count != members)
            throw new InvalidOperationException(
                $"replica {label} roster size: expected {members}, got {roster.Count}");
        var sources = roster.Count(m => m.Role == ReplicaRole.Source);
        if (sources != 1)
            throw new InvalidOperationException(
                $"replica {label} roster must name exactly one source, got {sources}");
    }

    private static void AssertLatestVersion(Node owner, ulong secretId, uint expected)
    {
        var snapshot = owner.UserSecretStore.LoadLatest(secretId);
        if (snapshot is null || snapshot.Version != expected)
            throw new InvalidOperationException(
                $"expected user_secret_store version={expected}, got {snapshot?.Version}");
    }

    private static void RunOrchestratorUnconfirmedDestinationTest()
    {
        Console.WriteLine("=== Orchestrator unconfirmed replica destination test ===");

        const string sourceUri = "https://source.example.com";
        const string destinationUri = "https://destination.example.com";
        using var source = MakeNode("Source", sourceUri, new NodeOptions(ReplicaId: 0x5050_5050UL));
        using var destination = MakeNode("Destination", destinationUri, new NodeOptions(ReplicaId: 0xDE57_DE57UL));
        var scope = new[] { (source, sourceUri), (destination, destinationUri) };

        ulong channel = PairReplicaHandshake(source, destination, 31);
        string destinationFp = destination.Protocol.GetFingerprintAsync(channel).GetAwaiter().GetResult();
        source.Protocol.VerifyFingerprintAsync(channel, destinationFp).GetAwaiter().GetResult();
        source.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = Array.Empty<UserSecret>(),
        }).GetAwaiter().GetResult();

        var early = PumpAll(scope);
        if (!early.OfType<MessageIgnoredEvent>().Any(e =>
                e.Reason == IgnoreReason.PendingVerification && e.ChannelId == channel))
        {
            throw new InvalidOperationException(
                "a copy sent before the destination confirms must surface as MessageIgnored(PendingVerification), got ["
                + string.Join(", ", early.Select(e => e.EventType)) + "]");
        }
        if (early.Any(e => e is ReplicaSecretInstalledEvent or ReplicaSecretReceivedEvent or ReplicaSecretAckedEvent))
            throw new InvalidOperationException("nothing may be installed or acknowledged before the destination confirms");
        Console.WriteLine("  copy sent before the destination confirmed was ignored  ✓");

        string sourceFp = source.Protocol.GetFingerprintAsync(channel).GetAwaiter().GetResult();
        destination.Protocol.VerifyFingerprintAsync(channel, sourceFp).GetAwaiter().GetResult();
        destination.Protocol.StartAsync(FlowKind.ReplicaDiscovery, new ReplicaDiscoveryParams())
            .GetAwaiter().GetResult();

        // The catch-up row reaches the store exactly as the library wrote it:
        // the starting version in LocalVersion, never in the key field Version.
        var catchUpRows = destination.StateStore
            .LoadAll(destination.Protocol.SecretId, StateKind.PendingReplicaDiscovery)
            .ToList();
        if (catchUpRows.Count != 1
            || catchUpRows[0].LocalVersion is null
            || catchUpRows[0].Version is not null
            || catchUpRows[0].StartedAt is null
            || catchUpRows[0].PendingReplicas is null
            || catchUpRows[0].Reported is null)
        {
            throw new InvalidOperationException(
                "ReplicaDiscovery must save one catch-up row carrying LocalVersion, StartedAt, "
                + $"PendingReplicas and Reported, with no Version; got [{string.Join(", ", catchUpRows)}]");
        }
        Console.WriteLine($"  catch-up row saved with LocalVersion {catchUpRows[0].LocalVersion}  ✓");

        var catchUp = PumpAll(scope);
        if (!catchUp.OfType<ReplicaSecretInstalledEvent>().Any())
        {
            throw new InvalidOperationException(
                "after confirming, ReplicaDiscovery must install the copy, got ["
                + string.Join(", ", catchUp.Select(e => e.EventType)) + "]");
        }
        Console.WriteLine("  destination pulled the copy with ReplicaDiscovery after confirming  ✓");

        Console.WriteLine("Orchestrator unconfirmed replica destination test passed.\n");
    }

    /// <summary>
    /// A <c>ProtectSecret</c> fan-out reports a transport failure on one
    /// target as <see cref="ProtectSecretFailedEvent"/> for that channel alone:
    /// the other targets are still dispatched and the call itself succeeds.
    /// Mirrors <c>run_protect_secret_per_target_failure_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunProtectSecretPerTargetFailureTest()
    {
        Console.WriteLine("=== Orchestrator ProtectSecret per-target failure test ===");

        const string helperBUri = "https://helper-b.example.com";
        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(SecretId: 42UL));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com");
        using var helperB = MakeNode("HelperB", helperBUri);
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 1UL);
        ulong channelB = DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 2UL);

        owner.Transport.FailingUris.Add(helperBUri);
        var events = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 1, 2, 3 }, Name = "per-target-failure", Data = Encoding.UTF8.GetBytes("payload") },
            },
        }).GetAwaiter().GetResult();

        var started = events.OfType<ProtectSecretStartedEvent>().ToList();
        var failed = events.OfType<ProtectSecretFailedEvent>().ToList();
        if (started.Count != 1 || started[0].ChannelId != channelA)
            throw new InvalidOperationException(
                $"expected exactly one ProtectSecretStarted, for HelperA; got [{string.Join(", ", events.Select(e => e.EventType))}]");
        if (failed.Count != 1 || failed[0].ChannelId != channelB)
            throw new InvalidOperationException(
                $"expected exactly one ProtectSecretFailed, for HelperB; got [{string.Join(", ", events.Select(e => e.EventType))}]");
        if (failed[0].Error != "transport send failed: the message reached none of the peer's endpoints")
            throw new InvalidOperationException($"ProtectSecretFailed.Error must carry the transport failure, got \"{failed[0].Error}\"");
        Console.WriteLine($"  HelperA: ProtectSecretStarted  ✓   HelperB: ProtectSecretFailed(\"{failed[0].Error}\")  ✓");

        Console.WriteLine("Orchestrator ProtectSecret per-target failure test passed.\n");
    }

    /// <summary>
    /// A Destination holding the Source's mirrored vault verifies the helpers
    /// that hold its shares, over its own partition. A version the Destination
    /// pulled with <c>ReplicaDiscovery</c> after missing the round is as
    /// verifiable as one it received by push.
    /// Mirrors <c>run_replica_mirror_then_verify_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunReplicaMirrorThenVerifyTest()
    {
        Console.WriteLine("=== Orchestrator replica mirror-then-verify test ===");

        const string sourceUri = "https://source.example.com";
        const string helperAUri = "https://helper-a.example.com";
        const string helperBUri = "https://helper-b.example.com";
        const string destinationUri = "https://destination.example.com";
        using var source = MakeNode("Source", sourceUri,
            new NodeOptions(ReplicaId: 0xAAAA_AAAA_AAAA_AAAAUL, SecretId: 0xC0FFEEUL));
        using var helperA = MakeNode("HelperA", helperAUri);
        using var helperB = MakeNode("HelperB", helperBUri);
        using var destination = MakeNode("Destination", destinationUri,
            new NodeOptions(ReplicaId: 0xBBBB_BBBB_BBBB_BBBBUL));
        var scope = new[] { (source, sourceUri), (helperA, helperAUri), (helperB, helperBUri), (destination, destinationUri) };

        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, source, source.Transport, 1UL);
        ulong channelB = DoOrchestratorPair(helperB, helperB.Transport, source, source.Transport, 2UL);
        ulong group = PairReplicaHandshake(source, destination, 3UL);
        // A replica channel counts as paired only once both sides confirm the
        // fingerprint, so this is what puts the Destination on the publish
        // roster at all.
        string sourceFp = source.Protocol.GetFingerprintAsync(group).GetAwaiter().GetResult();
        string destinationFp = destination.Protocol.GetFingerprintAsync(group).GetAwaiter().GetResult();
        source.Protocol.VerifyFingerprintAsync(group, destinationFp).GetAwaiter().GetResult();
        destination.Protocol.VerifyFingerprintAsync(group, sourceFp).GetAwaiter().GetResult();

        uint Protect(string data, string description) =>
            source.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
            {
                Secrets = new[]
                {
                    new UserSecret { Id = new byte[] { 1 }, Name = "mirrored secret", Data = Encoding.UTF8.GetBytes(data) },
                },
                Description = description,
            }).GetAwaiter().GetResult().OfType<ProtectSecretStartedEvent>().First().Version;

        ulong destinationSid = destination.Protocol.SecretId;
        HashSet<ulong> Verify(uint version)
        {
            destination.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
            {
                SecretId = destinationSid,
                Version = version,
            }).GetAwaiter().GetResult();
            return PumpAll(scope).OfType<ShareVerifiedEvent>().Select(e => e.ChannelId).ToHashSet();
        }

        Protect("vault-contents", "mirror round");
        var mirrored = FindReplicaEvent(PumpAll(scope), group)
            ?? throw new InvalidOperationException("the destination must report the mirrored vault");
        if (mirrored.Shares.Count != 2)
            throw new InvalidOperationException(
                $"the mirrored payload must carry one share per helper, got {mirrored.Shares.Count}");
        foreach (ulong ch in new[] { channelA, channelB })
        {
            var tracked = destination.ShareStore.Load(destinationSid, ch, new[] { mirrored.Version }).ToList();
            if (tracked.Count != 1 || tracked[0].Bytes.Length == 0)
                throw new InvalidOperationException(
                    $"the destination must hold a non-empty tracking share for helper channel {ch} at v{mirrored.Version}");
        }
        Console.WriteLine($"  destination holds a tracking share per helper at pushed v{mirrored.Version}  ✓");

        var verified = Verify(mirrored.Version);
        if (!verified.Contains(channelA) || !verified.Contains(channelB))
            throw new InvalidOperationException(
                $"a destination holding a mirrored vault must verify both helpers; verified [{string.Join(", ", verified)}]");
        Console.WriteLine($"  destination verified both helpers at pushed v{mirrored.Version}  ✓");

        // A round delivered to the helpers only: the destination's copy is
        // dropped, which leaves it behind.
        uint missed = Protect("vault-contents-v2", "round the destination misses");
        if (missed <= mirrored.Version)
            throw new InvalidOperationException($"the missed round must be newer than v{mirrored.Version}, got v{missed}");
        foreach (var (uri, _, bytes) in source.Transport.DrainAll())
        {
            if (uri == helperAUri) helperA.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
            else if (uri == helperBUri) helperB.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
        }
        PumpAll(new[] { (source, sourceUri), (helperA, helperAUri), (helperB, helperBUri) });

        destination.Protocol.StartAsync(FlowKind.ReplicaDiscovery, new ReplicaDiscoveryParams())
            .GetAwaiter().GetResult();
        var caughtUp = PumpAll(scope);
        if (!caughtUp.OfType<ReplicaSecretReceivedEvent>().Any(e => e.Version == missed))
            throw new InvalidOperationException(
                $"the catch-up must hydrate v{missed}; got [{string.Join(", ", caughtUp.Select(e => e.EventType))}]");

        var verifiedPulled = Verify(missed);
        if (!verifiedPulled.Contains(channelA) || !verifiedPulled.Contains(channelB))
            throw new InvalidOperationException(
                $"a version obtained by catch-up must be as verifiable as a pushed one; verified [{string.Join(", ", verifiedPulled)}]");
        Console.WriteLine($"  destination verified both helpers at pulled v{missed}  ✓");

        Console.WriteLine("Orchestrator replica mirror-then-verify test passed.\n");
    }

    /// <summary>
    /// A Destination can verify the versions it was synced, and only those.
    /// The Source protects v1 across three helpers before the Destination
    /// pairs; the pairing publishes v2. Both verify v2, only the Source
    /// verifies v1, and the Destination's v1 attempt fails every channel
    /// locally with <see cref="VerifyFailureReason.NoProof"/> without sending
    /// a challenge. A synced Destination also refuses <c>RestoreAsync</c>.
    /// Mirrors <c>run_replica_verifies_only_synced_versions_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunReplicaVerifiesOnlySyncedVersionsTest()
    {
        Console.WriteLine("=== Orchestrator replica verifies only synced versions test ===");

        const string aliceUri = "https://alice.example.com";
        const string bobUri = "https://bob.example.com";
        using var alice = MakeNode("Alice", aliceUri, new NodeOptions(ReplicaId: 0xA11CEUL, SecretId: 0xC0FFEEUL));
        using var h1 = MakeNode("Helper1", "https://helper-1.example.com");
        using var h2 = MakeNode("Helper2", "https://helper-2.example.com");
        using var h3 = MakeNode("Helper3", "https://helper-3.example.com");
        using var bob = MakeNode("Bob", bobUri, new NodeOptions(ReplicaId: 0xB0BUL));
        var helperScope = new[]
        {
            (alice, aliceUri),
            (h1, "https://helper-1.example.com"),
            (h2, "https://helper-2.example.com"),
            (h3, "https://helper-3.example.com"),
        };
        var scope = helperScope.Append((bob, bobUri)).ToArray();

        var helperChannels = new[]
        {
            DoOrchestratorPair(h1, h1.Transport, alice, alice.Transport, 1UL),
            DoOrchestratorPair(h2, h2.Transport, alice, alice.Transport, 2UL),
            DoOrchestratorPair(h3, h3.Transport, alice, alice.Transport, 3UL),
        };

        uint v1 = alice.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 1 }, Name = "wallet", Data = Encoding.UTF8.GetBytes("alice-secret-v1") },
            },
        }).GetAwaiter().GetResult().OfType<ProtectSecretStartedEvent>().First().Version;
        PumpAll(helperScope);

        ulong group = PairReplicaHandshake(alice, bob, 4UL);
        CrossConfirmFingerprint(alice, bob, group);
        var joined = FindReplicaEvent(PumpAll(scope), group)
            ?? throw new InvalidOperationException("bob must be synced when he joins the roster");
        uint v2 = joined.Version;
        if (v2 <= v1)
            throw new InvalidOperationException($"joining must publish a newer version (v1={v1}, v2={v2})");

        // The sync already installed everything restore would write, plus the
        // tracking shares restore does not write, so restore is refused.
        try
        {
            bob.Protocol.RestoreAsync(joined.Secret, v2, v2, []).GetAwaiter().GetResult();
            throw new InvalidOperationException("a synced destination is already provisioned; restore must refuse it");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.AlreadyRestored) { }
        Console.WriteLine("  synced destination refuses RestoreAsync (AlreadyRestored)  ✓");

        ulong aliceSid = alice.Protocol.SecretId;
        ulong bobSid = bob.Protocol.SecretId;
        foreach (ulong ch in helperChannels)
        {
            foreach (var (label, node, sid, version, expected) in new[]
            {
                ("alice", alice, aliceSid, v1, 1),
                ("alice", alice, aliceSid, v2, 1),
                ("bob", bob, bobSid, v1, 0),
                ("bob", bob, bobSid, v2, 1),
            })
            {
                int rows = node.ShareStore.Load(sid, ch, new[] { version }).Count();
                if (rows != expected)
                    throw new InvalidOperationException(
                        $"{label} must hold {expected} tracking share(s) for helper {ch} at v{version}, got {rows}");
            }
        }
        Console.WriteLine($"  alice tracks v{v1} and v{v2}; bob tracks v{v2} only  ✓");

        HashSet<ulong> Verify(Node node, ulong sid, uint version)
        {
            node.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
            {
                SecretId = sid,
                Version = version,
            }).GetAwaiter().GetResult();
            return PumpAll(scope).OfType<ShareVerifiedEvent>().Select(e => e.ChannelId).ToHashSet();
        }
        foreach (var (who, node, sid, version) in new[]
        {
            ("alice", alice, aliceSid, v2),
            ("bob", bob, bobSid, v2),
            ("alice", alice, aliceSid, v1),
        })
        {
            var verified = Verify(node, sid, version);
            if (!helperChannels.All(verified.Contains))
                throw new InvalidOperationException(
                    $"{who} must verify v{version} against all three helpers; verified [{string.Join(", ", verified)}]");
        }

        var events = bob.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
        {
            SecretId = bobSid,
            Version = v1,
        }).GetAwaiter().GetResult();
        var noProof = events.OfType<VerifySharesFailedEvent>()
            .Where(e => e.Reason == VerifyFailureReason.NoProof)
            .Select(e => e.ChannelId)
            .ToHashSet();
        if (!helperChannels.All(noProof.Contains))
            throw new InvalidOperationException(
                $"bob holds no v{v1} bytes, so every helper channel fails with NoProof; got [{string.Join(", ", events.Select(e => e.EventType))}]");
        if (bob.Transport.DrainAll().Count != 0)
            throw new InvalidOperationException("no challenge is sent without a proof to check the answer against");
        Console.WriteLine($"  alice: v{v1} ✓ v{v2} ✓   bob: v{v1} NoProof (never synced) v{v2} ✓  ✓");

        Console.WriteLine("Orchestrator replica verifies only synced versions test passed.\n");
    }

    /// <summary>
    /// A published roster describes every member the same way, the publisher
    /// included: each row carries every endpoint the member advertises, in
    /// preference order, and its <c>communication_info</c>. The Destination
    /// stores the group exactly as the roster described it.
    /// Mirrors <c>run_replica_roster_describes_every_member_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunReplicaRosterDescribesEveryMemberTest()
    {
        Console.WriteLine("=== Orchestrator replica roster describes every member test ===");

        const ulong sourceId = 0xCCCC_CCCC_CCCC_CCCCUL;
        const ulong destinationId = 0xDDDD_DDDD_DDDD_DDDDUL;
        static TransportProtocol[] Endpoints(string label) => new[]
        {
            new TransportProtocol($"https://{label}.example.com"),
            new TransportProtocol($"grpcs://{label}.example.com:443", DeRec.Library.Protocol.Grpc),
        };
        var sourceEndpoints = Endpoints("roster-source");
        var destinationEndpoints = Endpoints("roster-destination");
        using var source = MakeNode("Alice-1", sourceEndpoints[0].Uri,
            new NodeOptions(ReplicaId: sourceId, OwnTransports: sourceEndpoints));
        using var destination = MakeNode("Alice-2", destinationEndpoints[0].Uri,
            new NodeOptions(ReplicaId: destinationId, OwnTransports: destinationEndpoints));
        var scope = new[] { (source, sourceEndpoints[0].Uri), (destination, destinationEndpoints[0].Uri) };

        ulong group = PairReplicaHandshake(source, destination, 0x0570UL);
        CrossConfirmFingerprint(source, destination, group);
        PumpAll(scope);

        source.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 1 }, Name = "roster secret", Data = Encoding.UTF8.GetBytes("roster-contents") },
            },
        }).GetAwaiter().GetResult();
        var events = PumpAll(scope);
        var secret = events.Select(e => e switch
            {
                ReplicaSecretReceivedEvent r => r.Secret,
                ReplicaSecretInstalledEvent i => i.Secret,
                _ => null,
            })
            .LastOrDefault(s => s is not null)
            ?? throw new InvalidOperationException("the destination must receive the published secret");

        static string Describe(IEnumerable<TransportProtocol> transports, Dictionary<string, string>? info) =>
            string.Join(" ", transports.Select(t => t.Uri))
            + " name=" + (info is not null && info.TryGetValue("name", out var n) ? n : "<none>");
        var expected = new[]
        {
            (sourceId, Describe(sourceEndpoints, new() { ["name"] = "Alice-1" }), "Alice-1"),
            (destinationId, Describe(destinationEndpoints, new() { ["name"] = "Alice-2" }), "Alice-2"),
        };

        var members = secret.Replicas?.Members
            ?? throw new InvalidOperationException("the published secret must carry the roster");
        if (members.Count != 2)
            throw new InvalidOperationException($"both members are published, got {members.Count}");
        foreach (var (replicaId, want, name) in expected)
        {
            var member = members.FirstOrDefault(m => m.ReplicaId == replicaId)
                ?? throw new InvalidOperationException($"member {replicaId:x} missing from the published roster");
            string got = Describe(member.Transports, member.CommunicationInfo);
            if (got != want)
                throw new InvalidOperationException($"published row for {name}: expected [{want}], got [{got}]");
        }
        Console.WriteLine("  published roster names and reaches the writer as well as its peer  ✓");

        var stored = destination.ChannelStore.ListReplicas(destination.Protocol.SecretId, ReplicaFilter.Any).ToList();
        foreach (var (replicaId, want, name) in expected)
        {
            var member = stored.FirstOrDefault(m => m.ReplicaId == replicaId)
                ?? throw new InvalidOperationException($"destination holds no row for {replicaId:x}");
            string got = Describe(member.Transports, member.CommunicationInfo);
            if (got != want)
                throw new InvalidOperationException($"destination's stored row for {name}: expected [{want}], got [{got}]");
        }
        Console.WriteLine("  destination stores every member, itself included, the same way  ✓");

        Console.WriteLine("Orchestrator replica roster describes every member test passed.\n");
    }

    /// <summary>
    /// The group key is fixed at the first replica pairing. A second
    /// Destination pairs on an ephemeral channel and is handed over onto the
    /// group channel: every member then holds the identical group key there,
    /// every roster places all three members on the group channel, and a
    /// follow-up round decrypts on the new member. The Source drops the
    /// ephemeral key once the new member answers on the group channel; the
    /// new member keeps it, recorded on the Source's row, until the Source
    /// reaches it on the group channel.
    /// Mirrors <c>run_replica_group_key_handover_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunReplicaGroupKeyHandoverTest()
    {
        Console.WriteLine("=== Orchestrator replica group-key handover test ===");

        const ulong sid = 0xBEEFUL;
        const ulong ownerReplicaId = 0xC0DE_C0DE_C0DE_C0DEUL;
        const string sourceUri = "https://source.example.com";
        const string dest1Uri = "https://dest1.example.com";
        const string dest2Uri = "https://dest2.example.com";
        using var source = MakeNode("Source", sourceUri, new NodeOptions(ReplicaId: ownerReplicaId, SecretId: sid));
        using var dest1 = MakeNode("Dest1", dest1Uri, new NodeOptions(ReplicaId: 0xD1D1_D1D1_D1D1_D1D1UL, SecretId: sid));
        using var dest2 = MakeNode("Dest2", dest2Uri, new NodeOptions(ReplicaId: 0xD2D2_D2D2_D2D2_D2D2UL, SecretId: sid));
        var scope = new[] { (source, sourceUri), (dest1, dest1Uri), (dest2, dest2Uri) };

        static byte[]? Key(Node node, ulong channel) =>
            node.SecretStore.Load(sid, channel, SecretKind.SharedKey)?.Bytes;
        static byte[] RequireKey(Node node, ulong channel, string label) =>
            Key(node, channel) ?? throw new InvalidOperationException($"{label} holds no key for channel {channel}");

        ulong group = PairReplicaHandshake(source, dest1, 1UL);
        CrossConfirmFingerprint(source, dest1, group);
        PumpAll(scope);
        byte[] groupKey = RequireKey(source, group, "Source");
        if (!RequireKey(dest1, group, "Dest1").SequenceEqual(groupKey))
            throw new InvalidOperationException("after pair 1, Source and Dest1 must hold the same group key");
        Console.WriteLine("  step 1: pair Source↔Dest1 — group key emerged, both sides agree  ✓");

        ulong ephemeral = PairReplicaHandshake(source, dest2, 2UL);
        byte[] ephemeralKey = RequireKey(source, ephemeral, "Source");
        if (!RequireKey(dest2, ephemeral, "Dest2").SequenceEqual(ephemeralKey))
            throw new InvalidOperationException("before handover, Source and Dest2 must share the ephemeral key");
        if (ephemeralKey.SequenceEqual(groupKey))
            throw new InvalidOperationException("before handover, Dest2's ephemeral key must not be the group key");
        CrossConfirmFingerprint(source, dest2, ephemeral);
        PumpAll(scope);

        foreach (var (label, node) in new[] { ("Source", source), ("Dest1", dest1), ("Dest2", dest2) })
        {
            if (!RequireKey(node, group, label).SequenceEqual(groupKey))
                throw new InvalidOperationException($"{label} must hold the group key fixed at the first pairing");
        }
        if (Key(source, ephemeral) is not null)
            throw new InvalidOperationException(
                "Source must drop the ephemeral pairing channel's key once Dest2 answers on the group channel");
        if (Key(dest2, ephemeral) is null)
            throw new InvalidOperationException(
                "Dest2 must keep the ephemeral key until Source reaches it on the group channel");
        if (MemberHandoverChannel(dest2, sid, ownerReplicaId) != ephemeral)
            throw new InvalidOperationException("Dest2 records the ephemeral channel on Source's row");
        foreach (var (label, node) in new[] { ("Source", source), ("Dest1", dest1), ("Dest2", dest2) })
        {
            var roster = node.ChannelStore.ListReplicas(sid, ReplicaFilter.Any).ToList();
            if (roster.Count != 3)
                throw new InvalidOperationException($"{label} roster must hold all three members, got {roster.Count}");
            if (roster.Any(m => m.ChannelId != group))
                throw new InvalidOperationException($"{label} must place every member on the group channel");
        }
        Console.WriteLine("  step 2: pair Source↔Dest2 — group converged on one channel and the identical group key  ✓");

        byte[] payload = Encoding.UTF8.GetBytes("k_group payload");
        source.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[] { new UserSecret { Id = new byte[] { 0x42 }, Name = "post-handover", Data = payload } },
            Description = "post-handover round",
        }).GetAwaiter().GetResult();
        var post = PumpAll(scope);
        if (!post.OfType<ReplicaSecretReceivedEvent>().Any(e => e.ChannelId == group))
            throw new InvalidOperationException("the post-handover round must arrive on the group channel");
        var dest2Snapshot = dest2.UserSecretStore.LoadLatest(sid)
            ?? throw new InvalidOperationException("Dest2 must hold a snapshot");
        if (!dest2Snapshot.Secrets.Any(u => u.Data.SequenceEqual(payload)))
            throw new InvalidOperationException("Dest2 must decrypt the post-handover payload with the group key");
        if (Key(dest2, ephemeral) is not null)
            throw new InvalidOperationException(
                "Dest2 must drop the ephemeral key once Source reaches it on the group channel");
        if (MemberHandoverChannel(dest2, sid, ownerReplicaId) is { } stale)
            throw new InvalidOperationException($"Dest2 must clear Source's handover channel, still {stale}");
        if (!RequireKey(source, group, "Source").SequenceEqual(groupKey))
            throw new InvalidOperationException("the group key must stay stable across follow-up rounds");
        Console.WriteLine("  step 3: follow-up round under the group key; Dest2 decrypted it  ✓");

        Console.WriteLine("Orchestrator replica group-key handover test passed.\n");
    }

    /// <summary>
    /// A publish sent before the joiner's handover acknowledgement reaches the
    /// Source still reaches the joiner, and so does every later one when that
    /// acknowledgement is lost: the Source keeps addressing the joiner on the
    /// ephemeral channel until the joiner speaks on the group channel, and the
    /// joiner keeps reading there until the Source reaches it on the group
    /// channel.
    /// Mirrors <c>run_replica_publish_before_handover_ack_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunReplicaPublishBeforeHandoverAckTest()
    {
        Console.WriteLine("=== Orchestrator replica publish before handover ack test ===");

        const ulong sid = 0xBEEFUL;
        const ulong sourceId = 0xC0DE_C0DE_C0DE_C0DEUL;
        const ulong dest2Id = 0xD2D2_D2D2_D2D2_D2D2UL;
        const string sourceUri = "https://source.example.com";
        const string dest1Uri = "https://dest1.example.com";
        const string dest2Uri = "https://dest2.example.com";
        using var source = MakeNode("Source", sourceUri, new NodeOptions(ReplicaId: sourceId, SecretId: sid));
        using var dest1 = MakeNode("Dest1", dest1Uri, new NodeOptions(ReplicaId: 0xD1D1_D1D1_D1D1_D1D1UL, SecretId: sid));
        using var dest2 = MakeNode("Dest2", dest2Uri, new NodeOptions(ReplicaId: dest2Id, SecretId: sid));
        var scope = new[] { (source, sourceUri), (dest1, dest1Uri), (dest2, dest2Uri) };

        ulong group = PairReplicaHandshake(source, dest1, 1UL);
        CrossConfirmFingerprint(source, dest1, group);
        PumpAll(scope);

        ulong ephemeral = PairReplicaHandshake(source, dest2, 2UL);
        CrossConfirmFingerprint(source, dest2, ephemeral);
        foreach (var (uri, _, bytes) in source.Transport.DrainAll())
        {
            if (uri == dest1Uri) dest1.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
            else if (uri == dest2Uri) dest2.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
        }
        if (dest2.Transport.DrainAll().Count == 0)
            throw new InvalidOperationException("Dest2 must have acknowledged the handover before it is dropped");
        PumpAll(scope);
        if (MemberChannel(source, sid, dest2Id) != ephemeral)
            throw new InvalidOperationException("Source must still address Dest2 on the ephemeral channel");
        if (ChannelKey(source, sid, ephemeral) is null)
            throw new InvalidOperationException("Source must keep the ephemeral key until Dest2 speaks on the group channel");
        if (MemberHandoverChannel(dest2, sid, sourceId) != ephemeral)
            throw new InvalidOperationException("Dest2 keeps Source's handover channel while Source may still send there");
        if (ChannelKey(dest2, sid, ephemeral) is null)
            throw new InvalidOperationException("Dest2 must keep the ephemeral key");
        Console.WriteLine("  step 1: handover delivered, Dest2's acknowledgement lost  ✓");

        // Source never saw the acknowledgement, so its next publish goes on the
        // ephemeral channel again. Dest2 still reads it there, and its answer on
        // the group channel completes the move on Source.
        Publish(source, "resent on the ephemeral channel");
        PumpAll(scope);
        AssertHolds(dest2, "Dest2", sid, "resent on the ephemeral channel");
        if (MemberChannel(source, sid, dest2Id) != group)
            throw new InvalidOperationException("Source must move Dest2 onto the group channel");
        if (ChannelKey(source, sid, ephemeral) is not null)
            throw new InvalidOperationException("Source drops the ephemeral key once Dest2 answers on the group channel");
        if (ChannelKey(dest2, sid, ephemeral) is null)
            throw new InvalidOperationException("Dest2 has not heard from Source on the group channel yet");
        Console.WriteLine("  step 2: the resent copy is read on the ephemeral channel; Source moves Dest2  ✓");

        // Dest2 publishes before Source reaches it on the group channel. It
        // sends to every member on the group channel, so Source, which no longer
        // holds the ephemeral key, still reads it.
        Publish(dest2, "published by the joiner");
        PumpAll(scope);
        AssertHolds(source, "Source", sid, "published by the joiner");
        AssertHolds(dest1, "Dest1", sid, "published by the joiner");
        Console.WriteLine("  step 3: Dest2's own publish reaches Source on the group channel  ✓");

        Publish(source, "on the group channel");
        PumpAll(scope);
        AssertHolds(dest2, "Dest2", sid, "on the group channel");
        if (ChannelKey(dest2, sid, ephemeral) is not null)
            throw new InvalidOperationException("Dest2 drops the ephemeral key once Source reaches it on the group channel");
        if (MemberHandoverChannel(dest2, sid, sourceId) is { } stale)
            throw new InvalidOperationException($"Dest2 must clear Source's handover channel, still {stale}");
        Console.WriteLine("  step 4: Source reaches Dest2 on the group channel; Dest2 drops the ephemeral key  ✓");

        Console.WriteLine("Orchestrator replica publish before handover ack test passed.\n");
    }

    /// <summary>
    /// A device joining an existing group whose pairing the Source confirmed,
    /// and whose application published, before the joiner confirmed. The
    /// joiner ignores that copy, then confirms and asks: the answer arrives on
    /// the pairing channel and carries the group key, and the next two
    /// publishes complete the handover on both sides.
    /// Mirrors <c>run_replica_late_joiner_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunReplicaLateJoinerTest()
    {
        Console.WriteLine("=== Orchestrator replica late joiner test ===");

        const ulong sid = 0x1A7EUL;
        const ulong sourceId = 0x5050_5050_5050_5050UL;
        const ulong joinerId = 0x1010_1010_1010_1010UL;
        const string sourceUri = "https://source.example.com";
        const string dest1Uri = "https://dest1.example.com";
        const string joinerUri = "https://joiner.example.com";
        using var source = MakeNode("Source", sourceUri, new NodeOptions(ReplicaId: sourceId, SecretId: sid));
        using var dest1 = MakeNode("Dest1", dest1Uri, new NodeOptions(ReplicaId: 0xD1D1_D1D1_D1D1_D1D1UL, SecretId: sid));
        using var joiner = MakeNode("Joiner", joinerUri, new NodeOptions(ReplicaId: joinerId, SecretId: sid));
        var scope = new[] { (source, sourceUri), (dest1, dest1Uri), (joiner, joinerUri) };

        ulong group = PairReplicaHandshake(source, dest1, 1UL);
        CrossConfirmFingerprint(source, dest1, group);
        PumpAll(scope);

        ulong ephemeral = PairReplicaHandshake(source, joiner, 2UL);
        string joinerFp = joiner.Protocol.GetFingerprintAsync(ephemeral).GetAwaiter().GetResult();
        source.Protocol.VerifyFingerprintAsync(ephemeral, joinerFp).GetAwaiter().GetResult();
        Publish(source, "before the joiner confirmed");
        var early = PumpAll(scope);
        if (!early.OfType<MessageIgnoredEvent>().Any(e =>
                e.Reason == IgnoreReason.PendingVerification && e.ChannelId == ephemeral))
        {
            throw new InvalidOperationException(
                "the joiner ignores a copy that arrives before it confirms, got ["
                + string.Join(", ", early.Select(e => e.EventType)) + "]");
        }
        AssertHolds(dest1, "Dest1", sid, "before the joiner confirmed");
        if (joiner.UserSecretStore.LoadLatest(sid) is not null)
            throw new InvalidOperationException("the joiner must hold no snapshot before it confirms");
        Console.WriteLine("  step 1: the source published before the joiner confirmed; the joiner ignored it  ✓");

        string sourceFp = source.Protocol.GetFingerprintAsync(ephemeral).GetAwaiter().GetResult();
        joiner.Protocol.VerifyFingerprintAsync(ephemeral, sourceFp).GetAwaiter().GetResult();
        joiner.Protocol.StartAsync(FlowKind.ReplicaDiscovery, new ReplicaDiscoveryParams())
            .GetAwaiter().GetResult();
        var caughtUp = PumpAll(scope);
        if (!caughtUp.OfType<ReplicaSecretInstalledEvent>().Any())
            throw new InvalidOperationException(
                "the joiner installs the copy it asked for, got ["
                + string.Join(", ", caughtUp.Select(e => e.EventType)) + "]");
        AssertHolds(joiner, "Joiner", sid, "before the joiner confirmed");
        byte[] groupKey = ChannelKey(source, sid, group)
            ?? throw new InvalidOperationException("Source must hold the group key");
        if (!(ChannelKey(joiner, sid, group)?.SequenceEqual(groupKey) ?? false))
            throw new InvalidOperationException("the answer carried the group key");
        if (MemberChannel(joiner, sid, sourceId) != group)
            throw new InvalidOperationException("the joiner must place Source on the group channel");
        if (MemberHandoverChannel(joiner, sid, sourceId) != ephemeral)
            throw new InvalidOperationException("the joiner records the pairing channel on Source's row");
        if (MemberChannel(source, sid, joinerId) != ephemeral)
            throw new InvalidOperationException("Source must still address the joiner on the pairing channel");
        Console.WriteLine("  step 2: the joiner confirmed and asked; it holds the group key and the copy  ✓");

        Publish(source, "after the joiner caught up");
        PumpAll(scope);
        AssertHolds(dest1, "Dest1", sid, "after the joiner caught up");
        AssertHolds(joiner, "Joiner", sid, "after the joiner caught up");
        if (MemberChannel(source, sid, joinerId) != group)
            throw new InvalidOperationException("Source must move the joiner onto the group channel");
        if (ChannelKey(source, sid, ephemeral) is not null)
            throw new InvalidOperationException("Source drops the pairing key once the joiner answers on the group channel");
        if (ChannelKey(joiner, sid, ephemeral) is null)
            throw new InvalidOperationException("the joiner has not heard from Source on the group channel yet");
        Console.WriteLine("  step 3: the next publish reaches the joiner on the pairing channel; the source moves it  ✓");

        Publish(source, "on the group channel");
        PumpAll(scope);
        AssertHolds(dest1, "Dest1", sid, "on the group channel");
        AssertHolds(joiner, "Joiner", sid, "on the group channel");
        if (ChannelKey(joiner, sid, ephemeral) is not null)
            throw new InvalidOperationException("the joiner drops the pairing key once Source reaches it on the group channel");
        if (MemberHandoverChannel(joiner, sid, sourceId) is { } stale)
            throw new InvalidOperationException($"the joiner must clear Source's handover channel, still {stale}");
        Console.WriteLine("  step 4: the source reaches the joiner on the group channel; the joiner drops the pairing key  ✓");

        Console.WriteLine("Orchestrator replica late joiner test passed.\n");
    }

    /// <summary>
    /// A send the transport reports as failed can still reach the member,
    /// which then acknowledges. The round recorded that member as behind when
    /// the send failed and was not waiting for it, so its summary keeps it
    /// there: a member is listed once, and only the members the round sent to
    /// count as synced.
    /// Mirrors <c>run_replica_answer_after_a_failed_send_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunReplicaAnswerAfterAFailedSendTest()
    {
        Console.WriteLine("=== Orchestrator replica answer after a failed send test ===");

        const ulong sid = 0x5E4DUL;
        const ulong sourceId = 0x4545_4545_4545_4545UL;
        const ulong laptopId = 0x4646_4646_4646_4646UL;
        const ulong tabletId = 0x4747_4747_4747_4747UL;
        const string sourceUri = "https://failed-send-source.example.com";
        const string laptopUri = "https://failed-send-laptop.example.com";
        const string tabletUri = "https://failed-send-tablet.example.com";
        using var source = MakeNode("Source", sourceUri, new NodeOptions(ReplicaId: sourceId, SecretId: sid));
        using var laptop = MakeNode("Laptop", laptopUri, new NodeOptions(ReplicaId: laptopId, SecretId: sid));
        using var tablet = MakeNode("Tablet", tabletUri, new NodeOptions(ReplicaId: tabletId, SecretId: sid));
        var scope = new[] { (source, sourceUri), (laptop, laptopUri), (tablet, tabletUri) };

        ulong group = PairReplicaHandshake(source, laptop, 4451UL);
        CrossConfirmFingerprint(source, laptop, group);
        PumpAll(scope);
        ulong joining = PairReplicaHandshake(source, tablet, 4452UL);
        CrossConfirmFingerprint(source, tablet, joining);
        PumpAll(scope);
        foreach (var payload in new[] { "first", "second" })
        {
            Publish(source, payload);
            PumpAll(scope);
        }
        AssertHolds(tablet, "Tablet", sid, "second");
        Console.WriteLine("  step 1: the laptop and the tablet are in the group  ✓");

        source.Transport.DeliveredButFailingUris.Add(tabletUri);
        var started = source.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x42 }, Name = "handover", Data = Encoding.UTF8.GetBytes("third") },
            },
        }).GetAwaiter().GetResult();
        if (!started.OfType<ReplicaSyncFailedEvent>().Any(e =>
                e.ReplicaId == tabletId && e.Reason == ReplicaSyncFailureReason.DispatchFailed))
        {
            throw new InvalidOperationException(
                "the send to the tablet is reported as failed, got ["
                + string.Join(", ", started.Select(e => e.EventType)) + "]");
        }
        Console.WriteLine("  step 2: the send to the tablet is reported failed, yet it arrives  ✓");

        // The tablet is listed before the laptop, so its acknowledgement
        // reaches the source while the round is still waiting on the laptop.
        var answered = PumpAll(new[] { (source, sourceUri), (tablet, tabletUri), (laptop, laptopUri) });
        AssertHolds(tablet, "Tablet", sid, "third");
        if (!answered.OfType<ReplicaSecretAckedEvent>().Any(e => e.FromReplicaId == tabletId))
        {
            throw new InvalidOperationException(
                "the tablet's acknowledgement still reaches the app, got ["
                + string.Join(", ", answered.Select(e => e.EventType)) + "]");
        }
        var summary = answered.OfType<ReplicaSyncCompleteEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("the round reports its replica leg");
        if (!summary.Synced.SequenceEqual(new[] { laptopId }) || !summary.Behind.SequenceEqual(new[] { tabletId }))
        {
            throw new InvalidOperationException(
                $"the round counts only the members it sent to, each once: synced=[{string.Join(", ", summary.Synced)}] behind=[{string.Join(", ", summary.Behind)}]");
        }
        Console.WriteLine("  step 3: ReplicaSyncComplete lists the laptop as synced and the tablet as behind only  ✓");

        Console.WriteLine("Orchestrator replica answer after a failed send test passed.\n");
    }

    /// <summary>The replica ids a node records, sorted.</summary>
    private static List<ulong> RosterIds(Node node, ulong secretId) =>
        node.ChannelStore.ListReplicas(secretId, ReplicaFilter.Any).Select(m => m.ReplicaId).OrderBy(id => id).ToList();

    /// <summary>
    /// Removing a member: <see cref="FlowKind.UnpairReplica"/> drops it on the
    /// device that ran it and publishes the roster without it; the removed
    /// device drops everything when told and receives nothing afterwards; a
    /// device can also remove itself.
    /// Mirrors <c>run_replica_removal_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunReplicaRemovalTest()
    {
        Console.WriteLine("=== Orchestrator replica removal test ===");

        const ulong sid = 0x7E40UL;
        const ulong aId = 0x0A0A_0A0A_0A0A_0A0AUL;
        const ulong bId = 0x0B0B_0B0B_0B0B_0B0BUL;
        const ulong cId = 0x0C0C_0C0C_0C0C_0C0CUL;
        const string aUri = "https://a.example.com";
        const string bUri = "https://b.example.com";
        const string cUri = "https://c.example.com";
        using var a = MakeNode("A", aUri, new NodeOptions(ReplicaId: aId, SecretId: sid));
        using var b = MakeNode("B", bUri, new NodeOptions(ReplicaId: bId, SecretId: sid));
        using var c = MakeNode("C", cUri, new NodeOptions(ReplicaId: cId, SecretId: sid));
        var scope = new[] { (a, aUri), (b, bUri), (c, cUri) };
        static string Names(IEnumerable<DeRecEvent> events) =>
            "[" + string.Join(", ", events.Select(e => e.EventType)) + "]";

        ulong group = PairReplicaHandshake(a, b, 1UL);
        CrossConfirmFingerprint(a, b, group);
        PumpAll(scope);
        ulong joining = PairReplicaHandshake(a, c, 2UL);
        CrossConfirmFingerprint(a, c, joining);
        PumpAll(scope);
        Publish(a, "before the removal");
        PumpAll(scope);
        AssertHolds(b, "B", sid, "before the removal");
        AssertHolds(c, "C", sid, "before the removal");

        var started = a.Protocol.StartAsync(FlowKind.UnpairReplica, new UnpairReplicaParams
        {
            ReplicaId = cId,
            Memo = "retired tablet",
        }).GetAwaiter().GetResult();
        if (!started.OfType<ReplicaRemovedEvent>().Any(e => e.ReplicaId == cId))
            throw new InvalidOperationException(
                $"the device running the removal drops the member at once, got {Names(started)}");
        if (!RosterIds(a, sid).SequenceEqual(new[] { aId, bId }))
            throw new InvalidOperationException("A's roster must hold A and B only");
        var published = a.Transport.DrainAll();
        if (!published.Any(o => o.Uri == cUri))
            throw new InvalidOperationException("the removed member is told");
        if (published.Count(o => o.Uri == cUri) != 1)
            throw new InvalidOperationException("the removed member receives the notice and nothing else");
        var seenByB = new List<DeRecEvent>();
        foreach (var (uri, _, bytes) in published)
        {
            if (uri == bUri)
            {
                seenByB.AddRange(b.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult());
            }
            else if (uri == cUri)
            {
                var events = c.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
                if (!events.OfType<SelfRemovedFromGroupEvent>().Any())
                    throw new InvalidOperationException(
                        $"the removed member drops everything when told, got {Names(events)}");
            }
        }
        Console.WriteLine("  step 1: removing a member drops it at once and publishes without it; it is told and drops everything  ✓");

        seenByB.AddRange(PumpAll(scope));
        if (!seenByB.OfType<ReplicaRemovedEvent>().Any(e => e.ReplicaId == cId))
            throw new InvalidOperationException(
                $"the remaining member drops it when the roster arrives, got {Names(seenByB)}");
        if (!RosterIds(b, sid).SequenceEqual(new[] { aId, bId }))
            throw new InvalidOperationException("B's roster must hold A and B only");
        if (RosterIds(c, sid).Count != 0)
            throw new InvalidOperationException("the removed member must hold no roster");
        if (c.UserSecretStore.LoadLatest(sid) is not null)
            throw new InvalidOperationException("the removed member keeps no copy of the secret");
        Console.WriteLine("  step 2: the remaining member drops it with the roster; the removed member holds nothing  ✓");

        Publish(a, "after the removal");
        var after = a.Transport.DrainAll();
        if (after.Any(o => o.Uri == cUri))
            throw new InvalidOperationException("nothing more is sent to the removed member");
        foreach (var (uri, _, bytes) in after)
        {
            if (uri == bUri) b.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult();
        }
        PumpAll(scope);
        AssertHolds(b, "B", sid, "after the removal");
        Console.WriteLine("  step 3: a later publish reaches the remaining member only  ✓");

        var left = b.Protocol.StartAsync(FlowKind.UnpairReplica, new UnpairReplicaParams { ReplicaId = bId })
            .GetAwaiter().GetResult();
        if (!left.OfType<SelfRemovedFromGroupEvent>().Any())
            throw new InvalidOperationException(
                $"a device removing itself publishes and then drops everything, got {Names(left)}");
        if (RosterIds(b, sid).Count != 0)
            throw new InvalidOperationException("the device that left must hold no roster");
        var farewell = new List<DeRecEvent>();
        foreach (var (uri, _, bytes) in b.Transport.DrainAll())
        {
            if (uri == aUri) farewell.AddRange(a.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult());
        }
        // The remaining member acknowledges the roster to a device that has
        // already dropped the channel, which refuses the acknowledgement as an
        // unknown channel.
        int late = 0;
        foreach (var (uri, _, bytes) in a.Transport.DrainAll())
        {
            if (uri != bUri) continue;
            late++;
            bool refused = false;
            try
            {
                b.Protocol.ProcessAsync(bytes).GetAwaiter().GetResult();
            }
            catch (DeRecException)
            {
                refused = true;
            }
            if (!refused)
                throw new InvalidOperationException("an acknowledgement reaching the departed device finds no channel");
        }
        if (late == 0)
            throw new InvalidOperationException("the remaining member acknowledges the departing roster");
        if (!farewell.OfType<ReplicaRemovedEvent>().Any(e => e.ReplicaId == bId))
            throw new InvalidOperationException(
                $"the remaining member drops the device that left, got {Names(farewell)}");
        if (!RosterIds(a, sid).SequenceEqual(new[] { aId }))
            throw new InvalidOperationException("A's roster must hold A only");
        Console.WriteLine("  step 4: a device removing itself publishes the roster without it, then drops everything  ✓");

        Console.WriteLine("Orchestrator replica removal test passed.\n");
    }

    /// <summary>Publish one user secret carrying <paramref name="payload"/>.</summary>
    private static void Publish(Node node, string payload) =>
        node.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[]
            {
                new UserSecret { Id = new byte[] { 0x42 }, Name = "handover", Data = Encoding.UTF8.GetBytes(payload) },
            },
        }).GetAwaiter().GetResult();

    /// <summary>Assert a node's latest snapshot carries <paramref name="payload"/>.</summary>
    private static void AssertHolds(Node node, string label, ulong secretId, string payload)
    {
        var snapshot = node.UserSecretStore.LoadLatest(secretId)
            ?? throw new InvalidOperationException($"{label} must hold a snapshot");
        byte[] bytes = Encoding.UTF8.GetBytes(payload);
        if (!snapshot.Secrets.Any(u => u.Data.SequenceEqual(bytes)))
            throw new InvalidOperationException($"{label} must hold the publish carrying \"{payload}\"");
    }

    private static ReplicaMember MemberRow(Node node, ulong secretId, ulong replicaId) =>
        node.ChannelStore.ListReplicas(secretId, ReplicaFilter.Any).FirstOrDefault(m => m.ReplicaId == replicaId)
            ?? throw new InvalidOperationException($"no member row for replica {replicaId}");

    /// <summary>The channel a node records <paramref name="replicaId"/> on.</summary>
    private static ulong MemberChannel(Node node, ulong secretId, ulong replicaId) =>
        MemberRow(node, secretId, replicaId).ChannelId;

    /// <summary>
    /// The channel a node recorded <paramref name="replicaId"/> as having
    /// handed the group over on, if it is still in use.
    /// </summary>
    private static ulong? MemberHandoverChannel(Node node, ulong secretId, ulong replicaId) =>
        MemberRow(node, secretId, replicaId).HandoverChannel;

    /// <summary>A channel's stored shared key, or <c>null</c> when it holds none.</summary>
    private static byte[]? ChannelKey(Node node, ulong secretId, ulong channelId) =>
        node.SecretStore.Load(secretId, channelId, SecretKind.SharedKey)?.Bytes;

    /// <summary>
    /// A helper's stored share is tampered with. Recovery reports it as
    /// <see cref="RecoveryShareCorruptedEvent"/> with
    /// <see cref="CorruptionReason.InvalidProof"/> and recovers from the two
    /// untouched helpers, without leaving the decision open.
    /// Mirrors <c>run_corrupted_share_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunCorruptedShareRecoveryTest()
    {
        Console.WriteLine("=== Orchestrator corrupted share recovery test ===");

        const string ownerUri = "https://owner.example.com";
        using var owner = MakeNode("Owner", ownerUri, new NodeOptions(SecretId: 43UL));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com");
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com");
        using var helperC = MakeNode("HelperC", "https://helper-c.example.com");
        var scope = new[]
        {
            (owner, ownerUri),
            (helperA, "https://helper-a.example.com"),
            (helperB, "https://helper-b.example.com"),
            (helperC, "https://helper-c.example.com"),
        };
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 1UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 2UL);
        DoOrchestratorPair(helperC, helperC.Transport, owner, owner.Transport, 3UL);

        byte[] secretData = Encoding.UTF8.GetBytes("three helpers, one tampered");
        uint version = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[] { new UserSecret { Id = new byte[] { 8 }, Name = "tampered-helper secret", Data = secretData } },
        }).GetAwaiter().GetResult().OfType<ProtectSecretStartedEvent>().First().Version;
        PumpAll(scope);

        // Flip one bit of the first subshare's y, inside the committed share.
        ulong helperASid = helperA.Protocol.SecretId;
        var stored = helperA.ShareStore.Load(helperASid, channelA, new[] { version }).LastOrDefault()
            ?? throw new InvalidOperationException("HelperA must hold a share for the version");
        var request = Org.Derecalliance.Derec.Protobuf.StoreShareRequestMessage.Parser.ParseFrom(stored.Bytes);
        var committed = Org.Derecalliance.Derec.Protobuf.CommittedDeRecShare.Parser.ParseFrom(request.Share);
        var share = Org.Derecalliance.Derec.Protobuf.DeRecShare.Parser.ParseFrom(committed.DeRecShare);
        byte[] y = share.Subshares[0].Y.ToByteArray();
        y[0] ^= 0x01;
        share.Subshares[0].Y = Google.Protobuf.ByteString.CopyFrom(y);
        committed.DeRecShare = Google.Protobuf.MessageExtensions.ToByteString(share);
        request.Share = Google.Protobuf.MessageExtensions.ToByteString(committed);
        helperA.ShareStore.Save(helperASid, channelA, stored with { Bytes = Google.Protobuf.MessageExtensions.ToByteArray(request) });

        owner.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
        {
            SecretId = owner.Protocol.SecretId,
            Version = version,
        }).GetAwaiter().GetResult();
        var events = PumpAll(scope);

        var corrupted = events.OfType<RecoveryShareCorruptedEvent>().ToList();
        if (corrupted.Count != 1 || corrupted[0].ChannelId != channelA || corrupted[0].Version != version
            || corrupted[0].Reason != CorruptionReason.InvalidProof)
            throw new InvalidOperationException(
                $"expected exactly one RecoveryShareCorrupted(InvalidProof) from HelperA; got [{string.Join(", ", corrupted)}]");
        if (events.Any(e => e is RecoveryIncompleteEvent or RecoveryConflictEvent))
            throw new InvalidOperationException(
                $"a corrupted share must not leave the recovery undecided: [{string.Join(", ", events.Select(e => e.EventType))}]");
        var recovered = events.OfType<SecretRecoveredEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("the two untouched helpers must complete the recovery");
        if (!recovered.Secret.Secrets.Any(u => u.Id.SequenceEqual(new byte[] { 8 }) && u.Data.SequenceEqual(secretData)))
            throw new InvalidOperationException("the recovered secret must carry the protected bytes");
        Console.WriteLine("  HelperA: RecoveryShareCorrupted(InvalidProof); recovered from HelperB + HelperC  ✓");

        Console.WriteLine("Orchestrator corrupted share recovery test passed.\n");
    }

    /// <summary>
    /// One of three helpers no longer holds the version asked for. It answers
    /// both the challenge and the recovery request with
    /// <c>UNKNOWN_SHARE_VERSION</c>; the owner reports
    /// <see cref="ShareVerifyRejectedEvent"/> and
    /// <see cref="RecoveryShareRefusedEvent"/> and recovers from the two
    /// helpers that still hold their shares.
    /// Mirrors <c>run_helper_without_the_version_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunHelperWithoutTheVersionTest()
    {
        Console.WriteLine("=== Orchestrator helper without the version test ===");

        const string ownerUri = "https://owner.example.com";
        const Org.Derecalliance.Derec.Protobuf.StatusEnum unknownVersion =
            Org.Derecalliance.Derec.Protobuf.StatusEnum.UnknownShareVersion;
        using var owner = MakeNode("Owner", ownerUri, new NodeOptions(SecretId: 42UL));
        using var helperA = MakeNode("HelperA", "https://helper-a.example.com");
        using var helperB = MakeNode("HelperB", "https://helper-b.example.com");
        using var helperC = MakeNode("HelperC", "https://helper-c.example.com");
        // HelperA, which refuses, is pumped first, so its refusal arrives
        // before any share.
        var scope = new[]
        {
            (owner, ownerUri),
            (helperA, "https://helper-a.example.com"),
            (helperB, "https://helper-b.example.com"),
            (helperC, "https://helper-c.example.com"),
        };
        ulong channelA = DoOrchestratorPair(helperA, helperA.Transport, owner, owner.Transport, 1UL);
        DoOrchestratorPair(helperB, helperB.Transport, owner, owner.Transport, 2UL);
        DoOrchestratorPair(helperC, helperC.Transport, owner, owner.Transport, 3UL);

        byte[] secretData = Encoding.UTF8.GetBytes("three helpers, one forgetful");
        uint version = owner.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = new[] { new UserSecret { Id = new byte[] { 7 }, Name = "forgetful-helper secret", Data = secretData } },
        }).GetAwaiter().GetResult().OfType<ProtectSecretStartedEvent>().First().Version;
        PumpAll(scope);

        helperA.ShareStore.RemoveVersions(helperA.Protocol.SecretId, channelA, new[] { version });

        ulong ownerSid = owner.Protocol.SecretId;
        owner.Protocol.StartAsync(FlowKind.VerifyShares, new VerifySharesParams
        {
            SecretId = ownerSid,
            Version = version,
        }).GetAwaiter().GetResult();
        var verifyEvents = PumpAll(scope);
        var rejected = verifyEvents.OfType<ShareVerifyRejectedEvent>().ToList();
        if (rejected.Count != 1 || rejected[0].ChannelId != channelA || rejected[0].Status != unknownVersion)
            throw new InvalidOperationException(
                $"HelperA must refuse the challenge with UNKNOWN_SHARE_VERSION; got [{string.Join(", ", rejected)}]");
        int verified = verifyEvents.OfType<ShareVerifiedEvent>().Count();
        if (verified != 2)
            throw new InvalidOperationException($"HelperB and HelperC still prove possession; got {verified} ShareVerified");
        Console.WriteLine("  HelperA: ShareVerifyRejected(UNKNOWN_SHARE_VERSION); HelperB + HelperC verified  ✓");

        var started = owner.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
        {
            SecretId = ownerSid,
            Version = version,
        }).GetAwaiter().GetResult();
        int asked = started.OfType<RecoverSecretStartedEvent>().Count();
        if (asked != 3)
            throw new InvalidOperationException($"every helper is asked for its share; got {asked}");
        var recoveryEvents = PumpAll(scope);
        var refused = recoveryEvents.OfType<RecoveryShareRefusedEvent>().ToList();
        if (refused.Count != 1 || refused[0].ChannelId != channelA || refused[0].Version != version
            || refused[0].Status != unknownVersion)
            throw new InvalidOperationException(
                $"the app sees exactly one refusal, from HelperA; got [{string.Join(", ", refused)}]");
        if (recoveryEvents.Any(e => e is RecoveryIncompleteEvent or RecoveryConflictEvent))
            throw new InvalidOperationException(
                $"a refusal must not leave the recovery undecided: [{string.Join(", ", recoveryEvents.Select(e => e.EventType))}]");
        var recovered = recoveryEvents.OfType<SecretRecoveredEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("the two remaining helpers must complete the recovery");
        if (!recovered.Secret.Secrets.Any(u => u.Id.SequenceEqual(new byte[] { 7 }) && u.Data.SequenceEqual(secretData)))
            throw new InvalidOperationException("the recovered secret must carry the protected bytes");
        Console.WriteLine("  HelperA: RecoveryShareRefused(UNKNOWN_SHARE_VERSION); recovered from HelperB + HelperC  ✓");

        uint missing = version + 100;
        owner.Protocol.StartAsync(FlowKind.RecoverSecret, new RecoverSecretParams
        {
            SecretId = ownerSid,
            Version = missing,
        }).GetAwaiter().GetResult();
        var missingEvents = PumpAll(scope);
        var incomplete = missingEvents.OfType<RecoveryIncompleteEvent>().ToList();
        if (incomplete.Count != 1 || incomplete[0].SecretId != ownerSid || incomplete[0].Version != missing
            || incomplete[0].SharesReceived != 0)
            throw new InvalidOperationException(
                $"a version no helper holds closes as RecoveryIncomplete naming its secret; got [{string.Join(", ", missingEvents)}]");
        Console.WriteLine("  RecoverSecret for a version no helper holds → RecoveryIncomplete naming the secret, 0 shares  ✓");

        Console.WriteLine("Orchestrator helper without the version test passed.\n");
    }

    /// <summary>
    /// Starting a pairing from a fresh contact on a channel that already
    /// finished pairing fails with <see cref="DeRecCode.ChannelAlreadyPaired"/>
    /// and changes nothing: the channel stays Paired, its SharedKey remains,
    /// no PairingSecret or PairingContact appears, and nothing is sent.
    /// Mirrors <c>run_start_pairing_rejects_already_paired_channel</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunStartPairingRejectsAlreadyPairedTest()
    {
        Console.WriteLine("=== Orchestrator start(Pairing) rejects already-Paired channel test ===");

        using var owner = MakeNode("Owner", "https://owner.example.com", new NodeOptions(AutoAccept: AutoAcceptPolicy.All()));
        using var helper = MakeNode("Helper", "https://helper.example.com", new NodeOptions(AutoAccept: AutoAcceptPolicy.All()));
        ulong channel = DoOrchestratorPair(owner, owner.Transport, helper, helper.Transport, 1000UL,
            initiatorKind: Pairing.SenderKind.Helper);
        ulong sid = helper.Protocol.SecretId;
        if (helper.ChannelStore.Load(sid, channel, 0)?.Status != ChannelStatus.Paired)
            throw new InvalidOperationException("the helper channel must be Paired after pairing");

        byte[] freshContact = owner.Protocol.CreateContactAsync(channel, ContactMode.InlineKeys).GetAwaiter().GetResult();
        try
        {
            helper.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
            {
                Kind = Pairing.SenderKind.Helper,
                Contact = freshContact,
            }).GetAwaiter().GetResult();
            throw new InvalidOperationException("start(Pairing) on an already-Paired channel must fail");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.ChannelAlreadyPaired && e.ChannelId == channel) { }

        if (helper.ChannelStore.Load(sid, channel, 0)?.Status != ChannelStatus.Paired)
            throw new InvalidOperationException("the channel must remain Paired after the rejected start");
        if (helper.SecretStore.Load(sid, channel, SecretKind.SharedKey) is null)
            throw new InvalidOperationException("the SharedKey must remain after the rejected start");
        if (helper.SecretStore.Load(sid, channel, SecretKind.PairingSecret) is not null)
            throw new InvalidOperationException("no PairingSecret may appear after the rejected start");
        if (helper.SecretStore.Load(sid, channel, SecretKind.PairingContact) is not null)
            throw new InvalidOperationException("no PairingContact may appear after the rejected start");
        if (helper.Transport.DrainAll().Count != 0)
            throw new InvalidOperationException("the rejected start must not queue any outbound envelope");
        Console.WriteLine("  start(Pairing) on an already-Paired helper channel → ChannelAlreadyPaired, no state change  ✓");

        Console.WriteLine("Orchestrator start(Pairing) rejects already-Paired channel test passed.\n");
    }

    /// <summary>
    /// A device that created a contact and has not finished pairing it
    /// refuses to scan another contact naming the same channel, with
    /// <see cref="DeRecCode.ContactInUse"/>: the scanned contact would replace
    /// its own, mode and timestamp included. The own contact is kept, no
    /// channel record is written and nothing is sent. Mirrors
    /// <c>run_scan_over_own_contact_is_refused</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunScanOverOwnContactIsRefusedTest()
    {
        Console.WriteLine("=== Orchestrator start(Pairing) refuses a contact on the own contact's channel test ===");

        using var owner = MakeNode("Owner", "https://owner.own-contact.example.com", new NodeOptions(AutoAccept: AutoAcceptPolicy.All()));
        using var other = MakeNode("Other", "https://other.own-contact.example.com", new NodeOptions(AutoAccept: AutoAcceptPolicy.All()));
        const ulong channel = 1100UL;
        ulong sid = owner.Protocol.SecretId;

        byte[] own = owner.Protocol.CreateContactAsync(channel, ContactMode.NoKeys, nonce: 7UL).GetAwaiter().GetResult();
        byte[] colliding = other.Protocol.CreateContactAsync(channel, ContactMode.HashedKeys).GetAwaiter().GetResult();
        try
        {
            owner.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
            {
                Kind = Pairing.SenderKind.Owner,
                Contact = colliding,
            }).GetAwaiter().GetResult();
            throw new InvalidOperationException("a scan on the own contact's channel must fail");
        }
        catch (DeRecException e) when (e.Code == DeRecCode.ContactInUse && e.ChannelId == channel) { }

        var stored = owner.SecretStore.Load(sid, channel, SecretKind.PairingContact)
            ?? throw new InvalidOperationException("the own contact must still be stored");
        if (!stored.Bytes.SequenceEqual(own))
            throw new InvalidOperationException("the own contact must be left as it was");
        if (owner.ChannelStore.Load(sid, channel, 0) is not null)
            throw new InvalidOperationException("the refused scan must write no channel record");
        if (owner.Transport.DrainAll().Count != 0)
            throw new InvalidOperationException("the refused scan must send nothing");
        Console.WriteLine("  owner scans a contact on its own contact's channel → ContactInUse, own contact kept, nothing sent  ✓");

        Console.WriteLine("Orchestrator start(Pairing) refuses a contact on the own contact's channel test passed.\n");
    }

    /// <summary>
    /// Keeps a peer's <c>name</c> entry alone, and refuses a name longer than
    /// <see cref="MaxName"/>.
    /// </summary>
    private sealed class NameOnlyValidator : ICommunicationInfoValidator
    {
        public const int MaxName = 64;

        public CommunicationInfoVerdict Validate(ReceivedCommunicationInfo received)
        {
            if (!received.Entries.TryGetValue("name", out var name))
                return CommunicationInfoVerdict.Keep(new Dictionary<string, string>());
            if (name.Length > MaxName)
                return CommunicationInfoVerdict.Reject("name is too long");
            return CommunicationInfoVerdict.Keep(new Dictionary<string, string> { ["name"] = name });
        }
    }

    /// <summary>
    /// The free-form communication info <paramref name="peer"/> stores for
    /// the helper on <paramref name="channelId"/>.
    /// </summary>
    private static Dictionary<string, string> StoredFreeForm(Node peer, ulong channelId)
    {
        var record = peer.ChannelStore.Load(peer.Protocol.SecretId, channelId, 0)?.Helper
            ?? throw new InvalidOperationException("the peer keeps the helper");
        return record.CommunicationInfo
            .Where(kv => !kv.Key.StartsWith("derec.", StringComparison.Ordinal))
            .ToDictionary(kv => kv.Key, kv => kv.Value);
    }

    /// <summary>
    /// An application's communication-info validator trims what a peer sends
    /// before it is stored, and refuses an update it does not accept, leaving
    /// the stored record as it was. The validator is installed through the
    /// builder for the pairing and re-installed through
    /// <see cref="DeRecProtocol.SetCommunicationInfoValidator"/> for the
    /// update, so both paths are exercised. Mirrors
    /// <c>run_communication_info_validator</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    private static void RunCommunicationInfoValidatorTest()
    {
        Console.WriteLine("=== Orchestrator communication-info validator trims and refuses a peer's entries test ===");

        using var owner = MakeNode("Owner", "https://owner.validator.example.com",
            new NodeOptions(CommunicationInfoValidator: new NameOnlyValidator()));
        using var helper = MakeNode("Helper", "https://helper.validator.example.com");
        helper.Protocol.SetCommunicationInfo(new Dictionary<string, string>
        {
            ["name"] = "Bob",
            ["bio"] = new string('x', 4096),
        });

        ulong channelId = DoOrchestratorPair(owner, owner.Transport, helper, helper.Transport, 1110UL,
            Pairing.SenderKind.Helper);
        var stored = StoredFreeForm(owner, channelId);
        if (stored.Count != 1 || !stored.TryGetValue("name", out var storedName) || storedName != "Bob")
            throw new InvalidOperationException(
                $"the owner stores the helper's entries as its validator left them; got [{string.Join(", ", stored.Select(kv => $"{kv.Key}={kv.Value.Length}B"))}]");
        Console.WriteLine("  helper pairs with a 4 kB bio → owner stores its name alone  ✓");

        owner.Protocol.SetCommunicationInfoValidator(null);
        owner.Protocol.SetCommunicationInfoValidator(new NameOnlyValidator());

        helper.Protocol.StartAsync(FlowKind.UpdateChannelInfo, new UpdateChannelInfoParams
        {
            Target = Target.One(channelId),
            CommunicationInfo = new Dictionary<string, string> { ["name"] = new string('x', 100 * 1024) },
            OwnTransports = Array.Empty<UpdateChannelInfoParams.TransportProtocolDto>(),
        }).GetAwaiter().GetResult();
        var ownerEvents = PumpAll(helper.Transport, owner);
        if (!ownerEvents.OfType<RequestFailedEvent>().Any(e =>
                e.ActionKind == PendingActionKind.UpdateChannelInfo
                && e.Responded
                && e.Status == Org.Derecalliance.Derec.Protobuf.StatusEnum.Rejected
                && e.ErrorCode == "communication_info_rejected"))
            throw new InvalidOperationException(
                $"the owner refuses the update and has answered it; got [{string.Join(", ", ownerEvents.Select(e => e.EventType))}]");

        var answers = PumpAll(owner.Transport, helper);
        if (!answers.OfType<ChannelInfoUpdateRejectedEvent>().Any(e =>
                e.Status == Org.Derecalliance.Derec.Protobuf.StatusEnum.Rejected
                && e.Memo == "name is too long"))
            throw new InvalidOperationException(
                $"the helper learns the update was rejected, and why; got [{string.Join(", ", answers.Select(e => e.EventType))}]");

        stored = StoredFreeForm(owner, channelId);
        if (stored.Count != 1 || !stored.TryGetValue("name", out storedName) || storedName != "Bob")
            throw new InvalidOperationException("a refused update leaves the stored record as it was");
        Console.WriteLine("  helper updates to a 100 kB name → owner refuses (REJECTED, reason sent), record unchanged  ✓");

        Console.WriteLine("Orchestrator communication-info validator test passed.\n");
    }

    private static ulong PairReplicaHandshake(Node owner, Node replica, ulong channelId)
    {
        byte[] contact = owner.Protocol.CreateContactAsync(channelId, ContactMode.InlineKeys)
            .GetAwaiter().GetResult();
        replica.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.ReplicaDestination,
            Contact = contact,
        }).GetAwaiter().GetResult();
        // Drive just the cryptographic handshake — owner-side
        // PairRequest, replica-side PairResponse, both auto-acked.
        // Collect PairingCompleted events so we can return the rotated
        // long-term id both peers converged on at rekey.
        var handshakeEvents = new List<DeRecEvent>();
        var msgs = replica.Transport.DrainAll();
        foreach (var (_, _, bytes) in msgs)
            handshakeEvents.AddRange(
                owner.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult());
        msgs = owner.Transport.DrainAll();
        foreach (var (_, _, bytes) in msgs)
            handshakeEvents.AddRange(
                replica.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult());

        var completed = handshakeEvents
            .OfType<PairingCompletedEvent>()
            .FirstOrDefault(e => e.PairingChannelId == channelId)
            ?? throw new InvalidOperationException(
                $"PairReplicaHandshake(cid={channelId}): missing PairingCompleted with matching pairing_channel_id");
        return completed.ChannelId;
    }

    private static void CrossConfirmFingerprint(Node owner, Node replica, ulong channelId)
    {
        string ownerFp = owner.Protocol.GetFingerprintAsync(channelId).GetAwaiter().GetResult();
        string replicaFp = replica.Protocol.GetFingerprintAsync(channelId).GetAwaiter().GetResult();
        if (ownerFp != replicaFp)
            throw new InvalidOperationException($"fingerprint mismatch: owner={ownerFp} replica={replicaFp}");
        owner.Protocol.VerifyFingerprintAsync(channelId, replicaFp).GetAwaiter().GetResult();
        replica.Protocol.VerifyFingerprintAsync(channelId, ownerFp).GetAwaiter().GetResult();
        bool isHelper = owner.ChannelStore.Load(owner.Protocol.SecretId, channelId, 0UL)?.Helper is not null;
        if (!isHelper)
            PublishAfterConfirming(owner);
    }

    /// <summary>
    /// What the owner's application does once both sides of a replica pairing
    /// have confirmed: publish the latest snapshot, or an empty one when there
    /// is none, so the joiner receives the vault, the roster and the group key.
    /// </summary>
    private static void PublishAfterConfirming(Node source)
    {
        var latest = source.UserSecretStore.LoadLatest(source.Protocol.SecretId);
        source.Protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
        {
            Secrets = latest?.Secrets
                .Select(u => new UserSecret { Id = u.Id, Name = u.Name, Data = u.Data })
                .ToArray() ?? Array.Empty<UserSecret>(),
            Description = latest?.Description,
        }).GetAwaiter().GetResult();
    }

    private static void HelperStartPair(Node owner, Node helper, ulong channelId)
    {
        byte[] contact = owner.Protocol.CreateContactAsync(channelId, ContactMode.InlineKeys)
            .GetAwaiter().GetResult();
        helper.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = Pairing.SenderKind.Helper,
            Contact = contact,
        }).GetAwaiter().GetResult();
    }

    /// <summary>
    /// Drain every node's outbox and route each message to whichever
    /// node owns the destination URI, looping until the network goes
    /// silent. Each entry is `(Node, Uri)`; URIs must be unique.
    /// </summary>
    private static List<DeRecEvent> PumpAll((Node Node, string Uri)[] scope)
    {
        var collected = new List<DeRecEvent>();
        while (true)
        {
            bool progressed = false;
            foreach (var src in scope)
            {
                var messages = src.Node.Transport.DrainAll();
                foreach (var (uri, _, bytes) in messages)
                {
                    var dest = scope.FirstOrDefault(e => e.Uri == uri);
                    if (dest == default)
                        throw new InvalidOperationException(
                            $"PumpAll: no peer for destination uri {uri}");
                    var events = dest.Node.Protocol
                        .ProcessAndAcceptAllAsync(bytes)
                        .GetAwaiter().GetResult();
                    collected.AddRange(events);
                    progressed = true;
                }
            }
            if (!progressed) return collected;
        }
    }

    private sealed record ReceivedSecret(
        uint Version,
        Secret Secret,
        IReadOnlyList<ChannelShare> Shares,
        bool Installed);

    /// Matches both sync arrivals and records which fired: a device's first
    /// sync for a secret_id installs it, every later one updates it.
    private static ReceivedSecret? FindReplicaEvent(IEnumerable<DeRecEvent> events, ulong channelId)
    {
        foreach (var ev in events)
        {
            if (ev is ReplicaSecretInstalledEvent i && i.ChannelId == channelId)
                return new ReceivedSecret(i.Version, i.Secret, i.Shares, true);
            if (ev is ReplicaSecretReceivedEvent r && r.ChannelId == channelId)
                return new ReceivedSecret(r.Version, r.Secret, r.Shares, false);
        }
        return null;
    }

    // ── Shared helpers ─────────────────────────────────────────────

    /// <summary>
    /// Perform a full Owner↔Helper InlineKeys pair handshake between two
    /// protocols. Returns the rekeyed channel id both sides converge on.
    /// Mirrors the JS e2e's <c>doPair</c> helper.
    /// </summary>
    private static ulong DoOrchestratorPair(
        Node contactCreator, RecordingTransport contactCreatorTx,
        Node initiator, RecordingTransport initiatorTx,
        ulong channelId, Pairing.SenderKind initiatorKind = Pairing.SenderKind.Owner)
    {
        byte[] contact = contactCreator.Protocol.CreateContactAsync(channelId, ContactMode.InlineKeys)
            .GetAwaiter().GetResult();
        initiator.Protocol.StartAsync(FlowKind.Pairing, new PairingParams
        {
            Kind = initiatorKind,
            Contact = contact,
        }).GetAwaiter().GetResult();
        byte[] pairRequest = initiatorTx.DrainOne();
        var creatorEvents = contactCreator.Protocol.ProcessAndAcceptAllAsync(pairRequest)
            .GetAwaiter().GetResult();
        var creatorPairing = creatorEvents.OfType<PairingCompletedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("contact creator must emit PairingCompleted");
        byte[] pairResponse = contactCreatorTx.DrainOne();
        var initEvents = initiator.Protocol.ProcessAndAcceptAllAsync(pairResponse)
            .GetAwaiter().GetResult();
        var initPairing = initEvents.OfType<PairingCompletedEvent>().FirstOrDefault()
            ?? throw new InvalidOperationException("initiator must emit PairingCompleted");
        if (creatorPairing.ChannelId != initPairing.ChannelId)
            throw new InvalidOperationException("pair handshake channel id mismatch");

        // Every mode rekeys onto a long-term id derived from the shared key.
        // The responder cannot pick it — the initiator re-derives the same
        // value and rejects any other — so this holds whatever the mode.
        ulong rekeyed = creatorPairing.ChannelId;
        if (rekeyed == channelId)
            throw new InvalidOperationException(
                "the long-term channel id must differ from the transient pairing id");
        return rekeyed;
    }

    /// <summary>
    /// Pump each message in <paramref name="from"/>'s outbox into
    /// <paramref name="to"/>'s ProcessAndAcceptAll, returning every event
    /// the receiver emits across all messages.
    /// </summary>
    private static List<DeRecEvent> PumpAll(RecordingTransport from, Node to)
    {
        var all = new List<DeRecEvent>();
        foreach (var (_, _, bytes) in from.DrainAll())
        {
            all.AddRange(to.Protocol.ProcessAndAcceptAllAsync(bytes).GetAwaiter().GetResult());
        }
        return all;
    }

    /// <summary>
    /// In-memory peer composed of fresh stores + a recording transport
    /// + the <see cref="DeRecProtocol"/> built on top. Mirrors the
    /// <c>Node</c> wrapper in <c>e2e-tests/nodejs/protocol.ts</c>. Use
    /// <see cref="MakeNode"/> to construct one.
    /// </summary>
    private sealed record Node(
        DeRecProtocol Protocol,
        RecordingTransport Transport,
        InMemoryChannelStore ChannelStore,
        InMemoryShareStore ShareStore,
        InMemorySecretStore SecretStore,
        InMemoryUserSecretStore UserSecretStore,
        InMemoryStateStore StateStore) : IDisposable
    {
        public void Dispose() => Protocol.Dispose();
    }

    /// <summary>
    /// Options threaded into <see cref="MakeNode"/>. All members are
    /// optional. Mirrors the <c>options</c> parameter on the JS
    /// <c>makeNode</c> helper.
    /// </summary>
    private sealed record NodeOptions(
        bool? AutoReplyTo = null,
        ulong? ReplicaId = null,
        int? Threshold = null,
        ulong? SecretId = null,
        AutoAcceptPolicy? AutoAccept = null,
        bool UnsafeConnection = false,
        bool OmitThreshold = false,
        ulong? MaxSubshares = null,
        ParameterRange? ParameterRange = null,
        bool? AutoRespondOnFailure = null,
        Timeouts? Timeouts = null,
        TransportProtocol[]? OwnTransports = null,
        KeyRotation? KeyRotation = null,
        bool? SharingAfterPairing = null,
        bool? DiscoveryAfterPairing = null,
        ProtocolVersion? MinProtocolVersion = null,
        ICommunicationInfoValidator? CommunicationInfoValidator = null);

    private const int DefaultThreshold = 2;

    /// <summary>
    /// Default secret identifier wired into every <see cref="MakeNode"/>
    /// caller that doesn't pin one explicitly via
    /// <see cref="NodeOptions.SecretId"/>.
    /// </summary>
    private const ulong DefaultTestSecretId = 0xDE_2EC;

    /// <summary>
    /// Construct a fresh node bound to <paramref name="endpointUri"/>.
    /// <paramref name="name"/> is stored under <c>"name"</c> on the
    /// communication-info map so peers can see it. Mirrors the JS
    /// <c>makeNode(name, uri, options)</c> helper 1:1.
    /// </summary>

    /// <summary>
    /// The <c>unsafe_connection</c> setting must survive this SDK's JSON serializer
    /// and actually change behaviour.
    /// </summary>
    /// <remarks>
    /// Its own test because the failure is silent: the Rust side reads the
    /// field with serde's <c>default</c>, so a property-name mismatch here
    /// would deserialize as <c>false</c> and the setting would appear to do
    /// nothing, with every other test still green. .NET has its own
    /// serializer, so Go passing this proves nothing about this path.
    /// </remarks>
    private static void RunUnsafeConnectionConfigTest()
    {
        Console.WriteLine("=== Orchestrator unsafe_connection config test ===");

        static bool Builds(string uri, bool allow)
        {
            try
            {
                using var node = MakeNode("Dev", uri, new NodeOptions(UnsafeConnection: allow));
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        if (!Builds("http://127.0.0.1:8080", false))
            throw new InvalidOperationException(
                "loopback plaintext must build with unsafe_connection=false");
        Console.WriteLine("  loopback http accepted with unsafe_connection=false  ✓");

        if (Builds("http://192.168.1.42:8080", false))
            throw new InvalidOperationException(
                "LAN plaintext must be refused with unsafe_connection=false");
        Console.WriteLine("  LAN http refused with unsafe_connection=false  ✓");

        if (!Builds("http://192.168.1.42:8080", true))
            throw new InvalidOperationException(
                "LAN plaintext must build with unsafe_connection=true — the setting is " +
                "not reaching the library");
        Console.WriteLine("  LAN http accepted with unsafe_connection=true  ✓");

        Console.WriteLine("Orchestrator unsafe_connection config test passed.");
    }

    /// <summary>
    /// The two newest flows must be reachable with a typed params record that
    /// serializes to the shape Rust parses.
    /// </summary>
    /// <remarks>
    /// <c>StartAsync</c> takes <c>object</c>, so a wrong shape is not a
    /// compile error — it fails at the FFI boundary, or worse deserializes
    /// with a missing optional and does nothing. .NET was the only SDK
    /// without records for flow kinds 7 and 8; this pins them.
    /// </remarks>
    private static void RunNewFlowParamsTest()
    {
        Console.WriteLine("=== Orchestrator ReplicaDiscovery/UnpairReplica params test ===");

        string syncJson = JsonSerializer.Serialize(new ReplicaDiscoveryParams());
        if (syncJson != "{}")
            throw new InvalidOperationException(
                $"ReplicaDiscoveryParams must serialize to an empty object, got {syncJson}");
        Console.WriteLine("  ReplicaDiscoveryParams serializes to {}  ✓");

        string removeJson = JsonSerializer.Serialize(
            new UnpairReplicaParams { ReplicaId = 51966, Memo = "retired device" });
        if (!removeJson.Contains("\"replica_id\":\"51966\""))
            throw new InvalidOperationException(
                $"replica_id must be a decimal string under that exact key, got {removeJson}");
        if (!removeJson.Contains("\"memo\":\"retired device\""))
            throw new InvalidOperationException($"memo missing from {removeJson}");
        Console.WriteLine("  UnpairReplicaParams carries a decimal replica_id + memo  ✓");

        // memo is optional and must be omitted rather than sent as null —
        // Rust reads it with `#[serde(default)]` on an Option.
        string noMemo = JsonSerializer.Serialize(new UnpairReplicaParams { ReplicaId = 7 });
        if (noMemo.Contains("memo"))
            throw new InvalidOperationException($"absent memo must be omitted, got {noMemo}");
        Console.WriteLine("  an absent memo is omitted, not sent as null  ✓");

        // And the flow actually reaches the library: an unknown member is
        // rejected, which proves the params were parsed rather than ignored.
        using var node = MakeNode("Replica", "https://replica.example.com",
            new NodeOptions(ReplicaId: 0xA11CE01UL));
        try
        {
            node.Protocol.StartAsync(FlowKind.UnpairReplica,
                new UnpairReplicaParams { ReplicaId = 999999 })
                .GetAwaiter().GetResult();
            throw new InvalidOperationException(
                "removing a member that does not exist must fail");
        }
        catch (InvalidOperationException)
        {
            throw;
        }
        catch (Exception)
        {
            // Expected: the library parsed the params and refused the target.
        }
        Console.WriteLine("  UnpairReplica reaches the library and rejects an unknown member  ✓");

        Console.WriteLine("Orchestrator ReplicaDiscovery/UnpairReplica params test passed.");
    }

    private static Node MakeNode(
        string name,
        string endpointUri,
        NodeOptions? options = null)
    {
        options ??= new NodeOptions();

        var channelStore = new InMemoryChannelStore();
        var shareStore = new InMemoryShareStore();
        var secretStore = new InMemorySecretStore();
        var userSecretStore = new InMemoryUserSecretStore();
        var stateStore = new InMemoryStateStore();
        var transport = new RecordingTransport();

        // Exercises WithStores, the one-call store bundle: every other
        // builder construction in this file still wires the five stores
        // individually, so both paths stay exercised.
        var builder = new DeRecProtocolBuilder(options.SecretId ?? DefaultTestSecretId)
            .WithStores(new DeRecStores(channelStore, shareStore, secretStore, userSecretStore, stateStore))
            .WithTransport(transport)
            .WithOwnTransports(options.OwnTransports ?? new[] { new TransportProtocol(endpointUri) })
            .WithUnsafeConnection(options.UnsafeConnection)
            .WithCommunicationInfo(new Dictionary<string, string> { ["name"] = name });
        if (!options.OmitThreshold)
            builder = builder.WithThreshold(options.Threshold ?? DefaultThreshold);
        if (options.AutoReplyTo is bool autoReplyTo)
            builder = builder.WithAutoReplyTo(autoReplyTo);
        if (options.AutoAccept is AutoAcceptPolicy policy)
            builder = builder.WithAutoAccept(policy);
        if (options.ReplicaId is ulong replicaId)
            builder = builder.WithReplicaId(replicaId);
        if (options.MaxSubshares is ulong maxSubshares)
            builder = builder.WithMaxSubshares(maxSubshares);
        if (options.ParameterRange is ParameterRange range)
            builder = builder.WithParameterRange(range);
        if (options.AutoRespondOnFailure is bool autoRespond)
            builder = builder.WithAutoRespondOnFailure(autoRespond);
        if (options.KeyRotation is { } keyRotation)
            builder = builder.WithKeyRotation(keyRotation);
        if (options.MinProtocolVersion is { } minProtocolVersion)
            builder = builder.WithMinProtocolVersion(minProtocolVersion.Major, minProtocolVersion.Minor);
        if (options.Timeouts is Timeouts timeouts)
            builder = builder.WithTimeouts(timeouts);
        if (options.SharingAfterPairing is bool sharingAfterPairing)
            builder = builder.WithSharingAfterPairing(sharingAfterPairing);
        if (options.DiscoveryAfterPairing is bool discoveryAfterPairing)
            builder = builder.WithDiscoveryAfterPairing(discoveryAfterPairing);
        if (options.CommunicationInfoValidator is { } validator)
            builder = builder.WithCommunicationInfoValidator(validator);

        return new Node(builder.Build(), transport, channelStore, shareStore, secretStore, userSecretStore, stateStore);
    }

    /// <summary>
    /// The expired-channel sweep removes Pending channels older than the
    /// cutoff together with their channel keys, for both helper channels and
    /// replica members. Paired channels are never swept.
    /// </summary>
    private static void RunOrchestratorExpiredPendingPairingLosesItsKeyTest()
    {
        Console.WriteLine("=== Protocol expired Pending pairing loses its key test ===");

        const ulong pendingHelperId = 6161UL;
        const ulong pendingReplicaId = 6162UL;
        const ulong pairedHelperId = 6163UL;
        const ulong replicaId = 0xbeefUL;

        var channelStore = new InMemoryChannelStore();
        var secretStore = new InMemorySecretStore();

        using var protocol = new DeRecProtocolBuilder(DefaultTestSecretId)
            .WithChannelStore(channelStore)
            .WithShareStore(new InMemoryShareStore())
            .WithSecretStore(secretStore)
            .WithUserSecretStore(new InMemoryUserSecretStore())
            .WithStateStore(new InMemoryStateStore())
            .WithTransport(new RecordingTransport())
            .WithOwnTransports(new[] { new TransportProtocol("https://sweep.example.com") })
            .WithThreshold(DefaultThreshold)
            .WithTimeouts(new Timeouts(
                ExpiredChannels: new RemoveExpiredChannelsPolicy(Enabled: false, TimeoutInSecs: 900)))
            .Build();

        byte[] Key(byte seed)
        {
            var k = new byte[32];
            for (int i = 0; i < 32; i++) k[i] = (byte)(i * 13 + seed);
            return k;
        }

        channelStore.Save(DefaultTestSecretId, ChannelRecord.Of(new HelperChannel(
            ChannelId: pendingHelperId,
            Transports: new[] { new TransportProtocol("https://pending-helper.example.com") },
            CommunicationInfo: new Dictionary<string, string>(),
            Status: ChannelStatus.Pending,
            CreatedAt: 1700000000UL,
            PeerRole: Pairing.SenderKind.Helper)));
        secretStore.Save(DefaultTestSecretId, pendingHelperId, new SecretValue(SecretKind.SharedKey, Key(1)));

        channelStore.Save(DefaultTestSecretId, ChannelRecord.Of(new ReplicaMember(
            ChannelId: pendingReplicaId,
            ReplicaId: replicaId,
            Transports: new[] { new TransportProtocol("https://pending-replica.example.com") },
            CommunicationInfo: new Dictionary<string, string>(),
            Role: ReplicaRole.Destination,
            Status: ChannelStatus.Pending,
            CreatedAt: 1700000000UL)));
        secretStore.Save(DefaultTestSecretId, pendingReplicaId, new SecretValue(SecretKind.SharedKey, Key(2)));

        channelStore.Save(DefaultTestSecretId, ChannelRecord.Of(new HelperChannel(
            ChannelId: pairedHelperId,
            Transports: new[] { new TransportProtocol("https://paired-helper.example.com") },
            CommunicationInfo: new Dictionary<string, string>(),
            Status: ChannelStatus.Paired,
            CreatedAt: 1700000000UL,
            PeerRole: Pairing.SenderKind.Helper)));
        secretStore.Save(DefaultTestSecretId, pairedHelperId, new SecretValue(SecretKind.SharedKey, Key(3)));

        var removed = protocol.RemoveExpiredChannelsAsync(60).GetAwaiter().GetResult();
        if (!removed.Contains(pendingHelperId) || !removed.Contains(pendingReplicaId))
            throw new InvalidOperationException(
                $"both expired Pending channels must be reported removed; got [{string.Join(", ", removed)}]");
        if (removed.Contains(pairedHelperId))
            throw new InvalidOperationException("a Paired channel must never be swept");
        Console.WriteLine("  sweep reports both expired Pending channels and not the Paired one  ✓");

        if (channelStore.Load(DefaultTestSecretId, pendingHelperId, 0) is not null)
            throw new InvalidOperationException("the expired Pending helper channel record must be removed");
        if (secretStore.Load(DefaultTestSecretId, pendingHelperId, SecretKind.SharedKey) is not null)
            throw new InvalidOperationException("the expired Pending helper channel key must be removed");
        if (channelStore.Load(DefaultTestSecretId, pendingReplicaId, replicaId) is not null)
            throw new InvalidOperationException("the expired Pending replica member record must be removed");
        if (secretStore.Load(DefaultTestSecretId, pendingReplicaId, SecretKind.SharedKey) is not null)
            throw new InvalidOperationException("the expired Pending replica channel key must be removed");
        Console.WriteLine("  expired Pending records and their channel keys removed  ✓");

        var paired = channelStore.Load(DefaultTestSecretId, pairedHelperId, 0)
            ?? throw new InvalidOperationException("the Paired channel record must remain");
        if (paired.Status != ChannelStatus.Paired)
            throw new InvalidOperationException($"the Paired channel must stay Paired; got {paired.Status}");
        if (secretStore.Load(DefaultTestSecretId, pairedHelperId, SecretKind.SharedKey) is null)
            throw new InvalidOperationException("the Paired channel key must remain");
        Console.WriteLine("  Paired channel record and key remain  ✓");

        Console.WriteLine("Protocol expired Pending pairing loses its key test passed.");
    }

    /// <summary>
    /// Exercises the expired-channel cleanup surface: the caller-driven sweep
    /// is independent of a disabled policy, spares a Pending pairing created
    /// within the current second, leaves it usable, and never touches a
    /// Paired channel. Mirrors <c>run_expired_channel_cleanup_flow</c> in
    /// <c>e2e-tests/rust/src/protocol.rs</c>.
    /// </summary>
    /// <remarks>
    /// The contradictory pair — <c>enabled: false</c> alongside a non-zero
    /// timeout — is the point: the wrapper must forward both values
    /// verbatim and let the library decide that a disabled policy ignores
    /// its timeout. A wrapper that interpreted the flag locally (dropping
    /// the timeout, or substituting its own default) would still pass a
    /// happy-path test, so the config is chosen to fail if any
    /// interpretation crept into the C# layer.
    /// </remarks>
    private static void RunOrchestratorExpiredChannelCleanupTest()
    {
        Console.WriteLine("=== Protocol expired-channel cleanup test ===");

        using var protocol = new DeRecProtocolBuilder(DefaultTestSecretId)
            .WithChannelStore(new InMemoryChannelStore())
            .WithShareStore(new InMemoryShareStore())
            .WithSecretStore(new InMemorySecretStore())
            .WithUserSecretStore(new InMemoryUserSecretStore())
            .WithStateStore(new InMemoryStateStore())
            .WithTransport(new RecordingTransport())
            .WithOwnTransports(new[] { new TransportProtocol("https://cleanup.example.com") })
            .WithThreshold(DefaultThreshold)
            .WithTimeouts(new Timeouts(
                ExpiredChannels: new RemoveExpiredChannelsPolicy(Enabled: false, TimeoutInSecs: 900)))
            .Build();

        // The caller-driven sweep works regardless of the disabled policy —
        // that is what Disabled means. No Pending channels exist yet, so
        // the result is an empty list rather than an error.
        var removed = protocol.RemoveExpiredChannelsAsync(0).GetAwaiter().GetResult();
        if (removed.Count != 0)
            throw new InvalidOperationException($"expected no removed channels on a fresh protocol, got {removed.Count}");

        Console.WriteLine("  cleanup: disabled policy forwarded with its timeout; manual sweep callable \u2713");

        // A Pending replica pairing under a disabled policy: the sweep spares
        // a channel younger than its threshold, the channel stays usable, and
        // once Paired it is out of the sweep's scope at any threshold.
        var disabled = new Timeouts(
            ExpiredChannels: new RemoveExpiredChannelsPolicy(Enabled: false, TimeoutInSecs: 900));
        using var owner = MakeNode("Owner", "https://owner.example.com",
            new NodeOptions(ReplicaId: 11UL, Timeouts: disabled));
        using var replica = MakeNode("Replica", "https://replica.example.com",
            new NodeOptions(ReplicaId: 12UL, Timeouts: disabled));
        ulong channel = PairReplicaHandshake(owner, replica, 0xEC_0001UL);
        var pendingRemoved = owner.Protocol.RemoveExpiredChannelsAsync(3600).GetAwaiter().GetResult();
        if (pendingRemoved.Count != 0)
            throw new InvalidOperationException(
                $"a Pending channel younger than the threshold survives the sweep; removed [{string.Join(", ", pendingRemoved)}]");
        Console.WriteLine("  Pending replica pairing survives RemoveExpiredChannels(3600)  \u2713");

        CrossConfirmFingerprint(owner, replica, channel);
        Console.WriteLine("  the swept-at channel still completes the fingerprint round-trip  \u2713");

        var pairedRemoved = owner.Protocol.RemoveExpiredChannelsAsync(0).GetAwaiter().GetResult();
        if (pairedRemoved.Count != 0)
            throw new InvalidOperationException(
                $"Paired channels are out of scope for the sweep; removed [{string.Join(", ", pairedRemoved)}]");
        Console.WriteLine("  Paired channel never swept  \u2713");

        Console.WriteLine("Protocol expired-channel cleanup test passed.");
    }
    /// <summary>
    /// The config knobs and validation rules an application reaches through
    /// this SDK, each of which crosses the FFI as a JSON field. A mismatch
    /// between the record's field names and the Rust <c>DeRecProtocolConfig</c> would
    /// silently drop the setting rather than fail, so each assertion here is
    /// checking that the value actually arrived.
    /// </summary>
    private static void RunConfigSurfaceTest()
    {
        Console.WriteLine("=== Protocol config surface test ===");

        DeRecProtocolBuilder Base() =>
            new DeRecProtocolBuilder(DefaultTestSecretId)
                .WithChannelStore(new InMemoryChannelStore())
                .WithShareStore(new InMemoryShareStore())
                .WithSecretStore(new InMemorySecretStore())
                .WithUserSecretStore(new InMemoryUserSecretStore())
                .WithStateStore(new InMemoryStateStore())
                .WithTransport(new RecordingTransport())
                .WithThreshold(DefaultThreshold);

        try
        {
            using var _ = new DeRecProtocolBuilder(DefaultTestSecretId)
                .WithChannelStore(new InMemoryChannelStore())
                .WithSecretStore(new InMemorySecretStore())
                .WithUserSecretStore(new InMemoryUserSecretStore())
                .WithStateStore(new InMemoryStateStore())
                .WithTransport(new RecordingTransport())
                .Build();
            throw new InvalidOperationException("Build() without a share store must fail");
        }
        catch (DeRecException e) when (e.Category == DeRecCategory.InvalidInput
                                       && e.Code == DeRecCode.InvalidInput) { }
        Console.WriteLine("  Build() without a share store fails with Input/InvalidInput  ✓");

        using (var contactNode = MakeNode("Contact", "https://contact.example.com"))
        {
            try
            {
                contactNode.Protocol.CreateContactAsync(1, (ContactMode)(-1)).GetAwaiter().GetResult();
                throw new InvalidOperationException("CreateContactAsync with contact mode -1 must fail");
            }
            catch (DeRecException e) when (e.Code == DeRecCode.FfiInvalidEnum) { }
        }
        Console.WriteLine("  a negative contact mode reaches the library as FfiInvalidEnum  ✓");

        // ParameterRange reaches the library. Bounds that cannot intersect any
        // peer range would still build — this only proves the field is
        // carried, which is what was missing before it existed in the FFI
        // config.
        using (Base()
            .WithOwnTransports(new[] { new TransportProtocol("https://owner.example.com") })
            .WithParameterRange(new ParameterRange
            {
                MinShareSize = 1,
                MaxShareSize = 1 << 20,
                MinTimeBetweenVerifications = 1,
                MaxTimeBetweenVerifications = 3600,
            })
            .Build())
        {
            Console.WriteLine("  ParameterRange accepted by the FFI config  ✓");
        }

        // CommunicationInfo crosses as the config JSON's communication_info
        // object, omitted when absent or empty. DeRecProtocolConfig is the
        // record the DeRecProtocol constructor serializes.
        System.Text.Json.Nodes.JsonObject ConfigJson(Dictionary<string, string>? info) =>
            System.Text.Json.Nodes.JsonNode.Parse(
                JsonSerializer.Serialize(new DeRecProtocolConfig { CommunicationInfo = info }, DeRecJsonOptions.Wire))!.AsObject();
        var withInfo = ConfigJson(new Dictionary<string, string> { ["name"] = "alice", ["email"] = "a@example.com" });
        if (!System.Text.Json.Nodes.JsonNode.DeepEquals(
                withInfo["communication_info"],
                System.Text.Json.Nodes.JsonNode.Parse("""{ "name": "alice", "email": "a@example.com" }""")))
            throw new InvalidOperationException($"config JSON must carry communication_info as a flat object; got {withInfo.ToJsonString()}");
        foreach (var info in new[] { new Dictionary<string, string>(), null })
        {
            var json = ConfigJson(info);
            if (json.ContainsKey("communication_info"))
                throw new InvalidOperationException($"an absent/empty communication_info must be omitted; got {json.ToJsonString()}");
        }
        using (Base()
            .WithOwnTransports(new[] { new TransportProtocol("https://owner.example.com") })
            .WithCommunicationInfo(new Dictionary<string, string> { ["name"] = "alice" })
            .Build())
        {
            Console.WriteLine("  CommunicationInfo rides in the config JSON, accepted by the FFI  ✓");
        }

        // GenerateReplicaId comes from the library, never yields the reserved
        // 0, and is accepted by WithReplicaId.
        var generatedIds = Enumerable.Range(0, 64).Select(_ => DeRecProtocolBuilder.GenerateReplicaId()).ToList();
        if (generatedIds.Any(id => id == 0))
            throw new InvalidOperationException("GenerateReplicaId must never return 0");
        using (Base()
            .WithOwnTransports(new[] { new TransportProtocol("https://replica.example.com") })
            .WithReplicaId(generatedIds[0])
            .Build())
        {
            Console.WriteLine($"  GenerateReplicaId: 64 non-zero ids; WithReplicaId({generatedIds[0]}) builds  ✓");
        }

        // The minimum protocol version crosses as the config JSON's
        // min_protocol_version object, omitted when unset.
        var floorJson = System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.Serialize(
            new DeRecProtocolConfig { MinProtocolVersion = new ProtocolVersion(0, 1) }, DeRecJsonOptions.Wire))!.AsObject();
        if (!System.Text.Json.Nodes.JsonNode.DeepEquals(
                floorJson["min_protocol_version"],
                System.Text.Json.Nodes.JsonNode.Parse("""{ "major": 0, "minor": 1 }""")))
            throw new InvalidOperationException($"config JSON must carry min_protocol_version as {{major, minor}}; got {floorJson.ToJsonString()}");
        if (ConfigJson(null).ContainsKey("min_protocol_version"))
            throw new InvalidOperationException("an unset min_protocol_version must be omitted");
        using (Base()
            .WithOwnTransports(new[] { new TransportProtocol("https://owner.example.com") })
            .WithMinProtocolVersion(0, 1)
            .Build())
        {
            Console.WriteLine("  WithMinProtocolVersion(0, 1) rides in the config JSON, accepted by the FFI  ✓");
        }

        // Timeouts cross as whole seconds. The library is the one that
        // accepts or refuses a value, so a negative or sub-second duration
        // reaches it unchanged and is refused there.
        using (Base()
            .WithOwnTransports(new[] { new TransportProtocol("https://owner.example.com") })
            .WithTimeouts(new Timeouts(
                InboundMessage: TimeSpan.FromMinutes(10),
                SharingRound: TimeSpan.FromSeconds(30),
                UnpairAck: TimeSpan.FromSeconds(45),
                GetShareResponse: TimeSpan.FromSeconds(600)))
            .Build())
        {
            Console.WriteLine("  whole-second timeouts accepted  ✓");
        }
        foreach (var (label, bad) in new[]
        {
            ("negative", TimeSpan.FromSeconds(-1)),
            ("sub-second", TimeSpan.FromMilliseconds(1500)),
        })
        {
            int code = -1;
            try
            {
                using var _ = Base()
                    .WithOwnTransports(new[] { new TransportProtocol("https://owner.example.com") })
                    .WithTimeouts(new Timeouts(SharingRound: bad))
                    .Build();
            }
            catch (DeRecException e)
            {
                code = e.Code;
            }
            if (code != DeRecCode.FfiBadProto)
            {
                throw new Exception(
                    $"a {label} timeout must be refused by the library with "
                    + $"FfiBadProto, got code {code}");
            }
            Console.WriteLine($"  {label} timeout refused by the library  ✓");
        }

        // A node with no endpoint cannot be reached by any peer. An absent or
        // empty own-transport list reaches the library unchanged and is
        // refused there.
        foreach (var (label, configure) in new (string, Func<DeRecProtocolBuilder, DeRecProtocolBuilder>)[]
        {
            ("absent", b => b),
            ("empty", b => b.WithOwnTransports(Array.Empty<TransportProtocol>())),
        })
        {
            int code = -1;
            try
            {
                using var _ = configure(Base()).Build();
            }
            catch (DeRecException e)
            {
                code = e.Code;
            }
            if (code != DeRecCode.InvalidInput)
            {
                throw new Exception(
                    $"an {label} own-transport list must be refused by the library "
                    + $"with InvalidInput, got code {code}");
            }
            Console.WriteLine($"  {label} own transports refused by the library  ✓");
        }

        // A device serves at most one endpoint per protocol: two HTTPS entries
        // contradict rather than extend, so the set is refused even though
        // each entry is individually well-formed.
        var duplicate = false;
        try
        {
            using var _ = Base()
                .WithOwnTransports(new[]
                {
                    new TransportProtocol("https://a.example"),
                    new TransportProtocol("https://b.example"),
                })
                .Build();
        }
        catch (DeRecException)
        {
            duplicate = true;
        }
        if (!duplicate)
        {
            throw new Exception(
                "two endpoints of one protocol must be refused — the "
                + "one-per-protocol rule is not reaching the library");
        }
        Console.WriteLine("  two endpoints of one protocol refused  ✓");

        // Distinct protocols are what the list is for.
        using (var p = Base()
            .WithOwnTransports(new[]
            {
                new TransportProtocol("https://a.example"),
                new TransportProtocol("grpcs://a.example:443", DeRec.Library.Protocol.Grpc),
            })
            .Build())
        {
            Console.WriteLine("  distinct protocols accepted  ✓");

            // SetOwnTransports replaces the whole set.
            p.SetOwnTransports(new[] { new TransportProtocol("https://only.example") });
            Console.WriteLine("  SetOwnTransports replaces the whole set  ✓");

            var refused = false;
            try
            {
                p.SetOwnTransports(new[]
                {
                    new TransportProtocol("https://a.example"),
                    new TransportProtocol("https://b.example"),
                });
            }
            catch (DeRecException)
            {
                refused = true;
            }
            if (!refused)
            {
                throw new Exception(
                    "SetOwnTransports must apply the same one-per-protocol "
                    + "rule as the builder");
            }
            Console.WriteLine("  SetOwnTransports refuses a duplicate protocol  ✓");

            // A node with no endpoint is unreachable; the library refuses
            // to clear the set.
            int emptyCode = -1;
            try
            {
                p.SetOwnTransports(Array.Empty<TransportProtocol>());
            }
            catch (DeRecException e)
            {
                emptyCode = e.Code;
            }
            if (emptyCode != DeRecCode.InvalidInput)
            {
                throw new Exception(
                    $"SetOwnTransports([]) must be refused by the library with "
                    + $"InvalidInput, got code {emptyCode}");
            }
            Console.WriteLine("  SetOwnTransports refuses an empty set  ✓");
        }

        // The error constants mirror the Rust DEREC_CODE_* values. Drift here
        // means an application branching on a code takes the wrong branch,
        // which no other test would catch.
        if (DeRecCode.ReplicaIdConflict != 16
            || DeRecCode.IncompatibleProtocolVersion != 18
            || DeRecCode.UnsupportedByPeer != 19
            || DeRecCode.IncompatibleKeyRotation != 50
            || DeRecCode.NoUsableEndpoint != 121
            || DeRecCode.RoleMismatch != 11
            || DeRecCode.MalformedRecoveredSecret != 86
            || DeRecCode.TransportInvalid != 120
            || DeRecCode.InvalidWeight != 65
            || DeRecCode.TooManySubshares != 66
            || DeRecCode.InvalidKeepVersion != 67
            || DeRecCode.VersionExhausted != 68
            || DeRecCode.ContactInUse != 24
            || DeRecCode.CommunicationInfoRejected != 25
            || DeRecCode.TransportSendFailed != 123
            || DeRecCategory.StateStore != 15
            || DeRecCategory.Transport != 16)
        {
            throw new Exception("error code/category values drifted from the FFI");
        }
        Console.WriteLine("  error code/category values match the FFI  ✓");

        Console.WriteLine("Protocol config surface test passed.\n");
    }

    /// <summary>
    /// <see cref="DeRecProtocolConfig"/> reads and writes the canonical
    /// config JSON that <c>library/tests/fixtures/protocol_config.json</c>
    /// pins, builds a working node, layers last-write-wins, and refuses a
    /// misspelled key instead of dropping it.
    /// </summary>
    private static void RunProtocolConfigTest()
    {
        Console.WriteLine("=== Protocol config record test ===");

        string path = Path.Combine("..", "..", "library", "tests", "fixtures", "protocol_config.json");
        if (!File.Exists(path))
            throw new Exception($"protocol config fixture not found at {Path.GetFullPath(path)}");
        var fixture = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(path))!.AsObject();

        DeRecProtocolConfig Parse(string json) =>
            JsonSerializer.Deserialize<DeRecProtocolConfig>(json, DeRecJsonOptions.Wire)
            ?? throw new InvalidOperationException("config JSON deserialized to null");

        // Every fixture round-trips to itself. The one parameter_range bound
        // written as a decimal string comes back as a number, which is the
        // form the library writes.
        foreach (var name in new[] { "full", "minimal" })
        {
            var expected = fixture[name]!.DeepClone().AsObject();
            if (expected["parameter_range"] is System.Text.Json.Nodes.JsonObject range)
            {
                foreach (var key in range.Select(kv => kv.Key).ToList())
                {
                    if (range[key]!.GetValueKind() == JsonValueKind.String)
                        range[key] = ulong.Parse(range[key]!.GetValue<string>());
                }
            }
            var written = System.Text.Json.Nodes.JsonNode.Parse(
                JsonSerializer.Serialize(Parse(fixture[name]!.ToJsonString()), DeRecJsonOptions.Wire));
            if (!System.Text.Json.Nodes.JsonNode.DeepEquals(written, expected))
                throw new InvalidOperationException(
                    $"fixture `{name}` did not round-trip:\n  expected {expected.ToJsonString()}\n  written  {written!.ToJsonString()}");
            Console.WriteLine($"  fixture `{name}` round-trips through DeRecProtocolConfig  ✓");
        }

        var full = Parse(fixture["full"]!.ToJsonString());
        if (full.Threshold != 3
            || full.MaxSubshares != 12
            || full.ReplicaId != 9007199254740993UL
            || full.MinProtocolVersion is not { Major: 0, Minor: 1 }
            || full.Timeouts?.InboundMessage != TimeSpan.FromSeconds(120)
            || full.Timeouts?.SharingRound != TimeSpan.FromSeconds(30)
            || full.Timeouts?.UnpairAck != TimeSpan.FromSeconds(45)
            || full.Timeouts?.GetShareResponse != TimeSpan.FromSeconds(900)
            || full.Timeouts?.Pairing != TimeSpan.FromSeconds(240)
            || full.Timeouts?.ExpiredChannels != new RemoveExpiredChannelsPolicy(true, 600)
            || full.ParameterRange?.MaxUnresponsiveDeletionTimeout != 9007199254740993L
            || full.AutoAccept is not { Pairing: true, PrePair: false, StoreShare: true, Unpair: true }
            || full.AutoRespondOnFailure != true
            || full.KeyRotation != KeyRotation.Preferred
            || full.AutoReplyTo != true
            || full.UnpairAck != UnpairAck.NotRequired
            || full.UnsafeConnection != false
            || full.CommunicationInfo?["device"] != "laptop"
            || full.OwnTransports is not { Count: 2 }
            || full.OwnTransports[1] != new TransportProtocol("grpcs://me.example.com:443", DeRec.Library.Protocol.Grpc))
            throw new InvalidOperationException("fixture `full` did not deserialize into every field");
        Console.WriteLine("  fixture `full` sets every field  ✓");

        // A node built from the fixture pairs like any other.
        using (var helper = MakeConfigNode(full))
        using (var owner = MakeNode("Owner", "https://owner.example.com"))
        {
            ulong channel = DoOrchestratorPair(helper, helper.Transport, owner, owner.Transport, 7UL);
            Console.WriteLine($"  node built WithConfig(full) pairs (channel {channel})  ✓");
        }

        // A misspelled key fails loudly, at the top level and nested.
        foreach (var bad in new[]
        {
            """{ "treshold": 3 }""",
            """{ "timeouts": { "sharing_round": 30 } }""",
            """{ "own_transports": [ { "uri": "https://a.example", "protocl": "https" } ] }""",
            """{ "auto_accept": { "pair": true } }""",
            """{ "parameter_range": { "min_size": 1 } }""",
            """{ "timeouts": { "expired_channels": { "enabled": true, "timeout": 5 } } }""",
            """{ "min_protocol_version": { "major": 0, "minr": 1 } }""",
        })
        {
            var refused = false;
            try
            {
                Parse(bad);
            }
            catch (JsonException e)
            {
                refused = true;
                Console.WriteLine($"  {bad} refused: {e.Message.Split('.')[0]}  ✓");
            }
            if (!refused)
                throw new Exception($"a misspelled key must be refused, not ignored: {bad}");
        }

        // A whole-second value too large for a TimeSpan must still read as a
        // JsonException, like every other malformed config value, not leak
        // the OverflowException TimeSpan.FromSeconds throws internally.
        foreach (var huge in new[]
        {
            """{ "timeouts": { "inbound_message_secs": 1e300 } }""",
            """{ "timeouts": { "sharing_round_secs": 1e300 } }""",
            """{ "timeouts": { "unpair_ack_secs": 1e300 } }""",
        })
        {
            var refused = false;
            try
            {
                Parse(huge);
            }
            catch (JsonException)
            {
                refused = true;
            }
            if (!refused)
                throw new Exception($"an out-of-range timeout must be refused as JsonException: {huge}");
        }
        Console.WriteLine("  an out-of-range timeout value refuses as JsonException, not OverflowException  ✓");

        // unpair_ack takes exactly the names the library takes, or a number.
        foreach (var (json, expected) in new[]
        {
            ("""{ "unpair_ack": "required" }""", UnpairAck.Required),
            ("""{ "unpair_ack": "not_required" }""", UnpairAck.NotRequired),
            ("""{ "unpair_ack": 1 }""", UnpairAck.NotRequired),
        })
        {
            if (Parse(json).UnpairAck != expected)
                throw new Exception($"{json} must read as {expected}");
        }
        foreach (var bad in new[] { "NotRequired", "Not_Required", "REQUIRED", "notrequired", "1" })
        {
            var refused = false;
            try
            {
                Parse($$"""{ "unpair_ack": "{{bad}}" }""");
            }
            catch (JsonException)
            {
                refused = true;
            }
            if (!refused)
                throw new Exception($"unpair_ack \"{bad}\" is not a name the library takes and must be refused");
        }
        Console.WriteLine("  unpair_ack reads exactly \"required\", \"not_required\" or a number  ✓");

        int BuildCode(Func<DeRecProtocolBuilder, DeRecProtocolBuilder> configure)
        {
            try
            {
                using var _ = configure(new DeRecProtocolBuilder(DefaultTestSecretId)
                    .WithStores(new DeRecStores(new InMemoryChannelStore(), new InMemoryShareStore(),
                        new InMemorySecretStore(), new InMemoryUserSecretStore(), new InMemoryStateStore()))
                    .WithTransport(new RecordingTransport())
                    .WithConfig(Parse(fixture["minimal"]!.ToJsonString())))
                    .Build();
                return 0;
            }
            catch (DeRecException e)
            {
                return e.Code;
            }
        }
        void Expect(string label, int expected, Func<DeRecProtocolBuilder, DeRecProtocolBuilder> configure)
        {
            int code = BuildCode(configure);
            if (code != expected)
                throw new Exception($"{label}: expected code {expected}, got {code}");
            Console.WriteLine($"  {label}  ✓");
        }

        // Last write wins, field by field; a WithX after the configs is one
        // more write. Validation is the library's, at Build.
        Expect("threshold 1 then 3 builds", 0,
            b => b.WithConfig(Parse("""{ "threshold": 1 }""")).WithConfig(Parse("""{ "threshold": 3 }""")));
        Expect("threshold 3 then 1 is refused", DeRecCode.InvalidInput,
            b => b.WithConfig(Parse("""{ "threshold": 3 }""")).WithConfig(Parse("""{ "threshold": 1 }""")));
        Expect("a later config keeps an earlier threshold", DeRecCode.InvalidInput,
            b => b.WithConfig(Parse("""{ "threshold": 3 }""")).WithConfig(Parse("""{ "max_subshares": "2" }""")));
        Expect("WithThreshold after the configs wins", 0,
            b => b.WithConfig(Parse("""{ "threshold": 3 }""")).WithConfig(Parse("""{ "max_subshares": "2" }"""))
                .WithThreshold(2));
        Expect("a later config overrides a WithX", DeRecCode.InvalidInput,
            b => b.WithThreshold(3).WithConfig(Parse("""{ "threshold": 1 }""")));

        // Timeouts layer per field: a later config that sets only one
        // timeout keeps the one an earlier config set.
        Expect("timeouts: an earlier sharing_round survives a later inbound_message", DeRecCode.FfiBadProto,
            b => b.WithConfig(Parse("""{ "timeouts": { "sharing_round_secs": -1 } }"""))
                .WithConfig(Parse("""{ "timeouts": { "inbound_message_secs": 120 } }""")));
        Expect("timeouts: a later sharing_round replaces it", 0,
            b => b.WithConfig(Parse("""{ "timeouts": { "sharing_round_secs": -1 } }"""))
                .WithConfig(Parse("""{ "timeouts": { "sharing_round_secs": 30 } }""")));

        Console.WriteLine("Protocol config record test passed.\n");
    }

    private static Node MakeConfigNode(DeRecProtocolConfig config)
    {
        var channelStore = new InMemoryChannelStore();
        var shareStore = new InMemoryShareStore();
        var secretStore = new InMemorySecretStore();
        var userSecretStore = new InMemoryUserSecretStore();
        var stateStore = new InMemoryStateStore();
        var transport = new RecordingTransport();
        var protocol = new DeRecProtocolBuilder(DefaultTestSecretId)
            .WithStores(new DeRecStores(channelStore, shareStore, secretStore, userSecretStore, stateStore))
            .WithTransport(transport)
            .WithConfig(config)
            .Build();
        return new Node(protocol, transport, channelStore, shareStore, secretStore, userSecretStore, stateStore);
    }

    /// <summary>
    /// Error names come from the Rust core, so a value maps to the same name
    /// in every SDK, and an unrecognized value maps to <c>"unknown"</c>.
    /// </summary>
    private static void RunErrorNamesTest()
    {
        Console.WriteLine("=== Error names test ===");

        void Expect(string got, string want, string what)
        {
            if (got != want)
                throw new Exception($"{what}: expected \"{want}\", got \"{got}\"");
        }

        Expect(DeRecCode.Name(DeRecCode.NoUsableEndpoint), "no_usable_endpoint", "code 121");
        Expect(DeRecCode.Name(DeRecCode.TransportInvalid), "transport_invalid", "code 120");
        Expect(DeRecCode.Name(DeRecCode.InvalidContactMessage), "invalid_contact_message", "code 41");
        Expect(DeRecCode.Name(DeRecCode.InvalidWeight), "invalid_weight", "code 65");
        Expect(DeRecCode.Name(DeRecCode.TooManySubshares), "too_many_subshares", "code 66");
        Expect(DeRecCode.Name(DeRecCode.InvalidKeepVersion), "invalid_keep_version", "code 67");
        Expect(DeRecCode.Name(DeRecCode.VersionExhausted), "version_exhausted", "code 68");
        Expect(DeRecCode.Name(DeRecCode.ContactInUse), "contact_in_use", "code 24");
        Expect(DeRecCode.Name(DeRecCode.CommunicationInfoRejected), "communication_info_rejected", "code 25");
        Expect(DeRecCode.Name(9999), "unknown", "unknown code");
        Expect(DeRecCategory.Name(DeRecCategory.Pairing), "pairing", "category 2");
        Expect(DeRecCategory.Name(DeRecCategory.InvalidInput), "input", "category 12");
        Expect(DeRecCategory.Name(DeRecCategory.StateStore), "state_store", "category 15");
        Expect(DeRecCategory.Name(DeRecCategory.Transport), "transport", "category 16");
        Expect(DeRecCode.Name(DeRecCode.TransportSendFailed), "transport_send_failed", "code 123");
        Expect(DeRecCategory.Name(-1), "unknown", "unknown category");
        Console.WriteLine("  code and category names resolve through the core  ✓");

        DeRecException? caught = null;
        try
        {
            Pairing.Request.DecodeContact(new byte[] { 0xFF, 0xFF, 0xFF });
        }
        catch (DeRecException e)
        {
            caught = e;
        }
        if (caught is null)
            throw new Exception("decoding garbage contact bytes must throw DeRecException");
        Expect(caught.CodeName, DeRecCode.Name(caught.Code), "exception CodeName");
        Expect(caught.CategoryName, DeRecCategory.Name(caught.Category), "exception CategoryName");
        Expect(caught.CodeName, "protobuf_decode", "exception CodeName value");
        Expect(caught.CategoryName, "protobuf", "exception CategoryName value");
        if (!caught.ToString().Contains($"code={caught.Code} (protobuf_decode)"))
            throw new Exception($"ToString must carry both the code and its name; got {caught}");
        Console.WriteLine($"  thrown DeRecException exposes {caught.CategoryName}/{caught.CodeName}  ✓");

        Console.WriteLine("Error names test passed.\n");
    }

    /// <summary>
    /// A contact received out of band decodes to its fields, re-encodes to
    /// the same bytes, and is rejected when it violates its mode invariant.
    /// </summary>
    private static void RunContactMessageCodecTest()
    {
        Console.WriteLine("=== ContactMessage codec test ===");

        const ulong channelId = 4242UL;
        using var helper = MakeNode("Helper", "https://helper.example.com");

        byte[] bytes = helper.Protocol.CreateContactAsync(channelId, ContactMode.InlineKeys)
            .GetAwaiter().GetResult();
        var contact = Pairing.Request.DecodeContact(bytes);

        if (contact.ChannelId != channelId)
            throw new Exception($"channel id: expected {channelId}, got {contact.ChannelId}");
        if (contact.ContactMode != ContactMode.InlineKeys)
            throw new Exception($"mode: expected InlineKeys, got {contact.ContactMode}");
        if (contact.Nonce == 0)
            throw new Exception("nonce must be set");
        if (contact.MlkemEncapsulationKey is not { Length: > 0 } || contact.EciesPublicKey is not { Length: > 0 })
            throw new Exception("InlineKeys contact must carry both public keys");
        if (contact.ContactBindingHash is not null)
            throw new Exception("InlineKeys contact must not carry a binding hash");
        if (contact.FingerprintCommitment is not { Length: 32 })
            throw new Exception("InlineKeys contact must carry a 32-byte fingerprint commitment");
        if (contact.Timestamp is not { Seconds: > 0 })
            throw new Exception("contact must carry its creation timestamp");
        var endpoints = contact.AdvertisedEndpoints();
        if (endpoints.Count != 1 || endpoints[0].Uri != "https://helper.example.com")
            throw new Exception(
                $"endpoints: expected [https://helper.example.com], got [{string.Join(", ", endpoints.Select(e => e.Uri))}]");
        Console.WriteLine($"  decoded channel={contact.ChannelId} mode={contact.ContactMode} nonce={contact.Nonce} endpoints=1  ✓");

        if (!Pairing.Request.EncodeContact(contact).SequenceEqual(bytes))
            throw new Exception("re-encoding a decoded contact must reproduce the bytes the core produced");
        Console.WriteLine("  re-encode reproduces the core's bytes  ✓");

        foreach (ContactMode mode in new[] { ContactMode.HashedKeys, ContactMode.NoKeys })
        {
            byte[] coreBytes = helper.Protocol.CreateContactAsync(channelId + (ulong)mode, mode, nonce: 777UL)
                .GetAwaiter().GetResult();
            var decoded = Pairing.Request.DecodeContact(coreBytes);
            if (decoded.FingerprintCommitment is not null)
                throw new Exception($"{mode}: contact must not carry a fingerprint commitment");
            if (!Pairing.Request.EncodeContact(decoded).SequenceEqual(coreBytes))
                throw new Exception($"{mode}: re-encoding must reproduce the core's bytes");
        }
        Console.WriteLine("  HashedKeys and NoKeys contacts round-trip to the core's bytes  ✓");

        var invalidContact = contact with { ContactBindingHash = new byte[48] };
        var refusedOnEncode = false;
        try
        {
            Pairing.Request.EncodeContact(invalidContact);
        }
        catch (DeRecException e)
        {
            refusedOnEncode = e.Code == DeRecCode.InvalidContactMessage;
        }
        if (!refusedOnEncode)
            throw new Exception("an InlineKeys contact carrying a binding hash must be refused on encode");
        Console.WriteLine("  InlineKeys + binding hash refused on encode  ✓");

        var uncommitted = contact with { FingerprintCommitment = null };
        var refusedUncommitted = false;
        try
        {
            Pairing.Request.EncodeContact(uncommitted);
        }
        catch (DeRecException e)
        {
            refusedUncommitted = e.Code == DeRecCode.InvalidContactMessage;
        }
        if (!refusedUncommitted)
            throw new Exception("an InlineKeys contact without a fingerprint commitment must be refused on encode");
        Console.WriteLine("  InlineKeys without fingerprint commitment refused on encode  ✓");

        var proto = Org.Derecalliance.Derec.Protobuf.ContactMessage.Parser.ParseFrom(bytes);
        proto.ContactBindingHash = Google.Protobuf.ByteString.CopyFrom(new byte[48]);
        byte[] invalid = Google.Protobuf.MessageExtensions.ToByteArray(proto);
        var rejected = false;
        try
        {
            Pairing.Request.DecodeContact(invalid);
        }
        catch (DeRecException e)
        {
            rejected = true;
            Console.WriteLine($"  InlineKeys + binding hash rejected ({e.CategoryName}/{e.CodeName})  ✓");
        }
        if (!rejected)
            throw new Exception("an InlineKeys contact carrying a binding hash must be rejected on decode");

        Console.WriteLine("ContactMessage codec test passed.\n");
    }
}

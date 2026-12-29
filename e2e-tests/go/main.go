// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

// Command go-binding-e2e-test is a runnable consumer of the DeRec Go SDK
// (github.com/derecalliance/lib-derec/packages/go), imported exactly as an
// external application would — through the module's public packages only.
// It mirrors e2e-tests/rust/src/{main,primitives,protocol}.rs: run the
// primitive-level produce/extract/process surface, then the stateful
// DeRecProtocol orchestrator, printing a pass line per flow and exiting
// non-zero the moment any assertion fails.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println("── Primitives e2e tests ──────────────────────────────────")
	runPrimitives()

	fmt.Println()
	fmt.Println("── Protocol e2e tests ────────────────────────────────────")
	runProtocol()
	runPairingRefusal()
	runProtocolWeightedProtectSecret()
	runStoredRoundThresholdBelowTwo()
	runHelperListedTwice()
	runSecretOfAnotherKind()
	runProtocolStickyThreshold()
	runProtocolMaxSubshares()
	runShareStoreRefusal()
	runRequestFailedToken()
	runAutoRespondOnFailure()
	runHelperShareRefused()
	runProtocolInvalidWeight()
	runHelperKeepVersionPrunesShareStore()
	runOwnerKeepVersionAfterShortRound()
	runSupersededShareRequest()
	runLegacyMessageMinimumVersion()
	runRecoverRestoreRepublish()
	runRestoreOnRecoveryChannels()
	runLinkedUnpairBeforeReshareIsRefused()
	runReplicaSecretRefused()
	runReplicaCopyWithoutRosterRefused()
	runRestoreRecoveryUnpairRefused()
	runKeyRotation()
	runBackwardCompatibility()
	runConfirmThenShare()
	runPairingBelowThresholdPublishesNothing()
	runUnpairRepublishes()
	runReplicaRemovalPublishesTheRoster()
	runSilentHelperRecovery()
	runDisputedRecovery()
	runConflictingRecovery()
	runRestoreKeepsHelperDuties()
	runVerificationResponseVerdicts()
	runEveryContactModePairs()
	runUnconfirmedDestination()
	runAbandonedReplicaPairing()
	runReplicaPairingWithTheSameID()
	runRefusedRequestKeepsTheContact()
	runPrePairMessageOnTheWrongSide()
	runPrePairResponseWithAnotherCommitment()
	runContactOnTheGroupChannel()
	runPairingExpiry()
	runOneSidedPairing()
	runPairingWithoutTheContactNonce()
	runUnconfirmedJoiner()
	runFingerprintMismatch()
	runNoKeysFingerprintMismatch()
	runExpiredPendingPairingLosesItsKey()
	runUnsafeConnection()
	runConfigSurface()
	runProtocolConfig()
	runProtectSecretPerTargetFailure()
	runReplicaMirrorThenVerify()
	runReplicaVerifiesOnlySyncedVersions()
	runReplicaRosterDescribesEveryMember()
	runDiscoveryAndRecovery()
	runHelperWithoutTheVersion()
	runCorruptedShare()
	runUnpairing()
	runUnpairDeleteFailureRetry()
	runUpdateChannelInfo()
	runReplyTo()
	runRestoreKeepsOneEndpointPerProtocol()
	runAutoAccept()
	runStartPairingRejectsAlreadyPaired()
	runScanOverOwnContactIsRefused()
	runCommunicationInfoValidator()
	runReplicaIDWiring()
	runProtectSecretWithReplicaTargets()
	runReplicaSyncVersionProgression()
	runReplicaGroupKeyHandover()
	runReplicaPublishBeforeHandoverAck()
	runReplicaLateJoiner()
	runReplicaAnswerAfterAFailedSend()
	runReplicaRemoval()

	fmt.Println()
	fmt.Println("All e2e tests passed.")
}

// must fails the process if err is non-nil, prefixing it with context so a
// failure identifies which SDK call produced it.
func must(err error, context string) {
	if err != nil {
		fail("%s: %v", context, err)
	}
}

// assertTrue fails the process if cond is false.
func assertTrue(cond bool, format string, args ...any) {
	if !cond {
		fail(format, args...)
	}
}

// fail prints a diagnostic to stderr and exits the process with a non-zero
// status, so a broken invariant anywhere in the e2e test is observable to
// the caller (e.g. CI) rather than silently swallowed.
func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", args...)
	os.Exit(1)
}

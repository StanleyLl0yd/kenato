package com.sl.kenato

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class M5VoiceUiSnapshotGuardTest {
    @Test
    fun blockedCandidateRequiresSetupWithoutChangingDefaultMessagingNavigation() {
        val ready = M45AcceptanceUiState()
        assertFalse(M5VoiceUiSnapshotGuard.requiresStorageSetup(true, ready))
        for (status in com.sl.kenato.session.M5SessionSetupStatus.entries) {
            val state = ready.copy(sessionSetupStatus = status)
            assertEquals(status != com.sl.kenato.session.M5SessionSetupStatus.READY,
                M5VoiceUiSnapshotGuard.requiresStorageSetup(true, state))
            assertFalse(M5VoiceUiSnapshotGuard.requiresStorageSetup(false, state))
        }
        assertEquals(true, M5VoiceUiSnapshotGuard.requiresStorageSetup(true, ready.copy(storageUnavailable = true)))
        assertEquals(true, M5VoiceUiSnapshotGuard.requiresStorageSetup(true, ready.copy(recoveryRestartRequired = true)))
        assertFalse(M5VoiceUiSnapshotGuard.requiresStorageSetup(false, ready.copy(storageUnavailable = true)))
    }

    @Test
    fun photoDecodeCannotRestoreQrAfterStorageLossNavigationOrReplacement() {
        val ready = M45AcceptanceUiState()
        fun admitted(state: M45AcceptanceUiState, contacts: Boolean = true, same: Boolean = true) =
            M5VoiceUiSnapshotGuard.mayApplyPhotoResult(true, state, contacts, same)
        assertEquals(true, admitted(ready))
        assertFalse(admitted(ready, contacts = false))
        assertFalse(admitted(ready, same = false))
        assertFalse(admitted(ready.copy(storageUnavailable = true)))
        assertFalse(admitted(ready.copy(recoveryRestartRequired = true)))
        for (status in com.sl.kenato.session.M5SessionSetupStatus.entries) {
            assertEquals(status == com.sl.kenato.session.M5SessionSetupStatus.READY,
                admitted(ready.copy(sessionSetupStatus = status)))
        }
        // Default M4 navigation remains available; stale selections are still fenced.
        assertEquals(true, M5VoiceUiSnapshotGuard.mayApplyPhotoResult(
            false, ready.copy(storageUnavailable = true), true, true,
        ))
        assertFalse(M5VoiceUiSnapshotGuard.mayApplyPhotoResult(false, ready, true, false))
    }

    @Test
    fun storageLossRedactsPrivateSnapshotButPreservesUiAndResetFences() {
        val current = M45AcceptanceUiState(
            serviceOrigin = "https://example.test",
            identityId = "owner",
            pendingInvites = listOf("invite"),
            contacts = listOf(M45UiContact("local", "peer")),
            selectedPeerIdentityId = "peer",
            diagnostics = listOf("event"),
            voiceChallengeQr = "challenge",
            voiceProofQr = "proof",
            voiceCapabilityConfirmed = true,
            voiceUiEpoch = 7L,
            voiceConsentResetEpoch = 3L,
            busy = true,
        )
        val unavailable = M5VoiceUiSnapshotGuard.storageUnavailable(current, "lease unavailable")
        assertEquals(M45AcceptanceUiState(
            voiceUiEpoch = 7L,
            voiceConsentResetEpoch = 3L,
            busy = true,
            storageUnavailable = true,
            messagingState = com.sl.kenato.messaging.MessagingWssState.FAILED,
            error = "lease unavailable",
        ), unavailable)
        val recovered = M5VoiceUiSnapshotGuard.redactStaleProofs(
            unavailable.copy(busy = false), current.copy(busy = false), foreground = true,
        )
        assertFalse(recovered.storageUnavailable)
        assertEquals("owner", recovered.identityId)
        assertNull(recovered.voiceChallengeQr)
        assertNull(recovered.voiceProofQr)
    }

    @Test
    fun unavailableOrCorruptedVoiceConsentCannotBlockTextScreen() {
        assertEquals(true, M5VoiceUiSnapshotGuard.confirmedOrUnavailable { true })
        assertEquals(false, M5VoiceUiSnapshotGuard.confirmedOrUnavailable { false })
        assertEquals(false, M5VoiceUiSnapshotGuard.confirmedOrUnavailable {
            throw IllegalStateException("Android Keystore key unavailable")
        })
    }

    @Test
    fun currentEpochCanShowOnlySelectedPeerProofInForeground() {
        val before = M45AcceptanceUiState(selectedPeerIdentityId = "contact-a", voiceUiEpoch = 7)
        val snapshot = before.copy(voiceChallengeQr = "challenge", voiceProofQr = "proof")
        val next = M5VoiceUiSnapshotGuard.redactStaleProofs(before, snapshot, true)
        assertEquals("challenge", next.voiceChallengeQr)
        assertEquals("proof", next.voiceProofQr)
        assertEquals(7L, next.voiceUiEpoch)
    }

    @Test
    fun appBackgroundRedactsEvenIdenticalEpoch() {
        val before = M45AcceptanceUiState(selectedPeerIdentityId = "contact-a", voiceUiEpoch = 2)
        val snapshot = before.copy(voiceChallengeQr = "challenge", voiceProofQr = "proof")
        val next = M5VoiceUiSnapshotGuard.redactStaleProofs(before, snapshot, false)
        assertNull(next.voiceChallengeQr)
        assertNull(next.voiceProofQr)
        assertEquals(2L, next.voiceUiEpoch)
    }

    @Test
    fun lateCallbackFromBeforeBackgroundCannotRestoreQrAfterResume() {
        val before = M45AcceptanceUiState(selectedPeerIdentityId = "contact-a", voiceUiEpoch = 10)
        val paused = before.copy(voiceUiEpoch = 11)
        val stale = before.copy(voiceChallengeQr = "challenge", voiceProofQr = "proof")
        val next = M5VoiceUiSnapshotGuard.redactStaleProofs(paused, stale, true)
        assertNull(next.voiceChallengeQr)
        assertNull(next.voiceProofQr)
        assertEquals(11L, next.voiceUiEpoch)
    }

    @Test
    fun backgroundEpochRejectsEntireOutdatedSnapshotNotOnlyQr() {
        val current = M45AcceptanceUiState(
            selectedPeerIdentityId = "contact-new",
            voiceUiEpoch = 12,
            messages = emptyList(),
            voiceCapabilityConfirmed = false,
            busy = true,
            notice = "Current operation",
        )
        val old = current.copy(
            selectedPeerIdentityId = "contact-old",
            voiceUiEpoch = 11,
            voiceChallengeQr = "old-challenge",
            voiceProofQr = "old-proof",
            voiceCapabilityConfirmed = true,
            busy = false,
            notice = "Obsolete result",
        )
        val updated = M5VoiceUiSnapshotGuard.redactStaleProofs(current, old, true)
        assertEquals("contact-new", updated.selectedPeerIdentityId)
        assertEquals(false, updated.voiceCapabilityConfirmed)
        assertEquals(12L, updated.voiceUiEpoch)
        assertEquals("Current operation", updated.notice)
        // The stale completion must not release a newer operation's UI lock.
        assertEquals(true, updated.busy)
        assertNull(updated.voiceChallengeQr)
        assertNull(updated.voiceProofQr)

        val fresh = updated.copy(busy = false, voiceUiEpoch = 12)
        val settled = M5VoiceUiSnapshotGuard.redactStaleProofs(updated, fresh, true)
        assertEquals(false, settled.busy)
    }

    @Test
    fun completedOldWorkerCannotLaunderQrThroughNewForegroundSnapshot() {
        val launchedEpoch = 20L
        val newForeground = M45AcceptanceUiState(
            voiceUiEpoch = launchedEpoch + 1,
            selectedPeerIdentityId = "peer-new",
            busy = true,
            voiceCapabilityConfirmed = false,
        )
        // Build work may finish after a foreground transition. The controller
        // stamps the response with the epoch captured BEFORE dispatch.
        val finishedWorker = newForeground.copy(
            voiceUiEpoch = launchedEpoch,
            selectedPeerIdentityId = "peer-old",
            voiceProofQr = "old-user-approved-signature",
            voiceCapabilityConfirmed = true,
            busy = false,
        )
        val unchanged = M5VoiceUiSnapshotGuard.redactStaleProofs(
            newForeground, finishedWorker, true,
        )
        assertEquals(21L, unchanged.voiceUiEpoch)
        assertEquals("peer-new", unchanged.selectedPeerIdentityId)
        assertEquals(false, unchanged.voiceCapabilityConfirmed)
        assertEquals(true, unchanged.busy)
        assertNull(unchanged.voiceProofQr)
    }

    @Test
    fun foregroundRefreshDoesNotReleaseActiveOperationEvenInMatchingEpoch() {
        val action = M45AcceptanceUiState(voiceUiEpoch = 8, busy = true)
        assertEquals(false, M5VoiceUiSnapshotGuard.mayApplyForegroundRefresh(action, 8))
        assertEquals(false, M5VoiceUiSnapshotGuard.mayApplyForegroundRefresh(
            action.copy(busy = false), 7,
        ))
        assertEquals(true, M5VoiceUiSnapshotGuard.mayApplyForegroundRefresh(
            action.copy(busy = false), 8,
        ))
    }

    @Test
    fun actualStaleCompletionReleasesOnlyItsOwnTicketWithoutShowingOldProof() {
        val resumed = M45AcceptanceUiState(
            voiceUiEpoch = 31,
            busy = true,
            voiceProofQr = "should-not-survive",
            notice = "obsolete",
            error = "old error",
        )
        val staleOtherAction = M5VoiceUiSnapshotGuard.settleStaleOperation(
            resumed, operationEpoch = 30, completedTicket = 12, activeTicket = 13,
        )
        assertEquals(true, staleOtherAction.busy)
        assertEquals("obsolete", staleOtherAction.notice)

        val matchingCompletion = M5VoiceUiSnapshotGuard.settleStaleOperation(
            resumed, operationEpoch = 30, completedTicket = 13, activeTicket = 13,
        )
        assertEquals(false, matchingCompletion.busy)
        assertNull(matchingCompletion.voiceProofQr)
        assertNull(matchingCompletion.notice)
        assertNull(matchingCompletion.error)
        assertEquals(31L, matchingCompletion.voiceUiEpoch)
    }

    @Test
    fun matchingEpochCompletionCannotPrematurelyReleaseBusyWithoutSnapshot() {
        val active = M45AcceptanceUiState(voiceUiEpoch = 40, busy = true)
        val unchanged = M5VoiceUiSnapshotGuard.settleStaleOperation(
            active, operationEpoch = 40, completedTicket = 14, activeTicket = 14,
        )
        assertEquals(true, unchanged.busy)
    }

    @Test
    fun sameEpochLegitimateContactSelectionStillApplies() {
        val old = M45AcceptanceUiState(selectedPeerIdentityId = "old", voiceUiEpoch = 3)
        val selected = old.copy(selectedPeerIdentityId = "new", voiceCapabilityConfirmed = true)
        val updated = M5VoiceUiSnapshotGuard.redactStaleProofs(old, selected, true)
        assertEquals("new", updated.selectedPeerIdentityId)
        assertEquals(true, updated.voiceCapabilityConfirmed)
    }

    @Test
    fun changedSelectedContactNeverReceivesPreviousContactQr() {
        val current = M45AcceptanceUiState(selectedPeerIdentityId = "contact-b", voiceUiEpoch = 6)
        val outdated = current.copy(
            selectedPeerIdentityId = "contact-a",
            voiceChallengeQr = "contact-a-challenge",
            voiceProofQr = "contact-a-proof",
        )
        val next = M5VoiceUiSnapshotGuard.redactStaleProofs(current, outdated, true)
        assertNull(next.voiceChallengeQr)
        assertNull(next.voiceProofQr)
        assertEquals(6L, next.voiceUiEpoch)
    }

    @Test
    fun voicePhotoImportIsFencedByContactAndSuccessfulConsentReset() {
        assertEquals(true, M5VoiceUiSnapshotGuard.mayApplyImportedVoiceQr("peer-a", "peer-a", 2L, 2L))
        assertEquals(false, M5VoiceUiSnapshotGuard.mayApplyImportedVoiceQr("peer-a", "peer-b", 2L, 2L))
        assertEquals(false, M5VoiceUiSnapshotGuard.mayApplyImportedVoiceQr(null, "peer-a", 2L, 2L))
        // A picker/decode initiated before a completed reset cannot repopulate stale proof text.
        assertEquals(false, M5VoiceUiSnapshotGuard.mayApplyImportedVoiceQr("peer-a", "peer-a", 2L, 3L))
        // In-flight reset/other worker operations must not accept async stale QR results.
        assertEquals(false, M5VoiceUiSnapshotGuard.mayApplyImportedVoiceQr("peer-a", "peer-a", 2L, 2L, true))
        // Foreground changes do not invalidate an otherwise legitimate picker return.
        assertEquals(true, M5VoiceUiSnapshotGuard.mayApplyImportedVoiceQr("peer-a", "peer-a", 3L, 3L))
    }

    @Test
    fun newerSuccessfulResetFromOldForegroundStillInvalidatesPickerEpoch() {
        val current = M45AcceptanceUiState(
            selectedPeerIdentityId = "peer-a",
            voiceUiEpoch = 8L,
            voiceConsentResetEpoch = 2L,
            voiceCapabilityConfirmed = true,
            voiceProofQr = "pre-reset-proof",
            busy = true,
        )
        val oldForegroundReset = current.copy(
            voiceUiEpoch = 7L,
            voiceConsentResetEpoch = 3L,
            voiceCapabilityConfirmed = false,
            voiceProofQr = "obsolete-proof",
            busy = false,
        )
        val fenced = M5VoiceUiSnapshotGuard.redactStaleProofs(current, oldForegroundReset, true)
        assertEquals(8L, fenced.voiceUiEpoch)
        assertEquals("peer-a", fenced.selectedPeerIdentityId)
        assertEquals(3L, fenced.voiceConsentResetEpoch)
        assertEquals(false, fenced.voiceCapabilityConfirmed)
        assertEquals(true, fenced.busy)
        assertNull(fenced.voiceProofQr)
        assertEquals(false, M5VoiceUiSnapshotGuard.mayApplyImportedVoiceQr(
            "peer-a", fenced.selectedPeerIdentityId, 2L, fenced.voiceConsentResetEpoch,
        ))

        val unrelated = M5VoiceUiSnapshotGuard.settleStaleOperation(
            fenced, operationEpoch = 7L, completedTicket = 21L, activeTicket = 22L,
        )
        assertEquals(true, unrelated.busy)
        val matching = M5VoiceUiSnapshotGuard.settleStaleOperation(
            fenced, operationEpoch = 7L, completedTicket = 22L, activeTicket = 22L,
        )
        assertEquals(false, matching.busy)
        assertEquals(3L, matching.voiceConsentResetEpoch)
    }

    @Test
    fun completedResetCarriesFenceEvenWhenUiSnapshotCannotBeBuilt() {
        val current = M45AcceptanceUiState(
            voiceUiEpoch = 15L,
            voiceConsentResetEpoch = 4L,
            voiceCapabilityConfirmed = true,
            voiceChallengeQr = "old-challenge",
            voiceProofQr = "old-proof",
            busy = true,
        )
        val fenced = M5VoiceUiSnapshotGuard.carryConsentResetEpoch(current, 5L)
        assertEquals(5L, fenced.voiceConsentResetEpoch)
        assertEquals(false, fenced.voiceCapabilityConfirmed)
        assertNull(fenced.voiceChallengeQr)
        assertNull(fenced.voiceProofQr)
        assertEquals(true, fenced.busy)
        val old = M5VoiceUiSnapshotGuard.carryConsentResetEpoch(fenced, 4L)
        assertEquals(5L, old.voiceConsentResetEpoch)
        assertEquals(false, old.voiceCapabilityConfirmed)
    }

    @Test
    fun olderSnapshotCannotRollbackTheLocalConsentResetFence() {
        val current = M45AcceptanceUiState(
            selectedPeerIdentityId = "peer-a",
            voiceUiEpoch = 8L,
            voiceConsentResetEpoch = 3L,
            busy = true,
        )
        val stale = current.copy(
            voiceConsentResetEpoch = 2L,
            voiceChallengeQr = "old-challenge",
            voiceProofQr = "old-proof",
            busy = false,
        )
        val updated = M5VoiceUiSnapshotGuard.redactStaleProofs(current, stale, true)
        assertEquals(3L, updated.voiceConsentResetEpoch)
        assertNull(updated.voiceChallengeQr)
        assertNull(updated.voiceProofQr)
        // A stale snapshot cannot release an unrelated in-flight operation;
        // only settleStaleOperation with the matching ticket may do so.
        assertEquals(true, updated.busy)
    }
}

package com.sl.kenato.call

import java.security.MessageDigest

internal class RestorableVoiceSignalMismatchException(message: String) :
    IllegalStateException(message)

/**
 * Fail-closed, read-only intersection of two independently durable records:
 *  - a M3-authenticated and AES-GCM-encrypted semantic event,
 *  - a replay-journal admission record permitting this event to be considered.
 *
 * A suppressed OFFER remains decryptable in the semantic store for audit/retry but
 * must NEVER be returned as a candidate. The caller must still atomically claim
 * each matched event before a reducer, ringing, media or other observable effect.
 *
 * The M160 candidate uses the epoch-ledger claim path; M4 remains text-only.
 */
internal class RestorableVoiceSignalMatcher(
    private val replay: VoiceSignalReplayJournal,
    private val semantic: DurableVoiceSemanticEventRepository,
) {
    /**
     * Return an authenticated semantic event ONLY after its one-time dispatch
     * claim has been durably written. A failure/duplicate returns no event.
     * The caller still MUST check current contact capability/consent and freshness
     * before ringing, touching the reducer or creating media tracks.
     */
    @Synchronized
    fun claimRestorableCandidate(
        ownerIdentityId: ByteArray,
        peerIdentityId: ByteArray,
        messageId: ByteArray,
        nowEpochSeconds: Long,
    ): VoiceSignalPlaintext? {
        if (peerIdentityId.size != 32 || messageId.size != 16) {
            throw RestorableVoiceSignalMismatchException("Invalid requested voice dispatch key")
        }
        val matched = verifiedCandidates(ownerIdentityId, nowEpochSeconds).singleOrNull {
            MessageDigest.isEqual(it.signal.senderIdentityId, peerIdentityId) &&
                MessageDigest.isEqual(it.signal.messageId, messageId)
        } ?: return null
        // Claim the exact permit that was paired with these semantic bytes. Re-reading
        // permits here could claim a changed receipt but return a stale different event.
        return if (replay.claimLiveDispatchPermit(ownerIdentityId, matched.permit, nowEpochSeconds)) {
            matched.signal
        } else null
    }

    /**
     * Isolated KDL1 research path: pair the *same* canonical semantic event
     * and journal permit, then commit both the legacy claim and the separate
     * rollback-resistant epoch ledger BEFORE returning a proposed event.
     *
     * A failed second commit loses this effect, never dispatches twice.
     * This is not a production effect runner: permission revalidation and
     * M2/M3/WSS ownership are still missing. No Android factory calls this.
     */
    @Synchronized
    fun claimRestorableCandidateWithEpochLedger(
        ownerIdentityId: ByteArray,
        peerIdentityId: ByteArray,
        messageId: ByteArray,
        nowEpochSeconds: Long,
        continuity: VoiceDispatchContinuityLedger,
    ): VoiceSignalPlaintext? {
        if (peerIdentityId.size != 32 || messageId.size != 16) {
            throw RestorableVoiceSignalMismatchException("Invalid protected voice dispatch key")
        }
        val matched = verifiedCandidates(ownerIdentityId, nowEpochSeconds).singleOrNull {
            MessageDigest.isEqual(it.signal.senderIdentityId, peerIdentityId) &&
                MessageDigest.isEqual(it.signal.messageId, messageId)
        } ?: return null
        if (!replay.claimLiveDispatchPermit(ownerIdentityId, matched.permit, nowEpochSeconds)) {
            return null
        }
        if (!continuity.claim(ownerIdentityId, matched.permit, nowEpochSeconds,
                matched.signal.expiresAtEpochSeconds)) return null

        // A separately encrypted semantic file may change after the initial
        // matcher snapshot but before the KDL1/fsync commitment. Never return
        // the earlier plaintext if the authenticated counterpart changed.
        // A mismatch consumes this permit and refuses an effect.
        // A different semantic-only orphan could appear during the KDL1 fsync,
        // while this exact claimed event remains unchanged. Recheck the FULL
        // replay/semantic bijection after the irreversible durable claim too.
        // Failure consumes the claim and never produces a call effect.
        verifiedCandidates(ownerIdentityId, nowEpochSeconds)
        val current = semantic.pendingLiveEventSnapshots(ownerIdentityId, nowEpochSeconds)
            .singleOrNull {
                MessageDigest.isEqual(it.signal.senderIdentityId, matched.signal.senderIdentityId) &&
                    MessageDigest.isEqual(it.signal.messageId, matched.signal.messageId)
            }
        if (current == null ||
            !MessageDigest.isEqual(current.envelopeDigest, matched.permit.envelopeDigest) ||
            !MessageDigest.isEqual(
                VoiceSignalingWire.encode(current.signal),
                VoiceSignalingWire.encode(matched.signal),
            )
        ) {
            throw RestorableVoiceSignalMismatchException(
                "Durable M5 semantic state changed after protected effect claim",
            )
        }
        return matched.signal
    }

    @Synchronized
    fun restorableCandidates(
        ownerIdentityId: ByteArray,
        nowEpochSeconds: Long,
    ): List<VoiceSignalPlaintext> =
        verifiedCandidates(ownerIdentityId, nowEpochSeconds).map { it.signal }

    private class VerifiedCandidate(
        val permit: VoiceSignalReplayDispatchPermit,
        val signal: VoiceSignalPlaintext,
    )

    private fun verifiedCandidates(
        ownerIdentityId: ByteArray,
        nowEpochSeconds: Long,
    ): List<VerifiedCandidate> {
        if (ownerIdentityId.size != 32 ||
            ownerIdentityId.all { it == 0.toByte() } ||
            nowEpochSeconds < 0
        ) {
            throw RestorableVoiceSignalMismatchException("Voice recovery snapshot context invalid")
        }

        // Both stores use one immutable receive-time snapshot. This avoids creating
        // an artificial mismatch when a 90-second expiry crosses between reads.
        val permits = replay.pendingLiveDispatchPermits(ownerIdentityId, nowEpochSeconds)
        val receipts = replay.pendingLiveReceipts(ownerIdentityId, nowEpochSeconds)
        val events = semantic.pendingLiveEventSnapshots(ownerIdentityId, nowEpochSeconds)

        // A crash can leave a semantic-only encrypted event before the replay
        // commit. Do not dispatch even ANOTHER otherwise valid call until this
        // owner has reconciled the full durable ACK/semantic set. Compare all
        // receipts (including suppressed/claimed OFFERs), not just the subset
        // still eligible to create effects.
        if (receipts.size != events.size) {
            throw RestorableVoiceSignalMismatchException(
                "M5 effect admission has incomplete semantic/replay receipt sets",
            )
        }
        receipts.forEach { receipt ->
            val matches = events.filter {
                MessageDigest.isEqual(it.signal.senderIdentityId, receipt.peerIdentityId) &&
                    MessageDigest.isEqual(it.signal.messageId, receipt.messageId)
            }
            if (matches.size != 1) {
                throw RestorableVoiceSignalMismatchException(
                    "M5 effect admission requires exactly one authenticated semantic event per receipt",
                )
            }
            val counterpart = matches.single()
            if (!MessageDigest.isEqual(counterpart.envelopeDigest, receipt.envelopeDigest) ||
                !MessageDigest.isEqual(counterpart.signal.recipientIdentityId, ownerIdentityId) ||
                !MessageDigest.isEqual(counterpart.signal.callId, receipt.callId) ||
                counterpart.signal.kind != receipt.kind ||
                counterpart.signal.expiresAtEpochSeconds != receipt.expiresAtEpochSeconds
            ) {
                throw RestorableVoiceSignalMismatchException(
                    "M5 effect admission found conflicting authenticated semantic/replay metadata",
                )
            }
        }

        // Reject a mismatched live replay receipt instead of silently skipping
        // authenticated signaling that should have a durably recoverable payload.
        return permits.map { permit ->
            val matches = events.filter {
                MessageDigest.isEqual(it.signal.senderIdentityId, permit.peerIdentityId) &&
                    MessageDigest.isEqual(it.signal.messageId, permit.messageId)
            }
            if (matches.size != 1) {
                throw RestorableVoiceSignalMismatchException(
                    "Admitted M5 replay event lacks exactly one durable semantic counterpart",
                )
            }
            val semanticRecord = matches.single()
            val event = semanticRecord.signal
            if (!MessageDigest.isEqual(event.recipientIdentityId, ownerIdentityId) ||
                !MessageDigest.isEqual(event.callId, permit.callId) ||
                !MessageDigest.isEqual(semanticRecord.envelopeDigest, permit.envelopeDigest) ||
                event.kind != permit.kind ||
                event.expiresAtEpochSeconds <= nowEpochSeconds
            ) {
                throw RestorableVoiceSignalMismatchException(
                    "Admitted M5 replay and semantic event disagree about authenticated call context",
                )
            }
            VerifiedCandidate(permit, event)
        }
    }
}

package com.sl.kenato.call

import java.util.Base64

/**
 * Executes the existing call reducer on the serialized foreground owner. Only a
 * verified durable claim supplies remote SDP; local SDP is staged as M3 ciphertext.
 * The owner must serialize every method and native callback with trust and WSS.
 */
internal class ForegroundVoiceCallExecution(
    ownerIdentityId: ByteArray,
    private val approved: VoiceCallVerifiedPeerAdmission,
    claimedControl: VoiceCallClaimedControlSource,
    private val clock: VoiceCallCoordinatorClock,
    private val elapsed: () -> Long,
    private val available: () -> Boolean,
    private val microphoneAllowed: () -> Boolean,
    private val send: (VoiceCallKey, VoiceSignalKind, ByteArray) -> Unit,
    private val mediaFactory: (
        (VoiceCallKey) -> Boolean,
        (VoiceCallKey, VoiceSignalKind, ByteArray) -> Unit,
        (VoiceCallKey, VoiceMediaStatus) -> Unit,
    ) -> ForegroundVoiceMedia,
    private val teardownFailed: () -> Unit,
) : AutoCloseable {
    private val owner = ownerIdentityId.copyOf()
    private var claimed: VoiceSignalPlaintext? = null
    private val coordinator = VoiceCallAdmissionCoordinator(owner, approved,
        VoiceCallClaimedControlSource { identity, peer, message, now ->
            claimedControl.claimControl(identity, peer, message, now).also { claimed = it }
        }, clock)
    private val proposals = VoiceEffectClaimGate()
    private var pendingOffer: VoiceSignalPlaintext? = null
    private var timeout: VoiceCallMonotonicTimeoutFence.Ticket? = null
    private var media: ForegroundVoiceMedia? = null
    private var mediaKey: VoiceCallKey? = null
    private var closed = false
    var failure: Boolean = false
        private set

    fun snapshot(): VoiceCallSnapshot = coordinator.snapshot()

    fun dial(peer: ByteArray) = execute {
        check(available() && microphoneAllowed())
        failure = false
        change { coordinator.userDial(peer, true) }
    }

    fun action(key: VoiceCallKey, kind: VoiceCallEventKind) = execute {
        if (snapshot().active != key) return@execute
        if (kind == VoiceCallEventKind.LOCAL_ACCEPT) {
            check(available() && microphoneAllowed())
            val offer = requireNotNull(pendingOffer)
            check(offer.expiresAtEpochSeconds > clock.nowEpochSeconds())
        }
        change { coordinator.userAction(kind, key, kind == VoiceCallEventKind.LOCAL_ACCEPT) }
    }

    fun receive(peer: ByteArray, message: ByteArray) {
        if (closed || !available()) return
        claimed = null
        try {
            change { coordinator.receiveClaimedControl(peer, message) ?: VoiceCallTransition(snapshot()) }
        } catch (error: Exception) {
            failLocal()
            throw error
        } finally {
            claimed = null
        }
    }

    fun tick() = execute {
        if (snapshot().active != null && (!available() ||
                (mediaKey != null && !microphoneAllowed()))) {
            failLocal()
            return@execute
        }
        change { coordinator.revalidateActiveCall() }
        timeout?.let { ticket ->
            if (elapsed() >= ticket.deadlineElapsedMillis) {
                change { coordinator.timeoutCallback(ticket, elapsed()) }
            }
        }
    }

    private fun change(transition: () -> VoiceCallTransition) {
        val prior = snapshot()
        val result = transition()
        val next = result.next
        if (prior.active != next.active) {
            prior.active?.let(::stopMedia)
            pendingOffer = null
        }
        if (next.phase == VoiceCallPhase.INCOMING_RINGING && prior.active != next.active) {
            val offer = requireNotNull(claimed)
            check(offer.kind == VoiceSignalKind.OFFER && keyOf(offer) == next.active)
            VoiceAudioSdp.decode(offer.payload, offer.kind)
            pendingOffer = offer
        }
        if (prior.active != next.active || prior.phase != next.phase) {
            timeout = when (next.phase) {
                VoiceCallPhase.OUTGOING_RINGING -> coordinator.issueTimeout(elapsed(), 60_000)
                VoiceCallPhase.INCOMING_RINGING -> coordinator.issueTimeout(elapsed(),
                    ((requireNotNull(pendingOffer).expiresAtEpochSeconds - clock.nowEpochSeconds())
                        .coerceIn(1, 45) * 1000))
                VoiceCallPhase.CONNECTING -> coordinator.issueTimeout(elapsed(), 45_000)
                else -> null
            }
        }
        if (result.effects.isEmpty()) return
        for (ticket in proposals.replace(result)) {
            val effect = proposals.claim(ticket, snapshot(), approved, owner)
            if (effect == null) {
                if (ticket.kind == VoiceCallEffectKind.STOP_MEDIA) stopMedia(ticket.key)
                else if (snapshot().active == ticket.key) failLocal()
                continue
            }
            effect(effect)
        }
    }

    private fun effect(effect: VoiceCallEffect) {
        val key = effect.key
        when (effect.kind) {
            VoiceCallEffectKind.SEND_OFFER -> newMedia(key).offer(key)
            VoiceCallEffectKind.SEND_ACCEPT -> {
                val offer = requireNotNull(pendingOffer)
                check(keyOf(offer) == key && offer.expiresAtEpochSeconds > clock.nowEpochSeconds())
                newMedia(key).answer(key, offer.payload)
                pendingOffer = null
            }
            VoiceCallEffectKind.START_MEDIA -> {
                if (snapshot().direction == VoiceCallDirection.OUTGOING) {
                    val answer = requireNotNull(claimed)
                    check(answer.kind == VoiceSignalKind.ANSWER && keyOf(answer) == key)
                    val current = requireNotNull(media)
                    current.remoteAnswer(key, answer.payload)
                    // The driver can report failure and retire itself synchronously.
                    if (media === current && mediaKey == key && snapshot().active == key) {
                        check(permitted(key))
                        current.authorizeAudio(key)
                    }
                }
            }
            VoiceCallEffectKind.SEND_REJECT -> sendControl(key, VoiceSignalKind.REJECT)
            VoiceCallEffectKind.SEND_BUSY -> sendControl(key, VoiceSignalKind.BUSY)
            VoiceCallEffectKind.SEND_HANGUP -> sendControl(key, VoiceSignalKind.HANGUP)
            VoiceCallEffectKind.STOP_MEDIA -> stopMedia(key)
        }
    }

    private fun sendControl(key: VoiceCallKey, kind: VoiceSignalKind) {
        if (available()) send(key, kind, ByteArray(0))
    }

    private fun newMedia(key: VoiceCallKey): ForegroundVoiceMedia {
        check(media == null && permitted(key))
        return mediaFactory(::permitted, ::localDescription, ::mediaStatus).also {
            media = it
            mediaKey = key
        }
    }

    private fun localDescription(key: VoiceCallKey, kind: VoiceSignalKind, body: ByteArray) = execute {
        if (mediaKey != key || snapshot().active != key) return@execute
        check(permitted(key))
        check((kind == VoiceSignalKind.OFFER && snapshot().phase == VoiceCallPhase.OUTGOING_RINGING) ||
            (kind == VoiceSignalKind.ANSWER && snapshot().phase == VoiceCallPhase.CONNECTING &&
                snapshot().direction == VoiceCallDirection.INCOMING))
        VoiceAudioSdp.decode(body, kind)
        val current = requireNotNull(media)
        send(key, kind, body)
        if (kind == VoiceSignalKind.ANSWER && media === current &&
            mediaKey == key && snapshot().active == key) {
            check(permitted(key))
            current.authorizeAudio(key)
        }
    }

    private fun mediaStatus(key: VoiceCallKey, status: VoiceMediaStatus) = execute {
        if (mediaKey != key || snapshot().active != key) return@execute
        when (status) {
            VoiceMediaStatus.CONNECTED -> {
                check(permitted(key))
                change { coordinator.callback(VoiceCallEventKind.MEDIA_CONNECTED, key) }
            }
            VoiceMediaStatus.FAILED -> failLocal()
        }
    }

    private fun permitted(key: VoiceCallKey): Boolean =
        !closed && available() && microphoneAllowed() && snapshot().active == key &&
            runCatching { approved.requireApproved(owner.copyOf(), decode(key.peerIdentityId)) }.isSuccess

    private fun stopMedia(key: VoiceCallKey) {
        if (mediaKey != key) return
        val previous = media
        media = null
        mediaKey = null
        val stopped = runCatching { previous?.stop(key) == true }.getOrDefault(false)
        val released = runCatching { previous?.close() }.isSuccess
        if (!stopped || !released) teardownFailed()
    }

    private fun failLocal() {
        failure = true
        snapshot().active?.let { key ->
            runCatching { coordinator.userAction(VoiceCallEventKind.LOCAL_HANGUP, key) }
            stopMedia(key)
        }
        mediaKey?.let(::stopMedia)
        pendingOffer = null
        timeout = null
        proposals.cancel()
        coordinator.cancelTimeout()
    }

    private inline fun execute(action: () -> Unit) {
        if (closed) return
        try {
            action()
        } catch (_: Exception) {
            failLocal()
        } catch (_: LinkageError) {
            failLocal()
        }
    }

    override fun close() {
        if (closed) return
        closed = true
        failLocal()
    }

    private fun keyOf(signal: VoiceSignalPlaintext): VoiceCallKey =
        VoiceCallKey(encode(signal.callId), encode(signal.senderIdentityId))
    private fun encode(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private fun decode(text: String) = Base64.getUrlDecoder().decode(text)
}

package com.sl.kenato.call

import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class ForegroundVoiceCallExecutionTest {
    private val owner = ByteArray(32) { 1 }
    private val peer = ByteArray(32) { 2 }
    private val peerId = Base64.getUrlEncoder().withoutPadding().encodeToString(peer)
    private val fp = List(32) { "AB" }.joinToString(":")
    private val offer = listOf(
        "v=0", "o=- 1 1 IN IP4 127.0.0.1", "s=-", "t=0 0",
        "m=audio 9 UDP/TLS/RTP/SAVPF 111", "c=IN IP4 0.0.0.0",
        "a=rtcp-mux", "a=sendrecv", "a=ice-ufrag:abcd",
        "a=ice-pwd:abcdefghijklmnopqrstuv", "a=fingerprint:sha-256 $fp",
        "a=setup:actpass", "a=rtpmap:111 opus/48000/2",
        "a=candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host"
    ).joinToString("\r\n", postfix = "\r\n").toByteArray()
    private val answer = offer.toString(Charsets.UTF_8)
        .replace("a=setup:actpass", "a=setup:active").toByteArray()
    private var ready = true
    private var microphone = true
    private var approved = true
    private var now = 100L
    private var elapsed = 1000L
    private var next: VoiceSignalPlaintext? = null
    private var teardownFailed = false
    private val sent = mutableListOf<VoiceSignalKind>()
    private var created = 0
    private var driver: FakeMedia? = null

    private class FakeMedia(
        val local: (VoiceCallKey, VoiceSignalKind, ByteArray) -> Unit,
        val status: (VoiceCallKey, VoiceMediaStatus) -> Unit,
    ) : ForegroundVoiceMedia {
        var offers = 0
        var answers = 0
        var remoteAnswers = 0
        var failRemoteAnswer = false
        var authorizations = 0
        var stops = 0
        var closes = 0
        override fun offer(key: VoiceCallKey) { offers++ }
        override fun answer(key: VoiceCallKey, authenticatedOffer: ByteArray) { answers++ }
        override fun remoteAnswer(key: VoiceCallKey, authenticatedAnswer: ByteArray) {
            remoteAnswers++
            if (failRemoteAnswer) status(key, VoiceMediaStatus.FAILED)
        }
        override fun authorizeAudio(key: VoiceCallKey) { authorizations++ }
        override fun stop(key: VoiceCallKey): Boolean { stops++; return true }
        override fun close() { closes++ }
    }

    private fun engine() = ForegroundVoiceCallExecution(
        owner, VoiceCallVerifiedPeerAdmission { _, p -> check(approved && p.contentEquals(peer)) },
        VoiceCallClaimedControlSource { _, _, _, _ -> next.also { next = null } },
        VoiceCallCoordinatorClock { now }, { elapsed }, { ready }, { microphone },
        { _, kind, _ -> sent += kind },
        { _, local, status ->
            FakeMedia(local, status).also { driver = it; created++ }
        },
        { teardownFailed = true },
    )

    private fun signal(key: VoiceCallKey, kind: VoiceSignalKind, payload: ByteArray) =
        VoiceSignalPlaintext(
            senderIdentityId = peer.copyOf(), recipientIdentityId = owner.copyOf(),
            messageId = ByteArray(16) { 3 }, callId = Base64.getUrlDecoder().decode(key.callId),
            sentAtEpochSeconds = now, expiresAtEpochSeconds = now + 90,
            kind = kind, payload = payload,
        )

    @Test fun outgoingCallStagesOfferAndUsesClaimedAnswer() {
        val e = engine()
        e.dial(peer)
        val key = requireNotNull(e.snapshot().active)
        val m = requireNotNull(driver)
        assertEquals(1, m.offers)
        assertTrue(sent.isEmpty())
        m.local(key, VoiceSignalKind.OFFER, offer)
        assertEquals(listOf(VoiceSignalKind.OFFER), sent)
        assertEquals(0, m.authorizations)
        next = signal(key, VoiceSignalKind.ANSWER, answer)
        e.receive(peer, ByteArray(16) { 3 })
        assertEquals(1, m.remoteAnswers)
        assertEquals(1, m.authorizations)
        m.status(key, VoiceMediaStatus.CONNECTED)
        assertEquals(VoiceCallPhase.ACTIVE, e.snapshot().phase)
        e.action(key, VoiceCallEventKind.LOCAL_HANGUP)
        assertEquals(VoiceCallPhase.IDLE, e.snapshot().phase)
        assertEquals(1, m.stops)
        assertEquals(1, m.closes)
        assertFalse(teardownFailed)
        m.local(key, VoiceSignalKind.OFFER, offer)
        assertEquals(listOf(VoiceSignalKind.OFFER, VoiceSignalKind.HANGUP), sent)
    }

    @Test fun synchronousRemoteAnswerFailureRetiresMediaWithoutAuthorizingOrAbortingOwner() {
        val e = engine()
        e.dial(peer)
        val key = requireNotNull(e.snapshot().active)
        val m = requireNotNull(driver)
        m.local(key, VoiceSignalKind.OFFER, offer)
        m.failRemoteAnswer = true
        next = signal(key, VoiceSignalKind.ANSWER, answer)
        e.receive(peer, ByteArray(16) { 3 })
        assertEquals(VoiceCallPhase.IDLE, e.snapshot().phase)
        assertTrue(e.failure)
        assertEquals(1, m.remoteAnswers)
        assertEquals(0, m.authorizations)
        assertEquals(1, m.stops)
        assertEquals(1, m.closes)
        assertFalse(teardownFailed)
        e.dial(peer)
        val retry = requireNotNull(e.snapshot().active)
        assertNotEquals(key, retry)
        assertFalse(e.failure)
        m.status(key, VoiceMediaStatus.FAILED)
        assertEquals(retry, e.snapshot().active)
        assertEquals(0, requireNotNull(driver).authorizations)
    }

    @Test fun incomingOfferDoesNotCreateMediaUntilExplicitAccept() {
        val e = engine()
        val key = VoiceCallKey(Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16) { 4 }), peerId)
        next = signal(key, VoiceSignalKind.OFFER, offer)
        e.receive(peer, ByteArray(16) { 3 })
        assertEquals(VoiceCallPhase.INCOMING_RINGING, e.snapshot().phase)
        assertEquals(0, created)
        e.action(key, VoiceCallEventKind.LOCAL_ACCEPT)
        val m = requireNotNull(driver)
        assertEquals(1, m.answers)
        assertEquals(0, m.authorizations)
        m.local(key, VoiceSignalKind.ANSWER, answer)
        assertEquals(listOf(VoiceSignalKind.ANSWER), sent)
        assertEquals(1, m.authorizations)
        approved = false
        e.tick()
        assertEquals(VoiceCallPhase.IDLE, e.snapshot().phase)
        assertEquals(1, m.stops)
    }

    @Test fun permissionDenialAndForegroundLossNeverStartOrRetainMedia() {
        val e = engine()
        microphone = false
        e.dial(peer)
        assertEquals(0, created)
        microphone = true
        e.dial(peer)
        val m = requireNotNull(driver)
        ready = false
        e.tick()
        assertEquals(VoiceCallPhase.IDLE, e.snapshot().phase)
        assertEquals(1, m.stops)
        assertTrue(sent.isEmpty())
    }

    @Test fun staleTimeoutStopsOutgoingMediaWithoutWaitingForConnection() {
        val e = engine()
        e.dial(peer)
        val m = requireNotNull(driver)
        elapsed += 61_000L
        e.tick()
        assertEquals(VoiceCallPhase.IDLE, e.snapshot().phase)
        assertEquals(1, m.stops)
        assertEquals(listOf(VoiceSignalKind.HANGUP), sent)
    }
}

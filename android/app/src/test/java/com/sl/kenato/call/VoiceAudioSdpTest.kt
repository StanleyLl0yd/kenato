package com.sl.kenato.call

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class VoiceAudioSdpTest {
    private val fingerprint = List(32) { "AB" }.joinToString(":")
    private val offer = listOf(
        "v=0", "o=- 1 1 IN IP4 127.0.0.1", "s=-", "t=0 0",
        "m=audio 9 UDP/TLS/RTP/SAVPF 111", "c=IN IP4 0.0.0.0",
        "a=rtcp-mux", "a=sendrecv", "a=ice-ufrag:abcd",
        "a=ice-pwd:abcdefghijklmnopqrstuv", "a=fingerprint:sha-256 " + fingerprint,
        "a=setup:actpass", "a=rtpmap:111 opus/48000/2",
        "a=candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host"
    ).joinToString("\r\n", postfix = "\r\n")

    @Test fun completeOfferAndAnswer() {
        assertEquals(offer, VoiceAudioSdp.decode(offer.toByteArray(), VoiceSignalKind.OFFER))
        val answer = offer.replace("a=setup:actpass", "a=setup:active")
        assertEquals(answer, VoiceAudioSdp.validate(answer, VoiceSignalKind.ANSWER))
    }

    @Test fun noDowngradeOrAdditionalMedia() {
        listOf(
            offer.replace("UDP/TLS/RTP/SAVPF", "RTP/AVP"),
            offer.replace("m=audio", "m=video"),
            offer + "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
            offer + "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:bad\r\n",
            offer.replace("opus/48000/2", "PCMU/8000"),
            offer.replace("a=setup:actpass", "a=setup:active"),
            offer.replace(fingerprint, "AA"),
            offer + "a=fingerprint:sha-256 " + fingerprint + "\r\n",
            offer.replace("a=sendrecv", "a=recvonly")
        ).forEach { assertThrows(IllegalArgumentException::class.java) {
            VoiceAudioSdp.validate(it, VoiceSignalKind.OFFER)
        } }
    }

    @Test fun rejectAdditionalOrAmbiguousAudioPayloads() {
        val mapping = "a=rtpmap:111 opus/48000/2"
        val mixed = offer.replace("SAVPF 111", "SAVPF 111 0")
        listOf(
            mixed,
            mixed.replace(mapping, mapping + "\r\na=rtpmap:0 PCMU/8000"),
            offer.replace(mapping, mapping + "\r\na=rtpmap:111 PCMU/8000"),
            offer.replace(mapping, mapping + "\r\n" + mapping),
            offer.replace(mapping, mapping + "\r\na=rtpmap:112 opus/48000/2"),
            offer.replace("SAVPF 111", "SAVPF 011"),
            offer.replace("SAVPF 111", "SAVPF 011").replace(mapping, "a=rtpmap:011 opus/48000/2"),
            offer.replace(mapping + "\r\n", "").replace("m=audio", mapping + "\r\nm=audio")
        ).forEach { invalid ->
            assertThrows(IllegalArgumentException::class.java) {
                VoiceAudioSdp.validate(invalid, VoiceSignalKind.OFFER)
            }
            assertThrows(IllegalArgumentException::class.java) {
                VoiceAudioSdp.validate(invalid.replace("a=setup:actpass", "a=setup:active"), VoiceSignalKind.ANSWER)
            }
        }
        val twoOpus = offer.replace("SAVPF 111", "SAVPF 111 112")
            .replace(mapping, mapping + "\r\na=rtpmap:112 opus/48000/2")
        assertEquals(twoOpus, VoiceAudioSdp.validate(twoOpus, VoiceSignalKind.OFFER))
    }

    @Test fun hostOnlyAndCompleteGathering() {
        val incomplete = offer.lines().filterNot { it.startsWith("a=candidate:") }.joinToString("\r\n")
        assertEquals(incomplete, VoiceAudioSdp.validate(incomplete, VoiceSignalKind.OFFER, complete = false))
        listOf(incomplete, offer.replace("typ host", "typ relay"), offer.replace("typ host", "typ srflx"),
            offer + List(64) { "a=candidate:2 1 udp 1 192.0.2.2 50001 typ host\r\n" }.joinToString("")
        ).forEach { assertThrows(IllegalArgumentException::class.java) {
            VoiceAudioSdp.validate(it, VoiceSignalKind.OFFER)
        } }
    }

    @Test fun boundedCanonicalInput() {
        assertThrows(IllegalArgumentException::class.java) {
            VoiceAudioSdp.decode(ByteArray(16 * 1024 + 1), VoiceSignalKind.OFFER)
        }
        assertThrows(IllegalArgumentException::class.java) {
            VoiceAudioSdp.decode(byteArrayOf(0xc0.toByte(), 0xaf.toByte()), VoiceSignalKind.OFFER)
        }
        assertThrows(IllegalArgumentException::class.java) {
            VoiceAudioSdp.validate(offer + "\u0000", VoiceSignalKind.OFFER)
        }
    }
}

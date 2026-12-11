package com.sl.kenato.call

/** The foreground M5 peer exchanges complete host-only SDP through authenticated M3 records. */
internal object VoiceAudioSdp {
    private const val MAX_BYTES = 16 * 1024
    private val fingerprint = Regex("a=fingerprint:sha-256 (?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}")
    private val opus = Regex("a=rtpmap:([0-9]{1,3}) opus/48000/2", RegexOption.IGNORE_CASE)

    fun decode(payload: ByteArray, kind: VoiceSignalKind): String {
        require(payload.size in 1..MAX_BYTES) { "Invalid voice SDP size" }
        val text = payload.toString(Charsets.UTF_8)
        require(text.toByteArray(Charsets.UTF_8).contentEquals(payload)) { "Invalid voice SDP encoding" }
        return validate(text, kind)
    }

    fun validate(text: String, kind: VoiceSignalKind, complete: Boolean = true): String {
        require(kind == VoiceSignalKind.OFFER || kind == VoiceSignalKind.ANSWER)
        require(text.length in 1..MAX_BYTES && text.all { it in ' '..'~' || it == '\r' || it == '\n' }) {
            "Invalid voice SDP characters or size"
        }
        val normalized = text.replace("\r\n", "\n")
        require('\r' !in normalized) { "Invalid voice SDP line endings" }
        val lines = normalized.trimEnd('\n').split('\n')
        require(lines.size in 1..512 && lines.all { it.length in 2..1024 && it[1] == '=' }) {
            "Invalid voice SDP lines"
        }
        require(lines.first() == "v=0")
        val media = lines.filter { it.startsWith("m=") }
        require(media.size == 1) { "Only one audio media section is allowed" }
        val fields = media.single().split(' ')
        require(fields.size >= 4 && fields[0] == "m=audio" &&
            fields[1].toIntOrNull() in 1..65535 && fields[2] == "UDP/TLS/RTP/SAVPF") {
            "Voice requires audio DTLS-SRTP"
        }
        val formats = fields.drop(3)
        require(formats.size <= 32 && formats.distinct().size == formats.size &&
            formats.all { it.toIntOrNull() in 0..127 })
        require(formats.all { it == it.toInt().toString() }) { "Noncanonical RTP payload type" }
        val mappings = lines.filter { it.startsWith("a=rtpmap:", true) }
        val opusFormats = mappings.map { line ->
            requireNotNull(opus.matchEntire(line)) { "Only Opus RTP mappings are supported" }.groupValues[1]
        }
        require(opusFormats.size == formats.size && opusFormats.toSet() == formats.toSet() &&
            lines.takeWhile { it != media.single() }.none { it.startsWith("a=rtpmap:", true) }) {
            "Every audio payload requires exactly one media-level Opus mapping"
        }
        val fingerprints = lines.filter { it.startsWith("a=fingerprint:", ignoreCase = true) }
        require(fingerprints.size == 1 && fingerprint.matches(fingerprints.single())) {
            "A single SHA-256 DTLS fingerprint is required"
        }
        val setup = lines.filter { it.startsWith("a=setup:", ignoreCase = true) }
        require(setup.size == 1 && when (kind) {
            VoiceSignalKind.OFFER -> setup.single() == "a=setup:actpass"
            VoiceSignalKind.ANSWER -> setup.single() in setOf("a=setup:active", "a=setup:passive")
            else -> false
        }) { "Invalid DTLS setup role" }
        require(lines.contains("a=rtcp-mux") &&
            lines.none { it.startsWith("a=crypto:", true) || it.startsWith("a=sctp", true) ||
                it.startsWith("a=dcmap", true) || it in setOf("a=inactive", "a=sendonly", "a=recvonly") }) {
            "Unsupported voice media attributes"
        }
        for ((attribute, minimum) in listOf("a=ice-ufrag:" to 4, "a=ice-pwd:" to 22)) {
            val values = lines.filter { it.startsWith(attribute, true) }
            require(values.size == 1 && values.single().removePrefix(attribute).length in minimum..256 &&
                values.single().removePrefix(attribute).all { it.isLetterOrDigit() || it == '+' || it == '/' }) {
                "Invalid ICE credentials"
            }
        }
        val candidates = lines.filter { it.startsWith("a=candidate:", true) }
        require(candidates.size <= 64 && (!complete || candidates.isNotEmpty())) {
            "No usable direct ICE candidates or candidate limit exceeded"
        }
        candidates.forEach { line ->
            val tokens = line.split(' ')
            require(tokens.size >= 8 && tokens[1] == "1" &&
                tokens[2].lowercase() in setOf("udp", "tcp") &&
                tokens[5].toIntOrNull() in 1..65535 && tokens[6] == "typ" && tokens[7] == "host") {
                "Only direct host ICE candidates are supported"
            }
        }
        require(lines.none { it.startsWith("a=remote-candidates:", true) })
        return text
    }
}

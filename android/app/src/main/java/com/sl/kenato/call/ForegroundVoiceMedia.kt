package com.sl.kenato.call

internal enum class VoiceMediaStatus { CONNECTED, FAILED }

/** Owned by the serialized, foreground call runtime, never by Compose. */
internal interface ForegroundVoiceMedia : AutoCloseable {
    fun offer(key: VoiceCallKey)
    fun answer(key: VoiceCallKey, authenticatedOffer: ByteArray)
    fun remoteAnswer(key: VoiceCallKey, authenticatedAnswer: ByteArray)

    /** Called only after the owner has committed the matching answer/signaling effect. */
    fun authorizeAudio(key: VoiceCallKey)

    /** Always available for local teardown even after consent or permission is lost. */
    fun stop(key: VoiceCallKey): Boolean
}

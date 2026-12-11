package com.sl.kenato.call

import android.os.Handler

/** Implemented only by the candidate Application, never the M4 package. */
internal interface ForegroundVoiceMediaProvider {
    fun createVoiceMedia(
        owner: Handler,
        ownerLock: Any,
        authorized: (VoiceCallKey) -> Boolean,
        localDescription: (VoiceCallKey, VoiceSignalKind, ByteArray) -> Unit,
        mediaStatus: (VoiceCallKey, VoiceMediaStatus) -> Unit,
    ): ForegroundVoiceMedia
}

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

internal fun rejectUnexpectedVoiceResource(dispose: () -> Unit, reject: (Boolean) -> Unit) {
    val clean = try {
        dispose()
        true
    } catch (_: Exception) {
        false
    } catch (_: LinkageError) {
        false
    }
    reject(clean)
}

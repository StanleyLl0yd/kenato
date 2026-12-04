package com.sl.kenato.call

import android.app.Application
import android.os.Handler

internal class M160VoiceApplication : Application(), ForegroundVoiceMediaProvider {
    override fun createVoiceMedia(
        owner: Handler,
        ownerLock: Any,
        authorized: (VoiceCallKey) -> Boolean,
        localDescription: (VoiceCallKey, VoiceSignalKind, ByteArray) -> Unit,
        mediaStatus: (VoiceCallKey, VoiceMediaStatus) -> Unit,
    ): ForegroundVoiceMedia = M160VoiceMedia(
        this, owner, ownerLock, authorized, localDescription, mediaStatus,
    )
}

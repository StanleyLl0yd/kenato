package com.sl.kenato.call

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import org.webrtc.DataChannel
import org.webrtc.IceCandidate
import org.webrtc.Logging
import org.webrtc.LoggingConfig
import org.webrtc.MediaConstraints
import org.webrtc.MediaStreamTrack
import org.webrtc.PeerConnection
import org.webrtc.PeerConnectionFactory
import org.webrtc.RtpTransceiver
import org.webrtc.SdpObserver
import org.webrtc.SessionDescription
import org.webrtc.AudioSource
import org.webrtc.AudioTrack
import org.webrtc.audio.JavaAudioDeviceModule
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * M160 foreground media driver. The caller must own the authenticated durable signaling
 * boundary. Pass the same lock used by trust mutations and WSS callbacks; never wait
 * for this looper while holding that lock. Close before quitting the looper. No network signaling
 * is sent here; callbacks deliver complete SDP to the owner's existing M3 staging path.
 */
internal class M160VoiceMedia(
    context: Context,
    private val owner: Handler,
    private val ownerLock: Any,
    private val authorized: (VoiceCallKey) -> Boolean,
    private val localDescription: (VoiceCallKey, VoiceSignalKind, ByteArray) -> Unit,
    private val mediaStatus: (VoiceCallKey, VoiceMediaStatus) -> Unit,
) : ForegroundVoiceMedia {
    private val app = context.applicationContext
    private var active: Call? = null
    private var closed = false
    private val callbackCleanupFailed = AtomicBoolean()

    init {
        require(owner.looper != Looper.getMainLooper()) { "Media requires a dedicated owner" }
    }

    private class Call(val key: VoiceCallKey, val outgoing: Boolean) {
        val accepting = AtomicBoolean(true)
        val pending = AtomicInteger()
        val overflow = AtomicBoolean()
        var adm: JavaAudioDeviceModule? = null
        var factory: PeerConnectionFactory? = null
        var pc: PeerConnection? = null
        var source: AudioSource? = null
        var track: AudioTrack? = null
        var localSet = false
        var localPublished = false
        var remotePending = false
        var remoteSet = false
        var audioAuthorized = false
        var connected = false
        var audioEnabled = false
        var focus: AudioFocusRequest? = null
        var oldMode: Int? = null
    }

    override fun offer(key: VoiceCallKey) = start(key, null)

    override fun answer(key: VoiceCallKey, authenticatedOffer: ByteArray) =
        start(key, VoiceAudioSdp.decode(authenticatedOffer, VoiceSignalKind.OFFER))

    private fun start(key: VoiceCallKey, offer: String?) {
        checkOwner()
        synchronized(ownerLock) {
            check(!closed && active == null) { "Media owner unavailable or busy" }
            checkAllowed(key)
            val call = Call(key, offer == null)
            active = call
            perform(call) {
                initialize(app)
                val attributes = AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build()
                val adm = JavaAudioDeviceModule.builder(app)
                    .setAudioAttributes(attributes)
                    .setEnableVolumeLogger(false)
                    .createAudioDeviceModule()
                call.adm = adm
                adm.setMicrophoneMute(true)
                adm.setSpeakerMute(true)
                val options = PeerConnectionFactory.Options().also { it.disableEncryption = false }
                val factory = PeerConnectionFactory.builder().setOptions(options)
                    .setAudioDeviceModule(adm).createPeerConnectionFactory()
                call.factory = factory
                val config = PeerConnection.RTCConfiguration(emptyList()).apply {
                    sdpSemantics = PeerConnection.SdpSemantics.UNIFIED_PLAN
                    bundlePolicy = PeerConnection.BundlePolicy.MAXBUNDLE
                    rtcpMuxPolicy = PeerConnection.RtcpMuxPolicy.REQUIRE
                    continualGatheringPolicy = PeerConnection.ContinualGatheringPolicy.GATHER_ONCE
                    iceCandidatePoolSize = 0
                }
                val pc = requireNotNull(factory.createPeerConnection(config, observer(call)))
                call.pc = pc
                pc.setAudioRecording(false)
                pc.setAudioPlayout(false)
                val source = factory.createAudioSource(MediaConstraints())
                call.source = source
                val track = factory.createAudioTrack("kenato-audio", source)
                call.track = track
                check(track.setEnabled(false))
                val transceiver = requireNotNull(pc.addTransceiver(track,
                    RtpTransceiver.RtpTransceiverInit(RtpTransceiver.RtpTransceiverDirection.SEND_RECV)))
                val opus = factory.getRtpSenderCapabilities(MediaStreamTrack.MediaType.MEDIA_TYPE_AUDIO)
                    .codecs.filter { it.name.equals("opus", ignoreCase = true) }
                check(opus.isNotEmpty() && transceiver.setCodecPreferences(opus).isSuccess)
                check(owner.postAtTime(Runnable {
                    perform(call) { if (!call.localPublished) fail(call) }
                }, call, SystemClock.uptimeMillis() + 25_000L))
                if (offer == null) createLocal(call) else setRemote(call, SessionDescription.Type.OFFER, offer)
            }
        }
    }

    override fun remoteAnswer(key: VoiceCallKey, authenticatedAnswer: ByteArray) {
        checkOwner()
        val call = active?.takeIf { it.key == key } ?: return
        perform(call) {
            check(call.outgoing && call.localPublished && !call.remotePending && !call.remoteSet)
            setRemote(call, SessionDescription.Type.ANSWER,
                VoiceAudioSdp.decode(authenticatedAnswer, VoiceSignalKind.ANSWER))
        }
    }

    override fun authorizeAudio(key: VoiceCallKey) {
        checkOwner()
        val call = active?.takeIf { it.key == key } ?: return
        perform(call) {
            call.audioAuthorized = true
            maybeEnableAudio(call)
        }
    }

    private fun setRemote(call: Call, type: SessionDescription.Type, text: String) {
        check(!call.remotePending && !call.remoteSet)
        call.remotePending = true
        requireNotNull(call.pc).setRemoteDescription(sdpObserver(call, set = {
            call.remotePending = false
            call.remoteSet = true
            if (type == SessionDescription.Type.OFFER) createLocal(call)
            else maybeEnableAudio(call)
        }), SessionDescription(type, text))
    }

    private fun createLocal(call: Call) {
        val pc = requireNotNull(call.pc)
        val type = if (call.outgoing) SessionDescription.Type.OFFER else SessionDescription.Type.ANSWER
        val callback = sdpObserver(call, created = { description ->
            check(description.type == type)
            VoiceAudioSdp.validate(description.description, localKind(call), complete = false)
            pc.setLocalDescription(sdpObserver(call, set = {
                call.localSet = true
                publishIfGathered(call)
            }), description)
        })
        if (call.outgoing) pc.createOffer(callback, MediaConstraints())
        else pc.createAnswer(callback, MediaConstraints())
    }

    private fun localKind(call: Call) = if (call.outgoing) VoiceSignalKind.OFFER else VoiceSignalKind.ANSWER

    private fun publishIfGathered(call: Call) {
        val pc = requireNotNull(call.pc)
        if (!call.localSet || call.localPublished ||
            pc.iceGatheringState() != PeerConnection.IceGatheringState.COMPLETE) return
        val description = requireNotNull(pc.localDescription)
        val kind = localKind(call)
        check(description.type == if (call.outgoing) SessionDescription.Type.OFFER else SessionDescription.Type.ANSWER)
        val sdp = VoiceAudioSdp.validate(description.description, kind)
        call.localPublished = true
        localDescription(call.key, kind, sdp.toByteArray(Charsets.UTF_8))
        if (active === call) maybeEnableAudio(call)
    }

    private fun maybeEnableAudio(call: Call) {
        if (active !== call || call.audioEnabled || !call.audioAuthorized || !call.connected ||
            !call.localPublished || !call.remoteSet) return
        checkAllowed(call.key)
        val manager = requireNotNull(app.getSystemService(AudioManager::class.java))
        val attributes = AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
            .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build()
        val focus = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT)
            .setAudioAttributes(attributes)
            .setOnAudioFocusChangeListener({ change ->
                if (change != AudioManager.AUDIOFOCUS_GAIN) enqueue(call) { fail(call) }
            }, owner).build()
        check(manager.requestAudioFocus(focus) == AudioManager.AUDIOFOCUS_REQUEST_GRANTED)
        call.focus = focus
        call.oldMode = manager.mode
        manager.mode = AudioManager.MODE_IN_COMMUNICATION
        checkAllowed(call.key)
        check(requireNotNull(call.track).setEnabled(true))
        requireNotNull(call.adm).setSpeakerMute(false)
        requireNotNull(call.pc).setAudioPlayout(true)
        requireNotNull(call.adm).setMicrophoneMute(false)
        requireNotNull(call.pc).setAudioRecording(true)
        call.audioEnabled = true
        mediaStatus(call.key, VoiceMediaStatus.CONNECTED)
    }

    private fun observer(call: Call) = object : PeerConnection.Observer {
        override fun onSignalingChange(state: PeerConnection.SignalingState) = Unit
        override fun onIceConnectionChange(state: PeerConnection.IceConnectionState) = Unit
        override fun onIceConnectionReceivingChange(receiving: Boolean) = Unit
        override fun onIceGatheringChange(state: PeerConnection.IceGatheringState) {
            if (state == PeerConnection.IceGatheringState.COMPLETE) enqueue(call) { publishIfGathered(call) }
        }
        override fun onIceCandidate(candidate: IceCandidate) = Unit
        override fun onIceCandidatesRemoved(candidates: Array<out IceCandidate>) = Unit
        override fun onRenegotiationNeeded() = Unit
        override fun onDataChannel(channel: DataChannel) {
            // JNI transfers a separate reference while retaining the callback's native reference.
            rejectUnexpectedVoiceResource(channel::dispose) { clean ->
                if (!clean) callbackCleanupFailed.set(true)
                enqueue(call) { fail(call) }
            }
        }
        override fun onConnectionChange(state: PeerConnection.PeerConnectionState) {
            when (state) {
                PeerConnection.PeerConnectionState.CONNECTED -> enqueue(call) {
                    call.connected = true
                    maybeEnableAudio(call)
                }
                PeerConnection.PeerConnectionState.FAILED,
                PeerConnection.PeerConnectionState.DISCONNECTED,
                PeerConnection.PeerConnectionState.CLOSED -> enqueue(call) { fail(call) }
                else -> Unit
            }
        }
    }

    private fun sdpObserver(
        call: Call,
        created: ((SessionDescription) -> Unit)? = null,
        set: (() -> Unit)? = null,
    ) = object : SdpObserver {
        private val consumed = AtomicBoolean()
        private fun once(action: () -> Unit) {
            if (consumed.compareAndSet(false, true)) enqueue(call, action)
        }
        override fun onCreateSuccess(description: SessionDescription) = once {
            requireNotNull(created).invoke(description)
        }
        override fun onSetSuccess() = once { requireNotNull(set).invoke() }
        override fun onCreateFailure(error: String) = once { fail(call) }
        override fun onSetFailure(error: String) = once { fail(call) }
    }

    private fun enqueue(call: Call, action: () -> Unit) {
        if (!call.accepting.get()) return
        if (call.pending.incrementAndGet() > 64) {
            call.pending.decrementAndGet()
            if (call.overflow.compareAndSet(false, true)) {
                owner.postAtTime(Runnable { perform(call) { fail(call) } }, call, SystemClock.uptimeMillis())
            }
            return
        }
        val accepted = owner.postAtTime(Runnable {
            call.pending.decrementAndGet()
            if (active === call && call.accepting.get()) perform(call, action)
        }, call, SystemClock.uptimeMillis())
        if (!accepted) {
            call.pending.decrementAndGet()
            call.accepting.set(false)
        }
    }

    private fun perform(call: Call, action: () -> Unit) = synchronized(ownerLock) {
        if (active !== call) return@synchronized
        try {
            checkAllowed(call.key)
            action()
        } catch (_: Exception) {
            fail(call)
        } catch (_: LinkageError) {
            closed = true
            fail(call)
        }
    }

    private fun checkAllowed(key: VoiceCallKey) {
        check(!closed && !callbackCleanupFailed.get() && authorized(key) &&
            app.checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
            "Foreground voice authorization unavailable"
        }
    }

    private fun checkOwner() = check(Looper.myLooper() == owner.looper) { "Wrong media owner" }

    private fun fail(call: Call) {
        if (active !== call) return
        release(call)
        try {
            mediaStatus(call.key, VoiceMediaStatus.FAILED)
        } catch (_: Exception) {
            closed = true
        }
    }

    override fun stop(key: VoiceCallKey): Boolean {
        checkOwner()
        return synchronized(ownerLock) {
            val call = active?.takeIf { it.key == key } ?: return@synchronized !closed && !callbackCleanupFailed.get()
            release(call)
        }
    }

    private fun release(call: Call): Boolean {
        active = null
        call.accepting.set(false)
        owner.removeCallbacksAndMessages(call)
        var clean = true
        fun attempt(action: () -> Unit) {
            try { action() } catch (_: Exception) { clean = false } catch (_: LinkageError) { clean = false }
        }
        attempt { call.adm?.setMicrophoneMute(true) }
        attempt { call.pc?.setAudioRecording(false) }
        attempt { call.track?.setEnabled(false) }
        attempt { call.adm?.setSpeakerMute(true) }
        attempt { call.pc?.setAudioPlayout(false) }
        attempt { call.pc?.close() }
        attempt { call.pc?.dispose() }
        attempt { call.track?.dispose() }
        attempt { call.source?.dispose() }
        attempt { call.factory?.dispose() }
        attempt { call.adm?.release() }
        attempt {
            call.oldMode?.let { mode ->
                val manager = requireNotNull(app.getSystemService(AudioManager::class.java))
                if (manager.mode == AudioManager.MODE_IN_COMMUNICATION) manager.mode = mode
            }
        }
        attempt { call.focus?.let { requireNotNull(app.getSystemService(AudioManager::class.java)).abandonAudioFocusRequest(it) } }
        if (callbackCleanupFailed.get()) clean = false
        if (!clean) closed = true
        return clean
    }

    override fun close() {
        checkOwner()
        synchronized(ownerLock) {
            active?.let(::release)
            closed = true
        }
    }

    private companion object {
        private var initialized = false
        @Synchronized
        fun initialize(context: Context) {
            if (initialized) return
            check(Logging.initialize(LoggingConfig.builder()
                .setDebugSeverity(Logging.Severity.LS_NONE)
                .setMinSeverity(Logging.Severity.LS_NONE).build()))
            PeerConnectionFactory.initialize(PeerConnectionFactory.InitializationOptions.builder(context)
                .setEnableInternalTracer(false).createInitializationOptions())
            initialized = true
        }
    }
}

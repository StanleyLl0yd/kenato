package com.sl.kenato.call

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import com.sl.kenato.M45ProcessTransportGate
import java.time.Instant
import java.util.Base64

/** One process media looper; a stopped owner releases its exact handle before a new one starts. */
private val foregroundVoiceHandler by lazy {
    Handler(HandlerThread("kenato-foreground-voice").apply { start() }.looper)
}

/** Called under the same process gate as M2 trust, M3 state, WSS callbacks and UI reads. */
internal class AndroidForegroundVoiceOwner(
    context: Context,
    private val gate: M45ProcessTransportGate,
    private val ownerToken: Any,
    private val provider: ForegroundVoiceMediaProvider,
    private val foreground: () -> Boolean,
    private val transportReady: () -> Boolean,
    private val identity: () -> ByteArray,
    private val guard: VoiceOutboundCapabilityGuard,
    private val matcher: RestorableVoiceSignalMatcher,
    private val continuity: VoiceDispatchContinuityLedger,
    private val stage: VoiceOutboundHandoffStager,
    private val hasPendingVoice: (ByteArray) -> Boolean,
    private val flush: () -> Unit,
) : AutoCloseable {
    private val app = context.applicationContext
    private val handler = foregroundVoiceHandler
    private var generation = 0L
    private var running = false
    private var closed = false
    private var pendingAction = false
    private var fatal = false
    private var engine: ForegroundVoiceCallExecution? = null
    private var liveMessage: ByteArray? = null
    private var terminal: DeferredTerminal? = null
    private data class DeferredTerminal(val key: VoiceCallKey, val kind: VoiceSignalKind, val deadline: Long)
    private var permission: () -> Boolean = { false }

    fun start() {
        if (closed || fatal || running) return
        permission = gate.captureCallbackPermission(ownerToken)
        running = true
        val epoch = ++generation
        schedule(epoch, 0)
    }

    fun stop() {
        running = false
        generation++
        pendingAction = false
        liveMessage = null
        terminal = null
        handler.removeCallbacksAndMessages(this)
        val previous = engine
        engine = null
        if (previous != null && !handler.postAtFrontOfQueue {
                synchronized(gate) { previous.close() }
            }) {
            fatal = true
            gate.poison()
            throw IllegalStateException("Media teardown could not be scheduled")
        }
    }

    override fun close() {
        closed = true
        stop()
    }

    fun snapshot(): VoiceCallSnapshot = engine?.snapshot() ?: VoiceCallSnapshot()
    fun failed(): Boolean = fatal || engine?.failure == true

    fun dial(peer: ByteArray) {
        check(live() && mic() && snapshot().phase == VoiceCallPhase.IDLE && terminal == null)
        enqueue { it.dial(peer.copyOf()) }
    }

    fun action(key: VoiceCallKey, kind: VoiceCallEventKind) {
        if (snapshot().active != key) return
        if (kind == VoiceCallEventKind.LOCAL_ACCEPT) check(live() && mic())
        enqueue { it.action(key, kind) }
    }

    private fun enqueue(action: (ForegroundVoiceCallExecution) -> Unit) {
        check(running && !closed && !fatal && !pendingAction)
        val epoch = generation
        pendingAction = true
        if (!handler.postAtTime(Runnable {
                synchronized(gate) {
                    if (epoch != generation || !running || closed) return@synchronized
                    pendingAction = false
                    try {
                        if (!live()) return@synchronized
                        val current = engine ?: create(identity()).also { engine = it }
                        action(current)
                    } catch (_: Exception) { abort() }
                }
            }, this, SystemClock.uptimeMillis())) {
            pendingAction = false
            abort()
        }
    }

    private fun schedule(epoch: Long, delay: Long) {
        if (!handler.postAtTime(Runnable {
                synchronized(gate) {
                    if (!running || closed || fatal || generation != epoch) return@synchronized
                    try {
                        if (live()) {
                            val owner = identity()
                            val current = engine ?: create(owner).also { engine = it }
                            current.tick()
                            terminal?.let { deferred ->
                                if (SystemClock.elapsedRealtime() >= deferred.deadline) {
                                    terminal = null
                                } else if (!hasPendingVoice(owner)) {
                                    terminal = null
                                    if (runCatching {
                                            guard.requireEligiblePeer(owner, Base64.getUrlDecoder().decode(deferred.key.peerIdentityId))
                                        }.isSuccess) {
                                        stageAndFlush(owner, deferred.key, deferred.kind, ByteArray(0))
                                    }
                                }
                            }
                            val now = Instant.now().epochSecond
                            matcher.restorableCandidates(owner, now).asSequence()
                                .filter { it.kind != VoiceSignalKind.ICE_CANDIDATE &&
                                    it.kind != VoiceSignalKind.END_OF_CANDIDATES }
                                .filter { signal ->
                                    runCatching { guard.requireEligiblePeer(owner, signal.senderIdentityId) }.isSuccess
                                }.take(8).forEach { signal ->
                                    current.receive(signal.senderIdentityId, signal.messageId)
                                }
                        } else {
                            liveMessage = null
                            terminal = null
                            engine?.close()
                            engine = null
                        }
                    } catch (_: Exception) { abort() }
                    if (running && !fatal && generation == epoch) schedule(epoch, 500)
                }
            }, this, SystemClock.uptimeMillis() + delay)) abort()
    }

    private fun create(owner: ByteArray): ForegroundVoiceCallExecution {
        val approved = PinnedVoiceCallVerifiedPeerAdmission(guard)
        val clock = VoiceCallCoordinatorClock { Instant.now().epochSecond }
        val claim = EpochGuardedVoiceCallClaimedControlSource(matcher, continuity, approved, clock)
        return ForegroundVoiceCallExecution(
            owner, approved, claim, clock, SystemClock::elapsedRealtime,
            available = { live() && identity().contentEquals(owner) },
            microphoneAllowed = ::mic,
            send = { key, kind, body ->
                check(live() && identity().contentEquals(owner))
                // No second in-flight voice ratchet advance. Terminal signals are
                // best-effort while a prior offer/answer is pending; local stop wins.
                if (kind !in setOf(VoiceSignalKind.OFFER, VoiceSignalKind.ANSWER) && hasPendingVoice(owner)) {
                    if (terminal == null || kind == VoiceSignalKind.HANGUP || kind == VoiceSignalKind.REJECT) {
                        terminal = DeferredTerminal(key, kind, SystemClock.elapsedRealtime() + 10_000L)
                    }
                    // If the previous offer never left this socket, retire it now.
                    // An already-enqueued message waits for its authenticated ACK.
                    flush()
                } else {
                    stageAndFlush(owner, key, kind, body)
                }
            },
            mediaFactory = { authorization, description, status ->
                provider.createVoiceMedia(handler, gate, authorization, description, status)
            },
            teardownFailed = { fatal = true; gate.poison() },
        )
    }

    /** Only the exact ciphertext staged during this live foreground owner may be retried. */
    fun mayDispatch(signal: VoiceSignalPlaintext): Boolean {
        if (!live() || liveMessage?.contentEquals(signal.messageId) != true ||
            !signal.senderIdentityId.contentEquals(identity())) return false
        if (!runCatching { guard.requireEligiblePeer(signal.senderIdentityId, signal.recipientIdentityId) }.isSuccess) {
            return false
        }
        if (signal.kind == VoiceSignalKind.OFFER || signal.kind == VoiceSignalKind.ANSWER) {
            val encoder = Base64.getUrlEncoder().withoutPadding()
            return engine?.snapshot()?.active == VoiceCallKey(
                encoder.encodeToString(signal.callId), encoder.encodeToString(signal.recipientIdentityId),
            ) && mic()
        }
        return true
    }

    private fun stageAndFlush(owner: ByteArray, key: VoiceCallKey, kind: VoiceSignalKind, body: ByteArray) {
        check(live() && identity().contentEquals(owner))
        val decoder = Base64.getUrlDecoder()
        val staged = stage.stage(owner, decoder.decode(key.peerIdentityId), decoder.decode(key.callId),
            kind, body, 90)
        liveMessage = staged.messageId.copyOf()
        flush()
        check(transportReady())
    }

    private fun live(): Boolean = running && !closed && !fatal && foreground() &&
        permission() && gate.mutationEpoch % 2L == 0L && transportReady()

    private fun mic(): Boolean = app.checkSelfPermission(Manifest.permission.RECORD_AUDIO) ==
        PackageManager.PERMISSION_GRANTED

    private fun abort() {
        fatal = true
        liveMessage = null
        terminal = null
        engine?.close()
        engine = null
    }
}

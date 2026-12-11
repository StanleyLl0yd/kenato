package com.sl.kenato.messaging

import com.sl.kenato.call.VoiceSemanticEventStateCodec
import com.sl.kenato.diagnostics.M45DiagnosticEvent
import com.sl.kenato.identity.LocalIdentityRepository
import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.URI
import java.net.UnknownHostException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException
import java.time.Instant
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import kotlin.math.min

internal class MessagingWssException(message: String, cause: Throwable? = null) : IllegalStateException(message, cause)

private class MessagingWssRetryException(message: String) : IllegalStateException(message)

internal enum class MessagingWssState {
    STOPPED,
    CONNECTING,
    AWAITING_CHALLENGE,
    AWAITING_AUTHENTICATED,
    AUTHENTICATED,
    RETRY_WAIT,
    FAILED,
}

internal interface MessagingIdentityAuthenticator {
    fun identityId(): ByteArray
    fun signProtocolPayload(payload: ByteArray): ByteArray
}

internal class LocalMessagingIdentityAuthenticator(
    private val repository: LocalIdentityRepository,
) : MessagingIdentityAuthenticator {
    override fun identityId(): ByteArray {
        val encoded = repository.current()?.identityId
            ?: throw MessagingWssException("Local identity is not initialized")
        if (encoded.isEmpty() || '=' in encoded || !BASE64_URL.matches(encoded)) {
            throw MessagingWssException("Local identity id encoding is invalid")
        }
        val decoded = try {
            BASE64_DECODER.decode(encoded)
        } catch (error: IllegalArgumentException) {
            throw MessagingWssException("Local identity id encoding is invalid", error)
        }
        if (
            decoded.size != MESSAGING_IDENTITY_BYTES ||
            BASE64_ENCODER.encodeToString(decoded) != encoded
        ) {
            throw MessagingWssException("Local identity id encoding is invalid")
        }
        return decoded
    }

    override fun signProtocolPayload(payload: ByteArray): ByteArray =
        repository.signIdentityProtocolPayload(payload)

    private companion object {
        val BASE64_ENCODER: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()
        val BASE64_DECODER: Base64.Decoder = Base64.getUrlDecoder()
        val BASE64_URL = Regex("^[A-Za-z0-9_-]+$")
    }
}

internal interface MessagingRecoveryDriver {
    fun recover(ownerIdentityId: ByteArray): MessagingRecoveryPlan

    /** Returns true when the unsent durable outbound key was terminalized as EXPIRED. */
    fun expireOutboundIfDue(
        ownerIdentityId: ByteArray,
        peerIdentityId: ByteArray,
        messageId: ByteArray,
        nowEpochSeconds: Long,
    ): Boolean

    fun recordSendAccepted(ownerIdentityId: ByteArray, accepted: MessagingSendAccepted)
}

internal class DurableMessagingRecoveryDriver(
    private val coordinator: MessagingRecoveryCoordinator,
) : MessagingRecoveryDriver {
    override fun recover(ownerIdentityId: ByteArray): MessagingRecoveryPlan = coordinator.recover(ownerIdentityId)

    override fun expireOutboundIfDue(
        ownerIdentityId: ByteArray,
        peerIdentityId: ByteArray,
        messageId: ByteArray,
        nowEpochSeconds: Long,
    ): Boolean = coordinator.expireOutboundIfDue(
        ownerIdentityId = ownerIdentityId,
        peerIdentityId = peerIdentityId,
        messageId = messageId,
        nowEpochSeconds = nowEpochSeconds,
    )

    override fun recordSendAccepted(ownerIdentityId: ByteArray, accepted: MessagingSendAccepted) =
        coordinator.recordSendAccepted(ownerIdentityId, accepted)
}

/**
 * Delivery processing is deliberately outside the socket layer. Implementations receive the exact
 * socket receive-time snapshot used to validate the outer envelope and must reuse it for any
 * decrypted inner-context validation. They may return an ACK only after the exact delivery is
 * already represented durably in authenticated local history.
 */
/** Internal-only metadata from authenticated M3, never a relay claim or wire field. */
internal data class MessagingInboundAckOutcome(
    val ack: MessagingDeliveryAck,
    val voiceExpiresAtEpochSeconds: Long? = null,
)

internal fun interface MessagingInboundDeliveryHandler {
    fun handle(envelope: MessagingEnvelope, receivedAtEpochSeconds: Long): MessagingDeliveryAck?

    /** The default M4 text path preserves its existing ACK semantics. */
    fun handleWithAckExpiry(
        envelope: MessagingEnvelope,
        receivedAtEpochSeconds: Long,
    ): MessagingInboundAckOutcome? = handle(envelope, receivedAtEpochSeconds)?.let {
        MessagingInboundAckOutcome(it)
    }
}

internal interface MessagingScheduledTask {
    fun cancel()
}

internal fun interface MessagingRetryScheduler {
    fun schedule(delayMillis: Long, task: () -> Unit): MessagingScheduledTask
}

internal class ExecutorMessagingRetryScheduler(
    private val executor: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { runnable ->
        Thread(runnable, "kenato-m4-wss-retry").apply { isDaemon = true }
    },
) : MessagingRetryScheduler, AutoCloseable {
    override fun schedule(delayMillis: Long, task: () -> Unit): MessagingScheduledTask {
        if (delayMillis < 0) throw MessagingWssException("M4 retry delay is invalid")
        val future = executor.schedule(task, delayMillis, TimeUnit.MILLISECONDS)
        return FutureMessagingScheduledTask(future)
    }

    override fun close() {
        executor.shutdownNow()
    }
}

private class FutureMessagingScheduledTask(
    private val future: ScheduledFuture<*>,
) : MessagingScheduledTask {
    override fun cancel() {
        future.cancel(false)
    }
}

internal fun interface MessagingWssClock {
    fun nowEpochSeconds(): Long
}

private object SystemMessagingWssClock : MessagingWssClock {
    override fun nowEpochSeconds(): Long = Instant.now().epochSecond
}

/**
 * Owns exactly one Android M4 WSS lifecycle. All network sends originate from durable recovery
 * state or a durable inbound delivery result. The coordinator performs no message encryption and
 * never fabricates retry ciphertext.
 */
internal class MessagingWssCoordinator(
    serviceOrigin: URI,
    private val sockets: MessagingSocketFactory,
    private val identity: MessagingIdentityAuthenticator,
    private val recovery: MessagingRecoveryDriver,
    private val inbound: MessagingInboundDeliveryHandler,
    private val scheduler: MessagingRetryScheduler,
    private val clock: MessagingWssClock = SystemMessagingWssClock,
    private val diagnostics: (M45DiagnosticEvent) -> Unit = {},
) : MessagingSocketListener {
    private fun note(code: M45DiagnosticEvent) {
        // Never let diagnostics change security, protocol or connection state.
        runCatching { diagnostics(code) }
    }

    private val endpoint = messagingEndpoint(serviceOrigin)

    private var state = MessagingWssState.STOPPED
    private var running = false
    // A failed external cancel leaves native socket shutdown unprovable for this coordinator.
    private var uncertainSocketShutdown = false
    private var activeSocket: MessagingSocket? = null
    private var scheduledReconnect: MessagingScheduledTask? = null
    private var authenticationTimeout: MessagingScheduledTask? = null
    private var sendAcceptanceTimeout: MessagingScheduledTask? = null
    private var ackRetryTask: MessagingScheduledTask? = null
    private var reconnectTicket: Any? = null
    private var sendAcceptanceTicket: Any? = null
    private var ackRetryTicket: Any? = null
    private var reconnectAttempts = 0
    private var durableRetryAttempts = 0
    private var ackRetryAttempts = 0
    private var authenticatedIdentityId: ByteArray? = null
    private val sentThisConnection = HashSet<MessageKey>()
    private val recoveredAcksSentThisConnection = HashSet<MessageKey>()
    private val pendingAckRetryMessageIds = HashSet<MessageIdKey>()

    @Synchronized
    fun currentState(): MessagingWssState = state

    @Synchronized
    fun flushDurableWork() {
        val socket = activeSocket ?: return
        if (!running || state != MessagingWssState.AUTHENTICATED) return
        try {
            pumpRecovery(socket)
        } catch (_: MessagingWssRetryException) {
            retryAfterSendFailure(socket)
        } catch (_: Exception) {
            failClosed(socket)
        }
    }

    @Synchronized
    fun start() {
        if (uncertainSocketShutdown) {
            throw MessagingWssException("M4 socket shutdown is uncertain")
        }
        if (running) return
        running = true
        note(M45DiagnosticEvent.TRANSPORT_STARTED)
        reconnectAttempts = 0
        durableRetryAttempts = 0
        ackRetryAttempts = 0
        connectNow()
    }

    @Synchronized
    fun stop() {
        // Detach before invoking cancel(): a socket may invoke onClosed/onFailure
        // synchronously from cancel(), including on this same monitor.
        running = false
        val socket = activeSocket
        activeSocket = null
        authenticatedIdentityId = null
        reconnectAttempts = 0
        durableRetryAttempts = 0
        ackRetryAttempts = 0
        sentThisConnection.clear()
        recoveredAcksSentThisConnection.clear()
        pendingAckRetryMessageIds.clear()
        state = MessagingWssState.STOPPED
        val failure = cancelTimersAndSocket(socket)
        if (uncertainSocketShutdown) {
            state = MessagingWssState.FAILED
            failure?.let { throw it }
            throw MessagingWssException("M4 socket shutdown remains uncertain")
        }
        note(M45DiagnosticEvent.TRANSPORT_STOPPED)
    }

    @Synchronized
    override fun onOpen(socket: MessagingSocket) {
        if (!running || socket !== activeSocket) {
            socket.cancel()
            return
        }
        state = MessagingWssState.AWAITING_CHALLENGE
        note(M45DiagnosticEvent.SOCKET_UPGRADED)
        authenticationTimeout?.cancel()
        authenticationTimeout = scheduler.schedule(AUTHENTICATION_TIMEOUT_MILLIS) {
            synchronized(this) {
                if (
                    running &&
                    socket === activeSocket &&
                    state != MessagingWssState.AUTHENTICATED
                ) {
                    retryConnection(socket)
                }
            }
        }
    }

    @Synchronized
    override fun onBinaryMessage(socket: MessagingSocket, value: ByteArray) {
        if (!running || socket !== activeSocket) return
        if (value.isEmpty() || value.size > MESSAGING_MAX_WIRE_FRAME_BYTES) {
            note(M45DiagnosticEvent.SERVER_FRAME_INVALID)
            failClosed(socket)
            return
        }
        val frame = try {
            MessagingWire.decodeServerFrame(value)
        } catch (_: Exception) {
            note(M45DiagnosticEvent.SERVER_FRAME_INVALID)
            failClosed(socket)
            return
        }
        try {
            when (state) {
                MessagingWssState.AWAITING_CHALLENGE -> handleChallenge(socket, frame)
                MessagingWssState.AWAITING_AUTHENTICATED -> handleAuthenticated(socket, frame)
                MessagingWssState.AUTHENTICATED -> handleAuthenticatedFrame(socket, frame)
                else -> throw MessagingWssException("Unexpected M4 frame for current socket state")
            }
        } catch (_: MessagingWssRetryException) {
            retryAfterSendFailure(socket)
        } catch (_: Exception) {
            note(M45DiagnosticEvent.SERVER_PROTOCOL_REJECTED)
            failClosed(socket)
        }
    }

    @Synchronized
    override fun onClosed(socket: MessagingSocket) {
        if (socket !== activeSocket) return
        note(M45DiagnosticEvent.SOCKET_CLOSED)
        if (hasDurableWorkInFlight()) retryDurableWork(socket) else retryConnection(socket)
    }

    @Synchronized
    override fun onFailure(socket: MessagingSocket, error: Throwable) {
        if (socket !== activeSocket) return
        note(when (error) {
            is MessagingHttpUpgradeFailure ->
                when (error.statusCode) {
                    in 400..499 -> M45DiagnosticEvent.TRANSPORT_HTTP_4XX
                    in 500..599 -> M45DiagnosticEvent.TRANSPORT_HTTP_5XX
                    else -> M45DiagnosticEvent.TRANSPORT_HTTP_OTHER
                }
            is SSLPeerUnverifiedException -> M45DiagnosticEvent.TRANSPORT_CERTIFICATE_ERROR
            is SSLException -> M45DiagnosticEvent.TRANSPORT_TLS_ERROR
            is UnknownHostException -> M45DiagnosticEvent.TRANSPORT_DNS_ERROR
            is SocketTimeoutException -> M45DiagnosticEvent.TRANSPORT_TIMEOUT
            is ConnectException -> M45DiagnosticEvent.TRANSPORT_CONNECT_ERROR
            is MessagingWssException -> M45DiagnosticEvent.SERVER_PROTOCOL_REJECTED
            is IOException -> M45DiagnosticEvent.TRANSPORT_IO_ERROR
            else -> M45DiagnosticEvent.TRANSPORT_OTHER_ERROR
        })
        if (error is MessagingWssException) {
            failClosed(socket)
        } else if (hasDurableWorkInFlight()) {
            retryDurableWork(socket)
        } else {
            retryConnection(socket)
        }
    }

    private fun handleChallenge(socket: MessagingSocket, frame: MessagingServerFrame) {
        val challenge = frame.authChallenge
        if (
            challenge == null ||
            frame.authenticated ||
            frame.delivery != null ||
            frame.sendAccepted != null ||
            frame.error != null
        ) {
            throw MessagingWssException("Expected M4 authentication challenge")
        }
        val now = nowEpochSeconds()
        try {
            MessagingProtocol.validateInboundAuthChallenge(challenge, now)
        } catch (error: Exception) {
            note(M45DiagnosticEvent.AUTH_CHALLENGE_REJECTED)
            throw error
        }
        if (challenge.expiresAtEpochSeconds - now > MESSAGING_MAX_AUTH_CHALLENGE_LIFETIME_SECONDS) {
            // Record only the fixed policy event; never log expiry, wall-clock offset or nonce.
            note(M45DiagnosticEvent.AUTH_CHALLENGE_CLOCK_SKEW_TOLERATED)
        }
        note(M45DiagnosticEvent.AUTH_CHALLENGE_RECEIVED)
        val identityId = try {
            identity.identityId().also(::requireIdentity)
        } catch (error: Exception) {
            note(M45DiagnosticEvent.LOCAL_IDENTITY_INVALID)
            throw error
        }
        val payload = MessagingProtocol.authPayload(
            identityId,
            challenge.challenge,
            challenge.expiresAtEpochSeconds,
        )
        val signature = try {
            identity.signProtocolPayload(payload)
        } catch (error: Exception) {
            note(M45DiagnosticEvent.IDENTITY_SIGNING_FAILED)
            throw error
        }
        val response = MessagingAuthResponse(
            identityId = identityId.copyOf(),
            challenge = challenge.challenge.copyOf(),
            expiresAtEpochSeconds = challenge.expiresAtEpochSeconds,
            signature = signature.copyOf(),
        )
        sendFrame(socket, MessagingClientFrame(authResponse = response))
        note(M45DiagnosticEvent.AUTH_RESPONSE_SENT)
        authenticatedIdentityId = identityId.copyOf()
        state = MessagingWssState.AWAITING_AUTHENTICATED
    }

    private fun handleAuthenticated(socket: MessagingSocket, frame: MessagingServerFrame) {
        if (
            !frame.authenticated ||
            frame.authChallenge != null ||
            frame.delivery != null ||
            frame.sendAccepted != null ||
            frame.error != null
        ) {
            note(M45DiagnosticEvent.AUTH_CONFIRMATION_REJECTED)
            throw MessagingWssException("Expected M4 authenticated confirmation")
        }
        authenticationTimeout?.cancel()
        authenticationTimeout = null
        cancelSendAcceptanceTimeout()
        cancelAckRetry()
        reconnectAttempts = 0
        ackRetryAttempts = 0
        sentThisConnection.clear()
        recoveredAcksSentThisConnection.clear()
        state = MessagingWssState.AUTHENTICATED
        note(M45DiagnosticEvent.AUTHENTICATED)
        try {
            pumpRecovery(socket)
        } catch (error: Exception) {
            note(M45DiagnosticEvent.RECOVERY_FAILED)
            throw error
        }
    }

    private fun handleAuthenticatedFrame(socket: MessagingSocket, frame: MessagingServerFrame) {
        when {
            frame.delivery != null -> handleDelivery(socket, frame.delivery)
            frame.sendAccepted != null -> {
                val owner = requireAuthenticatedIdentity()
                recovery.recordSendAccepted(owner, frame.sendAccepted)
                durableRetryAttempts = 0
                sentThisConnection.remove(MessageKey(frame.sendAccepted.recipientIdentityId, frame.sendAccepted.messageId))
                if (sentThisConnection.isEmpty()) cancelSendAcceptanceTimeout()
                pumpRecovery(socket)
            }
            frame.error != null -> handleServerError(socket, frame.error)
            else -> throw MessagingWssException("Unexpected M4 server frame after authentication")
        }
    }

    private fun handleDelivery(socket: MessagingSocket, envelope: MessagingEnvelope) {
        val owner = requireAuthenticatedIdentity()
        val receivedAt = nowEpochSeconds()
        MessagingProtocol.validateEnvelope(envelope, receivedAt)
        if (!envelope.recipientIdentityId.contentEquals(owner)) {
            throw MessagingWssException("M4 delivery recipient does not match authenticated identity")
        }
        val key = MessageKey(envelope.senderIdentityId, envelope.messageId)
        if (!admitAckCorrelation(socket, key)) return
        val outcome = inbound.handleWithAckExpiry(envelope, receivedAt) ?: return
        val ack = outcome.ack
        if (
            !ack.senderIdentityId.contentEquals(envelope.senderIdentityId) ||
            !ack.messageId.contentEquals(envelope.messageId)
        ) {
            throw MessagingWssException("M4 delivery handler returned a mismatched ACK")
        }
        if (!admitAckCorrelation(socket, key)) return
        val voiceExpiry = outcome.voiceExpiresAtEpochSeconds
        if (voiceExpiry != null) {
            if (voiceExpiry != envelope.expiresAtEpochSeconds) {
                throw MessagingWssException("Authenticated M5 ACK expiry does not match ciphertext")
            }
            // Serialize before the last trusted-clock sample; the native/Keystore
            // commit may have crossed the M5 deadline since receive-time validation.
            val encoded = MessagingWire.encodeClientFrame(MessagingClientFrame(ack = ack))
            val dispatchTime = nowEpochSeconds()
            if (dispatchTime < receivedAt) {
                throw MessagingWssException("M5 inbound ACK clock regressed before socket dispatch")
            }
            if (dispatchTime >= voiceExpiry) return
            recoveredAcksSentThisConnection.add(key)
            if (!socket.sendBinary(encoded)) {
                throw MessagingWssRetryException("Unable to enqueue M5 WebSocket ACK")
            }
            return
        }
        // Preserve M4 text ACK and duplicate delivery behavior without a voice TTL policy.
        recoveredAcksSentThisConnection.add(key)
        sendFrame(socket, MessagingClientFrame(ack = ack))
    }

    private fun handleServerError(socket: MessagingSocket, error: MessagingWireError) {
        if (error.code != MESSAGING_ERROR_RETRY_LATER) {
            note(M45DiagnosticEvent.SERVER_PROTOCOL_REJECTED)
        }
        when (error.code) {
            MESSAGING_ERROR_RETRY_LATER -> handleRetryLater(socket, error)
            MESSAGING_ERROR_MALFORMED,
            MESSAGING_ERROR_AUTHENTICATION_FAILED,
            MESSAGING_ERROR_SEND_REJECTED,
            -> failClosed(socket)
            else -> failClosed(socket)
        }
    }

    private fun handleRetryLater(socket: MessagingSocket, error: MessagingWireError) {
        val messageId = error.messageId
        if (messageId == null) {
            // Authenticated generic pressure is reconnectable, but it is not correlated with one
            // durable application key and therefore must not consume the outbound-message budget.
            retryConnection(socket)
            return
        }
        val matchesOutbound = sentThisConnection.any { it.matchesMessageId(messageId) }
        val matchesAck = recoveredAcksSentThisConnection.any { it.matchesMessageId(messageId) }
        if (matchesOutbound && matchesAck) {
            throw MessagingWssException("M4 RETRY_LATER message id is ambiguous across durable work")
        }
        if (matchesOutbound) {
            retryDurableWork(socket)
            return
        }
        if (matchesAck) {
            scheduleAckRetry(socket, messageId)
            return
        }
        throw MessagingWssException("M4 RETRY_LATER does not match in-flight durable work")
    }

    private fun pumpRecovery(socket: MessagingSocket) {
        if (socket !== activeSocket || state != MessagingWssState.AUTHENTICATED) return
        val owner = requireAuthenticatedIdentity()
        val plan = recovery.recover(owner)
        if (plan.inboundAcks.size > MAX_RECOVERABLE_ACKS) {
            throw MessagingWssException("M4/M5 recovered ACK count exceeds the transport bound")
        }
        val sendable = ArrayList<Triple<MessageKey, MessagingRecoveredSend, Long>>()
        var activeStagedSends = 0
        plan.outboundSends.forEach { recovered ->
            val key = MessageKey(recovered.peerIdentityId, recovered.messageId)
            if (sentThisConnection.contains(key)) {
                activeStagedSends++
            } else {
                val now = nowEpochSeconds()
                val expired = recovery.expireOutboundIfDue(
                    ownerIdentityId = owner,
                    peerIdentityId = recovered.peerIdentityId,
                    messageId = recovered.messageId,
                    nowEpochSeconds = now,
                )
                if (!expired) {
                    activeStagedSends++
                    sendable += Triple(key, recovered, now)
                }
            }
            if (activeStagedSends > MAX_QUEUED_STAGED_SENDS) {
                throw MessagingWssException("M4 staged send count exceeds the transport bound")
            }
        }
        sendable.forEach { (key, recovered, preflightTime) ->
            val envelope = decodeExactRecoveredEnvelope(recovered, owner, preflightTime)
            // Complete wire serialization before the final expiry check. A slow recovery
            // plan or earlier send must not enqueue an already-expired M4/M5 envelope.
            val encoded = MessagingWire.encodeClientFrame(MessagingClientFrame(send = envelope))
            val dispatchTime = nowEpochSeconds()
            if (dispatchTime < preflightTime) {
                throw MessagingWssException("M4/M5 outbound clock regressed before socket dispatch")
            }
            if (dispatchTime >= envelope.expiresAtEpochSeconds || recovered.requiresLiveVoiceAdmission) {
                // Recheck the current voice owner immediately before dispatch.
                // This key has not been enqueued on this socket.
                val terminal = recovery.expireOutboundIfDue(
                    ownerIdentityId = owner,
                    peerIdentityId = recovered.peerIdentityId,
                    messageId = recovered.messageId,
                    nowEpochSeconds = dispatchTime,
                )
                if (terminal) {
                    activeStagedSends--
                    return@forEach
                }
                if (dispatchTime >= envelope.expiresAtEpochSeconds) {
                    throw MessagingWssException("Expired M4/M5 send was not durably terminalized")
                }
            }
            if (recovered.requiresLiveVoiceAdmission) {
                // Durable admission can itself cross the authenticated expiry.
                val enqueueTime = nowEpochSeconds()
                if (enqueueTime < dispatchTime) {
                    throw MessagingWssException("M5 outbound clock regressed after live admission")
                }
                if (enqueueTime >= envelope.expiresAtEpochSeconds) {
                    if (!recovery.expireOutboundIfDue(owner, recovered.peerIdentityId,
                            recovered.messageId, enqueueTime)) {
                        throw MessagingWssException("Expired M5 send was not durably terminalized")
                    }
                    activeStagedSends--
                    return@forEach
                }
            }
            if (sentThisConnection.add(key)) {
                if (!socket.sendBinary(encoded)) {
                    throw MessagingWssRetryException("Unable to enqueue M4 WebSocket frame")
                }
                ensureSendAcceptanceTimeout(socket)
            }
        }
        plan.inboundAcks.forEach { recovered ->
            val key = MessageKey(recovered.peerIdentityId, recovered.messageId)
            if (!recoveredAcksSentThisConnection.contains(key)) {
                // Pre-serialize first; a long recovery or serialization must not
                // enqueue an expired M5 voice ACK after its verified TTL.
                val encoded = MessagingWire.encodeClientFrame(
                    MessagingClientFrame(
                        ack = MessagingDeliveryAck(
                            senderIdentityId = recovered.peerIdentityId.copyOf(),
                            messageId = recovered.messageId.copyOf(),
                        ),
                    ),
                )
                val expiry = recovered.expiresAtEpochSeconds
                val verifiedAt = recovered.validatedAtEpochSeconds
                if (expiry != null || verifiedAt != null) {
                    if (expiry == null || verifiedAt == null || expiry <= verifiedAt) {
                        throw MessagingWssException("Recovered M5 ACK has an invalid expiry proof")
                    }
                    val dispatchTime = nowEpochSeconds()
                    if (dispatchTime < verifiedAt) {
                        throw MessagingWssException("M5 recovered ACK clock regressed before socket dispatch")
                    }
                    if (dispatchTime >= expiry) return@forEach
                }
                if (!admitAckCorrelation(socket, key)) return
                if (recoveredAcksSentThisConnection.add(key) && !socket.sendBinary(encoded)) {
                    throw MessagingWssRetryException("Unable to enqueue M4 WebSocket frame")
                }
            }
        }
        if (activeStagedSends == 0) {
            durableRetryAttempts = 0
        }
    }

    /**
     * Keep correlation for every admitted ACK on this socket. A fresh authenticated
     * connection reconstructs current durable work instead of evicting old keys.
     * Live delivery calls this before handing an unknown key to the inbound owner.
     */
    private fun admitAckCorrelation(socket: MessagingSocket, key: MessageKey): Boolean {
        if (socket !== activeSocket || state != MessagingWssState.AUTHENTICATED) return false
        if (key in recoveredAcksSentThisConnection ||
            recoveredAcksSentThisConnection.size < MAX_ACK_CORRELATION_KEYS
        ) return true
        if (hasDurableWorkInFlight()) retryDurableWork(socket) else retryConnection(socket)
        return false
    }

    private fun decodeExactRecoveredEnvelope(
        recovered: MessagingRecoveredSend,
        ownerIdentityId: ByteArray,
        nowEpochSeconds: Long,
    ): MessagingEnvelope {
        val envelope = MessagingWire.decodeEnvelope(recovered.encodedEnvelope)
        val canonical = MessagingWire.encodeEnvelope(envelope)
        if (!canonical.contentEquals(recovered.encodedEnvelope)) {
            throw MessagingWssException("Recovered M4 envelope is not canonical")
        }
        if (
            !envelope.senderIdentityId.contentEquals(ownerIdentityId) ||
            !envelope.recipientIdentityId.contentEquals(recovered.peerIdentityId) ||
            !envelope.messageId.contentEquals(recovered.messageId)
        ) {
            throw MessagingWssException("Recovered M4 envelope provenance is invalid")
        }
        MessagingProtocol.validateEnvelope(envelope, nowEpochSeconds)
        return envelope
    }

    private fun sendFrame(socket: MessagingSocket, frame: MessagingClientFrame) {
        val encoded = MessagingWire.encodeClientFrame(frame)
        if (!socket.sendBinary(encoded)) {
            throw MessagingWssRetryException("Unable to enqueue M4 WebSocket frame")
        }
    }

    private fun retryAfterSendFailure(socket: MessagingSocket) {
        if (state == MessagingWssState.AUTHENTICATED && hasDurableWorkInFlight()) {
            retryDurableWork(socket)
        } else {
            retryConnection(socket)
        }
    }

    private fun ensureSendAcceptanceTimeout(socket: MessagingSocket) {
        if (sendAcceptanceTimeout != null || sentThisConnection.isEmpty()) return
        val ticket = Any()
        sendAcceptanceTicket = ticket
        sendAcceptanceTimeout = scheduler.schedule(SEND_ACCEPTANCE_TIMEOUT_MILLIS) {
            synchronized(this) {
                if (sendAcceptanceTicket !== ticket) return@synchronized
                sendAcceptanceTicket = null
                sendAcceptanceTimeout = null
                if (
                    running &&
                    socket === activeSocket &&
                    state == MessagingWssState.AUTHENTICATED &&
                    sentThisConnection.isNotEmpty()
                ) {
                    retryDurableWork(socket)
                }
            }
        }
    }

    private fun cancelSendAcceptanceTimeout() {
        val task = sendAcceptanceTimeout
        sendAcceptanceTicket = null
        sendAcceptanceTimeout = null
        task?.cancel()
    }

    private fun scheduleAckRetry(socket: MessagingSocket, messageId: ByteArray) {
        pendingAckRetryMessageIds.add(MessageIdKey(messageId))
        if (ackRetryTask != null) return
        if (ackRetryAttempts >= MAX_ACK_RETRY_ATTEMPTS) {
            pendingAckRetryMessageIds.clear()
            return
        }
        val delay = retryDelayMillis(ackRetryAttempts)
        ackRetryAttempts++
        val ticket = Any()
        ackRetryTicket = ticket
        ackRetryTask = scheduler.schedule(delay) {
            synchronized(this) {
                if (ackRetryTicket !== ticket) return@synchronized
                ackRetryTicket = null
                ackRetryTask = null
                if (!running || socket !== activeSocket || state != MessagingWssState.AUTHENTICATED) {
                    pendingAckRetryMessageIds.clear()
                    return@synchronized
                }
                val retryIds = pendingAckRetryMessageIds.toList()
                pendingAckRetryMessageIds.clear()
                recoveredAcksSentThisConnection.removeAll { key ->
                    retryIds.any { id -> key.matchesMessageId(id.bytes()) }
                }
                try {
                    pumpRecovery(socket)
                } catch (_: MessagingWssRetryException) {
                    retryAfterSendFailure(socket)
                } catch (_: Exception) {
                    failClosed(socket)
                }
            }
        }
    }

    private fun cancelAckRetry() {
        val task = ackRetryTask
        ackRetryTicket = null
        ackRetryTask = null
        pendingAckRetryMessageIds.clear()
        task?.cancel()
    }

    private fun hasDurableWorkInFlight(): Boolean =
        state == MessagingWssState.AUTHENTICATED && sentThisConnection.isNotEmpty()

    private fun connectNow() {
        if (!running || activeSocket != null) return
        state = MessagingWssState.CONNECTING
        note(M45DiagnosticEvent.CONNECT_ATTEMPT)
        val socket = try {
            sockets.create(endpoint, this)
        } catch (_: Exception) {
            null
        }
        if (socket == null) {
            scheduleReconnect()
            return
        }
        activeSocket = socket
        try {
            socket.connect()
        } catch (_: Exception) {
            retryConnection(socket)
        }
    }

    private fun retryConnection(socket: MessagingSocket) {
        if (socket !== activeSocket) return
        disconnectActiveSocket(socket)
        if (uncertainSocketShutdown) return
        if (running) scheduleReconnect() else state = MessagingWssState.STOPPED
    }

    private fun retryDurableWork(socket: MessagingSocket) {
        if (socket !== activeSocket) return
        disconnectActiveSocket(socket)
        if (uncertainSocketShutdown) return
        if (running) scheduleDurableReconnect() else state = MessagingWssState.STOPPED
    }

    private fun disconnectActiveSocket(socket: MessagingSocket) {
        // External cancellation can synchronously call back into this synchronized coordinator.
        // Make stale socket events inert before asking the socket or timers to shut down.
        // Also block any synchronous retry callback until cancellation completes.
        val wasRunning = running
        running = false
        activeSocket = null
        authenticatedIdentityId = null
        sentThisConnection.clear()
        recoveredAcksSentThisConnection.clear()
        pendingAckRetryMessageIds.clear()
        if (cancelTimersAndSocket(socket) != null) {
            state = MessagingWssState.FAILED
        } else {
            running = wasRunning
        }
    }

    private fun scheduleReconnect() {
        if (!running) return
        cancelReconnect()
        if (reconnectAttempts >= MAX_RECONNECT_ATTEMPTS) {
            note(M45DiagnosticEvent.RECONNECT_EXHAUSTED)
            running = false
            state = MessagingWssState.FAILED
            return
        }
        val delay = retryDelayMillis(reconnectAttempts)
        reconnectAttempts++
        scheduleReconnectAfter(delay)
    }

    private fun scheduleDurableReconnect() {
        if (!running) return
        cancelReconnect()
        if (durableRetryAttempts >= MAX_DURABLE_RETRY_ATTEMPTS) {
            note(M45DiagnosticEvent.RECONNECT_EXHAUSTED)
            running = false
            state = MessagingWssState.FAILED
            return
        }
        val delay = retryDelayMillis(durableRetryAttempts)
        durableRetryAttempts++
        scheduleReconnectAfter(delay)
    }

    private fun retryDelayMillis(attempt: Int): Long {
        val shift = min(attempt, 30)
        val exponential = INITIAL_RECONNECT_DELAY_MILLIS * (1L shl shift)
        return min(exponential, MAX_RECONNECT_DELAY_MILLIS)
    }

    private fun cancelReconnect() {
        val task = scheduledReconnect
        reconnectTicket = null
        scheduledReconnect = null
        task?.cancel()
    }

    private fun scheduleReconnectAfter(delayMillis: Long) {
        note(M45DiagnosticEvent.RECONNECT_SCHEDULED)
        state = MessagingWssState.RETRY_WAIT
        val ticket = Any()
        reconnectTicket = ticket
        scheduledReconnect = scheduler.schedule(delayMillis) {
            synchronized(this) {
                if (reconnectTicket !== ticket) return@synchronized
                reconnectTicket = null
                scheduledReconnect = null
                if (running && activeSocket == null) connectNow()
            }
        }
    }

    private fun failClosed(socket: MessagingSocket) {
        if (socket !== activeSocket) return
        note(M45DiagnosticEvent.TRANSPORT_FAILED_CLOSED)
        running = false
        state = MessagingWssState.FAILED
        activeSocket = null
        authenticatedIdentityId = null
        sentThisConnection.clear()
        recoveredAcksSentThisConnection.clear()
        pendingAckRetryMessageIds.clear()
        cancelTimersAndSocket(socket)
    }

    /**
     * Detach timer references before external cancel callbacks; always attempt every
     * cancellation. Any thrown teardown result is sticky and prevents future starts.
     */
    private fun cancelTimersAndSocket(socket: MessagingSocket?): Throwable? {
        val tasks = listOf(
            scheduledReconnect, authenticationTimeout, sendAcceptanceTimeout, ackRetryTask,
        )
        reconnectTicket = null
        sendAcceptanceTicket = null
        ackRetryTicket = null
        scheduledReconnect = null
        authenticationTimeout = null
        sendAcceptanceTimeout = null
        ackRetryTask = null
        var failure: Throwable? = null
        for (task in tasks) {
            try {
                task?.cancel()
            } catch (error: Throwable) {
                val prior = failure
                if (prior == null) failure = error else if (prior !== error) prior.addSuppressed(error)
            }
        }
        try {
            socket?.cancel()
        } catch (error: Throwable) {
            val prior = failure
            if (prior == null) failure = error else if (prior !== error) prior.addSuppressed(error)
        }
        if (failure != null) uncertainSocketShutdown = true
        return failure
    }

    private fun requireAuthenticatedIdentity(): ByteArray =
        authenticatedIdentityId?.copyOf()
            ?: throw MessagingWssException("M4 socket is not authenticated")

    private fun requireIdentity(value: ByteArray) {
        if (value.size != MESSAGING_IDENTITY_BYTES) {
            throw MessagingWssException("M4 local identity id size is invalid")
        }
    }

    private fun nowEpochSeconds(): Long = clock.nowEpochSeconds().also {
        if (it < 0) throw MessagingWssException("M4 clock returned an invalid timestamp")
    }

    private class MessageKey(peerIdentityId: ByteArray, messageId: ByteArray) {
        private val peer = peerIdentityId.copyOf()
        private val message = messageId.copyOf()

        fun matchesMessageId(value: ByteArray): Boolean = message.contentEquals(value)

        override fun equals(other: Any?): Boolean =
            other is MessageKey && peer.contentEquals(other.peer) && message.contentEquals(other.message)

        override fun hashCode(): Int = 31 * peer.contentHashCode() + message.contentHashCode()
    }

    private class MessageIdKey(messageId: ByteArray) {
        private val message = messageId.copyOf()

        fun bytes(): ByteArray = message.copyOf()

        override fun equals(other: Any?): Boolean =
            other is MessageIdKey && message.contentEquals(other.message)

        override fun hashCode(): Int = message.contentHashCode()
    }

    companion object {
        const val MAX_QUEUED_STAGED_SENDS = 32
        const val MAX_RECOVERABLE_ACKS =
            ConversationHistoryStateCodec.MAX_MESSAGES + VoiceSemanticEventStateCodec.MAX_RECORDS
        // Leave room for a full replacement of the largest valid recovery plan.
        const val MAX_ACK_CORRELATION_KEYS = 2 * MAX_RECOVERABLE_ACKS
        const val MAX_RECONNECT_ATTEMPTS = 8
        const val MAX_DURABLE_RETRY_ATTEMPTS = 8
        const val MAX_ACK_RETRY_ATTEMPTS = 8
        const val INITIAL_RECONNECT_DELAY_MILLIS = 1_000L
        const val MAX_RECONNECT_DELAY_MILLIS = 30_000L
        const val AUTHENTICATION_TIMEOUT_MILLIS = 15_000L
        const val SEND_ACCEPTANCE_TIMEOUT_MILLIS = 30_000L

        private const val MESSAGING_PATH = "/v1/messaging/ws"

        private fun messagingEndpoint(serviceOrigin: URI): String {
            if (
                serviceOrigin.scheme != "https" ||
                serviceOrigin.host.isNullOrBlank() ||
                serviceOrigin.rawUserInfo != null ||
                serviceOrigin.rawQuery != null ||
                serviceOrigin.rawFragment != null ||
                (serviceOrigin.rawPath.isNotEmpty() && serviceOrigin.rawPath != "/")
            ) {
                throw MessagingWssException("M4 messaging service origin must be an HTTPS origin")
            }
            return URI(
                "wss",
                null,
                serviceOrigin.host,
                serviceOrigin.port,
                MESSAGING_PATH,
                null,
                null,
            ).toString()
        }
    }
}
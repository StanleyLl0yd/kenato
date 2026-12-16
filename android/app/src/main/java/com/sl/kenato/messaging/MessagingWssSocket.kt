package com.sl.kenato.messaging

import java.io.IOException
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString

/** Only the numeric HTTP status is retained; response URLs, headers and bodies are discarded. */
internal class MessagingHttpUpgradeFailure(val statusCode: Int) : IOException("WebSocket upgrade rejected")

/** Preserve explicit protocol/security failures; classify only ordinary HTTP upgrade rejections. */
internal fun classifyMessagingSocketFailure(error: Throwable, responseStatus: Int?): Throwable =
    if (responseStatus == null || error is MessagingWssException) error
    else MessagingHttpUpgradeFailure(responseStatus)


internal interface MessagingSocket {
    fun connect()
    fun sendBinary(value: ByteArray): Boolean
    fun cancel()
}

internal interface MessagingSocketListener {
    fun onOpen(socket: MessagingSocket)
    fun onBinaryMessage(socket: MessagingSocket, value: ByteArray)
    fun onClosed(socket: MessagingSocket)
    fun onFailure(socket: MessagingSocket, error: Throwable)
}

internal fun interface MessagingSocketFactory {
    /** Creates a dormant socket. No callback may run before [MessagingSocket.connect] is invoked. */
    fun create(url: String, listener: MessagingSocketListener): MessagingSocket
}

/**
 * Thin OkHttp 5 WebSocket adapter with a factory-owned client. TLS and certificate/hostname
 * validation remain OkHttp/platform defaults. Redirects are disabled so the reviewed WSS origin
 * cannot be replaced by a server-directed follow-up, and no logging/custom TLS policy is installed.
 */
internal class OkHttpMessagingSocketFactory private constructor(
    private val client: OkHttpClient,
) : MessagingSocketFactory {
    constructor() : this(buildMessagingClient())

    override fun create(url: String, listener: MessagingSocketListener): MessagingSocket =
        OkHttpMessagingSocket(client, Request.Builder().url(url).build(), listener)

    internal companion object {
        fun buildMessagingClient(): OkHttpClient = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }
}

private class OkHttpMessagingSocket(
    private val client: OkHttpClient,
    private val request: Request,
    private val listener: MessagingSocketListener,
) : MessagingSocket {
    private var delegate: WebSocket? = null
    private var started = false
    private var cancelled = false

    @Synchronized
    override fun connect() {
        if (started || cancelled) return
        started = true
        delegate = client.newWebSocket(
            request,
            MessagingWebSocketCallbacks(this, listener),
        )
        if (cancelled) delegate?.cancel()
    }

    @Synchronized
    override fun sendBinary(value: ByteArray): Boolean {
        if (cancelled || value.isEmpty() || value.size > MESSAGING_MAX_WIRE_FRAME_BYTES) return false
        return delegate?.send(value.toByteString()) == true
    }

    @Synchronized
    override fun cancel() {
        cancelled = true
        delegate?.cancel()
    }
}

internal class MessagingWebSocketCallbacks(
    private val socket: MessagingSocket,
    private val listener: MessagingSocketListener,
) : WebSocketListener() {
    override fun onOpen(webSocket: WebSocket, response: Response) {
        listener.onOpen(socket)
    }

    override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
        if (bytes.size == 0 || bytes.size > MESSAGING_MAX_WIRE_FRAME_BYTES) {
            rejectFrame(MessagingWssException("M4 WebSocket binary frame size is invalid"))
            return
        }
        listener.onBinaryMessage(socket, bytes.toByteArray())
    }

    override fun onMessage(webSocket: WebSocket, text: String) {
        rejectFrame(MessagingWssException("M4 WebSocket text frames are forbidden"))
    }

    private fun rejectFrame(error: MessagingWssException) {
        try {
            listener.onFailure(socket, error)
        } finally {
            socket.cancel()
        }
    }

    override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
        // Retire the connection immediately; never wait for a second close callback.
        try {
            listener.onClosed(socket)
        } finally {
            socket.cancel()
        }
    }

    override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
        listener.onClosed(socket)
    }

    override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
        listener.onFailure(socket, classifyMessagingSocketFailure(t, response?.code))
    }
}

package com.sl.kenato.messaging

import okhttp3.Request
import okhttp3.WebSocket
import okio.ByteString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class MessagingWssSocketPolicyTest {
    @Test
    fun factoryOwnedClientDoesNotFollowRedirectsOrInstallInterceptors() {
        val client = OkHttpMessagingSocketFactory.buildMessagingClient()

        assertFalse(client.followRedirects)
        assertFalse(client.followSslRedirects)
        assertTrue(client.interceptors.isEmpty())
        assertTrue(client.networkInterceptors.isEmpty())
    }

    @Test
    fun remoteCloseImmediatelyNotifiesAndCancelsWithoutEchoingReason() {
        val fixture = CallbackFixture()
        fixture.callbacks.onClosing(fixture.webSocket, 1000, "private reason")
        assertEquals(listOf("closed", "cancel"), fixture.events)
    }

    @Test
    fun invalidBinaryAndTextRejectBeforeDispatch() {
        for (frame in listOf(ByteString.EMPTY, ByteString.of(*ByteArray(MESSAGING_MAX_WIRE_FRAME_BYTES + 1)))) {
            val fixture = CallbackFixture()
            fixture.callbacks.onMessage(fixture.webSocket, frame)
            assertEquals(listOf("failure", "cancel"), fixture.events)
            assertTrue(fixture.failure is MessagingWssException)
        }
        val fixture = CallbackFixture()
        fixture.callbacks.onMessage(fixture.webSocket, "private invalid text")
        assertEquals(listOf("failure", "cancel"), fixture.events)
        assertTrue(fixture.failure is MessagingWssException)
    }

    @Test
    fun validBinaryStillReachesOriginalSocketListener() {
        val fixture = CallbackFixture()
        fixture.callbacks.onMessage(fixture.webSocket, ByteString.of(1, 2, 3))
        assertEquals(listOf("binary:3"), fixture.events)
    }

    private class CallbackFixture {
        val events = mutableListOf<String>()
        var failure: Throwable? = null
        val socket = object : MessagingSocket {
            override fun connect() = Unit
            override fun sendBinary(value: ByteArray) = true
            override fun cancel() { events += "cancel" }
        }
        val webSocket = object : WebSocket {
            override fun request(): Request = Request.Builder().url("https://example.invalid").build()
            override fun queueSize() = 0L
            override fun send(text: String) = false
            override fun send(bytes: ByteString) = false
            override fun close(code: Int, reason: String?) = false
            override fun cancel() = Unit
        }
        val callbacks = MessagingWebSocketCallbacks(socket, object : MessagingSocketListener {
            override fun onOpen(socket: MessagingSocket) = Unit
            override fun onBinaryMessage(socket: MessagingSocket, value: ByteArray) {
                assertSame(this@CallbackFixture.socket, socket)
                events += "binary:${value.size}"
            }
            override fun onClosed(socket: MessagingSocket) {
                assertSame(this@CallbackFixture.socket, socket)
                events += "closed"
            }
            override fun onFailure(socket: MessagingSocket, error: Throwable) {
                assertSame(this@CallbackFixture.socket, socket)
                failure = error
                events += "failure"
            }
        })
    }
}

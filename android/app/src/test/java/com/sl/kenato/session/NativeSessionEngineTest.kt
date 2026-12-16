package com.sl.kenato.session

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.lang.reflect.Modifier
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class NativeSessionEngineTest {
    @Test
    fun nativeBridgeDeclaresInstanceMethodsWithExactSignatures() {
        val bytes = ByteArray::class.java
        val int = Int::class.javaPrimitiveType!!
        val expected = mapOf(
            "createAccount" to emptyList(),
            "inspectAccount" to listOf(bytes, bytes),
            "inspectSession" to listOf(bytes, bytes),
            "markAccountKeysPublished" to listOf(bytes, bytes),
            "generateAccountOneTimeKeys" to listOf(bytes, bytes, int),
            "createOutboundSession" to listOf(bytes, bytes, bytes, bytes, bytes),
            "createInboundSession" to listOf(bytes, bytes, bytes, int, bytes),
            "encryptSession" to listOf(bytes, bytes, bytes),
            "decryptSession" to listOf(bytes, bytes, int, bytes),
        )
        val methods = NativeSessionBridge::class.java.declaredMethods
            .filter { Modifier.isNative(it.modifiers) }
        assertEquals(expected.size, methods.size)
        assertEquals(expected, methods.associate { it.name to it.parameterTypes.toList() })
        methods.forEach {
            assertEquals(false, Modifier.isStatic(it.modifiers))
            assertEquals(bytes, it.returnType)
        }
    }

    @Test
    fun accountMutationResponseDecodesExactNativeShape() {
        val encoded = message {
            u32(1)
            sized("account-pickle".toByteArray())
            bytes(0x10, 32)
            bytes(0x21, 32)
            bytes(0x22, 32)
            u32(2)
            bytes(0x31, 32)
            bytes(0x32, 32)
            u32(7)
        }

        val decoded = NativeSessionCodec.decodeAccountMutation(encoded)

        assertArrayEquals(ByteArray(encoded.size), encoded)
        assertArrayEquals("account-pickle".toByteArray(), decoded.snapshot.ciphertext)
        assertArrayEquals(bytes(0x10, 32), decoded.snapshot.pickleKey)
        assertArrayEquals(bytes(0x21, 32), decoded.publicState.olmEd25519IdentityKey)
        assertArrayEquals(bytes(0x22, 32), decoded.publicState.olmCurve25519IdentityKey)
        assertEquals(2, decoded.publicState.unpublishedOneTimeKeys.size)
        assertArrayEquals(bytes(0x31, 32), decoded.publicState.unpublishedOneTimeKeys[0])
        assertArrayEquals(bytes(0x32, 32), decoded.publicState.unpublishedOneTimeKeys[1])
        assertEquals(7, decoded.publicState.storedOneTimeKeyCount)
    }

    @Test
    fun inspectedSessionIdRequiresExactVersionedBoundedResponse() {
        val valid = message { u32(1); sized("session-id".toByteArray()) }
        assertEquals("session-id", NativeSessionCodec.decodeSessionId(valid.copyOf()))
        for (invalid in listOf(
            valid + byteArrayOf(0),
            message { u32(2); sized("session-id".toByteArray()) },
            message { u32(1); sized(ByteArray(0)) },
            message { u32(1); sized(ByteArray(129)) },
        )) {
            assertThrows(NativeSessionException::class.java) {
                NativeSessionCodec.decodeSessionId(invalid)
            }
        }
    }

    @Test
    fun outboundResponseRequiresPreKeyMessageType() {
        val encoded = message {
            u32(1)
            sized("session-pickle".toByteArray())
            bytes(0x40, 32)
            sized("session-id".toByteArray())
            u32(1)
            sized("olm".toByteArray())
        }

        assertThrows(NativeSessionException::class.java) {
            NativeSessionCodec.decodeOutbound(encoded)
        }
    }

    @Test
    fun malformedVersionAndTrailingDataFailClosed() {
        val badVersion = message {
            u32(2)
            sized("state".toByteArray())
            bytes(0x20, 32)
        }
        assertThrows(NativeSessionException::class.java) {
            NativeSessionCodec.decodeSnapshot(badVersion, SessionStateCodec.MAX_ACCOUNT_SNAPSHOT_BYTES)
        }

        val trailing = message {
            u32(1)
            sized("state".toByteArray())
            bytes(0x20, 32)
            writeByte(0x7f)
        }
        assertThrows(NativeSessionException::class.java) {
            NativeSessionCodec.decodeSnapshot(trailing, SessionStateCodec.MAX_ACCOUNT_SNAPSHOT_BYTES)
        }
    }

    @Test
    fun publicAccountRejectsUnboundedOrAliasedOneTimeKeys() {
        val tooMany = message {
            u32(1)
            bytes(0x11, 32)
            bytes(0x12, 32)
            u32(51)
        }
        assertThrows(NativeSessionException::class.java) {
            NativeSessionCodec.decodePublicAccount(tooMany)
        }

        val aliased = message {
            u32(1)
            bytes(0x11, 32)
            bytes(0x12, 32)
            u32(1)
            bytes(0x11, 32)
            u32(1)
        }
        assertThrows(NativeSessionException::class.java) {
            NativeSessionCodec.decodePublicAccount(aliased)
        }
    }

    @Test
    fun distinctOneTimeKeysWithSameContentHashAreAccepted() {
        val first = ByteArray(32).also { it[1] = 31 }
        val second = ByteArray(32).also { it[0] = 1 }
        assertEquals(first.contentHashCode(), second.contentHashCode())

        val encoded = message {
            u32(1)
            bytes(0x11, 32)
            bytes(0x12, 32)
            u32(2)
            write(first)
            write(second)
            u32(2)
        }

        val decoded = NativeSessionCodec.decodePublicAccount(encoded)
        assertArrayEquals(first, decoded.unpublishedOneTimeKeys[0])
        assertArrayEquals(second, decoded.unpublishedOneTimeKeys[1])
    }

    @Test
    fun inboundResponseRequiresExactConsumedOneTimeKey() {
        val prefix = message {
            u32(1)
            sized("account-pickle".toByteArray())
            bytes(0x21, 32)
            sized("session-pickle".toByteArray())
            bytes(0x22, 32)
            sized("session-id".toByteArray())
            sized("control".toByteArray())
        }
        val key = bytes(0x31, 32)
        val encoded = prefix + key
        val decoded = NativeSessionCodec.decodeInbound(encoded)
        assertArrayEquals(key, decoded.consumedOneTimeKey)
        assertArrayEquals(ByteArray(encoded.size), encoded)

        for (invalid in listOf(prefix.copyOf(), prefix + ByteArray(31), prefix + ByteArray(32),
            prefix + key + byteArrayOf(0))) {
            assertThrows(NativeSessionException::class.java) {
                NativeSessionCodec.decodeInbound(invalid)
            }
            assertArrayEquals(ByteArray(invalid.size), invalid)
        }
    }

    @Test
    fun decryptResponseAllowsEmptyAuthenticatedPlaintext() {
        val encoded = message {
            u32(1)
            sized("session-pickle".toByteArray())
            bytes(0x55, 32)
            sized(ByteArray(0))
        }

        val decoded = NativeSessionCodec.decodeDecrypt(encoded)

        assertEquals(0, decoded.plaintext.size)
        assertArrayEquals("session-pickle".toByteArray(), decoded.snapshot.ciphertext)
    }

    @Test
    fun decryptResponseTransfersIndependentResultAndConsumesInput() {
        val plaintext = byteArrayOf(1, 2, 3)
        val encoded = message {
            u32(1)
            sized("session-pickle".toByteArray())
            bytes(0x55, 32)
            sized(plaintext)
        }

        val decoded = NativeSessionCodec.decodeDecrypt(encoded)

        assertArrayEquals(ByteArray(encoded.size), encoded)
        assertArrayEquals(bytes(0x55, 32), decoded.snapshot.pickleKey)
        assertArrayEquals(plaintext, decoded.plaintext)
    }

    @Test
    fun invalidResponsesAreConsumedOnEveryExit() {
        val valid = message {
            u32(1)
            sized("session-pickle".toByteArray())
            bytes(0x55, 32)
            sized(byteArrayOf(1, 2, 3))
        }
        val invalidResponses = listOf(
            valid + byteArrayOf(0x7f),
            valid.copyOf(12),
            valid.copyOf(valid.size - 1),
            ByteArray(1024 * 1024 + 1) { 0x55 },
        )
        for (encoded in invalidResponses) {
            assertThrows(NativeSessionException::class.java) {
                NativeSessionCodec.decodeDecrypt(encoded)
            }
            assertArrayEquals(ByteArray(encoded.size), encoded)
        }

        val invalidBound = valid.copyOf()
        assertThrows(NativeSessionException::class.java) {
            NativeSessionCodec.decodeSnapshot(invalidBound, 0)
        }
        assertArrayEquals(ByteArray(invalidBound.size), invalidBound)
    }

    private fun message(block: DataOutputStream.() -> Unit): ByteArray =
        ByteArrayOutputStream().use { bytes ->
            DataOutputStream(bytes).use { output -> output.block() }
            bytes.toByteArray()
        }

    private fun DataOutputStream.u32(value: Int) = writeInt(value)

    private fun DataOutputStream.sized(value: ByteArray) {
        writeInt(value.size)
        write(value)
    }

    private fun DataOutputStream.bytes(value: Int, size: Int) = write(ByteArray(size) { value.toByte() })

    private fun bytes(value: Int, size: Int): ByteArray = ByteArray(size) { value.toByte() }
}

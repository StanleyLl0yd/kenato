package com.sl.kenato

import com.sl.kenato.call.VoiceCapabilityQrException
import java.io.ByteArrayInputStream
import java.io.InputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class VoiceCapabilityQrPhotoReaderTest {
    @Test fun exactLimitReturnsIndependentSnapshot() {
        val content = byteArrayOf(1, 2, 3, 4)
        val snapshot = readQrImageSnapshot(ByteArrayInputStream(content), 4)
        content.fill(0)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), snapshot)
    }

    @Test fun oversizedStreamReadsAtMostOneByteBeyondLimit() {
        val input = ByteArrayInputStream(ByteArray(100))
        assertThrows(VoiceCapabilityQrException::class.java) {
            readQrImageSnapshot(input, 16)
        }
        assertEquals(83, input.available())
    }

    @Test fun emptyOrNonProgressingStreamRejected() {
        assertThrows(VoiceCapabilityQrException::class.java) {
            readQrImageSnapshot(ByteArrayInputStream(byteArrayOf()), 16)
        }
        val stalled = object : InputStream() {
            override fun read(): Int = 0
            override fun read(bytes: ByteArray, offset: Int, length: Int): Int = 0
        }
        assertThrows(VoiceCapabilityQrException::class.java) {
            readQrImageSnapshot(stalled, 16)
        }
    }

    @Test fun boundCannotBeRaisedAboveProductionLimit() {
        assertThrows(IllegalArgumentException::class.java) {
            readQrImageSnapshot(ByteArrayInputStream(byteArrayOf(1)), 16 * 1024 * 1024 + 1)
        }
    }
}

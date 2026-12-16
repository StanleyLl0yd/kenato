package com.sl.kenato.storage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyFirstRecoveryTest {
    private class Storage : KeyFirstRecoveryStorage {
        var marker = false
        var keys = true
        var files = true
        var failMark = false
        var failKey = false
        var retainKey = false
        var failFile = false
        var retainFile = false
        var failFinish = false
        val actions = mutableListOf<String>()

        override fun pending() = marker
        override fun markPending() {
            actions += "mark"
            if (!failMark) marker = true
        }
        override fun retireKeys() {
            actions += "keys"
            check(marker)
            if (failKey) throw IllegalStateException("synthetic key failure")
            if (!retainKey) keys = false
        }
        override fun keysRemain() = keys
        override fun removeState() {
            actions += "files"
            check(marker && !keys)
            if (failFile) throw IllegalStateException("synthetic file failure")
            if (!retainFile) files = false
        }
        override fun stateRemains() = files
        override fun clearPending() {
            actions += "finish"
            check(!keys && !files)
            if (!failFinish) marker = false
        }
    }

    @Test
    fun markerMustExistBeforeAnyDeletion() {
        val storage = Storage().apply { failMark = true }
        assertThrows(KeyFirstRecoveryException::class.java) {
            KeyFirstRecovery(storage) {}.executeConfirmed()
        }
        assertEquals(listOf("mark"), storage.actions)
        assertTrue(storage.keys && storage.files)
    }

    @Test
    fun keyFailureOrResidualKeyNeverDeletesFiles() {
        for (throwsFailure in listOf(true, false)) {
            val storage = Storage().apply {
                failKey = throwsFailure
                retainKey = !throwsFailure
            }
            assertThrows(IllegalStateException::class.java) {
                KeyFirstRecovery(storage) {}.executeConfirmed()
            }
            assertEquals(listOf("mark", "keys"), storage.actions)
            assertTrue(storage.marker && storage.files)
        }
    }

    @Test
    fun fileFailureKeepsMarkerAndRetryCompletesKeyFirst() {
        for (throwsFailure in listOf(true, false)) {
            val storage = Storage().apply {
                failFile = throwsFailure
                retainFile = !throwsFailure
            }
            assertThrows(IllegalStateException::class.java) {
                KeyFirstRecovery(storage) {}.executeConfirmed()
            }
            assertEquals(listOf("mark", "keys", "files"), storage.actions)
            assertTrue(storage.marker && storage.files)
            assertFalse(storage.keys)
            storage.failFile = false
            storage.retainFile = false
            KeyFirstRecovery(storage) {}.executeConfirmed()
            assertEquals(listOf("mark", "keys", "files", "keys", "files", "finish"), storage.actions)
            assertFalse(storage.marker || storage.keys || storage.files)
        }
    }

    @Test
    fun markerRetirementMustBeVerified() {
        val storage = Storage().apply { failFinish = true }
        assertThrows(KeyFirstRecoveryException::class.java) {
            KeyFirstRecovery(storage) {}.executeConfirmed()
        }
        assertTrue(storage.marker)
        assertFalse(storage.keys || storage.files)
        storage.failFinish = false
        KeyFirstRecovery(storage) {}.executeConfirmed()
        assertFalse(storage.marker)
    }

    @Test
    fun lostOwnerStopsBeforeFileDeletion() {
        val storage = Storage()
        assertThrows(IllegalStateException::class.java) {
            KeyFirstRecovery(storage) {
                check(storage.keys)
            }.executeConfirmed()
        }
        assertEquals(listOf("mark", "keys"), storage.actions)
        assertTrue(storage.marker && storage.files)
    }
}

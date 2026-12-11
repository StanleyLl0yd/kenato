package com.sl.kenato

import com.sl.kenato.storage.M5RecoveryInventory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class M5RecoveryAdmissionTest {
    @Test
    fun pendingMarkerDeniesNormalAdmissionAndRevocationUntilRestart() {
        var pending = true
        val gate = M45ProcessTransportGate(recoveryPending = { pending })
        val owner = Any()
        assertTrue(gate.recoveryBlocked())
        assertFalse(gate.isAvailable(owner))
        assertThrows(IllegalStateException::class.java) { gate.claim(owner) }
        assertThrows(IllegalStateException::class.java) { gate.localRevocation { throw AssertionError("must not run") } }
        assertThrows(IllegalStateException::class.java) { gate.recordRuntimeIssued() }
        gate.recoverConfirmed { pending = false }
        assertTrue(gate.restartRequiredAfterRecovery())
        assertFalse(gate.isAvailable(owner))
        assertFalse(M45ProcessTransportGate(recoveryPending = { pending }).recoveryBlocked())
    }

    @Test
    fun failedRecoveryStillFencesAndCanRetry() {
        val gate = M45ProcessTransportGate()
        assertThrows(IllegalStateException::class.java) {
            gate.recoverConfirmed { error("injected failure") }
        }
        assertTrue(gate.recoveryBlocked())
        assertFalse(gate.restartRequiredAfterRecovery())
        gate.recoverConfirmed {}
        assertTrue(gate.restartRequiredAfterRecovery())
    }

    @Test
    fun priorRuntimeOrActiveOwnerForbidsDestruction() {
        val issued = M45ProcessTransportGate()
        issued.recordRuntimeIssued()
        assertThrows(IllegalStateException::class.java) { issued.recoverConfirmed { throw AssertionError("must not run") } }
        val active = M45ProcessTransportGate()
        active.claim(Any())
        assertThrows(IllegalStateException::class.java) { active.recoverConfirmed { throw AssertionError("must not run") } }
    }

    @Test
    fun uncertainMarkerLookupNeverAdmits() {
        val gate = M45ProcessTransportGate(recoveryPending = { error("injected marker lookup failure") })
        assertTrue(gate.recoveryBlocked())
        assertFalse(gate.isAvailable(Any()))
    }

    @Test
    fun inventoryIsScopedAndIncludesMalformedEpochAliases() {
        val fixed = "com.sl.kenato.identity.signing.v1"
        val malformed = "com.sl.kenato.m5.dispatch.epoch-continuity.v1.invalid"
        assertEquals(listOf(fixed, malformed), M5RecoveryInventory.managedAliases(
            listOf("unrelated", fixed, M5RecoveryInventory.MARKER, malformed),
        ))
        assertThrows(IllegalStateException::class.java) {
            M5RecoveryInventory.managedAliases(listOf("com.sl.kenato.unknown"))
        }
        assertEquals(setOf(
            "kenato_session_v1.state", "kenato_session_epoch_v1.state",
            "kenato_m5_voice_capabilities_v1.enc", "kenato_m5_voice_events_v1.enc",
            "kenato_m5_dispatch_epoch_v1.bin", "kenato_voice_replay_v1.state",
            "kenato_conversation_history_v1.state",
        ), M5RecoveryInventory.atomicFiles.toSet())
        assertEquals(setOf(
            "kenato_identity_v1", "kenato_contact_v1",
            "kenato_m45_acceptance_v1", "kenato_m45_diagnostics_v1",
        ), M5RecoveryInventory.preferences.toSet())
    }
}

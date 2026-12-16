package com.sl.kenato.call

import org.junit.Assert.assertEquals
import org.junit.Test

class UnexpectedVoiceResourceTest {
    @Test fun disposalPrecedesEvenDiscardedRejection() {
        val events = mutableListOf<String>()
        rejectUnexpectedVoiceResource({ events += "dispose" }) { clean ->
            events += "discard:$clean"
        }
        assertEquals(listOf("dispose", "discard:true"), events)
    }

    @Test fun disposalFailuresStillReject() {
        for (error in listOf(IllegalStateException(), UnsatisfiedLinkError())) {
            val events = mutableListOf<String>()
            rejectUnexpectedVoiceResource({
                events += "dispose"
                throw error
            }) { clean -> events += "reject:$clean" }
            assertEquals(listOf("dispose", "reject:false"), events)
        }
    }
}

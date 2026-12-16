package com.sl.kenato.session

internal enum class SessionActivationState {
    EMPTY, LEGACY, RETIREMENT_PENDING, ACTIVE,
}

/**
 * Explicit one-way import under the same exclusive application storage lease.
 * Source and destination must be distinct physical files and key namespaces.
 * No network, ratchet mutation, consent import or automatic recovery.
 * Mixed state denies admission; legacy file freshness cannot be established.
 */
internal class LegacySessionActivation(
    private val legacy: SessionStateStore,
    private val target: EpochBoundSessionStateStore,
    private val oldKeys: SessionPickleKeyBackend,
    private val newKeys: SessionPickleKeyBackend,
    private val upgrade: LegacySessionUpgrade,
) {
    init {
        require(legacy !== target && oldKeys !== newKeys)
    }

    private var uncertain = false

    @Synchronized
    fun state(): SessionActivationState {
        requireCertain()
        val source = legacy.read()
        try {
            val destination = target.read()
            try {
                return classify(source, destination)
            } finally {
                destination?.zeroize()
            }
        } finally {
            source?.zeroize()
        }
    }

    @Synchronized
    fun activate(ownerIdentityId: ByteArray, contactState: ByteArray?) {
        requireCertain()
        val source = legacy.read()
            ?: throw SessionStateException("Legacy M3 state is missing")
        try {
            val destination = target.read()
            try {
                if (classify(source, destination) != SessionActivationState.LEGACY) {
                    throw SessionStateException("M3 activation requires untouched legacy state")
                }
            } finally {
                destination?.zeroize()
            }
            if (!SessionStateCodec.decode(source).ownerIdentityId.contentEquals(ownerIdentityId)) {
                throw SessionStateException("M3 activation owner mismatch")
            }
            // After provisioning, even a failed import must not fall back to legacy.
            uncertain = true
            newKeys.ensureWrappingKey()
            val prepared = upgrade.prepare(source, ownerIdentityId, contactState)
            try {
                if (!target.write(prepared)) throw SessionStateException("M3 activation did not commit")
                requireDestination(prepared)
                val unchanged = legacy.read()
                try {
                    if (unchanged == null || !unchanged.contentEquals(source) || !oldKeys.hasWrappingKey()) {
                        throw SessionStateException("Legacy M3 state changed during activation")
                    }
                } finally {
                    unchanged?.zeroize()
                }
                oldKeys.deleteWrappingKey()
                if (oldKeys.hasWrappingKey()) throw SessionStateException("Legacy M3 key retirement failed")
                if (!legacy.clear()) throw SessionStateException("Legacy M3 state retirement failed")
                val remaining = legacy.read()
                try {
                    if (remaining != null || !newKeys.hasWrappingKey()) {
                        throw SessionStateException("M3 activation retirement verification failed")
                    }
                } finally {
                    remaining?.zeroize()
                }
                requireDestination(prepared)
                uncertain = false
            } finally {
                prepared.zeroize()
            }
        } finally {
            source.zeroize()
        }
    }

    /** Explicit retry after restart, limited to a committed target and retired old key. */
    @Synchronized
    fun finishRetirement(ownerIdentityId: ByteArray, contactState: ByteArray?) {
        requireCertain()
        val source = legacy.read() ?: throw SessionStateException("Legacy M3 residue is missing")
        try {
            val destination = target.read() ?: throw SessionStateException("Committed M3 state is missing")
            try {
                if (classify(source, destination) != SessionActivationState.RETIREMENT_PENDING) {
                    throw SessionStateException("M3 retirement recovery is not eligible")
                }
                upgrade.verifyRetirement(source, destination, ownerIdentityId, contactState)
                requireDestination(destination)
                val unchanged = legacy.read()
                try {
                    if (unchanged == null || !unchanged.contentEquals(source) ||
                        oldKeys.hasWrappingKey() || !newKeys.hasWrappingKey()
                    ) {
                        throw SessionStateException("M3 retirement recovery state changed")
                    }
                } finally {
                    unchanged?.zeroize()
                }
                uncertain = true
                if (!legacy.clear()) throw SessionStateException("Legacy M3 state retirement failed")
                val remaining = legacy.read()
                try {
                    if (remaining != null || oldKeys.hasWrappingKey() || !newKeys.hasWrappingKey()) {
                        throw SessionStateException("M3 retirement recovery verification failed")
                    }
                } finally {
                    remaining?.zeroize()
                }
                requireDestination(destination)
                uncertain = false
            } finally {
                destination.zeroize()
            }
        } finally {
            source.zeroize()
        }
    }

    private fun classify(source: ByteArray?, destination: ByteArray?): SessionActivationState {
        val old = oldKeys.hasWrappingKey()
        val fresh = newKeys.hasWrappingKey()
        return when {
            source == null && destination == null && !old && !fresh -> SessionActivationState.EMPTY
            source != null && destination == null && old && !fresh -> {
                SessionStateCodec.decode(source)
                SessionActivationState.LEGACY
            }
            source != null && destination != null && !old && fresh -> SessionActivationState.RETIREMENT_PENDING
            source == null && destination != null && !old && fresh -> SessionActivationState.ACTIVE
            else -> throw SessionStateException("Ambiguous M3 activation; explicit recovery required")
        }
    }

    private fun requireDestination(expected: ByteArray) {
        val actual = target.read()
        try {
            if (actual == null || !actual.contentEquals(expected)) {
                throw SessionStateException("M3 activation destination verification failed")
            }
        } finally {
            actual?.zeroize()
        }
    }

    private fun requireCertain() {
        if (uncertain) throw SessionStateException("Uncertain M3 activation; explicit recovery required")
    }
}

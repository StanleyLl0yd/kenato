package com.sl.kenato

import com.sl.kenato.storage.M45CrossProcessLease

internal class M45StorageLeaseUnavailableException(cause: Exception) :
    IllegalStateException("Exclusive local storage ownership is unavailable", cause)

/**
 * One process-local transport owner per private storage directory.
 * The production gate also requires an advisory cross-process storage lease.
 * Neither mechanism is durable rollback protection.
 * Runtime operations and transport callbacks take this monitor before WSS.
 */
internal class M45ProcessTransportGate(
    private val recoveryPending: () -> Boolean = { false },
    private val storageLease: (() -> M45CrossProcessLease)? = null,
) {
    @Synchronized
    fun requireStorageLease() {
        try {
            storageLease?.invoke()?.requireActive()
        } catch (error: Exception) {
            throw M45StorageLeaseUnavailableException(error)
        }
    }

    private fun storageAvailable(): Boolean = try {
        requireStorageLease()
        true
    } catch (_: M45StorageLeaseUnavailableException) {
        false
    }

    @Volatile var mutationEpoch: Long = 0L
        private set
    private var activeOwner: Any? = null
    private var generation = 0L
    private var callbacksEnabled = false
    private var poisoned = false
    private var startupRecoveryPending: Boolean? = null
    private var recoveryFenced = false
    private var recoveryCompleted = false
    private var runtimeIssued = false

    /** Read the durable marker only under the process-lifetime storage lease.
     * Only the recovery owner can mutate it in this process, after fencing admission. */
    @Synchronized
    fun recoveryBlocked(): Boolean {
        requireStorageLease()
        if (recoveryFenced) return true
        return startupRecoveryPending ?: try {
            recoveryPending().also { startupRecoveryPending = it }
        } catch (_: Exception) {
            true // Uncertain marker lookup never permits admission.
        }
    }

    @Synchronized
    fun requireRecoveryIdle() {
        check(!recoveryBlocked()) { "Explicit storage recovery or process restart required" }
    }

    @Synchronized
    fun recordRuntimeIssued() {
        requireRecoveryIdle()
        runtimeIssued = true
    }

    @Synchronized
    fun restartRequiredAfterRecovery(): Boolean = recoveryCompleted

    /** Destructive recovery is restricted to a cold process that has never issued
     * a runtime or M3 repository. All regular candidate operations share this monitor. */
    @Synchronized
    fun recoverConfirmed(action: () -> Unit) {
        requireStorageLease()
        check(!runtimeIssued && activeOwner == null && !poisoned && mutationEpoch % 2L == 0L) {
            "Force-stop and reopen Kenato before storage recovery"
        }
        check(!recoveryCompleted) { "Restart Kenato after storage recovery" }
        recoveryFenced = true
        callbacksEnabled = false
        action()
        recoveryCompleted = true
        // Deliberately never un-fence this process, even on success.
    }

    @Synchronized
    fun isAvailable(owner: Any): Boolean =
        !poisoned && storageAvailable() && !recoveryBlocked() && (activeOwner == null || activeOwner === owner)

    @Synchronized
    fun requireAvailable(owner: Any) {
        requireStorageLease()
        requireRecoveryIdle()
        check(!poisoned) { "Process WSS safety state is uncertain" }
        check(activeOwner == null || activeOwner === owner) {
            "Another acceptance runtime owns the process WSS transport"
        }
    }

    @Synchronized
    fun claim(owner: Any) {
        requireAvailable(owner)
        if (activeOwner === owner && callbacksEnabled) return
        check(generation < Long.MAX_VALUE) { "Transport callback generation exhausted" }
        generation++
        activeOwner = owner
        callbacksEnabled = true
    }

    @Synchronized
    fun suspendCallbacks(owner: Any) {
        if (activeOwner === owner) callbacksEnabled = false
    }

    @Synchronized
    fun release(owner: Any) {
        if (activeOwner === owner) {
            callbacksEnabled = false
            activeOwner = null
        }
    }

    @Synchronized
    fun poison() {
        poisoned = true
        callbacksEnabled = false
    }

    @Synchronized
    fun isPoisoned(): Boolean = poisoned || !storageAvailable() || recoveryBlocked()

    @Synchronized
    fun captureCallbackPermission(owner: Any): () -> Boolean {
        val capturedGeneration = generation
        val admitted = !poisoned && storageAvailable() && !recoveryBlocked() && callbacksEnabled && activeOwner === owner
        return {
            synchronized(this) {
                admitted && !poisoned && storageAvailable() && !recoveryBlocked() && callbacksEnabled &&
                    activeOwner === owner && generation == capturedGeneration
            }
        }
    }

    @Synchronized
    fun beginMutation(owner: Any) {
        requireAvailable(owner)
        check(mutationEpoch % 2L == 0L && mutationEpoch < Long.MAX_VALUE - 1L) {
            "Process trust mutation generation unavailable"
        }
        mutationEpoch++
    }

    /** Local trust grants share the transport owner and fence queued starts,
     * without disconnecting M4 for an offline capability exchange. */
    @Synchronized
    fun <T> localTrustMutation(owner: Any, action: () -> T): T {
        beginMutation(owner)
        return try {
            action()
        } finally {
            endMutation()
        }
    }

    /**
     * A local revocation is a denial, not a grant. It must remain possible
     * despite a competing owner or poisoned WSS, and never restart transport.
     * If the epoch cannot advance, poison the transport but still attempt the
     * durable local denial. This is not native media teardown.
     */
    @Synchronized
    fun <T> localRevocation(action: () -> T): T {
        // Unlike WSS poison, another process owning storage or recovery cannot be bypassed.
        requireStorageLease()
        requireRecoveryIdle()
        val ownsEpoch = mutationEpoch % 2L == 0L && mutationEpoch < Long.MAX_VALUE - 1L
        if (ownsEpoch) mutationEpoch++ else poison()
        return try {
            action()
        } finally {
            if (ownsEpoch) endMutation()
        }
    }

    @Synchronized
    fun endMutation() {
        check(mutationEpoch % 2L == 1L) { "No process trust mutation in progress" }
        mutationEpoch++
    }
}

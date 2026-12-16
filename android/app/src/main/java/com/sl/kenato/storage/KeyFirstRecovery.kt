package com.sl.kenato.storage

/**
 * Key-first recovery transaction. The platform adapter must hold the exclusive
 * storage/transport owner, persist a non-file-rollbackable pending marker, and
 * enumerate the complete reviewed key and local-state inventory.
 *
 * The caller must obtain explicit foreground confirmation of identity/data loss
 * and fence all existing owners before invoking this operation. Runtime admission
 * must remain denied while the marker exists and until a cold process restart.
 * This class does not itself authorize deletion or create a replacement identity.
 */
internal interface KeyFirstRecoveryStorage {
    fun pending(): Boolean
    fun markPending()
    fun retireKeys()
    fun keysRemain(): Boolean
    fun removeState()
    fun stateRemains(): Boolean
    fun clearPending()
}

internal class KeyFirstRecoveryException : IllegalStateException("Key-first recovery incomplete")

internal class KeyFirstRecovery(
    private val storage: KeyFirstRecoveryStorage,
    private val requireExclusiveOwner: () -> Unit,
) {
    fun executeConfirmed() {
        requireExclusiveOwner()
        if (!storage.pending()) storage.markPending()
        requirePending()
        storage.retireKeys()
        requirePending()
        if (storage.keysRemain()) throw KeyFirstRecoveryException()
        // No file deletion is permitted until all managed keys are absent.
        requirePending()
        storage.removeState()
        requirePending()
        if (storage.keysRemain() || storage.stateRemains()) throw KeyFirstRecoveryException()
        requirePending()
        storage.clearPending()
        requireExclusiveOwner()
        if (storage.pending() || storage.keysRemain() || storage.stateRemains()) {
            throw KeyFirstRecoveryException()
        }
    }

    private fun requirePending() {
        requireExclusiveOwner()
        if (!storage.pending()) throw KeyFirstRecoveryException()
    }
}

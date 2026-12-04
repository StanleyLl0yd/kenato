package com.sl.kenato.session

import android.content.Context
import com.sl.kenato.contact.ContactStateCodec
import com.sl.kenato.contact.SharedPreferencesContactStateStore
import com.sl.kenato.decodeM45IdentityId
import com.sl.kenato.identity.LocalIdentityRepository
import com.sl.kenato.messaging.AtomicFileConversationHistoryStore
import com.sl.kenato.messaging.ConversationHistoryStateCodec
import com.sl.kenato.storage.M45CrossProcessLease
import com.sl.kenato.storage.ProcessLocalOwnerRegistry

internal enum class M5SessionSetupStatus {
    READY, UPGRADE_REQUIRED, RETIREMENT_REQUIRED, RECOVERY_REQUIRED,
}

/**
 * The isolated M160 candidate rehearses the future signed-package storage path.
 * The default M4 application still uses its unchanged v1 alias/file.
 * All callers must own the common process gate; the shared lease is also checked here.
 */
internal class M5SessionStorage private constructor(private val context: Context) {
    private val lease = M45CrossProcessLease.shared(context.noBackupFilesDir)
    private val engine = JniSessionEngine()
    private val oldKeys = AndroidSessionPickleKeyBackend(SessionWrappingNamespace.LEGACY)
    private val newKeys = AndroidSessionPickleKeyBackend(SessionWrappingNamespace.EPOCH_BOUND)
    private val legacy = AtomicFileSessionStateStore(context, slot = SessionFileSlot.LEGACY)
    private val target = EpochBoundSessionStateStore(
        AtomicFileSessionStateStore(
            context, EpochBoundSessionStateStore.MAX_PERSISTED_BYTES, SessionFileSlot.EPOCH_BOUND,
        ),
        AndroidKeystoreSessionEpochKeyBackend(),
    )
    private val contacts = SharedPreferencesContactStateStore(context)
    private val history = AtomicFileConversationHistoryStore(context)
    private val activation = LegacySessionActivation(
        legacy, target, oldKeys, newKeys,
        LegacySessionUpgrade(oldKeys, newKeys, engine::inspectAccount, engine::inspectSession),
    )

    private var setup: M5SessionSetupStatus? = null
    private var repositoryIssued = false

    /** UI-only cache; creation and activation still check authoritative storage. */
    @Synchronized
    fun setupStatus(): M5SessionSetupStatus {
        lease.requireActive()
        return setup ?: try {
            when (activation.state()) {
                SessionActivationState.EMPTY -> {
                    requireNoRetainedContactsOrHistory()
                    M5SessionSetupStatus.READY
                }
                SessionActivationState.ACTIVE -> M5SessionSetupStatus.READY
                SessionActivationState.LEGACY -> M5SessionSetupStatus.UPGRADE_REQUIRED
                SessionActivationState.RETIREMENT_PENDING -> M5SessionSetupStatus.RETIREMENT_REQUIRED
            }
        } catch (_: Exception) {
            M5SessionSetupStatus.RECOVERY_REQUIRED
        }.also { setup = it }
    }

    @Synchronized
    fun repository(): LocalSessionRepository {
        lease.requireActive()
        check(!repositoryIssued) { "M3 repository owner already issued" }
        val state = try {
            activation.state().also {
                if (it == SessionActivationState.EMPTY) requireNoRetainedContactsOrHistory()
            }
        } catch (error: Exception) {
            setup = M5SessionSetupStatus.RECOVERY_REQUIRED
            throw error
        }
        if (state == SessionActivationState.LEGACY) {
            setup = M5SessionSetupStatus.UPGRADE_REQUIRED
            throw SessionStateException("Explicit M3 storage upgrade required")
        }
        if (state == SessionActivationState.RETIREMENT_PENDING) {
            setup = M5SessionSetupStatus.RETIREMENT_REQUIRED
            throw SessionStateException("Explicit M3 retirement recovery required")
        }
        repositoryIssued = true
        setup = M5SessionSetupStatus.READY
        return LocalSessionRepository(engine, newKeys, target)
    }

    /** Explicit foreground user action; no WSS start, contact or history write. */
    @Synchronized
    fun activateLegacy(finishRetirement: Boolean = false) {
        lease.requireActive()
        check(!repositoryIssued) { "Stop the M3 owner before storage activation" }
        val identity = LocalIdentityRepository.create(context).current()
            ?: throw SessionStateException("Legacy M3 identity is unavailable")
        val owner = decodeM45IdentityId(identity.identityId)
        val contactBytes = contacts.read()
        try {
            val historyBytes = history.read()
            try {
                validateRetainedHistory(owner, contactBytes, historyBytes)
                if (finishRetirement) activation.finishRetirement(owner, contactBytes)
                else activation.activate(owner, contactBytes)
                setup = M5SessionSetupStatus.READY
            } finally {
                historyBytes?.fill(0)
            }
        } catch (error: Exception) {
            setup = try {
                when (activation.state()) {
                    SessionActivationState.LEGACY -> M5SessionSetupStatus.UPGRADE_REQUIRED
                    SessionActivationState.RETIREMENT_PENDING -> M5SessionSetupStatus.RETIREMENT_REQUIRED
                    else -> M5SessionSetupStatus.RECOVERY_REQUIRED
                }
            } catch (_: Exception) {
                M5SessionSetupStatus.RECOVERY_REQUIRED
            }
            throw error
        } finally {
            contactBytes?.fill(0)
        }
    }

    private fun requireNoRetainedContactsOrHistory() {
        val contactBytes = contacts.read()
        try {
            val state = contactBytes?.let(ContactStateCodec::decode)
            if (state != null && (state.contacts.isNotEmpty() || state.pendingInvites.isNotEmpty())) {
                throw SessionStateException("Retained contacts without M3 state; explicit recovery required")
            }
        } finally {
            contactBytes?.fill(0)
        }
        val historyBytes = history.read()
        try {
            if (historyBytes != null) {
                throw SessionStateException("Retained history without M3 state; explicit recovery required")
            }
        } finally {
            historyBytes?.fill(0)
        }
    }

    companion object {
        private val owners = ProcessLocalOwnerRegistry<M5SessionStorage>()

        fun forCandidate(context: Context): M5SessionStorage? {
            val app = context.applicationContext
            if (app.packageName != "com.sl.kenato.m160voice") return null
            return owners.getOrCreate(app.noBackupFilesDir.canonicalPath) { M5SessionStorage(app) }
        }

        internal fun validateRetainedHistory(owner: ByteArray, contactBytes: ByteArray?, historyBytes: ByteArray?) {
            val contacts = contactBytes?.let(ContactStateCodec::decode)
            if (contacts != null && !contacts.ownerIdentityId.contentEquals(owner)) {
                throw SessionStateException("Retained contact owner mismatch")
            }
            val history = historyBytes?.let(ConversationHistoryStateCodec::decode) ?: return
            if (!history.ownerIdentityId.contentEquals(owner)) {
                throw SessionStateException("Retained history owner mismatch")
            }
            for (record in history.messages) {
                if (contacts?.contacts?.none {
                        it.localId.contentEquals(record.localContactId) &&
                            it.identityId.contentEquals(record.peerIdentityId)
                    } != false
                ) {
                    throw SessionStateException("Retained history has no matching contact pin")
                }
            }
        }
    }
}

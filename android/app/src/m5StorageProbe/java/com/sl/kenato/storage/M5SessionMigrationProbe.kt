package com.sl.kenato.storage

import android.content.Context
import com.sl.kenato.contact.ContactCrypto
import com.sl.kenato.contact.ContactState
import com.sl.kenato.contact.ContactStateCodec
import com.sl.kenato.contact.PinnedContact
import com.sl.kenato.contact.SharedPreferencesContactStateStore
import com.sl.kenato.messaging.AtomicFileConversationHistoryStore
import com.sl.kenato.messaging.ConversationHistoryRecord
import com.sl.kenato.messaging.ConversationHistoryState
import com.sl.kenato.messaging.ConversationHistoryStateCodec
import com.sl.kenato.messaging.MessagingEnvelope
import com.sl.kenato.messaging.MessagingPlaintext
import com.sl.kenato.messaging.MessagingWire
import com.sl.kenato.session.AndroidKeystoreSessionEpochKeyBackend
import com.sl.kenato.session.AndroidSessionPickleKeyBackend
import com.sl.kenato.session.AtomicFileSessionStateStore
import com.sl.kenato.session.EpochBoundSessionStateStore
import com.sl.kenato.session.JniSessionEngine
import com.sl.kenato.session.LegacySessionActivation
import com.sl.kenato.session.LegacySessionUpgrade
import com.sl.kenato.session.LocalSessionRepository
import com.sl.kenato.session.M5SessionStorage
import com.sl.kenato.session.SessionActivationState
import com.sl.kenato.session.SessionCiphertext
import com.sl.kenato.session.SessionCiphertextWire
import com.sl.kenato.session.SessionFileSlot
import com.sl.kenato.session.SessionMessageHandoff
import com.sl.kenato.session.SessionStateCodec
import com.sl.kenato.session.SessionStateException
import com.sl.kenato.session.SessionStateStore
import com.sl.kenato.session.SessionWrappingNamespace
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec

/** Synthetic legacy-layout fixture in the test-only, offline probe UID. No WebRTC. */
internal object M5SessionMigrationProbe {
    private class InjectedRecoveryFault(val step: String) : IllegalStateException()

    fun run(context: Context, begin: (String) -> Unit, pass: (String) -> Unit) {
        begin("M01")
        check(context.packageName == M45StorageProbeProtocol.PACKAGE)
        val keysToErase = mutableListOf<ByteArray>()
        M45CrossProcessLease.shared(context.noBackupFilesDir).use { lease ->
            try {
                lease.requireActive()
                val engine = JniSessionEngine()
                val oldKeys = AndroidSessionPickleKeyBackend(SessionWrappingNamespace.LEGACY)
                val newKeys = AndroidSessionPickleKeyBackend(SessionWrappingNamespace.EPOCH_BOUND)
                val epochs = AndroidKeystoreSessionEpochKeyBackend()
                val legacy = AtomicFileSessionStateStore(context, slot = SessionFileSlot.LEGACY)
                val epochFile = AtomicFileSessionStateStore(
                    context, EpochBoundSessionStateStore.MAX_PERSISTED_BYTES, SessionFileSlot.EPOCH_BOUND,
                )
                val contacts = SharedPreferencesContactStateStore(context)
                val history = AtomicFileConversationHistoryStore(context)
                val target = EpochBoundSessionStateStore(epochFile, epochs)
                // Never overwrite or reset existing state, even in the isolated probe.
                check(!oldKeys.hasWrappingKey() && !newKeys.hasWrappingKey())
                check(legacy.read() == null && target.read() == null)
                check(contacts.read() == null && history.read() == null)

                val owner = ContactCrypto.identityId(publicKey())
                val peerPublic = publicKey()
                val peer = ContactCrypto.identityId(peerPublic)
                val contact = randomBytes(16)
                val messageId = randomBytes(16)
                val token = randomBytes(32)
                val initial = "synthetic-control".toByteArray()
                val legacyRepository = LocalSessionRepository(engine, oldKeys, legacy)
                val localAccount = legacyRepository.loadOrCreateAccount(owner)
                val remote = engine.createAccount()
                keysToErase.add(remote.snapshot.pickleKey)
                val first = legacyRepository.createOutboundSession(
                    owner, contact, peer, 1, remote.publicState.olmEd25519IdentityKey,
                    remote.publicState.olmCurve25519IdentityKey, 1,
                    remote.publicState.unpublishedOneTimeKeys.first(), token, initial,
                )
                val inbound = engine.createInboundSession(
                    remote.snapshot, localAccount.olmCurve25519IdentityKey,
                    first.messageType, first.ciphertext,
                )
                keysToErase.add(inbound.accountSnapshot.pickleKey)
                keysToErase.add(inbound.sessionSnapshot.pickleKey)
                check(inbound.plaintext.contentEquals(initial))
                legacyRepository.markOutboundInitSubmitted(owner, contact, token, 1, 1)

                val plaintext = MessagingWire.encodePlaintext(
                    MessagingPlaintext(owner, peer, messageId, 10, 20, "synthetic pending text"),
                )
                val pending = legacyRepository.encryptAndStageMessageHandoff(owner, contact, plaintext) { ctx, msg ->
                    val cipher = SessionCiphertextWire.encode(SessionCiphertext(
                        ctx.ownerIdentityId, ctx.peerIdentityId, ctx.localAccountGeneration,
                        ctx.peerAccountGeneration, msg.messageType, msg.ciphertext,
                    ))
                    SessionMessageHandoff(
                        contact, peer, messageId, SessionStateCodec.HANDOFF_DIRECTION_OUTBOUND,
                        plaintext, MessagingWire.encodeEnvelope(
                            MessagingEnvelope(owner, peer, messageId, cipher, 20),
                        ),
                    )
                }
                val contactBytes = ContactStateCodec.encode(
                    ContactState(owner, null, emptyList(), listOf(PinnedContact(contact, peer, peerPublic, 1))),
                )
                val historyBytes = ConversationHistoryStateCodec.encode(
                    ConversationHistoryState(owner, listOf(ConversationHistoryRecord(
                        contact, peer, messageId, pending.direction,
                        ConversationHistoryStateCodec.DELIVERY_STATE_PENDING_ACCEPTANCE,
                        plaintext, MessageDigest.getInstance("SHA-256").digest(pending.encodedEnvelope),
                    ))),
                )
                check(contacts.write(contactBytes) && history.write(historyBytes))
                M5SessionStorage.validateRetainedHistory(owner, contactBytes, historyBytes)
                val before = requireNotNull(legacy.read())
                val beforeState = SessionStateCodec.decode(before)
                check(beforeState.sessions.single().sessionId == inbound.sessionId)
                pass("M01")

                begin("M02")
                // Fault injection at the final file-retirement step, after actual Keystore deletion.
                val interrupted = LegacySessionActivation(
                    object : SessionStateStore by legacy {
                        override fun clear(): Boolean = false
                    },
                    target, oldKeys, newKeys,
                    LegacySessionUpgrade(oldKeys, newKeys, engine::inspectAccount, engine::inspectSession),
                )
                check(interrupted.state() == SessionActivationState.LEGACY)
                expectDenied { interrupted.activate(owner, contactBytes) }
                expectDenied { interrupted.state() }
                expectDenied { legacyRepository.currentState(owner) }
                check(!oldKeys.hasWrappingKey() && newKeys.hasWrappingKey())
                check(requireNotNull(legacy.read()).contentEquals(before))
                val committedEnvelope = requireNotNull(epochFile.read())
                val committedEpoch = epochs.epochIds().single()
                pass("M02")

                begin("M03")
                // Reopen the actual disk and Keystore adapters. This is not a process-kill test.
                val reopenedOld = AndroidSessionPickleKeyBackend(SessionWrappingNamespace.LEGACY)
                val reopenedNew = AndroidSessionPickleKeyBackend(SessionWrappingNamespace.EPOCH_BOUND)
                val reopenedEpochs = AndroidKeystoreSessionEpochKeyBackend()
                val reopened = EpochBoundSessionStateStore(
                    AtomicFileSessionStateStore(
                        context, EpochBoundSessionStateStore.MAX_PERSISTED_BYTES, SessionFileSlot.EPOCH_BOUND,
                    ),
                    reopenedEpochs,
                )
                val restarted = LegacySessionActivation(
                    AtomicFileSessionStateStore(context, slot = SessionFileSlot.LEGACY),
                    reopened, reopenedOld, reopenedNew,
                    LegacySessionUpgrade(reopenedOld, reopenedNew, engine::inspectAccount, engine::inspectSession),
                )
                check(restarted.state() == SessionActivationState.RETIREMENT_PENDING)
                val retainedContacts = requireNotNull(contacts.read())
                val retainedHistory = requireNotNull(history.read())
                M5SessionStorage.validateRetainedHistory(owner, retainedContacts, retainedHistory)
                restarted.finishRetirement(owner, retainedContacts)
                check(restarted.state() == SessionActivationState.ACTIVE)
                check(legacy.read() == null && !reopenedOld.hasWrappingKey())
                check(reopenedEpochs.epochIds() == setOf(committedEpoch))
                check(requireNotNull(epochFile.read()).contentEquals(committedEnvelope))
                check(requireNotNull(contacts.read()).contentEquals(contactBytes))
                check(requireNotNull(history.read()).contentEquals(historyBytes))
                val repo = LocalSessionRepository(engine, reopenedNew, reopened)
                val after = requireNotNull(repo.currentState(owner))
                check(after.account.snapshot.ciphertext.contentEquals(beforeState.account.snapshot.ciphertext))
                check(after.sessions.single().snapshot.ciphertext.contentEquals(beforeState.sessions.single().snapshot.ciphertext))
                check(after.sessions.single().sessionId == inbound.sessionId)
                val recovered = repo.pendingMessageHandoffs(owner).single()
                check(recovered.encodedPlaintext.contentEquals(plaintext))
                check(recovered.encodedEnvelope.contentEquals(pending.encodedEnvelope))
                pass("M03")

                begin("M04")
                // The exact pre-import ciphertext must decrypt on the unchanged remote session.
                val oldCipher = SessionCiphertextWire.decode(MessagingWire.decodeEnvelope(recovered.encodedEnvelope).ciphertext)
                val received = engine.decryptSession(inbound.sessionSnapshot, oldCipher.olmMessageType, oldCipher.olmMessage)
                keysToErase.add(received.snapshot.pickleKey)
                check(received.plaintext.contentEquals(plaintext))
                val response = "synthetic reply".toByteArray()
                val reply = engine.encryptSession(received.snapshot, response)
                keysToErase.add(reply.snapshot.pickleKey)
                check(repo.decrypt(owner, contact, reply.message.messageType, reply.message.ciphertext).contentEquals(response))
                check(reopenedEpochs.epochIds().single() != committedEpoch)
                check(repo.completeMessageHandoff(owner, peer, messageId, pending.direction))
                check(repo.pendingMessageHandoffs(owner).isEmpty())
                val outgoing = "synthetic after upgrade".toByteArray()
                val sent = repo.encrypt(owner, contact, outgoing)
                val finalReceived = engine.decryptSession(reply.snapshot, sent.messageType, sent.ciphertext)
                keysToErase.add(finalReceived.snapshot.pickleKey)
                check(finalReceived.plaintext.contentEquals(outgoing))
                check(requireNotNull(repo.currentState(owner)).sessions.single().sessionId == inbound.sessionId)
                check(reopenedEpochs.epochIds().size == 1)
                pass("M04")

                begin("M05")
                // Restore an authentic older KAE2 file, not its retired Keystore epoch.
                val newestEnvelope = requireNotNull(epochFile.read())
                val newestEpoch = reopenedEpochs.epochIds().single()
                check(newestEpoch != committedEpoch)
                check(!newestEnvelope.contentEquals(committedEnvelope))
                val newestPlaintext = requireNotNull(reopened.read())
                try {
                    check(epochFile.write(committedEnvelope))
                    val rollbackKeys = AndroidKeystoreSessionEpochKeyBackend()
                    val rollback = EpochBoundSessionStateStore(
                        AtomicFileSessionStateStore(
                            context, EpochBoundSessionStateStore.MAX_PERSISTED_BYTES, SessionFileSlot.EPOCH_BOUND,
                        ),
                        rollbackKeys,
                    )
                    check(rollbackKeys.epochIds() == setOf(newestEpoch))
                    expectDenied { rollback.read()?.fill(0) }
                    expectDenied { rollback.write(newestPlaintext) }
                    check(rollbackKeys.epochIds() == setOf(newestEpoch))
                    check(requireNotNull(epochFile.read()).contentEquals(committedEnvelope))
                    // Restore only the known latest synthetic fixture to stage M06.
                    // This is test-only file manipulation, not an app recovery API.
                    check(epochFile.write(newestEnvelope))
                    val control = requireNotNull(rollback.read())
                    try {
                        check(control.contentEquals(newestPlaintext))
                    } finally {
                        control.fill(0)
                    }
                } finally {
                    newestPlaintext.fill(0)
                }
                pass("M05")

                begin("M06")
                // A restored pre-import KNS3 file is no longer the matching migration
                // residue after ratchet advancement; retirement must not accept it.
                check(!reopenedOld.hasWrappingKey() && reopenedNew.hasWrappingKey())
                check(legacy.read() == null)
                check(legacy.write(before))
                val restored = LegacySessionActivation(
                    AtomicFileSessionStateStore(context, slot = SessionFileSlot.LEGACY),
                    EpochBoundSessionStateStore(
                        AtomicFileSessionStateStore(
                            context, EpochBoundSessionStateStore.MAX_PERSISTED_BYTES, SessionFileSlot.EPOCH_BOUND,
                        ),
                        AndroidKeystoreSessionEpochKeyBackend(),
                    ),
                    reopenedOld, reopenedNew,
                    LegacySessionUpgrade(reopenedOld, reopenedNew, engine::inspectAccount, engine::inspectSession),
                )
                check(restored.state() == SessionActivationState.RETIREMENT_PENDING)
                expectDenied { restored.activate(owner, contactBytes) }
                expectDenied { restored.finishRetirement(owner, contactBytes) }
                check(restored.state() == SessionActivationState.RETIREMENT_PENDING)
                check(!reopenedOld.hasWrappingKey() && reopenedNew.hasWrappingKey())
                check(reopenedEpochs.epochIds() == setOf(newestEpoch))
                check(requireNotNull(legacy.read()).contentEquals(before))
                check(requireNotNull(epochFile.read()).contentEquals(newestEnvelope))
                check(requireNotNull(contacts.read()).contentEquals(contactBytes))
                check(requireNotNull(history.read()).contentEquals(historyBytes))
                pass("M06")

                // P22 session-only prerequisite: all state belongs to this disposable
                // probe UID. Use a distinct random Keystore namespace for the durable
                // pending marker; no production identity/reset API is exposed.
                val markerPrefix = "com.sl.kenato.session.epoch-acceptance.v1." +
                    randomBytes(16).joinToString("") { "%02x".format(it.toInt() and 0xff) } + "."
                fun recoveryStorage(failKey: Boolean, failFile: Boolean): KeyFirstRecoveryStorage {
                    val marker = AndroidKeystoreSessionEpochKeyBackend(markerPrefix)
                    val old = AndroidSessionPickleKeyBackend(SessionWrappingNamespace.LEGACY)
                    val fresh = AndroidSessionPickleKeyBackend(SessionWrappingNamespace.EPOCH_BOUND)
                    val live = AndroidKeystoreSessionEpochKeyBackend()
                    return object : KeyFirstRecoveryStorage {
                        override fun pending(): Boolean {
                            val ids = marker.epochIds()
                            check(ids.size <= 1)
                            return ids.isNotEmpty()
                        }

                        override fun markPending() {
                            check(marker.epochIds().isEmpty())
                            marker.createEpoch()
                        }

                        override fun retireKeys() {
                            if (old.hasWrappingKey()) old.deleteWrappingKey()
                            if (fresh.hasWrappingKey()) fresh.deleteWrappingKey()
                            if (failKey) throw InjectedRecoveryFault("key")
                            live.epochIds().forEach(live::retireEpoch)
                        }

                        override fun keysRemain() =
                            old.hasWrappingKey() || fresh.hasWrappingKey() || live.epochIds().isNotEmpty()

                        override fun removeState() {
                            if (failFile) throw InjectedRecoveryFault("file")
                            check(legacy.clear() && epochFile.clear() && contacts.clear() && history.clear())
                        }

                        override fun stateRemains() =
                            legacy.read() != null || epochFile.read() != null ||
                                contacts.read() != null || history.read() != null

                        override fun clearPending() {
                            marker.retireEpoch(marker.epochIds().single())
                        }
                    }
                }
                fun expectRecoveryFailure(storage: KeyFirstRecoveryStorage, step: String) {
                    try {
                        KeyFirstRecovery(storage, lease::requireActive).executeConfirmed()
                        throw AssertionError("Expected injected recovery fault")
                    } catch (fault: InjectedRecoveryFault) {
                        check(fault.step == step)
                    }
                }

                begin("M07")
                val keyFault = recoveryStorage(failKey = true, failFile = false)
                check(!keyFault.pending())
                expectRecoveryFailure(keyFault, "key")
                val afterKeyFault = recoveryStorage(failKey = false, failFile = true)
                check(afterKeyFault.pending() && afterKeyFault.keysRemain())
                check(!reopenedNew.hasWrappingKey())
                check(reopenedEpochs.epochIds() == setOf(newestEpoch))
                check(requireNotNull(legacy.read()).contentEquals(before))
                check(requireNotNull(epochFile.read()).contentEquals(newestEnvelope))
                check(requireNotNull(contacts.read()).contentEquals(contactBytes))
                check(requireNotNull(history.read()).contentEquals(historyBytes))
                pass("M07")

                begin("M08")
                // Positive control: the actual outer AES-GCM envelope is readable
                // with the surviving epoch, even after its inner wrapping key was retired.
                val aad = ("KENATO-M3-EPOCH-CONTINUITY-V1\u0000" + newestEpoch)
                    .toByteArray(Charsets.UTF_8)
                val sealed = newestEnvelope.copyOfRange(5 + 32, newestEnvelope.size)
                AndroidKeystoreSessionEpochKeyBackend().decrypt(newestEpoch, sealed, aad).fill(0)
                expectRecoveryFailure(afterKeyFault, "file")
                val resume = recoveryStorage(failKey = false, failFile = false)
                check(resume.pending() && !resume.keysRemain())
                check(requireNotNull(epochFile.read()).contentEquals(newestEnvelope))
                check(requireNotNull(legacy.read()).contentEquals(before))
                check(requireNotNull(contacts.read()).contentEquals(contactBytes))
                check(requireNotNull(history.read()).contentEquals(historyBytes))
                // Explicitly restore the authentic ciphertext after key deletion.
                check(epochFile.write(newestEnvelope))
                val afterRetirement = EpochBoundSessionStateStore(
                    epochFile, AndroidKeystoreSessionEpochKeyBackend(),
                )
                expectDenied { afterRetirement.read()?.fill(0) }
                val retired = AndroidKeystoreSessionEpochKeyBackend()
                check(retired.epochIds().isEmpty())
                // Exercise the real provider with identical inputs, not merely the
                // continuity gate's missing-epoch check. No replacement key is made.
                expectDenied { retired.decrypt(newestEpoch, sealed, aad).fill(0) }
                check(retired.epochIds().isEmpty())
                pass("M08")

                begin("M09")
                KeyFirstRecovery(resume, lease::requireActive).executeConfirmed()
                val finished = recoveryStorage(failKey = false, failFile = false)
                check(!finished.pending() && !finished.keysRemain() && !finished.stateRemains())
                pass("M09")
                // The same lease is retained: never reopen a closed process-lifetime lease.
                M5FullRecoveryProbe.run(context, lease, begin, pass)
            } finally {
                keysToErase.forEach { it.fill(0) }
            }
        }
    }

    private fun expectDenied(action: () -> Unit) {
        try {
            action()
            throw AssertionError("Expected session denial")
        } catch (_: SessionStateException) {
            // Expected fail-closed storage state.
        }
    }

    private fun randomBytes(size: Int): ByteArray = ByteArray(size).also(SecureRandom()::nextBytes)

    private fun publicKey(): ByteArray = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair().public.encoded
}

package com.sl.kenato.session

import com.sl.kenato.contact.ContactCrypto
import com.sl.kenato.contact.ContactState
import com.sl.kenato.contact.ContactStateCodec
import com.sl.kenato.contact.PinnedContact
import com.sl.kenato.messaging.ConversationHistoryRecord
import com.sl.kenato.messaging.ConversationHistoryState
import com.sl.kenato.messaging.ConversationHistoryStateCodec
import com.sl.kenato.messaging.MessagingEnvelope
import com.sl.kenato.messaging.MessagingPlaintext
import com.sl.kenato.messaging.MessagingWire
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class LegacySessionUpgradeTest {
    @Test
    fun rewrapPreservesNativeSnapshotsAndPendingTextWithoutRatchetMutation() {
        val f = Fixture()
        val before = SessionStateCodec.encode(f.state)
        val prepared = f.upgrade.prepare(before, f.owner, f.contacts)
        val result = SessionStateCodec.decode(prepared)
        assertArrayEquals(f.state.account.snapshot.ciphertext, result.account.snapshot.ciphertext)
        assertArrayEquals(f.state.sessions.single().snapshot.ciphertext, result.sessions.single().snapshot.ciphertext)
        assertArrayEquals(f.state.messageHandoffs.single().encodedPlaintext, result.messageHandoffs.single().encodedPlaintext)
        assertArrayEquals(f.state.messageHandoffs.single().encodedEnvelope, result.messageHandoffs.single().encodedEnvelope)
        assertEquals(f.state.account.publicationRevision, result.account.publicationRevision)
        assertEquals(f.state.sessions.single().sessionId, result.sessions.single().sessionId)
        val accountAad = SessionKeyAad.account(f.owner, f.state.account.accountGeneration)
        assertArrayEquals(f.accountKey, f.newKeys.unwrap(result.account.snapshot.wrappedPickleKey, accountAad))
        assertArrayEquals(f.sessionKey, f.newKeys.unwrap(result.sessions.single().snapshot.wrappedPickleKey, f.sessionAad))
        assertThrows(SessionStateException::class.java) {
            f.oldKeys.unwrap(result.account.snapshot.wrappedPickleKey, accountAad)
        }
        assertThrows(SessionStateException::class.java) {
            f.newKeys.unwrap(f.state.account.snapshot.wrappedPickleKey, accountAad)
        }
        assertArrayEquals(before, SessionStateCodec.encode(f.state))
        assertEquals(2, f.inspected.size)
        assertTrue(f.inspected.all { key -> key.all { it == 0.toByte() } })
        assertTrue(f.oldKeys.hasWrappingKey())
        assertTrue(f.newKeys.hasWrappingKey())
    }

    @Test
    fun ownerAndPinMismatchDenyBeforeNativeOrWrappingWork() {
        val f = Fixture()
        val before = SessionStateCodec.encode(f.state)
        assertThrows(SessionStateException::class.java) {
            f.upgrade.prepare(before, ByteArray(32) { 0x7f }, f.contacts)
        }
        assertThrows(SessionStateException::class.java) {
            f.upgrade.prepare(before, f.owner, null)
        }
        val emptyPins = ContactStateCodec.encode(ContactState(f.owner, null, emptyList(), emptyList()))
        assertThrows(SessionStateException::class.java) {
            f.upgrade.prepare(before, f.owner, emptyPins)
        }
        assertTrue(f.inspected.isEmpty())
        assertEquals(0, f.newKeys.wraps)
    }

    @Test
    fun invalidNativeSessionIdentityDeniesAndZeroesUnwrappedKeys() {
        val f = Fixture()
        f.inspectedSessionId = "different-session"
        assertThrows(SessionStateException::class.java) {
            f.upgrade.prepare(SessionStateCodec.encode(f.state), f.owner, f.contacts)
        }
        assertEquals(2, f.inspected.size)
        assertTrue(f.inspected.all { key -> key.all { it == 0.toByte() } })
        assertTrue(f.oldKeys.hasWrappingKey())
    }

    @Test
    fun mismatchedPendingTextCannotBeImported() {
        val f = Fixture()
        val handoff = f.state.messageHandoffs.single()
        val invalid = f.state.copy(messageHandoffs = listOf(handoff.copy(messageId = ByteArray(16) { 0x65 })))
        assertThrows(SessionStateException::class.java) {
            f.upgrade.prepare(SessionStateCodec.encode(invalid), f.owner, f.contacts)
        }
        assertTrue(f.inspected.isEmpty())
        assertEquals(0, f.newKeys.wraps)
    }

    @Test
    fun missingKeyOrIdenticalBackendDoesNotCreateReplacement() {
        val f = Fixture()
        val before = SessionStateCodec.encode(f.state)
        val same = LegacySessionUpgrade(f.oldKeys, f.oldKeys, { error("not called") }, { error("not called") })
        assertThrows(SessionStateException::class.java) { same.prepare(before, f.owner, f.contacts) }
        f.newKeys.deleteWrappingKey()
        assertThrows(SessionStateException::class.java) {
            f.upgrade.prepare(before, f.owner, f.contacts)
        }
        assertFalse(f.newKeys.hasWrappingKey())
        assertTrue(f.inspected.isEmpty())
    }

    @Test
    fun explicitActivationRetiresLegacyOnlyAfterProtectedCommit() {
        val f = ActivationFixture()
        assertEquals(SessionActivationState.LEGACY, f.activation().state())
        f.activation().activate(f.fixture.owner, f.fixture.contacts)
        assertFalse(f.fixture.oldKeys.hasWrappingKey())
        assertTrue(f.fixture.newKeys.hasWrappingKey())
        assertEquals(null, f.source.bytes)
        assertEquals(SessionActivationState.ACTIVE, f.activation().state())
        val result = SessionStateCodec.decode(requireNotNull(f.target().read()))
        assertArrayEquals(f.fixture.state.account.snapshot.ciphertext, result.account.snapshot.ciphertext)
        assertArrayEquals(f.fixture.state.messageHandoffs.single().encodedEnvelope, result.messageHandoffs.single().encodedEnvelope)
        assertThrows(SessionStateException::class.java) {
            f.activation().activate(f.fixture.owner, f.fixture.contacts)
        }
        f.source.bytes = SessionStateCodec.encode(f.fixture.state)
        assertEquals(SessionActivationState.RETIREMENT_PENDING, f.activation().state())
    }

    @Test
    fun failedProtectedCommitDoesNotRetireLegacyOrPermitAutomaticRetry() {
        val f = ActivationFixture()
        val original = f.source.bytes!!.copyOf()
        f.destination.failWrite = true
        val owner = f.activation()
        assertThrows(SessionStateException::class.java) {
            owner.activate(f.fixture.owner, f.fixture.contacts)
        }
        assertTrue(f.fixture.oldKeys.hasWrappingKey())
        assertArrayEquals(original, f.source.bytes)
        assertThrows(SessionStateException::class.java) { owner.state() }
        assertThrows(SessionStateException::class.java) { f.activation().state() }
    }

    @Test
    fun failedLegacyRetirementRequiresExplicitVerifiedCompletionAfterRestart() {
        val f = ActivationFixture()
        f.source.failClear = true
        val interrupted = f.activation()
        assertThrows(SessionStateException::class.java) {
            interrupted.activate(f.fixture.owner, f.fixture.contacts)
        }
        assertThrows(SessionStateException::class.java) {
            interrupted.finishRetirement(f.fixture.owner, f.fixture.contacts)
        }
        assertFalse(f.fixture.oldKeys.hasWrappingKey())
        assertTrue(f.fixture.newKeys.hasWrappingKey())
        assertTrue(f.source.bytes != null)
        val committed = requireNotNull(f.destination.bytes).copyOf()
        assertEquals(SessionActivationState.RETIREMENT_PENDING, f.activation().state())
        f.source.failClear = false
        val restarted = f.activation()
        restarted.finishRetirement(f.fixture.owner, f.fixture.contacts)
        assertEquals(SessionActivationState.ACTIVE, restarted.state())
        assertEquals(null, f.source.bytes)
        assertArrayEquals(committed, f.destination.bytes)
        assertFalse(f.fixture.oldKeys.hasWrappingKey())
        assertTrue(f.fixture.inspected.all { key -> key.all { it == 0.toByte() } })
    }

    @Test
    fun retirementRecoveryRejectsChangedSourceAndWrongOwnerWithoutDeletingAnything() {
        val f = ActivationFixture()
        f.source.failClear = true
        assertThrows(SessionStateException::class.java) {
            f.activation().activate(f.fixture.owner, f.fixture.contacts)
        }
        f.source.failClear = false
        val original = requireNotNull(f.source.bytes).copyOf()
        val committed = requireNotNull(f.destination.bytes).copyOf()
        val changed = f.fixture.state.copy(account = f.fixture.state.account.copy(publicationRevision = 8))
        f.source.bytes = SessionStateCodec.encode(changed)
        assertThrows(SessionStateException::class.java) {
            f.activation().finishRetirement(f.fixture.owner, f.fixture.contacts)
        }
        assertArrayEquals(SessionStateCodec.encode(changed), f.source.bytes)
        f.source.bytes = original
        assertThrows(SessionStateException::class.java) {
            f.activation().finishRetirement(ByteArray(32) { 0x7f }, f.fixture.contacts)
        }
        assertArrayEquals(original, f.source.bytes)
        assertArrayEquals(committed, f.destination.bytes)
        assertThrows(SessionStateException::class.java) {
            f.activation().finishRetirement(f.fixture.owner, null)
        }
        f.fixture.inspectedSessionId = "wrong-session"
        assertThrows(SessionStateException::class.java) {
            f.activation().finishRetirement(f.fixture.owner, f.fixture.contacts)
        }
        assertArrayEquals(original, f.source.bytes)
        assertArrayEquals(committed, f.destination.bytes)
        assertTrue(f.fixture.inspected.all { key -> key.all { it == 0.toByte() } })
    }

    @Test
    fun retirementRecoveryCannotCreateOrChooseAnEpoch() {
        val f = ActivationFixture()
        assertThrows(SessionStateException::class.java) {
            f.activation().finishRetirement(f.fixture.owner, f.fixture.contacts)
        }
        f.source.failClear = true
        assertThrows(SessionStateException::class.java) {
            f.activation().activate(f.fixture.owner, f.fixture.contacts)
        }
        f.source.failClear = false
        val original = requireNotNull(f.source.bytes).copyOf()
        f.destination.bytes = requireNotNull(f.destination.bytes).copyOf().also {
            it[it.lastIndex] = (it.last().toInt() xor 1).toByte()
        }
        assertThrows(SessionStateException::class.java) {
            f.activation().finishRetirement(f.fixture.owner, f.fixture.contacts)
        }
        assertArrayEquals(original, f.source.bytes)
    }

    @Test
    fun recoveryWithBothWrappingAliasesRemainsBlocked() {
        val f = ActivationFixture()
        f.source.failClear = true
        assertThrows(SessionStateException::class.java) {
            f.activation().activate(f.fixture.owner, f.fixture.contacts)
        }
        f.source.failClear = false
        f.fixture.oldKeys.allowProvision = true
        f.fixture.oldKeys.ensureWrappingKey()
        val source = requireNotNull(f.source.bytes).copyOf()
        val target = requireNotNull(f.destination.bytes).copyOf()
        assertThrows(SessionStateException::class.java) { f.activation().state() }
        assertThrows(SessionStateException::class.java) {
            f.activation().finishRetirement(f.fixture.owner, f.fixture.contacts)
        }
        assertTrue(f.fixture.oldKeys.hasWrappingKey())
        assertTrue(f.fixture.newKeys.hasWrappingKey())
        assertArrayEquals(source, f.source.bytes)
        assertArrayEquals(target, f.destination.bytes)
    }

    @Test
    fun wrongOwnerDoesNotProvisionNewAlias() {
        val f = ActivationFixture()
        assertThrows(SessionStateException::class.java) {
            f.activation().activate(ByteArray(32) { 0x7f }, f.fixture.contacts)
        }
        assertFalse(f.fixture.newKeys.hasWrappingKey())
        assertEquals(SessionActivationState.LEGACY, f.activation().state())
    }

    @Test
    fun retainedHistoryMustMatchOwnerAndContactPinWithoutRewrite() {
        val f = Fixture()
        val h = f.state.messageHandoffs.single()
        val record = ConversationHistoryRecord(
            h.localContactId, h.peerIdentityId, h.messageId, h.direction,
            ConversationHistoryStateCodec.DELIVERY_STATE_PENDING_ACCEPTANCE,
            h.encodedPlaintext, MessageDigest.getInstance("SHA-256").digest(h.encodedEnvelope),
        )
        val history = ConversationHistoryStateCodec.encode(ConversationHistoryState(f.owner, listOf(record)))
        val unchanged = history.copyOf()
        M5SessionStorage.validateRetainedHistory(f.owner, f.contacts, history)
        assertArrayEquals(unchanged, history)
        assertThrows(SessionStateException::class.java) {
            M5SessionStorage.validateRetainedHistory(f.owner, null, history)
        }
        assertThrows(SessionStateException::class.java) {
            M5SessionStorage.validateRetainedHistory(ByteArray(32) { 0x7f }, null, history)
        }
        val wrongContact = ConversationHistoryStateCodec.encode(
            ConversationHistoryState(f.owner, listOf(record.copy(localContactId = ByteArray(16) { 0x7f }))),
        )
        assertThrows(SessionStateException::class.java) {
            M5SessionStorage.validateRetainedHistory(f.owner, f.contacts, wrongContact)
        }
    }

    private class ActivationFixture {
        val fixture = Fixture()
        val source = Disk(SessionStateCodec.encode(fixture.state))
        val destination = Disk(null)
        private val epochs = TestEpochKeys()
        init {
            fixture.newKeys.deleteWrappingKey()
            fixture.newKeys.allowProvision = true
        }
        fun target() = EpochBoundSessionStateStore(destination, epochs)
        fun activation() = LegacySessionActivation(
            source, target(), fixture.oldKeys, fixture.newKeys, fixture.upgrade,
        )
    }

    private class Disk(var bytes: ByteArray?) : SessionStateStore {
        var failWrite = false
        var failClear = false
        override fun read(): ByteArray? = bytes?.copyOf()
        override fun write(value: ByteArray): Boolean {
            if (failWrite) return false
            bytes = value.copyOf()
            return true
        }
        override fun clear(): Boolean {
            if (failClear) return false
            bytes = null
            return true
        }
    }

    private class TestEpochKeys : SessionEpochKeyBackend {
        private val keys = mutableMapOf<String, TestKeys>()
        private var next = 0
        override fun epochIds() = keys.keys.toSet()
        override fun createEpoch(): String {
            val id = (++next).toString(16).padStart(32, '0')
            keys[id] = TestKeys(next.toByte())
            return id
        }
        override fun encrypt(epochId: String, plaintext: ByteArray, aad: ByteArray) =
            requireNotNull(keys[epochId]).wrap(plaintext, aad)
        override fun decrypt(epochId: String, envelope: ByteArray, aad: ByteArray) =
            requireNotNull(keys[epochId]).unwrap(envelope, aad)
        override fun retireEpoch(epochId: String) {
            check(keys.remove(epochId) != null)
        }
    }

    private class Fixture {
        val owner = ByteArray(32) { 0x11 }
        private val publicKey = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair().public.encoded
        private val peer = ContactCrypto.identityId(publicKey)
        private val contactId = ByteArray(16) { 0x22 }
        private val messageId = ByteArray(16) { 0x33 }
        val contacts = ContactStateCodec.encode(
            ContactState(owner, null, emptyList(), listOf(PinnedContact(contactId, peer, publicKey, 1))),
        )
        val oldKeys = TestKeys(0x10)
        val newKeys = TestKeys(0x20)
        val accountKey = ByteArray(32) { 0x41 }
        val sessionKey = ByteArray(32) { 0x42 }
        private val ed = ByteArray(32) { 0x51 }
        private val curve = ByteArray(32) { 0x52 }
        private val accountAad = SessionKeyAad.account(owner, 1)
        val sessionAad = SessionKeyAad.session(owner, 1, contactId, peer, 2, "session-id")
        val state = SessionState(
            owner,
            SessionAccountState(
                1, 7, 1, ed, curve, emptyList(),
                WrappedSessionSnapshot("account-pickle".toByteArray(), oldKeys.wrap(accountKey, accountAad)),
            ),
            listOf(
                PersistedSession(
                    contactId, peer, 2, ByteArray(32) { 0x53 }, ByteArray(32) { 0x54 },
                    "session-id", true,
                    WrappedSessionSnapshot("session-pickle".toByteArray(), oldKeys.wrap(sessionKey, sessionAad)),
                ),
            ),
            listOf(
                SessionMessageHandoff(
                    contactId, peer, messageId, SessionStateCodec.HANDOFF_DIRECTION_OUTBOUND,
                    MessagingWire.encodePlaintext(MessagingPlaintext(owner, peer, messageId, 10, 20, "pending text")),
                    MessagingWire.encodeEnvelope(
                        MessagingEnvelope(
                            owner, peer, messageId,
                            SessionCiphertextWire.encode(SessionCiphertext(owner, peer, 1, 2, 1, byteArrayOf(1))),
                            20,
                        ),
                    ),
                ),
            ),
        )
        val inspected = mutableListOf<ByteArray>()
        var inspectedSessionId = "session-id"
        val upgrade = LegacySessionUpgrade(
            oldKeys, newKeys,
            inspectAccount = {
                inspected.add(it.pickleKey)
                assertArrayEquals(accountKey, it.pickleKey)
                NativeAccountPublicState(ed, curve, emptyList(), 0)
            },
            inspectSession = {
                inspected.add(it.pickleKey)
                assertArrayEquals(sessionKey, it.pickleKey)
                inspectedSessionId
            },
        )
    }

    private class TestKeys(value: Byte) : SessionPickleKeyBackend {
        private val key = SecretKeySpec(ByteArray(32) { value }, "AES")
        private var available = true
        var wraps = 0
            private set
        override fun hasWrappingKey() = available
        var allowProvision = false
        override fun ensureWrappingKey() {
            check(allowProvision) { "Upgrade must not create keys" }
            available = true
        }
        override fun deleteWrappingKey() { available = false }
        override fun wrap(pickleKey: ByteArray, aad: ByteArray): ByteArray {
            check(available)
            wraps++
            return Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, key)
                updateAAD(aad)
                iv + doFinal(pickleKey)
            }
        }
        override fun unwrap(envelope: ByteArray, aad: ByteArray): ByteArray = try {
            check(available)
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, envelope.copyOfRange(0, 12)))
                updateAAD(aad)
                doFinal(envelope.copyOfRange(12, envelope.size))
            }
        } catch (error: Exception) {
            throw SessionStateException("Test unwrap failed", error)
        }
    }
}

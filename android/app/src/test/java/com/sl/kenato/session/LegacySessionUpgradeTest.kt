package com.sl.kenato.session

import com.sl.kenato.contact.ContactCrypto
import com.sl.kenato.contact.ContactState
import com.sl.kenato.contact.ContactStateCodec
import com.sl.kenato.contact.PinnedContact
import com.sl.kenato.messaging.MessagingEnvelope
import com.sl.kenato.messaging.MessagingPlaintext
import com.sl.kenato.messaging.MessagingWire
import java.security.KeyPairGenerator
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
        override fun ensureWrappingKey() = error("Upgrade must not create keys")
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

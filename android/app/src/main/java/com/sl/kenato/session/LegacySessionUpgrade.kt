package com.sl.kenato.session

import com.sl.kenato.contact.ContactStateCodec
import com.sl.kenato.messaging.MessagingProtocol
import com.sl.kenato.messaging.MessagingWire

/**
 * Prepares a one-way v0.0.4 M3 import. No disk write, key creation/deletion, ratchet
 * advancement or network admission. The caller must own the cross-process lease and
 * provide independently validated M1 identity, the existing M2 state, and distinct
 * already provisioned old/new wrapping namespaces. Legacy file freshness cannot be
 * established by this transformation; activation and retirement require reviewed
 * migration orchestration. Pending text is preserved, not re-authorized for dispatch.
 */
internal class LegacySessionUpgrade(
    private val oldKeys: SessionPickleKeyBackend,
    private val newKeys: SessionPickleKeyBackend,
    private val inspectAccount: (NativeSessionSnapshot) -> NativeAccountPublicState,
    private val inspectSession: (NativeSessionSnapshot) -> String,
) {
    fun prepare(
        legacy: ByteArray,
        ownerIdentityId: ByteArray,
        contactState: ByteArray?,
    ): ByteArray {
        if (oldKeys === newKeys || !oldKeys.hasWrappingKey() || !newKeys.hasWrappingKey()) {
            throw SessionStateException("M3 upgrade requires separate available wrapping keys")
        }
        return SessionStateCodec.encode(
            inspectState(validateState(legacy, ownerIdentityId, contactState), oldKeys, rewrap = true),
        )
    }

    /**
     * Only a previously authenticated KAE2 destination can authorize retirement.
     * The old key is already absent; the residual legacy file is never imported.
     */
    fun verifyRetirement(
        legacy: ByteArray,
        committed: ByteArray,
        ownerIdentityId: ByteArray,
        contactState: ByteArray?,
    ) {
        if (oldKeys === newKeys || oldKeys.hasWrappingKey() || !newKeys.hasWrappingKey()) {
            throw SessionStateException("M3 retirement recovery requires only the new wrapping key")
        }
        val source = validateState(legacy, ownerIdentityId, contactState)
        val target = validateState(committed, ownerIdentityId, contactState)
        if (source.sessions.size != target.sessions.size) {
            throw SessionStateException("M3 retirement source and destination differ")
        }
        // Only wrapping envelopes may differ. Never use legacy bytes as active state.
        val normalized = SessionStateCodec.encode(source.copy(
            account = source.account.copy(snapshot = source.account.snapshot.copy(
                wrappedPickleKey = target.account.snapshot.wrappedPickleKey,
            )),
            sessions = source.sessions.zip(target.sessions).map { (old, fresh) ->
                old.copy(snapshot = old.snapshot.copy(wrappedPickleKey = fresh.snapshot.wrappedPickleKey))
            },
        ))
        try {
            if (!normalized.contentEquals(committed)) {
                throw SessionStateException("M3 retirement source and destination differ")
            }
        } finally {
            normalized.zeroize()
        }
        inspectState(target, newKeys, rewrap = false)
    }

    private fun validateState(
        legacy: ByteArray,
        ownerIdentityId: ByteArray,
        contactState: ByteArray?,
    ): SessionState {
        val state = SessionStateCodec.decode(legacy)
        if (!state.ownerIdentityId.contentEquals(ownerIdentityId)) {
            throw SessionStateException("M3 upgrade owner mismatch")
        }
        val canonical = SessionStateCodec.encode(state)
        try {
            if (!canonical.contentEquals(legacy)) {
                throw SessionStateException("M3 upgrade requires canonical v0.0.4 state")
            }
        } finally {
            canonical.zeroize()
        }
        val contacts = contactState?.let(ContactStateCodec::decode)
        if (contacts != null && !contacts.ownerIdentityId.contentEquals(ownerIdentityId)) {
            throw SessionStateException("M3 upgrade contact owner mismatch")
        }
        for (session in state.sessions) {
            val pin = contacts?.contacts?.singleOrNull {
                it.localId.contentEquals(session.localContactId)
            }
            if (pin == null || !pin.identityId.contentEquals(session.peerIdentityId)) {
                throw SessionStateException("M3 upgrade session has no matching contact pin")
            }
        }
        for (handoff in state.messageHandoffs) {
            val session = state.sessions.single { it.localContactId.contentEquals(handoff.localContactId) }
            val envelope = MessagingWire.decodeEnvelope(handoff.encodedEnvelope)
            val plaintext = MessagingWire.decodePlaintext(handoff.encodedPlaintext)
            // Structural lifetime/context validation only, including expired handoffs.
            MessagingProtocol.validateDeliveryContext(envelope, plaintext, plaintext.sentAtEpochSeconds)
            val outbound = handoff.direction == SessionStateCodec.HANDOFF_DIRECTION_OUTBOUND
            val sender = if (outbound) state.ownerIdentityId else session.peerIdentityId
            val recipient = if (outbound) session.peerIdentityId else state.ownerIdentityId
            val senderGeneration = if (outbound) state.account.accountGeneration else session.peerAccountGeneration
            val recipientGeneration = if (outbound) session.peerAccountGeneration else state.account.accountGeneration
            val ciphertext = SessionCiphertextWire.decode(envelope.ciphertext)
            if (!envelope.senderIdentityId.contentEquals(sender) ||
                !envelope.recipientIdentityId.contentEquals(recipient) ||
                !envelope.messageId.contentEquals(handoff.messageId) ||
                !ciphertext.senderIdentityId.contentEquals(sender) ||
                !ciphertext.recipientIdentityId.contentEquals(recipient) ||
                ciphertext.senderAccountGeneration != senderGeneration ||
                ciphertext.recipientAccountGeneration != recipientGeneration
            ) {
                throw SessionStateException("M3 upgrade handoff provenance mismatch")
            }
        }

        return state
    }

    private fun inspectState(
        state: SessionState,
        keys: SessionPickleKeyBackend,
        rewrap: Boolean,
    ): SessionState {
        val account = state.account
        val newAccount = account.copy(
            snapshot = inspectSnapshot(account.snapshot, SessionKeyAad.account(state.ownerIdentityId, account.accountGeneration), keys, rewrap) {
                val public = inspectAccount(it)
                if (!public.olmEd25519IdentityKey.contentEquals(account.olmEd25519IdentityKey) ||
                    !public.olmCurve25519IdentityKey.contentEquals(account.olmCurve25519IdentityKey) ||
                    public.storedOneTimeKeyCount != account.oneTimeKeys.size ||
                    public.unpublishedOneTimeKeys.any { key ->
                        account.oneTimeKeys.none { it.publicKey.contentEquals(key) }
                    }
                ) {
                    throw SessionStateException("M3 upgrade native account mismatch")
                }
            },
        )
        val sessions = state.sessions.map { session ->
            val aad = SessionKeyAad.session(
                state.ownerIdentityId, account.accountGeneration, session.localContactId,
                session.peerIdentityId, session.peerAccountGeneration, session.sessionId,
            )
            session.copy(snapshot = inspectSnapshot(session.snapshot, aad, keys, rewrap) {
                if (inspectSession(it) != session.sessionId) {
                    throw SessionStateException("M3 upgrade native session mismatch")
                }
            })
        }
        return state.copy(account = newAccount, sessions = sessions)
    }

    private fun inspectSnapshot(
        snapshot: WrappedSessionSnapshot,
        aad: ByteArray,
        keys: SessionPickleKeyBackend,
        rewrap: Boolean,
        inspect: (NativeSessionSnapshot) -> Unit,
    ): WrappedSessionSnapshot {
        val key = keys.unwrap(snapshot.wrappedPickleKey, aad)
        try {
            if (key.size != 32) throw SessionStateException("M3 upgrade pickle key size mismatch")
            inspect(NativeSessionSnapshot(snapshot.ciphertext, key))
            if (!rewrap) return snapshot
            val wrapped = newKeys.wrap(key, aad)
            val verified = newKeys.unwrap(wrapped, aad)
            try {
                if (!verified.contentEquals(key)) throw SessionStateException("M3 upgrade key read-back mismatch")
            } finally {
                verified.zeroize()
            }
            return snapshot.copy(wrappedPickleKey = wrapped)
        } finally {
            key.zeroize()
        }
    }
}

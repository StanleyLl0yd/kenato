package com.sl.kenato

import android.content.Context
import com.sl.kenato.call.AndroidKeystoreVoiceCapabilityCipher
import com.sl.kenato.call.AndroidKeystoreVoiceConsentEpochKeys
import com.sl.kenato.call.EpochBoundVoiceConsentStore
import com.sl.kenato.call.VoiceCapabilityConsentStateCodec
import com.sl.kenato.storage.ProcessLocalOwnerRegistry
import com.sl.kenato.call.AtomicFileVoiceCapabilityEncryptedStore
import com.sl.kenato.call.DurableVoiceCapabilityConsentRepository
import com.sl.kenato.call.LocalVoiceCapabilitySigner
import com.sl.kenato.call.LocalVoicePinnedContactSource
import com.sl.kenato.call.VoiceCapabilityOutOfBandService
import com.sl.kenato.contact.ContactLocalState
import com.sl.kenato.identity.LocalIdentityRepository

/**
 * Local-only opt-in test wiring for the manual M5 QR consent exchange.
 * Uses the same persisted M1 identity/M2 pins as M4. Never starts WebRTC,
 * emits a voice message, changes WSS, or sends QR payloads automatically.
 */
internal class M5VoiceCapabilityLocalBridge(
    context: Context,
    identities: LocalIdentityRepository,
    contacts: ContactLocalState,
) {
    private val pinned = LocalVoicePinnedContactSource(contacts)
    private val consent = voiceConsentRepository(context)
    private val service = VoiceCapabilityOutOfBandService(
        LocalVoiceCapabilitySigner(identities), pinned, consent,
    )

    fun issueChallengeQr(peerIdentityId: ByteArray): String =
        service.issueChallengeQr(peerIdentityId.copyOf())

    fun approveAndSignChallengeQr(peerIdentityId: ByteArray, challengeQr: String): String =
        service.approveAndSignChallengeQr(
            verifierIdentityId = peerIdentityId.copyOf(),
            encodedChallengeQr = challengeQr,
            explicitUserApproval = true,
        )

    fun approveAndImportProofQr(peerIdentityId: ByteArray, proofQr: String) {
        service.approveAndImportProofQr(
            peerIdentityId = peerIdentityId.copyOf(),
            encodedProofQr = proofQr,
            explicitUserApproval = true,
        )
    }

    fun revokeLocalCapability(peerIdentityId: ByteArray) {
        service.revokeLocalCapability(peerIdentityId.copyOf(), explicitUserApproval = true)
    }

    fun isConfirmed(ownerIdentityId: ByteArray, peerIdentityId: ByteArray): Boolean {
        val contact = pinned.pinnedContact(ownerIdentityId.copyOf(), peerIdentityId.copyOf())
            ?: return false
        return consent.isVoiceVersion2Confirmed(
            ownerIdentityId.copyOf(), peerIdentityId.copyOf(),
            contact.identityPublicKey.copyOf(),
        )
    }
}

private val voiceConsentOwners = ProcessLocalOwnerRegistry<DurableVoiceCapabilityConsentRepository>()

/** Same consent repository for the QR UI and the candidate call runtime. */
internal fun voiceConsentRepository(context: Context): DurableVoiceCapabilityConsentRepository {
    val app = context.applicationContext
    return voiceConsentOwners.getOrCreate(app.noBackupFilesDir.canonicalPath) {
        val store = if (app.packageName == "com.sl.kenato.m160voice") {
            EpochBoundVoiceConsentStore(
                AtomicFileVoiceCapabilityEncryptedStore(app, VoiceCapabilityConsentStateCodec.MAX_ENCRYPTED_BYTES + 128),
                AndroidKeystoreVoiceConsentEpochKeys(app),
            )
        } else {
            AtomicFileVoiceCapabilityEncryptedStore(app)
        }
        DurableVoiceCapabilityConsentRepository(store, AndroidKeystoreVoiceCapabilityCipher())
    }
}

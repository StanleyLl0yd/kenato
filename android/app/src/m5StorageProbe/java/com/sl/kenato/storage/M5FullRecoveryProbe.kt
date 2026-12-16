package com.sl.kenato.storage

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.sl.kenato.M45ProcessTransportGate
import com.sl.kenato.identity.AndroidIdentityKeyBackend
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Synthetic full-inventory recovery, using the actual Android adapter in the offline test UID.
 * Never accesses the candidate or published app's files or keys. */
internal object M5FullRecoveryProbe {
    private class Fault : IllegalStateException()
    private const val SIGNING = "com.sl.kenato.identity.signing.v1"
    private const val WRAPPING = "com.sl.kenato.identity.prekey-wrap.v1"
    private const val UNRELATED = "offline-probe-unrelated"
    private const val UNKNOWN = "com.sl.kenato.recovery-probe.unknown"
    private val otherKeys = listOf(
        "com.sl.kenato.session.pickle-wrap.v1",
        "com.sl.kenato.session.pickle-wrap.v2",
        "com.sl.kenato.m5.voice-capability.v1",
        "com.sl.kenato.m5.voice-semantic.v1",
        "com.sl.kenato.session.epoch-continuity.v1.00000000000000000000000000000001",
        "com.sl.kenato.m5.consent.epoch-continuity.v1.00000000000000000000000000000002",
        "com.sl.kenato.m5.dispatch.epoch-continuity.v1.00000000000000000000000000000003",
        "com.sl.kenato.m5.dispatch.epoch-continuity.v1.malformed",
    )

    fun run(context: Context, lease: M45CrossProcessLease, begin: (String) -> Unit, pass: (String) -> Unit) {
        begin("R01")
        check(context.packageName == M45StorageProbeProtocol.PACKAGE)
        lease.requireActive()
        val adapter = M5IdentityRecoveryStorage.forOfflineProbe(context)
        expectIllegalArgument { M5IdentityRecoveryStorage(context) }
        check(!adapter.pending() && !adapter.keysRemain())
        val root = context.noBackupFilesDir
        val files = M5RecoveryInventory.atomicFiles.flatMap { name ->
            listOf(name, "$name.bak", "$name.new").map { File(root, it) }
        }
        check(files.none { it.exists() })
        for (name in M5RecoveryInventory.preferences) {
            check(context.getSharedPreferences(name, Context.MODE_PRIVATE).all.isEmpty())
        }
        check(!keystore().containsAlias(UNRELATED) && !keystore().containsAlias(UNKNOWN))
        AndroidIdentityKeyBackend().createManagedKeys()
        otherKeys.forEach(::generateKey)
        generateKey(UNRELATED)
        val expected = (otherKeys + SIGNING + WRAPPING).toSet()
        check(managed() == expected)
        val sample = "synthetic recovery control".toByteArray()
        val keyAlias = otherKeys.first()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, keystore().getKey(keyAlias, null) as SecretKey)
        val iv = cipher.iv
        val sealed = cipher.doFinal(sample)
        val control = Cipher.getInstance("AES/GCM/NoPadding")
        control.init(Cipher.DECRYPT_MODE, keystore().getKey(keyAlias, null) as SecretKey, GCMParameterSpec(128, iv))
        check(control.doFinal(sealed).contentEquals(sample))
        for (file in files) Files.write(file.toPath(), sealed, StandardOpenOption.CREATE_NEW)
        for (name in M5RecoveryInventory.preferences) {
            check(context.getSharedPreferences(name, Context.MODE_PRIVATE).edit()
                .putString("synthetic_fixture", "unchanged").commit())
        }
        val preferenceSidecars = M5RecoveryInventory.preferences.flatMap { name ->
            listOf("$name.xml.bak", "$name.xml.new").map {
                File(File(context.applicationInfo.dataDir, "shared_prefs"), it)
            }
        }
        check(preferenceSidecars.none { it.exists() })
        for (file in preferenceSidecars) Files.write(file.toPath(), sealed, StandardOpenOption.CREATE_NEW)
        val unrelatedFile = File(root, "offline-probe-unrelated")
        Files.write(unrelatedFile.toPath(), sample, StandardOpenOption.CREATE_NEW)
        pass("R01")

        val gate = M45ProcessTransportGate(recoveryPending = adapter::pending) { lease }
        fun recover(storage: KeyFirstRecoveryStorage) {
            gate.recoverConfirmed { KeyFirstRecovery(storage, lease::requireActive).executeConfirmed() }
        }

        begin("R02")
        val unknownFile = File(root, "kenato_unknown_recovery_probe.state")
        Files.write(unknownFile.toPath(), sample, StandardOpenOption.CREATE_NEW)
        expectDenied("Unrecognized Kenato state; recovery is blocked") { recover(adapter) }
        check(adapter.pending() && managed() == expected)
        check(files.all { it.readBytes().contentEquals(sealed) })
        check(unknownFile.readBytes().contentEquals(sample))
        check(unknownFile.delete())
        generateKey(UNKNOWN)
        expectDenied("Unrecognized Kenato key; recovery is blocked") { recover(adapter) }
        check(keystore().containsAlias(UNKNOWN))
        // Only the probe removes its own deliberately unknown synthetic alias.
        keystore().deleteEntry(UNKNOWN)
        check(managed() == expected && files.all { it.readBytes().contentEquals(sealed) })
        check(gate.recoveryBlocked() && !gate.isAvailable(Any()))
        pass("R02")

        begin("R03")
        val partialKey = M5IdentityRecoveryStorage.forOfflineProbe(context, afterKeyRetired = { throw Fault() })
        expectFault { recover(partialKey) }
        val afterKey = M5IdentityRecoveryStorage.forOfflineProbe(context)
        check(afterKey.pending() && managed().size == expected.size - 1)
        check(files.all { it.readBytes().contentEquals(sealed) })
        check(preferenceSidecars.all { it.readBytes().contentEquals(sealed) })
        check(M5RecoveryInventory.preferences.all {
            context.getSharedPreferences(it, Context.MODE_PRIVATE).getString("synthetic_fixture", null) == "unchanged"
        })
        val reopenedGate = M45ProcessTransportGate(recoveryPending = afterKey::pending) { lease }
        check(reopenedGate.recoveryBlocked() && !reopenedGate.isAvailable(Any()))
        pass("R03")

        begin("R04")
        val partialFile = M5IdentityRecoveryStorage.forOfflineProbe(context, afterFileRemoved = { throw Fault() })
        expectFault { recover(partialFile) }
        val resume = M5IdentityRecoveryStorage.forOfflineProbe(context)
        check(resume.pending() && !resume.keysRemain())
        check(files.count { !it.exists() } == 1)
        check(keystore().getKey(keyAlias, null) == null)
        // Restoring the authentic old bytes cannot recreate the retired key.
        val removed = files.single { !it.exists() }
        Files.write(removed.toPath(), sealed, StandardOpenOption.CREATE_NEW)
        check(removed.readBytes().contentEquals(sealed))
        check(keystore().getKey(keyAlias, null) == null)
        check(keystore().containsAlias(UNRELATED))
        pass("R04")

        begin("R05")
        recover(resume)
        check(!resume.pending() && !resume.keysRemain() && !resume.stateRemains())
        check(files.none { it.exists() } && preferenceSidecars.none { it.exists() })
        check(gate.recoveryBlocked() && gate.restartRequiredAfterRecovery())
        check(M45ProcessTransportGate(recoveryPending = resume::pending) { lease }.isAvailable(Any()))
        check(unrelatedFile.readBytes().contentEquals(sample) && keystore().containsAlias(UNRELATED))
        lease.requireActive()
        keystore().deleteEntry(UNRELATED)
        check(unrelatedFile.delete())
        sample.fill(0)
        pass("R05")
    }

    private fun managed(): Set<String> = M5RecoveryInventory.managedAliases(keystore().aliases().toList()).toSet()

    private fun keystore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun generateKey(alias: String) {
        check(!keystore().containsAlias(alias))
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).build())
        }.generateKey()
    }

    private fun expectFault(action: () -> Unit) {
        try {
            action()
            throw AssertionError("Expected injected platform recovery fault")
        } catch (_: Fault) {
            // Require the injected fault, not an earlier unrelated failure.
        }
    }

    private fun expectDenied(message: String, action: () -> Unit) {
        try {
            action()
            throw AssertionError("Expected inventory rejection")
        } catch (error: IllegalStateException) {
            check(error.message == message)
        }
    }

    private fun expectIllegalArgument(action: () -> Unit) {
        try {
            action()
            throw AssertionError("Candidate constructor admitted the probe UID")
        } catch (_: IllegalArgumentException) {
            // Expected package restriction.
        }
    }
}

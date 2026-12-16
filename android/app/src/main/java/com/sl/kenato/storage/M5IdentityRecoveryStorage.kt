package com.sl.kenato.storage

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.security.KeyStore
import javax.crypto.KeyGenerator

/** Exact candidate-local inventory. Never delete unrelated aliases or arbitrary paths. */
internal object M5RecoveryInventory {
    const val MARKER = "com.sl.kenato.m5.identity-recovery.pending.v1"
    private val fixedKeys = setOf(
        "com.sl.kenato.identity.signing.v1",
        "com.sl.kenato.identity.prekey-wrap.v1",
        "com.sl.kenato.session.pickle-wrap.v1",
        "com.sl.kenato.session.pickle-wrap.v2",
        "com.sl.kenato.m5.voice-capability.v1",
        "com.sl.kenato.m5.voice-semantic.v1",
    )
    private val epochPrefixes = listOf(
        "com.sl.kenato.session.epoch-continuity.v1.",
        "com.sl.kenato.m5.consent.epoch-continuity.v1.",
        "com.sl.kenato.m5.dispatch.epoch-continuity.v1.",
    )
    val atomicFiles = listOf(
        "kenato_session_v1.state",
        "kenato_session_epoch_v1.state",
        "kenato_m5_voice_capabilities_v1.enc",
        "kenato_m5_voice_events_v1.enc",
        "kenato_m5_dispatch_epoch_v1.bin",
        "kenato_voice_replay_v1.state",
        "kenato_conversation_history_v1.state",
    )
    val preferences = listOf(
        "kenato_identity_v1",
        "kenato_contact_v1",
        "kenato_m45_acceptance_v1",
        "kenato_m45_diagnostics_v1",
    )

    fun managedAliases(aliases: List<String>): List<String> {
        check(aliases.size <= 1024) { "Unexpected recovery alias inventory" }
        val managed = aliases.filter { alias -> alias in fixedKeys || epochPrefixes.any { alias.startsWith(it) } }
        check(aliases.none { it.startsWith("com.sl.kenato.") && it != MARKER && it !in managed }) {
            "Unrecognized Kenato key; recovery is blocked"
        }
        return managed.sorted()
    }
}

/** Candidate-only adapter. The pending marker is in Keystore, not in rollbackable files.
 * No operation is reachable from a link, background event, or the published M4 app.
 * The caller must fence the process gate and explicitly confirm identity and data loss. */
internal class M5IdentityRecoveryStorage private constructor(
    private val app: Context,
    private val afterKeyRetired: (() -> Unit)?,
    private val afterFileRemoved: (() -> Unit)?,
) : KeyFirstRecoveryStorage {
    constructor(context: Context) : this(context.applicationContext, null, null) {
        require(app.packageName == PACKAGE)
    }

    override fun pending(): Boolean = keystore().containsAlias(M5RecoveryInventory.MARKER)

    override fun markPending() {
        check(!pending())
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                M5RecoveryInventory.MARKER,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            ).setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        generator.generateKey()
        check(pending())
    }

    override fun retireKeys() {
        check(pending())
        requireKnownStateInventory()
        val store = keystore()
        val managed = M5RecoveryInventory.managedAliases(store.aliases().toList())
        for (alias in managed) {
            store.deleteEntry(alias)
            check(!store.containsAlias(alias)) { "Recovery key retirement was not verified" }
            afterKeyRetired?.invoke()
        }
        check(!keysRemain())
    }

    override fun keysRemain(): Boolean =
        M5RecoveryInventory.managedAliases(keystore().aliases().toList()).isNotEmpty()

    private fun statePaths(): List<File> {
        val atomic = M5RecoveryInventory.atomicFiles.flatMap { name ->
            listOf(name, "$name.bak", "$name.new").map { File(app.noBackupFilesDir, it) }
        }
        val prefs = File(app.applicationInfo.dataDir, "shared_prefs")
        return atomic + M5RecoveryInventory.preferences.flatMap { name ->
            listOf("$name.xml", "$name.xml.bak", "$name.xml.new").map { File(prefs, it) }
        }
    }

    private fun requireKnownStateInventory() {
        val paths = statePaths()
        val known = paths.map { it.absolutePath }.toSet()
        val directories = listOf(app.noBackupFilesDir, File(app.applicationInfo.dataDir, "shared_prefs"))
        for (directory in directories) {
            if (Files.notExists(directory.toPath(), NOFOLLOW_LINKS)) continue
            check(Files.isDirectory(directory.toPath(), NOFOLLOW_LINKS)) { "Unexpected recovery directory type" }
            val entries = checkNotNull(directory.listFiles()) { "Recovery inventory unavailable" }
            check(entries.none {
                it.name.startsWith("kenato_") && it.absolutePath !in known &&
                    !(directory == app.noBackupFilesDir && it.name == M45CrossProcessLease.LOCK_FILE_NAME)
            }) { "Unrecognized Kenato state; recovery is blocked" }
        }
        for (file in paths) {
            val path = file.toPath()
            check(Files.notExists(path, NOFOLLOW_LINKS) || Files.isRegularFile(path, NOFOLLOW_LINKS)) {
                "Unexpected recovery state file type"
            }
        }
    }

    override fun removeState() {
        check(pending() && !keysRemain())
        requireKnownStateInventory()
        val paths = statePaths()
        for (name in M5RecoveryInventory.preferences) {
            check(app.deleteSharedPreferences(name)) { "Recovery preferences removal failed" }
        }
        for (file in paths) {
            if (Files.deleteIfExists(file.toPath())) afterFileRemoved?.invoke()
        }
        check(!stateRemains())
    }

    override fun stateRemains(): Boolean {
        requireKnownStateInventory()
        return statePaths().any { !Files.notExists(it.toPath(), NOFOLLOW_LINKS) }
    }

    override fun clearPending() {
        check(pending() && !keysRemain() && !stateRemains())
        keystore().deleteEntry(M5RecoveryInventory.MARKER)
        check(!pending())
    }

    companion object {
        private const val PACKAGE = "com.sl.kenato.m160voice"
        private const val KEYSTORE = "AndroidKeyStore"
        private fun keystore() = KeyStore.getInstance(KEYSTORE).apply { load(null) }

        /** Only the existing offline test-only UID can exercise injected platform faults.
         * The ordinary constructor remains candidate-only; production has null hooks. */
        fun forOfflineProbe(
            context: Context,
            afterKeyRetired: (() -> Unit)? = null,
            afterFileRemoved: (() -> Unit)? = null,
        ): M5IdentityRecoveryStorage {
            val app = context.applicationContext
            require(app.packageName == "com.sl.kenato.m5storageprobe")
            require((app.applicationInfo.flags and ApplicationInfo.FLAG_TEST_ONLY) != 0)
            for (permission in listOf(
                "android.permission.INTERNET",
                "android.permission.RECORD_AUDIO",
                "android.permission.FOREGROUND_SERVICE_MICROPHONE",
            )) {
                require(app.checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED)
            }
            return M5IdentityRecoveryStorage(app, afterKeyRetired, afterFileRemoved)
        }

        fun pendingForCandidate(context: Context): Boolean =
            context.applicationContext.packageName == PACKAGE &&
                keystore().containsAlias(M5RecoveryInventory.MARKER)
    }
}

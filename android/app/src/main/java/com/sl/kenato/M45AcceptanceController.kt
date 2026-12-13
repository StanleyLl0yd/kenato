package com.sl.kenato

import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.sl.kenato.contact.ContactLocalState
import com.sl.kenato.contact.InviteUriCodec
import com.sl.kenato.contact.M2InviteDescriptor
import com.sl.kenato.diagnostics.M45DiagnosticJournal
import com.sl.kenato.identity.LocalIdentityRepository
import com.sl.kenato.session.M5SessionSetupStatus
import com.sl.kenato.session.M5SessionStorage
import com.sl.kenato.storage.KeyFirstRecovery
import com.sl.kenato.storage.M5IdentityRecoveryStorage
import com.sl.kenato.messaging.MessagingConversationDirection
import com.sl.kenato.messaging.MessagingConversationDeliveryState
import com.sl.kenato.messaging.MessagingWssState
import com.sl.kenato.call.VoiceCallEventKind
import com.sl.kenato.call.VoiceCallKey
import com.sl.kenato.call.VoiceCallSnapshot
import java.time.Instant
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

internal data class M45UiContact(
    val localId: String,
    val peerIdentityId: String,
)

internal data class M45UiMessage(
    val messageId: String,
    val direction: MessagingConversationDirection,
    val deliveryState: MessagingConversationDeliveryState,
    val sentAtEpochSeconds: Long,
    val text: String,
)

internal data class M45AcceptanceUiState(
    val serviceOrigin: String = "",
    val identityId: String? = null,
    val pendingInvites: List<String> = emptyList(),
    val contacts: List<M45UiContact> = emptyList(),
    val selectedPeerIdentityId: String? = null,
    val messagingEnabled: Boolean = false,
    val messagingState: MessagingWssState = MessagingWssState.STOPPED,
    val messages: List<M45UiMessage> = emptyList(),
    val diagnostics: List<String> = emptyList(),
    /** Ephemeral challenge/proof text, never written to preferences or SavedState. */
    val voiceChallengeQr: String? = null,
    val voiceProofQr: String? = null,
    val voiceCapabilityConfirmed: Boolean = false,
    val voiceCall: VoiceCallSnapshot? = null,
    val voiceFailed: Boolean = false,
    /** Volatile UI generation forces pasted QR text to be cleared after background. */
    val voiceUiEpoch: Long = 0L,
    /** In-memory reset fence for stale asynchronous voice QR image imports. */
    val voiceConsentResetEpoch: Long = 0L,
    val busy: Boolean = false,
    val storageUnavailable: Boolean = false,
    val sessionSetupStatus: M5SessionSetupStatus = M5SessionSetupStatus.READY,
    val recoveryRestartRequired: Boolean = false,
    val notice: String? = null,
    val error: String? = null,
)

internal fun requireM45SelectedPeer(expectedPeer: String, currentPeer: ByteArray): ByteArray {
    check(decodeM45IdentityId(expectedPeer).contentEquals(currentPeer)) {
        "Selected contact changed; action was not applied"
    }
    return currentPeer
}

internal class M45AcceptanceController(context: Context) : AutoCloseable {
    private val appContext = context.applicationContext
    private val processGate = processTransportGate(appContext)
    private val voiceCandidate = appContext.packageName == "com.sl.kenato.m160voice"
    private val localTrustOwner = Any()
    private val identityRepository by lazy { LocalIdentityRepository.create(appContext) }
    private val diagnosticJournal by lazy { M45DiagnosticJournal(appContext) }
    private val contactState by lazy { ContactLocalState.create(appContext) }
    private val voiceCapability by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        M5VoiceCapabilityLocalBridge(appContext, identityRepository, contactState)
    }
    private var ephemeralVoiceChallenge: String? = null
    private var ephemeralVoiceProof: String? = null
    private var ephemeralVoicePeerId: String? = null
    // Only the serialized worker modifies this counter after a durable local reset.
    private var voiceConsentResetEpoch = 0L
    private val preferences by lazy {
        appContext.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)
    }
    private val worker = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "kenato-m45-acceptance").apply { isDaemon = true }
    }
    private val mainHandler = Handler(Looper.getMainLooper())
    private val silentRefreshInFlight = AtomicBoolean(false)

    @Volatile private var foreground = false
    private var runtime: M45AcceptanceRuntime? = null
    private var runtimeOrigin: String? = null
    // Main-thread ownership of explicit UI operations. Epoch and ticket are
    // separate: an old-epoch completion can release only its own UI lock.
    private var nextOperationTicket = 0L
    private var activeOperationTicket: Long? = null

    // Load persisted preferences on the worker only after acquiring the storage lease.
    var state by mutableStateOf(M45AcceptanceUiState())
        private set

    private val pollRunnable = object : Runnable {
        override fun run() {
            if (!foreground) return
            refreshSilently()
            mainHandler.postDelayed(this, POLL_INTERVAL_MILLIS)
        }
    }

    init {
        refreshSilently()
    }

    fun onAppForeground() {
        foreground = true
        mainHandler.removeCallbacks(pollRunnable)
        val requestEpoch = state.voiceUiEpoch
        worker.execute {
            try {
                synchronized(processGate) {
                    processGate.requireStorageLease()
                    if (
                        sessionSetupStatus() == M5SessionSetupStatus.READY &&
                        preferences.getBoolean(KEY_MESSAGING_ENABLED, false) &&
                        preferences.getString(KEY_SERVICE_ORIGIN, "").orEmpty().isNotBlank() &&
                        identityRepository.current() != null
                    ) {
                        requireRuntime().startMessaging()
                    }
                }
                val snapshot = buildSnapshot().copy(voiceUiEpoch = requestEpoch)
                mainHandler.post {
                    if (M5VoiceUiSnapshotGuard.mayApplyForegroundRefresh(state, requestEpoch)) {
                        applySnapshot(snapshot)
                    }
                }
            } catch (error: Exception) {
                if (error is M45StorageLeaseUnavailableException) clearEphemeralVoiceQr()
                mainHandler.post {
                    if (M5VoiceUiSnapshotGuard.mayApplyForegroundRefresh(state, requestEpoch)) {
                        state = if (error is M45StorageLeaseUnavailableException) {
                            M5VoiceUiSnapshotGuard.storageUnavailable(state, userError(error))
                        } else state.copy(error = userError(error))
                    }
                }
            }
        }
        mainHandler.postDelayed(pollRunnable, POLL_INTERVAL_MILLIS)
    }

    fun onAppBackground() {
        foreground = false
        mainHandler.removeCallbacks(pollRunnable)
        // Even a paused Activity must not retain a transferable QR proof in Compose state.
        state = state.copy(
            voiceChallengeQr = null,
            voiceProofQr = null,
            voiceCall = null,
            voiceFailed = false,
            voiceUiEpoch = state.voiceUiEpoch + 1,
        )
        worker.execute {
            clearEphemeralVoiceQr()
            runCatching { runtime?.stopMessaging() }
        }
    }

    fun saveServiceOrigin(value: String) = launchOperation("Service origin saved") {
        val normalized = M45ServiceOrigin.parse(value).toString()
        runtime?.close()
        runtime = null
        runtimeOrigin = null
        if (!preferences.edit().putString(KEY_SERVICE_ORIGIN, normalized).commit()) {
            throw IllegalStateException("Unable to persist service origin")
        }
        if (
            foreground &&
            preferences.getBoolean(KEY_MESSAGING_ENABLED, false) &&
            identityRepository.current() != null
        ) {
            requireRuntime().startMessaging()
        }
    }

    fun initializeIdentity() = launchOperation("Local identity is ready") {
        val existing = runtime
        if (existing != null) {
            existing.initializeIdentity()
        } else {
            processGate.localTrustMutation(localTrustOwner) { identityRepository.loadOrCreate() }
        }
    }

    fun prepareForAcceptance(onPrepared: () -> Unit = {}) =
        launchOperation("Secure messaging is ready", onSuccess = onPrepared) {
        requireRuntime().prepareForAcceptance()
    }

    fun createInvite() = launchOperation("Invite created and creator bootstrap is ready") {
        requireRuntime().createInvite()
    }

    fun redeemAndEstablish(inviteUri: String, onJoined: () -> Unit = {}) =
        launchOperation("Secure contact paired", onSuccess = onJoined) {
        if (inviteUri.isBlank()) throw IllegalArgumentException("Invite URI is required")
        requireRuntime().redeemAndEstablish(inviteUri.trim())
    }

    fun claimAndEstablish(inviteUri: String) = launchOperation("Inbound M3 session and contact are established") {
        if (inviteUri.isBlank()) throw IllegalArgumentException("Invite URI is required")
        requireRuntime().claimAndEstablish(inviteUri.trim())
    }

    fun selectContact(peerIdentityId: String, onSelected: () -> Unit = {}) =
        launchOperation("Contact selected", onSuccess = onSelected) {
        synchronized(processGate) {
            clearEphemeralVoiceQr()
            val owner = requireOwnerIdentityId()
            val peer = decodeM45IdentityId(peerIdentityId)
            val exists = contactState.contacts(owner).any { it.identityId.contentEquals(peer) }
            if (!exists) throw IllegalArgumentException("Selected contact is not pinned locally")
            if (!preferences.edit().putString(KEY_SELECTED_PEER, peerIdentityId).commit()) {
                throw IllegalStateException("Unable to persist selected contact")
            }
        }
    }

    fun startMessaging() = launchOperation("Messaging transport started") {
        requireRuntime().startMessaging()
        if (!preferences.edit().putBoolean(KEY_MESSAGING_ENABLED, true).commit()) {
            requireRuntime().stopMessaging()
            throw IllegalStateException("Unable to persist messaging state")
        }
    }

    fun stopMessaging() = launchOperation("Messaging transport stopped", requiresReadyStorage = false) {
        runtime?.stopMessaging()
        if (!preferences.edit().putBoolean(KEY_MESSAGING_ENABLED, false).commit()) {
            throw IllegalStateException("Unable to persist messaging state")
        }
    }

    fun sendText(expectedPeer: String, text: String, onStaged: () -> Unit = {}) =
        launchOperation("Message staged for durable delivery", onSuccess = onStaged) {
            synchronized(processGate) {
                val peer = requireSelectedPeer(expectedPeer)
                requireRuntime().sendText(peer, text)
            }
        }

    /**
     * These three explicit local UI gestures form an offline challenge / signature /
     * proof flow. None of them starts a call or probes an M4 text-only client.
     */
    fun dialVoice(expectedPeer: String) = launchOperation("Voice call requested") {
        check(foreground)
        val peer = requireSelectedPeer(expectedPeer)
        requireRuntime().dialVoice(peer)
    }

    fun actVoice(key: VoiceCallKey, kind: VoiceCallEventKind) =
        launchOperation("Voice action requested") {
            if (kind == VoiceCallEventKind.LOCAL_ACCEPT) check(foreground)
            requireRuntime().actVoice(key, kind)
        }

    fun issueVoiceCapabilityChallenge(expectedPeer: String) = launchOperation("Voice capability challenge ready to share") {
        localTrustMutation {
            val peer = requireSelectedPeer(expectedPeer)
            val challenge = voiceCapability.issueChallengeQr(peer)
            ephemeralVoiceChallenge = challenge
            ephemeralVoiceProof = null
            ephemeralVoicePeerId = encodePeerId(peer)
        }
    }

    fun approveAndSignVoiceCapabilityChallenge(expectedPeer: String, qr: String, onSigned: () -> Unit = {}) =
        launchOperation("Signed voice capability proof ready to share", onSuccess = onSigned) {
            localTrustMutation {
                val peer = requireSelectedPeer(expectedPeer)
                val proof = voiceCapability.approveAndSignChallengeQr(peer, qr.trim())
                ephemeralVoiceChallenge = null
                ephemeralVoiceProof = proof
                ephemeralVoicePeerId = encodePeerId(peer)
            }
        }

    fun approveAndImportVoiceCapabilityProof(expectedPeer: String, qr: String, onImported: () -> Unit = {}) =
        launchOperation("Pinned voice capability proof accepted", onSuccess = onImported) {
            localTrustMutation {
                val peer = requireSelectedPeer(expectedPeer)
                voiceCapability.approveAndImportProofQr(peer, qr.trim())
                clearEphemeralVoiceQr()
            }
        }

    fun revokeVoiceCapability(peerIdentityId: String, onReset: () -> Unit = {}) =
        launchOperation("Local call approval and pending challenge cleared", onSuccess = onReset, requiresReadyStorage = false) {
            // No service origin, healthy transport or active runtime is required
            // for explicit local denial. Serialize with grants and WSS callbacks.
            processGate.localRevocation {
                val currentPeer = requireSelectedPeer(peerIdentityId)
                voiceCapability.revokeLocalCapability(currentPeer)
                clearEphemeralVoiceQr()
                voiceConsentResetEpoch++
            }
        }

    fun activateLegacySessionStorage(finishRetirement: Boolean = false) =
        launchOperation("Session storage ready; start secure messaging when ready", requiresReadyStorage = false) {
            check(foreground) { "Storage upgrade requires a foreground confirmation" }
            processGate.localTrustMutation(localTrustOwner) {
                check(runtime == null) { "Close the runtime before storage upgrade" }
                val storage = requireNotNull(M5SessionStorage.forCandidate(appContext))
                val requiredStatus = if (finishRetirement) M5SessionSetupStatus.RETIREMENT_REQUIRED
                else M5SessionSetupStatus.UPGRADE_REQUIRED
                check(storage.setupStatus() == requiredStatus) {
                    "No eligible confirmed storage operation"
                }
                check(preferences.edit().putBoolean(KEY_MESSAGING_ENABLED, false).commit()) {
                    "Unable to disable automatic messaging start"
                }
                storage.activateLegacy(finishRetirement)
                clearEphemeralVoiceQr()
            }
        }

    fun recoverLocalIdentity() {
        val confirmedEpoch = state.voiceUiEpoch
        launchOperation(
            "Local recovery completed; force-stop and reopen Kenato before setup",
            requiresReadyStorage = false,
            allowedDuringRecovery = true,
        ) {
            check(voiceCandidate && foreground && state.voiceUiEpoch == confirmedEpoch) {
                "Recovery requires a current foreground confirmation"
            }
            val status = buildSnapshot().sessionSetupStatus
            check(status == M5SessionSetupStatus.RECOVERY_REQUIRED || status == M5SessionSetupStatus.RETIREMENT_REQUIRED) {
                "No eligible storage recovery"
            }
            check(runtime == null) { "Force-stop and reopen Kenato before recovery" }
            processGate.recoverConfirmed {
                clearEphemeralVoiceQr()
                voiceConsentResetEpoch++
                try {
                    KeyFirstRecovery(M5IdentityRecoveryStorage(appContext), processGate::requireStorageLease).executeConfirmed()
                } catch (error: Exception) {
                    throw IllegalStateException("Local recovery incomplete; storage remains blocked", error)
                }
            }
        }
    }

    fun refresh() = launchOperation("State refreshed", requiresReadyStorage = false, allowedDuringRecovery = true) { }

    fun clearDiagnostics() = launchOperation("Local diagnostic journal cleared", requiresReadyStorage = false) {
        check(diagnosticJournal.clear()) { "Unable to clear local diagnostic journal" }
    }

    override fun close() {
        foreground = false
        mainHandler.removeCallbacks(pollRunnable)
        worker.execute {
            runCatching { runtime?.close() }
            runtime = null
        }
        worker.shutdown()
    }

    private fun launchOperation(
        notice: String,
        onSuccess: () -> Unit = {},
        requiresReadyStorage: Boolean = true,
        allowedDuringRecovery: Boolean = false,
        operation: () -> Unit,
    ) {
        if (state.busy || activeOperationTicket != null) return
        check(nextOperationTicket < Long.MAX_VALUE) { "UI operation ticket exhausted" }
        val ticket = ++nextOperationTicket
        activeOperationTicket = ticket
        val requestEpoch = state.voiceUiEpoch
        state = state.copy(busy = true, notice = null, error = null)
        worker.execute {
            try {
                val admittedOperation = {
                    processGate.requireStorageLease()
                    if (!allowedDuringRecovery) processGate.requireRecoveryIdle()
                    check(!requiresReadyStorage || sessionSetupStatus() == M5SessionSetupStatus.READY) {
                        "Session storage requires explicit upgrade or recovery"
                    }
                    operation()
                }
                // Serialize candidate controller mutations with destructive recovery,
                // including separate Activity workers and offline local trust actions.
                if (voiceCandidate) synchronized(processGate) { admittedOperation() }
                else admittedOperation()
                val snapshot = buildSnapshot().copy(voiceUiEpoch = requestEpoch)
                val completedResetEpoch = voiceConsentResetEpoch
                mainHandler.post {
                    finishOperation(
                        ticket, requestEpoch, snapshot, completedResetEpoch,
                        notice, null, onSuccess,
                    )
                }
            } catch (error: Exception) {
                val attemptedSnapshot = if (error is M45StorageLeaseUnavailableException) null else {
                    runCatching { buildSnapshot().copy(voiceUiEpoch = requestEpoch) }
                }
                val leaseError = (error as? M45StorageLeaseUnavailableException)
                    ?: (attemptedSnapshot?.exceptionOrNull() as? M45StorageLeaseUnavailableException)
                val message = userError(leaseError ?: error)
                val snapshot = if (leaseError != null) {
                    clearEphemeralVoiceQr()
                    M5VoiceUiSnapshotGuard.storageUnavailable(
                        M45AcceptanceUiState(
                            voiceUiEpoch = requestEpoch,
                            voiceConsentResetEpoch = voiceConsentResetEpoch,
                        ),
                        message,
                    )
                } else attemptedSnapshot?.getOrNull()
                val completedResetEpoch = voiceConsentResetEpoch
                mainHandler.post {
                    finishOperation(
                        ticket, requestEpoch, snapshot, completedResetEpoch,
                        null, message, onSuccess,
                    )
                }
            }
        }
    }

    private fun finishOperation(
        ticket: Long,
        requestEpoch: Long,
        snapshot: M45AcceptanceUiState?,
        completedResetEpoch: Long,
        notice: String?,
        error: String?,
        onSuccess: () -> Unit,
    ) {
        if (activeOperationTicket != ticket) return
        activeOperationTicket = null
        if (state.voiceUiEpoch != requestEpoch) {
            // The old operation really ended, but its snapshot, proof, notice
            // and error belong to a previous foreground and must be discarded.
            state = M5VoiceUiSnapshotGuard.settleStaleOperation(
                M5VoiceUiSnapshotGuard.carryConsentResetEpoch(state, completedResetEpoch),
                requestEpoch, ticket, ticket,
            )
            if (foreground) refreshSilently()
        } else if (snapshot != null) {
            applySnapshot(snapshot, notice = notice, error = error)
            if (error == null && foreground) onSuccess()
        } else {
            // A successful reset may precede a failed snapshot build. In that
            // case the picker/QR fence must survive the display error as well.
            state = M5VoiceUiSnapshotGuard.carryConsentResetEpoch(
                state.copy(busy = false, notice = null, error = error),
                completedResetEpoch,
            )
        }
    }

    private fun refreshSilently() {
        if (!silentRefreshInFlight.compareAndSet(false, true)) return
        val requestEpoch = state.voiceUiEpoch
        worker.execute {
            val result = runCatching { buildSnapshot().copy(voiceUiEpoch = requestEpoch) }
            if (result.exceptionOrNull() is M45StorageLeaseUnavailableException) clearEphemeralVoiceQr()
            mainHandler.post {
                silentRefreshInFlight.set(false)
                if (M5VoiceUiSnapshotGuard.mayApplyForegroundRefresh(state, requestEpoch)) {
                    result.onSuccess { snapshot -> applySnapshot(snapshot) }
                        .onFailure { error ->
                            if (error is M45StorageLeaseUnavailableException) {
                                state = M5VoiceUiSnapshotGuard.storageUnavailable(state, userError(error))
                            }
                        }
                }
            }
        }
    }

    private fun <T> localTrustMutation(action: () -> T): T {
        val existing = runtime
        return if (existing != null) existing.localTrustMutation(action)
        else processGate.localTrustMutation(localTrustOwner, action)
    }

    private fun transportState(): MessagingWssState =
        if (processGate.isPoisoned()) MessagingWssState.FAILED
        else runtime?.messagingState() ?: MessagingWssState.STOPPED

    private fun sessionSetupStatus(): M5SessionSetupStatus =
        if (voiceCandidate && processGate.recoveryBlocked()) M5SessionSetupStatus.RECOVERY_REQUIRED
        else M5SessionStorage.forCandidate(appContext)?.setupStatus() ?: M5SessionSetupStatus.READY

    private fun requireRuntime(): M45AcceptanceRuntime {
        val origin = M45ServiceOrigin.parse(
            preferences.getString(KEY_SERVICE_ORIGIN, "").orEmpty(),
        )
        val normalized = origin.toString()
        if (runtime == null || runtimeOrigin != normalized) {
            runtime?.close()
            runtime = M45AcceptanceRuntime.create(appContext, origin) { foreground }
            runtimeOrigin = normalized
        }
        return checkNotNull(runtime)
    }

    private fun requireOwnerIdentityId(): ByteArray {
        val identity = identityRepository.current()
            ?: throw IllegalStateException("Initialize the local identity first")
        return decodeM45IdentityId(identity.identityId)
    }

    private fun requireSelectedPeer(expectedPeer: String): ByteArray =
        requireM45SelectedPeer(expectedPeer, selectedPeerBytes())

    private fun selectedPeerBytes(): ByteArray {
        val owner = requireOwnerIdentityId()
        val localContacts = contactState.contacts(owner)
        val encoded = preferences.getString(KEY_SELECTED_PEER, null)
            ?: localContacts.firstOrNull()?.identityId?.let {
                Base64.getUrlEncoder().withoutPadding().encodeToString(it)
            }
            ?: throw IllegalStateException("Select a contact first")
        val peer = decodeM45IdentityId(encoded)
        if (localContacts.none { it.identityId.contentEquals(peer) }) {
            throw IllegalStateException("Selected contact is no longer pinned locally")
        }
        return peer
    }

    private fun encodePeerId(value: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(value)

    private fun clearEphemeralVoiceQr() {
        ephemeralVoiceChallenge = null
        ephemeralVoiceProof = null
        ephemeralVoicePeerId = null
    }

    private fun buildSnapshot(): M45AcceptanceUiState = synchronized(processGate) {
        processGate.requireStorageLease()
        if (voiceCandidate && processGate.recoveryBlocked()) {
            return@synchronized M45AcceptanceUiState(
                sessionSetupStatus = M5SessionSetupStatus.RECOVERY_REQUIRED,
                recoveryRestartRequired = processGate.restartRequiredAfterRecovery(),
                messagingState = MessagingWssState.FAILED,
                voiceConsentResetEpoch = voiceConsentResetEpoch,
            )
        }
        val origin = preferences.getString(KEY_SERVICE_ORIGIN, "").orEmpty()
        val setup = sessionSetupStatus()
        val identity = try {
            identityRepository.current()
        } catch (error: Exception) {
            if (!voiceCandidate) throw error
            return@synchronized M45AcceptanceUiState(
                sessionSetupStatus = M5SessionSetupStatus.RECOVERY_REQUIRED,
                messagingState = MessagingWssState.FAILED,
                voiceConsentResetEpoch = voiceConsentResetEpoch,
            )
        }
        if (setup != M5SessionSetupStatus.READY) {
            return@synchronized M45AcceptanceUiState(
                serviceOrigin = origin,
                identityId = identity?.identityId,
                sessionSetupStatus = setup,
                messagingState = MessagingWssState.FAILED,
                voiceConsentResetEpoch = voiceConsentResetEpoch,
            )
        }
        if (identity == null) {
            return@synchronized M45AcceptanceUiState(
                serviceOrigin = origin,
                voiceConsentResetEpoch = voiceConsentResetEpoch,
                messagingEnabled = preferences.getBoolean(KEY_MESSAGING_ENABLED, false),
                messagingState = transportState(),
                diagnostics = diagnosticJournal.snapshot(),
            )
        }

        val owner = decodeM45IdentityId(identity.identityId)
        val now = Instant.now().epochSecond
        val pendingInvites = contactState.pendingInvites(owner, now).map { pending ->
            InviteUriCodec.encode(
                M2InviteDescriptor(
                    creatorIdentityId = pending.creatorIdentityId,
                    token = pending.token,
                    signature = pending.signature,
                ),
            )
        }
        val encoder = Base64.getUrlEncoder().withoutPadding()
        val contacts = contactState.contacts(owner).map { contact ->
            M45UiContact(
                localId = encoder.encodeToString(contact.localId),
                peerIdentityId = encoder.encodeToString(contact.identityId),
            )
        }

        val persistedPeer = preferences.getString(KEY_SELECTED_PEER, null)
        val selectedPeer = persistedPeer?.takeIf { candidate ->
            runCatching {
                val decoded = decodeM45IdentityId(candidate)
                contacts.any { it.peerIdentityId == candidate } &&
                    !decoded.contentEquals(owner)
            }.getOrDefault(false)
        } ?: contacts.firstOrNull()?.peerIdentityId

        // Transport ownership must not hide a successful local consent reset.
        // Do not construct or access a competing/closed runtime just to render
        // a local snapshot. The gate is held for the complete read below.
        val canReadConversation = runtime?.canReadConversation()
            ?: processGate.isAvailable(localTrustOwner)
        val messages = if (selectedPeer != null && origin.isNotBlank() && canReadConversation) {
            val peer = decodeM45IdentityId(selectedPeer)
            requireRuntime().conversation(peer).messages.map { message ->
                M45UiMessage(
                    messageId = message.messageId,
                    direction = message.direction,
                    deliveryState = message.deliveryState,
                    sentAtEpochSeconds = message.sentAtEpochSeconds,
                    text = message.text,
                )
            }
        } else {
            emptyList()
        }

        val selectedVoicePeer = selectedPeer?.let(::decodeM45IdentityId)
        // A damaged/invalidated M5 Keystore key may revoke local voice consent.
        // It MUST NOT break the unrelated M4 text acceptance screen/transport.
        // Fail closed for M5: show unconfirmed; signing/import still validates normally.
        val confirmedVoice = selectedVoicePeer?.let { peer ->
            M5VoiceUiSnapshotGuard.confirmedOrUnavailable {
                voiceCapability.isConfirmed(owner, peer)
            }
        } ?: false
        val showVoiceQr = foreground && ephemeralVoicePeerId == selectedPeer

        M45AcceptanceUiState(
            serviceOrigin = origin,
            identityId = identity.identityId,
            pendingInvites = pendingInvites,
            contacts = contacts,
            selectedPeerIdentityId = selectedPeer,
            messagingEnabled = preferences.getBoolean(KEY_MESSAGING_ENABLED, false),
            messagingState = transportState(),
            messages = messages,
            diagnostics = diagnosticJournal.snapshot(),
            voiceChallengeQr = ephemeralVoiceChallenge.takeIf { showVoiceQr },
            voiceProofQr = ephemeralVoiceProof.takeIf { showVoiceQr },
            voiceCapabilityConfirmed = confirmedVoice,
            voiceCall = runtime?.voiceSnapshot().takeIf { foreground },
            voiceFailed = foreground && runtime?.voiceFailed() == true,
            voiceUiEpoch = state.voiceUiEpoch,
            voiceConsentResetEpoch = voiceConsentResetEpoch,
        )
    }

    private fun applySnapshot(
        snapshot: M45AcceptanceUiState,
        notice: String? = state.notice,
        error: String? = state.error.takeUnless { state.storageUnavailable },
    ) {
        // Work on the serialized worker may produce a snapshot *before* background or a
        // contact change, then post it *after* the UI has resumed. The epoch can only
        // advance on the UI thread: stale callbacks must never resurrect a shareable QR.
        state = M5VoiceUiSnapshotGuard.redactStaleProofs(
            current = state,
            incoming = snapshot.copy(busy = false, notice = notice, error = error),
            foreground = foreground,
        )
    }

    private fun userError(error: Throwable): String {
        val message = error.message
            ?.replace(Regex("\\s+"), " ")
            ?.take(MAX_ERROR_CHARS)
            ?.takeIf { it.isNotBlank() }
        return if (message == null) {
            error.javaClass.simpleName
        } else {
            "${error.javaClass.simpleName}: $message"
        }
    }

    private companion object {
        const val PREFERENCES_NAME = "kenato_m45_acceptance_v1"
        const val KEY_SERVICE_ORIGIN = "service_origin"
        const val KEY_MESSAGING_ENABLED = "messaging_enabled"
        const val KEY_SELECTED_PEER = "selected_peer"
        const val POLL_INTERVAL_MILLIS = 2_000L
        const val MAX_ERROR_CHARS = 240
    }
}

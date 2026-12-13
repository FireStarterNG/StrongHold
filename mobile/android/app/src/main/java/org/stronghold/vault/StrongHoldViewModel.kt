package org.stronghold.vault

import android.app.ActivityManager
import android.app.Application
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.IntentSender
import android.graphics.Bitmap
import android.net.Uri
import android.os.PersistableBundle
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.provider.MediaStore
import android.system.Os
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.FileNotFoundException
import java.io.FileOutputStream

sealed interface ActiveItemDetail {
    val summary: VaultItemSummary

    data class NoteDetail(
        override val summary: VaultItemSummary,
        val markdownBody: String
    ) : ActiveItemDetail

    data class CredentialDetail(
        override val summary: VaultItemSummary,
        val credential: CredentialPayload
    ) : ActiveItemDetail

    data class PhotoDetail(
        override val summary: VaultItemSummary,
        val bitmap: Bitmap?,
        val byteLength: Int
    ) : ActiveItemDetail

    data class DocumentDetail(
        override val summary: VaultItemSummary,
        val isPdf: Boolean,
        val pdfSession: InRamPdfSession?,
        val currentPageBitmap: Bitmap?,
        val currentPageIndex: Int,
        val totalPages: Int,
        val textPreview: String
    ) : ActiveItemDetail

    data class LargeFileDetail(
        override val summary: VaultItemSummary,
        val chunkCount: Int,
        val headerPreview: String,
        val verifiedBlake3Hex: String? = null,
        val verifyingIntegrity: Boolean = false
    ) : ActiveItemDetail
}

data class NoteEditorDraft(
    val existingId: String? = null,
    val title: String = "",
    val subtitle: String = "",
    val tagsCsv: String = "",
    val body: String = ""
)

data class CredentialEditorDraft(
    val existingId: String? = null,
    val title: String = "",
    val username: String = "",
    val secret: String = "",
    val url: String = "",
    val notes: String = "",
    val tagsCsv: String = ""
)

data class StrongHoldUiState(
    val ready: Boolean = false,
    val busy: Boolean = false,
    val status: VaultStatusUi = VaultStatusUi(),
    val siliconTier: SiliconSecurityTier = SiliconSecurityTier.HARDWARE_TEE,
    val biometricTrapArmed: Boolean = false,
    val usbDataConnected: Boolean = false,
    val moveIntoVaultEnabled: Boolean = false,
    val pendingSourceDeleteIntentSender: IntentSender? = null,
    val searchQuery: String = "",
    val selectedCategory: VaultItemKind? = null,
    val items: List<VaultItemSummary> = emptyList(),
    val activeDetail: ActiveItemDetail? = null,
    val noteEditorDraft: NoteEditorDraft? = null,
    val credentialEditorDraft: CredentialEditorDraft? = null,
    val clipboardCountdownSec: Int = 0,
    val pendingExportBytes: ByteArray? = null,
    val transferProgress: Float? = null,
    val transferLabel: String? = null,
    val pendingLockNotice: String? = null,
    val transientMessage: String? = null,
    val errorMessage: String? = null
)

private data class PreReadUriMetadata(
    val displayName: String,
    val mimeType: String,
    val declaredSize: Long?,
    val preLastModified: Long?,
    val documentFlags: Int?
)

private data class StreamImportOutcome(
    val dispatch: DispatchResult,
    val streamedBytes: Long = 0L,
    val effectiveMove: Boolean = false,
    val downgradeNotice: String? = null,
    val documentFlags: Int = 0,
    val postSize: Long? = null,
    val postLastModified: Long? = null
)

private data class PendingStreamExportRequest(
    val itemId: String,
    val moveOut: Boolean
)

private data class PendingMediaDeleteRequest(
    val itemId: String,
    val sourceUri: Uri,
    val startEpoch: Long
)

class StrongHoldViewModel(application: Application) : AndroidViewModel(application) {

    companion object {
        const val MAX_STREAM_FILE_BYTES: Long = 2L * 1024L * 1024L * 1024L // 2 GiB
        const val MAX_PHOTO_EXIF_BYTES: Long = 64L * 1024L * 1024L // 64 MiB
        const val MAX_IN_RAM_PREVIEW_BYTES: Long = 48L * 1024L * 1024L // 48 MiB
        private const val STREAM_IO_BUFFER_BYTES: Int = 1024 * 1024 // 1 MiB reusable buffer
    }

    private val appContext: Context = application.applicationContext
    private val enclave = HardwareEnclaveCustody(appContext)
    private val _uiState = MutableStateFlow(StrongHoldUiState())
    val uiState: StateFlow<StrongHoldUiState> = _uiState.asStateFlow()

    private val forensicLifecycle = CounterForensicLifecycle(
        context = appContext,
        onZeroized = {
            zeroizeAndResetSession()
        }
    )

    private var clipboardClearJob: Job? = null
    private var copiedSecretActive: Boolean = false
    private val uiEpoch = java.util.concurrent.atomic.AtomicLong(0L)
    @Volatile
    private var pendingStreamExport: PendingStreamExportRequest? = null
    @Volatile
    private var pendingImportPassphrase: String? = null
    @Volatile
    private var pendingMediaDelete: PendingMediaDeleteRequest? = null
    @Volatile
    private var pendingDocumentImportMoveRequested: Boolean = false
    @Volatile
    private var activeMoveInterruptWarning: String? = null

    private val draftBufferLock = Any()
    private var noteBodyChars: CharArray? = null
    private var credSecretChars: CharArray? = null
    private var credNotesChars: CharArray? = null

    init {
        forensicLifecycle.start()
        viewModelScope.launch {
            forensicLifecycle.usbDataConnected.collect { usbActive ->
                _uiState.update { it.copy(usbDataConnected = usbActive) }
            }
        }
        initializeEngine()
    }

    fun beginSystemDocumentPickerFlow() {
        forensicLifecycle.beginSystemDocumentPickerFlow()
    }

    fun endSystemDocumentPickerFlow() {
        forensicLifecycle.endSystemDocumentPickerFlow()
    }

    fun setTransferActive(active: Boolean) {
        forensicLifecycle.setTransferActive(active)
    }

    fun recordUserInteraction() {
        forensicLifecycle.recordUserInteraction()
    }

    fun onActivityStarted() {
        forensicLifecycle.onActivityStarted()
    }

    fun onActivityStopped(isChangingConfigurations: Boolean) {
        forensicLifecycle.onActivityStopped(isChangingConfigurations)
    }

    fun triggerManualLock() {
        forensicLifecycle.triggerImmediateZeroize("manual_lock")
    }

    fun requestPhotoImport(onLaunchPicker: () -> Unit) {
        if (_uiState.value.busy) return
        pendingDocumentImportMoveRequested = false
        beginSystemDocumentPickerFlow()
        onLaunchPicker()
    }

    fun requestDocumentImport(onLaunchPicker: (moveRequested: Boolean) -> Unit) {
        if (_uiState.value.busy) return
        val moveRequested = _uiState.value.moveIntoVaultEnabled
        pendingDocumentImportMoveRequested = moveRequested
        beginSystemDocumentPickerFlow()
        onLaunchPicker(moveRequested)
    }

    fun consumePendingDocumentImportMoveRequested(): Boolean {
        val captured = pendingDocumentImportMoveRequested
        pendingDocumentImportMoveRequested = false
        return captured
    }

    fun openNoteEditor(existingSummary: VaultItemSummary? = null, initialBody: String = "") {
        recordUserInteraction()
        replaceDraftBuffer(isNote = true, bodyOrSecret = initialBody, extraNotes = null)
        _uiState.update {
            it.copy(
                noteEditorDraft = NoteEditorDraft(
                    existingId = existingSummary?.id,
                    title = existingSummary?.title.orEmpty(),
                    subtitle = existingSummary?.subtitle.orEmpty(),
                    tagsCsv = existingSummary?.tags?.joinToString(", ").orEmpty(),
                    body = initialBody
                )
            )
        }
    }

    fun updateNoteEditorDraft(draft: NoteEditorDraft) {
        recordUserInteraction()
        replaceDraftBuffer(isNote = true, bodyOrSecret = draft.body, extraNotes = null)
        _uiState.update { st ->
            if (!st.status.unlocked) st else st.copy(noteEditorDraft = draft)
        }
    }

    fun dismissNoteEditor() {
        recordUserInteraction()
        scrubDraftCharBuffers()
        _uiState.update { it.copy(noteEditorDraft = null) }
    }

    fun commitNoteEditorDraft() {
        recordUserInteraction()
        val draft = _uiState.value.noteEditorDraft ?: return
        scrubDraftCharBuffers()
        _uiState.update { it.copy(noteEditorDraft = null) }
        saveNote(
            existingId = draft.existingId,
            title = draft.title,
            subtitle = draft.subtitle,
            tagsCsv = draft.tagsCsv,
            markdown = draft.body
        )
    }

    fun openCredentialEditor(
        existingSummary: VaultItemSummary? = null,
        initialCredential: CredentialPayload = CredentialPayload(username = "", secret = "")
    ) {
        recordUserInteraction()
        replaceDraftBuffer(
            isNote = false,
            bodyOrSecret = initialCredential.secret,
            extraNotes = initialCredential.notes
        )
        _uiState.update {
            it.copy(
                credentialEditorDraft = CredentialEditorDraft(
                    existingId = existingSummary?.id,
                    title = existingSummary?.title.orEmpty(),
                    username = initialCredential.username,
                    secret = initialCredential.secret,
                    url = initialCredential.url,
                    notes = initialCredential.notes,
                    tagsCsv = existingSummary?.tags?.joinToString(", ").orEmpty()
                )
            )
        }
    }

    fun updateCredentialEditorDraft(draft: CredentialEditorDraft) {
        recordUserInteraction()
        replaceDraftBuffer(
            isNote = false,
            bodyOrSecret = draft.secret,
            extraNotes = draft.notes
        )
        _uiState.update { st ->
            if (!st.status.unlocked) st else st.copy(credentialEditorDraft = draft)
        }
    }

    fun dismissCredentialEditor() {
        recordUserInteraction()
        scrubDraftCharBuffers()
        _uiState.update { it.copy(credentialEditorDraft = null) }
    }

    fun commitCredentialEditorDraft() {
        recordUserInteraction()
        val draft = _uiState.value.credentialEditorDraft ?: return
        scrubDraftCharBuffers()
        _uiState.update { it.copy(credentialEditorDraft = null) }
        saveCredential(
            existingId = draft.existingId,
            title = draft.title,
            tagsCsv = draft.tagsCsv,
            credential = CredentialPayload(
                username = draft.username,
                secret = draft.secret,
                url = draft.url,
                notes = draft.notes
            )
        )
    }

    private fun replaceDraftBuffer(isNote: Boolean, bodyOrSecret: String, extraNotes: String?) {
        synchronized(draftBufferLock) {
            if (isNote) {
                noteBodyChars?.fill('\u0000')
                noteBodyChars = bodyOrSecret.toCharArray()
            } else {
                credSecretChars?.fill('\u0000')
                credNotesChars?.fill('\u0000')
                credSecretChars = bodyOrSecret.toCharArray()
                credNotesChars = extraNotes?.toCharArray()
            }
        }
    }

    private fun scrubDraftCharBuffers() {
        synchronized(draftBufferLock) {
            noteBodyChars?.fill('\u0000')
            noteBodyChars = null
            credSecretChars?.fill('\u0000')
            credSecretChars = null
            credNotesChars?.fill('\u0000')
            credNotesChars = null
        }
    }

    private fun bumpEpochAndZeroize(): Long {
        val next = uiEpoch.incrementAndGet()
        StrongHoldBridge.zeroizeNow()
        return next
    }

    private fun postLockInterruptedNotice(notice: String) {
        _uiState.update { st ->
            st.copy(pendingLockNotice = notice)
        }
    }

    fun setPendingImportPassphrase(passphrase: String?) {
        pendingImportPassphrase = passphrase
    }

    fun consumePendingImportPassphrase(): String? {
        val pass = pendingImportPassphrase
        pendingImportPassphrase = null
        return pass
    }

    fun setMoveIntoVaultEnabled(enabled: Boolean) {
        _uiState.update { it.copy(moveIntoVaultEnabled = enabled) }
    }

    private fun initializeEngine() {
        val startEpoch = uiEpoch.get()
        viewModelScope.launch {
            val (initRes, tier, bioArmed, expectedEpoch) = withContext(Dispatchers.IO) {
                var epochAfterInit = startEpoch
                val rootPath = appContext.noBackupFilesDir.absolutePath
                val (k0, k1) = enclave.unwrapSlotSecretsBase64()
                var res = StrongHoldBridge.initStorage(rootPath, k0, k1)
                val dir = res.hardwareDirective
                if (dir is HardwareDirectiveUi.RotateAliasToChaff) {
                    val opId = dir.opId
                    if (opId.isNullOrBlank()) {
                        epochAfterInit = bumpEpochAndZeroize()
                        res = DispatchResult(ok = false, error = "duress_op_id_required")
                    } else if (enclave.rotateAliasToChaff(dir.aliasIndex)) {
                        val confirmed = StrongHoldBridge.confirmDuressShred(opId)
                        if (confirmed.ok) {
                            res = confirmed
                        } else {
                            epochAfterInit = bumpEpochAndZeroize()
                            res = confirmed
                        }
                    } else {
                        epochAfterInit = bumpEpochAndZeroize()
                        res = DispatchResult(ok = false, error = "silicon_key_destroy_failed")
                    }
                }
                InitOutcome(res, enclave.detectSiliconTier(), enclave.isBiometricTrapConfigured(), epochAfterInit)
            }
            if (uiEpoch.get() != expectedEpoch) {
                bumpEpochAndZeroize()
                _uiState.update { it.copy(ready = true, siliconTier = tier, biometricTrapArmed = bioArmed) }
                return@launch
            }
            _uiState.update {
                it.copy(
                    ready = true,
                    status = initRes.status ?: VaultStatusUi(),
                    siliconTier = tier,
                    biometricTrapArmed = bioArmed,
                    errorMessage = if (!initRes.ok) initRes.error else null
                )
            }
        }
    }

    private data class InitOutcome(
        val res: DispatchResult,
        val tier: SiliconSecurityTier,
        val bioArmed: Boolean,
        val expectedEpoch: Long
    )

    private data class AuthOutcome(
        val res: DispatchResult,
        val items: List<VaultItemSummary>,
        val expectedEpoch: Long
    )

    fun dismissMessages() {
        _uiState.update {
            it.copy(
                transientMessage = null,
                errorMessage = null,
                pendingLockNotice = null
            )
        }
    }

    /**
     * Immediate counter-forensic RAM key zeroization + single-fsync batch stream-chunk shred
     * invoked by manual Lock, USB attach, screen-off, ADB toggle, backgrounding, picker grace expiry,
     * `onCleared()`, or 120s timeout. Always bumps `uiEpoch` BEFORE `StrongHoldBridge.zeroizeNow()`.
     */
    fun zeroizeAndResetSession(refreshStatusAsync: Boolean = true) {
        val lockEpoch = bumpEpochAndZeroize()
        val interruptedMediaDelete = pendingMediaDelete
        val interruptedMoveWarning = activeMoveInterruptWarning
        pendingStreamExport = null
        pendingImportPassphrase = null
        pendingMediaDelete = null
        pendingDocumentImportMoveRequested = false
        activeMoveInterruptWarning = null
        scrubDraftCharBuffers()
        closeActiveDetailResources()
        scrubClipboardImmediate()
        val bioArmed = runCatching { enclave.isBiometricTrapConfigured() }.getOrDefault(false)
        _uiState.update { current ->
            current.pendingExportBytes?.fill(0)
            val preservedNotice = current.pendingLockNotice
                ?: interruptedMoveWarning
                ?: if (interruptedMediaDelete != null) {
                    "Vault locked before system media deletion finished — original source was not confirmed removed."
                } else {
                    null
                }
            current.copy(
                busy = false,
                status = current.status.copy(
                    unlocked = false,
                    itemCount = 0,
                    pqKemFingerprintHex = null,
                    pqKemPublicKeyB64 = null
                ),
                biometricTrapArmed = bioArmed,
                pendingSourceDeleteIntentSender = null,
                items = emptyList(),
                activeDetail = null,
                noteEditorDraft = null,
                credentialEditorDraft = null,
                pendingExportBytes = null,
                transferProgress = null,
                transferLabel = null,
                pendingLockNotice = preservedNotice,
                transientMessage = null,
                errorMessage = null,
                searchQuery = "",
                selectedCategory = null
            )
        }
        if (refreshStatusAsync) {
            viewModelScope.launch(Dispatchers.IO) {
                val st = StrongHoldBridge.status()
                if (uiEpoch.get() != lockEpoch) return@launch
                if (st.ok && st.status != null) {
                    _uiState.update {
                        if (uiEpoch.get() != lockEpoch) it else it.copy(status = st.status)
                    }
                }
            }
        }
    }

    fun lockAndZeroizeImmediate() {
        zeroizeAndResetSession(refreshStatusAsync = true)
    }

    fun lockVault() {
        zeroizeAndResetSession(refreshStatusAsync = true)
    }

    fun provisionVault(
        primaryPassphrase: String,
        duressPassphrase: String?,
        armBiometricTrap: Boolean,
        seedSampleDecoy: Boolean
    ) {
        if (primaryPassphrase.length < 4) {
            _uiState.update { it.copy(errorMessage = "Primary passphrase must be at least 4 characters.") }
            return
        }
        if (!duressPassphrase.isNullOrEmpty() && duressPassphrase == primaryPassphrase) {
            _uiState.update { it.copy(errorMessage = "Duress passphrase must differ from Primary passphrase.") }
            return
        }

        val startEpoch = uiEpoch.get()
        _uiState.update { it.copy(busy = true, errorMessage = null, transientMessage = null) }
        viewModelScope.launch {
            val lowRam = isLowRamDevice()
            val outcome = withContext(Dispatchers.IO) {
                val secrets = enclave.provisionSecrets(armBiometricTrap)
                val res = StrongHoldBridge.provision(
                    primaryPassphrase = primaryPassphrase,
                    duressPassphrase = duressPassphrase?.takeIf { it.isNotEmpty() },
                    armBiometricDuress = armBiometricTrap,
                    seedSampleDecoy = seedSampleDecoy,
                    hwK0B64 = secrets.k0B64,
                    hwK1B64 = secrets.k1B64,
                    bioHwB64 = secrets.kbioB64,
                    lowRamMode = lowRam
                )
                val listRes = if (res.ok) StrongHoldBridge.listItems("", null) else null
                Triple(res, secrets.tier, listRes?.items ?: emptyList())
            }
            if (uiEpoch.get() != startEpoch) {
                bumpEpochAndZeroize()
                return@launch
            }
            val (res, tier, items) = outcome
            if (res.ok && res.status != null) {
                _uiState.update {
                    it.copy(
                        busy = false,
                        status = res.status,
                        siliconTier = tier,
                        biometricTrapArmed = armBiometricTrap,
                        items = items,
                        errorMessage = null
                    )
                }
            } else {
                _uiState.update {
                    it.copy(
                        busy = false,
                        errorMessage = res.error ?: "Vault provisioning failed."
                    )
                }
            }
        }
    }

    fun unlockWithPassphrase(passphrase: String) {
        if (passphrase.isEmpty()) {
            _uiState.update { it.copy(errorMessage = "Enter vault passphrase.") }
            return
        }
        val startEpoch = uiEpoch.get()
        _uiState.update { it.copy(busy = true, errorMessage = null, transientMessage = null) }
        viewModelScope.launch {
            val authOut = withContext(Dispatchers.IO) {
                val (k0, k1) = enclave.unwrapSlotSecretsBase64()
                var unlockRes = StrongHoldBridge.unlockPassphrase(passphrase, k0, k1)
                if (unlockRes.ok) {
                    val dir = unlockRes.hardwareDirective
                    if (dir is HardwareDirectiveUi.RotateAliasToChaff) {
                        if (dir.opId.isNullOrBlank()) {
                            val ep = bumpEpochAndZeroize()
                            return@withContext AuthOutcome(
                                DispatchResult(ok = false, error = "duress_op_id_required"),
                                emptyList(),
                                ep
                            )
                        }
                        // Two-phase silicon-first duress: verify silicon key deletion FIRST,
                        // then immediately dispatch `confirm_duress_shred` to shred storage & open Decoy.
                        val siliconRotated = enclave.rotateAliasToChaff(dir.aliasIndex)
                        if (!siliconRotated) {
                            val ep = bumpEpochAndZeroize()
                            return@withContext AuthOutcome(
                                DispatchResult(ok = false, error = "silicon_key_destroy_failed"),
                                emptyList(),
                                ep
                            )
                        }
                        unlockRes = StrongHoldBridge.confirmDuressShred(dir.opId)
                        if (!unlockRes.ok) {
                            val ep = bumpEpochAndZeroize()
                            return@withContext AuthOutcome(unlockRes, emptyList(), ep)
                        }
                    }
                    val listed = StrongHoldBridge.listItems("", null)
                    AuthOutcome(unlockRes, listed.items, startEpoch)
                } else {
                    AuthOutcome(unlockRes, emptyList(), startEpoch)
                }
            }
            if (uiEpoch.get() != authOut.expectedEpoch) {
                bumpEpochAndZeroize()
                return@launch
            }
            val res = authOut.res
            val items = authOut.items
            if (res.ok && res.status != null) {
                // Zero-panic seamless transition regardless of Primary or Decoy unlock,
                // carrying forward any queued lock-interrupted transfer warning!
                _uiState.update {
                    it.copy(
                        busy = false,
                        status = res.status,
                        items = items,
                        searchQuery = "",
                        selectedCategory = null,
                        errorMessage = null,
                        transientMessage = it.pendingLockNotice,
                        pendingLockNotice = null
                    )
                }
            } else {
                _uiState.update {
                    it.copy(
                        busy = false,
                        errorMessage = "Authentication failed."
                    )
                }
            }
        }
    }

    /**
     * Invoked immediately when Android `BiometricPrompt` matches ANY enrolled fingerprint or face.
     * Silently executes hardware-backed cryptographic erasure of the Primary silicon key + Primary
     * blocks and opens Decoy with zero panic indicators or warning banners.
     */
    fun onBiometricHoneyTrapAuthenticated() {
        val startEpoch = uiEpoch.get()
        viewModelScope.launch {
            val authOut = withContext(Dispatchers.IO) {
                val bioB64 = enclave.unwrapBiometricTrapSecretBase64()
                    ?: return@withContext AuthOutcome(
                        DispatchResult(ok = false, error = "biometric_not_configured"),
                        emptyList(),
                        startEpoch
                    )
                val (k0, k1) = enclave.unwrapSlotSecretsBase64()
                var duressRes = StrongHoldBridge.triggerBiometricDuress(bioB64, k0, k1)
                if (duressRes.ok) {
                    val dir = duressRes.hardwareDirective
                    if (dir is HardwareDirectiveUi.RotateAliasToChaff) {
                        if (dir.opId.isNullOrBlank()) {
                            val ep = bumpEpochAndZeroize()
                            return@withContext AuthOutcome(
                                DispatchResult(ok = false, error = "duress_op_id_required"),
                                emptyList(),
                                ep
                            )
                        }
                        val siliconRotated = enclave.rotateAliasToChaff(dir.aliasIndex)
                        if (!siliconRotated) {
                            val ep = bumpEpochAndZeroize()
                            return@withContext AuthOutcome(
                                DispatchResult(ok = false, error = "silicon_key_destroy_failed"),
                                emptyList(),
                                ep
                            )
                        }
                        duressRes = StrongHoldBridge.confirmDuressShred(dir.opId)
                        if (!duressRes.ok) {
                            val ep = bumpEpochAndZeroize()
                            return@withContext AuthOutcome(duressRes, emptyList(), ep)
                        }
                    }
                    val listed = StrongHoldBridge.listItems("", null)
                    AuthOutcome(duressRes, listed.items, startEpoch)
                } else {
                    AuthOutcome(duressRes, emptyList(), startEpoch)
                }
            }
            if (uiEpoch.get() != authOut.expectedEpoch) {
                bumpEpochAndZeroize()
                return@launch
            }
            val res = authOut.res
            val items = authOut.items
            if (res.ok && res.status != null) {
                _uiState.update {
                    it.copy(
                        busy = false,
                        status = res.status,
                        items = items,
                        searchQuery = "",
                        selectedCategory = null,
                        errorMessage = null,
                        transientMessage = null,
                        pendingLockNotice = null
                    )
                }
            } else {
                _uiState.update {
                    it.copy(
                        busy = false,
                        errorMessage = "Authentication failed."
                    )
                }
            }
        }
    }

    fun submitQuickDropNote(title: String, body: String, tagsCsv: String) {
        if (title.isBlank() && body.isBlank()) {
            _uiState.update { it.copy(errorMessage = "Enter a title or note body for Quick-Drop.") }
            return
        }
        val payload = body.encodeToByteArray()
        submitQuickDropBytes(
            kind = VaultItemKind.NOTE,
            title = title.ifBlank { "Quick-Drop Note" },
            subtitle = "Sealed via ML-KEM-768 + X25519",
            tags = parseTags(tagsCsv),
            mimeType = "text/markdown",
            rawBytes = payload
        )
    }

    fun submitQuickDropUri(uri: Uri, asPhoto: Boolean) {
        val kind = if (asPhoto) VaultItemKind.PHOTO else VaultItemKind.DOCUMENT
        _uiState.update {
            it.copy(
                busy = true,
                errorMessage = null,
                transientMessage = null,
                transferProgress = null,
                transferLabel = "Preparing PQ Quick-Drop stream..."
            )
        }
        viewModelScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                streamUriIntoEngine(
                    uri = uri,
                    kind = kind,
                    lockedQuickDrop = true,
                    moveRequested = false
                ).dispatch
            }
            _uiState.update {
                if (outcome.ok) {
                    it.copy(
                        busy = false,
                        status = outcome.status ?: it.status,
                        transferProgress = null,
                        transferLabel = null,
                        transientMessage = "Sealed into locked vault via ML-KEM-768 + X25519."
                    )
                } else {
                    it.copy(
                        busy = false,
                        transferProgress = null,
                        transferLabel = null,
                        errorMessage = outcome.error ?: "Quick-Drop failed."
                    )
                }
            }
        }
    }

    private fun submitQuickDropBytes(
        kind: VaultItemKind,
        title: String,
        subtitle: String,
        tags: List<String>,
        mimeType: String,
        rawBytes: ByteArray
    ) {
        _uiState.update { it.copy(busy = true, errorMessage = null) }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                val out = StrongHoldBridge.quickDrop(kind, title, subtitle, tags, mimeType, rawBytes)
                rawBytes.fill(0)
                out
            }
            _uiState.update {
                if (res.ok) {
                    it.copy(
                        busy = false,
                        status = res.status ?: it.status,
                        transientMessage = "Sealed into locked vault via ML-KEM-768 + X25519."
                    )
                } else {
                    it.copy(busy = false, errorMessage = res.error ?: "Quick-Drop failed.")
                }
            }
        }
    }

    fun updateSearchAndFilter(query: String, category: VaultItemKind?) {
        _uiState.update { it.copy(searchQuery = query, selectedCategory = category) }
        refreshItems(query, category)
    }

    fun refreshItems(
        query: String = _uiState.value.searchQuery,
        category: VaultItemKind? = _uiState.value.selectedCategory
    ) {
        val startEpoch = uiEpoch.get()
        if (!_uiState.value.status.unlocked) return
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                StrongHoldBridge.listItems(query, category)
            }
            if (res.ok) {
                _uiState.update {
                    if (uiEpoch.get() != startEpoch || !it.status.unlocked) return@update it
                    it.copy(
                        items = res.items,
                        status = res.status ?: it.status
                    )
                }
            }
        }
    }

    fun saveNote(existingId: String?, title: String, subtitle: String, tagsCsv: String, markdown: String) {
        val cleanTitle = title.trim().ifEmpty { "Untitled Note" }
        val bytes = markdown.encodeToByteArray()
        saveRawItem(
            id = existingId,
            kind = VaultItemKind.NOTE,
            title = cleanTitle,
            subtitle = subtitle.trim(),
            tags = parseTags(tagsCsv),
            mimeType = "text/markdown",
            bytes = bytes
        )
    }

    fun saveCredential(
        existingId: String?,
        title: String,
        tagsCsv: String,
        credential: CredentialPayload
    ) {
        val cleanTitle = title.trim().ifEmpty { "Untitled Secret" }
        val sub = credential.username.ifBlank { credential.url }
        val bytes = credential.toJsonBytes()
        saveRawItem(
            id = existingId,
            kind = VaultItemKind.CREDENTIAL,
            title = cleanTitle,
            subtitle = sub,
            tags = parseTags(tagsCsv),
            mimeType = "application/json",
            bytes = bytes
        )
    }

    fun importMediaFromUri(
        uri: Uri,
        kind: VaultItemKind,
        capturedMoveRequested: Boolean? = null
    ) {
        val startEpoch = uiEpoch.get()
        // Move Into Vault is strictly disabled for Photos (EXIF stripping changes digest) and Quick-Drop,
        // and uses the `moveRequested` snapshot captured when the system picker was launched.
        val moveRequested = (kind == VaultItemKind.DOCUMENT) &&
            (capturedMoveRequested ?: _uiState.value.moveIntoVaultEnabled)
        if (moveRequested) {
            activeMoveInterruptWarning =
                "Move Into Vault interrupted by vault lock — original source was not removed."
        }
        _uiState.update {
            it.copy(
                busy = true,
                errorMessage = null,
                transientMessage = null,
                transferProgress = null,
                transferLabel = "Preparing encrypted stream..."
            )
        }
        viewModelScope.launch {
            data class ImportUiOutcome(
                val ok: Boolean,
                val status: VaultStatusUi?,
                val items: List<VaultItemSummary>?,
                val message: String?,
                val error: String?,
                val mediaConsentSender: IntentSender? = null,
                val lockNotice: String? = null
            )

            val uiOutcome = try {
                withContext(Dispatchers.IO) {
                    val streamOut = streamUriIntoEngine(
                        uri = uri,
                        kind = kind,
                        lockedQuickDrop = false,
                        moveRequested = moveRequested
                    )
                    val streamRes = streamOut.dispatch
                    if (!streamRes.ok) {
                        val lockWarn = if (moveRequested && uiEpoch.get() != startEpoch) {
                            "Move Into Vault interrupted by vault lock — import aborted and original source kept."
                        } else {
                            null
                        }
                        return@withContext ImportUiOutcome(
                            ok = false,
                            status = null,
                            items = null,
                            message = null,
                            error = streamRes.error ?: "Failed to import file.",
                            lockNotice = lockWarn
                        )
                    }

                    val committedItem = streamRes.item
                    val sourceBlake3 = streamRes.streamBlake3Hex
                    var transientNotice = streamOut.downgradeNotice
                        ?: "Saved encrypted ${kind.displayLabel.dropLast(1).lowercase()}."
                    var pendingConsentSender: IntentSender? = null
                    var lockInterruptedNotice: String? = null

                    if (streamOut.effectiveMove && committedItem != null) {
                        if (uiEpoch.get() != startEpoch || sourceBlake3.isNullOrEmpty()) {
                            lockInterruptedNotice =
                                "Move Into Vault interrupted by vault lock before read-back — vault item saved; original source was not removed."
                            transientNotice = lockInterruptedNotice
                        } else {
                            _uiState.update { st ->
                                if (uiEpoch.get() != startEpoch) st
                                else st.copy(
                                    transferProgress = null,
                                    transferLabel = "Verifying 100% encrypted vault read-back (BLAKE3-256) before removing source..."
                                )
                            }
                            val verifyRes = StrongHoldBridge.verifyItemIntegrity(committedItem.id)
                            val epochAfterVerify = uiEpoch.get() == startEpoch
                            val verifiedOk = epochAfterVerify &&
                                verifyRes.ok &&
                                verifyRes.blake3Hex == sourceBlake3 &&
                                verifyRes.item?.sizeBytes == streamOut.streamedBytes

                            if (!epochAfterVerify) {
                                lockInterruptedNotice =
                                    "Move Into Vault interrupted by vault lock during read-back — vault item saved; original source was not removed."
                                transientNotice = lockInterruptedNotice
                            } else if (verifiedOk) {
                                // B4: Re-query (SIZE, COLUMN_LAST_MODIFIED) and verify uiEpoch == startEpoch
                                // IMMEDIATELY before calling deleteDocument or MediaStore.createDeleteRequest!
                                val (preDeleteSize, preDeleteModified) = queryPostReadSizeAndModified(uri)
                                if (uiEpoch.get() != startEpoch) {
                                    lockInterruptedNotice =
                                        "Move Into Vault interrupted by vault lock before source deletion — original source was not removed."
                                    transientNotice = lockInterruptedNotice
                                } else if (
                                    preDeleteSize == null ||
                                    preDeleteModified == null ||
                                    preDeleteSize != streamOut.postSize ||
                                    preDeleteModified != streamOut.postLastModified
                                ) {
                                    transientNotice =
                                        "Encrypted & verified in vault; original kept because source file changed before deletion."
                                } else {
                                    withContext(NonCancellable) {
                                        if (uiEpoch.get() != startEpoch) {
                                            lockInterruptedNotice =
                                                "Move Into Vault interrupted by vault lock before source deletion — original source was not removed."
                                            transientNotice = lockInterruptedNotice
                                        } else {
                                            val canDirectDelete =
                                                (streamOut.documentFlags and CounterForensicTransferPolicy.DOC_FLAG_SUPPORTS_DELETE) != 0 ||
                                                    !CounterForensicTransferPolicy.isMediaDocumentsAuthority(uri.authority)
                                            val deletedDirectly = if (canDirectDelete && uiEpoch.get() == startEpoch) {
                                                runCatching {
                                                    DocumentsContract.deleteDocument(appContext.contentResolver, uri)
                                                }.getOrDefault(false)
                                            } else {
                                                false
                                            }

                                            if (!deletedDirectly &&
                                                CounterForensicTransferPolicy.isMediaDocumentsAuthority(uri.authority)
                                            ) {
                                                val sender = if (uiEpoch.get() == startEpoch) {
                                                    runCatching {
                                                        val mediaUri = MediaStore.getMediaUri(appContext, uri)
                                                        if (mediaUri != null) {
                                                            MediaStore.createDeleteRequest(
                                                                appContext.contentResolver,
                                                                listOf(mediaUri)
                                                            ).intentSender
                                                        } else {
                                                            null
                                                        }
                                                    }.getOrNull()
                                                } else {
                                                    null
                                                }

                                                if (sender != null && uiEpoch.get() == startEpoch) {
                                                    pendingMediaDelete = PendingMediaDeleteRequest(
                                                        itemId = committedItem.id,
                                                        sourceUri = uri,
                                                        startEpoch = startEpoch
                                                    )
                                                    pendingConsentSender = sender
                                                    transientNotice =
                                                        "Verified vault BLAKE3 — confirm system prompt to remove original media file."
                                                } else if (uiEpoch.get() != startEpoch) {
                                                    lockInterruptedNotice =
                                                        "Move Into Vault interrupted by vault lock before media delete prompt — original source was not removed."
                                                    transientNotice = lockInterruptedNotice
                                                } else {
                                                    transientNotice =
                                                        "Encrypted & verified in vault; original source was not removed."
                                                }
                                            } else if (deletedDirectly) {
                                                val confirmedAbsent = confirmSourceUriAbsent(uri)
                                                if (!confirmedAbsent) {
                                                    transientNotice =
                                                        "Encrypted & verified in vault; Original removal unconfirmed."
                                                } else if (uiEpoch.get() == startEpoch) {
                                                    val clearRes = StrongHoldBridge.setSourceDeletePending(
                                                        committedItem.id,
                                                        pending = false
                                                    )
                                                    transientNotice = if (clearRes.ok) {
                                                        "Moved into vault: verified 100% BLAKE3-256 & deleted original source."
                                                    } else {
                                                        "Original source deleted, but vault pending badge could not be cleared (${clearRes.error ?: "locked"})."
                                                    }
                                                } else {
                                                    lockInterruptedNotice =
                                                        "Original source deleted after verification, but vault locked before clearing pending badge."
                                                    transientNotice = lockInterruptedNotice
                                                }
                                            } else {
                                                transientNotice =
                                                    "Encrypted & verified in vault; original source was not removed."
                                            }
                                        }
                                    }
                                }
                            } else {
                                transientNotice =
                                    "Encrypted in vault, but read-back verification failed — original source preserved."
                            }
                        }
                    }

                    val listed = if (uiEpoch.get() == startEpoch) {
                        StrongHoldBridge.listItems(
                            _uiState.value.searchQuery,
                            _uiState.value.selectedCategory
                        )
                    } else {
                        null
                    }

                    ImportUiOutcome(
                        ok = true,
                        status = listed?.status ?: streamRes.status,
                        items = listed?.items,
                        message = transientNotice,
                        error = null,
                        mediaConsentSender = pendingConsentSender,
                        lockNotice = lockInterruptedNotice
                    )
                }
            } finally {
                if (uiEpoch.get() == startEpoch) {
                    activeMoveInterruptWarning = null
                }
            }

            if (uiOutcome.lockNotice != null) {
                postLockInterruptedNotice(uiOutcome.lockNotice)
            }
            if (uiEpoch.get() != startEpoch) return@launch

            if (uiOutcome.ok) {
                closeActiveDetailResources()
                if (uiOutcome.mediaConsentSender != null) {
                    forensicLifecycle.beginSystemDocumentPickerFlow()
                }
                _uiState.update {
                    it.copy(
                        busy = false,
                        status = uiOutcome.status ?: it.status,
                        items = uiOutcome.items ?: it.items,
                        activeDetail = null,
                        pendingSourceDeleteIntentSender = uiOutcome.mediaConsentSender,
                        transferProgress = null,
                        transferLabel = null,
                        transientMessage = uiOutcome.message
                    )
                }
            } else {
                _uiState.update {
                    it.copy(
                        busy = false,
                        transferProgress = null,
                        transferLabel = null,
                        errorMessage = uiOutcome.error ?: "Failed to import file."
                    )
                }
            }
        }
    }

    fun onMediaStoreDeleteIntentLaunched() {
        _uiState.update { it.copy(pendingSourceDeleteIntentSender = null) }
    }

    fun onMediaStoreDeleteConsentResult(approved: Boolean) {
        forensicLifecycle.endSystemDocumentPickerFlow()
        _uiState.update { it.copy(pendingSourceDeleteIntentSender = null) }
        val req = pendingMediaDelete ?: return
        pendingMediaDelete = null
        if (uiEpoch.get() != req.startEpoch) {
            postLockInterruptedNotice(
                if (approved) {
                    "System media deletion returned while vault was locked — verify item pending status after unlocking."
                } else {
                    "Original media file was not removed before vault lock."
                }
            )
            return
        }

        viewModelScope.launch {
            data class MediaDeleteUiResult(
                val message: String,
                val listed: DispatchResult?,
                val lockNotice: String? = null
            )

            val result = withContext(Dispatchers.IO + NonCancellable) {
                if (!approved) {
                    val l = if (uiEpoch.get() == req.startEpoch) {
                        StrongHoldBridge.listItems(
                            _uiState.value.searchQuery,
                            _uiState.value.selectedCategory
                        )
                    } else {
                        null
                    }
                    return@withContext MediaDeleteUiResult(
                        message = "Original source was not removed — item marked 'Original source not removed'.",
                        listed = l
                    )
                }

                val isAbsent = confirmSourceUriAbsent(req.sourceUri)
                if (!isAbsent) {
                    val l = if (uiEpoch.get() == req.startEpoch) {
                        StrongHoldBridge.listItems(
                            _uiState.value.searchQuery,
                            _uiState.value.selectedCategory
                        )
                    } else {
                        null
                    }
                    return@withContext MediaDeleteUiResult(
                        message = "Encrypted & verified in vault; Original removal unconfirmed.",
                        listed = l
                    )
                }

                if (uiEpoch.get() != req.startEpoch) {
                    return@withContext MediaDeleteUiResult(
                        message = "Original media deleted, but vault locked before clearing pending badge.",
                        listed = null,
                        lockNotice = "Original media deleted, but vault locked before clearing pending badge."
                    )
                }

                val clearRes = StrongHoldBridge.setSourceDeletePending(req.itemId, pending = false)
                val l = if (uiEpoch.get() == req.startEpoch) {
                    StrongHoldBridge.listItems(
                        _uiState.value.searchQuery,
                        _uiState.value.selectedCategory
                    )
                } else {
                    null
                }
                val msg = if (clearRes.ok) {
                    "Moved into vault: verified 100% BLAKE3-256 & deleted original source."
                } else {
                    "Original media deleted, but vault status update failed (${clearRes.error ?: "locked"})."
                }
                MediaDeleteUiResult(message = msg, listed = l)
            }
            if (result.lockNotice != null) {
                postLockInterruptedNotice(result.lockNotice)
            }
            if (uiEpoch.get() != req.startEpoch) return@launch
            _uiState.update { st ->
                st.copy(
                    items = result.listed?.items ?: st.items,
                    status = result.listed?.status ?: st.status,
                    transientMessage = result.message
                )
            }
        }
    }

    fun markSourceDeleteResolved(itemId: String) {
        val startEpoch = uiEpoch.get()
        viewModelScope.launch {
            val (updRes, listRes) = withContext(Dispatchers.IO) {
                val u = StrongHoldBridge.setSourceDeletePending(itemId, pending = false)
                val l = StrongHoldBridge.listItems(
                    _uiState.value.searchQuery,
                    _uiState.value.selectedCategory
                )
                u to l
            }
            if (uiEpoch.get() != startEpoch) return@launch
            if (updRes.ok) {
                val updatedSummary = updRes.item
                _uiState.update { st ->
                    val currentDetail = st.activeDetail
                    val refreshedDetail = if (
                        updatedSummary != null &&
                        currentDetail != null &&
                        currentDetail.summary.id == itemId
                    ) {
                        when (currentDetail) {
                            is ActiveItemDetail.NoteDetail -> currentDetail.copy(summary = updatedSummary)
                            is ActiveItemDetail.CredentialDetail -> currentDetail.copy(summary = updatedSummary)
                            is ActiveItemDetail.PhotoDetail -> currentDetail.copy(summary = updatedSummary)
                            is ActiveItemDetail.DocumentDetail -> currentDetail.copy(summary = updatedSummary)
                            is ActiveItemDetail.LargeFileDetail -> currentDetail.copy(summary = updatedSummary)
                        }
                    } else {
                        currentDetail
                    }
                    st.copy(
                        items = listRes.items,
                        status = listRes.status ?: updRes.status ?: st.status,
                        activeDetail = refreshedDetail,
                        transientMessage = "Marked original source status as resolved."
                    )
                }
            } else {
                _uiState.update {
                    it.copy(errorMessage = updRes.error ?: "Unable to update source status.")
                }
            }
        }
    }

    private fun saveRawItem(
        id: String?,
        kind: VaultItemKind,
        title: String,
        subtitle: String,
        tags: List<String>,
        mimeType: String,
        bytes: ByteArray
    ) {
        val startEpoch = uiEpoch.get()
        _uiState.update { it.copy(busy = true, errorMessage = null) }
        viewModelScope.launch {
            val (putRes, listRes) = withContext(Dispatchers.IO) {
                val res = try {
                    StrongHoldBridge.putItem(id, kind, title, subtitle, tags, mimeType, bytes)
                } finally {
                    bytes.fill(0)
                }
                val listed = if (uiEpoch.get() == startEpoch && res.ok) {
                    StrongHoldBridge.listItems(
                        _uiState.value.searchQuery,
                        _uiState.value.selectedCategory
                    )
                } else {
                    null
                }
                res to listed
            }
            if (uiEpoch.get() != startEpoch) return@launch
            if (putRes.ok) {
                closeActiveDetailResources()
                val durabilitySuffix = if (putRes.catalogDurable == false) {
                    " (warning: directory sync incomplete)"
                } else {
                    ""
                }
                _uiState.update {
                    it.copy(
                        busy = false,
                        status = listRes?.status ?: putRes.status ?: it.status,
                        items = listRes?.items ?: it.items,
                        activeDetail = null,
                        transientMessage = "Saved encrypted ${kind.displayLabel.dropLast(1).lowercase()}$durabilitySuffix."
                    )
                }
            } else {
                _uiState.update {
                    it.copy(busy = false, errorMessage = putRes.error ?: "Failed to save item.")
                }
            }
        }
    }

    fun openItemDetail(itemId: String) {
        val startEpoch = uiEpoch.get()
        _uiState.update { it.copy(busy = true, errorMessage = null) }
        viewModelScope.launch {
            val detail = withContext(Dispatchers.IO) {
                val metaRes = StrongHoldBridge.getItemMeta(itemId)
                if (!metaRes.ok || metaRes.item == null) {
                    return@withContext null
                }
                val summary = metaRes.item
                val chunkCount = metaRes.chunkCount ?: 0

                if (summary.sizeBytes > MAX_IN_RAM_PREVIEW_BYTES) {
                    val prefixBytes = metaRes.previewB64
                        ?.let(StrongHoldBridge::decodeBase64Payload)
                        ?: ByteArray(0)
                    val headerPreview = try {
                        InRamMediaDecoder.formatHeaderPreviewSlice(prefixBytes, summary.sizeBytes)
                    } finally {
                        prefixBytes.fill(0)
                    }
                    return@withContext ActiveItemDetail.LargeFileDetail(
                        summary = summary,
                        chunkCount = chunkCount,
                        headerPreview = headerPreview
                    )
                }

                val exactLen = summary.sizeBytes.toInt()
                val rawBytes = try {
                    ByteArray(exactLen)
                } catch (_: OutOfMemoryError) {
                    return@withContext null
                }
                var writeOffset = 0
                for (idx in 0 until chunkCount) {
                    val chunk = try {
                        StrongHoldBridge.readItemChunkBytes(itemId, idx)
                    } catch (_: OutOfMemoryError) {
                        null
                    }
                    if (chunk == null) {
                        rawBytes.fill(0)
                        return@withContext null
                    }
                    try {
                        val copyLen = minOf(chunk.size, exactLen - writeOffset)
                        if (copyLen > 0) {
                            System.arraycopy(chunk, 0, rawBytes, writeOffset, copyLen)
                            writeOffset += copyLen
                        }
                    } finally {
                        chunk.fill(0)
                    }
                }
                if (writeOffset != exactLen) {
                    rawBytes.fill(0)
                    return@withContext null
                }

                try {
                    when (summary.kind) {
                        VaultItemKind.NOTE -> {
                            ActiveItemDetail.NoteDetail(
                                summary = summary,
                                markdownBody = rawBytes.toString(Charsets.UTF_8)
                            )
                        }
                        VaultItemKind.CREDENTIAL -> {
                            ActiveItemDetail.CredentialDetail(
                                summary = summary,
                                credential = CredentialPayload.fromBytes(rawBytes)
                            )
                        }
                        VaultItemKind.PHOTO -> {
                            val bmp = InRamMediaDecoder.decodeImageFromRam(rawBytes)
                            ActiveItemDetail.PhotoDetail(
                                summary = summary,
                                bitmap = bmp,
                                byteLength = rawBytes.size
                            )
                        }
                        VaultItemKind.DOCUMENT -> {
                            if (InRamMediaDecoder.isPdfPayload(summary.mimeType, summary.title, rawBytes)) {
                                val session = InRamPdfSession.openFromBytes(rawBytes)
                                if (session != null && session.pageCount > 0) {
                                    val firstPage = session.renderPage(0)
                                    ActiveItemDetail.DocumentDetail(
                                        summary = summary,
                                        isPdf = true,
                                        pdfSession = session,
                                        currentPageBitmap = firstPage,
                                        currentPageIndex = 0,
                                        totalPages = session.pageCount,
                                        textPreview = ""
                                    )
                                } else {
                                    session?.close()
                                    ActiveItemDetail.DocumentDetail(
                                        summary = summary,
                                        isPdf = false,
                                        pdfSession = null,
                                        currentPageBitmap = null,
                                        currentPageIndex = 0,
                                        totalPages = 0,
                                        textPreview = InRamMediaDecoder.formatTextOrHexSummary(rawBytes)
                                    )
                                }
                            } else {
                                ActiveItemDetail.DocumentDetail(
                                    summary = summary,
                                    isPdf = false,
                                    pdfSession = null,
                                    currentPageBitmap = null,
                                    currentPageIndex = 0,
                                    totalPages = 0,
                                    textPreview = InRamMediaDecoder.formatTextOrHexSummary(rawBytes)
                                )
                            }
                        }
                    }
                } catch (_: OutOfMemoryError) {
                    null
                } catch (_: Exception) {
                    null
                } finally {
                    rawBytes.fill(0)
                }
            }

            if (uiEpoch.get() != startEpoch) {
                if (detail is ActiveItemDetail.DocumentDetail) {
                    runCatching { detail.pdfSession?.close() }
                }
                return@launch
            }
            if (detail != null) {
                closeActiveDetailResources()
                _uiState.update { it.copy(busy = false, activeDetail = detail) }
            } else {
                _uiState.update { it.copy(busy = false, errorMessage = "Unable to decrypt item in RAM.") }
            }
        }
    }

    fun verifyActiveLargeFileIntegrity(itemId: String) {
        val startEpoch = uiEpoch.get()
        _uiState.update { st ->
            val current = st.activeDetail as? ActiveItemDetail.LargeFileDetail
            if (current != null && current.summary.id == itemId) {
                st.copy(
                    activeDetail = current.copy(verifyingIntegrity = true),
                    transferProgress = null,
                    transferLabel = "Verifying 100% XChaCha20-Poly1305 AEAD pages & BLAKE3-256...",
                    errorMessage = null
                )
            } else {
                st
            }
        }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                StrongHoldBridge.verifyItemIntegrity(itemId)
            }
            if (uiEpoch.get() != startEpoch) return@launch
            _uiState.update { st ->
                val current = st.activeDetail as? ActiveItemDetail.LargeFileDetail
                if (res.ok && res.blake3Hex != null) {
                    val updatedDetail = if (current != null && current.summary.id == itemId) {
                        current.copy(
                            verifiedBlake3Hex = res.blake3Hex,
                            verifyingIntegrity = false
                        )
                    } else {
                        st.activeDetail
                    }
                    st.copy(
                        activeDetail = updatedDetail,
                        transferProgress = null,
                        transferLabel = null,
                        transientMessage = "Verified 100% XChaCha20-Poly1305 AEAD pages & BLAKE3-256 integrity."
                    )
                } else {
                    val updatedDetail = if (current != null && current.summary.id == itemId) {
                        current.copy(verifyingIntegrity = false)
                    } else {
                        st.activeDetail
                    }
                    st.copy(
                        activeDetail = updatedDetail,
                        transferProgress = null,
                        transferLabel = null,
                        errorMessage = res.error ?: "Integrity verification failed."
                    )
                }
            }
        }
    }

    fun requestStreamExportItem(
        itemId: String,
        moveOut: Boolean = false,
        onLaunchCreateDocument: (String) -> Unit
    ) {
        if (_uiState.value.busy) return
        val summary = _uiState.value.activeDetail?.summary?.takeIf { it.id == itemId }
            ?: _uiState.value.items.firstOrNull { it.id == itemId }
        val suggested = CounterForensicTransferPolicy.suggestNeutralExportFileName(
            mimeType = summary?.mimeType
        )
        pendingStreamExport = PendingStreamExportRequest(itemId = itemId, moveOut = moveOut)
        onLaunchCreateDocument(suggested)
    }

    fun cancelPendingStreamExport() {
        pendingStreamExport = null
    }

    fun exportItemStreamingToUri(targetUri: Uri) {
        val exportReq = pendingStreamExport ?: return
        pendingStreamExport = null
        val itemId = exportReq.itemId
        val moveOut = exportReq.moveOut
        val startEpoch = uiEpoch.get()
        if (moveOut) {
            activeMoveInterruptWarning =
                "Move Out interrupted by vault lock — vault copy kept intact."
        }
        _uiState.update {
            it.copy(
                busy = true,
                errorMessage = null,
                transientMessage = null,
                transferProgress = 0f,
                transferLabel = if (moveOut) {
                    "Authenticating vault item before Move Out..."
                } else {
                    "Preparing decrypted stream export..."
                }
            )
        }
        viewModelScope.launch {
            data class StreamExportOutcome(
                val bytes: Long,
                val movedOut: Boolean,
                val cleanupIncomplete: Boolean = false,
                val listRes: DispatchResult? = null,
                val softWarning: String? = null,
                val fsyncWarning: String? = null,
                val lockNotice: String? = null
            )

            val outcome = try {
                withContext(Dispatchers.IO) {
                    if (moveOut) {
                        val destFlags = queryDocumentFlags(targetUri)
                        if (!CounterForensicTransferPolicy.isAllowlistedLocalUri(targetUri, destFlags)) {
                            return@withContext Result.failure<StreamExportOutcome>(
                                IllegalStateException(
                                    "Move Out requires local device storage for read-back verification. Use Export Copy for cloud providers."
                                )
                            )
                        }
                    }

                    val metaSource = if (moveOut) {
                        StrongHoldBridge.verifyItemIntegrity(itemId)
                    } else {
                        StrongHoldBridge.getItemMeta(itemId)
                    }
                    if (!metaSource.ok || metaSource.item == null) {
                        return@withContext Result.failure<StreamExportOutcome>(
                            IllegalStateException(metaSource.error ?: "Unable to read or verify vault item.")
                        )
                    }
                    val summary = metaSource.item
                    val chunkCount = metaSource.chunkCount ?: 0
                    val totalBytes = summary.sizeBytes
                    val expectedRevisionTag = summary.revisionTag
                    val vaultBlake3 = metaSource.blake3Hex
                    if (moveOut && (vaultBlake3.isNullOrEmpty() || expectedRevisionTag.isEmpty())) {
                        return@withContext Result.failure<StreamExportOutcome>(
                            IllegalStateException("Unable to capture vault integrity digest for Move Out.")
                        )
                    }
                    if (uiEpoch.get() != startEpoch) {
                        if (moveOut) {
                            postLockInterruptedNotice(
                                "Move Out interrupted by vault lock before opening destination — vault copy kept intact."
                            )
                        }
                        return@withContext Result.failure<StreamExportOutcome>(
                            IllegalStateException("Vault locked before export began.")
                        )
                    }

                    var targetOpenedOrTruncated = false
                    var destinationVerifiedComplete = false
                    try {
                        var exportedBytes = 0L
                        var lockedMidExport = false
                        var copyFsyncWarning: String? = null
                        targetOpenedOrTruncated = true
                        val opened = openTruncatingWriteDescriptor(targetUri)?.use { descriptor ->
                            if (uiEpoch.get() != startEpoch) {
                                lockedMidExport = true
                                return@use true
                            }
                            FileOutputStream(descriptor.fileDescriptor).use { output ->
                                for (chunkIdx in 0 until chunkCount) {
                                    ensureActive()
                                    if (uiEpoch.get() != startEpoch) {
                                        lockedMidExport = true
                                        break
                                    }
                                    val chunk = StrongHoldBridge.readItemChunkBytes(itemId, chunkIdx)
                                        ?: throw IllegalStateException("AEAD chunk $chunkIdx decryption failed.")
                                    try {
                                        if (uiEpoch.get() != startEpoch) {
                                            lockedMidExport = true
                                            break
                                        }
                                        if (chunk.isNotEmpty()) {
                                            output.write(chunk)
                                            exportedBytes += chunk.size
                                        }
                                    } finally {
                                        chunk.fill(0)
                                    }
                                    val progress = if (totalBytes > 0L) {
                                        (exportedBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f)
                                    } else {
                                        1f
                                    }
                                    val label = if (totalBytes > 0L) {
                                        "Decrypting & exporting ${formatTransferBytes(exportedBytes)} / ${formatTransferBytes(totalBytes)}..."
                                    } else {
                                        "Decrypting & exporting ${formatTransferBytes(exportedBytes)}..."
                                    }
                                    if (uiEpoch.get() == startEpoch) {
                                        _uiState.update { st ->
                                            st.copy(transferProgress = progress, transferLabel = label)
                                        }
                                    }
                                }
                                if (!lockedMidExport) {
                                    output.flush()
                                    if (moveOut) {
                                        // Hard-require Os.fsync to succeed on Move Out; if fsync throws,
                                        // abort Move Out before read-back/shred so the vault copy stays intact.
                                        Os.fsync(descriptor.fileDescriptor)
                                    } else {
                                        val synced = runCatching { Os.fsync(descriptor.fileDescriptor) }.isSuccess
                                        if (!synced) {
                                            copyFsyncWarning = "destination provider did not confirm fsync"
                                        }
                                    }
                                }
                            }
                            true
                        } ?: false

                        if (!opened) {
                            targetOpenedOrTruncated = false
                            return@withContext Result.failure(
                                IllegalStateException("Unable to open truncating destination descriptor.")
                            )
                        }

                        if (lockedMidExport || uiEpoch.get() != startEpoch) {
                            if (moveOut) {
                                postLockInterruptedNotice(
                                    "Move Out interrupted by vault lock — partial destination removed and vault copy kept intact."
                                )
                            }
                            return@withContext Result.failure(
                                IllegalStateException("Vault locked during streaming export.")
                            )
                        }
                        if (exportedBytes != totalBytes) {
                            return@withContext Result.failure(
                                IllegalStateException("Exported byte length ($exportedBytes B) did not match item size ($totalBytes B).")
                            )
                        }

                        if (!moveOut) {
                            destinationVerifiedComplete = true
                            return@withContext Result.success(
                                StreamExportOutcome(
                                    bytes = exportedBytes,
                                    movedOut = false,
                                    fsyncWarning = copyFsyncWarning
                                )
                            )
                        }

                        // A8 Mandatory Destination Read-Back Proof (100% BLAKE3-256 via handle-indexed JNI)
                        _uiState.update { st ->
                            if (uiEpoch.get() != startEpoch) st
                            else st.copy(
                                transferProgress = 0f,
                                transferLabel = "Verifying destination read-back (100% BLAKE3-256) before shredding vault copy..."
                            )
                        }
                        val hasherHandle = StrongHoldBridge.blake3New()
                        if (hasherHandle == 0L) {
                            return@withContext Result.failure(
                                IllegalStateException("Unable to allocate native BLAKE3 verification handle.")
                            )
                        }
                        val readBuf = ByteArray(STREAM_IO_BUFFER_BYTES)
                        var destBytes = 0L
                        val destBlake3: String?
                        try {
                            val readStream = appContext.contentResolver.openInputStream(targetUri)
                                ?: return@withContext Result.failure(
                                    IllegalStateException("Unable to re-open destination file for read-back verification.")
                                )
                            readStream.use { input ->
                                while (true) {
                                    ensureActive()
                                    if (uiEpoch.get() != startEpoch) {
                                        postLockInterruptedNotice(
                                            "Move Out interrupted by vault lock during destination read-back — destination removed and vault copy kept intact."
                                        )
                                        return@withContext Result.failure(
                                            IllegalStateException("Vault locked during Move Out destination verification.")
                                        )
                                    }
                                    val n = input.read(readBuf)
                                    if (n < 0) break
                                    if (n == 0) continue
                                    if (!StrongHoldBridge.blake3Update(hasherHandle, readBuf, n)) {
                                        return@withContext Result.failure(
                                            IllegalStateException("Native BLAKE3 destination update failed.")
                                        )
                                    }
                                    destBytes += n
                                    if (totalBytes > 0L && uiEpoch.get() == startEpoch) {
                                        val pct = (destBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f)
                                        _uiState.update { st ->
                                            st.copy(
                                                transferProgress = pct,
                                                transferLabel = "Verifying destination ${formatTransferBytes(destBytes)} / ${formatTransferBytes(totalBytes)}..."
                                            )
                                        }
                                    }
                                }
                            }
                            destBlake3 = StrongHoldBridge.blake3Finalize(hasherHandle)
                        } finally {
                            readBuf.fill(0)
                            StrongHoldBridge.blake3Free(hasherHandle)
                        }

                        if (destBytes != totalBytes || destBlake3 == null || destBlake3 != vaultBlake3) {
                            return@withContext Result.failure(
                                IllegalStateException("Destination read-back BLAKE3 or size mismatch; vault copy preserved.")
                            )
                        }

                        // Destination copy is 100% verified on disk — from here onward NEVER delete `targetUri`!
                        destinationVerifiedComplete = true

                        if (uiEpoch.get() != startEpoch) {
                            val warn =
                                "Exported file verified, but vault locked before shred — both copies retained safely."
                            return@withContext Result.success(
                                StreamExportOutcome(
                                    bytes = exportedBytes,
                                    movedOut = false,
                                    softWarning = warn,
                                    lockNotice = warn
                                )
                            )
                        }

                        val delRes = StrongHoldBridge.deleteItemIfUnchanged(itemId, expectedRevisionTag)
                        if (!delRes.ok) {
                            val lockedDuringDel =
                                delRes.error == "vault_locked_mid_operation" || uiEpoch.get() != startEpoch
                            val warn = if (lockedDuringDel) {
                                "Exported file verified, but vault locked before shred — both copies retained safely."
                            } else {
                                "Exported file verified, but item changed before shred — both copies retained safely."
                            }
                            return@withContext Result.success(
                                StreamExportOutcome(
                                    bytes = exportedBytes,
                                    movedOut = false,
                                    softWarning = warn,
                                    lockNotice = if (lockedDuringDel) warn else null
                                )
                            )
                        }

                        val listed = if (uiEpoch.get() == startEpoch) {
                            StrongHoldBridge.listItems(
                                _uiState.value.searchQuery,
                                _uiState.value.selectedCategory
                            )
                        } else {
                            null
                        }
                        Result.success(
                            StreamExportOutcome(
                                bytes = exportedBytes,
                                movedOut = true,
                                cleanupIncomplete = delRes.cleanupIncomplete == true,
                                listRes = listed
                            )
                        )
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: OutOfMemoryError) {
                        Result.failure(IllegalStateException("Out of memory during streaming export."))
                    } catch (e: Exception) {
                        Result.failure(e)
                    } finally {
                        if (targetOpenedOrTruncated && !destinationVerifiedComplete) {
                            withContext(NonCancellable) {
                                cleanupFailedExportUri(targetUri)
                            }
                        }
                    }
                }
            } finally {
                if (uiEpoch.get() == startEpoch) {
                    activeMoveInterruptWarning = null
                }
            }

            outcome.getOrNull()?.lockNotice?.let(::postLockInterruptedNotice)
            if (uiEpoch.get() != startEpoch) return@launch

            outcome.fold(
                onSuccess = { res ->
                    if (res.movedOut) {
                        closeActiveDetailResources()
                    }
                    val formattedSize = CounterForensicTransferPolicy.formatSummarySize(res.bytes)
                    _uiState.update { st ->
                        st.copy(
                            busy = false,
                            activeDetail = if (res.movedOut) null else st.activeDetail,
                            items = res.listRes?.items ?: st.items,
                            status = res.listRes?.status ?: st.status,
                            transferProgress = null,
                            transferLabel = null,
                            transientMessage = when {
                                res.softWarning != null -> res.softWarning
                                res.movedOut && res.cleanupIncomplete ->
                                    "Moved out; vault catalog updated (residual chunk cleanup incomplete)"
                                res.movedOut ->
                                    "Moved out ($formattedSize): verified destination BLAKE3 & shredded vault copy."
                                res.fsyncWarning != null ->
                                    "Exported copy ($formattedSize; warning: ${res.fsyncWarning})."
                                else ->
                                    "Exported copy ($formattedSize)."
                            }
                        )
                    }
                },
                onFailure = { err ->
                    _uiState.update { st ->
                        st.copy(
                            busy = false,
                            transferProgress = null,
                            transferLabel = null,
                            errorMessage = err.message ?: "Streaming export failed."
                        )
                    }
                }
            )
        }
    }

    fun selectPdfPage(newPageIndex: Int) {
        val current = _uiState.value.activeDetail as? ActiveItemDetail.DocumentDetail ?: return
        val session = current.pdfSession ?: return
        if (newPageIndex < 0 || newPageIndex >= current.totalPages) return

        viewModelScope.launch {
            val bmp = withContext(Dispatchers.IO) {
                session.renderPage(newPageIndex)
            }
            _uiState.update { st ->
                val active = st.activeDetail as? ActiveItemDetail.DocumentDetail ?: return@update st
                st.copy(
                    activeDetail = active.copy(
                        currentPageBitmap = bmp,
                        currentPageIndex = newPageIndex
                    )
                )
            }
        }
    }

    fun closeItemDetail() {
        closeActiveDetailResources()
        _uiState.update { it.copy(activeDetail = null) }
    }

    fun deleteItem(itemId: String) {
        val startEpoch = uiEpoch.get()
        _uiState.update { it.copy(busy = true, errorMessage = null) }
        viewModelScope.launch {
            val (delRes, listRes) = withContext(Dispatchers.IO) {
                val d = StrongHoldBridge.deleteItem(itemId)
                val l = if (uiEpoch.get() == startEpoch && d.ok) {
                    StrongHoldBridge.listItems(
                        _uiState.value.searchQuery,
                        _uiState.value.selectedCategory
                    )
                } else {
                    null
                }
                d to l
            }
            if (uiEpoch.get() != startEpoch) return@launch
            if (delRes.ok) {
                closeActiveDetailResources()
                val msg = if (delRes.cleanupIncomplete == true) {
                    "Vault catalog updated (residual chunk cleanup incomplete)."
                } else {
                    "Cryptographically shredded item blocks."
                }
                _uiState.update {
                    it.copy(
                        busy = false,
                        activeDetail = null,
                        items = listRes?.items ?: it.items,
                        status = listRes?.status ?: delRes.status ?: it.status,
                        transientMessage = msg
                    )
                }
            } else {
                _uiState.update {
                    it.copy(busy = false, errorMessage = delRes.error ?: "Delete failed.")
                }
            }
        }
    }

    /**
     * Copies a secret to Android's clipboard marked with `EXTRA_IS_SENSITIVE = true`
     * (suppressing Android 14+ SystemUI preview overlays) and clears it automatically after 20s.
     */
    fun copySensitiveSecretWithAutoClear(label: String, value: String) {
        if (value.isEmpty()) return
        val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        val clip = ClipData.newPlainText(label, value)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
        cm.setPrimaryClip(clip)
        copiedSecretActive = true

        clipboardClearJob?.cancel()
        clipboardClearJob = viewModelScope.launch {
            for (remaining in 20 downTo 1) {
                _uiState.update { it.copy(clipboardCountdownSec = remaining) }
                delay(1_000L)
            }
            scrubClipboardImmediate()
            _uiState.update {
                it.copy(
                    clipboardCountdownSec = 0,
                    transientMessage = "Clipboard automatically scrubbed."
                )
            }
        }
    }

    fun copyPublicValueToClipboard(label: String, value: String) {
        if (value.isEmpty()) return
        val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText(label, value))
        copiedSecretActive = true
        _uiState.update { it.copy(transientMessage = "Copied $label to clipboard.") }
    }

    fun prepareShvaultExport(
        singleItemId: String?,
        recipientPqPubkeyB64: String?,
        exportPassphrase: String?,
        onReadyToSaveDocument: (suggestedFileName: String) -> Unit
    ) {
        if (!singleItemId.isNullOrBlank()) {
            val target = _uiState.value.items.firstOrNull { it.id == singleItemId }
            if (target != null && target.sizeBytes > MAX_PHOTO_EXIF_BYTES) {
                _uiState.update {
                    it.copy(
                        errorMessage = "Items over 64 MiB cannot be bundled into an in-RAM .shvault JSON archive — open the item and tap \"Export File\" (constant-RAM streaming export)."
                    )
                }
                return
            }
        } else if (_uiState.value.items.any { it.sizeBytes > MAX_PHOTO_EXIF_BYTES }) {
            _uiState.update {
                it.copy(
                    errorMessage = "Vault contains > 64 MiB large files; export large files individually via \"Stream-Export File\" and smaller items via .shvault."
                )
            }
            return
        }

        _uiState.update { it.copy(busy = true, errorMessage = null) }
        viewModelScope.launch {
            val exportPair = withContext(Dispatchers.IO) {
                try {
                    val res = StrongHoldBridge.exportShvault(
                        singleItemId = singleItemId,
                        recipientPqPubkeyB64 = recipientPqPubkeyB64,
                        exportPassphrase = exportPassphrase
                    )
                    val decoded = if (res.ok && res.archiveB64 != null) {
                        StrongHoldBridge.decodeBase64Payload(res.archiveB64)
                    } else {
                        null
                    }
                    res to decoded
                } catch (_: OutOfMemoryError) {
                    DispatchResult(ok = false, error = "Out of memory building .shvault archive.") to null
                }
            }
            val (res, archiveBytes) = exportPair
            if (res.ok && archiveBytes != null) {
                _uiState.update { old ->
                    old.pendingExportBytes?.fill(0)
                    old.copy(busy = false, pendingExportBytes = archiveBytes)
                }
                onReadyToSaveDocument("stronghold-dead-drop.shvault")
            } else {
                _uiState.update {
                    it.copy(busy = false, errorMessage = res.error ?: "PQ .shvault export failed.")
                }
            }
        }
    }

    fun writePendingExportToUri(targetUri: Uri) {
        val bytes = _uiState.value.pendingExportBytes ?: return
        val startEpoch = uiEpoch.get()
        _uiState.update { it.copy(busy = true) }
        viewModelScope.launch {
            val (ok, fsyncWarning) = withContext(Dispatchers.IO) {
                if (uiEpoch.get() != startEpoch) {
                    bytes.fill(0)
                    return@withContext (false to null)
                }
                var targetOpenedOrTruncated = false
                var verifiedWrite = false
                var syncWarning: String? = null
                try {
                    targetOpenedOrTruncated = true
                    val opened = openTruncatingWriteDescriptor(targetUri)?.use { descriptor ->
                        if (uiEpoch.get() != startEpoch) {
                            return@use true
                        }
                        FileOutputStream(descriptor.fileDescriptor).use { out ->
                            out.write(bytes)
                            out.flush()
                            val synced = runCatching { Os.fsync(descriptor.fileDescriptor) }.isSuccess
                            if (!synced) {
                                syncWarning = "destination provider did not confirm fsync"
                            }
                        }
                        verifiedWrite = (uiEpoch.get() == startEpoch)
                        true
                    } ?: false
                    if (!opened) {
                        targetOpenedOrTruncated = false
                    }
                    verifiedWrite to syncWarning
                } catch (_: OutOfMemoryError) {
                    false to null
                } catch (_: Exception) {
                    false to null
                } finally {
                    bytes.fill(0)
                    if (targetOpenedOrTruncated && !verifiedWrite) {
                        withContext(NonCancellable) {
                            cleanupFailedExportUri(targetUri)
                        }
                    }
                }
            }
            if (uiEpoch.get() != startEpoch) return@launch
            _uiState.update {
                it.copy(
                    busy = false,
                    pendingExportBytes = null,
                    transientMessage = when {
                        ok && fsyncWarning != null ->
                            "Exported signed ML-KEM-768 + ML-DSA-65 .shvault archive (warning: $fsyncWarning)."
                        ok ->
                            "Exported signed ML-KEM-768 + ML-DSA-65 .shvault archive."
                        else ->
                            null
                    },
                    errorMessage = if (!ok) "Failed to write .shvault destination." else null
                )
            }
        }
    }

    fun importShvaultFromUri(sourceUri: Uri, exportPassphrase: String?) {
        val startEpoch = uiEpoch.get()
        _uiState.update { it.copy(busy = true, errorMessage = null) }
        viewModelScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                val triple = readUriIntoRam(sourceUri) ?: return@withContext null
                val (_, _, rawArchive) = triple
                val importRes = try {
                    StrongHoldBridge.importShvault(rawArchive, exportPassphrase)
                } finally {
                    rawArchive.fill(0)
                }
                val listRes = if (uiEpoch.get() == startEpoch && importRes.ok) {
                    StrongHoldBridge.listItems(
                        _uiState.value.searchQuery,
                        _uiState.value.selectedCategory
                    )
                } else {
                    null
                }
                importRes to listRes
            }
            if (uiEpoch.get() != startEpoch) return@launch
            if (outcome == null) {
                _uiState.update { it.copy(busy = false, errorMessage = "Unable to read .shvault file.") }
                return@launch
            }
            val (importRes, listRes) = outcome
            if (importRes.ok) {
                val count = importRes.importedCount ?: 0
                _uiState.update {
                    it.copy(
                        busy = false,
                        items = listRes?.items ?: it.items,
                        status = listRes?.status ?: importRes.status ?: it.status,
                        transientMessage = "Verified ML-DSA-65 + Ed25519 signature & imported $count item(s)."
                    )
                }
            } else {
                _uiState.update {
                    it.copy(
                        busy = false,
                        errorMessage = importRes.error ?: "Signature or decryption failed for .shvault."
                    )
                }
            }
        }
    }

    override fun onCleared() {
        forensicLifecycle.stop()
        zeroizeAndResetSession(refreshStatusAsync = false)
        super.onCleared()
    }

    private fun closeActiveDetailResources() {
        val current = _uiState.value.activeDetail
        if (current is ActiveItemDetail.DocumentDetail) {
            runCatching { current.pdfSession?.close() }
        }
    }

    /**
     * Immediately clears the OS clipboard on `onStop`, `zeroize`, ViewModel disposal, or 20s timer expiry.
     */
    fun scrubClipboardImmediate() {
        clipboardClearJob?.cancel()
        clipboardClearJob = null
        val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        if (copiedSecretActive || (_uiState.value.clipboardCountdownSec > 0)) {
            runCatching { cm?.clearPrimaryClip() }
        } else {
            runCatching { cm?.clearPrimaryClip() }
        }
        copiedSecretActive = false
        _uiState.update { it.copy(clipboardCountdownSec = 0) }
    }

    private fun openTruncatingWriteDescriptor(uri: Uri) =
        runCatching { appContext.contentResolver.openFileDescriptor(uri, "rwt") }.getOrNull()
            ?: runCatching { appContext.contentResolver.openFileDescriptor(uri, "wt") }.getOrNull()

    private fun cleanupFailedExportUri(uri: Uri) {
        val unlinked = runCatching {
            DocumentsContract.deleteDocument(appContext.contentResolver, uri)
        }.getOrDefault(false)
        if (!unlinked) {
            runCatching {
                appContext.contentResolver.openFileDescriptor(uri, "wt")?.use { pfd ->
                    runCatching { Os.ftruncate(pfd.fileDescriptor, 0L) }
                    runCatching { Os.fsync(pfd.fileDescriptor) }
                }
            }
        }
    }

    private fun queryDocumentFlags(uri: Uri): Int {
        var flags = 0
        runCatching {
            appContext.contentResolver.query(
                uri,
                arrayOf(DocumentsContract.Document.COLUMN_FLAGS),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_FLAGS)
                    if (idx >= 0 && !cursor.isNull(idx)) {
                        flags = cursor.getInt(idx)
                    }
                }
            }
        }
        return flags
    }

    private fun confirmSourceUriAbsent(uri: Uri): Boolean {
        return try {
            val cursor = appContext.contentResolver.query(
                uri,
                arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID),
                null,
                null,
                null
            )
            if (cursor == null) {
                CounterForensicTransferPolicy.isSourceDeletionConfirmed(
                    cursorOpened = false,
                    cursorCount = -1,
                    threwNotFound = false
                )
            } else {
                cursor.use { c ->
                    CounterForensicTransferPolicy.isSourceDeletionConfirmed(
                        cursorOpened = true,
                        cursorCount = c.count,
                        threwNotFound = false
                    )
                }
            }
        } catch (_: FileNotFoundException) {
            CounterForensicTransferPolicy.isSourceDeletionConfirmed(
                cursorOpened = false,
                cursorCount = -1,
                threwNotFound = true
            )
        } catch (_: SecurityException) {
            CounterForensicTransferPolicy.isSourceDeletionConfirmed(
                cursorOpened = false,
                cursorCount = -1,
                threwNotFound = true
            )
        } catch (_: Exception) {
            CounterForensicTransferPolicy.isSourceDeletionConfirmed(
                cursorOpened = false,
                cursorCount = -1,
                threwNotFound = false
            )
        }
    }

    private fun queryPreReadUriMetadata(uri: Uri): PreReadUriMetadata {
        val resolver = appContext.contentResolver
        val mime = resolver.getType(uri) ?: "application/octet-stream"
        var displayName = "imported_file"
        var declaredSize: Long? = null
        var lastModified: Long? = null
        var flags: Int? = null
        runCatching {
            resolver.query(
                uri,
                arrayOf(
                    OpenableColumns.DISPLAY_NAME,
                    OpenableColumns.SIZE,
                    DocumentsContract.Document.COLUMN_LAST_MODIFIED,
                    DocumentsContract.Document.COLUMN_FLAGS
                ),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    val modIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_LAST_MODIFIED)
                    val flagsIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_FLAGS)
                    if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                        displayName = cursor.getString(nameIdx)
                    }
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        val sz = cursor.getLong(sizeIdx)
                        if (sz >= 0L) declaredSize = sz
                    }
                    if (modIdx >= 0 && !cursor.isNull(modIdx)) {
                        lastModified = cursor.getLong(modIdx)
                    }
                    if (flagsIdx >= 0 && !cursor.isNull(flagsIdx)) {
                        flags = cursor.getInt(flagsIdx)
                    }
                }
            }
        }
        return PreReadUriMetadata(
            displayName = displayName,
            mimeType = mime,
            declaredSize = declaredSize,
            preLastModified = lastModified,
            documentFlags = flags
        )
    }

    private fun queryPostReadSizeAndModified(uri: Uri): Pair<Long?, Long?> {
        var postSize: Long? = null
        var postMod: Long? = null
        runCatching {
            appContext.contentResolver.query(
                uri,
                arrayOf(
                    OpenableColumns.SIZE,
                    DocumentsContract.Document.COLUMN_LAST_MODIFIED
                ),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    val modIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_LAST_MODIFIED)
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        val sz = cursor.getLong(sizeIdx)
                        if (sz >= 0L) postSize = sz
                    }
                    if (modIdx >= 0 && !cursor.isNull(modIdx)) {
                        postMod = cursor.getLong(modIdx)
                    }
                }
            }
        }
        return postSize to postMod
    }

    private suspend fun streamUriIntoEngine(
        uri: Uri,
        kind: VaultItemKind,
        lockedQuickDrop: Boolean,
        moveRequested: Boolean
    ): StreamImportOutcome = kotlinx.coroutines.coroutineScope {
        val photoCapMsg =
            "Photos with automatic RAM EXIF stripping are capped at 64 MiB — import larger raw media via File (up to 2 GiB)."
        val preMeta = queryPreReadUriMetadata(uri)
        val declaredSize = preMeta.declaredSize ?: -1L

        if (kind == VaultItemKind.PHOTO && declaredSize > MAX_PHOTO_EXIF_BYTES) {
            return@coroutineScope StreamImportOutcome(
                dispatch = DispatchResult(ok = false, error = photoCapMsg)
            )
        }
        if (declaredSize > MAX_STREAM_FILE_BYTES) {
            return@coroutineScope StreamImportOutcome(
                dispatch = DispatchResult(
                    ok = false,
                    error = "Selected file exceeds the 2 GiB (2,048 MiB) item limit."
                )
            )
        }

        val eligibleAuthority = CounterForensicTransferPolicy.isMoveIntoVaultEligible(
            moveToggleEnabled = moveRequested,
            lockedQuickDrop = lockedQuickDrop,
            kind = kind,
            scheme = uri.scheme,
            authority = uri.authority,
            documentFlags = preMeta.documentFlags ?: 0
        )
        val preMetaComplete =
            preMeta.declaredSize != null &&
                preMeta.declaredSize >= 0L &&
                preMeta.preLastModified != null &&
                preMeta.documentFlags != null
        val beginWithPendingSourceDelete = eligibleAuthority && preMetaComplete

        val subtitle = when {
            lockedQuickDrop && kind == VaultItemKind.PHOTO -> "EXIF-Stripped PQ Quick-Drop"
            lockedQuickDrop -> "PQ Quick-Drop File"
            kind == VaultItemKind.PHOTO -> "RAM EXIF/GPS Stripped"
            else -> preMeta.mimeType
        }

        val beginRes = if (lockedQuickDrop) {
            StrongHoldBridge.quickDropStreamBegin(
                kind = kind,
                title = preMeta.displayName,
                subtitle = subtitle,
                tags = listOf("quick-drop"),
                mimeType = preMeta.mimeType
            )
        } else {
            StrongHoldBridge.streamPutBegin(
                id = null,
                kind = kind,
                title = preMeta.displayName,
                subtitle = subtitle,
                tags = emptyList(),
                mimeType = preMeta.mimeType,
                sourceDeletePending = beginWithPendingSourceDelete
            )
        }

        val streamId = beginRes.streamId
        if (!beginRes.ok || streamId.isNullOrEmpty()) {
            return@coroutineScope StreamImportOutcome(
                dispatch = DispatchResult(
                    ok = false,
                    error = beginRes.error ?: "Failed to initialize encrypted upload stream."
                )
            )
        }

        val buf = ByteArray(STREAM_IO_BUFFER_BYTES)
        var finished = false
        try {
            val inputStream = appContext.contentResolver.openInputStream(uri)
            if (inputStream == null) {
                StrongHoldBridge.streamAbort(streamId)
                finished = true
                return@coroutineScope StreamImportOutcome(
                    dispatch = DispatchResult(
                        ok = false,
                        error = "Unable to open selected content URI."
                    )
                )
            }

            var streamedBytes = 0L
            inputStream.use { input ->
                while (true) {
                    ensureActive()
                    val n = input.read(buf)
                    if (n < 0) break
                    if (n == 0) continue

                    streamedBytes += n
                    if (kind == VaultItemKind.PHOTO && streamedBytes > MAX_PHOTO_EXIF_BYTES) {
                        StrongHoldBridge.streamAbort(streamId)
                        finished = true
                        return@coroutineScope StreamImportOutcome(
                            dispatch = DispatchResult(ok = false, error = photoCapMsg)
                        )
                    }
                    if (streamedBytes > MAX_STREAM_FILE_BYTES) {
                        StrongHoldBridge.streamAbort(streamId)
                        finished = true
                        return@coroutineScope StreamImportOutcome(
                            dispatch = DispatchResult(
                                ok = false,
                                error = "Selected file exceeds the 2 GiB (2,048 MiB) item limit."
                            )
                        )
                    }

                    val chunkRes = StrongHoldBridge.streamWriteChunkChecked(streamId, buf, n)
                    if (!chunkRes.ok) {
                        StrongHoldBridge.streamAbort(streamId)
                        finished = true
                        return@coroutineScope StreamImportOutcome(dispatch = chunkRes)
                    }

                    val pct = if (declaredSize > 0L) {
                        (streamedBytes.toFloat() / declaredSize.toFloat()).coerceIn(0f, 1f)
                    } else {
                        null
                    }
                    val label = if (declaredSize > 0L) {
                        "Encrypting ${formatTransferBytes(streamedBytes)} / ${formatTransferBytes(declaredSize)}..."
                    } else {
                        "Encrypting ${formatTransferBytes(streamedBytes)}..."
                    }
                    _uiState.update { st ->
                        st.copy(transferProgress = pct, transferLabel = label)
                    }
                }
            }

            // A1/B4: Verify streamed length matches declaredSize AND postSize independently,
            // plus stable (SIZE, COLUMN_LAST_MODIFIED) BEFORE StreamFinish!
            val (postSize, postLastModified) = queryPostReadSizeAndModified(uri)
            val stabilityError = CounterForensicTransferPolicy.validateStreamImportStability(
                declaredSize = preMeta.declaredSize,
                preLastModified = preMeta.preLastModified,
                postSize = postSize,
                postLastModified = postLastModified,
                streamedBytes = streamedBytes
            )
            if (stabilityError != null) {
                StrongHoldBridge.streamAbort(streamId)
                finished = true
                return@coroutineScope StreamImportOutcome(
                    dispatch = DispatchResult(ok = false, error = stabilityError)
                )
            }

            val finRes = StrongHoldBridge.streamFinish(streamId)
            finished = true
            if (!finRes.ok) {
                return@coroutineScope StreamImportOutcome(dispatch = finRes)
            }

            val moveWasRequestedOnDoc =
                moveRequested && !lockedQuickDrop && kind == VaultItemKind.DOCUMENT
            val moveAuthorized = eligibleAuthority &&
                CounterForensicTransferPolicy.canAuthorizeDestructiveMoveIn(
                    declaredSize = preMeta.declaredSize,
                    preLastModified = preMeta.preLastModified,
                    postSize = postSize,
                    postLastModified = postLastModified,
                    documentFlags = preMeta.documentFlags,
                    catalogDurable = finRes.catalogDurable
                )

            var finalFinRes = finRes
            val downgradeNotice = when {
                !moveWasRequestedOnDoc || moveAuthorized -> null
                !eligibleAuthority ->
                    "Imported copy only — provider does not support verified local source removal."
                else -> {
                    // Downgraded from Move to Copy because post-read provider metadata was missing
                    // or parent-directory fsync (`catalogDurable`) was incomplete.
                    val itemId = finRes.item?.id
                    if (beginWithPendingSourceDelete && !itemId.isNullOrEmpty()) {
                        val clearRes = StrongHoldBridge.setSourceDeletePending(itemId, pending = false)
                        if (clearRes.ok && clearRes.item != null) {
                            finalFinRes = finRes.copy(
                                item = clearRes.item,
                                status = clearRes.status ?: finRes.status
                            )
                        }
                    }
                    "Imported verified copy; original kept because provider metadata or directory sync was incomplete"
                }
            }

            StreamImportOutcome(
                dispatch = finalFinRes,
                streamedBytes = streamedBytes,
                effectiveMove = moveAuthorized,
                downgradeNotice = downgradeNotice,
                documentFlags = preMeta.documentFlags ?: 0,
                postSize = postSize,
                postLastModified = postLastModified
            )
        } catch (e: CancellationException) {
            if (!finished) {
                runCatching { StrongHoldBridge.streamAbort(streamId) }
            }
            throw e
        } catch (_: OutOfMemoryError) {
            if (!finished) {
                runCatching { StrongHoldBridge.streamAbort(streamId) }
            }
            StreamImportOutcome(
                dispatch = DispatchResult(ok = false, error = "Out of memory during streaming encryption.")
            )
        } catch (e: Exception) {
            if (!finished) {
                runCatching { StrongHoldBridge.streamAbort(streamId) }
            }
            StreamImportOutcome(
                dispatch = DispatchResult(ok = false, error = e.message ?: "Streaming encryption failed.")
            )
        } finally {
            buf.fill(0)
        }
    }

    private fun formatTransferBytes(bytes: Long): String =
        CounterForensicTransferPolicy.formatSummarySize(bytes)

    private fun readUriIntoRam(uri: Uri): Triple<String, String, ByteArray>? {
        return try {
            val resolver = appContext.contentResolver
            val mime = resolver.getType(uri) ?: "application/octet-stream"
            var displayName = "imported_file"
            var declaredSize = -1L
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                        if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                            displayName = cursor.getString(nameIdx)
                        }
                        if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                            declaredSize = cursor.getLong(sizeIdx)
                        }
                    }
                }
            val maxBytes = 64 * 1024 * 1024
            if (declaredSize > maxBytes.toLong()) return null

            val initialCap = if (declaredSize > 0L) declaredSize.toInt() else 65_536
            var acc = ByteArray(initialCap)
            val buf = ByteArray(32_768)
            var used = 0

            val bytes = try {
                resolver.openInputStream(uri)?.use { input ->
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        if (n == 0) continue
                        if (used.toLong() + n.toLong() > maxBytes.toLong()) {
                            acc.fill(0)
                            return null
                        }
                        val needed = used + n
                        if (needed > acc.size) {
                            val newCap = minOf(maxBytes, maxOf(acc.size * 2, needed))
                            val grown = ByteArray(newCap)
                            System.arraycopy(acc, 0, grown, 0, used)
                            acc.fill(0)
                            acc = grown
                        }
                        System.arraycopy(buf, 0, acc, used, n)
                        used += n
                    }
                    if (used == acc.size) {
                        acc
                    } else {
                        val exact = acc.copyOf(used)
                        acc.fill(0)
                        exact
                    }
                }
            } catch (t: Throwable) {
                acc.fill(0)
                throw t
            } finally {
                buf.fill(0)
            } ?: run {
                acc.fill(0)
                return null
            }

            Triple(displayName, mime, bytes)
        } catch (_: OutOfMemoryError) {
            null
        } catch (_: Exception) {
            null
        }
    }

    private fun parseTags(csv: String): List<String> =
        csv.split(",")
            .map { it.trim() }
            .filter { it.isNotEmpty() }

    private fun isLowRamDevice(): Boolean {
        val am = appContext.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            ?: return false
        val info = ActivityManager.MemoryInfo()
        am.getMemoryInfo(info)
        return am.isLowRamDevice || info.totalMem <= 4_294_967_296L
    }
}

package org.stronghold.vault

import android.app.ActivityManager
import android.app.Application
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import android.os.PersistableBundle
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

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

data class StrongHoldUiState(
    val ready: Boolean = false,
    val busy: Boolean = false,
    val status: VaultStatusUi = VaultStatusUi(),
    val siliconTier: SiliconSecurityTier = SiliconSecurityTier.HARDWARE_TEE,
    val biometricTrapArmed: Boolean = false,
    val searchQuery: String = "",
    val selectedCategory: VaultItemKind? = null,
    val items: List<VaultItemSummary> = emptyList(),
    val activeDetail: ActiveItemDetail? = null,
    val clipboardCountdownSec: Int = 0,
    val pendingExportBytes: ByteArray? = null,
    val transferProgress: Float? = null,
    val transferLabel: String? = null,
    val transientMessage: String? = null,
    val errorMessage: String? = null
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

    private var clipboardClearJob: Job? = null
    private var copiedSecretActive: Boolean = false
    private val uiEpoch = java.util.concurrent.atomic.AtomicLong(0L)
    @Volatile
    private var pendingStreamExportItemId: String? = null

    init {
        initializeEngine()
    }

    private fun initializeEngine() {
        val startEpoch = uiEpoch.get()
        viewModelScope.launch {
            val (initRes, tier, bioArmed) = withContext(Dispatchers.IO) {
                val rootPath = appContext.noBackupFilesDir.absolutePath
                val (k0, k1) = enclave.unwrapSlotSecretsBase64()
                var res = StrongHoldBridge.initStorage(rootPath, k0, k1)
                val dir = res.hardwareDirective
                if (dir is HardwareDirectiveUi.RotateAliasToChaff) {
                    val opId = dir.opId
                    if (opId.isNullOrBlank()) {
                        StrongHoldBridge.zeroizeNow()
                        res = DispatchResult(ok = false, error = "duress_op_id_required")
                    } else if (enclave.rotateAliasToChaff(dir.aliasIndex)) {
                        val confirmed = StrongHoldBridge.confirmDuressShred(opId)
                        if (confirmed.ok) {
                            res = confirmed
                        } else {
                            StrongHoldBridge.zeroizeNow()
                            res = confirmed
                        }
                    } else {
                        StrongHoldBridge.zeroizeNow()
                        res = DispatchResult(ok = false, error = "silicon_key_destroy_failed")
                    }
                }
                Triple(res, enclave.detectSiliconTier(), enclave.isBiometricTrapConfigured())
            }
            if (uiEpoch.get() != startEpoch) {
                StrongHoldBridge.zeroizeNow()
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

    fun dismissMessages() {
        _uiState.update { it.copy(transientMessage = null, errorMessage = null) }
    }

    /**
     * Immediate counter-forensic RAM key zeroization + single-fsync batch stream-chunk shred
     * invoked by manual Lock, USB attach, screen-off, ADB toggle, backgrounding, or 120s timeout.
     */
    fun lockAndZeroizeImmediate() {
        val lockEpoch = uiEpoch.incrementAndGet()
        StrongHoldBridge.zeroizeNow()
        pendingStreamExportItemId = null
        closeActiveDetailResources()
        scrubClipboardImmediate()
        val bioArmed = runCatching { enclave.isBiometricTrapConfigured() }.getOrDefault(false)
        _uiState.update { current ->
            current.pendingExportBytes?.fill(0)
            current.copy(
                busy = false,
                status = current.status.copy(
                    unlocked = false,
                    itemCount = 0,
                    pqKemFingerprintHex = null,
                    pqKemPublicKeyB64 = null
                ),
                biometricTrapArmed = bioArmed,
                items = emptyList(),
                activeDetail = null,
                pendingExportBytes = null,
                transferProgress = null,
                transferLabel = null,
                searchQuery = "",
                selectedCategory = null
            )
        }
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
                StrongHoldBridge.zeroizeNow()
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
            val (res, items) = withContext(Dispatchers.IO) {
                val (k0, k1) = enclave.unwrapSlotSecretsBase64()
                var unlockRes = StrongHoldBridge.unlockPassphrase(passphrase, k0, k1)
                if (unlockRes.ok) {
                    val dir = unlockRes.hardwareDirective
                    if (dir is HardwareDirectiveUi.RotateAliasToChaff) {
                        if (dir.opId.isNullOrBlank()) {
                            StrongHoldBridge.zeroizeNow()
                            return@withContext (
                                DispatchResult(ok = false, error = "duress_op_id_required") to emptyList()
                            )
                        }
                        // Two-phase silicon-first duress: verify silicon key deletion FIRST,
                        // then immediately dispatch `confirm_duress_shred` to shred storage & open Decoy.
                        val siliconRotated = enclave.rotateAliasToChaff(dir.aliasIndex)
                        if (!siliconRotated) {
                            StrongHoldBridge.zeroizeNow()
                            return@withContext (
                                DispatchResult(ok = false, error = "silicon_key_destroy_failed") to emptyList()
                            )
                        }
                        unlockRes = StrongHoldBridge.confirmDuressShred(dir.opId)
                        if (!unlockRes.ok) {
                            StrongHoldBridge.zeroizeNow()
                            return@withContext (unlockRes to emptyList())
                        }
                    }
                    val listed = StrongHoldBridge.listItems("", null)
                    unlockRes to listed.items
                } else {
                    unlockRes to emptyList()
                }
            }
            if (uiEpoch.get() != startEpoch) {
                StrongHoldBridge.zeroizeNow()
                return@launch
            }
            if (res.ok && res.status != null) {
                // Zero-panic seamless transition regardless of Primary or Decoy unlock!
                _uiState.update {
                    it.copy(
                        busy = false,
                        status = res.status,
                        items = items,
                        searchQuery = "",
                        selectedCategory = null,
                        errorMessage = null,
                        transientMessage = null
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
            val (res, items) = withContext(Dispatchers.IO) {
                val bioB64 = enclave.unwrapBiometricTrapSecretBase64()
                    ?: return@withContext (DispatchResult(ok = false, error = "biometric_not_configured") to emptyList())
                val (k0, k1) = enclave.unwrapSlotSecretsBase64()
                var duressRes = StrongHoldBridge.triggerBiometricDuress(bioB64, k0, k1)
                if (duressRes.ok) {
                    val dir = duressRes.hardwareDirective
                    if (dir is HardwareDirectiveUi.RotateAliasToChaff) {
                        if (dir.opId.isNullOrBlank()) {
                            StrongHoldBridge.zeroizeNow()
                            return@withContext (
                                DispatchResult(ok = false, error = "duress_op_id_required") to emptyList()
                            )
                        }
                        val siliconRotated = enclave.rotateAliasToChaff(dir.aliasIndex)
                        if (!siliconRotated) {
                            StrongHoldBridge.zeroizeNow()
                            return@withContext (
                                DispatchResult(ok = false, error = "silicon_key_destroy_failed") to emptyList()
                            )
                        }
                        duressRes = StrongHoldBridge.confirmDuressShred(dir.opId)
                        if (!duressRes.ok) {
                            StrongHoldBridge.zeroizeNow()
                            return@withContext (duressRes to emptyList())
                        }
                    }
                    val listed = StrongHoldBridge.listItems("", null)
                    duressRes to listed.items
                } else {
                    duressRes to emptyList()
                }
            }
            if (uiEpoch.get() != startEpoch) {
                StrongHoldBridge.zeroizeNow()
                return@launch
            }
            if (res.ok && res.status != null) {
                _uiState.update {
                    it.copy(
                        busy = false,
                        status = res.status,
                        items = items,
                        searchQuery = "",
                        selectedCategory = null,
                        errorMessage = null,
                        transientMessage = null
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
                streamUriIntoEngine(uri = uri, kind = kind, lockedQuickDrop = true)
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

    fun importMediaFromUri(uri: Uri, kind: VaultItemKind) {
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
            val (streamRes, listRes) = withContext(Dispatchers.IO) {
                val res = streamUriIntoEngine(uri = uri, kind = kind, lockedQuickDrop = false)
                val listed = if (res.ok) {
                    StrongHoldBridge.listItems(
                        _uiState.value.searchQuery,
                        _uiState.value.selectedCategory
                    )
                } else {
                    null
                }
                res to listed
            }
            if (streamRes.ok) {
                closeActiveDetailResources()
                _uiState.update {
                    it.copy(
                        busy = false,
                        status = listRes?.status ?: streamRes.status ?: it.status,
                        items = listRes?.items ?: it.items,
                        activeDetail = null,
                        transferProgress = null,
                        transferLabel = null,
                        transientMessage = "Saved encrypted ${kind.displayLabel.dropLast(1).lowercase()}."
                    )
                }
            } else {
                _uiState.update {
                    it.copy(
                        busy = false,
                        transferProgress = null,
                        transferLabel = null,
                        errorMessage = streamRes.error ?: "Failed to import file."
                    )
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
        _uiState.update { it.copy(busy = true, errorMessage = null) }
        viewModelScope.launch {
            val (putRes, listRes) = withContext(Dispatchers.IO) {
                val res = StrongHoldBridge.putItem(id, kind, title, subtitle, tags, mimeType, bytes)
                bytes.fill(0)
                val listed = StrongHoldBridge.listItems(
                    _uiState.value.searchQuery,
                    _uiState.value.selectedCategory
                )
                res to listed
            }
            if (putRes.ok) {
                closeActiveDetailResources()
                _uiState.update {
                    it.copy(
                        busy = false,
                        status = listRes.status ?: putRes.status ?: it.status,
                        items = listRes.items,
                        activeDetail = null,
                        transientMessage = "Saved encrypted ${kind.displayLabel.dropLast(1).lowercase()}."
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
        title: String,
        onLaunchCreateDocument: (String) -> Unit
    ) {
        pendingStreamExportItemId = itemId
        onLaunchCreateDocument(title.trim().ifEmpty { "stronghold-export.bin" })
    }

    fun cancelPendingStreamExport() {
        pendingStreamExportItemId = null
    }

    fun exportItemStreamingToUri(targetUri: Uri) {
        val itemId = pendingStreamExportItemId ?: return
        pendingStreamExportItemId = null
        val startEpoch = uiEpoch.get()
        _uiState.update {
            it.copy(
                busy = true,
                errorMessage = null,
                transientMessage = null,
                transferProgress = 0f,
                transferLabel = "Preparing decrypted stream export..."
            )
        }
        viewModelScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                val metaRes = StrongHoldBridge.getItemMeta(itemId)
                if (!metaRes.ok || metaRes.item == null) {
                    return@withContext Result.failure<Pair<String, Long>>(
                        IllegalStateException(metaRes.error ?: "Unable to read item metadata.")
                    )
                }
                val summary = metaRes.item
                val chunkCount = metaRes.chunkCount ?: 0
                val totalBytes = summary.sizeBytes
                var exportedBytes = 0L

                try {
                    var lockedMidExport = false
                    val wrote = appContext.contentResolver.openOutputStream(targetUri)?.use { output ->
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
                                    chunk.fill(0)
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
                        }
                        true
                    } ?: false

                    if (lockedMidExport) {
                        Result.failure(IllegalStateException("Vault locked during streaming export."))
                    } else if (!wrote) {
                        Result.failure(IllegalStateException("Unable to open destination file stream."))
                    } else {
                        Result.success(summary.title to exportedBytes)
                    }
                } catch (_: OutOfMemoryError) {
                    Result.failure(IllegalStateException("Out of memory during streaming export."))
                } catch (e: Exception) {
                    Result.failure(e)
                }
            }

            if (uiEpoch.get() != startEpoch) return@launch

            _uiState.update { st ->
                outcome.fold(
                    onSuccess = { (title, bytes) ->
                        st.copy(
                            busy = false,
                            transferProgress = null,
                            transferLabel = null,
                            transientMessage = "Stream-exported $title (${formatTransferBytes(bytes)}) with <= 4 MiB RAM."
                        )
                    },
                    onFailure = { err ->
                        st.copy(
                            busy = false,
                            transferProgress = null,
                            transferLabel = null,
                            errorMessage = err.message ?: "Streaming export failed."
                        )
                    }
                )
            }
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
        _uiState.update { it.copy(busy = true, errorMessage = null) }
        viewModelScope.launch {
            val (delRes, listRes) = withContext(Dispatchers.IO) {
                val d = StrongHoldBridge.deleteItem(itemId)
                val l = StrongHoldBridge.listItems(
                    _uiState.value.searchQuery,
                    _uiState.value.selectedCategory
                )
                d to l
            }
            if (delRes.ok) {
                closeActiveDetailResources()
                _uiState.update {
                    it.copy(
                        busy = false,
                        activeDetail = null,
                        items = listRes.items,
                        status = listRes.status ?: delRes.status ?: it.status,
                        transientMessage = "Cryptographically shredded item blocks."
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
        _uiState.update { it.copy(busy = true) }
        viewModelScope.launch {
            val ok = withContext(Dispatchers.IO) {
                try {
                    appContext.contentResolver.openOutputStream(targetUri)?.use { out ->
                        out.write(bytes)
                        out.flush()
                    } != null
                } catch (_: OutOfMemoryError) {
                    false
                } catch (_: Exception) {
                    false
                } finally {
                    bytes.fill(0)
                }
            }
            _uiState.update {
                it.copy(
                    busy = false,
                    pendingExportBytes = null,
                    transientMessage = if (ok) {
                        "Exported signed ML-KEM-768 + ML-DSA-65 .shvault archive."
                    } else {
                        null
                    },
                    errorMessage = if (!ok) "Failed to write .shvault destination." else null
                )
            }
        }
    }

    fun importShvaultFromUri(sourceUri: Uri, exportPassphrase: String?) {
        _uiState.update { it.copy(busy = true, errorMessage = null) }
        viewModelScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                val triple = readUriIntoRam(sourceUri) ?: return@withContext null
                val (_, _, rawArchive) = triple
                val importRes = StrongHoldBridge.importShvault(rawArchive, exportPassphrase)
                rawArchive.fill(0)
                val listRes = StrongHoldBridge.listItems(
                    _uiState.value.searchQuery,
                    _uiState.value.selectedCategory
                )
                importRes to listRes
            }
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
                        items = listRes.items,
                        status = listRes.status ?: importRes.status ?: it.status,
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
        closeActiveDetailResources()
        scrubClipboardImmediate()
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

    private fun queryUriMetadata(uri: Uri): Triple<String, String, Long> {
        val resolver = appContext.contentResolver
        val mime = resolver.getType(uri) ?: "application/octet-stream"
        var displayName = "imported_file"
        var declaredSize = -1L
        runCatching {
            resolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                null,
                null,
                null
            )?.use { cursor ->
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
        }
        return Triple(displayName, mime, declaredSize)
    }

    private suspend fun streamUriIntoEngine(
        uri: Uri,
        kind: VaultItemKind,
        lockedQuickDrop: Boolean
    ): DispatchResult = kotlinx.coroutines.coroutineScope {
        val photoCapMsg =
            "Photos with automatic RAM EXIF stripping are capped at 64 MiB — import larger raw media via File (up to 2 GiB)."
        val (displayName, resolvedMime, declaredSize) = queryUriMetadata(uri)

        if (kind == VaultItemKind.PHOTO && declaredSize > MAX_PHOTO_EXIF_BYTES) {
            return@coroutineScope DispatchResult(ok = false, error = photoCapMsg)
        }
        if (declaredSize > MAX_STREAM_FILE_BYTES) {
            return@coroutineScope DispatchResult(
                ok = false,
                error = "Selected file exceeds the 2 GiB (2,048 MiB) item limit."
            )
        }

        val subtitle = when {
            lockedQuickDrop && kind == VaultItemKind.PHOTO -> "EXIF-Stripped PQ Quick-Drop"
            lockedQuickDrop -> "PQ Quick-Drop File"
            kind == VaultItemKind.PHOTO -> "RAM EXIF/GPS Stripped"
            else -> resolvedMime
        }

        val beginRes = if (lockedQuickDrop) {
            StrongHoldBridge.quickDropStreamBegin(
                kind = kind,
                title = displayName,
                subtitle = subtitle,
                tags = listOf("quick-drop"),
                mimeType = resolvedMime
            )
        } else {
            StrongHoldBridge.streamPutBegin(
                id = null,
                kind = kind,
                title = displayName,
                subtitle = subtitle,
                tags = emptyList(),
                mimeType = resolvedMime
            )
        }

        val streamId = beginRes.streamId
        if (!beginRes.ok || streamId.isNullOrEmpty()) {
            return@coroutineScope DispatchResult(
                ok = false,
                error = beginRes.error ?: "Failed to initialize encrypted upload stream."
            )
        }

        val buf = ByteArray(STREAM_IO_BUFFER_BYTES)
        var finished = false
        try {
            val inputStream = appContext.contentResolver.openInputStream(uri)
            if (inputStream == null) {
                StrongHoldBridge.streamAbort(streamId)
                finished = true
                return@coroutineScope DispatchResult(
                    ok = false,
                    error = "Unable to open selected content URI."
                )
            }

            inputStream.use { input ->
                var streamedBytes = 0L
                while (true) {
                    ensureActive()
                    val n = input.read(buf)
                    if (n < 0) break
                    if (n == 0) continue

                    streamedBytes += n
                    if (kind == VaultItemKind.PHOTO && streamedBytes > MAX_PHOTO_EXIF_BYTES) {
                        StrongHoldBridge.streamAbort(streamId)
                        finished = true
                        return@coroutineScope DispatchResult(ok = false, error = photoCapMsg)
                    }
                    if (streamedBytes > MAX_STREAM_FILE_BYTES) {
                        StrongHoldBridge.streamAbort(streamId)
                        finished = true
                        return@coroutineScope DispatchResult(
                            ok = false,
                            error = "Selected file exceeds the 2 GiB (2,048 MiB) item limit."
                        )
                    }

                    val chunkRes = StrongHoldBridge.streamWriteChunkChecked(streamId, buf, n)
                    if (!chunkRes.ok) {
                        StrongHoldBridge.streamAbort(streamId)
                        finished = true
                        return@coroutineScope chunkRes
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

            val finRes = StrongHoldBridge.streamFinish(streamId)
            finished = true
            finRes
        } catch (e: kotlinx.coroutines.CancellationException) {
            if (!finished) {
                runCatching { StrongHoldBridge.streamAbort(streamId) }
            }
            throw e
        } catch (_: OutOfMemoryError) {
            if (!finished) {
                runCatching { StrongHoldBridge.streamAbort(streamId) }
            }
            DispatchResult(ok = false, error = "Out of memory during streaming encryption.")
        } catch (e: Exception) {
            if (!finished) {
                runCatching { StrongHoldBridge.streamAbort(streamId) }
            }
            DispatchResult(ok = false, error = e.message ?: "Streaming encryption failed.")
        } finally {
            buf.fill(0)
        }
    }

    private fun formatTransferBytes(bytes: Long): String = when {
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KiB", bytes / 1024.0)
        bytes < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1f MiB", bytes / (1024.0 * 1024.0))
        else -> String.format(Locale.US, "%.2f GiB", bytes / (1024.0 * 1024.0 * 1024.0))
    }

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

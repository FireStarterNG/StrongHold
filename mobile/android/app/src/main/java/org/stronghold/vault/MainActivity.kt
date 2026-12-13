package org.stronghold.vault

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import org.stronghold.vault.ui.NoPersonalizedLearningImeScope
import org.stronghold.vault.ui.ProvisioningScreen
import org.stronghold.vault.ui.StrongHoldTheme
import org.stronghold.vault.ui.UnlockScreen
import org.stronghold.vault.ui.VaultHomeScreen

class MainActivity : FragmentActivity() {

    private class OpenDocumentWithWritePermission : ActivityResultContracts.OpenDocument() {
        override fun createIntent(context: Context, input: Array<String>): Intent {
            return super.createIntent(context, input).apply {
                addFlags(
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or
                        Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                )
            }
        }
    }

    private val viewModel: StrongHoldViewModel by viewModels()

    private val importPhotoLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        viewModel.endSystemDocumentPickerFlow()
        viewModel.consumePendingDocumentImportMoveRequested()
        if (uri != null) {
            viewModel.importMediaFromUri(uri, VaultItemKind.PHOTO, capturedMoveRequested = false)
        }
    }

    private val importDocumentCopyLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        viewModel.endSystemDocumentPickerFlow()
        viewModel.consumePendingDocumentImportMoveRequested()
        if (uri != null) {
            viewModel.importMediaFromUri(uri, VaultItemKind.DOCUMENT, capturedMoveRequested = false)
        }
    }

    private val importDocumentMoveLauncher = registerForActivityResult(
        OpenDocumentWithWritePermission()
    ) { uri ->
        viewModel.endSystemDocumentPickerFlow()
        val capturedMove = viewModel.consumePendingDocumentImportMoveRequested()
        if (uri != null) {
            viewModel.importMediaFromUri(
                uri = uri,
                kind = VaultItemKind.DOCUMENT,
                capturedMoveRequested = capturedMove
            )
        }
    }

    private val quickDropPhotoLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        viewModel.endSystemDocumentPickerFlow()
        if (uri != null) {
            viewModel.submitQuickDropUri(uri, asPhoto = true)
        }
    }

    private val quickDropFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        viewModel.endSystemDocumentPickerFlow()
        if (uri != null) {
            viewModel.submitQuickDropUri(uri, asPhoto = false)
        }
    }

    private val saveShvaultLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        viewModel.endSystemDocumentPickerFlow()
        if (uri != null) {
            viewModel.writePendingExportToUri(uri)
        }
    }

    private val saveDecryptedFileLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("*/*")
    ) { uri ->
        viewModel.endSystemDocumentPickerFlow()
        if (uri != null) {
            viewModel.exportItemStreamingToUri(uri)
        } else {
            viewModel.cancelPendingStreamExport()
        }
    }

    private val openShvaultLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        viewModel.endSystemDocumentPickerFlow()
        val pass = viewModel.consumePendingImportPassphrase()
        if (uri != null) {
            viewModel.importShvaultFromUri(uri, pass)
        }
    }

    private val mediaDeleteConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartIntentSenderForResult()
    ) { result ->
        viewModel.onMediaStoreDeleteConsentResult(result.resultCode == Activity.RESULT_OK)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        // COUNTER-FORENSIC INVARIANT: Block OS app-switcher snapshots, screenshots,
        // and screen recordings BEFORE inflating any UI content.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        super.onCreate(savedInstanceState)

        setContent {
            StrongHoldTheme {
                NoPersonalizedLearningImeScope {
                    Surface(
                        modifier = Modifier.fillMaxSize(),
                        color = MaterialTheme.colorScheme.background
                    ) {
                        val state by viewModel.uiState.collectAsState()
                        val transferActive = state.transferLabel != null
                        LaunchedEffect(transferActive) {
                            viewModel.setTransferActive(transferActive)
                            if (transferActive) {
                                window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                            } else {
                                window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                            }
                        }

                        val deleteSender = state.pendingSourceDeleteIntentSender
                        LaunchedEffect(deleteSender) {
                            if (deleteSender != null) {
                                viewModel.onMediaStoreDeleteIntentLaunched()
                                val launched = runCatching {
                                    mediaDeleteConsentLauncher.launch(
                                        IntentSenderRequest.Builder(deleteSender).build()
                                    )
                                }.isSuccess
                                if (!launched) {
                                    viewModel.onMediaStoreDeleteConsentResult(false)
                                }
                            }
                        }

                        when {
                            !state.ready -> {
                                Box(
                                    modifier = Modifier.fillMaxSize(),
                                    contentAlignment = Alignment.Center
                                ) {
                                    CircularProgressIndicator()
                                }
                            }
                            !state.status.initialized -> {
                                ProvisioningScreen(
                                    siliconTier = state.siliconTier,
                                    busy = state.busy,
                                    errorMessage = state.errorMessage,
                                    onProvision = { primary, duress, armBio, seedDecoy ->
                                        viewModel.provisionVault(primary, duress, armBio, seedDecoy)
                                    }
                                )
                            }
                            !state.status.unlocked -> {
                                UnlockScreen(
                                    siliconTier = state.siliconTier,
                                    biometricTrapArmed = state.biometricTrapArmed,
                                    quickDropAvailable = state.status.quickDropAvailable,
                                    usbDataConnected = state.usbDataConnected,
                                    busy = state.busy,
                                    transferProgress = state.transferProgress,
                                    transferLabel = state.transferLabel,
                                    transientMessage = state.pendingLockNotice ?: state.transientMessage,
                                    errorMessage = state.errorMessage,
                                    onUnlockPassphrase = { pass ->
                                        viewModel.unlockWithPassphrase(pass)
                                    },
                                    onRequestBiometricPrompt = {
                                        launchExplicitBiometricHoneyTrapPrompt()
                                    },
                                    onQuickDropNote = { title, body, tags ->
                                        viewModel.submitQuickDropNote(title, body, tags)
                                    },
                                    onQuickDropPickPhoto = {
                                        viewModel.beginSystemDocumentPickerFlow()
                                        quickDropPhotoLauncher.launch(arrayOf("image/*"))
                                    },
                                    onQuickDropPickFile = {
                                        viewModel.beginSystemDocumentPickerFlow()
                                        quickDropFileLauncher.launch(arrayOf("*/*"))
                                    },
                                    onDismissMessages = {
                                        viewModel.dismissMessages()
                                    }
                                )
                            }
                            else -> {
                                VaultHomeScreen(
                                    state = state,
                                    onUserInteraction = {
                                        viewModel.recordUserInteraction()
                                    },
                                    onLockNow = {
                                        viewModel.triggerManualLock()
                                    },
                                    onSearchAndFilter = { q, cat ->
                                        viewModel.updateSearchAndFilter(q, cat)
                                    },
                                    onToggleMoveIntoVault = { enabled ->
                                        viewModel.setMoveIntoVaultEnabled(enabled)
                                    },
                                    onMarkSourceDeleteResolved = { itemId ->
                                        viewModel.markSourceDeleteResolved(itemId)
                                    },
                                    onOpenItem = { id ->
                                        viewModel.openItemDetail(id)
                                    },
                                    onCloseDetail = {
                                        viewModel.closeItemDetail()
                                    },
                                    onOpenNoteEditor = { summary, initialBody ->
                                        viewModel.openNoteEditor(summary, initialBody)
                                    },
                                    onUpdateNoteDraft = { draft ->
                                        viewModel.updateNoteEditorDraft(draft)
                                    },
                                    onDismissNoteEditor = {
                                        viewModel.dismissNoteEditor()
                                    },
                                    onCommitNoteDraft = {
                                        viewModel.commitNoteEditorDraft()
                                    },
                                    onOpenCredentialEditor = { summary, initialCred ->
                                        viewModel.openCredentialEditor(summary, initialCred)
                                    },
                                    onUpdateCredentialDraft = { draft ->
                                        viewModel.updateCredentialEditorDraft(draft)
                                    },
                                    onDismissCredentialEditor = {
                                        viewModel.dismissCredentialEditor()
                                    },
                                    onCommitCredentialDraft = {
                                        viewModel.commitCredentialEditorDraft()
                                    },
                                    onPickPhotoToImport = {
                                        viewModel.requestPhotoImport {
                                            importPhotoLauncher.launch(arrayOf("image/*"))
                                        }
                                    },
                                    onPickDocumentToImport = {
                                        viewModel.requestDocumentImport { moveRequested ->
                                            if (moveRequested) {
                                                importDocumentMoveLauncher.launch(arrayOf("*/*"))
                                            } else {
                                                importDocumentCopyLauncher.launch(arrayOf("*/*"))
                                            }
                                        }
                                    },
                                    onDeleteItem = { id ->
                                        viewModel.deleteItem(id)
                                    },
                                    onSelectPdfPage = { pageIdx ->
                                        viewModel.selectPdfPage(pageIdx)
                                    },
                                    onVerifyLargeItemIntegrity = { itemId ->
                                        viewModel.verifyActiveLargeFileIntegrity(itemId)
                                    },
                                    onStreamExportItem = { itemId ->
                                        viewModel.requestStreamExportItem(itemId, moveOut = false) { suggestedName ->
                                            viewModel.beginSystemDocumentPickerFlow()
                                            saveDecryptedFileLauncher.launch(suggestedName)
                                        }
                                    },
                                    onMoveOutItem = { itemId ->
                                        viewModel.requestStreamExportItem(itemId, moveOut = true) { suggestedName ->
                                            viewModel.beginSystemDocumentPickerFlow()
                                            saveDecryptedFileLauncher.launch(suggestedName)
                                        }
                                    },
                                    onCopySensitive = { label, secret ->
                                        viewModel.copySensitiveSecretWithAutoClear(label, secret)
                                    },
                                    onCopyPublic = { label, value ->
                                        viewModel.copyPublicValueToClipboard(label, value)
                                    },
                                    onExportShvault = { singleId, recipientPk, exportPass ->
                                        viewModel.prepareShvaultExport(
                                            singleItemId = singleId,
                                            recipientPqPubkeyB64 = recipientPk,
                                            exportPassphrase = exportPass,
                                            onReadyToSaveDocument = { suggestedName ->
                                                viewModel.beginSystemDocumentPickerFlow()
                                                saveShvaultLauncher.launch(suggestedName)
                                            }
                                        )
                                    },
                                    onRequestImportShvaultFile = { exportPass ->
                                        viewModel.setPendingImportPassphrase(exportPass)
                                        viewModel.beginSystemDocumentPickerFlow()
                                        openShvaultLauncher.launch(arrayOf("*/*"))
                                    },
                                    onDismissMessages = {
                                        viewModel.dismissMessages()
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    override fun dispatchTouchEvent(ev: MotionEvent?): Boolean {
        viewModel.recordUserInteraction()
        return super.dispatchTouchEvent(ev)
    }

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        viewModel.recordUserInteraction()
        return super.dispatchKeyEvent(event)
    }

    override fun onStart() {
        super.onStart()
        viewModel.onActivityStarted()
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) {
            viewModel.scrubClipboardImmediate()
        }
        viewModel.onActivityStopped(isChangingConfigurations)
    }

    /**
     * Invokes Android's genuine OS `BiometricPrompt` ONLY when the user explicitly taps
     * "Unlock with Biometrics". Any enrolled fingerprint or face match executes
     * `trigger_biometric_duress` + `rotateAliasToChaff` and seamlessly opens the Decoy Vault.
     */
    private fun launchExplicitBiometricHoneyTrapPrompt() {
        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    viewModel.onBiometricHoneyTrapAuthenticated()
                }
            }
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock StrongHold")
            .setSubtitle("Authenticate to open your vault")
            .setNegativeButtonText("Use Passphrase")
            .setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.BIOMETRIC_WEAK
            )
            .setConfirmationRequired(false)
            .build()

        prompt.authenticate(promptInfo)
    }
}

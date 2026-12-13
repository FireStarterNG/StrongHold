package org.stronghold.vault.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.NoteAdd
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.stronghold.vault.ActiveItemDetail
import org.stronghold.vault.CounterForensicTransferPolicy
import org.stronghold.vault.CredentialEditorDraft
import org.stronghold.vault.CredentialPayload
import org.stronghold.vault.NoteEditorDraft
import org.stronghold.vault.StrongHoldUiState
import org.stronghold.vault.VaultItemKind
import org.stronghold.vault.VaultItemSummary

private fun Modifier.forwardDialogInteractions(onUserInteraction: () -> Unit): Modifier =
    this.pointerInput(onUserInteraction) {
        awaitPointerEventScope {
            while (true) {
                awaitPointerEvent(PointerEventPass.Initial)
                onUserInteraction()
            }
        }
    }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultHomeScreen(
    state: StrongHoldUiState,
    onUserInteraction: () -> Unit,
    onLockNow: () -> Unit,
    onSearchAndFilter: (query: String, category: VaultItemKind?) -> Unit,
    onToggleMoveIntoVault: (enabled: Boolean) -> Unit,
    onMarkSourceDeleteResolved: (itemId: String) -> Unit,
    onOpenItem: (itemId: String) -> Unit,
    onCloseDetail: () -> Unit,
    onOpenNoteEditor: (existingSummary: VaultItemSummary?, initialBody: String) -> Unit,
    onUpdateNoteDraft: (NoteEditorDraft) -> Unit,
    onDismissNoteEditor: () -> Unit,
    onCommitNoteDraft: () -> Unit,
    onOpenCredentialEditor: (existingSummary: VaultItemSummary?, initialCredential: CredentialPayload) -> Unit,
    onUpdateCredentialDraft: (CredentialEditorDraft) -> Unit,
    onDismissCredentialEditor: () -> Unit,
    onCommitCredentialDraft: () -> Unit,
    onPickPhotoToImport: () -> Unit,
    onPickDocumentToImport: () -> Unit,
    onDeleteItem: (id: String) -> Unit,
    onSelectPdfPage: (pageIndex: Int) -> Unit,
    onVerifyLargeItemIntegrity: (itemId: String) -> Unit,
    onStreamExportItem: (itemId: String) -> Unit,
    onMoveOutItem: (itemId: String) -> Unit,
    onCopySensitive: (label: String, secret: String) -> Unit,
    onCopyPublic: (label: String, text: String) -> Unit,
    onExportShvault: (singleItemId: String?, recipientPubKeyB64: String?, exportPassphrase: String?) -> Unit,
    onRequestImportShvaultFile: (exportPassphrase: String?) -> Unit,
    onDismissMessages: () -> Unit
) {
    var showShvaultSheet by remember { mutableStateOf(false) }
    var shvaultSingleItemId by remember { mutableStateOf<String?>(null) }
    var pendingMoveOutConfirmItemId by remember { mutableStateOf<String?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "StrongHold Vault",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "${state.items.size} items • ${state.siliconTier.badgeText}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                },
                actions = {
                    IconButton(
                        enabled = !state.busy,
                        onClick = {
                            shvaultSingleItemId = null
                            showShvaultSheet = true
                        }
                    ) {
                        Icon(
                            imageVector = Icons.Default.QrCode2,
                            contentDescription = "Post-Quantum .shvault Dead-Drop"
                        )
                    }
                    FilledTonalButton(
                        onClick = onLockNow,
                        modifier = Modifier.padding(end = 8.dp)
                    ) {
                        Icon(Icons.Default.Lock, contentDescription = null)
                        Spacer(Modifier.width(4.dp))
                        Text("Lock", fontWeight = FontWeight.Bold)
                    }
                }
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (state.clipboardCountdownSec > 0) {
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.secondaryContainer
                    ),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Sensitive clipboard active — auto-scrubbing in ${state.clipboardCountdownSec}s",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }

            if (state.transferLabel != null) {
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.secondaryContainer
                    ),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = state.transferLabel,
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                        if (state.transferProgress != null) {
                            LinearProgressIndicator(
                                progress = { state.transferProgress },
                                modifier = Modifier.fillMaxWidth()
                            )
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    }
                }
            }

            if (!state.transientMessage.isNullOrBlank() || !state.errorMessage.isNullOrBlank()) {
                val isErr = !state.errorMessage.isNullOrBlank()
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = if (isErr) {
                            MaterialTheme.colorScheme.errorContainer
                        } else {
                            MaterialTheme.colorScheme.primaryContainer
                        }
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onDismissMessages() }
                ) {
                    Text(
                        text = state.errorMessage ?: state.transientMessage.orEmpty(),
                        color = if (isErr) {
                            MaterialTheme.colorScheme.onErrorContainer
                        } else {
                            MaterialTheme.colorScheme.onPrimaryContainer
                        },
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }

            OutlinedTextField(
                value = state.searchQuery,
                onValueChange = { q ->
                    onUserInteraction()
                    onSearchAndFilter(q, state.selectedCategory)
                },
                placeholder = { Text("Search encrypted in-RAM index...") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(
                    capitalization = KeyboardCapitalization.None,
                    autoCorrectEnabled = false
                ),
                modifier = Modifier.fillMaxWidth()
            )

            // Category filter chips: All, Notes, Secrets, Photos, Files
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilterChip(
                    selected = state.selectedCategory == null,
                    onClick = { onSearchAndFilter(state.searchQuery, null) },
                    label = { Text("All") }
                )
                VaultItemKind.entries.forEach { kind ->
                    FilterChip(
                        selected = state.selectedCategory == kind,
                        onClick = { onSearchAndFilter(state.searchQuery, kind) },
                        label = { Text(kind.displayLabel) }
                    )
                }
            }

            // Quick Action Bar: Note, Secret, Photo (EXIF-stripped), File/PDF
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilledTonalButton(
                    onClick = { onOpenNoteEditor(null, "") },
                    enabled = !state.busy,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.AutoMirrored.Filled.NoteAdd, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("Note", maxLines = 1)
                }
                FilledTonalButton(
                    onClick = { onOpenCredentialEditor(null, CredentialPayload(username = "", secret = "")) },
                    enabled = !state.busy,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Default.Key, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("Secret", maxLines = 1)
                }
                FilledTonalButton(
                    onClick = onPickPhotoToImport,
                    enabled = !state.busy,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Default.Image, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("Photo", maxLines = 1)
                }
                FilledTonalButton(
                    onClick = onPickDocumentToImport,
                    enabled = !state.busy,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Default.UploadFile, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("File", maxLines = 1)
                }
            }

            // A7/B4: Verified "Move Into Vault" Toggle (OFF / Copy by default; 1-tap opt-in Move for local Files/Videos)
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Move into vault (verify & delete original)",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Off = safe Copy default; On = 100% BLAKE3 verify & unlink local Files/Videos (Photos & Quick-Drop copy only)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(
                        checked = state.moveIntoVaultEnabled,
                        enabled = !state.busy,
                        onCheckedChange = onToggleMoveIntoVault
                    )
                }
            }

            if (state.items.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "No matching items in encrypted RAM index.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(state.items, key = { it.id }) { item ->
                        VaultItemCard(
                            item = item,
                            onClick = { onOpenItem(item.id) }
                        )
                    }
                }
            }
        }
    }

    val activeNoteDraft = state.noteEditorDraft
    if (activeNoteDraft != null) {
        NoteEditorDialog(
            draft = activeNoteDraft,
            onUserInteraction = onUserInteraction,
            onUpdateDraft = onUpdateNoteDraft,
            onDismiss = onDismissNoteEditor,
            onSave = onCommitNoteDraft
        )
    }

    val activeCredDraft = state.credentialEditorDraft
    if (activeCredDraft != null) {
        CredentialEditorDialog(
            draft = activeCredDraft,
            onUserInteraction = onUserInteraction,
            onUpdateDraft = onUpdateCredentialDraft,
            onDismiss = onDismissCredentialEditor,
            onSave = onCommitCredentialDraft
        )
    }

    // Active In-RAM Viewer / Editor Sheet (0 temp files on flash!)
    val editorDialogOpen = activeNoteDraft != null || activeCredDraft != null
    if (!editorDialogOpen) {
        when (val detail = state.activeDetail) {
            is ActiveItemDetail.NoteDetail -> {
                NoteDetailSheet(
                    detail = detail,
                    onUserInteraction = onUserInteraction,
                    onDismiss = onCloseDetail,
                    onMarkSourceResolved = { onMarkSourceDeleteResolved(detail.summary.id) },
                    onEdit = {
                        onOpenNoteEditor(detail.summary, detail.markdownBody)
                    },
                    onExportSingle = {
                        onCloseDetail()
                        shvaultSingleItemId = detail.summary.id
                        showShvaultSheet = true
                    },
                    onDelete = { onDeleteItem(detail.summary.id) }
                )
            }
            is ActiveItemDetail.CredentialDetail -> {
                CredentialDetailSheet(
                    detail = detail,
                    onUserInteraction = onUserInteraction,
                    onDismiss = onCloseDetail,
                    onMarkSourceResolved = { onMarkSourceDeleteResolved(detail.summary.id) },
                    onCopySensitive = onCopySensitive,
                    onEdit = {
                        onOpenCredentialEditor(detail.summary, detail.credential)
                    },
                    onExportSingle = {
                        onCloseDetail()
                        shvaultSingleItemId = detail.summary.id
                        showShvaultSheet = true
                    },
                    onDelete = { onDeleteItem(detail.summary.id) }
                )
            }
            is ActiveItemDetail.PhotoDetail -> {
                PhotoDetailSheet(
                    detail = detail,
                    onUserInteraction = onUserInteraction,
                    onDismiss = onCloseDetail,
                    onMarkSourceResolved = { onMarkSourceDeleteResolved(detail.summary.id) },
                    onStreamExport = {
                        onCloseDetail()
                        onStreamExportItem(detail.summary.id)
                    },
                    onMoveOut = {
                        pendingMoveOutConfirmItemId = detail.summary.id
                    },
                    onExportSingle = {
                        onCloseDetail()
                        shvaultSingleItemId = detail.summary.id
                        showShvaultSheet = true
                    },
                    onDelete = { onDeleteItem(detail.summary.id) }
                )
            }
            is ActiveItemDetail.DocumentDetail -> {
                DocumentDetailSheet(
                    detail = detail,
                    onUserInteraction = onUserInteraction,
                    onDismiss = onCloseDetail,
                    onMarkSourceResolved = { onMarkSourceDeleteResolved(detail.summary.id) },
                    onSelectPdfPage = onSelectPdfPage,
                    onStreamExport = {
                        onCloseDetail()
                        onStreamExportItem(detail.summary.id)
                    },
                    onMoveOut = {
                        pendingMoveOutConfirmItemId = detail.summary.id
                    },
                    onExportSingle = {
                        onCloseDetail()
                        shvaultSingleItemId = detail.summary.id
                        showShvaultSheet = true
                    },
                    onDelete = { onDeleteItem(detail.summary.id) }
                )
            }
            is ActiveItemDetail.LargeFileDetail -> {
                LargeFileDetailSheet(
                    detail = detail,
                    onUserInteraction = onUserInteraction,
                    onDismiss = onCloseDetail,
                    onMarkSourceResolved = { onMarkSourceDeleteResolved(detail.summary.id) },
                    onVerifyIntegrity = { onVerifyLargeItemIntegrity(detail.summary.id) },
                    onCopyPublic = onCopyPublic,
                    onStreamExport = {
                        onCloseDetail()
                        onStreamExportItem(detail.summary.id)
                    },
                    onMoveOut = {
                        pendingMoveOutConfirmItemId = detail.summary.id
                    },
                    onDelete = { onDeleteItem(detail.summary.id) }
                )
            }
            null -> Unit
        }
    }

    val confirmMoveOutId = pendingMoveOutConfirmItemId
    if (confirmMoveOutId != null) {
        AlertDialog(
            modifier = Modifier.forwardDialogInteractions(onUserInteraction),
            onDismissRequest = { pendingMoveOutConfirmItemId = null },
            title = { Text("Move Out (Export & Shred Vault Copy)?") },
            text = {
                Text(
                    "StrongHold will export a decrypted copy to local device storage, re-open the destination file to verify 100% of written bytes with BLAKE3-256, and only then cryptographically shred the vault item. Cloud destinations are rejected (use Export Copy instead)."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingMoveOutConfirmItemId = null
                        onCloseDetail()
                        onMoveOutItem(confirmMoveOutId)
                    }
                ) {
                    Text("Choose Destination & Move Out")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingMoveOutConfirmItemId = null }) {
                    Text("Cancel")
                }
            }
        )
    }

    if (showShvaultSheet) {
        PqDeadDropSheet(
            fingerprintHex = state.status.pqKemFingerprintHex,
            ownPublicKeyB64 = state.status.pqKemPublicKeyB64,
            singleItemId = shvaultSingleItemId,
            busy = state.busy,
            onUserInteraction = onUserInteraction,
            onDismiss = { showShvaultSheet = false },
            onCopyPublic = onCopyPublic,
            onExport = { recipientPk, passphrase ->
                val targetItem = shvaultSingleItemId
                showShvaultSheet = false
                onExportShvault(targetItem, recipientPk, passphrase)
            },
            onImport = { passphrase ->
                showShvaultSheet = false
                onRequestImportShvaultFile(passphrase)
            }
        )
    }
}

@Composable
private fun VaultItemCard(
    item: VaultItemSummary,
    onClick: () -> Unit
) {
    val icon = when (item.kind) {
        VaultItemKind.NOTE -> Icons.Default.Description
        VaultItemKind.CREDENTIAL -> Icons.Default.Key
        VaultItemKind.PHOTO -> Icons.Default.Image
        VaultItemKind.DOCUMENT -> Icons.Default.UploadFile
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = item.title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                val subLine = buildString {
                    if (item.subtitle.isNotBlank()) {
                        append(item.subtitle)
                        append(" • ")
                    }
                    append(formatByteCount(item.sizeBytes))
                }
                Text(
                    text = subLine,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (item.sourceDeletePending) {
                    Text(
                        text = "Original source not removed",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.error,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                if (item.tags.isNotEmpty()) {
                    Text(
                        text = item.tags.joinToString("  ") { "#$it" },
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.secondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
private fun NoteEditorDialog(
    draft: NoteEditorDraft,
    onUserInteraction: () -> Unit,
    onUpdateDraft: (NoteEditorDraft) -> Unit,
    onDismiss: () -> Unit,
    onSave: () -> Unit
) {
    AlertDialog(
        modifier = Modifier.forwardDialogInteractions(onUserInteraction),
        onDismissRequest = onDismiss,
        title = { Text(if (draft.existingId == null) "New Encrypted Note" else "Edit Note") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedTextField(
                    value = draft.title,
                    onValueChange = {
                        onUserInteraction()
                        onUpdateDraft(draft.copy(title = it))
                    },
                    label = { Text("Title") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = draft.subtitle,
                    onValueChange = {
                        onUserInteraction()
                        onUpdateDraft(draft.copy(subtitle = it))
                    },
                    label = { Text("Subtitle / Source Context") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = draft.tagsCsv,
                    onValueChange = {
                        onUserInteraction()
                        onUpdateDraft(draft.copy(tagsCsv = it))
                    },
                    label = { Text("Tags (comma-separated)") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = draft.body,
                    onValueChange = {
                        onUserInteraction()
                        onUpdateDraft(draft.copy(body = it))
                    },
                    label = { Text("Markdown / Plaintext Body (In-RAM)") },
                    minLines = 6,
                    maxLines = 12,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(onClick = onSave) {
                Text("Encrypt & Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun CredentialEditorDialog(
    draft: CredentialEditorDraft,
    onUserInteraction: () -> Unit,
    onUpdateDraft: (CredentialEditorDraft) -> Unit,
    onDismiss: () -> Unit,
    onSave: () -> Unit
) {
    AlertDialog(
        modifier = Modifier.forwardDialogInteractions(onUserInteraction),
        onDismissRequest = onDismiss,
        title = { Text(if (draft.existingId == null) "New Secret / Credential" else "Edit Secret") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedTextField(
                    value = draft.title,
                    onValueChange = {
                        onUserInteraction()
                        onUpdateDraft(draft.copy(title = it))
                    },
                    label = { Text("Label / Service") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = draft.username,
                    onValueChange = {
                        onUserInteraction()
                        onUpdateDraft(draft.copy(username = it))
                    },
                    label = { Text("Username / Handle") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = draft.secret,
                    onValueChange = {
                        onUserInteraction()
                        onUpdateDraft(draft.copy(secret = it))
                    },
                    label = { Text("Password / Seed Phrase / Key") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(
                        autoCorrectEnabled = false,
                        keyboardType = KeyboardType.Password
                    ),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = draft.url,
                    onValueChange = {
                        onUserInteraction()
                        onUpdateDraft(draft.copy(url = it))
                    },
                    label = { Text("Endpoint / Onion / Reference") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = draft.notes,
                    onValueChange = {
                        onUserInteraction()
                        onUpdateDraft(draft.copy(notes = it))
                    },
                    label = { Text("Notes") },
                    minLines = 2,
                    maxLines = 4,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = draft.tagsCsv,
                    onValueChange = {
                        onUserInteraction()
                        onUpdateDraft(draft.copy(tagsCsv = it))
                    },
                    label = { Text("Tags (comma-separated)") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(onClick = onSave) {
                Text("Encrypt & Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun SourceDeletePendingBanner(
    onMarkResolved: () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Default.Warning,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onErrorContainer
                )
                Text(
                    text = "Original source not removed",
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
            }
            TextButton(onClick = onMarkResolved) {
                Text("Mark resolved", color = MaterialTheme.colorScheme.onErrorContainer)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NoteDetailSheet(
    detail: ActiveItemDetail.NoteDetail,
    onUserInteraction: () -> Unit,
    onDismiss: () -> Unit,
    onMarkSourceResolved: () -> Unit,
    onEdit: () -> Unit,
    onExportSingle: () -> Unit,
    onDelete: () -> Unit
) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .forwardDialogInteractions(onUserInteraction)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = detail.summary.title,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            if (detail.summary.sourceDeletePending) {
                SourceDeletePendingBanner(onMarkResolved = onMarkSourceResolved)
            }
            if (detail.summary.subtitle.isNotBlank()) {
                Text(
                    text = detail.summary.subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = detail.markdownBody.ifEmpty { "(Empty note)" },
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(14.dp)
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(onClick = onEdit, modifier = Modifier.weight(1f)) {
                    Text("Edit")
                }
                OutlinedButton(onClick = onExportSingle, modifier = Modifier.weight(1f)) {
                    Text(".shvault")
                }
                OutlinedButton(
                    onClick = onDelete,
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = MaterialTheme.colorScheme.error
                    )
                ) {
                    Icon(Icons.Default.Delete, contentDescription = "Shred")
                }
            }
            Spacer(Modifier.height(20.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun CredentialDetailSheet(
    detail: ActiveItemDetail.CredentialDetail,
    onUserInteraction: () -> Unit,
    onDismiss: () -> Unit,
    onMarkSourceResolved: () -> Unit,
    onCopySensitive: (label: String, secret: String) -> Unit,
    onEdit: () -> Unit,
    onExportSingle: () -> Unit,
    onDelete: () -> Unit
) {
    var revealSecret by remember { mutableStateOf(false) }

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .forwardDialogInteractions(onUserInteraction)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = detail.summary.title,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            if (detail.summary.sourceDeletePending) {
                SourceDeletePendingBanner(onMarkResolved = onMarkSourceResolved)
            }

            if (detail.credential.username.isNotBlank()) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Username", style = MaterialTheme.typography.labelSmall)
                            Text(detail.credential.username, fontFamily = FontFamily.Monospace)
                        }
                        IconButton(
                            onClick = { onCopySensitive("Username", detail.credential.username) }
                        ) {
                            Icon(Icons.Default.ContentCopy, contentDescription = "Copy Username")
                        }
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text("Secret (20s Auto-Clear Clipboard)", style = MaterialTheme.typography.labelSmall)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = if (revealSecret) detail.credential.secret else "••••••••••••••••",
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { revealSecret = !revealSecret }) {
                            Text(if (revealSecret) "Hide" else "Reveal")
                        }
                        FilledTonalButton(
                            onClick = { onCopySensitive("Secret", detail.credential.secret) }
                        ) {
                            Icon(Icons.Default.ContentCopy, contentDescription = null)
                            Spacer(Modifier.width(6.dp))
                            Text("Copy (20s Clear)")
                        }
                    }
                }
            }

            if (detail.credential.url.isNotBlank() || detail.credential.notes.isNotBlank()) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        if (detail.credential.url.isNotBlank()) {
                            Text("Reference: ${detail.credential.url}", style = MaterialTheme.typography.bodySmall)
                        }
                        if (detail.credential.notes.isNotBlank()) {
                            Text(detail.credential.notes, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(onClick = onEdit, modifier = Modifier.weight(1f)) {
                    Text("Edit")
                }
                OutlinedButton(onClick = onExportSingle, modifier = Modifier.weight(1f)) {
                    Text(".shvault")
                }
                OutlinedButton(
                    onClick = onDelete,
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = MaterialTheme.colorScheme.error
                    )
                ) {
                    Icon(Icons.Default.Delete, contentDescription = "Shred")
                }
            }
            Spacer(Modifier.height(20.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PhotoDetailSheet(
    detail: ActiveItemDetail.PhotoDetail,
    onUserInteraction: () -> Unit,
    onDismiss: () -> Unit,
    onMarkSourceResolved: () -> Unit,
    onStreamExport: () -> Unit,
    onMoveOut: () -> Unit,
    onExportSingle: () -> Unit,
    onDelete: () -> Unit
) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .forwardDialogInteractions(onUserInteraction)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = detail.summary.title,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            if (detail.summary.sourceDeletePending) {
                SourceDeletePendingBanner(onMarkResolved = onMarkSourceResolved)
            }
            AssistChip(
                onClick = {},
                label = {
                    Text("100% EXIF/GPS/XMP Stripped in Rust RAM • ${formatDetailByteCount(detail.byteLength.toLong())} • 0 Temp Files")
                }
            )

            if (detail.bitmap != null) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Image(
                        bitmap = detail.bitmap.asImageBitmap(),
                        contentDescription = detail.summary.title,
                        contentScale = ContentScale.Fit,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 200.dp, max = 440.dp)
                    )
                }
            } else {
                Text(
                    text = "Image bytes decrypted (${detail.byteLength} B), unable to render bitmap preview.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilledTonalButton(onClick = onStreamExport, modifier = Modifier.weight(1f)) {
                    Icon(Icons.Default.Download, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("Export Copy")
                }
                OutlinedButton(onClick = onExportSingle, modifier = Modifier.weight(1f)) {
                    Text(".shvault")
                }
                OutlinedButton(
                    onClick = onDelete,
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = MaterialTheme.colorScheme.error
                    )
                ) {
                    Icon(Icons.Default.Delete, contentDescription = "Shred")
                }
            }
            OutlinedButton(
                onClick = onMoveOut,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Move Out (Export & Shred Vault Copy)")
            }
            Spacer(Modifier.height(20.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DocumentDetailSheet(
    detail: ActiveItemDetail.DocumentDetail,
    onUserInteraction: () -> Unit,
    onDismiss: () -> Unit,
    onMarkSourceResolved: () -> Unit,
    onSelectPdfPage: (Int) -> Unit,
    onStreamExport: () -> Unit,
    onMoveOut: () -> Unit,
    onExportSingle: () -> Unit,
    onDelete: () -> Unit
) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .forwardDialogInteractions(onUserInteraction)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = detail.summary.title,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            if (detail.summary.sourceDeletePending) {
                SourceDeletePendingBanner(onMarkResolved = onMarkSourceResolved)
            }
            Text(
                text = "${detail.summary.mimeType} • ${formatDetailByteCount(detail.summary.sizeBytes)} • In-RAM memfd Viewer (0 Flash Temp Files)",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary
            )

            if (detail.isPdf && detail.currentPageBitmap != null) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Image(
                        bitmap = detail.currentPageBitmap.asImageBitmap(),
                        contentDescription = "PDF Page ${detail.currentPageIndex + 1}",
                        contentScale = ContentScale.Fit,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 240.dp, max = 480.dp)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedButton(
                        onClick = { onSelectPdfPage(detail.currentPageIndex - 1) },
                        enabled = detail.currentPageIndex > 0
                    ) {
                        Text("Prev Page")
                    }
                    Text(
                        text = "Page ${detail.currentPageIndex + 1} / ${detail.totalPages}",
                        style = MaterialTheme.typography.labelLarge
                    )
                    OutlinedButton(
                        onClick = { onSelectPdfPage(detail.currentPageIndex + 1) },
                        enabled = detail.currentPageIndex + 1 < detail.totalPages
                    ) {
                        Text("Next Page")
                    }
                }
            } else {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = detail.textPreview,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilledTonalButton(onClick = onStreamExport, modifier = Modifier.weight(1f)) {
                    Icon(Icons.Default.Download, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("Export Copy")
                }
                OutlinedButton(onClick = onExportSingle, modifier = Modifier.weight(1f)) {
                    Text(".shvault")
                }
                OutlinedButton(
                    onClick = onDelete,
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = MaterialTheme.colorScheme.error
                    )
                ) {
                    Icon(Icons.Default.Delete, contentDescription = "Shred")
                }
            }
            OutlinedButton(
                onClick = onMoveOut,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Move Out (Export & Shred Vault Copy)")
            }
            Spacer(Modifier.height(20.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LargeFileDetailSheet(
    detail: ActiveItemDetail.LargeFileDetail,
    onUserInteraction: () -> Unit,
    onDismiss: () -> Unit,
    onMarkSourceResolved: () -> Unit,
    onVerifyIntegrity: () -> Unit,
    onCopyPublic: (label: String, text: String) -> Unit,
    onStreamExport: () -> Unit,
    onMoveOut: () -> Unit,
    onDelete: () -> Unit
) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .forwardDialogInteractions(onUserInteraction)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = detail.summary.title,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            if (detail.summary.sourceDeletePending) {
                SourceDeletePendingBanner(onMarkResolved = onMarkSourceResolved)
            }
            Text(
                text = "${detail.summary.mimeType} • ${formatDetailByteCount(detail.summary.sizeBytes)} • ${detail.chunkCount} × 4 MiB XChaCha20-Poly1305 Blocks",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary
            )
            AssistChip(
                onClick = {},
                label = {
                    Text("Constant-RAM Stream Inspector (<= 8 MiB RAM • 0 Flash Temp Files)")
                }
            )

            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = detail.headerPreview,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(12.dp)
                )
            }

            if (detail.verifiedBlake3Hex != null) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = "100% AEAD Pages Authenticated • BLAKE3-256 Digest:",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onPrimaryContainer
                        )
                        Text(
                            text = detail.verifiedBlake3Hex,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onPrimaryContainer
                        )
                        TextButton(
                            onClick = { onCopyPublic("BLAKE3-256 Digest", detail.verifiedBlake3Hex) }
                        ) {
                            Icon(Icons.Default.ContentCopy, contentDescription = null)
                            Spacer(Modifier.width(6.dp))
                            Text("Copy BLAKE3 Digest")
                        }
                    }
                }
            }

            FilledTonalButton(
                onClick = onVerifyIntegrity,
                enabled = !detail.verifyingIntegrity,
                modifier = Modifier.fillMaxWidth()
            ) {
                if (detail.verifyingIntegrity) {
                    CircularProgressIndicator(
                        modifier = Modifier.width(18.dp).height(18.dp),
                        strokeWidth = 2.dp
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("Verifying 100% AEAD Pages + BLAKE3...")
                } else {
                    Icon(Icons.Default.VerifiedUser, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Verify 100% AEAD + BLAKE3 Integrity")
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(onClick = onStreamExport, modifier = Modifier.weight(1f)) {
                    Icon(Icons.Default.Download, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text("Export Copy")
                }
                OutlinedButton(
                    onClick = onDelete,
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = MaterialTheme.colorScheme.error
                    )
                ) {
                    Icon(Icons.Default.Delete, contentDescription = null)
                    Spacer(Modifier.width(4.dp))
                    Text("Shred")
                }
            }
            OutlinedButton(
                onClick = onMoveOut,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Move Out (Export & Shred Vault Copy)")
            }
            Spacer(Modifier.height(20.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PqDeadDropSheet(
    fingerprintHex: String?,
    ownPublicKeyB64: String?,
    singleItemId: String?,
    busy: Boolean,
    onUserInteraction: () -> Unit,
    onDismiss: () -> Unit,
    onCopyPublic: (label: String, text: String) -> Unit,
    onExport: (recipientPubKeyB64: String?, exportPassphrase: String?) -> Unit,
    onImport: (exportPassphrase: String?) -> Unit
) {
    var recipientPubKey by remember { mutableStateOf("") }
    var exportPassphrase by remember { mutableStateOf("") }
    var importPassphrase by remember { mutableStateOf("") }

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .forwardDialogInteractions(onUserInteraction)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "Post-Quantum .shvault Dead-Drop",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary
            )
            Text(
                text = "NIST FIPS 203 ML-KEM-768 + X25519 Hybrid Encapsulation & FIPS 204 ML-DSA-65 + Ed25519 Dual Signature",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = "Active Compartment ML-KEM-768 + X25519 Fingerprint (BLAKE3):",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = fingerprintHex ?: "Unavailable",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                fingerprintHex?.let { onCopyPublic("PQ Fingerprint", it) }
                            },
                            enabled = !fingerprintHex.isNullOrBlank()
                        ) {
                            Text("Copy Fingerprint")
                        }
                        FilledTonalButton(
                            onClick = {
                                ownPublicKeyB64?.let { onCopyPublic("ML-KEM-768+X25519 Public Key", it) }
                            },
                            enabled = !ownPublicKeyB64.isNullOrBlank()
                        ) {
                            Text("Copy Public Key (1,216 B)")
                        }
                    }
                }
            }

            Text(
                text = if (singleItemId != null) {
                    "Export Selected Item (.shvault)"
                } else {
                    "Export Full Compartment (.shvault)"
                },
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold
            )

            OutlinedTextField(
                value = recipientPubKey,
                onValueChange = {
                    onUserInteraction()
                    recipientPubKey = it
                },
                label = { Text("Recipient ML-KEM-768+X25519 Public Key (Blank = Self)") },
                maxLines = 3,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = exportPassphrase,
                onValueChange = {
                    onUserInteraction()
                    exportPassphrase = it
                },
                label = { Text("Optional Export Passphrase (Argon2id)") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    autoCorrectEnabled = false,
                    keyboardType = KeyboardType.Password
                ),
                modifier = Modifier.fillMaxWidth()
            )

            Button(
                onClick = {
                    val pk = recipientPubKey.trim().takeIf { it.isNotEmpty() }
                    val pw = exportPassphrase.takeIf { it.isNotEmpty() }
                    exportPassphrase = ""
                    onExport(pk, pw)
                },
                enabled = !busy,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Sign (ML-DSA-65) & Export .shvault")
            }

            if (singleItemId == null) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Import Signed .shvault Dead-Drop",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                OutlinedTextField(
                    value = importPassphrase,
                    onValueChange = {
                        onUserInteraction()
                        importPassphrase = it
                    },
                    label = { Text("Export Passphrase (if passphrase-wrapped)") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        autoCorrectEnabled = false,
                        keyboardType = KeyboardType.Password
                    ),
                    modifier = Modifier.fillMaxWidth()
                )
                FilledTonalButton(
                    onClick = {
                        val pw = importPassphrase.takeIf { it.isNotEmpty() }
                        importPassphrase = ""
                        onImport(pw)
                    },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Verify ML-DSA-65 Signature & Import .shvault")
                }
            }

            Spacer(Modifier.height(20.dp))
        }
    }
}

private fun formatByteCount(bytes: Long): String =
    CounterForensicTransferPolicy.formatSummarySize(bytes)

private fun formatDetailByteCount(bytes: Long): String =
    CounterForensicTransferPolicy.formatDetailSize(bytes)

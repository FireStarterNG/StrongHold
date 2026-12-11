package org.stronghold.vault.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Keyboard
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import org.stronghold.vault.SiliconSecurityTier

@Composable
fun ProvisioningScreen(
    siliconTier: SiliconSecurityTier,
    busy: Boolean,
    errorMessage: String?,
    onProvision: (
        primaryPassphrase: String,
        duressPassphrase: String?,
        armBiometricTrap: Boolean,
        seedSampleDecoy: Boolean
    ) -> Unit
) {
    var primaryPassphrase by remember { mutableStateOf("") }
    var confirmPrimary by remember { mutableStateOf("") }
    var duressPassphrase by remember { mutableStateOf("") }
    var showSecrets by remember { mutableStateOf(false) }

    var activeScrambledTarget by remember { mutableStateOf<Int?>(null) } // 0 = primary, 1 = confirm, 2 = duress
    var armBiometricTrap by remember { mutableStateOf(false) }
    var showBiometricStepTwoDialog by remember { mutableStateOf(false) }
    var seedSampleDecoy by remember { mutableStateOf(true) }
    var localValidationError by remember { mutableStateOf<String?>(null) }

    val scrollState = rememberScrollState()
    val secretKeyboardOpts = KeyboardOptions(
        capitalization = KeyboardCapitalization.None,
        autoCorrectEnabled = false,
        keyboardType = KeyboardType.Password
    )
    val visualTransform = if (showSecrets) {
        VisualTransformation.None
    } else {
        PasswordVisualTransformation()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "StrongHold v0.2.2",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "Post-Quantum Dual-Key Counter-Forensic Vault",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            AssistChip(
                onClick = {},
                label = { Text(siliconTier.badgeText, style = MaterialTheme.typography.labelSmall) },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Default.Security,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                }
            )
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "1. Primary Vault Passphrase (K_user)",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "Bound with StrongBox/TEE silicon secret via 128 MiB Argon2id + HKDF-SHA-512. Never stored on device.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                OutlinedTextField(
                    value = primaryPassphrase,
                    onValueChange = { primaryPassphrase = it },
                    label = { Text("Primary Passphrase") },
                    singleLine = true,
                    visualTransformation = visualTransform,
                    keyboardOptions = secretKeyboardOpts,
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = confirmPrimary,
                    onValueChange = { confirmPrimary = it },
                    label = { Text("Confirm Primary Passphrase") },
                    singleLine = true,
                    visualTransformation = visualTransform,
                    keyboardOptions = secretKeyboardOpts,
                    modifier = Modifier.fillMaxWidth()
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    TextButton(onClick = { showSecrets = !showSecrets }) {
                        Text(if (showSecrets) "Hide Passphrases" else "Show Passphrases")
                    }
                    OutlinedButton(
                        onClick = {
                            activeScrambledTarget = if (activeScrambledTarget == null) 0 else null
                        }
                    ) {
                        Icon(Icons.Default.Keyboard, contentDescription = null)
                        Spacer(Modifier.width(6.dp))
                        Text(if (activeScrambledTarget != null) "Close Keypad" else "Scrambled Keypad")
                    }
                }
            }
        }

        if (activeScrambledTarget != null) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(0 to "Primary", 1 to "Confirm", 2 to "Duress").forEach { (idx, label) ->
                            OutlinedButton(onClick = { activeScrambledTarget = idx }) {
                                Text(
                                    text = if (activeScrambledTarget == idx) "[$label]" else label,
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    ScrambledKeypad(
                        onAppendChar = { ch ->
                            when (activeScrambledTarget) {
                                0 -> primaryPassphrase += ch
                                1 -> confirmPrimary += ch
                                2 -> duressPassphrase += ch
                            }
                        },
                        onBackspace = {
                            when (activeScrambledTarget) {
                                0 -> if (primaryPassphrase.isNotEmpty()) primaryPassphrase = primaryPassphrase.dropLast(1)
                                1 -> if (confirmPrimary.isNotEmpty()) confirmPrimary = confirmPrimary.dropLast(1)
                                2 -> if (duressPassphrase.isNotEmpty()) duressPassphrase = duressPassphrase.dropLast(1)
                            }
                        },
                        onClear = {
                            when (activeScrambledTarget) {
                                0 -> primaryPassphrase = ""
                                1 -> confirmPrimary = ""
                                2 -> duressPassphrase = ""
                            }
                        }
                    )
                }
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = "2. Chameleon Decoy & Silent Duress Triggers",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "Optional: Set a Duress PIN (can match your phone's 6-digit OS lockscreen PIN) and/or arm the Biometric Honey-Trap.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                OutlinedTextField(
                    value = duressPassphrase,
                    onValueChange = { duressPassphrase = it },
                    label = { Text("Optional Duress PIN / Passphrase") },
                    singleLine = true,
                    visualTransformation = visualTransform,
                    keyboardOptions = secretKeyboardOpts,
                    modifier = Modifier.fillMaxWidth()
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Default.Fingerprint,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.tertiary
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = "Arm Biometric Duress Trap",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                        Text(
                            text = "Displays an 'Unlock with Biometrics' honey-trap button. ANY fingerprint/face match destroys the Primary Vault and opens Decoy.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = armBiometricTrap,
                        onCheckedChange = { requested ->
                            if (requested) {
                                showBiometricStepTwoDialog = true
                            } else {
                                armBiometricTrap = false
                            }
                        }
                    )
                }

                val decoyActive = armBiometricTrap || duressPassphrase.isNotEmpty()
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Seed Sample Decoy Items (1-Tap)",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium
                        )
                        Text(
                            text = "Pre-populates Decoy compartment with plausible Wi-Fi, travel, and household notes.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = seedSampleDecoy && decoyActive,
                        enabled = decoyActive,
                        onCheckedChange = { seedSampleDecoy = it }
                    )
                }
            }
        }

        val activeErr = localValidationError ?: errorMessage
        if (!activeErr.isNullOrBlank()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
            ) {
                Text(
                    text = activeErr,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(12.dp)
                )
            }
        }

        Button(
            onClick = {
                localValidationError = null
                when {
                    primaryPassphrase.length < 4 -> {
                        localValidationError = "Primary passphrase must be at least 4 characters."
                    }
                    primaryPassphrase != confirmPrimary -> {
                        localValidationError = "Primary passphrase confirmation does not match."
                    }
                    duressPassphrase.isNotEmpty() && duressPassphrase == primaryPassphrase -> {
                        localValidationError = "Duress passphrase must differ from Primary passphrase."
                    }
                    else -> {
                        val p = primaryPassphrase
                        val d = duressPassphrase.takeIf { it.isNotEmpty() }
                        primaryPassphrase = ""
                        confirmPrimary = ""
                        duressPassphrase = ""
                        onProvision(p, d, armBiometricTrap, seedSampleDecoy && (armBiometricTrap || d != null))
                    }
                }
            },
            enabled = !busy,
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp)
        ) {
            if (busy) {
                CircularProgressIndicator(
                    modifier = Modifier.width(22.dp).height(22.dp),
                    strokeWidth = 2.dp,
                    color = MaterialTheme.colorScheme.onPrimary
                )
                Spacer(Modifier.width(10.dp))
                Text("Deriving 128 MiB Argon2id & ML-KEM-768 Keys...")
            } else {
                Icon(Icons.Default.Lock, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Initialize Chameleon Dual-Key Vault", fontWeight = FontWeight.Bold)
            }
        }
    }

    if (showBiometricStepTwoDialog) {
        AlertDialog(
            onDismissRequest = { showBiometricStepTwoDialog = false },
            title = { Text("Confirm Biometric Honey-Trap (Step 2 of 2)") },
            text = {
                Text(
                    "WARNING: When armed, StrongHold will NEVER prompt biometrics automatically on launch.\n\n" +
                        "However, tapping 'Unlock with Biometrics' and completing ANY enrolled fingerprint or face scan " +
                        "will PERMANENTLY DESTROY your Primary silicon key and execute cryptographic erasure of Primary blocks before opening the Decoy Vault.\n\n" +
                        "Use your memorized Primary Passphrase for normal unlocks. Arm Biometric Duress Trap?"
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        armBiometricTrap = true
                        seedSampleDecoy = true
                        showBiometricStepTwoDialog = false
                    }
                ) {
                    Text("I Understand — Arm Trap")
                }
            },
            dismissButton = {
                TextButton(onClick = { showBiometricStepTwoDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }
}

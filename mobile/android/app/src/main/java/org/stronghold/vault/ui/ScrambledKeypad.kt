package org.stronghold.vault.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import java.security.SecureRandom

/**
 * In-app Zero-Cache Scrambled Keypad bypassing OS soft-keyboard IMEs completely
 * so neither predictive dictionaries nor screen-coordinate tap heatmaps leak PINs/passphrases.
 */
@Composable
fun ScrambledKeypad(
    onAppendChar: (Char) -> Unit,
    onBackspace: () -> Unit,
    onClear: () -> Unit,
    modifier: Modifier = Modifier
) {
    val rng = remember { SecureRandom() }
    var digits by remember { mutableStateOf(shuffleChars(rng, "0123456789".toList())) }
    var alphaRow by remember { mutableStateOf(shuffleChars(rng, "abcdefghkmnpqrstwxyz-#@!".toList())) }
    var showAlphaSymbols by remember { mutableStateOf(false) }

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceVariant
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "Zero-Cache Scrambled Keypad (0 IME)",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { showAlphaSymbols = !showAlphaSymbols }
                    ) {
                        Text(
                            text = if (showAlphaSymbols) "123" else "abc/#",
                            style = MaterialTheme.typography.labelSmall
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            digits = shuffleChars(rng, digits)
                            alphaRow = shuffleChars(rng, alphaRow)
                        }
                    ) {
                        Text("Reshuffle", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            if (!showAlphaSymbols) {
                val rows = listOf(
                    digits.subList(0, 3),
                    digits.subList(3, 6),
                    digits.subList(6, 9)
                )
                rows.forEach { rowChars ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        rowChars.forEach { ch ->
                            FilledTonalButton(
                                onClick = {
                                    onAppendChar(ch)
                                    digits = shuffleChars(rng, digits)
                                },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(
                                    text = ch.toString(),
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = onClear,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Clear")
                    }
                    FilledTonalButton(
                        onClick = {
                            onAppendChar(digits[9])
                            digits = shuffleChars(rng, digits)
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(
                            text = digits[9].toString(),
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    OutlinedButton(
                        onClick = onBackspace,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Del")
                    }
                }
            } else {
                alphaRow.chunked(6).forEach { chunk ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        chunk.forEach { ch ->
                            FilledTonalButton(
                                onClick = { onAppendChar(ch) },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(
                                    text = ch.toString(),
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(onClick = onClear, modifier = Modifier.weight(1f)) {
                        Text("Clear")
                    }
                    FilledTonalButton(
                        onClick = { onAppendChar('-') },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("-")
                    }
                    OutlinedButton(onClick = onBackspace, modifier = Modifier.weight(1f)) {
                        Text("Del")
                    }
                }
            }
        }
    }
}

private fun shuffleChars(rng: SecureRandom, input: List<Char>): List<Char> {
    val arr = input.toMutableList()
    for (i in arr.lastIndex downTo 1) {
        val j = rng.nextInt(i + 1)
        val tmp = arr[i]
        arr[i] = arr[j]
        arr[j] = tmp
    }
    return arr
}

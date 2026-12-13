package org.stronghold.vault

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject

enum class VaultItemKind(val wireName: String, val displayLabel: String) {
    NOTE("note", "Notes"),
    CREDENTIAL("credential", "Secrets"),
    PHOTO("photo", "Photos"),
    DOCUMENT("document", "Files");

    companion object {
        fun fromWire(raw: String?): VaultItemKind =
            entries.firstOrNull { it.wireName == raw } ?: NOTE
    }
}

data class VaultStatusUi(
    val initialized: Boolean = false,
    val unlocked: Boolean = false,
    val duressPending: Boolean = false,
    val keyArenaMlocked: Boolean = false,
    val itemCount: Int = 0,
    val quickDropAvailable: Boolean = false,
    val pqKemFingerprintHex: String? = null,
    val pqKemPublicKeyB64: String? = null
)

sealed interface HardwareDirectiveUi {
    data object None : HardwareDirectiveUi
    data class RotateAliasToChaff(val aliasIndex: Int, val opId: String? = null) : HardwareDirectiveUi
}

data class VaultItemSummary(
    val id: String,
    val kind: VaultItemKind,
    val title: String,
    val subtitle: String,
    val tags: List<String>,
    val mimeType: String,
    val sizeBytes: Long,
    val createdAtUnix: Long,
    val updatedAtUnix: Long,
    val sourceDeletePending: Boolean = false,
    val revisionTag: String = ""
)

data class CredentialPayload(
    val username: String,
    val secret: String,
    val url: String = "",
    val notes: String = ""
) {
    fun toJsonBytes(): ByteArray {
        val obj = JSONObject()
            .put("username", username)
            .put("secret", secret)
            .put("url", url)
            .put("notes", notes)
        return obj.toString().encodeToByteArray()
    }

    companion object {
        fun fromBytes(raw: ByteArray): CredentialPayload {
            val text = raw.decodeToString()
            return try {
                val obj = JSONObject(text)
                CredentialPayload(
                    username = obj.optString("username", ""),
                    secret = obj.optString("secret", ""),
                    url = obj.optString("url", ""),
                    notes = obj.optString("notes", "")
                )
            } catch (_: Exception) {
                CredentialPayload(username = "", secret = text, url = "", notes = "")
            }
        }
    }
}

data class DispatchResult(
    val ok: Boolean,
    val error: String? = null,
    val duressPending: Boolean = false,
    val status: VaultStatusUi? = null,
    val hardwareDirective: HardwareDirectiveUi = HardwareDirectiveUi.None,
    val items: List<VaultItemSummary> = emptyList(),
    val item: VaultItemSummary? = null,
    val payloadB64: String? = null,
    val archiveB64: String? = null,
    val importedCount: Int? = null,
    val streamId: String? = null,
    val chunkCount: Int? = null,
    val previewB64: String? = null,
    val blake3Hex: String? = null,
    val streamBlake3Hex: String? = null,
    val bytesWritten: Long? = null,
    val catalogDurable: Boolean? = null,
    val cleanupIncomplete: Boolean? = null
)

/**
 * Panic-isolated JNI bridge into `libstronghold_ffi.so`.
 * Raw cryptographic keys never reside in Kotlin heap state beyond transient base64 enclave unwraps.
 */
object StrongHoldBridge {
    init {
        System.loadLibrary("stronghold_ffi")
    }

    @JvmStatic
    external fun dispatchJson(requestJson: String): String

    @JvmStatic
    external fun zeroizeNow()

    @JvmStatic
    external fun streamWriteChunk(streamId: String, chunk: ByteArray, length: Int): String

    @JvmStatic
    external fun readItemChunkBytes(itemId: String, chunkIndex: Int): ByteArray?

    @JvmStatic
    external fun blake3New(): Long

    @JvmStatic
    external fun blake3Update(handle: Long, chunk: ByteArray, length: Int): Boolean

    @JvmStatic
    external fun blake3Finalize(handle: Long): String?

    @JvmStatic
    external fun blake3Free(handle: Long)

    fun execute(command: JSONObject): DispatchResult {
        val rawResponse = dispatchJson(command.toString())
        return parseResponse(rawResponse)
    }

    fun initStorage(
        storageRootPath: String,
        hwK0B64: String? = null,
        hwK1B64: String? = null
    ): DispatchResult {
        val req = JSONObject()
            .put("cmd", "init_storage")
            .put("storage_root", storageRootPath)
        if (!hwK0B64.isNullOrEmpty()) {
            req.put("hw_k0_b64", hwK0B64)
        }
        if (!hwK1B64.isNullOrEmpty()) {
            req.put("hw_k1_b64", hwK1B64)
        }
        return execute(req)
    }

    fun status(): DispatchResult =
        execute(JSONObject().put("cmd", "status"))

    fun lock(): DispatchResult {
        zeroizeNow()
        return execute(JSONObject().put("cmd", "lock"))
    }

    fun provision(
        primaryPassphrase: String,
        duressPassphrase: String?,
        armBiometricDuress: Boolean,
        seedSampleDecoy: Boolean,
        hwK0B64: String,
        hwK1B64: String,
        bioHwB64: String?,
        lowRamMode: Boolean
    ): DispatchResult {
        val req = JSONObject()
            .put("cmd", "provision")
            .put("primary_passphrase", primaryPassphrase)
            .put("arm_biometric_duress", armBiometricDuress)
            .put("seed_sample_decoy", seedSampleDecoy)
            .put("hw_k0_b64", hwK0B64)
            .put("hw_k1_b64", hwK1B64)
            .put("low_ram_mode", lowRamMode)
            .put("fast_test_kdf", false)
        if (!duressPassphrase.isNullOrEmpty()) {
            req.put("duress_passphrase", duressPassphrase)
        }
        if (!bioHwB64.isNullOrEmpty()) {
            req.put("bio_hw_b64", bioHwB64)
        }
        return execute(req)
    }

    fun unlockPassphrase(
        passphrase: String,
        hwK0B64: String?,
        hwK1B64: String?
    ): DispatchResult {
        val req = JSONObject()
            .put("cmd", "unlock_passphrase")
            .put("passphrase", passphrase)
        if (!hwK0B64.isNullOrEmpty()) {
            req.put("hw_k0_b64", hwK0B64)
        }
        if (!hwK1B64.isNullOrEmpty()) {
            req.put("hw_k1_b64", hwK1B64)
        }
        return execute(req)
    }

    fun triggerBiometricDuress(
        bioHwB64: String,
        hwK0B64: String? = null,
        hwK1B64: String? = null
    ): DispatchResult {
        val req = JSONObject()
            .put("cmd", "trigger_biometric_duress")
            .put("bio_hw_b64", bioHwB64)
        if (!hwK0B64.isNullOrEmpty()) {
            req.put("hw_k0_b64", hwK0B64)
        }
        if (!hwK1B64.isNullOrEmpty()) {
            req.put("hw_k1_b64", hwK1B64)
        }
        return execute(req)
    }

    fun confirmDuressShred(opId: String? = null): DispatchResult {
        val req = JSONObject().put("cmd", "confirm_duress_shred")
        if (!opId.isNullOrEmpty()) {
            req.put("op_id", opId)
        }
        return execute(req)
    }

    fun quickDrop(
        kind: VaultItemKind,
        title: String,
        subtitle: String,
        tags: List<String>,
        mimeType: String,
        payloadBytes: ByteArray
    ): DispatchResult {
        val b64 = Base64.encodeToString(payloadBytes, Base64.NO_WRAP)
        return execute(
            JSONObject()
                .put("cmd", "quick_drop")
                .put("kind", kind.wireName)
                .put("title", title)
                .put("subtitle", subtitle)
                .put("tags", JSONArray(tags))
                .put("mime_type", mimeType)
                .put("payload_b64", b64)
        )
    }

    fun listItems(query: String, kindFilter: VaultItemKind?): DispatchResult {
        val req = JSONObject()
            .put("cmd", "list_items")
            .put("query", query)
        if (kindFilter != null) {
            req.put("kind", kindFilter.wireName)
        }
        return execute(req)
    }

    fun putItem(
        id: String?,
        kind: VaultItemKind,
        title: String,
        subtitle: String,
        tags: List<String>,
        mimeType: String,
        payloadBytes: ByteArray,
        sourceDeletePending: Boolean = false
    ): DispatchResult {
        val b64 = Base64.encodeToString(payloadBytes, Base64.NO_WRAP)
        val req = JSONObject()
            .put("cmd", "put_item")
            .put("kind", kind.wireName)
            .put("title", title)
            .put("subtitle", subtitle)
            .put("tags", JSONArray(tags))
            .put("mime_type", mimeType)
            .put("payload_b64", b64)
            .put("source_delete_pending", sourceDeletePending)
        if (!id.isNullOrEmpty()) {
            req.put("id", id)
        }
        return execute(req)
    }

    fun getItem(id: String): DispatchResult =
        execute(
            JSONObject()
                .put("cmd", "get_item")
                .put("id", id)
        )

    fun deleteItem(id: String): DispatchResult =
        execute(
            JSONObject()
                .put("cmd", "delete_item")
                .put("id", id)
        )

    fun deleteItemIfUnchanged(id: String, expectedRevisionTag: String): DispatchResult =
        execute(
            JSONObject()
                .put("cmd", "delete_item_if_unchanged")
                .put("id", id)
                .put("expected_revision_tag", expectedRevisionTag)
        )

    fun setSourceDeletePending(id: String, pending: Boolean): DispatchResult =
        execute(
            JSONObject()
                .put("cmd", "set_source_delete_pending")
                .put("id", id)
                .put("pending", pending)
        )

    fun streamPutBegin(
        id: String?,
        kind: VaultItemKind,
        title: String,
        subtitle: String,
        tags: List<String>,
        mimeType: String,
        sourceDeletePending: Boolean = false
    ): DispatchResult {
        val req = JSONObject()
            .put("cmd", "stream_put_begin")
            .put("kind", kind.wireName)
            .put("title", title)
            .put("subtitle", subtitle)
            .put("tags", JSONArray(tags))
            .put("mime_type", mimeType)
            .put("source_delete_pending", sourceDeletePending)
        if (!id.isNullOrEmpty()) {
            req.put("id", id)
        }
        return execute(req)
    }

    fun quickDropStreamBegin(
        kind: VaultItemKind,
        title: String,
        subtitle: String,
        tags: List<String>,
        mimeType: String
    ): DispatchResult =
        execute(
            JSONObject()
                .put("cmd", "quick_drop_stream_begin")
                .put("kind", kind.wireName)
                .put("title", title)
                .put("subtitle", subtitle)
                .put("tags", JSONArray(tags))
                .put("mime_type", mimeType)
        )

    fun streamWriteChunkChecked(streamId: String, chunk: ByteArray, length: Int): DispatchResult =
        parseResponse(streamWriteChunk(streamId, chunk, length))

    fun streamFinish(streamId: String): DispatchResult =
        execute(
            JSONObject()
                .put("cmd", "stream_finish")
                .put("stream_id", streamId)
        )

    fun streamAbort(streamId: String): DispatchResult =
        execute(
            JSONObject()
                .put("cmd", "stream_abort")
                .put("stream_id", streamId)
        )

    fun getItemMeta(id: String): DispatchResult =
        execute(
            JSONObject()
                .put("cmd", "get_item_meta")
                .put("id", id)
        )

    fun verifyItemIntegrity(id: String): DispatchResult =
        execute(
            JSONObject()
                .put("cmd", "verify_item_integrity")
                .put("id", id)
        )

    fun exportShvault(
        singleItemId: String?,
        recipientPqPubkeyB64: String?,
        exportPassphrase: String?
    ): DispatchResult {
        val req = JSONObject().put("cmd", "export_shvault")
        if (!singleItemId.isNullOrBlank()) {
            req.put("single_item_id", singleItemId.trim())
        }
        if (!recipientPqPubkeyB64.isNullOrBlank()) {
            req.put("recipient_pq_pubkey_b64", recipientPqPubkeyB64.trim())
        }
        if (!exportPassphrase.isNullOrEmpty()) {
            req.put("export_passphrase", exportPassphrase)
        }
        return execute(req)
    }

    fun importShvault(archiveBytes: ByteArray, exportPassphrase: String?): DispatchResult {
        val b64 = Base64.encodeToString(archiveBytes, Base64.NO_WRAP)
        val req = JSONObject()
            .put("cmd", "import_shvault")
            .put("archive_b64", b64)
        if (!exportPassphrase.isNullOrEmpty()) {
            req.put("export_passphrase", exportPassphrase)
        }
        return execute(req)
    }

    fun decodeBase64Payload(b64: String): ByteArray =
        Base64.decode(b64, Base64.DEFAULT)

    private fun parseResponse(raw: String): DispatchResult {
        return try {
            val root = JSONObject(raw)
            val ok = root.optBoolean("ok", false)
            val err = if (root.has("error") && !root.isNull("error")) {
                root.optString("error")
            } else {
                null
            }
            val statusObj = root.optJSONObject("status")
            val status = statusObj?.let {
                VaultStatusUi(
                    initialized = it.optBoolean("initialized", false),
                    unlocked = it.optBoolean("unlocked", false),
                    duressPending = it.optBoolean("duress_pending", false),
                    keyArenaMlocked = it.optBoolean("key_arena_mlocked", false),
                    itemCount = it.optInt("item_count", 0),
                    quickDropAvailable = it.optBoolean("quick_drop_available", false),
                    pqKemFingerprintHex = it.optString("pq_kem_fingerprint_hex", "")
                        .takeIf { s -> s.isNotBlank() && !it.isNull("pq_kem_fingerprint_hex") },
                    pqKemPublicKeyB64 = it.optString("pq_kem_public_key_b64", "")
                        .takeIf { s -> s.isNotBlank() && !it.isNull("pq_kem_public_key_b64") }
                )
            }
            val duressPending = root.optBoolean("duress_pending", status?.duressPending ?: false)

            val dirObj = root.optJSONObject("hardware_directive")
            val directive = when (dirObj?.optString("action")) {
                "rotate_alias_to_chaff" -> HardwareDirectiveUi.RotateAliasToChaff(
                    aliasIndex = dirObj.optInt("alias_index", 0),
                    opId = dirObj.optString("op_id", "")
                        .takeIf { s -> s.isNotBlank() && !dirObj.isNull("op_id") }
                )
                else -> HardwareDirectiveUi.None
            }

            val itemsList = mutableListOf<VaultItemSummary>()
            val arr = root.optJSONArray("items")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let { itemsList.add(parseItemSummary(it)) }
                }
            }

            val singleItem = root.optJSONObject("item")?.let(::parseItemSummary)
            val payloadB64 = if (root.has("payload_b64") && !root.isNull("payload_b64")) {
                root.optString("payload_b64")
            } else {
                null
            }
            val archiveB64 = if (root.has("archive_b64") && !root.isNull("archive_b64")) {
                root.optString("archive_b64")
            } else {
                null
            }
            val importedCount = if (root.has("imported_count") && !root.isNull("imported_count")) {
                root.optInt("imported_count")
            } else {
                null
            }
            val streamId = if (root.has("stream_id") && !root.isNull("stream_id")) {
                root.optString("stream_id")
            } else {
                null
            }
            val chunkCount = if (root.has("chunk_count") && !root.isNull("chunk_count")) {
                root.optInt("chunk_count")
            } else {
                null
            }
            val previewB64 = if (root.has("preview_b64") && !root.isNull("preview_b64")) {
                root.optString("preview_b64")
            } else {
                null
            }
            val blake3Hex = if (root.has("blake3_hex") && !root.isNull("blake3_hex")) {
                root.optString("blake3_hex")
            } else {
                null
            }
            val streamBlake3Hex = if (root.has("stream_blake3_hex") && !root.isNull("stream_blake3_hex")) {
                root.optString("stream_blake3_hex")
            } else {
                null
            }
            val bytesWritten = if (root.has("bytes_written") && !root.isNull("bytes_written")) {
                root.optLong("bytes_written")
            } else {
                null
            }
            val catalogDurable = if (root.has("catalog_durable") && !root.isNull("catalog_durable")) {
                root.optBoolean("catalog_durable")
            } else {
                null
            }
            val cleanupIncomplete = if (root.has("cleanup_incomplete") && !root.isNull("cleanup_incomplete")) {
                root.optBoolean("cleanup_incomplete")
            } else {
                null
            }

            DispatchResult(
                ok = ok,
                error = err,
                duressPending = duressPending,
                status = status,
                hardwareDirective = directive,
                items = itemsList,
                item = singleItem,
                payloadB64 = payloadB64,
                archiveB64 = archiveB64,
                importedCount = importedCount,
                streamId = streamId,
                chunkCount = chunkCount,
                previewB64 = previewB64,
                blake3Hex = blake3Hex,
                streamBlake3Hex = streamBlake3Hex,
                bytesWritten = bytesWritten,
                catalogDurable = catalogDurable,
                cleanupIncomplete = cleanupIncomplete
            )
        } catch (e: Exception) {
            DispatchResult(ok = false, error = "bridge_parse_error: ${e.message}")
        }
    }

    private fun parseItemSummary(obj: JSONObject): VaultItemSummary {
        val tagsArr = obj.optJSONArray("tags")
        val tags = mutableListOf<String>()
        if (tagsArr != null) {
            for (i in 0 until tagsArr.length()) {
                val t = tagsArr.optString(i, "").trim()
                if (t.isNotEmpty()) tags.add(t)
            }
        }
        return VaultItemSummary(
            id = obj.optString("id", ""),
            kind = VaultItemKind.fromWire(obj.optString("kind", "note")),
            title = obj.optString("title", ""),
            subtitle = obj.optString("subtitle", ""),
            tags = tags,
            mimeType = obj.optString("mime_type", "application/octet-stream"),
            sizeBytes = obj.optLong("size_bytes", 0L),
            createdAtUnix = obj.optLong("created_at_unix", 0L),
            updatedAtUnix = obj.optLong("updated_at_unix", 0L),
            sourceDeletePending = obj.optBoolean("source_delete_pending", false),
            revisionTag = obj.optString("revision_tag", "")
        )
    }
}

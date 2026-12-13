package org.stronghold.vault

import android.net.Uri
import java.util.Locale

/**
 * Pure JVM-testable counter-forensic SAF authority allowlisting, stream stability checks (`A1`),
 * neutral export filename derivation (`A2`), USB state evaluation (`A3`), Move In/Out eligibility
 * (`A7`/`A8`), and dual binary/decimal + exact byte formatting (`A9`).
 */
object CounterForensicTransferPolicy {

    const val AUTHORITY_EXTERNAL_STORAGE = "com.android.externalstorage.documents"
    const val AUTHORITY_DOWNLOADS = "com.android.providers.downloads.documents"
    const val AUTHORITY_MEDIA = "com.android.providers.media.documents"

    /** `DocumentsContract.Document.FLAG_SUPPORTS_DELETE` (`1 shl 2` = `4`). */
    const val DOC_FLAG_SUPPORTS_DELETE: Int = 1 shl 2

    /** `DocumentsContract.Document.FLAG_VIRTUAL_DOCUMENT` (`1 shl 9` = `512`). */
    const val DOC_FLAG_VIRTUAL_DOCUMENT: Int = 1 shl 9

    private const val KIB: Long = 1024L
    private const val MIB: Long = 1024L * 1024L
    private const val GIB: Long = 1024L * 1024L * 1024L
    private const val DECIMAL_MB: Double = 1_000_000.0
    private const val DECIMAL_GB: Double = 1_000_000_000.0

    val ALLOWLISTED_LOCAL_AUTHORITIES: Set<String> = setOf(
        AUTHORITY_EXTERNAL_STORAGE,
        AUTHORITY_DOWNLOADS,
        AUTHORITY_MEDIA
    )

    /**
     * Returns `true` strictly for non-virtual `content://` URIs hosted by Android's three local
     * storage providers (`externalstorage`, `downloads`, and `media`).
     */
    fun isAllowlistedLocalDocumentUri(
        scheme: String?,
        authority: String?,
        documentFlags: Int = 0
    ): Boolean {
        if (scheme != "content") return false
        if (authority == null || authority !in ALLOWLISTED_LOCAL_AUTHORITIES) return false
        if ((documentFlags and DOC_FLAG_VIRTUAL_DOCUMENT) != 0) return false
        return true
    }

    fun isAllowlistedLocalUri(uri: Uri, documentFlags: Int = 0): Boolean =
        isAllowlistedLocalDocumentUri(uri.scheme, uri.authority, documentFlags)

    fun isMediaDocumentsAuthority(authority: String?): Boolean =
        authority == AUTHORITY_MEDIA

    /**
     * Evaluates whether Move Into Vault source deletion is permitted for an import request.
     * Locked Quick-Drop and EXIF-stripped Photos are strictly Copy-only (`false`).
     */
    fun isMoveIntoVaultEligible(
        moveToggleEnabled: Boolean,
        lockedQuickDrop: Boolean,
        kind: VaultItemKind,
        scheme: String?,
        authority: String?,
        documentFlags: Int = 0
    ): Boolean {
        if (!moveToggleEnabled || lockedQuickDrop || kind == VaultItemKind.PHOTO) {
            return false
        }
        return isAllowlistedLocalDocumentUri(scheme, authority, documentFlags)
    }

    /**
     * `A1`/`B4` stream import byte-length and `(SIZE, COLUMN_LAST_MODIFIED)` stability check executed
     * after `InputStream` hits `EOF` and before `StreamFinish`.
     * Returns `null` when stable, or the user-facing error reason requiring `StreamAbort`.
     */
    fun validateStreamImportStability(
        declaredSize: Long?,
        preLastModified: Long?,
        postSize: Long?,
        postLastModified: Long?,
        streamedBytes: Long
    ): String? {
        if (declaredSize != null && declaredSize >= 0L && streamedBytes != declaredSize) {
            return "Source file size changed or truncated during import"
        }
        if (postSize != null && postSize >= 0L && streamedBytes != postSize) {
            return "Source file size changed or truncated during import"
        }
        if (declaredSize != null && declaredSize >= 0L && postSize != null && postSize >= 0L && postSize != declaredSize) {
            return "Source file was modified during import"
        }
        if (preLastModified != null && postLastModified != null && postLastModified != preLastModified) {
            return "Source file was modified during import"
        }
        return null
    }

    /**
     * `B4` destructive Move-In authorization gate: returns `true` strictly when pre/post size,
     * pre/post `COLUMN_LAST_MODIFIED`, `COLUMN_FLAGS`, and parent-directory `catalogDurable` are
     * all non-null and confirmed. Any missing metadata automatically downgrades to Copy.
     */
    fun canAuthorizeDestructiveMoveIn(
        declaredSize: Long?,
        preLastModified: Long?,
        postSize: Long?,
        postLastModified: Long?,
        documentFlags: Int?,
        catalogDurable: Boolean?
    ): Boolean =
        declaredSize != null &&
            declaredSize >= 0L &&
            preLastModified != null &&
            postSize != null &&
            postSize >= 0L &&
            postLastModified != null &&
            documentFlags != null &&
            catalogDurable == true

    /**
     * `B4` post-unlink cursor confirmation: returns `true` strictly when the provider threw a
     * confirmed not-found exception or returned an opened cursor with `0` rows (`cursorCount == 0`).
     * Null cursors (`cursorOpened == false`) or unexpected failures never falsely confirm deletion.
     */
    fun isSourceDeletionConfirmed(
        cursorOpened: Boolean,
        cursorCount: Int,
        threwNotFound: Boolean
    ): Boolean = threwNotFound || (cursorOpened && cursorCount == 0)

    /**
     * `A2`/`B4` neutral export filename (`stronghold-export.<ext>`), deriving `<ext>` strictly from
     * `mimeType` and defaulting unknown/unmapped MIME types to `"bin"` — never deriving an extension
     * from the plaintext vault item `title`.
     */
    fun suggestNeutralExportFileName(mimeType: String?): String {
        val ext = extensionFromMimeType(mimeType) ?: "bin"
        return "stronghold-export.$ext"
    }

    fun neutralExportFileName(
        mimeType: String?,
        @Suppress("UNUSED_PARAMETER") rawTitle: String = ""
    ): String = suggestNeutralExportFileName(mimeType)

    private fun extensionFromMimeType(mimeType: String?): String? {
        val clean = mimeType?.trim()?.lowercase(Locale.US)?.substringBefore(';')?.trim()
            ?: return null
        return when (clean) {
            "application/pdf" -> "pdf"
            "text/markdown", "text/x-markdown" -> "md"
            "text/plain" -> "txt"
            "text/csv" -> "csv"
            "application/json" -> "json"
            "image/jpeg", "image/jpg" -> "jpg"
            "image/png" -> "png"
            "image/webp" -> "webp"
            "image/gif" -> "gif"
            "image/heic" -> "heic"
            "video/mp4" -> "mp4"
            "video/quicktime" -> "mov"
            "video/x-matroska" -> "mkv"
            "video/webm" -> "webm"
            "audio/mpeg" -> "mp3"
            "audio/mp4", "audio/x-m4a" -> "m4a"
            "audio/wav", "audio/x-wav" -> "wav"
            "audio/ogg" -> "ogg"
            "application/zip" -> "zip"
            "application/gzip" -> "gz"
            "application/x-tar" -> "tar"
            else -> null
        }
    }

    fun isUsbDataActive(connected: Boolean, configured: Boolean, hostConnected: Boolean): Boolean =
        connected || configured || hostConnected

    /**
     * `A9` compact list-row summary size formatter:
     * - `< 1 MiB`: binary (`512 B`, `12.5 KiB`)
     * - `>= 1 MiB`: dual binary + decimal (`1.33 GiB (1.43 GB)`, `10.00 MiB (10.49 MB)`)
     */
    fun formatSummarySize(bytes: Long): String {
        val safe = maxOf(bytes, 0L)
        if (safe < KIB) return "$safe B"
        if (safe < MIB) return String.format(Locale.US, "%.1f KiB", safe / 1024.0)
        val binary = formatBinarySize(safe)
        val decimal = formatDecimalSize(safe)
        return "$binary ($decimal)"
    }

    /**
     * `A9` detail-inspector size formatter appending exact comma-grouped byte count:
     * e.g., `1.33 GiB (1.43 GB) · 1,428,684,800 B`.
     */
    fun formatDetailSize(bytes: Long): String {
        val safe = maxOf(bytes, 0L)
        if (safe < KIB) return "$safe B"
        val exact = String.format(Locale.US, "%,d B", safe)
        return "${formatSummarySize(safe)} · $exact"
    }

    fun formatBinarySize(bytes: Long): String {
        val safe = maxOf(bytes, 0L)
        return when {
            safe < KIB -> "$safe B"
            safe < MIB -> String.format(Locale.US, "%.1f KiB", safe / 1024.0)
            safe < GIB -> String.format(Locale.US, "%.2f MiB", safe / (1024.0 * 1024.0))
            else -> String.format(Locale.US, "%.2f GiB", safe / (1024.0 * 1024.0 * 1024.0))
        }
    }

    fun formatDecimalSize(bytes: Long): String {
        val safe = maxOf(bytes, 0L)
        return if (safe >= 1_000_000_000L) {
            String.format(Locale.US, "%.2f GB", safe / DECIMAL_GB)
        } else {
            String.format(Locale.US, "%.2f MB", safe / DECIMAL_MB)
        }
    }
}

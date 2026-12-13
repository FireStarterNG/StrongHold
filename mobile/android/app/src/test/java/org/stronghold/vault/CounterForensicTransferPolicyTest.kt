package org.stronghold.vault

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CounterForensicTransferPolicyTest {

    @Test
    fun allowlistedLocalAuthoritiesAcceptThreeLocalProvidersAndRejectCloudVirtualOrFileUris() {
        assertTrue(
            CounterForensicTransferPolicy.isAllowlistedLocalDocumentUri(
                scheme = "content",
                authority = "com.android.externalstorage.documents",
                documentFlags = CounterForensicTransferPolicy.DOC_FLAG_SUPPORTS_DELETE
            )
        )
        assertTrue(
            CounterForensicTransferPolicy.isAllowlistedLocalDocumentUri(
                scheme = "content",
                authority = "com.android.providers.downloads.documents",
                documentFlags = 0
            )
        )
        assertTrue(
            CounterForensicTransferPolicy.isAllowlistedLocalDocumentUri(
                scheme = "content",
                authority = "com.android.providers.media.documents",
                documentFlags = 0
            )
        )

        // Cloud / third-party SAF authorities must be rejected (Copy-only).
        assertFalse(
            CounterForensicTransferPolicy.isAllowlistedLocalDocumentUri(
                scheme = "content",
                authority = "com.google.android.apps.docs.storage",
                documentFlags = CounterForensicTransferPolicy.DOC_FLAG_SUPPORTS_DELETE
            )
        )
        assertFalse(
            CounterForensicTransferPolicy.isAllowlistedLocalDocumentUri(
                scheme = "content",
                authority = "org.nextcloud.documents",
                documentFlags = 0
            )
        )
        assertFalse(
            CounterForensicTransferPolicy.isAllowlistedLocalDocumentUri(
                scheme = "content",
                authority = null,
                documentFlags = 0
            )
        )

        // Non-`content://` schemes must be rejected.
        assertFalse(
            CounterForensicTransferPolicy.isAllowlistedLocalDocumentUri(
                scheme = "file",
                authority = "com.android.externalstorage.documents",
                documentFlags = 0
            )
        )
        assertFalse(
            CounterForensicTransferPolicy.isAllowlistedLocalDocumentUri(
                scheme = "https",
                authority = "com.android.providers.downloads.documents",
                documentFlags = 0
            )
        )

        // Virtual documents (`FLAG_VIRTUAL_DOCUMENT`) must be rejected even on local authorities.
        assertFalse(
            CounterForensicTransferPolicy.isAllowlistedLocalDocumentUri(
                scheme = "content",
                authority = "com.android.externalstorage.documents",
                documentFlags = CounterForensicTransferPolicy.DOC_FLAG_VIRTUAL_DOCUMENT
            )
        )
    }

    @Test
    fun moveIntoVaultEligibilityForcesCopyOnlyForLockedQuickDropAndPhotos() {
        assertTrue(
            CounterForensicTransferPolicy.isMoveIntoVaultEligible(
                moveToggleEnabled = true,
                lockedQuickDrop = false,
                kind = VaultItemKind.DOCUMENT,
                scheme = "content",
                authority = "com.android.externalstorage.documents"
            )
        )
        assertFalse(
            CounterForensicTransferPolicy.isMoveIntoVaultEligible(
                moveToggleEnabled = false,
                lockedQuickDrop = false,
                kind = VaultItemKind.DOCUMENT,
                scheme = "content",
                authority = "com.android.externalstorage.documents"
            )
        )
        assertFalse(
            CounterForensicTransferPolicy.isMoveIntoVaultEligible(
                moveToggleEnabled = true,
                lockedQuickDrop = true,
                kind = VaultItemKind.DOCUMENT,
                scheme = "content",
                authority = "com.android.externalstorage.documents"
            )
        )
        assertFalse(
            CounterForensicTransferPolicy.isMoveIntoVaultEligible(
                moveToggleEnabled = true,
                lockedQuickDrop = false,
                kind = VaultItemKind.PHOTO,
                scheme = "content",
                authority = "com.android.providers.media.documents"
            )
        )
    }

    @Test
    fun dualBinaryDecimalAndExactByteFormattingMatchesDocumentsUiParity() {
        // Exact SPEC-v0.2.4 §1 & §3.6.2 reference fixture: 1,428,684,800 B -> 1.33 GiB (1.43 GB)
        val videoBytes = 1_428_684_800L
        assertEquals(
            "1.33 GiB (1.43 GB)",
            CounterForensicTransferPolicy.formatSummarySize(videoBytes)
        )
        assertEquals(
            "1.33 GiB (1.43 GB) \u00B7 1,428,684,800 B",
            CounterForensicTransferPolicy.formatDetailSize(videoBytes)
        )

        // Sub-1 KiB and KiB boundaries
        assertEquals("0 B", CounterForensicTransferPolicy.formatSummarySize(0L))
        assertEquals("512 B", CounterForensicTransferPolicy.formatDetailSize(512L))
        assertEquals("12.5 KiB", CounterForensicTransferPolicy.formatSummarySize(12_800L))
        assertEquals(
            "12.5 KiB \u00B7 12,800 B",
            CounterForensicTransferPolicy.formatDetailSize(12_800L)
        )

        // MiB boundary (`>= 1 MiB` renders dual MiB + MB)
        val tenMib = 10L * 1024L * 1024L
        assertEquals(
            "10.00 MiB (10.49 MB)",
            CounterForensicTransferPolicy.formatSummarySize(tenMib)
        )
        assertEquals(
            "10.00 MiB (10.49 MB) \u00B7 10,485,760 B",
            CounterForensicTransferPolicy.formatDetailSize(tenMib)
        )
    }

    @Test
    fun streamImportStabilityGuardCoversAllFiveDeclaredPostStreamedCombinationsAndTimestamps() {
        // 1. (declared = 6, post = 6, streamed = 6) -> stable
        assertNull(
            CounterForensicTransferPolicy.validateStreamImportStability(
                declaredSize = 6L,
                preLastModified = 1_700_000_123_000L,
                postSize = 6L,
                postLastModified = 1_700_000_123_000L,
                streamedBytes = 6L
            )
        )
        // 2. (declared = 6, post = 6, streamed = 3) -> short stream read rejected
        assertNotNull(
            CounterForensicTransferPolicy.validateStreamImportStability(
                declaredSize = 6L,
                preLastModified = 1_700_000_123_000L,
                postSize = 6L,
                postLastModified = 1_700_000_123_000L,
                streamedBytes = 3L
            )
        )
        // 3. (declared = null, post = 6, streamed = 3) -> postSize mismatch rejected independently!
        assertNotNull(
            CounterForensicTransferPolicy.validateStreamImportStability(
                declaredSize = null,
                preLastModified = null,
                postSize = 6L,
                postLastModified = null,
                streamedBytes = 3L
            )
        )
        // 4. (declared = 6, post = null, streamed = 3) -> declaredSize mismatch rejected independently!
        assertNotNull(
            CounterForensicTransferPolicy.validateStreamImportStability(
                declaredSize = 6L,
                preLastModified = null,
                postSize = null,
                postLastModified = null,
                streamedBytes = 3L
            )
        )
        // 5. (declared = null, post = null, streamed = 3) -> unknown size passes Copy stability
        //    (while `canAuthorizeDestructiveMoveIn` rejects destructive Move In!)
        assertNull(
            CounterForensicTransferPolicy.validateStreamImportStability(
                declaredSize = null,
                preLastModified = null,
                postSize = null,
                postLastModified = null,
                streamedBytes = 3L
            )
        )
        // Concurrent size growth (declared = 6, post = 8, streamed = 6) -> rejected
        assertNotNull(
            CounterForensicTransferPolicy.validateStreamImportStability(
                declaredSize = 6L,
                preLastModified = 1_700_000_123_000L,
                postSize = 8L,
                postLastModified = 1_700_000_123_000L,
                streamedBytes = 6L
            )
        )
        // Concurrent timestamp modification mid-read -> rejected (`StreamAbort`).
        assertNotNull(
            CounterForensicTransferPolicy.validateStreamImportStability(
                declaredSize = 10_485_760L,
                preLastModified = 1_700_000_123_000L,
                postSize = 10_485_760L,
                postLastModified = 1_700_000_124_000L,
                streamedBytes = 10_485_760L
            )
        )
    }

    @Test
    fun canAuthorizeDestructiveMoveInRequiresAllMetadataAndCatalogDurability() {
        assertTrue(
            CounterForensicTransferPolicy.canAuthorizeDestructiveMoveIn(
                declaredSize = 4096L,
                preLastModified = 1_700_000_000_000L,
                postSize = 4096L,
                postLastModified = 1_700_000_000_000L,
                documentFlags = CounterForensicTransferPolicy.DOC_FLAG_SUPPORTS_DELETE,
                catalogDurable = true
            )
        )

        // Reject any null metadata field, negative size, or `catalogDurable = false`
        assertFalse(
            CounterForensicTransferPolicy.canAuthorizeDestructiveMoveIn(
                declaredSize = null,
                preLastModified = 1_700_000_000_000L,
                postSize = 4096L,
                postLastModified = 1_700_000_000_000L,
                documentFlags = CounterForensicTransferPolicy.DOC_FLAG_SUPPORTS_DELETE,
                catalogDurable = true
            )
        )
        assertFalse(
            CounterForensicTransferPolicy.canAuthorizeDestructiveMoveIn(
                declaredSize = -1L,
                preLastModified = 1_700_000_000_000L,
                postSize = 4096L,
                postLastModified = 1_700_000_000_000L,
                documentFlags = CounterForensicTransferPolicy.DOC_FLAG_SUPPORTS_DELETE,
                catalogDurable = true
            )
        )
        assertFalse(
            CounterForensicTransferPolicy.canAuthorizeDestructiveMoveIn(
                declaredSize = 4096L,
                preLastModified = null,
                postSize = 4096L,
                postLastModified = 1_700_000_000_000L,
                documentFlags = CounterForensicTransferPolicy.DOC_FLAG_SUPPORTS_DELETE,
                catalogDurable = true
            )
        )
        assertFalse(
            CounterForensicTransferPolicy.canAuthorizeDestructiveMoveIn(
                declaredSize = 4096L,
                preLastModified = 1_700_000_000_000L,
                postSize = null,
                postLastModified = 1_700_000_000_000L,
                documentFlags = CounterForensicTransferPolicy.DOC_FLAG_SUPPORTS_DELETE,
                catalogDurable = true
            )
        )
        assertFalse(
            CounterForensicTransferPolicy.canAuthorizeDestructiveMoveIn(
                declaredSize = 4096L,
                preLastModified = 1_700_000_000_000L,
                postSize = 4096L,
                postLastModified = null,
                documentFlags = CounterForensicTransferPolicy.DOC_FLAG_SUPPORTS_DELETE,
                catalogDurable = true
            )
        )
        assertFalse(
            CounterForensicTransferPolicy.canAuthorizeDestructiveMoveIn(
                declaredSize = 4096L,
                preLastModified = 1_700_000_000_000L,
                postSize = 4096L,
                postLastModified = 1_700_000_000_000L,
                documentFlags = null,
                catalogDurable = true
            )
        )
        assertFalse(
            CounterForensicTransferPolicy.canAuthorizeDestructiveMoveIn(
                declaredSize = 4096L,
                preLastModified = 1_700_000_000_000L,
                postSize = 4096L,
                postLastModified = 1_700_000_000_000L,
                documentFlags = CounterForensicTransferPolicy.DOC_FLAG_SUPPORTS_DELETE,
                catalogDurable = false
            )
        )
    }

    @Test
    fun missingDurabilityConfirmationKeepsTheOriginal() {
        assertFalse(
            CounterForensicTransferPolicy.canAuthorizeDestructiveMoveIn(
                declaredSize = 4096L,
                preLastModified = 1_700_000_000_000L,
                postSize = 4096L,
                postLastModified = 1_700_000_000_000L,
                documentFlags = CounterForensicTransferPolicy.DOC_FLAG_SUPPORTS_DELETE,
                catalogDurable = null
            )
        )
    }

    @Test
    fun isSourceDeletionConfirmedRejectsNullCursorAndRemainingRows() {
        // Null cursor (`cursorOpened = false`) without not-found exception -> NOT confirmed
        assertFalse(
            CounterForensicTransferPolicy.isSourceDeletionConfirmed(
                cursorOpened = false,
                cursorCount = 0,
                threwNotFound = false
            )
        )
        // Opened cursor still reporting 1+ row -> NOT confirmed
        assertFalse(
            CounterForensicTransferPolicy.isSourceDeletionConfirmed(
                cursorOpened = true,
                cursorCount = 1,
                threwNotFound = false
            )
        )
        // Opened cursor with 0 rows -> confirmed
        assertTrue(
            CounterForensicTransferPolicy.isSourceDeletionConfirmed(
                cursorOpened = true,
                cursorCount = 0,
                threwNotFound = false
            )
        )
        // Provider threw FileNotFoundException / revoked grant -> confirmed
        assertTrue(
            CounterForensicTransferPolicy.isSourceDeletionConfirmed(
                cursorOpened = false,
                cursorCount = -1,
                threwNotFound = true
            )
        )
    }

    @Test
    fun neutralExportFileNameNeverLeaksItemTitleOrTitleExtension() {
        val mappedPdf = CounterForensicTransferPolicy.neutralExportFileName(
            mimeType = "application/pdf",
            rawTitle = "Whistleblower-Court-Filing-2026.pdf"
        )
        assertEquals("stronghold-export.pdf", mappedPdf)
        assertFalse(mappedPdf.contains("Whistleblower", ignoreCase = true))

        // Unknown / generic MIME types MUST default strictly to `stronghold-export.bin`
        // even when `rawTitle` ends in `.pdf`, `.jpg`, or `.mkv`.
        assertEquals(
            "stronghold-export.bin",
            CounterForensicTransferPolicy.neutralExportFileName(
                mimeType = "application/octet-stream",
                rawTitle = "ConfidentialFiling.pdf"
            )
        )
        assertEquals(
            "stronghold-export.bin",
            CounterForensicTransferPolicy.neutralExportFileName(
                mimeType = null,
                rawTitle = "SourcePhoto.jpg"
            )
        )
        assertEquals(
            "stronghold-export.bin",
            CounterForensicTransferPolicy.suggestNeutralExportFileName(
                mimeType = "application/x-custom-unknown"
            )
        )
    }
}

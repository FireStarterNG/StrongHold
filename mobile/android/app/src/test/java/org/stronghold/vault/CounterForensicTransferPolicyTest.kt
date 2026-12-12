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
    fun streamImportStabilityGuardDetectsTruncatedBytesAndModifiedTimestamps() {
        assertNull(
            CounterForensicTransferPolicy.validateStreamImportStability(
                declaredSize = 10_485_760L,
                preLastModified = 1_700_000_123_000L,
                streamedBytes = 10_485_760L,
                postSize = 10_485_760L,
                postLastModified = 1_700_000_123_000L
            )
        )
        // Unknown size provider (`declaredSize == null` or `-1`) passes when timestamp is unchanged.
        assertNull(
            CounterForensicTransferPolicy.validateStreamImportStability(
                declaredSize = -1L,
                preLastModified = null,
                streamedBytes = 4096L,
                postSize = -1L,
                postLastModified = null
            )
        )
        // Short / truncated stream read vs declared size -> rejected (`StreamAbort`).
        assertNotNull(
            CounterForensicTransferPolicy.validateStreamImportStability(
                declaredSize = 10_485_760L,
                preLastModified = 1_700_000_123_000L,
                streamedBytes = 4_194_304L,
                postSize = 10_485_760L,
                postLastModified = 1_700_000_123_000L
            )
        )
        // Concurrent timestamp modification mid-read -> rejected (`StreamAbort`).
        assertNotNull(
            CounterForensicTransferPolicy.validateStreamImportStability(
                declaredSize = 10_485_760L,
                preLastModified = 1_700_000_123_000L,
                streamedBytes = 10_485_760L,
                postSize = 10_485_760L,
                postLastModified = 1_700_000_124_000L
            )
        )
    }

    @Test
    fun neutralExportFileNameNeverLeaksItemTitle() {
        val leakedCandidate = CounterForensicTransferPolicy.neutralExportFileName(
            mimeType = "application/pdf",
            rawTitle = "Whistleblower-Court-Filing-2026.pdf"
        )
        assertEquals("stronghold-export.pdf", leakedCandidate)
        assertFalse(leakedCandidate.contains("Whistleblower", ignoreCase = true))

        assertEquals(
            "stronghold-export.mkv",
            CounterForensicTransferPolicy.neutralExportFileName(
                mimeType = "application/octet-stream",
                rawTitle = "ConfidentialSourceInterview.MKV"
            )
        )
        assertEquals(
            "stronghold-export.bin",
            CounterForensicTransferPolicy.neutralExportFileName(
                mimeType = "application/octet-stream",
                rawTitle = "SensitiveNoExtensionSecret"
            )
        )
    }
}

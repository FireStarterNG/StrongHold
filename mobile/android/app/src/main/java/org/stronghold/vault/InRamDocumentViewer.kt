package org.stronghold.vault

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import java.io.Closeable
import java.io.FileDescriptor
import java.security.MessageDigest

/**
 * Zero-flash-temp-file in-RAM media & PDF decoders (`0` files written to `cacheDir` or `/tmp`).
 */
object InRamMediaDecoder {

    /**
     * Decodes an EXIF-stripped image byte buffer strictly in RAM.
     */
    fun decodeImageFromRam(bytes: ByteArray): Bitmap? {
        if (bytes.isEmpty()) return null
        val opts = BitmapFactory.Options().apply {
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        return BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
    }

    fun isPdfPayload(mimeType: String, title: String, bytes: ByteArray): Boolean {
        if (bytes.size >= 5 &&
            bytes[0] == '%'.code.toByte() &&
            bytes[1] == 'P'.code.toByte() &&
            bytes[2] == 'D'.code.toByte() &&
            bytes[3] == 'F'.code.toByte() &&
            bytes[4] == '-'.code.toByte()
        ) {
            return true
        }
        return mimeType.equals("application/pdf", ignoreCase = true) ||
            title.endsWith(".pdf", ignoreCase = true)
    }

    fun isLikelyUtf8Text(bytes: ByteArray): Boolean {
        if (bytes.isEmpty()) return true
        val sampleLen = minOf(bytes.size, 4096)
        for (i in 0 until sampleLen) {
            val b = bytes[i].toInt() and 0xFF
            if (b == 0) return false
        }
        return try {
            val decoded = bytes.copyOfRange(0, sampleLen).toString(Charsets.UTF_8)
            !decoded.contains('\uFFFD')
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Builds a safe text or SHA-256 + hex preview summary in RAM for generic documents/archives.
     */
    fun formatTextOrHexSummary(bytes: ByteArray): String {
        if (bytes.isEmpty()) return "(Empty 0-byte payload)"
        if (isLikelyUtf8Text(bytes)) {
            val slice = if (bytes.size > 32_768) bytes.copyOfRange(0, 32_768) else bytes
            val text = slice.toString(Charsets.UTF_8)
            if (slice !== bytes) slice.fill(0)
            return if (bytes.size > 32_768) {
                "$text\n\n--- [Preview truncated in RAM at 32 KiB of ${bytes.size} bytes] ---"
            } else {
                text
            }
        }

        val sha256 = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }
        val previewLen = minOf(bytes.size, 256)
        val sb = StringBuilder()
        sb.appendLine("Binary Document / Archive (In-RAM Inspector)")
        sb.appendLine("Size: ${bytes.size} bytes")
        sb.appendLine("SHA-256: $sha256")
        sb.appendLine()
        sb.appendLine("First $previewLen bytes (Hex):")
        for (offset in 0 until previewLen step 16) {
            sb.append("%04x: ".format(offset))
            val end = minOf(offset + 16, previewLen)
            for (i in offset until end) {
                sb.append("%02x ".format(bytes[i]))
            }
            sb.appendLine()
        }
        return sb.toString()
    }

    /**
     * Formats a `<= 32 KiB` chunk-0 header preview for `> 48 MiB` (`up to 2 GiB`) encrypted files
     * without allocating the full file on the ART heap.
     */
    fun formatHeaderPreviewSlice(prefixBytes: ByteArray, totalSizeBytes: Long): String {
        if (totalSizeBytes <= 0L || prefixBytes.isEmpty()) return "(Empty 0-byte payload)"
        if (isLikelyUtf8Text(prefixBytes)) {
            val text = prefixBytes.toString(Charsets.UTF_8)
            return if (totalSizeBytes > prefixBytes.size.toLong()) {
                "$text\n\n--- [Header preview truncated in RAM at ${prefixBytes.size} B of $totalSizeBytes bytes] ---"
            } else {
                text
            }
        }

        val previewLen = minOf(prefixBytes.size, 256)
        val sb = StringBuilder()
        sb.appendLine("Large Encrypted Binary File (Constant-RAM Stream Inspector)")
        sb.appendLine("Total Size: $totalSizeBytes bytes")
        sb.appendLine()
        sb.appendLine("First $previewLen bytes (Hex):")
        for (offset in 0 until previewLen step 16) {
            sb.append("%04x: ".format(offset))
            val end = minOf(offset + 16, previewLen)
            for (i in offset until end) {
                sb.append("%02x ".format(prefixBytes[i]))
            }
            sb.appendLine()
        }
        return sb.toString()
    }
}

/**
 * Backed by an anonymous kernel RAM file descriptor (`Os.memfd_create`) so `PdfRenderer`
 * renders multi-page PDFs with `0` bytes ever touching flash storage (`cacheDir` / `/data`).
 * Overwrites the anonymous `memfd` buffer with zeros before closing.
 */
class InRamPdfSession private constructor(
    private val rawMemFd: FileDescriptor,
    private val byteLength: Int,
    private val pfd: ParcelFileDescriptor,
    private val renderer: PdfRenderer
) : Closeable {

    val pageCount: Int
        get() = renderer.pageCount

    fun renderPage(pageIndex: Int, targetWidthPx: Int = 1280): Bitmap? {
        if (pageIndex < 0 || pageIndex >= renderer.pageCount) return null
        return renderer.openPage(pageIndex).use { page ->
            val w = maxOf(page.width, 1)
            val h = maxOf(page.height, 1)
            val scale = targetWidthPx.toFloat() / w.toFloat()
            val bmpW = maxOf((w * scale).toInt(), 1)
            val bmpH = maxOf((h * scale).toInt(), 1)
            val bitmap = Bitmap.createBitmap(bmpW, bmpH, Bitmap.Config.ARGB_8888)
            bitmap.eraseColor(Color.WHITE)
            page.render(bitmap, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
            bitmap
        }
    }

    override fun close() {
        runCatching { renderer.close() }
        runCatching {
            // Zeroize anonymous kernel memfd pages prior to descriptor teardown
            if (byteLength > 0 && rawMemFd.valid()) {
                Os.lseek(rawMemFd, 0L, OsConstants.SEEK_SET)
                val zeroBlock = ByteArray(minOf(byteLength, 16_384))
                var remaining = byteLength
                while (remaining > 0) {
                    val chunk = minOf(remaining, zeroBlock.size)
                    val written = Os.write(rawMemFd, zeroBlock, 0, chunk)
                    if (written <= 0) break
                    remaining -= written
                }
            }
        }
        runCatching { pfd.close() }
        runCatching {
            if (rawMemFd.valid()) {
                Os.close(rawMemFd)
            }
        }
    }

    companion object {
        fun openFromBytes(pdfBytes: ByteArray): InRamPdfSession? {
            if (pdfBytes.isEmpty()) return null
            var memFd: FileDescriptor? = null
            var pfd: ParcelFileDescriptor? = null
            return try {
                val fd = Os.memfd_create("sh_ram_pdf", 0)
                memFd = fd
                var offset = 0
                while (offset < pdfBytes.size) {
                    val written = Os.write(fd, pdfBytes, offset, pdfBytes.size - offset)
                    if (written <= 0) throw IllegalStateException("memfd_write_failed")
                    offset += written
                }
                Os.lseek(fd, 0L, OsConstants.SEEK_SET)
                val duplicatedPfd = ParcelFileDescriptor.dup(fd)
                pfd = duplicatedPfd
                val pdfRenderer = PdfRenderer(duplicatedPfd)
                InRamPdfSession(
                    rawMemFd = fd,
                    byteLength = pdfBytes.size,
                    pfd = duplicatedPfd,
                    renderer = pdfRenderer
                )
            } catch (_: Exception) {
                runCatching { pfd?.close() }
                runCatching {
                    if (memFd != null && memFd.valid()) {
                        Os.close(memFd)
                    }
                }
                null
            }
        }
    }
}

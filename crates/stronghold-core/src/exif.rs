//! Pure-Rust in-RAM metadata scrubber (`#![forbid(unsafe_code)]`) stripping `EXIF`, GPS,
//! XMP, IPTC, ICC, and comment segments from `JPEG`, `PNG`, and `WebP` images prior to encryption.

/// Strips identifying metadata segments (`EXIF`/GPS/XMP/comments) in RAM if `bytes` matches
/// `JPEG`, `PNG`, or `WebP`; returns non-matching formats unchanged.
#[must_use]
pub fn strip_image_metadata_in_ram(bytes: &[u8]) -> Vec<u8> {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        strip_jpeg(bytes).unwrap_or_else(|| bytes.to_vec())
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        strip_png(bytes).unwrap_or_else(|| bytes.to_vec())
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        strip_webp(bytes).unwrap_or_else(|| bytes.to_vec())
    } else {
        bytes.to_vec()
    }
}

fn strip_jpeg(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut pos = 2usize;

    while pos < bytes.len() {
        if *bytes.get(pos)? != 0xFF {
            return None;
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        let marker = *bytes.get(pos)?;
        pos += 1;

        // Standalone markers without length payload
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            break;
        }
        if marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }

        let hi = usize::from(*bytes.get(pos)?);
        let lo = usize::from(*bytes.get(pos + 1)?);
        let seg_len = (hi << 8) | lo;
        if seg_len < 2 {
            return None;
        }
        let seg_end = pos.checked_add(seg_len)?;
        if seg_end > bytes.len() {
            return None;
        }

        // Start of Scan (0xDA): copy SOS header and raw entropy-coded scan stream to EOI
        if marker == 0xDA {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(bytes.get(pos..)?);
            return Some(out);
        }

        // Keep JFIF density header (APP0 = 0xE0) and essential codec tables (DQT, DHT, SOFn, DRI);
        // Drop APP1..APP15 (0xE1..=0xEF: EXIF, GPS, XMP, ICC, Photoshop/IPTC) and COM (0xFE).
        let is_metadata = (0xE1..=0xEF).contains(&marker) || marker == 0xFE;
        if !is_metadata {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(bytes.get(pos..seg_end)?);
        }
        pos = seg_end;
    }

    Some(out)
}

fn strip_png(bytes: &[u8]) -> Option<Vec<u8>> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if !bytes.starts_with(PNG_SIG) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(PNG_SIG);
    let mut pos = 8usize;

    while pos < bytes.len() {
        let len_bytes: [u8; 4] = bytes.get(pos..pos + 4)?.try_into().ok()?;
        let data_len = usize::try_from(u32::from_be_bytes(len_bytes)).ok()?;
        let chunk_type: [u8; 4] = bytes.get(pos + 4..pos + 8)?.try_into().ok()?;
        let total_chunk = 4usize
            .checked_add(4)?
            .checked_add(data_len)?
            .checked_add(4)?;
        let chunk_end = pos.checked_add(total_chunk)?;
        if chunk_end > bytes.len() {
            return None;
        }

        let drop_chunk = matches!(
            &chunk_type,
            b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"tIME" | b"iCCP"
        );
        if !drop_chunk {
            out.extend_from_slice(bytes.get(pos..chunk_end)?);
        }
        pos = chunk_end;
        if &chunk_type == b"IEND" {
            break;
        }
    }
    Some(out)
}

fn strip_webp(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return None;
    }
    let mut body = Vec::with_capacity(bytes.len());
    body.extend_from_slice(b"WEBP");
    let mut pos = 12usize;

    while pos + 8 <= bytes.len() {
        let fourcc: [u8; 4] = bytes.get(pos..pos + 4)?.try_into().ok()?;
        let sz_bytes: [u8; 4] = bytes.get(pos + 4..pos + 8)?.try_into().ok()?;
        let sz = usize::try_from(u32::from_le_bytes(sz_bytes)).ok()?;
        let padded_sz = sz.checked_add(sz & 1)?;
        let end = pos.checked_add(8)?.checked_add(padded_sz)?;
        if end > bytes.len() {
            return None;
        }

        let drop_chunk = matches!(&fourcc, b"EXIF" | b"XMP ");
        if !drop_chunk {
            body.extend_from_slice(bytes.get(pos..end)?);
        }
        pos = end;
    }

    let riff_len = u32::try_from(body.len()).ok()?;
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_len.to_le_bytes());
    out.extend_from_slice(&body);
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn make_png_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        let len = u32::try_from(data.len()).unwrap();
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(data);
        out.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // synthetic 4-byte CRC
        out
    }

    fn make_webp_subchunk(fourcc: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let len = u32::try_from(data.len()).unwrap();
        out.extend_from_slice(fourcc);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(0x00); // RIFF even-byte padding
        }
        out
    }

    #[test]
    fn exif_scrubber_strips_jpeg_app1_exif_xmp_and_com_segments() {
        let mut jpeg = Vec::new();
        jpeg.extend_from_slice(&[0xFF, 0xD8]); // SOI
        // APP0 JFIF (must be preserved)
        jpeg.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x07, b'J', b'F', b'I', b'F', 0x00]);
        // APP1 EXIF GPS (must be stripped)
        jpeg.extend_from_slice(&[
            0xFF, 0xE1, 0x00, 0x10, b'E', b'x', b'i', b'f', 0, 0, b'G', b'P', b'S', b'_', b'L',
            b'E', b'A', b'K',
        ]);
        // APP13 IPTC/Photoshop (must be stripped)
        jpeg.extend_from_slice(&[0xFF, 0xED, 0x00, 0x06, b'I', b'P', b'T', b'C']);
        // COM author comment (0xFE, must be stripped)
        jpeg.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x08, b'A', b'U', b'T', b'H', b'O', b'R']);
        // DQT + SOS + scan data + EOI (must be preserved)
        jpeg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x04, 0x11, 0x22]);
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x02, 0xAA, 0xBB, 0xFF, 0xD9]);

        let scrubbed = strip_image_metadata_in_ram(&jpeg);
        assert!(scrubbed.starts_with(&[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(scrubbed.windows(4).any(|w| w == b"JFIF"));
        assert!(!scrubbed.windows(4).any(|w| w == b"Exif"));
        assert!(!scrubbed.windows(8).any(|w| w == b"GPS_LEAK"));
        assert!(!scrubbed.windows(4).any(|w| w == b"IPTC"));
        assert!(!scrubbed.windows(6).any(|w| w == b"AUTHOR"));
        assert!(scrubbed.ends_with(&[0xAA, 0xBB, 0xFF, 0xD9]));
    }

    #[test]
    fn exif_scrubber_strips_png_exif_text_ztxt_itxt_time_iccp_chunks() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&make_png_chunk(
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        ));
        png.extend_from_slice(&make_png_chunk(b"eXIf", b"CAMERA_SERIAL_99182"));
        png.extend_from_slice(&make_png_chunk(b"tEXt", b"Author\0ConfidentialSource"));
        png.extend_from_slice(&make_png_chunk(b"iTXt", b"XML:com.adobe.xmp\0GPS_COORDS"));
        png.extend_from_slice(&make_png_chunk(b"tIME", &[0x07, 0xEA, 12, 11, 8, 0, 0]));
        png.extend_from_slice(&make_png_chunk(b"iCCP", b"DisplayProfileLeak"));
        png.extend_from_slice(&make_png_chunk(b"IDAT", &[0x78, 0x9C, 0x63, 0x00, 0x00]));
        png.extend_from_slice(&make_png_chunk(b"IEND", &[]));

        let scrubbed = strip_image_metadata_in_ram(&png);
        assert!(scrubbed.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(scrubbed.windows(4).any(|w| w == b"IHDR"));
        assert!(scrubbed.windows(4).any(|w| w == b"IDAT"));
        assert!(scrubbed.windows(4).any(|w| w == b"IEND"));
        for forbidden in [
            &b"eXIf"[..],
            &b"tEXt"[..],
            &b"iTXt"[..],
            &b"tIME"[..],
            &b"iCCP"[..],
            &b"CAMERA_SERIAL"[..],
            &b"ConfidentialSource"[..],
            &b"GPS_COORDS"[..],
        ] {
            assert!(
                !scrubbed.windows(forbidden.len()).any(|w| w == forbidden),
                "metadata token survived PNG scrub"
            );
        }
    }

    #[test]
    fn exif_scrubber_strips_webp_exif_and_xmp_chunks_and_updates_riff_size() {
        let mut webp_body = b"WEBP".to_vec();
        let vp8_chunk = make_webp_subchunk(b"VP8 ", &[0x10, 0x20, 0x30, 0x40]);
        let exif_odd_chunk = make_webp_subchunk(b"EXIF", b"EXIF_GPS_ODD_LEN!");
        let xmp_chunk = make_webp_subchunk(b"XMP ", b"<x:xmpmeta>DEVICE_ID</x:xmpmeta>");
        webp_body.extend_from_slice(&vp8_chunk);
        webp_body.extend_from_slice(&exif_odd_chunk);
        webp_body.extend_from_slice(&xmp_chunk);

        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&u32::try_from(webp_body.len()).unwrap().to_le_bytes());
        webp.extend_from_slice(&webp_body);

        let scrubbed = strip_image_metadata_in_ram(&webp);
        assert_eq!(&scrubbed[0..4], b"RIFF");
        assert_eq!(&scrubbed[8..12], b"WEBP");
        let declared_riff_len =
            u32::from_le_bytes([scrubbed[4], scrubbed[5], scrubbed[6], scrubbed[7]]) as usize;
        assert_eq!(declared_riff_len + 8, scrubbed.len());
        assert_eq!(declared_riff_len, 4 + vp8_chunk.len());
        assert!(!scrubbed.windows(4).any(|w| w == b"EXIF" || w == b"XMP "));
        assert!(!scrubbed.windows(9).any(|w| w == b"DEVICE_ID"));

        // Non-image arbitrary bytes pass through untouched
        let plain = b"not an image header";
        assert_eq!(strip_image_metadata_in_ram(plain), plain);
    }
}

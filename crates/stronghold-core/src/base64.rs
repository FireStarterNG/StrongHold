//! Compact RFC 4648 standard Base64 encoder/decoder (`#![forbid(unsafe_code)]`)
//! so binary payloads and keys cross JSON FFI boundaries cleanly without pulling external crates.

use crate::CoreError;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[must_use]
pub fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes standard Base64 (ignoring ASCII whitespace).
///
/// # Errors
/// Returns [`CoreError::InvalidInput`] on invalid Base64 syntax.
pub fn b64_decode(input: &str) -> Result<Vec<u8>, CoreError> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if !clean.len().is_multiple_of(4) {
        return Err(CoreError::InvalidInput("base64_length"));
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for quad in clean.as_chunks::<4>().0 {
        let v0 = decode_val(quad[0]).ok_or(CoreError::InvalidInput("base64_char"))?;
        let v1 = decode_val(quad[1]).ok_or(CoreError::InvalidInput("base64_char"))?;
        let pad2 = quad[2] == b'=';
        let pad3 = quad[3] == b'=';
        if pad2 && !pad3 {
            return Err(CoreError::InvalidInput("base64_padding"));
        }
        let v2 = if pad2 {
            0
        } else {
            decode_val(quad[2]).ok_or(CoreError::InvalidInput("base64_char"))?
        };
        let v3 = if pad3 {
            0
        } else {
            decode_val(quad[3]).ok_or(CoreError::InvalidInput("base64_char"))?
        };

        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);

        out.push(((triple >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}

const fn decode_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

//! Panic-safe, strict UTF-16 Android JNI entrypoints for `org.stronghold.vault.StrongHoldBridge`.

use core::ffi::c_void;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};
use stronghold_store::{STREAM_CHUNK_PLAIN_MAX, hex_encode_16};
use zeroize::{Zeroize as _, Zeroizing};

const MAX_BLAKE3_HANDLES: usize = 32;
static NEXT_BLAKE3_HANDLE: AtomicI64 = AtomicI64::new(1);
static BLAKE3_HANDLES: OnceLock<Mutex<BTreeMap<i64, blake3::Hasher>>> = OnceLock::new();

fn blake3_handle_table() -> &'static Mutex<BTreeMap<i64, blake3::Hasher>> {
    BLAKE3_HANDLES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Resets and drops all active JNI streaming `BLAKE3` hashers on `zeroize_global_engine()` / `Lock`.
pub(crate) fn clear_all_blake3_handles() {
    let mut guard = match blake3_handle_table().lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let g = poisoned.into_inner();
            blake3_handle_table().clear_poison();
            g
        }
    };
    for hasher in guard.values_mut() {
        hasher.reset();
    }
    guard.clear();
}

fn format_blake3_hex(digest: &blake3::Hash) -> String {
    let bytes = digest.as_bytes();
    let mut hi = [0u8; 16];
    let mut lo = [0u8; 16];
    hi.copy_from_slice(&bytes[..16]);
    lo.copy_from_slice(&bytes[16..]);
    let mut out = String::with_capacity(64);
    out.push_str(&hex_encode_16(&hi));
    out.push_str(&hex_encode_16(&lo));
    out
}

use crate::dispatch::{
    dispatch_global_json, dispatch_read_item_chunk, dispatch_stream_write_chunk,
    zeroize_global_engine,
};

// JNINativeInterface_ vtable slot indices (JNI Specification, NDK 27 & OpenJDK 21):
// - Slot 163: jstring    (*NewString)(JNIEnv*, const jchar*, jsize)
// - Slot 164: jsize      (*GetStringLength)(JNIEnv*, jstring)
// - Slot 171: jsize      (*GetArrayLength)(JNIEnv*, jarray)
// - Slot 176: jbyteArray (*NewByteArray)(JNIEnv*, jsize)
// - Slot 200: void       (*GetByteArrayRegion)(JNIEnv*, jbyteArray, jsize, jsize, jbyte*)
// - Slot 208: void       (*SetByteArrayRegion)(JNIEnv*, jbyteArray, jsize, jsize, const jbyte*)
// - Slot 220: void       (*GetStringRegion)(JNIEnv*, jstring, jsize, jsize, jchar*)
// - Slot 228: jboolean   (*ExceptionCheck)(JNIEnv*)
//
// Using UTF-16 directly avoids JNI "Modified UTF-8" (`GetStringUTFChars` / `NewStringUTF`),
// where supplementary Unicode characters (such as emoji in passphrases or note titles) are
// encoded as 6-byte CESU-8 surrogate pairs that standard UTF-8 decoders reject or collapse.
const JNI_NEW_STRING_SLOT: usize = 163;
const JNI_GET_STRING_LENGTH_SLOT: usize = 164;
const JNI_GET_ARRAY_LENGTH_SLOT: usize = 171;
const JNI_NEW_BYTE_ARRAY_SLOT: usize = 176;
const JNI_GET_BYTE_ARRAY_REGION_SLOT: usize = 200;
const JNI_SET_BYTE_ARRAY_REGION_SLOT: usize = 208;
const JNI_GET_STRING_REGION_SLOT: usize = 220;
/// `JNINativeInterface_::ExceptionCheck` (`jboolean (*ExceptionCheck)(JNIEnv*) -> u8`).
pub const JNI_EXCEPTION_CHECK_SLOT: usize = 228;

const _: () = assert!(
    JNI_EXCEPTION_CHECK_SLOT == 228 && JNI_EXCEPTION_CHECK_SLOT == JNI_GET_STRING_REGION_SLOT + 8
);

type NewStringFn = unsafe extern "system" fn(
    env: *mut *const *const c_void,
    unicode: *const u16,
    len: i32,
) -> *mut c_void;
type GetStringLengthFn =
    unsafe extern "system" fn(env: *mut *const *const c_void, string: *mut c_void) -> i32;
type GetArrayLengthFn =
    unsafe extern "system" fn(env: *mut *const *const c_void, array: *mut c_void) -> i32;
type NewByteArrayFn =
    unsafe extern "system" fn(env: *mut *const *const c_void, len: i32) -> *mut c_void;
type GetByteArrayRegionFn = unsafe extern "system" fn(
    env: *mut *const *const c_void,
    array: *mut c_void,
    start: i32,
    len: i32,
    buf: *mut u8,
);
type SetByteArrayRegionFn = unsafe extern "system" fn(
    env: *mut *const *const c_void,
    array: *mut c_void,
    start: i32,
    len: i32,
    buf: *const u8,
);
type GetStringRegionFn = unsafe extern "system" fn(
    env: *mut *const *const c_void,
    string: *mut c_void,
    start: i32,
    len: i32,
    buf: *mut u16,
);
type ExceptionCheckFn = unsafe extern "system" fn(env: *mut *const *const c_void) -> u8;

enum JniReadError {
    NullOrInvalidEnv,
    InvalidUtf16,
    PendingException,
}

#[allow(unsafe_code)]
unsafe fn exception_pending(
    table_ptr: *mut *const *const c_void,
    vtable: *const *const c_void,
) -> bool {
    if table_ptr.is_null() || vtable.is_null() {
        return true;
    }
    // SAFETY: Slot 228 is standard `ExceptionCheck` in `JNINativeInterface_`.
    let exc_ptr = unsafe { *vtable.add(JNI_EXCEPTION_CHECK_SLOT) };
    if exc_ptr.is_null() {
        return true;
    }
    // SAFETY: Function pointer signature matches `jboolean (*ExceptionCheck)(JNIEnv*)`.
    let exc_fn: ExceptionCheckFn = unsafe { core::mem::transmute(exc_ptr) };
    // SAFETY: `ExceptionCheck` is legal to call even while an ART exception is pending.
    unsafe { exc_fn(table_ptr) != 0 }
}

#[allow(unsafe_code)]
unsafe fn jni_read_string(env: *mut c_void, jstr: *mut c_void) -> Result<String, JniReadError> {
    if env.is_null() || jstr.is_null() {
        return Err(JniReadError::NullOrInvalidEnv);
    }
    let table_ptr = env.cast::<*const *const c_void>();
    // SAFETY: Validated non-null `JNIEnv*` supplied by Android ART runtime (or test mock vtable).
    let vtable = unsafe { *table_ptr };
    if vtable.is_null() {
        return Err(JniReadError::NullOrInvalidEnv);
    }
    if unsafe { exception_pending(table_ptr, vtable) } {
        return Err(JniReadError::PendingException);
    }
    // SAFETY: Slots 164 & 220 are standard `GetStringLength` and `GetStringRegion` in `JNINativeInterface_`.
    let len_ptr = unsafe { *vtable.add(JNI_GET_STRING_LENGTH_SLOT) };
    // SAFETY: Slot 220 is within `JNINativeInterface_`.
    let reg_ptr = unsafe { *vtable.add(JNI_GET_STRING_REGION_SLOT) };
    if len_ptr.is_null() || reg_ptr.is_null() {
        return Err(JniReadError::NullOrInvalidEnv);
    }
    // SAFETY: Function pointer signatures match the standard JNI specification.
    let len_fn: GetStringLengthFn = unsafe { core::mem::transmute(len_ptr) };
    // SAFETY: Function pointer signature matches the standard JNI specification.
    let reg_fn: GetStringRegionFn = unsafe { core::mem::transmute(reg_ptr) };

    // SAFETY: Queries UTF-16 code unit count from `jstr`.
    let utf16_len = unsafe { len_fn(table_ptr, jstr) };
    let Ok(unit_count) = usize::try_from(utf16_len) else {
        return Err(JniReadError::NullOrInvalidEnv);
    };
    if unit_count == 0 {
        return Ok(String::new());
    }

    let mut units = vec![0u16; unit_count];
    // SAFETY: `units` has capacity and initialized length for `utf16_len` UTF-16 code units.
    unsafe {
        reg_fn(table_ptr, jstr, 0, utf16_len, units.as_mut_ptr());
    }
    if unsafe { exception_pending(table_ptr, vtable) } {
        units.zeroize();
        return Err(JniReadError::PendingException);
    }
    let decoded = String::from_utf16(&units).map_err(|_| JniReadError::InvalidUtf16);
    units.zeroize();
    decoded
}

#[allow(unsafe_code)]
unsafe fn jni_write_string(env: *mut c_void, s: &str) -> *mut c_void {
    if env.is_null() {
        return core::ptr::null_mut();
    }
    let table_ptr = env.cast::<*const *const c_void>();
    // SAFETY: Validated non-null `JNIEnv*` from ART runtime.
    let vtable = unsafe { *table_ptr };
    if vtable.is_null() || unsafe { exception_pending(table_ptr, vtable) } {
        return core::ptr::null_mut();
    }
    // SAFETY: Slot 163 is standard `NewString` in `JNINativeInterface_`.
    let new_ptr = unsafe { *vtable.add(JNI_NEW_STRING_SLOT) };
    if new_ptr.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: Slot 163 matches `NewStringFn`.
    let new_fn: NewStringFn = unsafe { core::mem::transmute(new_ptr) };

    let mut units: Vec<u16> = s.encode_utf16().collect();
    let Ok(len_i32) = i32::try_from(units.len()) else {
        units.zeroize();
        return core::ptr::null_mut();
    };
    let empty_sentinel = [0u16; 1];
    let buf_ptr = if units.is_empty() {
        empty_sentinel.as_ptr()
    } else {
        units.as_ptr()
    };
    // SAFETY: `buf_ptr` is valid for `len_i32` UTF-16 code units for the duration of `NewString`,
    // and `exception_pending` was verified false immediately prior.
    let out = unsafe { new_fn(table_ptr, buf_ptr, len_i32) };
    units.zeroize();
    out
}

/// JNI entrypoint: `org.stronghold.vault.StrongHoldBridge.dispatchJson(requestJson: String): String`.
///
/// # Safety
/// Must be called by Android ART runtime (or a valid JNI vtable) with `JNIEnv*` and `jstring`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_org_stronghold_vault_StrongHoldBridge_dispatchJson(
    env: *mut c_void,
    _class: *mut c_void,
    request_jstr: *mut c_void,
) -> *mut c_void {
    let outcome = std::panic::catch_unwind(|| {
        // SAFETY: Forwards `env` and `request_jstr` from JNI boundary.
        match unsafe { jni_read_string(env, request_jstr) } {
            Ok(req) => Some(dispatch_global_json(req)),
            Err(JniReadError::PendingException) => None,
            Err(JniReadError::NullOrInvalidEnv) => {
                Some("{\"ok\":false,\"error\":\"null_jni_request\"}".to_owned())
            }
            Err(JniReadError::InvalidUtf16) => {
                Some("{\"ok\":false,\"error\":\"invalid_utf16_jni_request\"}".to_owned())
            }
        }
    });
    let mut reply = match outcome {
        Ok(Some(r)) => r,
        Ok(None) => return core::ptr::null_mut(),
        Err(_) => "{\"ok\":false,\"error\":\"ffi_panic_caught\"}".to_owned(),
    };
    // SAFETY: Allocates ART UTF-16 `jstring` from `reply` (checking `ExceptionCheck` first).
    let jout = unsafe { jni_write_string(env, &reply) };
    reply.zeroize();
    jout
}

/// JNI entrypoint: `org.stronghold.vault.StrongHoldBridge.zeroizeNow()`.
///
/// # Safety
/// Invoked by Android lifecycle / USB / screen-off hooks; neither pointer is dereferenced.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_org_stronghold_vault_StrongHoldBridge_zeroizeNow(
    _env: *mut c_void,
    _class: *mut c_void,
) {
    let _ = std::panic::catch_unwind(zeroize_global_engine);
}

/// JNI entrypoint: `org.stronghold.vault.StrongHoldBridge.streamWriteChunk(streamId: String, chunk: ByteArray, length: Int): String`.
///
/// Copies `[0..length]` directly from the ART `ByteArray` into a `Zeroizing<Vec<u8>>` buffer via
/// `GetByteArrayRegion` (zero Base64 expansion, constant RAM up to `2 GiB` files).
///
/// # Safety
/// Must be called by Android ART runtime (or a valid JNI vtable) with valid `JNIEnv*`, `jstring`, and `jbyteArray`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_org_stronghold_vault_StrongHoldBridge_streamWriteChunk(
    env: *mut c_void,
    _class: *mut c_void,
    stream_id_jstr: *mut c_void,
    chunk_jbytes: *mut c_void,
    length: i32,
) -> *mut c_void {
    let outcome = std::panic::catch_unwind(|| -> Option<String> {
        // SAFETY: Reads UTF-16 `streamId` across JNI vtable.
        let mut stream_id = match unsafe { jni_read_string(env, stream_id_jstr) } {
            Ok(s) => s,
            Err(JniReadError::PendingException) => return None,
            Err(JniReadError::NullOrInvalidEnv) => {
                return Some("{\"ok\":false,\"error\":\"null_jni_request\"}".to_owned());
            }
            Err(JniReadError::InvalidUtf16) => {
                return Some("{\"ok\":false,\"error\":\"invalid_utf16_jni_request\"}".to_owned());
            }
        };

        if env.is_null() || chunk_jbytes.is_null() {
            stream_id.zeroize();
            return Some("{\"ok\":false,\"error\":\"null_jni_chunk_array\"}".to_owned());
        }
        let Ok(len_usize) = usize::try_from(length) else {
            stream_id.zeroize();
            return Some("{\"ok\":false,\"error\":\"invalid_jni_chunk_length\"}".to_owned());
        };
        if len_usize > STREAM_CHUNK_PLAIN_MAX {
            stream_id.zeroize();
            return Some("{\"ok\":false,\"error\":\"chunk_exceeds_4mib_stream_max\"}".to_owned());
        }

        let table_ptr = env.cast::<*const *const c_void>();
        // SAFETY: `env` was checked non-null during `jni_read_string`.
        let vtable = unsafe { *table_ptr };
        if vtable.is_null() {
            stream_id.zeroize();
            return Some("{\"ok\":false,\"error\":\"null_jni_request\"}".to_owned());
        }
        if unsafe { exception_pending(table_ptr, vtable) } {
            stream_id.zeroize();
            return None;
        }
        // SAFETY: Slots 171 (`GetArrayLength`) and 200 (`GetByteArrayRegion`) are standard JNI slots.
        let arr_len_ptr = unsafe { *vtable.add(JNI_GET_ARRAY_LENGTH_SLOT) };
        // SAFETY: Slot 200 is within `JNINativeInterface_`.
        let get_reg_ptr = unsafe { *vtable.add(JNI_GET_BYTE_ARRAY_REGION_SLOT) };
        if arr_len_ptr.is_null() || get_reg_ptr.is_null() {
            stream_id.zeroize();
            return Some("{\"ok\":false,\"error\":\"null_jni_request\"}".to_owned());
        }
        // SAFETY: Function pointer signature matches JNI `GetArrayLength`.
        let arr_len_fn: GetArrayLengthFn = unsafe { core::mem::transmute(arr_len_ptr) };
        // SAFETY: Function pointer signature matches JNI `GetByteArrayRegion`.
        let get_reg_fn: GetByteArrayRegionFn = unsafe { core::mem::transmute(get_reg_ptr) };

        // SAFETY: Queries backing length of `chunk_jbytes`.
        let backing_len = unsafe { arr_len_fn(table_ptr, chunk_jbytes) };
        if backing_len < 0 || length > backing_len {
            stream_id.zeroize();
            return Some("{\"ok\":false,\"error\":\"jni_chunk_length_out_of_bounds\"}".to_owned());
        }

        let mut buf = Zeroizing::new(vec![0u8; len_usize]);
        if len_usize > 0 {
            // SAFETY: `buf` has initialized length `len_usize == length <= backing_len`.
            unsafe {
                get_reg_fn(table_ptr, chunk_jbytes, 0, length, buf.as_mut_ptr());
            }
            if unsafe { exception_pending(table_ptr, vtable) } {
                stream_id.zeroize();
                drop(buf);
                return None;
            }
        }
        let reply = dispatch_stream_write_chunk(stream_id, &buf);
        drop(buf);
        Some(reply)
    });
    let mut reply = match outcome {
        Ok(Some(r)) => r,
        Ok(None) => return core::ptr::null_mut(),
        Err(_) => "{\"ok\":false,\"error\":\"ffi_panic_caught\"}".to_owned(),
    };
    // SAFETY: Allocates ART UTF-16 `jstring` from `reply` (checking `ExceptionCheck` first).
    let jout = unsafe { jni_write_string(env, &reply) };
    reply.zeroize();
    jout
}

/// JNI entrypoint: `org.stronghold.vault.StrongHoldBridge.readItemChunkBytes(itemId: String, chunkIndex: Int): ByteArray?`.
///
/// Decrypts a single `.blk` chunk (`<= 4 MiB`) and copies it directly into a newly allocated ART
/// `jbyteArray` via `SetByteArrayRegion` (zero Base64 JSON string expansion). Returns `null` on error.
///
/// # Safety
/// Must be called by Android ART runtime (or a valid JNI vtable) with valid `JNIEnv*` and `jstring`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_org_stronghold_vault_StrongHoldBridge_readItemChunkBytes(
    env: *mut c_void,
    _class: *mut c_void,
    item_id_jstr: *mut c_void,
    chunk_index: i32,
) -> *mut c_void {
    let outcome = std::panic::catch_unwind(|| {
        // SAFETY: Reads UTF-16 `itemId` across JNI vtable.
        let Ok(mut item_id) = (unsafe { jni_read_string(env, item_id_jstr) }) else {
            return core::ptr::null_mut();
        };
        let Ok(idx) = usize::try_from(chunk_index) else {
            item_id.zeroize();
            return core::ptr::null_mut();
        };
        if env.is_null() {
            item_id.zeroize();
            return core::ptr::null_mut();
        }
        let table_ptr = env.cast::<*const *const c_void>();
        // SAFETY: `env` was checked non-null.
        let vtable = unsafe { *table_ptr };
        if vtable.is_null() {
            item_id.zeroize();
            return core::ptr::null_mut();
        }
        // SAFETY: Slots 176 (`NewByteArray`) and 208 (`SetByteArrayRegion`) are standard JNI slots.
        let new_arr_ptr = unsafe { *vtable.add(JNI_NEW_BYTE_ARRAY_SLOT) };
        // SAFETY: Slot 208 is within `JNINativeInterface_`.
        let set_reg_ptr = unsafe { *vtable.add(JNI_SET_BYTE_ARRAY_REGION_SLOT) };
        if new_arr_ptr.is_null() || set_reg_ptr.is_null() {
            item_id.zeroize();
            return core::ptr::null_mut();
        }
        // SAFETY: Function pointer signature matches JNI `NewByteArray`.
        let new_arr_fn: NewByteArrayFn = unsafe { core::mem::transmute(new_arr_ptr) };
        // SAFETY: Function pointer signature matches JNI `SetByteArrayRegion`.
        let set_reg_fn: SetByteArrayRegionFn = unsafe { core::mem::transmute(set_reg_ptr) };

        let Ok(plain) = dispatch_read_item_chunk(item_id, idx) else {
            return core::ptr::null_mut();
        };
        let Ok(len_i32) = i32::try_from(plain.len()) else {
            return core::ptr::null_mut();
        };
        // SAFETY: Requests a `jbyteArray` of length `len_i32` from ART.
        let jarr = unsafe { new_arr_fn(table_ptr, len_i32) };
        if jarr.is_null() || unsafe { exception_pending(table_ptr, vtable) } {
            drop(plain);
            return core::ptr::null_mut();
        }
        if len_i32 > 0 {
            // SAFETY: `jarr` has length `len_i32` matching `plain.len()`.
            unsafe {
                set_reg_fn(table_ptr, jarr, 0, len_i32, plain.as_ptr());
            }
            if unsafe { exception_pending(table_ptr, vtable) } {
                drop(plain);
                return core::ptr::null_mut();
            }
        }
        drop(plain);
        jarr
    });
    outcome.unwrap_or(core::ptr::null_mut())
}

/// JNI entrypoint: `org.stronghold.vault.StrongHoldBridge.blake3New(): Long`.
///
/// Allocates a bounded (`<= 32` concurrent) integer-indexed streaming `BLAKE3-256` hasher handle
/// (`> 0` on success, `0L` if full or faulted) with `0` raw pointers exposed across JNI.
///
/// # Safety
/// Invoked by Android ART runtime (or test mock JNI harness); pointers are not dereferenced.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_org_stronghold_vault_StrongHoldBridge_blake3New(
    _env: *mut c_void,
    _class: *mut c_void,
) -> i64 {
    let res = std::panic::catch_unwind(|| {
        let mut guard = match blake3_handle_table().lock() {
            Ok(g) => g,
            Err(poisoned) => {
                let g = poisoned.into_inner();
                blake3_handle_table().clear_poison();
                g
            }
        };
        if guard.len() >= MAX_BLAKE3_HANDLES {
            return 0;
        }
        let mut handle = NEXT_BLAKE3_HANDLE.fetch_add(1, Ordering::Relaxed);
        while handle <= 0 || guard.contains_key(&handle) {
            handle = NEXT_BLAKE3_HANDLE.fetch_add(1, Ordering::Relaxed);
        }
        guard.insert(handle, blake3::Hasher::new());
        handle
    });
    res.unwrap_or(0)
}

/// JNI entrypoint: `org.stronghold.vault.StrongHoldBridge.blake3Update(handle: Long, chunk: ByteArray, length: Int): Boolean`.
///
/// Copies `[0..length]` (`<= 4 MiB`) into a `Zeroizing<Vec<u8>>` buffer via `GetByteArrayRegion`,
/// feeds the indexed `BLAKE3` hasher, and returns `1` (`true`) on success or `0` (`false`) on error.
///
/// # Safety
/// Must be called by Android ART runtime (or test mock JNI harness) with valid `JNIEnv*` and `jbyteArray`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_org_stronghold_vault_StrongHoldBridge_blake3Update(
    env: *mut c_void,
    _class: *mut c_void,
    handle: i64,
    chunk_jbytes: *mut c_void,
    length: i32,
) -> u8 {
    let outcome = std::panic::catch_unwind(|| -> u8 {
        if handle <= 0 || env.is_null() || chunk_jbytes.is_null() {
            return 0;
        }
        let Ok(len_usize) = usize::try_from(length) else {
            return 0;
        };
        if len_usize > STREAM_CHUNK_PLAIN_MAX {
            return 0;
        }
        let table_ptr = env.cast::<*const *const c_void>();
        // SAFETY: `env` checked non-null.
        let vtable = unsafe { *table_ptr };
        if vtable.is_null() || unsafe { exception_pending(table_ptr, vtable) } {
            return 0;
        }
        // SAFETY: Slots 171 (`GetArrayLength`) and 200 (`GetByteArrayRegion`) are standard JNI slots.
        let arr_len_ptr = unsafe { *vtable.add(JNI_GET_ARRAY_LENGTH_SLOT) };
        // SAFETY: Slot 200 is within `JNINativeInterface_`.
        let get_reg_ptr = unsafe { *vtable.add(JNI_GET_BYTE_ARRAY_REGION_SLOT) };
        if arr_len_ptr.is_null() || get_reg_ptr.is_null() {
            return 0;
        }
        // SAFETY: Function pointer signature matches JNI `GetArrayLength`.
        let arr_len_fn: GetArrayLengthFn = unsafe { core::mem::transmute(arr_len_ptr) };
        // SAFETY: Function pointer signature matches JNI `GetByteArrayRegion`.
        let get_reg_fn: GetByteArrayRegionFn = unsafe { core::mem::transmute(get_reg_ptr) };

        // SAFETY: Queries backing length of `chunk_jbytes`.
        let backing_len = unsafe { arr_len_fn(table_ptr, chunk_jbytes) };
        if backing_len < 0 || length > backing_len {
            return 0;
        }

        let mut buf = Zeroizing::new(vec![0u8; len_usize]);
        if len_usize > 0 {
            // SAFETY: `buf` has initialized length `len_usize == length <= backing_len`.
            unsafe {
                get_reg_fn(table_ptr, chunk_jbytes, 0, length, buf.as_mut_ptr());
            }
            if unsafe { exception_pending(table_ptr, vtable) } {
                return 0;
            }
        }

        let mut guard = match blake3_handle_table().lock() {
            Ok(g) => g,
            Err(poisoned) => {
                let g = poisoned.into_inner();
                blake3_handle_table().clear_poison();
                g
            }
        };
        let Some(hasher) = guard.get_mut(&handle) else {
            return 0;
        };
        hasher.update(&buf);
        1
    });
    outcome.unwrap_or(0)
}

/// JNI entrypoint: `org.stronghold.vault.StrongHoldBridge.blake3Finalize(handle: Long): String?`.
///
/// Finalizes, resets, and removes `handle` from the bounded table, returning the 64-character
/// lowercase hex `BLAKE3-256` digest as an ART `jstring` (or `null` if `handle` is unknown/wiped).
///
/// # Safety
/// Must be called by Android ART runtime (or test mock JNI harness) with valid `JNIEnv*`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_org_stronghold_vault_StrongHoldBridge_blake3Finalize(
    env: *mut c_void,
    _class: *mut c_void,
    handle: i64,
) -> *mut c_void {
    let outcome = std::panic::catch_unwind(|| -> Option<String> {
        if handle <= 0 || env.is_null() {
            return None;
        }
        let table_ptr = env.cast::<*const *const c_void>();
        // SAFETY: `env` checked non-null.
        let vtable = unsafe { *table_ptr };
        if vtable.is_null() || unsafe { exception_pending(table_ptr, vtable) } {
            return None;
        }
        let mut hasher = {
            let mut guard = match blake3_handle_table().lock() {
                Ok(g) => g,
                Err(poisoned) => {
                    let g = poisoned.into_inner();
                    blake3_handle_table().clear_poison();
                    g
                }
            };
            guard.remove(&handle)?
        };
        let digest = hasher.finalize();
        hasher.reset();
        Some(format_blake3_hex(&digest))
    });
    let Ok(Some(mut hex)) = outcome else {
        return core::ptr::null_mut();
    };
    // SAFETY: Allocates ART UTF-16 `jstring` from `hex` (checking `ExceptionCheck` first).
    let jout = unsafe { jni_write_string(env, &hex) };
    hex.zeroize();
    jout
}

/// JNI entrypoint: `org.stronghold.vault.StrongHoldBridge.blake3Free(handle: Long)`.
///
/// Resets and releases `handle` if still active (idempotent if already finalized or wiped).
///
/// # Safety
/// Invoked by Android ART runtime (or test mock JNI harness); pointers are not dereferenced.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_org_stronghold_vault_StrongHoldBridge_blake3Free(
    _env: *mut c_void,
    _class: *mut c_void,
    handle: i64,
) {
    if handle <= 0 {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let mut guard = match blake3_handle_table().lock() {
            Ok(g) => g,
            Err(poisoned) => {
                let g = poisoned.into_inner();
                blake3_handle_table().clear_poison();
                g
            }
        };
        if let Some(mut hasher) = guard.remove(&handle) {
            hasher.reset();
        }
    });
}

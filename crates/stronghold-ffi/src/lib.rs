//! `stronghold-ffi`: Panic-isolated C-ABI (iOS Swift) and UTF-16 JNI (Android Kotlin) leaf crate.
//! Vault master keys (`VMK`) and per-item `DEK`s never cross FFI; hardware-unwrapped 32-byte
//! enclave secrets cross transiently as base64 fields during provisioning/unlock and are zeroized
//! immediately after key derivation.

pub mod dispatch;
pub mod jni_bridge;
pub mod key_arena;

use core::ffi::{CStr, c_char};
use std::ffi::CString;
use stronghold_store::STREAM_CHUNK_PLAIN_MAX;
use zeroize::Zeroize as _;

pub use dispatch::{
    current_wipe_epoch, dispatch_global_json, dispatch_on_engine, dispatch_read_item_chunk,
    dispatch_stream_write_chunk, zeroize_global_engine,
};

fn into_zeroized_raw_cstring(mut reply: String) -> *mut c_char {
    let mut cleaned = Vec::with_capacity(reply.len() + 1);
    for &b in reply.as_bytes() {
        if b != 0 {
            cleaned.push(b);
        }
    }
    reply.zeroize();
    match CString::new(cleaned) {
        Ok(cstr) => CString::into_raw(cstr),
        Err(err) => {
            let mut bytes = err.into_vec();
            bytes.zeroize();
            core::ptr::null_mut()
        }
    }
}

/// C-ABI entrypoint for iOS Swift (`stronghold_dispatch_json`).
/// Returns a newly allocated NUL-terminated UTF-8 JSON string that the caller MUST free
/// via [`stronghold_free_string`].
///
/// # Safety
/// `request_utf8` must be either null or a valid NUL-terminated UTF-8 C string pointer.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stronghold_dispatch_json(request_utf8: *const c_char) -> *mut c_char {
    let res = std::panic::catch_unwind(|| {
        if request_utf8.is_null() {
            return "{\"ok\":false,\"error\":\"null_c_request\"}".to_owned();
        }
        // SAFETY: Caller provides a valid NUL-terminated C string for the duration of the call.
        // Strict UTF-8 check on C-ABI input (rejecting malformed UTF-8 losslessly rather than mangling passphrases).
        let Ok(req_str) = (unsafe { CStr::from_ptr(request_utf8) }).to_str() else {
            return "{\"ok\":false,\"error\":\"invalid_utf8_c_request\"}".to_owned();
        };
        dispatch_global_json(req_str.to_owned())
    });
    let reply = res.unwrap_or_else(|_| "{\"ok\":false,\"error\":\"ffi_panic_caught\"}".to_owned());
    into_zeroized_raw_cstring(reply)
}

/// C-ABI synchronous `< 10 ms` RAM wipe (`stronghold_zeroize_now`) for iOS lock / background hooks.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn stronghold_zeroize_now() {
    let _ = std::panic::catch_unwind(zeroize_global_engine);
}

/// Zeroizes and frees a C string returned by [`stronghold_dispatch_json`] or [`stronghold_stream_write_chunk`].
///
/// # Safety
/// `ptr` must be either null or a pointer returned once by [`stronghold_dispatch_json`] or [`stronghold_stream_write_chunk`].
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stronghold_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: Reclaims ownership of `CString::into_raw` allocation and zeroizes contents before drop.
        let cstr = unsafe { CString::from_raw(ptr) };
        let mut bytes = cstr.into_bytes();
        bytes.zeroize();
    });
}

/// C-ABI binary streaming chunk write (`stronghold_stream_write_chunk`) for iOS Swift (`0` Base64).
/// Returns a newly allocated NUL-terminated UTF-8 JSON string that the caller MUST free
/// via [`stronghold_free_string`].
///
/// # Safety
/// `stream_id_utf8` must be null or a valid NUL-terminated UTF-8 C string; if `data_len > 0`,
/// `data` must point to `data_len` readable bytes for the duration of the call.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stronghold_stream_write_chunk(
    stream_id_utf8: *const c_char,
    data: *const u8,
    data_len: usize,
) -> *mut c_char {
    let res = std::panic::catch_unwind(|| {
        if stream_id_utf8.is_null() {
            return "{\"ok\":false,\"error\":\"null_c_stream_id\"}".to_owned();
        }
        if data_len > 0 && data.is_null() {
            return "{\"ok\":false,\"error\":\"null_c_chunk_data\"}".to_owned();
        }
        if data_len > STREAM_CHUNK_PLAIN_MAX {
            return "{\"ok\":false,\"error\":\"chunk_exceeds_4mib_stream_max\"}".to_owned();
        }
        // SAFETY: `stream_id_utf8` validated non-null NUL-terminated string.
        let Ok(sid_str) = (unsafe { CStr::from_ptr(stream_id_utf8) }).to_str() else {
            return "{\"ok\":false,\"error\":\"invalid_utf8_c_request\"}".to_owned();
        };
        let slice = if data_len == 0 {
            &[][..]
        } else {
            // SAFETY: `data` validated non-null for `data_len > 0`.
            unsafe { core::slice::from_raw_parts(data, data_len) }
        };
        dispatch_stream_write_chunk(sid_str.to_owned(), slice)
    });
    let reply = res.unwrap_or_else(|_| "{\"ok\":false,\"error\":\"ffi_panic_caught\"}".to_owned());
    into_zeroized_raw_cstring(reply)
}

/// C-ABI binary chunk read (`stronghold_read_item_chunk`) for iOS Swift (`0` Base64).
///
/// Writes a newly allocated buffer into `*out_buf` and its byte length into `*out_len`,
/// returning `0` on success (with `*out_buf = NULL, *out_len = 0` for a `0`-byte chunk)
/// or `-1` on error. Non-null `*out_buf` MUST be zeroized and freed via [`stronghold_free_buffer`].
///
/// # Safety
/// `item_id_utf8` must be null or a valid NUL-terminated UTF-8 C string; `out_buf` and `out_len`
/// must be valid writable pointers when non-null.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stronghold_read_item_chunk(
    item_id_utf8: *const c_char,
    chunk_index: u32,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let res = std::panic::catch_unwind(|| {
        if out_buf.is_null() || out_len.is_null() {
            return -1;
        }
        // SAFETY: `out_buf` and `out_len` validated non-null.
        unsafe {
            *out_buf = core::ptr::null_mut();
            *out_len = 0;
        }
        if item_id_utf8.is_null() {
            return -1;
        }
        // SAFETY: `item_id_utf8` validated non-null NUL-terminated C string.
        let Ok(id_str) = (unsafe { CStr::from_ptr(item_id_utf8) }).to_str() else {
            return -1;
        };
        let Ok(idx) = usize::try_from(chunk_index) else {
            return -1;
        };
        match dispatch_read_item_chunk(id_str.to_owned(), idx) {
            Ok(plain) => {
                if plain.is_empty() {
                    return 0;
                }
                let boxed: Box<[u8]> = plain.to_vec().into_boxed_slice();
                drop(plain);
                let len = boxed.len();
                let raw_slice = Box::into_raw(boxed);
                // SAFETY: `out_buf` and `out_len` are valid non-null output pointers.
                unsafe {
                    *out_len = len;
                    *out_buf = raw_slice.cast::<u8>();
                }
                0
            }
            Err(_) => -1,
        }
    });
    res.unwrap_or(-1)
}

/// Zeroizes and frees a binary chunk buffer returned by [`stronghold_read_item_chunk`].
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `(ptr, len)` must match an allocation returned once by
/// [`stronghold_read_item_chunk`].
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stronghold_free_buffer(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: Reclaims exact-capacity `Box<[u8]>` from `Box::into_raw` and zeroizes before drop.
        let mut boxed: Box<[u8]> =
            unsafe { Box::from_raw(core::ptr::slice_from_raw_parts_mut(ptr, len)) };
        boxed.zeroize();
    });
}

#[cfg(test)]
#[allow(clippy::unwrap_used, unsafe_code)]
mod tests {
    use super::*;
    use crate::dispatch::{
        arm_injected_panic_under_lock, dispatch_on_engine_with_policy, set_mid_unlock_kdf_hook,
    };
    use crate::jni_bridge::{
        JNI_EXCEPTION_CHECK_SLOT, Java_org_stronghold_vault_StrongHoldBridge_blake3Finalize,
        Java_org_stronghold_vault_StrongHoldBridge_blake3Free,
        Java_org_stronghold_vault_StrongHoldBridge_blake3New,
        Java_org_stronghold_vault_StrongHoldBridge_blake3Update,
        Java_org_stronghold_vault_StrongHoldBridge_dispatchJson,
        Java_org_stronghold_vault_StrongHoldBridge_readItemChunkBytes,
        Java_org_stronghold_vault_StrongHoldBridge_streamWriteChunk,
        Java_org_stronghold_vault_StrongHoldBridge_zeroizeNow,
    };
    use core::ffi::c_void;
    use std::ffi::CString;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Mutex, PoisonError};
    use stronghold_core::{ArenaProtectedKey32, StrongHoldEngine, b64_decode, b64_encode};

    /// Serializes unit tests touching the process-global `ENGINE` singleton.
    static GLOBAL_FFI_TEST_LOCK: Mutex<()> = Mutex::new(());
    static MOCK_JNI_PENDING_EXCEPTION: AtomicBool = AtomicBool::new(false);
    static MOCK_JNI_NEW_STRING_CALLED_UNDER_EXC: AtomicBool = AtomicBool::new(false);

    // Mock UTF-16 `JNINativeInterface_` vtable implementing slots 163 (`NewString`),
    // 164 (`GetStringLength`), 220 (`GetStringRegion`), and 228 (`ExceptionCheck`).
    unsafe extern "system" fn mock_jni_new_string(
        _env: *mut *const *const c_void,
        unicode: *const u16,
        len: i32,
    ) -> *mut c_void {
        if MOCK_JNI_PENDING_EXCEPTION.load(Ordering::SeqCst) {
            MOCK_JNI_NEW_STRING_CALLED_UNDER_EXC.store(true, Ordering::SeqCst);
            return core::ptr::null_mut();
        }
        let count = usize::try_from(len).unwrap_or(0);
        let slice = if count == 0 {
            &[][..]
        } else {
            unsafe { core::slice::from_raw_parts(unicode, count) }
        };
        Box::into_raw(Box::new(slice.to_vec())).cast::<c_void>()
    }

    unsafe extern "system" fn mock_jni_exception_check(_env: *mut *const *const c_void) -> u8 {
        u8::from(MOCK_JNI_PENDING_EXCEPTION.load(Ordering::SeqCst))
    }

    unsafe extern "system" fn mock_jni_get_string_length(
        _env: *mut *const *const c_void,
        jstr: *mut c_void,
    ) -> i32 {
        let units = unsafe { &*jstr.cast::<Vec<u16>>() };
        i32::try_from(units.len()).unwrap_or(0)
    }

    unsafe extern "system" fn mock_jni_get_string_region(
        _env: *mut *const *const c_void,
        jstr: *mut c_void,
        start: i32,
        len: i32,
        buf: *mut u16,
    ) {
        let units = unsafe { &*jstr.cast::<Vec<u16>>() };
        let s = usize::try_from(start).unwrap_or(0);
        let n = usize::try_from(len).unwrap_or(0);
        let dst = unsafe { core::slice::from_raw_parts_mut(buf, n) };
        dst.copy_from_slice(&units[s..s + n]);
    }

    unsafe extern "system" fn mock_jni_get_array_length(
        _env: *mut *const *const c_void,
        jarr: *mut c_void,
    ) -> i32 {
        let bytes = unsafe { &*jarr.cast::<Vec<u8>>() };
        i32::try_from(bytes.len()).unwrap_or(0)
    }

    unsafe extern "system" fn mock_jni_new_byte_array(
        _env: *mut *const *const c_void,
        len: i32,
    ) -> *mut c_void {
        let count = usize::try_from(len).unwrap_or(0);
        Box::into_raw(Box::new(vec![0u8; count])).cast::<c_void>()
    }

    unsafe extern "system" fn mock_jni_get_byte_array_region(
        _env: *mut *const *const c_void,
        jarr: *mut c_void,
        start: i32,
        len: i32,
        buf: *mut u8,
    ) {
        let bytes = unsafe { &*jarr.cast::<Vec<u8>>() };
        let s = usize::try_from(start).unwrap_or(0);
        let n = usize::try_from(len).unwrap_or(0);
        let dst = unsafe { core::slice::from_raw_parts_mut(buf, n) };
        dst.copy_from_slice(&bytes[s..s + n]);
    }

    unsafe extern "system" fn mock_jni_set_byte_array_region(
        _env: *mut *const *const c_void,
        jarr: *mut c_void,
        start: i32,
        len: i32,
        buf: *const u8,
    ) {
        let bytes = unsafe { &mut *jarr.cast::<Vec<u8>>() };
        let s = usize::try_from(start).unwrap_or(0);
        let n = usize::try_from(len).unwrap_or(0);
        let src = unsafe { core::slice::from_raw_parts(buf, n) };
        bytes[s..s + n].copy_from_slice(src);
    }

    struct MockJniHarness {
        _vtable: Box<[*const c_void; 230]>,
        vtable_ptr: *const *const c_void,
    }

    impl MockJniHarness {
        fn new() -> Self {
            let mut table = Box::new([core::ptr::null::<c_void>(); 230]);
            table[163] = mock_jni_new_string as *const c_void;
            table[164] = mock_jni_get_string_length as *const c_void;
            table[171] = mock_jni_get_array_length as *const c_void;
            table[176] = mock_jni_new_byte_array as *const c_void;
            table[200] = mock_jni_get_byte_array_region as *const c_void;
            table[208] = mock_jni_set_byte_array_region as *const c_void;
            table[220] = mock_jni_get_string_region as *const c_void;
            table[JNI_EXCEPTION_CHECK_SLOT] = mock_jni_exception_check as *const c_void;
            let vtable_ptr = table.as_ptr();
            Self {
                _vtable: table,
                vtable_ptr,
            }
        }

        fn env_ptr(&mut self) -> *mut c_void {
            (&raw mut self.vtable_ptr).cast::<c_void>()
        }

        fn dispatch_utf16_units(&mut self, units: Vec<u16>) -> String {
            let env = self.env_ptr();
            let req_jstr = Box::into_raw(Box::new(units)).cast::<c_void>();
            let out_jstr = unsafe {
                Java_org_stronghold_vault_StrongHoldBridge_dispatchJson(
                    env,
                    core::ptr::null_mut(),
                    req_jstr,
                )
            };
            let _ = unsafe { Box::from_raw(req_jstr.cast::<Vec<u16>>()) };
            assert!(!out_jstr.is_null());
            let out_units = unsafe { Box::from_raw(out_jstr.cast::<Vec<u16>>()) };
            String::from_utf16(&out_units).unwrap()
        }

        fn dispatch_json_val(&mut self, val: &serde_json::Value) -> serde_json::Value {
            let raw = self.dispatch_utf16_units(val.to_string().encode_utf16().collect());
            serde_json::from_str(&raw).unwrap()
        }

        fn stream_write_chunk(
            &mut self,
            stream_id: &str,
            backing_buf: Vec<u8>,
            used_len: i32,
        ) -> serde_json::Value {
            let env = self.env_ptr();
            let sid_units: Vec<u16> = stream_id.encode_utf16().collect();
            let sid_jstr = Box::into_raw(Box::new(sid_units)).cast::<c_void>();
            let arr_jbytes = Box::into_raw(Box::new(backing_buf)).cast::<c_void>();
            let out_jstr = unsafe {
                Java_org_stronghold_vault_StrongHoldBridge_streamWriteChunk(
                    env,
                    core::ptr::null_mut(),
                    sid_jstr,
                    arr_jbytes,
                    used_len,
                )
            };
            let _ = unsafe { Box::from_raw(sid_jstr.cast::<Vec<u16>>()) };
            let _ = unsafe { Box::from_raw(arr_jbytes.cast::<Vec<u8>>()) };
            assert!(!out_jstr.is_null());
            let out_units = unsafe { Box::from_raw(out_jstr.cast::<Vec<u16>>()) };
            serde_json::from_str(&String::from_utf16(&out_units).unwrap()).unwrap()
        }

        fn read_item_chunk_bytes(&mut self, item_id: &str, chunk_index: i32) -> Option<Vec<u8>> {
            let env = self.env_ptr();
            let id_units: Vec<u16> = item_id.encode_utf16().collect();
            let id_jstr = Box::into_raw(Box::new(id_units)).cast::<c_void>();
            let out_jarr = unsafe {
                Java_org_stronghold_vault_StrongHoldBridge_readItemChunkBytes(
                    env,
                    core::ptr::null_mut(),
                    id_jstr,
                    chunk_index,
                )
            };
            let _ = unsafe { Box::from_raw(id_jstr.cast::<Vec<u16>>()) };
            if out_jarr.is_null() {
                None
            } else {
                Some(*unsafe { Box::from_raw(out_jarr.cast::<Vec<u8>>()) })
            }
        }
    }

    fn call_c_abi(json: String) -> serde_json::Value {
        let c_in = CString::new(json).unwrap();
        let raw_out = unsafe { stronghold_dispatch_json(c_in.as_ptr()) };
        assert!(!raw_out.is_null());
        let out_str = unsafe { CStr::from_ptr(raw_out) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { stronghold_free_string(raw_out) };
        serde_json::from_str(&out_str).unwrap()
    }

    #[test]
    fn c_abi_json_provision_crud_biometric_duress_and_zeroize_roundtrip() {
        let _serial = GLOBAL_FFI_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let tmp =
            std::env::temp_dir().join(format!("stronghold_ffi_test_cabi_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let init = call_c_abi(
            serde_json::json!({
                "cmd": "init_storage",
                "storage_root": tmp.to_string_lossy()
            })
            .to_string(),
        );
        assert_eq!(init["ok"], true);
        assert_eq!(init["status"]["initialized"], false);

        let k0 = b64_encode(&[0x11; 32]);
        let k1 = b64_encode(&[0x22; 32]);
        let bio = b64_encode(&[0x33; 32]);

        let prov = call_c_abi(
            serde_json::json!({
                "cmd": "provision",
                "primary_passphrase": "alpha-whistleblower-secret",
                "duress_passphrase": "000000",
                "arm_biometric_duress": true,
                "seed_sample_decoy": true,
                "hw_k0_b64": k0,
                "hw_k1_b64": k1,
                "bio_hw_b64": bio,
                "fast_test_kdf": true
            })
            .to_string(),
        );
        assert_eq!(prov["ok"], true);
        assert_eq!(prov["status"]["unlocked"], true);

        let put = call_c_abi(
            serde_json::json!({
                "cmd": "put_item",
                "kind": "note",
                "title": "Court Evidence #1",
                "subtitle": "Confidential",
                "tags": ["field", "case"],
                "payload_b64": b64_encode(b"Secret investigative ledger")
            })
            .to_string(),
        );
        assert_eq!(put["ok"], true);

        stronghold_zeroize_now();
        let locked_st = call_c_abi(r#"{"cmd":"status"}"#.to_owned());
        assert_eq!(locked_st["status"]["unlocked"], false);

        // Trigger Any-Biometric Honey-Trap Duress over C-ABI (2-phase silicon-first with hw_k0/hw_k1 + op_id)!
        let duress = call_c_abi(
            serde_json::json!({
                "cmd": "trigger_biometric_duress",
                "bio_hw_b64": bio,
                "hw_k0_b64": k0,
                "hw_k1_b64": k1
            })
            .to_string(),
        );
        assert_eq!(duress["ok"], true);
        assert_eq!(duress["duress_pending"], true);
        assert_eq!(duress["status"]["unlocked"], false);
        assert_eq!(
            duress["hardware_directive"]["action"],
            "rotate_alias_to_chaff"
        );
        let op_id = duress["hardware_directive"]["op_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let missing_op = call_c_abi(r#"{"cmd":"confirm_duress_shred"}"#.to_owned());
        assert_eq!(missing_op["ok"], false);
        assert_eq!(missing_op["error"], "duress_op_id_required");

        let confirmed = call_c_abi(
            serde_json::json!({
                "cmd": "confirm_duress_shred",
                "op_id": op_id
            })
            .to_string(),
        );
        assert_eq!(confirmed["ok"], true);
        assert_eq!(confirmed["duress_pending"], false);
        assert_eq!(confirmed["status"]["unlocked"], true);
        assert_eq!(confirmed["status"]["item_count"], 3); // Decoy items!

        stronghold_zeroize_now();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn jni_utf16_vtable_emoji_passphrase_and_unicode_payload_roundtrip() {
        let _serial = GLOBAL_FFI_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let tmp =
            std::env::temp_dir().join(format!("stronghold_ffi_jni_emoji_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let mut jni = MockJniHarness::new();
        let k0 = b64_encode(&[0x51; 32]);
        let k1 = b64_encode(&[0x62; 32]);

        let init = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "init_storage",
            "storage_root": tmp.to_string_lossy()
        }));
        assert_eq!(init["ok"], true);

        // Provision through real UTF-16 JNI vtable with non-BMP emoji passphrase!
        let prov = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "provision",
            "primary_passphrase": "pässwörd🔑🔥",
            "arm_biometric_duress": false,
            "seed_sample_decoy": false,
            "hw_k0_b64": k0,
            "hw_k1_b64": k1,
            "fast_test_kdf": true
        }));
        assert_eq!(prov["ok"], true);
        assert_eq!(prov["status"]["unlocked"], true);

        // Save an item with emoji in title, subtitle, tags, and payload
        let put = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "put_item",
            "kind": "note",
            "title": "Journal 🗝️🚀 — Café",
            "subtitle": "UTF-16 Lossless 🛡️",
            "tags": ["🔑", "field"],
            "payload_b64": b64_encode("Confidential emoji note 🔥🗝️".as_bytes())
        }));
        assert_eq!(put["ok"], true);
        let item_id = put["item"]["id"].as_str().unwrap().to_owned();

        let env = jni.env_ptr();
        unsafe {
            Java_org_stronghold_vault_StrongHoldBridge_zeroizeNow(env, core::ptr::null_mut())
        };

        // A distinct emoji passphrase of identical UTF-16 length MUST FAIL (proving zero U+FFFD collapse!)
        let wrong_emoji = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "unlock_passphrase",
            "passphrase": "pässwörd😀😀",
            "hw_k0_b64": k0,
            "hw_k1_b64": k1
        }));
        assert_eq!(wrong_emoji["ok"], false);

        // Exact emoji passphrase unlocks and matches iOS UTF-8 key derivation!
        let right_emoji = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "unlock_passphrase",
            "passphrase": "pässwörd🔑🔥",
            "hw_k0_b64": k0,
            "hw_k1_b64": k1
        }));
        assert_eq!(right_emoji["ok"], true);
        assert_eq!(right_emoji["status"]["unlocked"], true);

        let fetched = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "get_item",
            "id": item_id
        }));
        assert_eq!(fetched["ok"], true);
        assert_eq!(fetched["item"]["title"], "Journal 🗝️🚀 — Café");
        assert_eq!(fetched["item"]["subtitle"], "UTF-16 Lossless 🛡️");
        let body = b64_decode(fetched["payload_b64"].as_str().unwrap()).unwrap();
        assert_eq!(body, "Confidential emoji note 🔥🗝️".as_bytes());

        stronghold_zeroize_now();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn jni_utf16_vtable_rejects_lone_surrogate_and_null_inputs() {
        let _serial = GLOBAL_FFI_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut jni = MockJniHarness::new();

        // Unpaired high surrogate 0xD83D inside `{"\uD83D"}` -> rejected strictly without lossy replacement
        let lone_surrogate = vec![0x007B, 0x0022, 0xD83D, 0x0022, 0x007D];
        let resp_raw = jni.dispatch_utf16_units(lone_surrogate);
        let resp: serde_json::Value = serde_json::from_str(&resp_raw).unwrap();
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["error"], "invalid_utf16_jni_request");

        // Null jstring pointer -> rejected cleanly with `null_jni_request`
        let env = jni.env_ptr();
        let out_null = unsafe {
            Java_org_stronghold_vault_StrongHoldBridge_dispatchJson(
                env,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        assert!(!out_null.is_null());
        let out_units = unsafe { Box::from_raw(out_null.cast::<Vec<u16>>()) };
        let null_resp: serde_json::Value =
            serde_json::from_str(&String::from_utf16(&out_units).unwrap()).unwrap();
        assert_eq!(null_resp["ok"], false);
        assert_eq!(null_resp["error"], "null_jni_request");
    }

    #[test]
    fn panic_isolation_and_poisoned_mutex_recovery_in_debug_and_release() {
        let _serial = GLOBAL_FFI_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_ffi_panic_isolation_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let mut jni = MockJniHarness::new();
        let init = call_c_abi(
            serde_json::json!({
                "cmd": "init_storage",
                "storage_root": tmp.to_string_lossy()
            })
            .to_string(),
        );
        assert_eq!(init["ok"], true);

        // 1. Arm panic while holding `global_engine().lock()` -> tests `catch_unwind` across C-ABI
        //    in BOTH debug (`cargo test`) and `--release` (`cargo test --release`, `panic = "unwind"`),
        //    AND poisons the global engine mutex!
        arm_injected_panic_under_lock();
        let caught_c = call_c_abi(r#"{"cmd":"status"}"#.to_owned());
        assert_eq!(caught_c["ok"], false);
        assert_eq!(caught_c["error"], "ffi_panic_caught");

        // 2. Subsequent dispatch detects poisoned mutex, zeroizes engine, calls `clear_poison()`,
        //    and returns `engine_reset_after_panic`.
        let reset_resp = call_c_abi(r#"{"cmd":"status"}"#.to_owned());
        assert_eq!(reset_resp["ok"], false);
        assert_eq!(reset_resp["error"], "engine_reset_after_panic");

        // 3. Engine is now unpoisoned and operational again!
        let healthy = call_c_abi(r#"{"cmd":"status"}"#.to_owned());
        assert_eq!(healthy["ok"], true);

        // 4. Repeat across the JNI boundary AND verify `zeroize_global_engine()` directly recovers
        //    and wipes a poisoned mutex without skipping the wipe!
        arm_injected_panic_under_lock();
        let caught_jni = jni.dispatch_json_val(&serde_json::json!({ "cmd": "status" }));
        assert_eq!(caught_jni["ok"], false);
        assert_eq!(caught_jni["error"], "ffi_panic_caught");

        let epoch_before = current_wipe_epoch();
        zeroize_global_engine();
        assert_eq!(current_wipe_epoch(), epoch_before + 1);

        let healthy_after_wipe = jni.dispatch_json_val(&serde_json::json!({ "cmd": "status" }));
        assert_eq!(healthy_after_wipe["ok"], true);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn jni_pending_exception_and_stale_worker_epoch_do_not_clobber_newer_session() {
        let _serial = GLOBAL_FFI_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_ffi_exc_and_stale_epoch_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        // 1. Simulate pending ART exception (slot 228 returns true):
        //    JNI entrypoints must return NULL immediately and NEVER call `NewString`!
        let mut jni = MockJniHarness::new();
        MOCK_JNI_NEW_STRING_CALLED_UNDER_EXC.store(false, Ordering::SeqCst);
        MOCK_JNI_PENDING_EXCEPTION.store(true, Ordering::SeqCst);

        let env = jni.env_ptr();
        let req_units: Vec<u16> = r#"{"cmd":"status"}"#.encode_utf16().collect();
        let req_jstr = Box::into_raw(Box::new(req_units)).cast::<c_void>();
        let arr_jbytes = Box::into_raw(Box::new(vec![1u8, 2, 3, 4])).cast::<c_void>();

        let out_dispatch = unsafe {
            Java_org_stronghold_vault_StrongHoldBridge_dispatchJson(
                env,
                core::ptr::null_mut(),
                req_jstr,
            )
        };
        let out_stream = unsafe {
            Java_org_stronghold_vault_StrongHoldBridge_streamWriteChunk(
                env,
                core::ptr::null_mut(),
                req_jstr,
                arr_jbytes,
                4,
            )
        };
        let out_chunk = unsafe {
            Java_org_stronghold_vault_StrongHoldBridge_readItemChunkBytes(
                env,
                core::ptr::null_mut(),
                req_jstr,
                0,
            )
        };
        MOCK_JNI_PENDING_EXCEPTION.store(false, Ordering::SeqCst);
        let _ = unsafe { Box::from_raw(req_jstr.cast::<Vec<u16>>()) };
        let _ = unsafe { Box::from_raw(arr_jbytes.cast::<Vec<u8>>()) };

        assert!(out_dispatch.is_null());
        assert!(out_stream.is_null());
        assert!(out_chunk.is_null());
        assert!(
            !MOCK_JNI_NEW_STRING_CALLED_UNDER_EXC.load(Ordering::SeqCst),
            "NewString must never be invoked while an ART exception is pending"
        );

        // 2. Stale-worker wipe hazard regression (`GPT H3`):
        //    Suppose Worker A enters `UnlockPassphrase` at `epoch_0`, then mid-KDF:
        //      (a) `zeroize_global_engine()` increments `WIPE_EPOCH` to `epoch_1`, AND
        //      (b) a newer `UnlockPassphrase` installs a brand-new unlocked session!
        //    When stale Worker A resumes after KDF, it MUST fail with `zeroized_during_unlock`
        //    WITHOUT wiping the newly installed session!
        let k0 = b64_encode(&[0x91; 32]);
        let k1 = b64_encode(&[0x92; 32]);
        assert_eq!(
            call_c_abi(
                serde_json::json!({
                    "cmd": "init_storage",
                    "storage_root": tmp.to_string_lossy(),
                    "hw_k0_b64": k0,
                    "hw_k1_b64": k1
                })
                .to_string()
            )["ok"],
            true
        );
        assert_eq!(
            call_c_abi(
                serde_json::json!({
                    "cmd": "provision",
                    "primary_passphrase": "stale-worker-fence-pass",
                    "hw_k0_b64": k0,
                    "hw_k1_b64": k1,
                    "fast_test_kdf": true
                })
                .to_string()
            )["ok"],
            true
        );
        // Verify `cmd: "lock"` also increments `WIPE_EPOCH`
        let ep_pre_lock = current_wipe_epoch();
        assert_eq!(call_c_abi(r#"{"cmd":"lock"}"#.to_owned())["ok"], true);
        assert_eq!(current_wipe_epoch(), ep_pre_lock + 1);

        let k0_clone = k0.clone();
        let k1_clone = k1.clone();
        set_mid_unlock_kdf_hook(move || {
            std::thread::spawn(move || {
                zeroize_global_engine();
                let newer_unlock = call_c_abi(
                    serde_json::json!({
                        "cmd": "unlock_passphrase",
                        "passphrase": "stale-worker-fence-pass",
                        "hw_k0_b64": k0_clone,
                        "hw_k1_b64": k1_clone
                    })
                    .to_string(),
                );
                assert_eq!(newer_unlock["ok"], true);
                assert_eq!(newer_unlock["status"]["unlocked"], true);
            })
            .join()
            .unwrap();
        });

        let stale_unlock = call_c_abi(
            serde_json::json!({
                "cmd": "unlock_passphrase",
                "passphrase": "stale-worker-fence-pass",
                "hw_k0_b64": k0,
                "hw_k1_b64": k1
            })
            .to_string(),
        );
        assert_eq!(stale_unlock["ok"], false);
        assert_eq!(stale_unlock["error"], "zeroized_during_unlock");

        // The newer session installed during `epoch_1` MUST remain unlocked!
        let surviving_st = call_c_abi(r#"{"cmd":"status"}"#.to_owned());
        assert_eq!(surviving_st["ok"], true);
        assert_eq!(
            surviving_st["status"]["unlocked"], true,
            "stale worker from older epoch must NEVER wipe a newer unlocked session!"
        );

        stronghold_zeroize_now();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn wipe_epoch_fences_unlock_session_against_concurrent_zeroize_and_policy_blocks_test_kdf() {
        let _serial = GLOBAL_FFI_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let tmp =
            std::env::temp_dir().join(format!("stronghold_ffi_epoch_race_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        // Verify production policy flag rejects `fast_test_kdf: true`
        let mut isolated_engine = StrongHoldEngine::new();
        let _ = dispatch_on_engine_with_policy(
            &mut isolated_engine,
            serde_json::json!({
                "cmd": "init_storage",
                "storage_root": tmp.to_string_lossy()
            })
            .to_string(),
            false,
            None,
        );
        let rejected_raw = dispatch_on_engine_with_policy(
            &mut isolated_engine,
            serde_json::json!({
                "cmd": "provision",
                "primary_passphrase": "production-policy-check",
                "hw_k0_b64": b64_encode(&[0x11; 32]),
                "hw_k1_b64": b64_encode(&[0x22; 32]),
                "fast_test_kdf": true
            })
            .to_string(),
            false,
            None,
        );
        let rejected_val: serde_json::Value = serde_json::from_str(&rejected_raw).unwrap();
        assert_eq!(rejected_val["ok"], false);
        assert_eq!(rejected_val["error"], "fast_test_kdf_disabled");

        // Provision a real vault on the global engine, lock it, then simulate a concurrent USB-attach
        // `zeroize_global_engine()` firing on a separate OS thread mid-unlock during Argon2id!
        let k0 = b64_encode(&[0x71; 32]);
        let k1 = b64_encode(&[0x82; 32]);
        let _ = call_c_abi(
            serde_json::json!({
                "cmd": "init_storage",
                "storage_root": tmp.to_string_lossy()
            })
            .to_string(),
        );
        let prov = call_c_abi(
            serde_json::json!({
                "cmd": "provision",
                "primary_passphrase": "epoch-fenced-passphrase",
                "hw_k0_b64": k0,
                "hw_k1_b64": k1,
                "fast_test_kdf": true
            })
            .to_string(),
        );
        assert_eq!(prov["ok"], true);
        stronghold_zeroize_now();

        set_mid_unlock_kdf_hook(|| {
            std::thread::spawn(|| {
                zeroize_global_engine();
            })
            .join()
            .unwrap();
        });

        let raced_unlock = call_c_abi(
            serde_json::json!({
                "cmd": "unlock_passphrase",
                "passphrase": "epoch-fenced-passphrase",
                "hw_k0_b64": k0,
                "hw_k1_b64": k1
            })
            .to_string(),
        );
        assert_eq!(raced_unlock["ok"], false);
        assert_eq!(raced_unlock["error"], "zeroized_during_unlock");

        // Confirm no unlocked session survived the mid-unlock zeroize signal!
        let final_st = call_c_abi(r#"{"cmd":"status"}"#.to_owned());
        assert_eq!(final_st["ok"], true);
        assert_eq!(final_st["status"]["unlocked"], false);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn binary_jni_and_c_abi_multi_chunk_streaming_and_out_of_lock_integrity_verify() {
        let _serial = GLOBAL_FFI_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_ffi_binary_stream_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let mut jni = MockJniHarness::new();
        let k0 = b64_encode(&[0x3A; 32]);
        let k1 = b64_encode(&[0x4B; 32]);

        assert_eq!(
            jni.dispatch_json_val(&serde_json::json!({
                "cmd": "init_storage",
                "storage_root": tmp.to_string_lossy()
            }))["ok"],
            true
        );
        assert_eq!(
            jni.dispatch_json_val(&serde_json::json!({
                "cmd": "provision",
                "primary_passphrase": "ffi-binary-stream-secret",
                "hw_k0_b64": k0,
                "hw_k1_b64": k1,
                "fast_test_kdf": true
            }))["ok"],
            true
        );

        // 1. Stream a 6 MiB binary file over direct binary JNI (`streamWriteChunk` with partial reusable buffer lengths)
        let payload_jni: Vec<u8> = (0..(6 * 1024 * 1024))
            .map(|i| ((i * 19 + 7) % 253) as u8)
            .collect();
        let begin_jni = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "stream_put_begin",
            "kind": "document",
            "title": "JniStreamed6M.bin",
            "subtitle": "Direct Binary JNI",
            "tags": ["stream", "jni"],
            "mime_type": "application/octet-stream"
        }));
        assert_eq!(begin_jni["ok"], true);
        let sid_jni = begin_jni["stream_id"].as_str().unwrap().to_owned();

        // Reusable 1 MiB backing buffer (including trailing partial slice with garbage tail past `used_len`)
        let step = 1024 * 1024;
        for (idx, slice) in payload_jni.chunks(step).enumerate() {
            let mut reusable = vec![0xFFu8; step + 512];
            reusable[..slice.len()].copy_from_slice(slice);
            let wr =
                jni.stream_write_chunk(&sid_jni, reusable, i32::try_from(slice.len()).unwrap());
            assert_eq!(wr["ok"], true);
            assert_eq!(wr["bytes_written"], ((idx + 1) * step) as u64);
        }

        // Verify out-of-bounds JNI length > backing array length is rejected cleanly without aborting stream
        let bad_len = jni.stream_write_chunk(&sid_jni, vec![0u8; 16], 32);
        assert_eq!(bad_len["ok"], false);
        assert_eq!(bad_len["error"], "jni_chunk_length_out_of_bounds");

        let fin_jni = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "stream_finish",
            "stream_id": sid_jni
        }));
        assert_eq!(fin_jni["ok"], true);
        let jni_item_id = fin_jni["item"]["id"].as_str().unwrap().to_owned();
        assert_eq!(fin_jni["item"]["size_bytes"], payload_jni.len() as u64);

        let meta_jni = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "get_item_meta",
            "id": jni_item_id
        }));
        assert_eq!(meta_jni["ok"], true);
        assert_eq!(meta_jni["chunk_count"], 2); // 4 MiB + 2 MiB
        let preview_bytes = b64_decode(meta_jni["preview_b64"].as_str().unwrap()).unwrap();
        assert_eq!(preview_bytes, &payload_jni[..32_768]);

        // Read back binary chunks via `readItemChunkBytes` (zero Base64!)
        let c0 = jni.read_item_chunk_bytes(&jni_item_id, 0).unwrap();
        let c1 = jni.read_item_chunk_bytes(&jni_item_id, 1).unwrap();
        assert!(jni.read_item_chunk_bytes(&jni_item_id, 2).is_none());
        assert_eq!(c0.len(), 4 * 1024 * 1024);
        assert_eq!(c1.len(), 2 * 1024 * 1024);
        assert_eq!([c0, c1].concat(), payload_jni);

        // Run out-of-lock `verify_item_integrity` command
        let verify_jni = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "verify_item_integrity",
            "id": jni_item_id
        }));
        assert_eq!(verify_jni["ok"], true);
        assert_eq!(verify_jni["chunk_count"], 2);
        let blake_hex = verify_jni["blake3_hex"].as_str().unwrap();
        assert_eq!(blake_hex.len(), 64);

        // 2. Lock vault, stream a 5 MiB Locked Quick-Drop v2 file via C-ABI `stronghold_stream_write_chunk`,
        //    unlock Primary, and read chunks back via C-ABI `stronghold_read_item_chunk` + `stronghold_free_buffer`!
        stronghold_zeroize_now();
        let qbegin = call_c_abi(
            serde_json::json!({
                "cmd": "quick_drop_stream_begin",
                "kind": "document",
                "title": "IosQuickDrop5M.mov",
                "subtitle": "C-ABI Binary Stream",
                "tags": ["ios", "quick-drop"],
                "mime_type": "video/quicktime"
            })
            .to_string(),
        );
        assert_eq!(qbegin["ok"], true);
        let qsid_c = CString::new(qbegin["stream_id"].as_str().unwrap()).unwrap();

        let payload_c: Vec<u8> = (0..(5 * 1024 * 1024))
            .map(|i| ((i * 43 + 11) % 249) as u8)
            .collect();
        for part in payload_c.chunks(1024 * 1024) {
            let raw_resp = unsafe {
                stronghold_stream_write_chunk(qsid_c.as_ptr(), part.as_ptr(), part.len())
            };
            assert!(!raw_resp.is_null());
            let resp_str = unsafe { CStr::from_ptr(raw_resp) }
                .to_str()
                .unwrap()
                .to_owned();
            unsafe { stronghold_free_string(raw_resp) };
            let val: serde_json::Value = serde_json::from_str(&resp_str).unwrap();
            assert_eq!(val["ok"], true);
        }

        let qfin = call_c_abi(
            serde_json::json!({
                "cmd": "stream_finish",
                "stream_id": qbegin["stream_id"]
            })
            .to_string(),
        );
        assert_eq!(qfin["ok"], true);

        let unlocked = call_c_abi(
            serde_json::json!({
                "cmd": "unlock_passphrase",
                "passphrase": "ffi-binary-stream-secret",
                "hw_k0_b64": k0,
                "hw_k1_b64": k1
            })
            .to_string(),
        );
        assert_eq!(unlocked["ok"], true);

        let listed = call_c_abi(r#"{"cmd":"list_items","query":"IosQuickDrop5M"}"#.to_owned());
        assert_eq!(listed["items"].as_array().unwrap().len(), 1);
        let ios_item_id = listed["items"][0]["id"].as_str().unwrap().to_owned();
        let ios_id_c = CString::new(ios_item_id).unwrap();

        let mut c_assembled = Vec::with_capacity(payload_c.len());
        for cidx in 0..2u32 {
            let mut out_ptr: *mut u8 = core::ptr::null_mut();
            let mut out_len: usize = 0;
            let rc = unsafe {
                stronghold_read_item_chunk(
                    ios_id_c.as_ptr(),
                    cidx,
                    &raw mut out_ptr,
                    &raw mut out_len,
                )
            };
            assert_eq!(rc, 0);
            assert!(!out_ptr.is_null());
            let slice = unsafe { core::slice::from_raw_parts(out_ptr, out_len) };
            c_assembled.extend_from_slice(slice);
            unsafe { stronghold_free_buffer(out_ptr, out_len) };
        }
        assert_eq!(c_assembled, payload_c);

        // Out-of-range chunk returns -1 with null buffer
        let mut bad_ptr: *mut u8 = core::ptr::null_mut();
        let mut bad_len: usize = 0;
        let bad_rc = unsafe {
            stronghold_read_item_chunk(ios_id_c.as_ptr(), 2, &raw mut bad_ptr, &raw mut bad_len)
        };
        assert_eq!(bad_rc, -1);
        assert!(bad_ptr.is_null());
        assert_eq!(bad_len, 0);

        stronghold_zeroize_now();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    static CHILD_PRE_SIGNAL_EPOCH: AtomicU64 = AtomicU64::new(0);

    #[cfg(unix)]
    unsafe extern "C" fn child_chained_sigabrt_verifier(
        sig: libc::c_int,
        _info: *mut libc::siginfo_t,
        _ucontext: *mut libc::c_void,
    ) {
        let pre = CHILD_PRE_SIGNAL_EPOCH.load(Ordering::SeqCst);
        let post = current_wipe_epoch();
        let wiped = crate::key_arena::all_arena_bytes_zero();
        let code = if sig == libc::SIGABRT && post == pre.wrapping_add(1) && wiped {
            42
        } else {
            99
        };
        unsafe { libc::_exit(code) };
    }

    #[test]
    fn key_arena_xor_share_mlock_zeroize_and_fatal_signal_wipe()
    -> Result<(), Box<dyn std::error::Error>> {
        let _serial = GLOBAL_FFI_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        assert!(crate::key_arena::ensure_initialized());
        let _mlocked_diag = crate::key_arena::is_mlocked();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(
            crate::key_arena::is_dontdump(),
            "MADV_DONTDUMP must succeed on anonymous KeyArena pages on Linux/Android"
        );

        zeroize_global_engine();
        assert!(crate::key_arena::all_arena_bytes_zero());

        let secret = [0xA7u8; 32];
        let protected = ArenaProtectedKey32::new(secret)?;
        let slot_id = protected.slot_id();
        let raw_share = crate::key_arena::read_raw_slot_bytes(slot_id);
        assert_ne!(raw_share, [0u8; 32]);
        assert_ne!(
            raw_share, secret,
            "KeyArena slot must hold XOR share, never raw unmasked secret"
        );
        assert!(!crate::key_arena::all_arena_bytes_zero());

        let unmasked = protected
            .try_unmask()
            .ok_or("expected active ArenaProtectedKey32 to unmask")?;
        assert_eq!(unmasked.as_bytes(), &secret);

        // `zeroize_global_engine()` must wipe all 16,384 KeyArena bytes and invalidate outstanding shares.
        let epoch_before = current_wipe_epoch();
        zeroize_global_engine();
        assert_eq!(current_wipe_epoch(), epoch_before + 1);
        assert!(crate::key_arena::all_arena_bytes_zero());
        assert!(
            protected.try_unmask().is_none(),
            "outstanding ArenaProtectedKey32 share must fail closed after arena wipe"
        );
        drop(protected);

        // Fork an isolated Unix child process, install a chained `SA_SIGINFO` crash handler (simulating
        // Android `debuggerd` / ART), re-chain `fatal_signal_handler`, allocate a live key share, and
        // deliver a real `SIGABRT` from the OS kernel to verify `WIPE_EPOCH` + 16,384-byte arena wipe!
        #[cfg(unix)]
        {
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                let Ok(child_key) = ArenaProtectedKey32::new([0x5Cu8; 32]) else {
                    unsafe { libc::_exit(91) };
                };
                if crate::key_arena::all_arena_bytes_zero() || child_key.try_unmask().is_none() {
                    unsafe { libc::_exit(92) };
                }

                let mut prev_verifier: libc::sigaction = unsafe { core::mem::zeroed() };
                let _ = unsafe { libc::sigemptyset(&raw mut prev_verifier.sa_mask) };
                prev_verifier.sa_sigaction =
                    child_chained_sigabrt_verifier as *const () as libc::sighandler_t;
                prev_verifier.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
                if unsafe {
                    libc::sigaction(
                        libc::SIGABRT,
                        &raw const prev_verifier,
                        core::ptr::null_mut(),
                    )
                } != 0
                {
                    unsafe { libc::_exit(93) };
                }

                crate::key_arena::reinstall_fatal_signal_handlers_for_test();
                CHILD_PRE_SIGNAL_EPOCH.store(current_wipe_epoch(), Ordering::SeqCst);
                let _ = unsafe { libc::raise(libc::SIGABRT) };
                unsafe { libc::_exit(94) };
            }

            let mut status: libc::c_int = 0;
            let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
            assert_eq!(waited, pid);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 42,
                "fatal_signal_handler child verification failed (wait status = {status})"
            );
        }

        Ok(())
    }

    #[test]
    fn ffi_move_in_out_commands_and_jni_streaming_blake3_handles()
    -> Result<(), Box<dyn std::error::Error>> {
        let _serial = GLOBAL_FFI_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let tmp =
            std::env::temp_dir().join(format!("stronghold_ffi_move_in_out_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp)?;

        let mut jni = MockJniHarness::new();
        let k0 = b64_encode(&[0x41; 32]);
        let k1 = b64_encode(&[0x52; 32]);

        assert_eq!(
            jni.dispatch_json_val(&serde_json::json!({
                "cmd": "init_storage",
                "storage_root": tmp.to_string_lossy()
            }))["ok"],
            true
        );
        assert_eq!(
            jni.dispatch_json_val(&serde_json::json!({
                "cmd": "provision",
                "primary_passphrase": "ffi-move-in-out-pass",
                "hw_k0_b64": k0,
                "hw_k1_b64": k1,
                "fast_test_kdf": true
            }))["ok"],
            true
        );

        // 1. Stream 4.5 MiB with `source_delete_pending: true` -> verify `stream_blake3_hex`,
        //    `source_delete_pending`, and `revision_tag`.
        let payload: Vec<u8> = (0..(4 * 1024 * 1024 + 512 * 1024))
            .map(|i| ((i * 37 + 17) % 251) as u8)
            .collect();
        let expected_b3 = blake3::hash(&payload).to_hex().to_string();

        let begin = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "stream_put_begin",
            "kind": "document",
            "title": "EvidenceClip.mp4",
            "subtitle": "video/mp4",
            "tags": ["move"],
            "mime_type": "video/mp4",
            "source_delete_pending": true
        }));
        assert_eq!(begin["ok"], true);
        let sid = begin["stream_id"]
            .as_str()
            .ok_or("missing stream_id")?
            .to_owned();

        for slice in payload.chunks(1024 * 1024) {
            let len_i32 = i32::try_from(slice.len())?;
            let wr = jni.stream_write_chunk(&sid, slice.to_vec(), len_i32);
            assert_eq!(wr["ok"], true);
        }

        let fin = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "stream_finish",
            "stream_id": sid
        }));
        assert_eq!(fin["ok"], true);
        assert_eq!(fin["stream_blake3_hex"], expected_b3);
        assert_eq!(fin["item"]["source_delete_pending"], true);
        let item_id = fin["item"]["id"]
            .as_str()
            .ok_or("missing item id")?
            .to_owned();
        let rev1 = fin["item"]["revision_tag"]
            .as_str()
            .ok_or("missing revision_tag")?
            .to_owned();
        assert_eq!(rev1.len(), 64);

        let ver = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "verify_item_integrity",
            "id": item_id
        }));
        assert_eq!(ver["ok"], true);
        assert_eq!(ver["blake3_hex"], expected_b3);

        // 2. JNI streaming BLAKE3 handle verification (`blake3New` / `blake3Update` / `blake3Finalize` / `blake3Free`).
        let env = jni.env_ptr();
        let handle = unsafe {
            Java_org_stronghold_vault_StrongHoldBridge_blake3New(env, core::ptr::null_mut())
        };
        assert!(handle > 0);
        for slice in payload.chunks(700_000) {
            // Pass a larger backing array with trailing 0xEE bytes to test `length` slicing.
            let mut backing = vec![0xEEu8; slice.len() + 128];
            backing[..slice.len()].copy_from_slice(slice);
            let used_i32 = i32::try_from(slice.len())?;
            let arr_jbytes = Box::into_raw(Box::new(backing)).cast::<c_void>();
            let ok_u8 = unsafe {
                Java_org_stronghold_vault_StrongHoldBridge_blake3Update(
                    env,
                    core::ptr::null_mut(),
                    handle,
                    arr_jbytes,
                    used_i32,
                )
            };
            let _ = unsafe { Box::from_raw(arr_jbytes.cast::<Vec<u8>>()) };
            assert_eq!(ok_u8, 1);
        }
        let jstr_digest = unsafe {
            Java_org_stronghold_vault_StrongHoldBridge_blake3Finalize(
                env,
                core::ptr::null_mut(),
                handle,
            )
        };
        assert!(!jstr_digest.is_null());
        let digest_units = unsafe { Box::from_raw(jstr_digest.cast::<Vec<u16>>()) };
        let jni_b3 = String::from_utf16(&digest_units)?;
        assert_eq!(jni_b3, expected_b3);

        // Finalized handle is removed (`blake3Finalize` second time returns null; `blake3Free` is idempotent).
        let second_fin = unsafe {
            Java_org_stronghold_vault_StrongHoldBridge_blake3Finalize(
                env,
                core::ptr::null_mut(),
                handle,
            )
        };
        assert!(second_fin.is_null());
        unsafe {
            Java_org_stronghold_vault_StrongHoldBridge_blake3Free(
                env,
                core::ptr::null_mut(),
                handle,
            );
        }

        // Bounded 32-handle table cap + `zeroize_global_engine()` clearing all handles.
        let mut handles = Vec::with_capacity(32);
        for _ in 0..32 {
            let h = unsafe {
                Java_org_stronghold_vault_StrongHoldBridge_blake3New(env, core::ptr::null_mut())
            };
            assert!(h > 0);
            handles.push(h);
        }
        let overflow_h = unsafe {
            Java_org_stronghold_vault_StrongHoldBridge_blake3New(env, core::ptr::null_mut())
        };
        assert_eq!(overflow_h, 0);

        // Clear `source_delete_pending` via JSON dispatch, then test `delete_item_if_unchanged`.
        let cleared = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "set_source_delete_pending",
            "id": item_id,
            "pending": false
        }));
        assert_eq!(cleared["ok"], true);
        assert_eq!(cleared["item"]["source_delete_pending"], false);
        let rev2 = cleared["item"]["revision_tag"]
            .as_str()
            .ok_or("missing cleared revision_tag")?
            .to_owned();
        assert_ne!(rev2, rev1);

        let stale_del = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "delete_item_if_unchanged",
            "id": item_id,
            "expected_revision_tag": rev1
        }));
        assert_eq!(stale_del["ok"], false);
        assert_eq!(stale_del["error"], "item_revision_changed");

        let ok_del = jni.dispatch_json_val(&serde_json::json!({
            "cmd": "delete_item_if_unchanged",
            "id": item_id,
            "expected_revision_tag": rev2
        }));
        assert_eq!(ok_del["ok"], true);
        assert_eq!(ok_del["status"]["item_count"], 0);

        // `zeroize_global_engine()` clears all 32 open BLAKE3 handles!
        zeroize_global_engine();
        for h in handles {
            let after_wipe = unsafe {
                Java_org_stronghold_vault_StrongHoldBridge_blake3Finalize(
                    env,
                    core::ptr::null_mut(),
                    h,
                )
            };
            assert!(after_wipe.is_null());
        }

        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[cfg(unix)]
    unsafe extern "C" fn child_chained_samask_verifier(
        _sig: libc::c_int,
        _info: *mut libc::siginfo_t,
        _ucontext: *mut libc::c_void,
    ) {
        let mut cur_mask: libc::sigset_t = unsafe { core::mem::zeroed() };
        let rc =
            unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, core::ptr::null(), &raw mut cur_mask) };
        let blocked = unsafe { libc::sigismember(&raw const cur_mask, libc::SIGUSR1) };
        if rc == 0 && blocked == 1 && crate::key_arena::all_arena_bytes_zero() {
            unsafe { libc::_exit(52) };
        }
        unsafe { libc::_exit(98) };
    }

    #[test]
    fn key_arena_wipe_racing_unmask_never_yields_a_wrong_key()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::RwLock;
        use std::sync::atomic::AtomicUsize;

        let _serial = GLOBAL_FFI_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _ = crate::key_arena::ensure_initialized();
        zeroize_global_engine();

        const ROUNDS: usize = 4_000;
        let slot: RwLock<Option<(ArenaProtectedKey32, [u8; 32])>> = RwLock::new(None);
        let round_seq = AtomicUsize::new(0);
        let readers_entered = AtomicUsize::new(0);
        let readers_done = AtomicUsize::new(0);
        let wrong_key_observed = AtomicBool::new(false);
        let alloc_stop = AtomicBool::new(false);

        std::thread::scope(|scope| {
            for _reader_id in 0..2 {
                scope.spawn(|| {
                    for r in 1..=ROUNDS {
                        while round_seq.load(Ordering::Acquire) < r {
                            core::hint::spin_loop();
                        }
                        if round_seq.load(Ordering::Acquire) > ROUNDS {
                            break;
                        }
                        let guard = slot.read().unwrap_or_else(PoisonError::into_inner);
                        readers_entered.fetch_add(1, Ordering::SeqCst);
                        if let Some((ref protected, ref expected)) = *guard {
                            for _ in 0..32 {
                                if let Some(unmasked) = protected.try_unmask()
                                    && unmasked.as_bytes() != expected
                                {
                                    wrong_key_observed.store(true, Ordering::SeqCst);
                                }
                            }
                        }
                        drop(guard);
                        readers_done.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }

            let alloc_wrong = &wrong_key_observed;
            let alloc_flag = &alloc_stop;
            scope.spawn(move || {
                let mut counter = 0u8;
                while !alloc_flag.load(Ordering::Relaxed) {
                    counter = counter.wrapping_add(1);
                    let secret = [counter ^ 0x3C; 32];
                    if let Ok(k) = ArenaProtectedKey32::new(secret)
                        && let Some(u) = k.try_unmask()
                        && u.as_bytes() != &secret
                    {
                        alloc_wrong.store(true, Ordering::SeqCst);
                    }
                    std::thread::yield_now();
                }
            });

            for r in 1..=ROUNDS {
                let mut secret = [0u8; 32];
                for (i, b) in secret.iter_mut().enumerate() {
                    let r_byte = (r & 0xFF) as u8;
                    let i_byte = (i & 0xFF) as u8;
                    *b = r_byte
                        .wrapping_mul(37)
                        .wrapping_add(i_byte.wrapping_mul(13))
                        ^ 0xA5;
                }
                if secret == [0u8; 32] {
                    secret[0] = 0x5A;
                }
                let protected = loop {
                    if let Ok(k) = ArenaProtectedKey32::new(secret) {
                        break k;
                    }
                    std::thread::yield_now();
                };
                {
                    let mut w = slot.write().unwrap_or_else(PoisonError::into_inner);
                    *w = Some((protected, secret));
                }
                readers_entered.store(0, Ordering::SeqCst);
                readers_done.store(0, Ordering::SeqCst);
                round_seq.store(r, Ordering::Release);

                while readers_entered.load(Ordering::Acquire) < 2 {
                    core::hint::spin_loop();
                }
                crate::key_arena::wipe_all_key_arena_slots();

                while readers_done.load(Ordering::Acquire) < 2 {
                    core::hint::spin_loop();
                }
                {
                    let mut w = slot.write().unwrap_or_else(PoisonError::into_inner);
                    if let Some((ref protected, _)) = *w {
                        assert!(
                            protected.try_unmask().is_none(),
                            "wiped ArenaProtectedKey32 must fail closed after round {r}"
                        );
                    }
                    *w = None;
                }
            }

            alloc_stop.store(true, Ordering::Relaxed);
        });

        assert!(
            !wrong_key_observed.load(Ordering::SeqCst),
            "ArenaProtectedKey32::try_unmask() yielded a torn/wrong key during concurrent wipe!"
        );

        // Verify `SIG_IGN` preservation and `sa_mask` forwarding in isolated forked children.
        #[cfg(unix)]
        {
            // 1. `SIG_IGN` on `SIGABRT` must be honored (neither called as fn ptr nor reset to `SIG_DFL`).
            let pid_ign = unsafe { libc::fork() };
            assert!(pid_ign >= 0);
            if pid_ign == 0 {
                let Ok(child_key) = ArenaProtectedKey32::new([0x7Eu8; 32]) else {
                    unsafe { libc::_exit(81) };
                };
                let mut ign_act: libc::sigaction = unsafe { core::mem::zeroed() };
                let _ = unsafe { libc::sigemptyset(&raw mut ign_act.sa_mask) };
                ign_act.sa_sigaction = libc::SIG_IGN;
                if unsafe {
                    libc::sigaction(libc::SIGABRT, &raw const ign_act, core::ptr::null_mut())
                } != 0
                {
                    unsafe { libc::_exit(82) };
                }
                crate::key_arena::reinstall_fatal_signal_handlers_for_test();
                let _ = unsafe { libc::raise(libc::SIGABRT) };
                if child_key.try_unmask().is_none() && crate::key_arena::all_arena_bytes_zero() {
                    unsafe { libc::_exit(51) };
                }
                unsafe { libc::_exit(83) };
            }
            let mut st_ign: libc::c_int = 0;
            assert_eq!(
                unsafe { libc::waitpid(pid_ign, &raw mut st_ign, 0) },
                pid_ign
            );
            assert!(libc::WIFEXITED(st_ign) && libc::WEXITSTATUS(st_ign) == 51);

            // 2. Previous handler's `sa_mask` (`SIGUSR1`) must be blocked during chained execution.
            let pid_mask = unsafe { libc::fork() };
            assert!(pid_mask >= 0);
            if pid_mask == 0 {
                let Ok(_child_key) = ArenaProtectedKey32::new([0x6Du8; 32]) else {
                    unsafe { libc::_exit(84) };
                };
                let mut prev_act: libc::sigaction = unsafe { core::mem::zeroed() };
                let _ = unsafe { libc::sigemptyset(&raw mut prev_act.sa_mask) };
                let _ = unsafe { libc::sigaddset(&raw mut prev_act.sa_mask, libc::SIGUSR1) };
                prev_act.sa_sigaction =
                    child_chained_samask_verifier as *const () as libc::sighandler_t;
                prev_act.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
                if unsafe {
                    libc::sigaction(libc::SIGABRT, &raw const prev_act, core::ptr::null_mut())
                } != 0
                {
                    unsafe { libc::_exit(85) };
                }
                crate::key_arena::reinstall_fatal_signal_handlers_for_test();
                let _ = unsafe { libc::raise(libc::SIGABRT) };
                unsafe { libc::_exit(86) };
            }
            let mut st_mask: libc::c_int = 0;
            assert_eq!(
                unsafe { libc::waitpid(pid_mask, &raw mut st_mask, 0) },
                pid_mask
            );
            assert!(libc::WIFEXITED(st_mask) && libc::WEXITSTATUS(st_mask) == 52);
        }

        Ok(())
    }

    #[test]
    fn concurrent_put_item_and_zeroize_never_corrupts_catalog_with_torn_vmk()
    -> Result<(), Box<dyn std::error::Error>> {
        let _serial = GLOBAL_FFI_TEST_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let tmp = std::env::temp_dir().join(format!(
            "stronghold_ffi_concurrent_put_zeroize_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp)?;

        let k0 = b64_encode(&[0x31; 32]);
        let k1 = b64_encode(&[0x32; 32]);

        let init_resp: serde_json::Value = serde_json::from_str(&dispatch_global_json(
            serde_json::json!({
                "cmd": "init_storage",
                "storage_root": tmp.to_string_lossy()
            })
            .to_string(),
        ))?;
        assert_eq!(init_resp["ok"], true);
        assert!(init_resp["status"]["key_arena_mlocked"].is_boolean());

        let prov_resp: serde_json::Value = serde_json::from_str(&dispatch_global_json(
            serde_json::json!({
                "cmd": "provision",
                "primary_passphrase": "torn-vmk-race-primary",
                "duress_passphrase": "654321",
                "arm_biometric_duress": false,
                "seed_sample_decoy": false,
                "hw_k0_b64": k0,
                "hw_k1_b64": k1,
                "fast_test_kdf": true
            })
            .to_string(),
        ))?;
        assert_eq!(prov_resp["ok"], true);

        let anchor_payload_b64 = b64_encode(b"immutable-anchor-survives-all-250-race-cycles");
        let anchor_put: serde_json::Value = serde_json::from_str(&dispatch_global_json(
            serde_json::json!({
                "cmd": "put_item",
                "kind": "note",
                "title": "PrimaryCatalogAnchor",
                "subtitle": "b1-regression",
                "tags": ["anchor"],
                "mime_type": "text/plain",
                "payload_b64": anchor_payload_b64
            })
            .to_string(),
        ))?;
        assert_eq!(anchor_put["ok"], true);
        assert_eq!(anchor_put["catalog_durable"], true);
        let anchor_id = anchor_put["item"]["id"]
            .as_str()
            .ok_or("missing anchor item id")?
            .to_owned();

        // Pre-mint a fixed scratch item ID so repeated concurrent updates overwrite in place
        // without unbounded catalog growth across 250 cycles.
        let scratch_put: serde_json::Value = serde_json::from_str(&dispatch_global_json(
            serde_json::json!({
                "cmd": "put_item",
                "kind": "note",
                "title": "ScratchMutableNote",
                "subtitle": "cycle-init",
                "tags": ["race"],
                "mime_type": "text/plain",
                "payload_b64": b64_encode(&[0x42u8; 2048])
            })
            .to_string(),
        ))?;
        assert_eq!(scratch_put["ok"], true);
        let scratch_id = scratch_put["item"]["id"]
            .as_str()
            .ok_or("missing scratch item id")?
            .to_owned();
        zeroize_global_engine();

        let cycle_payload_b64 = b64_encode(&[0x5Au8; 4096]);
        let unlock_cmd = serde_json::json!({
            "cmd": "unlock_passphrase",
            "passphrase": "torn-vmk-race-primary",
            "hw_k0_b64": k0,
            "hw_k1_b64": k1
        })
        .to_string();

        for cycle in 0..250usize {
            let unlock_resp: serde_json::Value =
                serde_json::from_str(&dispatch_global_json(unlock_cmd.clone()))?;
            assert_eq!(
                unlock_resp["ok"], true,
                "Primary unlock failed at cycle {cycle}: {unlock_resp}"
            );

            // Verify catalog loads and anchor item reads back cleanly at the start of every cycle.
            let list_resp: serde_json::Value = serde_json::from_str(&dispatch_global_json(
                serde_json::json!({
                    "cmd": "list_items",
                    "query": "PrimaryCatalogAnchor"
                })
                .to_string(),
            ))?;
            assert_eq!(list_resp["ok"], true);
            assert_eq!(
                list_resp["items"].as_array().map(Vec::len),
                Some(1),
                "anchor item missing at cycle {cycle}"
            );

            let put_cmd = serde_json::json!({
                "cmd": "put_item",
                "id": scratch_id,
                "kind": "note",
                "title": "ScratchMutableNote",
                "subtitle": format!("cycle-{cycle}"),
                "tags": ["race"],
                "mime_type": "text/plain",
                "payload_b64": cycle_payload_b64
            })
            .to_string();

            let writer_started = AtomicBool::new(false);
            let bad_response = AtomicBool::new(false);
            std::thread::scope(|scope| {
                let ws = &writer_started;
                let br = &bad_response;
                scope.spawn(move || {
                    ws.store(true, Ordering::SeqCst);
                    for _ in 0..3 {
                        let raw = dispatch_global_json(put_cmd.clone());
                        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
                            br.store(true, Ordering::SeqCst);
                            return;
                        };
                        if val["ok"] == true {
                            if val["catalog_durable"] != true {
                                br.store(true, Ordering::SeqCst);
                            }
                        } else if val["ok"] != false {
                            br.store(true, Ordering::SeqCst);
                        }
                    }
                });

                while !writer_started.load(Ordering::Acquire) {
                    core::hint::spin_loop();
                }
                for _ in 0..((cycle % 16) * 64) {
                    core::hint::spin_loop();
                }
                zeroize_global_engine();
            });

            assert!(
                !bad_response.load(Ordering::SeqCst),
                "invalid PutItem JSON response during concurrent wipe at cycle {cycle}"
            );
            // Guarantee locked state before next cycle's unlock check.
            zeroize_global_engine();
        }

        // Final cycle verification: Primary unlocks and reads anchor payload byte-for-byte.
        let final_unlock: serde_json::Value =
            serde_json::from_str(&dispatch_global_json(unlock_cmd))?;
        assert_eq!(final_unlock["ok"], true);
        let final_get: serde_json::Value = serde_json::from_str(&dispatch_global_json(
            serde_json::json!({
                "cmd": "get_item",
                "id": anchor_id
            })
            .to_string(),
        ))?;
        assert_eq!(final_get["ok"], true);
        let final_bytes = b64_decode(
            final_get["payload_b64"]
                .as_str()
                .ok_or("missing final payload_b64")?,
        )?;
        assert_eq!(
            final_bytes.as_slice(),
            b"immutable-anchor-survives-all-250-race-cycles"
        );

        zeroize_global_engine();
        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }
}

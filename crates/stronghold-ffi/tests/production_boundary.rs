//! Integration tests compiled against `stronghold_ffi` as an external production library
//! (`cfg!(test)` is `false` inside `stronghold_ffi` and `feature = "test-kdf"` is disabled).

#![allow(clippy::unwrap_used, unsafe_code)]

use core::ffi::{CStr, c_char, c_void};
use std::ffi::CString;

use stronghold_core::b64_encode;
use stronghold_ffi::jni_bridge::{
    JNI_EXCEPTION_CHECK_SLOT, Java_org_stronghold_vault_StrongHoldBridge_dispatchJson,
};
use stronghold_ffi::{stronghold_dispatch_json, stronghold_free_string, stronghold_zeroize_now};

unsafe extern "system" fn ext_jni_new_string(
    _env: *mut *const *const c_void,
    unicode: *const u16,
    len: i32,
) -> *mut c_void {
    let count = usize::try_from(len).unwrap_or(0);
    let slice = if count == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(unicode, count) }
    };
    Box::into_raw(Box::new(slice.to_vec())).cast::<c_void>()
}

unsafe extern "system" fn ext_jni_get_string_length(
    _env: *mut *const *const c_void,
    jstr: *mut c_void,
) -> i32 {
    let units = unsafe { &*jstr.cast::<Vec<u16>>() };
    i32::try_from(units.len()).unwrap_or(0)
}

unsafe extern "system" fn ext_jni_get_string_region(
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

unsafe extern "system" fn ext_jni_exception_check(_env: *mut *const *const c_void) -> u8 {
    0
}

#[test]
fn production_not_test_ffi_rejects_fast_test_kdf_across_c_abi_and_jni() {
    let tmp = std::env::temp_dir().join(format!(
        "stronghold_ffi_prod_not_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let init_c = CString::new(
        serde_json::json!({
            "cmd": "init_storage",
            "storage_root": tmp.to_string_lossy()
        })
        .to_string(),
    )
    .unwrap();
    let init_out = unsafe { stronghold_dispatch_json(init_c.as_ptr()) };
    unsafe { stronghold_free_string(init_out) };

    let req_json = serde_json::json!({
        "cmd": "provision",
        "primary_passphrase": "production-build-blocks-8mib-downgrade",
        "hw_k0_b64": b64_encode(&[0xAA; 32]),
        "hw_k1_b64": b64_encode(&[0xBB; 32]),
        "fast_test_kdf": true
    })
    .to_string();

    // 1. C-ABI rejects `fast_test_kdf: true` when `not(test)`!
    let c_in = CString::new(req_json.clone()).unwrap();
    let raw_out = unsafe { stronghold_dispatch_json(c_in.as_ptr()) };
    assert!(!raw_out.is_null());
    let out_str = unsafe { CStr::from_ptr(raw_out) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { stronghold_free_string(raw_out) };
    let parsed_c: serde_json::Value = serde_json::from_str(&out_str).unwrap();
    assert_eq!(parsed_c["ok"], false);
    assert_eq!(parsed_c["error"], "fast_test_kdf_disabled");

    // 2. UTF-16 JNI rejects `fast_test_kdf: true` when `not(test)`!
    let mut table = Box::new([core::ptr::null::<c_void>(); 230]);
    table[163] = ext_jni_new_string as *const c_void;
    table[164] = ext_jni_get_string_length as *const c_void;
    table[220] = ext_jni_get_string_region as *const c_void;
    table[JNI_EXCEPTION_CHECK_SLOT] = ext_jni_exception_check as *const c_void;
    let mut vtable_ptr = table.as_ptr();
    let env_ptr = (&raw mut vtable_ptr).cast::<c_void>();

    let utf16_in: Vec<u16> = req_json.encode_utf16().collect();
    let req_jstr = Box::into_raw(Box::new(utf16_in)).cast::<c_void>();
    let out_jstr = unsafe {
        Java_org_stronghold_vault_StrongHoldBridge_dispatchJson(
            env_ptr,
            core::ptr::null_mut(),
            req_jstr,
        )
    };
    let _ = unsafe { Box::from_raw(req_jstr.cast::<Vec<u16>>()) };
    assert!(!out_jstr.is_null());
    let out_units = unsafe { Box::from_raw(out_jstr.cast::<Vec<u16>>()) };
    let parsed_jni: serde_json::Value =
        serde_json::from_str(&String::from_utf16(&out_units).unwrap()).unwrap();
    assert_eq!(parsed_jni["ok"], false);
    assert_eq!(parsed_jni["error"], "fast_test_kdf_disabled");

    stronghold_zeroize_now();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn production_c_abi_rejects_null_and_invalid_utf8_without_lossy_corruption() {
    let out_null = unsafe { stronghold_dispatch_json(core::ptr::null()) };
    assert!(!out_null.is_null());
    let null_str = unsafe { CStr::from_ptr(out_null) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { stronghold_free_string(out_null) };
    let null_val: serde_json::Value = serde_json::from_str(&null_str).unwrap();
    assert_eq!(null_val["ok"], false);
    assert_eq!(null_val["error"], "null_c_request");

    // Malformed UTF-8 bytes must be rejected strictly rather than converted to U+FFFD
    let bad_utf8: [u8; 4] = [0x7B, 0xFF, 0x7D, 0x00];
    let out_bad = unsafe { stronghold_dispatch_json(bad_utf8.as_ptr().cast::<c_char>()) };
    assert!(!out_bad.is_null());
    let bad_str = unsafe { CStr::from_ptr(out_bad) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { stronghold_free_string(out_bad) };
    let bad_val: serde_json::Value = serde_json::from_str(&bad_str).unwrap();
    assert_eq!(bad_val["ok"], false);
    assert_eq!(bad_val["error"], "invalid_utf8_c_request");

    unsafe { stronghold_free_string(core::ptr::null_mut()) };
}

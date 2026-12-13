//! Thread-safe, poison-resilient, epoch-fenced JSON command dispatcher wrapping [`StrongHoldEngine`].

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

#[cfg(test)]
use std::sync::PoisonError;
#[cfg(test)]
use std::sync::atomic::AtomicBool;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use stronghold_core::{
    CoreError, HardwareDirective, ProvisionRequest, StrongHoldEngine, VaultStatus, b64_decode,
    b64_encode, verify_prepared_item_blake3,
};
use stronghold_crypto::Argon2Params;
use stronghold_store::{ItemKind, ItemSummary};

static ENGINE: OnceLock<Mutex<StrongHoldEngine>> = OnceLock::new();
static WIPE_EPOCH: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
static INJECT_PANIC_UNDER_LOCK: AtomicBool = AtomicBool::new(false);

fn global_engine() -> &'static Mutex<StrongHoldEngine> {
    ENGINE.get_or_init(|| {
        let _ = crate::key_arena::ensure_initialized();
        Mutex::new(StrongHoldEngine::new())
    })
}

/// Async-signal-safe monotonic increment of `WIPE_EPOCH` used by fatal-signal handlers.
pub(crate) fn bump_wipe_epoch_signal_safe() {
    WIPE_EPOCH.fetch_add(1, Ordering::SeqCst);
}

/// Returns the monotonic counter incremented on every [`zeroize_global_engine`] invocation.
#[must_use]
pub fn current_wipe_epoch() -> u64 {
    WIPE_EPOCH.load(Ordering::SeqCst)
}

#[cfg(test)]
type MidUnlockHook = Box<dyn FnOnce() + Send + 'static>;
#[cfg(test)]
static MID_UNLOCK_KDF_HOOK: OnceLock<Mutex<Option<MidUnlockHook>>> = OnceLock::new();

#[cfg(test)]
pub(crate) fn set_mid_unlock_kdf_hook(hook: impl FnOnce() + Send + 'static) {
    let cell = MID_UNLOCK_KDF_HOOK.get_or_init(|| Mutex::new(None));
    let mut guard = cell.lock().unwrap_or_else(PoisonError::into_inner);
    *guard = Some(Box::new(hook));
}

#[cfg(test)]
pub(crate) fn arm_injected_panic_under_lock() {
    INJECT_PANIC_UNDER_LOCK.store(true, Ordering::SeqCst);
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum CommandRequest {
    InitStorage {
        storage_root: String,
        #[serde(default)]
        hw_k0_b64: Option<String>,
        #[serde(default)]
        hw_k1_b64: Option<String>,
    },
    Status,
    Lock,
    Provision {
        primary_passphrase: String,
        #[serde(default)]
        duress_passphrase: Option<String>,
        #[serde(default)]
        arm_biometric_duress: bool,
        #[serde(default)]
        seed_sample_decoy: bool,
        hw_k0_b64: String,
        hw_k1_b64: String,
        #[serde(default)]
        bio_hw_b64: Option<String>,
        #[serde(default)]
        low_ram_mode: bool,
        #[serde(default)]
        fast_test_kdf: bool,
    },
    UnlockPassphrase {
        passphrase: String,
        #[serde(default)]
        hw_k0_b64: Option<String>,
        #[serde(default)]
        hw_k1_b64: Option<String>,
    },
    TriggerBiometricDuress {
        bio_hw_b64: String,
        #[serde(default)]
        hw_k0_b64: Option<String>,
        #[serde(default)]
        hw_k1_b64: Option<String>,
    },
    ConfirmDuressShred {
        #[serde(default)]
        op_id: Option<String>,
    },
    QuickDrop {
        kind: ItemKind,
        title: String,
        #[serde(default)]
        subtitle: String,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        mime_type: String,
        payload_b64: String,
    },
    ListItems {
        #[serde(default)]
        query: String,
        #[serde(default)]
        kind: Option<ItemKind>,
    },
    PutItem {
        #[serde(default)]
        id: Option<String>,
        kind: ItemKind,
        title: String,
        #[serde(default)]
        subtitle: String,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        mime_type: String,
        payload_b64: String,
        #[serde(default)]
        source_delete_pending: bool,
    },
    GetItem {
        id: String,
    },
    DeleteItem {
        id: String,
    },
    DeleteItemIfUnchanged {
        id: String,
        expected_revision_tag: String,
    },
    SetSourceDeletePending {
        id: String,
        pending: bool,
    },
    ExportShvault {
        #[serde(default)]
        single_item_id: Option<String>,
        #[serde(default)]
        recipient_pq_pubkey_b64: Option<String>,
        #[serde(default)]
        export_passphrase: Option<String>,
    },
    ImportShvault {
        archive_b64: String,
        #[serde(default)]
        export_passphrase: Option<String>,
    },
    StreamPutBegin {
        #[serde(default)]
        id: Option<String>,
        kind: ItemKind,
        title: String,
        #[serde(default)]
        subtitle: String,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        mime_type: String,
        #[serde(default)]
        source_delete_pending: bool,
    },
    QuickDropStreamBegin {
        kind: ItemKind,
        title: String,
        #[serde(default)]
        subtitle: String,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        mime_type: String,
    },
    StreamFinish {
        stream_id: String,
    },
    StreamAbort {
        stream_id: String,
    },
    GetItemMeta {
        id: String,
    },
    VerifyItemIntegrity {
        id: String,
    },
}

#[derive(Serialize)]
struct CommandResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(default)]
    duress_pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<VaultStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hardware_directive: Option<HardwareDirective>,
    #[serde(skip_serializing_if = "Option::is_none")]
    items: Option<Vec<ItemSummary>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    item: Option<ItemSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    imported_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chunk_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preview_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blake3_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_blake3_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_written: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    catalog_durable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cleanup_incomplete: Option<bool>,
}

impl CommandResponse {
    fn ok_status(mut status: VaultStatus) -> Self {
        status.key_arena_mlocked = crate::key_arena::is_mlocked();
        let duress_pending = status.duress_pending;
        Self {
            ok: true,
            error: None,
            duress_pending,
            status: Some(status),
            hardware_directive: None,
            items: None,
            item: None,
            payload_b64: None,
            archive_b64: None,
            imported_count: None,
            stream_id: None,
            chunk_count: None,
            preview_b64: None,
            blake3_hex: None,
            stream_blake3_hex: None,
            bytes_written: None,
            catalog_durable: None,
            cleanup_incomplete: None,
        }
    }

    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            duress_pending: false,
            status: None,
            hardware_directive: None,
            items: None,
            item: None,
            payload_b64: None,
            archive_b64: None,
            imported_count: None,
            stream_id: None,
            chunk_count: None,
            preview_b64: None,
            blake3_hex: None,
            stream_blake3_hex: None,
            bytes_written: None,
            catalog_durable: None,
            cleanup_incomplete: None,
        }
    }
}

impl Drop for CommandResponse {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.payload_b64 {
            s.zeroize();
        }
        if let Some(ref mut s) = self.preview_b64 {
            s.zeroize();
        }
        if let Some(ref mut s) = self.archive_b64 {
            s.zeroize();
        }
    }
}

fn serialize_response(resp: &CommandResponse) -> String {
    let extra = resp.payload_b64.as_ref().map_or(0, String::len)
        + resp.preview_b64.as_ref().map_or(0, String::len)
        + resp.archive_b64.as_ref().map_or(0, String::len)
        + resp.items.as_ref().map_or(0, |v| v.len() * 256);
    let mut buf = Vec::with_capacity(512 + extra);
    if serde_json::to_writer(&mut buf, resp).is_ok() {
        match String::from_utf8(buf) {
            Ok(s) => return s,
            Err(err) => {
                let mut bytes = err.into_bytes();
                bytes.zeroize();
            }
        }
    } else {
        buf.zeroize();
    }
    "{\"ok\":false,\"error\":\"response_serialize_failed\"}".to_owned()
}

fn decode_optional_hw_pair(
    hw_k0_b64: &mut Option<String>,
    hw_k1_b64: &mut Option<String>,
) -> Result<[Option<[u8; 32]>; 2], CoreError> {
    let res = (|| -> Result<[Option<[u8; 32]>; 2], CoreError> {
        let k0 = match hw_k0_b64.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => Some(*decode_key32(s)?),
            None => None,
        };
        let k1 = match hw_k1_b64.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => Some(*decode_key32(s)?),
            None => None,
        };
        Ok([k0, k1])
    })();
    if let Some(mut s) = hw_k0_b64.take() {
        s.zeroize();
    }
    if let Some(mut s) = hw_k1_b64.take() {
        s.zeroize();
    }
    res
}

fn decode_key32(b64_str: &str) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let raw = Zeroizing::new(b64_decode(b64_str)?);
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::InvalidInput("hw_secret_must_be_32_bytes"))?;
    Ok(Zeroizing::new(arr))
}

/// Immediately increments `WIPE_EPOCH`, wipes all `16,384` `KeyArena` bytes and streaming JNI
/// `BLAKE3` handles, and zeroizes unlocked session RAM on USB attach, screen-off, backgrounding,
/// or manual lock, recovering cleanly even if the mutex was poisoned.
pub fn zeroize_global_engine() {
    WIPE_EPOCH.fetch_add(1, Ordering::SeqCst);
    crate::key_arena::wipe_all_key_arena_slots();
    crate::jni_bridge::clear_all_blake3_handles();
    let mut guard = match global_engine().lock() {
        Ok(g) => g,
        Err(poisoned) => {
            let g = poisoned.into_inner();
            global_engine().clear_poison();
            g
        }
    };
    guard.lock_and_zeroize();
}

/// Executes a JSON command against a specific engine instance and zeroizes the input string.
pub fn dispatch_on_engine(engine: &mut StrongHoldEngine, raw_json: String) -> String {
    dispatch_on_engine_with_policy(
        engine,
        raw_json,
        cfg!(any(test, feature = "test-kdf")),
        None,
    )
}

pub(crate) fn dispatch_on_engine_with_policy(
    engine: &mut StrongHoldEngine,
    mut raw_json: String,
    allow_fast_test_kdf: bool,
    expected_epoch: Option<u64>,
) -> String {
    let parsed = serde_json::from_str::<CommandRequest>(&raw_json);
    raw_json.zeroize();

    let resp = match parsed {
        Err(_) => CommandResponse::err("malformed_command_json"),
        Ok(cmd) => match execute_command(engine, cmd, allow_fast_test_kdf, expected_epoch) {
            Ok(r) => r,
            Err(e) => CommandResponse::err(e.to_string()),
        },
    };

    serialize_response(&resp)
}

/// Executes a JSON command against the process-global StrongHold engine with poison recovery
/// and `WIPE_EPOCH` fencing across session-installing operations.
pub fn dispatch_global_json(mut raw_json: String) -> String {
    let epoch_before = current_wipe_epoch();

    #[cfg(test)]
    if INJECT_PANIC_UNDER_LOCK.swap(false, Ordering::SeqCst) {
        let _guard = global_engine()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        raw_json.zeroize();
        std::panic::resume_unwind(Box::new("injected_ffi_panic_under_lock"));
    }

    let parsed = serde_json::from_str::<CommandRequest>(&raw_json);
    raw_json.zeroize();

    let cmd = match parsed {
        Ok(c) => c,
        Err(_) => return serialize_response(&CommandResponse::err("malformed_command_json")),
    };

    // Run Argon2id passphrase stretching OUTSIDE the global engine mutex so `zeroize_global_engine()`
    // never stalls behind a 128 MiB KDF stretch, then verify `WIPE_EPOCH` before installing any session.
    if let CommandRequest::UnlockPassphrase {
        mut passphrase,
        mut hw_k0_b64,
        mut hw_k1_b64,
    } = cmd
    {
        let mut hw_secrets = match decode_optional_hw_pair(&mut hw_k0_b64, &mut hw_k1_b64) {
            Ok(pair) => pair,
            Err(e) => {
                passphrase.zeroize();
                return serialize_response(&CommandResponse::err(e.to_string()));
            }
        };

        let prep = match lock_global_engine_or_reset() {
            Ok(mut guard) => {
                if current_wipe_epoch() != epoch_before {
                    passphrase.zeroize();
                    zeroize_opt_keys(&mut hw_secrets);
                    return serialize_response(&CommandResponse::err("zeroized_during_unlock"));
                }
                guard.prepare_passphrase_unlock_with_hw(&hw_secrets)
            }
            Err(reset_msg) => {
                passphrase.zeroize();
                zeroize_opt_keys(&mut hw_secrets);
                return reset_msg;
            }
        };
        let (expected_root, hdr, had_interrupted_duress, expected_ticket) = match prep {
            Ok(t) => t,
            Err(e) => {
                passphrase.zeroize();
                zeroize_opt_keys(&mut hw_secrets);
                return serialize_response(&CommandResponse::err(e.to_string()));
            }
        };
        let expected_vid = hdr.vault_instance_id();

        #[cfg(test)]
        if let Some(cell) = MID_UNLOCK_KDF_HOOK.get() {
            let hook_opt = cell.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(hook) = hook_opt {
                hook();
            }
        }

        let unwrapped_res = hdr.try_unlock_with_passphrase(&hw_secrets, passphrase.as_bytes());
        passphrase.zeroize();

        let unwrapped = match unwrapped_res {
            Ok(u) => u,
            Err(_) => {
                zeroize_opt_keys(&mut hw_secrets);
                return serialize_response(&CommandResponse::err(
                    CoreError::Unauthorized.to_string(),
                ));
            }
        };

        return match lock_global_engine_or_reset() {
            Ok(mut guard) => {
                if current_wipe_epoch() != epoch_before {
                    // Never call `guard.lock_and_zeroize()` here: `zeroize_global_engine` already
                    // wiped the prior epoch, and a newer session may now be active.
                    drop(unwrapped);
                    zeroize_opt_keys(&mut hw_secrets);
                    return serialize_response(&CommandResponse::err("zeroized_during_unlock"));
                }
                let complete_res = guard.complete_passphrase_unlock_cancellable(
                    &expected_root,
                    &expected_vid,
                    had_interrupted_duress,
                    expected_ticket,
                    &hw_secrets,
                    unwrapped,
                    &|| current_wipe_epoch() != epoch_before,
                );
                zeroize_opt_keys(&mut hw_secrets);
                match complete_res {
                    Ok((st, dir)) => {
                        let installed_session_id = guard.current_session_id();
                        if current_wipe_epoch() != epoch_before {
                            if guard.current_session_id() == installed_session_id {
                                guard.lock_and_zeroize();
                            }
                            return serialize_response(&CommandResponse::err(
                                "zeroized_during_unlock",
                            ));
                        }
                        let mut resp = CommandResponse::ok_status(st);
                        resp.hardware_directive = Some(dir);
                        serialize_response(&resp)
                    }
                    Err(e) => serialize_response(&CommandResponse::err(e.to_string())),
                }
            }
            Err(reset_msg) => {
                zeroize_opt_keys(&mut hw_secrets);
                reset_msg
            }
        };
    }

    // Run potentially multi-gigabyte AEAD + BLAKE3 streaming integrity verification OUTSIDE
    // the global engine mutex, checking `WIPE_EPOCH` before every 4 MiB chunk and on completion
    // so `zeroize_global_engine()` maintains `< 10 ms` responsiveness at all times.
    if let CommandRequest::VerifyItemIntegrity { mut id } = cmd {
        let prep = match lock_global_engine_or_reset() {
            Ok(guard) => {
                if current_wipe_epoch() != epoch_before {
                    id.zeroize();
                    return serialize_response(&CommandResponse::err("zeroized_during_verify"));
                }
                guard.prepare_item_verification(&id)
            }
            Err(reset_msg) => {
                id.zeroize();
                return reset_msg;
            }
        };
        id.zeroize();
        let plan = match prep {
            Ok(p) => p,
            Err(e) => return serialize_response(&CommandResponse::err(e.to_string())),
        };

        let verify_res =
            verify_prepared_item_blake3(&plan, || current_wipe_epoch() != epoch_before);
        let blake3_hex = match verify_res {
            Ok(hex) => hex,
            Err(e) => {
                drop(plan);
                return serialize_response(&CommandResponse::err(e.to_string()));
            }
        };

        return match lock_global_engine_or_reset() {
            Ok(guard) => {
                if current_wipe_epoch() != epoch_before {
                    drop(plan);
                    return serialize_response(&CommandResponse::err("zeroized_during_verify"));
                }
                if guard.current_session_id() != Some(plan.owner_session_id) {
                    drop(plan);
                    return serialize_response(&CommandResponse::err(
                        CoreError::VaultLocked.to_string(),
                    ));
                }
                if !guard.item_matches_verification_plan(&plan) {
                    drop(plan);
                    return serialize_response(&CommandResponse::err(
                        "item_modified_during_verify",
                    ));
                }
                let summary = plan.summary.clone();
                let chunk_count = plan.chunk_count();
                drop(plan);
                match guard.status() {
                    Ok(st) if st.unlocked => {
                        let mut resp = CommandResponse::ok_status(st);
                        resp.item = Some(summary);
                        resp.chunk_count = Some(chunk_count);
                        resp.blake3_hex = Some(blake3_hex);
                        serialize_response(&resp)
                    }
                    Ok(_) => serialize_response(&CommandResponse::err(
                        CoreError::VaultLocked.to_string(),
                    )),
                    Err(e) => serialize_response(&CommandResponse::err(e.to_string())),
                }
            }
            Err(reset_msg) => {
                drop(plan);
                reset_msg
            }
        };
    }

    match lock_global_engine_or_reset() {
        Ok(mut guard) => {
            let resp = match execute_command(
                &mut guard,
                cmd,
                cfg!(any(test, feature = "test-kdf")),
                Some(epoch_before),
            ) {
                Ok(r) => r,
                Err(e) => CommandResponse::err(e.to_string()),
            };
            serialize_response(&resp)
        }
        Err(reset_msg) => reset_msg,
    }
}

/// Appends a raw binary byte slice (`<= 4 MiB`, zero Base64) to an active upload stream on
/// the process-global engine with poison recovery and `WIPE_EPOCH` fencing.
pub fn dispatch_stream_write_chunk(mut stream_id: String, chunk: &[u8]) -> String {
    let epoch_before = current_wipe_epoch();
    match lock_global_engine_or_reset() {
        Ok(mut guard) => {
            if !epoch_matches(Some(epoch_before)) {
                stream_id.zeroize();
                return serialize_response(&CommandResponse::err("zeroized_during_stream"));
            }
            let res = guard.stream_write_chunk(&stream_id, chunk);
            stream_id.zeroize();
            match res {
                Ok(bytes_written) => {
                    if !epoch_matches(Some(epoch_before)) {
                        return serialize_response(&CommandResponse::err("zeroized_during_stream"));
                    }
                    let mut resp = match guard.status() {
                        Ok(st) => CommandResponse::ok_status(st),
                        Err(e) => return serialize_response(&CommandResponse::err(e.to_string())),
                    };
                    resp.bytes_written = Some(bytes_written);
                    serialize_response(&resp)
                }
                Err(e) => serialize_response(&CommandResponse::err(e.to_string())),
            }
        }
        Err(reset_msg) => {
            stream_id.zeroize();
            reset_msg
        }
    }
}

/// Reads and decrypts a single binary chunk (`<= 4 MiB`, zero Base64) from the process-global
/// engine into a `Zeroizing<Vec<u8>>` buffer with poison recovery and `WIPE_EPOCH` fencing.
///
/// # Errors
/// Returns an error string if the vault is locked, `chunk_index` is out of range, `WIPE_EPOCH`
/// changed concurrently, or AEAD authentication fails.
pub fn dispatch_read_item_chunk(
    mut item_id: String,
    chunk_index: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let epoch_before = current_wipe_epoch();
    match lock_global_engine_or_reset() {
        Ok(guard) => {
            if !epoch_matches(Some(epoch_before)) {
                item_id.zeroize();
                return Err("zeroized_during_read".to_owned());
            }
            let res = guard.read_item_chunk(&item_id, chunk_index);
            item_id.zeroize();
            if !epoch_matches(Some(epoch_before)) {
                return Err("zeroized_during_read".to_owned());
            }
            res.map_err(|e| e.to_string())
        }
        Err(reset_msg) => {
            item_id.zeroize();
            Err(reset_msg)
        }
    }
}

fn zeroize_opt_keys(keys: &mut [Option<[u8; 32]>; 2]) {
    for slot in keys.iter_mut() {
        if let Some(arr) = slot.as_mut() {
            arr.zeroize();
        }
        *slot = None;
    }
}

fn lock_global_engine_or_reset() -> Result<std::sync::MutexGuard<'static, StrongHoldEngine>, String>
{
    match global_engine().lock() {
        Ok(guard) => Ok(guard),
        Err(poisoned) => {
            let mut recovered = poisoned.into_inner();
            recovered.lock_and_zeroize();
            drop(recovered);
            global_engine().clear_poison();
            Err("{\"ok\":false,\"error\":\"engine_reset_after_panic\"}".to_owned())
        }
    }
}

fn epoch_matches(expected_epoch: Option<u64>) -> bool {
    expected_epoch.is_none_or(|ep| current_wipe_epoch() == ep)
}

#[allow(clippy::too_many_lines)]
fn execute_command(
    engine: &mut StrongHoldEngine,
    cmd: CommandRequest,
    allow_fast_test_kdf: bool,
    expected_epoch: Option<u64>,
) -> Result<CommandResponse, CoreError> {
    match cmd {
        CommandRequest::InitStorage {
            storage_root,
            mut hw_k0_b64,
            mut hw_k1_b64,
        } => {
            let mut hw_pair = decode_optional_hw_pair(&mut hw_k0_b64, &mut hw_k1_b64)?;
            let res = engine.init_storage_with_hw(PathBuf::from(storage_root), hw_pair);
            zeroize_opt_keys(&mut hw_pair);
            let (st, dir) = res?;
            let mut resp = CommandResponse::ok_status(st);
            if dir != HardwareDirective::None {
                resp.hardware_directive = Some(dir);
            }
            Ok(resp)
        }
        CommandRequest::Status => Ok(CommandResponse::ok_status(engine.status()?)),
        CommandRequest::Lock => {
            WIPE_EPOCH.fetch_add(1, Ordering::SeqCst);
            if expected_epoch.is_some() {
                crate::key_arena::wipe_all_key_arena_slots();
                crate::jni_bridge::clear_all_blake3_handles();
            }
            engine.lock_and_zeroize();
            Ok(CommandResponse::ok_status(engine.status()?))
        }
        CommandRequest::Provision {
            mut primary_passphrase,
            mut duress_passphrase,
            arm_biometric_duress,
            seed_sample_decoy,
            mut hw_k0_b64,
            mut hw_k1_b64,
            mut bio_hw_b64,
            low_ram_mode,
            fast_test_kdf,
        } => {
            if fast_test_kdf && !allow_fast_test_kdf {
                primary_passphrase.zeroize();
                if let Some(mut dp) = duress_passphrase.take() {
                    dp.zeroize();
                }
                hw_k0_b64.zeroize();
                hw_k1_b64.zeroize();
                if let Some(mut b) = bio_hw_b64.take() {
                    b.zeroize();
                }
                return Ok(CommandResponse::err("fast_test_kdf_disabled"));
            }
            if !epoch_matches(expected_epoch) {
                primary_passphrase.zeroize();
                if let Some(mut dp) = duress_passphrase.take() {
                    dp.zeroize();
                }
                hw_k0_b64.zeroize();
                hw_k1_b64.zeroize();
                if let Some(mut b) = bio_hw_b64.take() {
                    b.zeroize();
                }
                return Ok(CommandResponse::err("zeroized_during_unlock"));
            }

            let k0 = decode_key32(&hw_k0_b64);
            let k1 = decode_key32(&hw_k1_b64);
            let bio = bio_hw_b64
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(decode_key32);
            hw_k0_b64.zeroize();
            hw_k1_b64.zeroize();
            if let Some(mut b) = bio_hw_b64.take() {
                b.zeroize();
            }

            let k0 = k0?;
            let k1 = k1?;
            let bio_secret = match bio {
                Some(res) => Some(*res?),
                None => None,
            };

            let kdf_params = if fast_test_kdf {
                Argon2Params::FAST_TEST_8MIB
            } else if low_ram_mode {
                Argon2Params::LOW_RAM_64MIB
            } else {
                Argon2Params::STANDARD_128MIB
            };

            let res = engine.provision_vault(ProvisionRequest {
                primary_passphrase: primary_passphrase.as_bytes(),
                duress_passphrase: duress_passphrase
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(str::as_bytes),
                arm_biometric_duress_trap: arm_biometric_duress,
                seed_sample_decoy_items: seed_sample_decoy,
                hw_secrets: [*k0, *k1],
                bio_duress_hw_secret: bio_secret,
                kdf_params,
            });
            primary_passphrase.zeroize();
            if let Some(mut dp) = duress_passphrase.take() {
                dp.zeroize();
            }
            let st = res?;
            let installed_sid = engine.current_session_id();
            if !epoch_matches(expected_epoch) {
                if engine.current_session_id() == installed_sid {
                    engine.lock_and_zeroize();
                }
                return Ok(CommandResponse::err("zeroized_during_unlock"));
            }
            Ok(CommandResponse::ok_status(st))
        }
        CommandRequest::UnlockPassphrase {
            mut passphrase,
            mut hw_k0_b64,
            mut hw_k1_b64,
        } => {
            if !epoch_matches(expected_epoch) {
                passphrase.zeroize();
                if let Some(mut s) = hw_k0_b64.take() {
                    s.zeroize();
                }
                if let Some(mut s) = hw_k1_b64.take() {
                    s.zeroize();
                }
                return Ok(CommandResponse::err("zeroized_during_unlock"));
            }
            let mut hw_pair = match decode_optional_hw_pair(&mut hw_k0_b64, &mut hw_k1_b64) {
                Ok(p) => p,
                Err(e) => {
                    passphrase.zeroize();
                    return Err(e);
                }
            };
            let res =
                engine.unlock_with_passphrase_cancellable(passphrase.as_bytes(), hw_pair, &|| {
                    !epoch_matches(expected_epoch)
                });
            passphrase.zeroize();
            zeroize_opt_keys(&mut hw_pair);
            let (st, dir) = res?;
            let installed_sid = engine.current_session_id();
            if !epoch_matches(expected_epoch) {
                if engine.current_session_id() == installed_sid {
                    engine.lock_and_zeroize();
                }
                return Ok(CommandResponse::err("zeroized_during_unlock"));
            }
            let mut resp = CommandResponse::ok_status(st);
            resp.hardware_directive = Some(dir);
            Ok(resp)
        }
        CommandRequest::TriggerBiometricDuress {
            mut bio_hw_b64,
            mut hw_k0_b64,
            mut hw_k1_b64,
        } => {
            if !epoch_matches(expected_epoch) {
                bio_hw_b64.zeroize();
                if let Some(mut s) = hw_k0_b64.take() {
                    s.zeroize();
                }
                if let Some(mut s) = hw_k1_b64.take() {
                    s.zeroize();
                }
                return Ok(CommandResponse::err("zeroized_during_unlock"));
            }
            let bio_res = decode_key32(&bio_hw_b64);
            bio_hw_b64.zeroize();
            let mut hw_pair = decode_optional_hw_pair(&mut hw_k0_b64, &mut hw_k1_b64)?;
            let bio = match bio_res {
                Ok(b) => b,
                Err(e) => {
                    zeroize_opt_keys(&mut hw_pair);
                    return Err(e);
                }
            };
            let res = engine.trigger_biometric_duress_with_hw(*bio, hw_pair);
            zeroize_opt_keys(&mut hw_pair);
            let (st, dir) = res?;
            if !epoch_matches(expected_epoch) {
                engine.lock_and_zeroize();
                return Ok(CommandResponse::err("zeroized_during_unlock"));
            }
            let mut resp = CommandResponse::ok_status(st);
            resp.hardware_directive = Some(dir);
            Ok(resp)
        }
        CommandRequest::ConfirmDuressShred { mut op_id } => {
            if op_id.as_deref().is_none_or(str::is_empty) {
                if let Some(mut s) = op_id.take() {
                    s.zeroize();
                }
                return Ok(CommandResponse::err("duress_op_id_required"));
            }
            if !epoch_matches(expected_epoch) {
                if let Some(mut s) = op_id.take() {
                    s.zeroize();
                }
                return Ok(CommandResponse::err("zeroized_during_unlock"));
            }
            let res = engine.confirm_duress_shred_cancellable(op_id.as_deref(), &|| {
                !epoch_matches(expected_epoch)
            });
            if let Some(mut s) = op_id.take() {
                s.zeroize();
            }
            let st = res?;
            let installed_sid = engine.current_session_id();
            if !epoch_matches(expected_epoch) {
                if engine.current_session_id() == installed_sid {
                    engine.lock_and_zeroize();
                }
                return Ok(CommandResponse::err("zeroized_during_unlock"));
            }
            Ok(CommandResponse::ok_status(st))
        }
        CommandRequest::QuickDrop {
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            mut payload_b64,
        } => {
            let decoded = Zeroizing::new(b64_decode(&payload_b64)?);
            payload_b64.zeroize();
            let mime = if mime_type.is_empty() {
                default_mime_for(kind).to_owned()
            } else {
                mime_type
            };
            engine.quick_drop_locked(kind, title, subtitle, tags, mime, &decoded)?;
            Ok(CommandResponse::ok_status(engine.status()?))
        }
        CommandRequest::ListItems { query, kind } => {
            let items = engine.list_items(&query, kind)?;
            let mut resp = CommandResponse::ok_status(engine.status()?);
            resp.items = Some(items);
            Ok(resp)
        }
        CommandRequest::PutItem {
            id,
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            mut payload_b64,
            source_delete_pending,
        } => {
            let start_epoch = expected_epoch.unwrap_or_else(current_wipe_epoch);
            if current_wipe_epoch() != start_epoch {
                payload_b64.zeroize();
                return Ok(CommandResponse::err("vault_locked_mid_operation"));
            }
            let decoded_res = b64_decode(&payload_b64);
            payload_b64.zeroize();
            let decoded = Zeroizing::new(decoded_res?);
            if current_wipe_epoch() != start_epoch {
                return Ok(CommandResponse::err("vault_locked_mid_operation"));
            }
            let mime = if mime_type.is_empty() {
                default_mime_for(kind).to_owned()
            } else {
                mime_type
            };
            let res = engine.put_item_with_options_durable(
                id.as_deref(),
                kind,
                title,
                subtitle,
                tags,
                mime,
                &decoded,
                source_delete_pending,
            );
            if current_wipe_epoch() != start_epoch {
                return Ok(CommandResponse::err("vault_locked_mid_operation"));
            }
            let (item, catalog_durable) = res?;
            let mut resp = CommandResponse::ok_status(engine.status()?);
            resp.item = Some(item);
            resp.catalog_durable = Some(catalog_durable);
            Ok(resp)
        }
        CommandRequest::GetItem { id } => {
            let (item, bytes) = engine.get_item_payload(&id)?;
            let mut resp = CommandResponse::ok_status(engine.status()?);
            resp.item = Some(item);
            resp.payload_b64 = Some(b64_encode(&bytes));
            Ok(resp)
        }
        CommandRequest::DeleteItem { mut id } => {
            let start_epoch = expected_epoch.unwrap_or_else(current_wipe_epoch);
            if current_wipe_epoch() != start_epoch {
                id.zeroize();
                return Ok(CommandResponse::err("vault_locked_mid_operation"));
            }
            let res = engine.delete_item(&id);
            id.zeroize();
            if current_wipe_epoch() != start_epoch {
                return Ok(CommandResponse::err("vault_locked_mid_operation"));
            }
            let chunks_shredded_cleanly = res?;
            let mut resp = CommandResponse::ok_status(engine.status()?);
            if !chunks_shredded_cleanly {
                resp.cleanup_incomplete = Some(true);
            }
            Ok(resp)
        }
        CommandRequest::DeleteItemIfUnchanged {
            mut id,
            mut expected_revision_tag,
        } => {
            let start_epoch = expected_epoch.unwrap_or_else(current_wipe_epoch);
            if current_wipe_epoch() != start_epoch {
                id.zeroize();
                expected_revision_tag.zeroize();
                return Ok(CommandResponse::err("vault_locked_mid_operation"));
            }
            let res = engine.delete_item_if_unchanged(&id, &expected_revision_tag);
            id.zeroize();
            expected_revision_tag.zeroize();
            if current_wipe_epoch() != start_epoch {
                return Ok(CommandResponse::err("vault_locked_mid_operation"));
            }
            match res {
                Ok(chunks_shredded_cleanly) => {
                    let mut resp = CommandResponse::ok_status(engine.status()?);
                    if !chunks_shredded_cleanly {
                        resp.cleanup_incomplete = Some(true);
                    }
                    Ok(resp)
                }
                Err(CoreError::InvalidInput(
                    code @ ("item_revision_changed" | "item_not_found"),
                )) => Ok(CommandResponse::err(code)),
                Err(err) => Err(err),
            }
        }
        CommandRequest::SetSourceDeletePending { mut id, pending } => {
            let start_epoch = expected_epoch.unwrap_or_else(current_wipe_epoch);
            if current_wipe_epoch() != start_epoch {
                id.zeroize();
                return Ok(CommandResponse::err("vault_locked_mid_operation"));
            }
            let res = engine.set_source_delete_pending(&id, pending);
            id.zeroize();
            if current_wipe_epoch() != start_epoch {
                return Ok(CommandResponse::err("vault_locked_mid_operation"));
            }
            let item = res?;
            let mut resp = CommandResponse::ok_status(engine.status()?);
            resp.item = Some(item);
            Ok(resp)
        }
        CommandRequest::ExportShvault {
            single_item_id,
            recipient_pq_pubkey_b64,
            mut export_passphrase,
        } => {
            let pass_ref = export_passphrase
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::as_bytes);
            let res = engine.export_pq_shvault(
                single_item_id.as_deref(),
                recipient_pq_pubkey_b64.as_deref(),
                pass_ref,
            );
            if let Some(mut ep) = export_passphrase.take() {
                ep.zeroize();
            }
            let archive = res?;
            let mut resp = CommandResponse::ok_status(engine.status()?);
            resp.archive_b64 = Some(b64_encode(&archive));
            Ok(resp)
        }
        CommandRequest::ImportShvault {
            mut archive_b64,
            mut export_passphrase,
        } => {
            let start_epoch = expected_epoch.unwrap_or_else(current_wipe_epoch);
            if current_wipe_epoch() != start_epoch {
                archive_b64.zeroize();
                if let Some(mut ep) = export_passphrase.take() {
                    ep.zeroize();
                }
                return Ok(CommandResponse::err("vault_locked_mid_operation"));
            }
            let raw_res = b64_decode(&archive_b64);
            archive_b64.zeroize();
            let raw = match raw_res {
                Ok(r) => Zeroizing::new(r),
                Err(err) => {
                    if let Some(mut ep) = export_passphrase.take() {
                        ep.zeroize();
                    }
                    return Err(err);
                }
            };
            if current_wipe_epoch() != start_epoch {
                if let Some(mut ep) = export_passphrase.take() {
                    ep.zeroize();
                }
                return Ok(CommandResponse::err("vault_locked_mid_operation"));
            }
            let pass_ref = export_passphrase
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::as_bytes);
            let res = engine.import_pq_shvault(&raw, pass_ref);
            if let Some(mut ep) = export_passphrase.take() {
                ep.zeroize();
            }
            if current_wipe_epoch() != start_epoch {
                return Ok(CommandResponse::err("vault_locked_mid_operation"));
            }
            let count = res?;
            let mut resp = CommandResponse::ok_status(engine.status()?);
            resp.imported_count = Some(count);
            Ok(resp)
        }
        CommandRequest::StreamPutBegin {
            id,
            kind,
            title,
            subtitle,
            tags,
            mime_type,
            source_delete_pending,
        } => {
            let mime = if mime_type.is_empty() {
                default_mime_for(kind).to_owned()
            } else {
                mime_type
            };
            let sid = engine.stream_put_begin_with_options(
                id.as_deref(),
                kind,
                title,
                subtitle,
                tags,
                mime,
                source_delete_pending,
            )?;
            let mut resp = CommandResponse::ok_status(engine.status()?);
            resp.stream_id = Some(sid);
            Ok(resp)
        }
        CommandRequest::QuickDropStreamBegin {
            kind,
            title,
            subtitle,
            tags,
            mime_type,
        } => {
            let mime = if mime_type.is_empty() {
                default_mime_for(kind).to_owned()
            } else {
                mime_type
            };
            let sid = engine.quick_drop_stream_begin(kind, title, subtitle, tags, mime)?;
            let mut resp = CommandResponse::ok_status(engine.status()?);
            resp.stream_id = Some(sid);
            Ok(resp)
        }
        CommandRequest::StreamFinish { mut stream_id } => {
            if !epoch_matches(expected_epoch) {
                stream_id.zeroize();
                return Ok(CommandResponse::err("zeroized_during_stream"));
            }
            let res = engine.stream_finish_with_digest_and_durability(&stream_id);
            stream_id.zeroize();
            let (item_opt, stream_b3, catalog_durable) = res?;
            if !epoch_matches(expected_epoch) {
                return Ok(CommandResponse::err("zeroized_during_stream"));
            }
            let mut resp = CommandResponse::ok_status(engine.status()?);
            resp.item = item_opt;
            resp.stream_blake3_hex = Some(stream_b3);
            resp.catalog_durable = catalog_durable;
            Ok(resp)
        }
        CommandRequest::StreamAbort { mut stream_id } => {
            let res = engine.stream_abort(&stream_id);
            stream_id.zeroize();
            res?;
            Ok(CommandResponse::ok_status(engine.status()?))
        }
        CommandRequest::GetItemMeta { mut id } => {
            let res = engine.get_item_meta(&id);
            id.zeroize();
            let (item, chunk_count, preview) = res?;
            let mut resp = CommandResponse::ok_status(engine.status()?);
            resp.item = Some(item);
            resp.chunk_count = Some(chunk_count);
            resp.preview_b64 = Some(b64_encode(&preview));
            Ok(resp)
        }
        CommandRequest::VerifyItemIntegrity { mut id } => {
            if !epoch_matches(expected_epoch) {
                id.zeroize();
                return Ok(CommandResponse::err("zeroized_during_verify"));
            }
            let res = engine.prepare_item_verification(&id);
            id.zeroize();
            let plan = res?;
            let blake3_hex = verify_prepared_item_blake3(&plan, || !epoch_matches(expected_epoch))?;
            if !epoch_matches(expected_epoch) {
                drop(plan);
                return Ok(CommandResponse::err("zeroized_during_verify"));
            }
            if engine.current_session_id() != Some(plan.owner_session_id) {
                drop(plan);
                return Err(CoreError::VaultLocked);
            }
            if !engine.item_matches_verification_plan(&plan) {
                drop(plan);
                return Ok(CommandResponse::err("item_modified_during_verify"));
            }
            let summary = plan.summary.clone();
            let chunk_count = plan.chunk_count();
            drop(plan);
            let mut resp = CommandResponse::ok_status(engine.status()?);
            resp.item = Some(summary);
            resp.chunk_count = Some(chunk_count);
            resp.blake3_hex = Some(blake3_hex);
            Ok(resp)
        }
    }
}

const fn default_mime_for(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Note => "text/markdown",
        ItemKind::Credential => "application/json",
        ItemKind::Photo => "image/jpeg",
        ItemKind::Document => "application/octet-stream",
    }
}

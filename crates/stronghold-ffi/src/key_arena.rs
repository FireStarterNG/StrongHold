//! OS-protected `16 KiB` (`512` × `32 B`) `KeyArena` (`mlock` + `MADV_DONTDUMP`) and async-signal-safe
//! fatal-signal (`SIGSEGV`, `SIGBUS`, `SIGABRT`) key-share wipe for `stronghold-ffi`.

#[cfg(unix)]
mod unix_impl {
    use core::cell::UnsafeCell;
    use core::sync::atomic::{
        AtomicBool, AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering, compiler_fence,
    };
    use std::sync::{Mutex, OnceLock, PoisonError};

    use stronghold_core::{
        KEY_ARENA_BYTES, KEY_ARENA_SLOT_BYTES, KEY_ARENA_SLOTS, KeyArenaProvider, active_key_arena,
        begin_key_arena_wipe, end_key_arena_wipe, register_key_arena_provider,
        wipe_active_key_arena, wipe_fallback_key_arena_signal_safe,
    };

    const BITMAP_WORDS: usize = KEY_ARENA_SLOTS / 64;
    const SIGNAL_SLOTS: usize = 3;

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const ANON_MAP_FLAG: libc::c_int = libc::MAP_ANON;
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    const ANON_MAP_FLAG: libc::c_int = libc::MAP_ANONYMOUS;

    type ArenaArray = [AtomicU8; KEY_ARENA_BYTES];

    struct PrevSigActionCell(UnsafeCell<libc::sigaction>);

    #[allow(unsafe_code)]
    impl PrevSigActionCell {
        const fn zeroed() -> Self {
            // SAFETY: `libc::sigaction` is a plain C POD structure valid when all-zero initialized.
            Self(UnsafeCell::new(unsafe { core::mem::zeroed() }))
        }
    }

    #[allow(unsafe_code)]
    // SAFETY: Writers serialize on `INSTALL_LOCK` and write strictly into the inactive buffer of
    // the 2-slot double buffer per signal before publishing `ACTIVE_PREV_SLOT[idx]` with `SeqCst`;
    // `fatal_signal_handler` only reads the published slot by value with `SeqCst` (`0` mutexes).
    unsafe impl Sync for PrevSigActionCell {}

    static ARENA_PTR: AtomicPtr<ArenaArray> = AtomicPtr::new(core::ptr::null_mut());
    static ARENA_MLOCKED: AtomicBool = AtomicBool::new(false);
    static ARENA_DONTDUMP: AtomicBool = AtomicBool::new(false);
    static INIT_ONCE: OnceLock<bool> = OnceLock::new();
    static INSTALL_LOCK: Mutex<()> = Mutex::new(());

    /// Double-buffered previous `libc::sigaction` per signal (`ACTIVE_PREV_SLOT`: `0` = unset,
    /// `1` = buffer `0`, `2` = buffer `1`).
    static PREV_SIGACTIONS: [[PrevSigActionCell; 2]; SIGNAL_SLOTS] =
        [const { [PrevSigActionCell::zeroed(), PrevSigActionCell::zeroed()] }; SIGNAL_SLOTS];
    static ACTIVE_PREV_SLOT: [AtomicUsize; SIGNAL_SLOTS] =
        [const { AtomicUsize::new(0) }; SIGNAL_SLOTS];
    static IN_SIGNAL_HANDLER: [AtomicBool; SIGNAL_SLOTS] =
        [const { AtomicBool::new(false) }; SIGNAL_SLOTS];

    /// Unix `mmap`-backed `KeyArenaProvider` (`&'static [AtomicU8; 16384]`, `0` `&mut` aliasing).
    pub struct UnixMmapKeyArena {
        bitmap: [AtomicU64; BITMAP_WORDS],
    }

    impl UnixMmapKeyArena {
        const fn new() -> Self {
            Self {
                bitmap: [const { AtomicU64::new(0) }; BITMAP_WORDS],
            }
        }

        #[allow(unsafe_code)]
        fn arena_bytes() -> Option<&'static ArenaArray> {
            let ptr = ARENA_PTR.load(Ordering::Acquire);
            if ptr.is_null() {
                None
            } else {
                // SAFETY: `ARENA_PTR` is set once to a never-unmapped `16,384 B` `MAP_PRIVATE | MAP_ANONYMOUS`
                // mapping zero-initialized by the kernel and accessed exclusively as shared `&[AtomicU8; 16384]`.
                Some(unsafe { &*ptr })
            }
        }
    }

    static UNIX_KEY_ARENA: UnixMmapKeyArena = UnixMmapKeyArena::new();

    impl KeyArenaProvider for UnixMmapKeyArena {
        fn allocate_slot(&self) -> Option<usize> {
            let _ = Self::arena_bytes()?;
            for (word_idx, word) in self.bitmap.iter().enumerate() {
                let mut cur = word.load(Ordering::Acquire);
                while cur != u64::MAX {
                    let bit = (!cur).trailing_zeros() as usize;
                    let mask = 1u64 << bit;
                    match word.compare_exchange_weak(
                        cur,
                        cur | mask,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return Some(word_idx * 64 + bit),
                        Err(actual) => cur = actual,
                    }
                }
            }
            None
        }

        fn write_slot(&self, slot_id: usize, share: &[u8; KEY_ARENA_SLOT_BYTES]) {
            if slot_id >= KEY_ARENA_SLOTS {
                return;
            }
            let Some(bytes) = Self::arena_bytes() else {
                return;
            };
            let start = slot_id * KEY_ARENA_SLOT_BYTES;
            for (cell, &b) in bytes[start..start + KEY_ARENA_SLOT_BYTES]
                .iter()
                .zip(share.iter())
            {
                cell.store(b, Ordering::SeqCst);
            }
        }

        fn read_slot(&self, slot_id: usize) -> [u8; KEY_ARENA_SLOT_BYTES] {
            let mut out = [0u8; KEY_ARENA_SLOT_BYTES];
            if slot_id >= KEY_ARENA_SLOTS {
                return out;
            }
            let Some(bytes) = Self::arena_bytes() else {
                return out;
            };
            let start = slot_id * KEY_ARENA_SLOT_BYTES;
            for (dst, cell) in out
                .iter_mut()
                .zip(bytes[start..start + KEY_ARENA_SLOT_BYTES].iter())
            {
                *dst = cell.load(Ordering::SeqCst);
            }
            out
        }

        fn zeroize_and_free_slot(&self, slot_id: usize) {
            if slot_id >= KEY_ARENA_SLOTS {
                return;
            }
            if let Some(bytes) = Self::arena_bytes() {
                let start = slot_id * KEY_ARENA_SLOT_BYTES;
                for cell in &bytes[start..start + KEY_ARENA_SLOT_BYTES] {
                    cell.store(0, Ordering::SeqCst);
                }
            }
            compiler_fence(Ordering::SeqCst);
            let word_idx = slot_id / 64;
            let bit = slot_id % 64;
            self.bitmap[word_idx].fetch_and(!(1u64 << bit), Ordering::Release);
        }

        fn wipe_all_slots(&self) {
            wipe_mmap_arena_signal_safe();
        }
    }

    const fn signal_slot_index(sig: libc::c_int) -> Option<usize> {
        match sig {
            libc::SIGSEGV => Some(0),
            libc::SIGBUS => Some(1),
            libc::SIGABRT => Some(2),
            _ => None,
        }
    }

    /// Async-signal-safe wipe of all `16,384` `AtomicU8` bytes inside the `mmap` `KeyArena`
    /// and fallback `KeyArena`, guarded by the `WIPE_GENERATION` / `WIPES_IN_PROGRESS` seqlock.
    #[allow(unsafe_code)]
    pub fn wipe_mmap_arena_signal_safe() {
        begin_key_arena_wipe();
        let ptr = ARENA_PTR.load(Ordering::SeqCst);
        if !ptr.is_null() {
            // SAFETY: `ptr` points to the process-lifetime `16,384 B` `[AtomicU8; 16384]` mapping.
            let bytes: &'static ArenaArray = unsafe { &*ptr };
            for cell in bytes {
                cell.store(0, Ordering::SeqCst);
            }
        }
        wipe_fallback_key_arena_signal_safe();
        compiler_fence(Ordering::SeqCst);
        end_key_arena_wipe();
    }

    #[allow(unsafe_code)]
    unsafe fn restore_default_and_reraise(sig: libc::c_int) {
        // SAFETY: `libc::sigaction` and `libc::sigemptyset` are POSIX async-signal-safe.
        let mut dfl: libc::sigaction = unsafe { core::mem::zeroed() };
        // SAFETY: Initializes `sa_mask` to an empty signal set.
        let _ = unsafe { libc::sigemptyset(&raw mut dfl.sa_mask) };
        dfl.sa_sigaction = libc::SIG_DFL;
        // SAFETY: Restores `SIG_DFL` for `sig` and re-raises `sig`.
        let _ = unsafe { libc::sigaction(sig, &raw const dfl, core::ptr::null_mut()) };
        // SAFETY: `libc::raise` is POSIX async-signal-safe.
        let _ = unsafe { libc::raise(sig) };
    }

    /// Async-signal-safe `SA_SIGINFO | SA_ONSTACK` fatal-signal handler (`0` heap allocations,
    /// `0` mutexes, `0` formatting/I/O).
    ///
    /// # Safety
    /// Invoked by the OS kernel upon `SIGSEGV`, `SIGBUS`, or `SIGABRT` delivery (or in signal tests)
    /// with valid or null `(info, ucontext)` pointers matching POSIX `SA_SIGINFO` conventions.
    #[allow(unsafe_code)]
    pub unsafe extern "C" fn fatal_signal_handler(
        sig: libc::c_int,
        info: *mut libc::siginfo_t,
        ucontext: *mut libc::c_void,
    ) {
        crate::dispatch::bump_wipe_epoch_signal_safe();
        wipe_mmap_arena_signal_safe();

        let Some(idx) = signal_slot_index(sig) else {
            // SAFETY: Unknown fatal signal falls back directly to `SIG_DFL` + `raise`.
            unsafe { restore_default_and_reraise(sig) };
            return;
        };

        // Guard against recursive re-entry if a chained handler faults again.
        if IN_SIGNAL_HANDLER[idx].swap(true, Ordering::SeqCst) {
            // SAFETY: Recursive fault falls back to `SIG_DFL` + `raise` without looping.
            unsafe { restore_default_and_reraise(sig) };
            return;
        }

        let slot_state = ACTIVE_PREV_SLOT[idx].load(Ordering::SeqCst);
        let self_fn = fatal_signal_handler as *const () as libc::sighandler_t;

        if slot_state == 1 || slot_state == 2 {
            // SAFETY: `slot_state - 1` selects the immutable published snapshot in `PREV_SIGACTIONS[idx]`.
            let prev = unsafe { *PREV_SIGACTIONS[idx][slot_state - 1].0.get() };
            let prev_fn = prev.sa_sigaction;

            if prev_fn == libc::SIG_IGN {
                // Honor `SIG_IGN`: neither invoke `SIG_IGN` as a function pointer nor reset to `SIG_DFL`.
                IN_SIGNAL_HANDLER[idx].store(false, Ordering::SeqCst);
                return;
            }

            if prev_fn != libc::SIG_DFL && prev_fn != self_fn {
                // Forward the previous action's `sa_mask` across chained handler execution.
                // SAFETY: Zeroed `sigset_t` populated by async-signal-safe `pthread_sigmask`.
                let mut saved_mask: libc::sigset_t = unsafe { core::mem::zeroed() };
                // SAFETY: `pthread_sigmask` is POSIX async-signal-safe.
                let mask_applied = unsafe {
                    libc::pthread_sigmask(
                        libc::SIG_BLOCK,
                        &raw const prev.sa_mask,
                        &raw mut saved_mask,
                    )
                } == 0;

                if (prev.sa_flags & libc::SA_SIGINFO) != 0 {
                    type SigInfoFn =
                        unsafe extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void);
                    // SAFETY: `prev_fn` was recorded from an installed `SA_SIGINFO` `sigaction`.
                    let chained: SigInfoFn = unsafe { core::mem::transmute(prev_fn) };
                    // SAFETY: Forwards exact `(sig, info, ucontext)` tuple to the previous handler.
                    unsafe { chained(sig, info, ucontext) };
                } else {
                    type SigHandlerFn = unsafe extern "C" fn(libc::c_int);
                    // SAFETY: `prev_fn` was recorded from an installed non-`SA_SIGINFO` `sa_handler`.
                    let chained: SigHandlerFn = unsafe { core::mem::transmute(prev_fn) };
                    // SAFETY: Forwards `sig` to the previous handler.
                    unsafe { chained(sig) };
                }

                if mask_applied {
                    // SAFETY: Restores the signal mask saved prior to chaining `prev`.
                    let _ = unsafe {
                        libc::pthread_sigmask(
                            libc::SIG_SETMASK,
                            &raw const saved_mask,
                            core::ptr::null_mut(),
                        )
                    };
                }
                IN_SIGNAL_HANDLER[idx].store(false, Ordering::SeqCst);
                return;
            }
        }

        // SAFETY: No previous custom/ignored handler was installed; restore `SIG_DFL` and re-raise.
        unsafe { restore_default_and_reraise(sig) };
        IN_SIGNAL_HANDLER[idx].store(false, Ordering::SeqCst);
    }

    #[allow(unsafe_code)]
    fn install_fatal_signal_handlers() {
        let _guard = INSTALL_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let signals = [libc::SIGSEGV, libc::SIGBUS, libc::SIGABRT];
        let self_addr = fatal_signal_handler as *const () as libc::sighandler_t;

        for (idx, &sig) in signals.iter().enumerate() {
            let cur_state = ACTIVE_PREV_SLOT[idx].load(Ordering::SeqCst);
            let mut next_buf = usize::from(cur_state == 1);

            // Pre-populate `PREV_SIGACTIONS` atomically before installing `act` so a
            // concurrent signal on another thread never observes uninitialized chaining state.
            // SAFETY: Zeroed `sigaction` populated by `libc::sigaction(sig, NULL, &mut queried)`.
            let mut queried: libc::sigaction = unsafe { core::mem::zeroed() };
            // SAFETY: Query-only `sigaction` call (`act == NULL`).
            let queried_ok = unsafe { libc::sigaction(sig, core::ptr::null(), &raw mut queried) }
                == 0
                && queried.sa_sigaction != self_addr;
            if queried_ok {
                // SAFETY: `next_buf` is the inactive buffer while `_guard` serializes installers.
                unsafe { *PREV_SIGACTIONS[idx][next_buf].0.get() = queried };
                ACTIVE_PREV_SLOT[idx].store(next_buf + 1, Ordering::SeqCst);
                next_buf = 1 - next_buf;
            }

            // SAFETY: Zeroed `sigaction` with `sigemptyset(&mut act.sa_mask)`.
            let mut act: libc::sigaction = unsafe { core::mem::zeroed() };
            if queried_ok
                && queried.sa_sigaction != libc::SIG_DFL
                && queried.sa_sigaction != libc::SIG_IGN
            {
                act.sa_mask = queried.sa_mask;
            } else {
                // SAFETY: Initializes `act.sa_mask`.
                let _ = unsafe { libc::sigemptyset(&raw mut act.sa_mask) };
            }
            act.sa_sigaction = self_addr;
            act.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;

            // SAFETY: `actual_prev` receives the exact replaced `sigaction` from the kernel.
            let mut actual_prev: libc::sigaction = unsafe { core::mem::zeroed() };
            // SAFETY: Installs `fatal_signal_handler` for `sig`.
            if unsafe { libc::sigaction(sig, &raw const act, &raw mut actual_prev) } == 0
                && actual_prev.sa_sigaction != self_addr
            {
                // SAFETY: `next_buf` is currently inactive while `_guard` serializes installers.
                unsafe { *PREV_SIGACTIONS[idx][next_buf].0.get() = actual_prev };
                ACTIVE_PREV_SLOT[idx].store(next_buf + 1, Ordering::SeqCst);
            }
        }
    }

    /// Initializes the `16 KiB` `mmap` `KeyArena`, applies best-effort `mlock` + `MADV_DONTDUMP`,
    /// registers the arena with `stronghold-core`, and installs async-signal-safe fatal-signal hooks
    /// (even if `mmap` fails and falls back to `FALLBACK_KEY_ARENA`).
    #[allow(unsafe_code)]
    pub fn ensure_initialized() -> bool {
        *INIT_ONCE.get_or_init(|| {
            // SAFETY: Anonymous private `16,384 B` mapping (`PROT_READ | PROT_WRITE`).
            let raw = unsafe {
                libc::mmap(
                    core::ptr::null_mut(),
                    KEY_ARENA_BYTES,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | ANON_MAP_FLAG,
                    -1,
                    0,
                )
            };
            if raw == libc::MAP_FAILED || raw.is_null() {
                ARENA_MLOCKED.store(false, Ordering::Release);
                ARENA_DONTDUMP.store(false, Ordering::Release);
                install_fatal_signal_handlers();
                return false;
            }

            // Best-effort virtual-memory page lock (never aborts on restricted `RLIMIT_MEMLOCK`).
            // SAFETY: `raw` is a valid `KEY_ARENA_BYTES` page-aligned mapping.
            let mlocked = unsafe { libc::mlock(raw, KEY_ARENA_BYTES) } == 0;
            ARENA_MLOCKED.store(mlocked, Ordering::Release);

            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                // Best-effort core-dump exclusion on Linux and Android kernels.
                // SAFETY: `raw` is a valid `KEY_ARENA_BYTES` page-aligned mapping.
                let dontdump =
                    unsafe { libc::madvise(raw, KEY_ARENA_BYTES, libc::MADV_DONTDUMP) } == 0;
                ARENA_DONTDUMP.store(dontdump, Ordering::Release);
            }

            ARENA_PTR.store(raw.cast::<ArenaArray>(), Ordering::SeqCst);
            register_key_arena_provider(&UNIX_KEY_ARENA);
            install_fatal_signal_handlers();
            true
        })
    }

    #[cfg(test)]
    pub fn reinstall_fatal_signal_handlers_for_test() {
        install_fatal_signal_handlers();
    }

    /// Atomically zeroes all `16,384` bytes in the `mmap` `KeyArena` (and fallback arena).
    pub fn wipe_all_key_arena_slots() {
        let _ = ensure_initialized();
        wipe_active_key_arena();
    }

    /// Diagnostic query reporting whether `libc::mlock` succeeded on the `16 KiB` `KeyArena`.
    #[must_use]
    pub fn is_mlocked() -> bool {
        let _ = ensure_initialized();
        ARENA_MLOCKED.load(Ordering::Acquire)
    }

    /// Diagnostic query reporting whether `MADV_DONTDUMP` succeeded (`linux` / `android`).
    #[must_use]
    pub fn is_dontdump() -> bool {
        let _ = ensure_initialized();
        ARENA_DONTDUMP.load(Ordering::Acquire)
    }

    /// Returns `true` if every byte across the active `KeyArena` (`mmap` or fallback) currently reads `0u8`.
    #[must_use]
    pub fn all_arena_bytes_zero() -> bool {
        let _ = ensure_initialized();
        if let Some(bytes) = UnixMmapKeyArena::arena_bytes() {
            bytes.iter().all(|cell| cell.load(Ordering::SeqCst) == 0)
        } else {
            let provider = active_key_arena();
            (0..KEY_ARENA_SLOTS).all(|slot| provider.read_slot(slot) == [0u8; KEY_ARENA_SLOT_BYTES])
        }
    }

    /// Reads the raw `32 B` share currently stored in `slot_id` inside the active `KeyArena`.
    #[must_use]
    pub fn read_raw_slot_bytes(slot_id: usize) -> [u8; KEY_ARENA_SLOT_BYTES] {
        let _ = ensure_initialized();
        active_key_arena().read_slot(slot_id)
    }
}

#[cfg(unix)]
pub use unix_impl::{
    UnixMmapKeyArena, all_arena_bytes_zero, ensure_initialized, fatal_signal_handler, is_dontdump,
    is_mlocked, read_raw_slot_bytes, wipe_all_key_arena_slots, wipe_mmap_arena_signal_safe,
};

#[cfg(all(unix, test))]
pub use unix_impl::reinstall_fatal_signal_handlers_for_test;

#[cfg(not(unix))]
mod non_unix_impl {
    use stronghold_core::{KEY_ARENA_SLOT_BYTES, active_key_arena, wipe_active_key_arena};

    pub fn ensure_initialized() -> bool {
        true
    }

    pub fn wipe_all_key_arena_slots() {
        wipe_active_key_arena();
    }

    #[must_use]
    pub fn is_mlocked() -> bool {
        false
    }

    #[must_use]
    pub fn is_dontdump() -> bool {
        false
    }

    #[must_use]
    pub fn all_arena_bytes_zero() -> bool {
        true
    }

    #[must_use]
    pub fn read_raw_slot_bytes(slot_id: usize) -> [u8; KEY_ARENA_SLOT_BYTES] {
        active_key_arena().read_slot(slot_id)
    }
}

#[cfg(not(unix))]
pub use non_unix_impl::{
    all_arena_bytes_zero, ensure_initialized, is_dontdump, is_mlocked, read_raw_slot_bytes,
    wipe_all_key_arena_slots,
};

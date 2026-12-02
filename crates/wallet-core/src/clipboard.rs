//! Leak-proof Windows clipboard handler with Win+V / Cloud Clipboard exclusion and 30s auto-wipe.
//!
//! Verified Win32 privacy formats (`VERIFICATION_LOG.md` Step 3):
//! - `ExcludeClipboardContentFromMonitorProcessing` = `DWORD(1)`
//! - `CanIncludeInClipboardHistory` = `DWORD(0)`
//! - `CanUploadToCloudClipboard` = `DWORD(0)`
//!
//! Combined with sequence-number verification (`GetClipboardSequenceNumber`) and an automatic
//! 30-second wipe timer so copied disposable Ghost Keys never persist in Windows Clipboard History
//! (`Win+V`), Microsoft Cloud Clipboard, or long-lived system clipboard memory.

use crate::error::WalletError;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroize;

/// Default automatic clipboard wipe timeout (30 seconds).
pub const DEFAULT_CLIPBOARD_WIPE_SECS: u64 = 30;

/// Win32 registered privacy format names.
pub const FORMAT_EXCLUDE_MONITOR: &str = "ExcludeClipboardContentFromMonitorProcessing";
pub const FORMAT_INCLUDE_HISTORY: &str = "CanIncludeInClipboardHistory";
pub const FORMAT_UPLOAD_CLOUD: &str = "CanUploadToCloudClipboard";

/// Exact required Win32 clipboard privacy formats and DWORD values set alongside every copied secret.
pub const REQUIRED_WIN32_PRIVACY_FLAGS: [(&str, u32); 3] = [
    (FORMAT_EXCLUDE_MONITOR, 1),
    (FORMAT_INCLUDE_HISTORY, 0),
    (FORMAT_UPLOAD_CLOUD, 0),
];

/// Receipt returned to the UI after safely placing a secret on the clipboard (contains ZERO secret text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardCopyReceipt {
    pub generation: u64,
    pub clipboard_history_blocked: bool,
    pub cloud_clipboard_blocked: bool,
    pub monitor_processing_excluded: bool,
    pub wipe_after_secs: u64,
    pub expires_at_unix: i64,
}

/// Active state snapshot of the secure clipboard controller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardStatus {
    pub active_secret_pending_wipe: bool,
    pub expires_at_unix: Option<i64>,
    pub privacy_flags_supported: bool,
}

#[derive(Debug, Default)]
struct ActiveSecretState {
    generation: u64,
    win32_sequence_number: Option<u32>,
    expires_at_unix: Option<i64>,
}

/// Thread-safe secure clipboard controller enforcing Windows privacy formats and auto-wipe.
#[derive(Clone)]
pub struct SecureClipboard {
    generation_counter: Arc<AtomicU64>,
    state: Arc<Mutex<ActiveSecretState>>,
    #[cfg(not(windows))]
    fallback_buffer: Arc<Mutex<String>>,
}

impl Default for SecureClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureClipboard {
    pub fn new() -> Self {
        Self {
            generation_counter: Arc::new(AtomicU64::new(0)),
            state: Arc::new(Mutex::new(ActiveSecretState::default())),
            #[cfg(not(windows))]
            fallback_buffer: Arc::new(Mutex::new(String::new())),
        }
    }

    /// Copies `secret_text` into the OS clipboard with Windows History/Cloud exclusion flags
    /// and schedules an automatic wipe after `ttl`.
    pub fn copy_secret_with_ttl(
        &self,
        secret_text: &str,
        ttl: Duration,
    ) -> Result<ClipboardCopyReceipt, WalletError> {
        let generation = self.generation_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let ttl_secs = ttl.as_secs().max(1);
        let expires_at_unix = Utc::now().timestamp() + ttl_secs as i64;

        #[cfg(windows)]
        let (seq_num, flags_applied) = {
            let seq = win32_impl::write_protected_secret(secret_text)?;
            (Some(seq), true)
        };

        #[cfg(not(windows))]
        let (seq_num, flags_applied) = {
            let mut guard = self
                .fallback_buffer
                .lock()
                .map_err(|_| WalletError::ClipboardFailed("clipboard mutex poisoned".to_string()))?;
            guard.zeroize();
            *guard = secret_text.to_string();
            (None, false)
        };

        {
            let mut st = self
                .state
                .lock()
                .map_err(|_| WalletError::ClipboardFailed("state mutex poisoned".to_string()))?;
            st.generation = generation;
            st.win32_sequence_number = seq_num;
            st.expires_at_unix = Some(expires_at_unix);
        }

        // Spawn dedicated lightweight auto-wipe timer thread (works with or without Tokio runtime).
        let controller = self.clone();
        std::thread::Builder::new()
            .name(format!("zk-clip-wipe-{generation}"))
            .spawn(move || {
                std::thread::sleep(ttl);
                let _ = controller.wipe_if_generation_matches(generation);
            })
            .map_err(|e| WalletError::ClipboardFailed(format!("failed to spawn wipe thread: {e}")))?;

        Ok(ClipboardCopyReceipt {
            generation,
            clipboard_history_blocked: flags_applied,
            cloud_clipboard_blocked: flags_applied,
            monitor_processing_excluded: flags_applied,
            wipe_after_secs: ttl_secs,
            expires_at_unix,
        })
    }

    /// Convenience wrapper using the mandatory 30-second auto-wipe duration.
    pub fn copy_secret_30s(&self, secret_text: &str) -> Result<ClipboardCopyReceipt, WalletError> {
        self.copy_secret_with_ttl(secret_text, Duration::from_secs(DEFAULT_CLIPBOARD_WIPE_SECS))
    }

    /// Immediately wipes the clipboard if our secret is still the current clipboard entry.
    pub fn wipe_now(&self) -> Result<bool, WalletError> {
        let expected_seq = {
            let mut st = self
                .state
                .lock()
                .map_err(|_| WalletError::ClipboardFailed("state mutex poisoned".to_string()))?;
            st.expires_at_unix = None;
            st.win32_sequence_number.take()
        };
        self.perform_wipe(expected_seq)
    }

    /// Returns whether a copied secret is currently pending automatic wipe.
    pub fn status(&self) -> ClipboardStatus {
        let now = Utc::now().timestamp();
        let active_expiry = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.expires_at_unix)
            .filter(|exp| *exp > now);

        ClipboardStatus {
            active_secret_pending_wipe: active_expiry.is_some(),
            expires_at_unix: active_expiry,
            privacy_flags_supported: cfg!(windows),
        }
    }

    fn wipe_if_generation_matches(&self, generation: u64) -> Result<bool, WalletError> {
        let expected_seq = {
            let mut st = self
                .state
                .lock()
                .map_err(|_| WalletError::ClipboardFailed("state mutex poisoned".to_string()))?;
            if st.generation != generation {
                return Ok(false);
            }
            st.expires_at_unix = None;
            st.win32_sequence_number.take()
        };
        self.perform_wipe(expected_seq)
    }

    fn perform_wipe(&self, expected_seq: Option<u32>) -> Result<bool, WalletError> {
        #[cfg(windows)]
        {
            if let Some(seq) = expected_seq {
                win32_impl::wipe_if_sequence_matches(seq)
            } else {
                Ok(false)
            }
        }
        #[cfg(not(windows))]
        {
            let _ = expected_seq;
            let mut guard = self
                .fallback_buffer
                .lock()
                .map_err(|_| WalletError::ClipboardFailed("clipboard mutex poisoned".to_string()))?;
            let had_data = !guard.is_empty();
            guard.zeroize();
            guard.clear();
            Ok(had_data)
        }
    }
}

/// Native Win32 clipboard implementation using `windows-sys`.
#[cfg(windows)]
pub mod win32_impl {
    use super::*;
    use std::ptr;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{GetLastError, GlobalFree, HWND};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
        IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, HWND_MESSAGE,
    };

    /// Standard Win32 `CF_UNICODETEXT` clipboard format ID.
    const CF_UNICODETEXT: u32 = 13;

    /// Process-wide lock preventing concurrent clipboard open collisions across threads/tests.
    fn clipboard_mutex() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    /// RAII guard for a hidden Win32 message-only window (`HWND_MESSAGE`) used as the
    /// clipboard owner. Passing `NULL` to `OpenClipboard` + `EmptyClipboard` sets owner to `NULL`
    /// and causes `SetClipboardData` to fail per Microsoft Win32 specifications.
    struct ClipboardOwnerWindow {
        hwnd: HWND,
    }

    impl ClipboardOwnerWindow {
        fn create() -> Result<Self, WalletError> {
            let class_name = to_wide_null("STATIC");
            let window_name = to_wide_null("ZKClipboardOwner");
            // SAFETY: Valid null-terminated UTF-16 strings; `HWND_MESSAGE` creates an invisible
            // message-only window owned by the calling thread.
            let hwnd = unsafe {
                CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    window_name.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null(),
                )
            };
            if hwnd.is_null() {
                let err = unsafe { GetLastError() };
                return Err(WalletError::ClipboardFailed(format!(
                    "CreateWindowExW(HWND_MESSAGE) failed (Win32 0x{err:08X})"
                )));
            }
            Ok(Self { hwnd })
        }
    }

    impl Drop for ClipboardOwnerWindow {
        fn drop(&mut self) {
            if !self.hwnd.is_null() {
                // SAFETY: `self.hwnd` was created on this thread via `CreateWindowExW`.
                unsafe {
                    DestroyWindow(self.hwnd);
                }
            }
        }
    }

    fn open_clipboard_with_retry(hwnd: HWND) -> Result<(), WalletError> {
        for _ in 0..15 {
            // SAFETY: `hwnd` is either a valid thread-owned `HWND` or NULL (for read-only inspect).
            if unsafe { OpenClipboard(hwnd) } != 0 {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: Reads thread-local Win32 error code.
        let err = unsafe { GetLastError() };
        Err(WalletError::ClipboardFailed(format!(
            "OpenClipboard failed after retries (Win32 0x{err:08X})"
        )))
    }

    fn register_format(name: &str) -> Result<u32, WalletError> {
        let wide = to_wide_null(name);
        // SAFETY: `wide` is a valid null-terminated UTF-16 buffer.
        let id = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
        if id == 0 {
            let err = unsafe { GetLastError() };
            return Err(WalletError::ClipboardFailed(format!(
                "RegisterClipboardFormatW({name}) failed (Win32 0x{err:08X})"
            )));
        }
        Ok(id)
    }

    /// Allocates movable Win32 global memory, writes `bytes`, and transfers ownership via `SetClipboardData`.
    unsafe fn set_clipboard_bytes(format_id: u32, bytes: &[u8]) -> Result<(), WalletError> {
        let h_mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
        if h_mem.is_null() {
            return Err(WalletError::ClipboardFailed(
                "GlobalAlloc returned null".to_string(),
            ));
        }
        let ptr_mem = GlobalLock(h_mem);
        if ptr_mem.is_null() {
            GlobalFree(h_mem);
            return Err(WalletError::ClipboardFailed(
                "GlobalLock returned null".to_string(),
            ));
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), ptr_mem as *mut u8, bytes.len());
        GlobalUnlock(h_mem);

        let handle = SetClipboardData(format_id, h_mem);
        if handle.is_null() {
            // Ownership was NOT transferred on failure, so we must free `h_mem`.
            GlobalFree(h_mem);
            let err = GetLastError();
            return Err(WalletError::ClipboardFailed(format!(
                "SetClipboardData(format={format_id}) failed (Win32 0x{err:08X})"
            )));
        }
        Ok(())
    }

    /// Writes `secret_text` with all 3 Windows Clipboard History / Cloud exclusion flags set.
    /// Returns the clipboard sequence number right after closing the clipboard.
    pub fn write_protected_secret(secret_text: &str) -> Result<u32, WalletError> {
        let _guard = clipboard_mutex()
            .lock()
            .map_err(|_| WalletError::ClipboardFailed("clipboard lock poisoned".to_string()))?;

        let mut registered_flags = Vec::with_capacity(REQUIRED_WIN32_PRIVACY_FLAGS.len());
        for (name, dword_val) in REQUIRED_WIN32_PRIVACY_FLAGS {
            registered_flags.push((register_format(name)?, dword_val));
        }

        let mut wide = to_wide_null(secret_text);
        let mut utf16_bytes = Vec::with_capacity(wide.len() * 2);
        for unit in &wide {
            utf16_bytes.extend_from_slice(&unit.to_le_bytes());
        }

        let owner = ClipboardOwnerWindow::create()?;
        open_clipboard_with_retry(owner.hwnd)?;

        let write_result = (|| -> Result<(), WalletError> {
            // SAFETY: Clipboard is currently open and owned by `owner.hwnd`.
            unsafe {
                if EmptyClipboard() == 0 {
                    let err = GetLastError();
                    return Err(WalletError::ClipboardFailed(format!(
                        "EmptyClipboard failed (Win32 0x{err:08X})"
                    )));
                }
                // Set privacy exclusion flags BEFORE/WITH the secret text so clipboard listeners
                // immediately observe exclusion flags in the same clipboard update transaction.
                for &(format_id, dword_val) in &registered_flags {
                    set_clipboard_bytes(format_id, &dword_val.to_le_bytes())?;
                }
                set_clipboard_bytes(CF_UNICODETEXT, &utf16_bytes)?;
            }
            Ok(())
        })();

        // Zeroize local temporary secret copies immediately before returning.
        wide.zeroize();
        utf16_bytes.zeroize();

        // SAFETY: Always balance `OpenClipboard` with `CloseClipboard`.
        unsafe {
            CloseClipboard();
        }
        write_result?;

        // SAFETY: Reads global clipboard sequence counter.
        Ok(unsafe { GetClipboardSequenceNumber() })
    }

    /// Empties the clipboard if and only if its sequence number still matches `expected_seq`.
    pub fn wipe_if_sequence_matches(expected_seq: u32) -> Result<bool, WalletError> {
        let _guard = clipboard_mutex()
            .lock()
            .map_err(|_| WalletError::ClipboardFailed("clipboard lock poisoned".to_string()))?;

        // SAFETY: Reads current global clipboard sequence number.
        let current_seq = unsafe { GetClipboardSequenceNumber() };
        if current_seq != expected_seq {
            return Ok(false);
        }

        let owner = ClipboardOwnerWindow::create()?;
        open_clipboard_with_retry(owner.hwnd)?;
        // SAFETY: Clipboard is currently open; empty and close atomically.
        let wiped = unsafe {
            let ok = EmptyClipboard() != 0;
            CloseClipboard();
            ok
        };
        Ok(wiped)
    }

    /// Snapshot of currently set Windows clipboard privacy flags + whether text is present.
    /// Used by adversarial verification tests on Windows.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ObservedClipboardFlags {
        pub has_unicode_text: bool,
        pub exclude_monitor: Option<u32>,
        pub include_history: Option<u32>,
        pub upload_cloud: Option<u32>,
    }

    /// Reads the current Win32 privacy flags from the live Windows clipboard (never reads raw secret text).
    pub fn inspect_privacy_flags() -> Result<ObservedClipboardFlags, WalletError> {
        let _guard = clipboard_mutex()
            .lock()
            .map_err(|_| WalletError::ClipboardFailed("clipboard lock poisoned".to_string()))?;

        let cf_exclude = register_format(FORMAT_EXCLUDE_MONITOR)?;
        let cf_history = register_format(FORMAT_INCLUDE_HISTORY)?;
        let cf_cloud = register_format(FORMAT_UPLOAD_CLOUD)?;

        open_clipboard_with_retry(ptr::null_mut())?;

        let read_dword = |format_id: u32| -> Option<u32> {
            // SAFETY: Clipboard is open; `GetClipboardData` returns a system-owned handle.
            unsafe {
                if IsClipboardFormatAvailable(format_id) == 0 {
                    return None;
                }
                let handle = GetClipboardData(format_id);
                if handle.is_null() {
                    return None;
                }
                let locked = GlobalLock(handle);
                if locked.is_null() {
                    return None;
                }
                let mut buf = [0u8; 4];
                ptr::copy_nonoverlapping(locked as *const u8, buf.as_mut_ptr(), 4);
                GlobalUnlock(handle);
                Some(u32::from_le_bytes(buf))
            }
        };

        // SAFETY: Clipboard is open.
        let has_unicode_text = unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) != 0 };
        let observed = ObservedClipboardFlags {
            has_unicode_text,
            exclude_monitor: read_dword(cf_exclude),
            include_history: read_dword(cf_history),
            upload_cloud: read_dword(cf_cloud),
        };

        // SAFETY: Balance `OpenClipboard`.
        unsafe {
            CloseClipboard();
        }
        Ok(observed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_win32_privacy_flags_match_microsoft_spec() {
        assert_eq!(
            REQUIRED_WIN32_PRIVACY_FLAGS,
            [
                ("ExcludeClipboardContentFromMonitorProcessing", 1),
                ("CanIncludeInClipboardHistory", 0),
                ("CanUploadToCloudClipboard", 0),
            ]
        );
    }

    #[test]
    fn wipe_if_generation_matches_ignores_stale_generation() {
        let clip = SecureClipboard::new();
        {
            let mut st = clip.state.lock().expect("lock");
            st.generation = 2;
            st.win32_sequence_number = Some(42);
            st.expires_at_unix = Some(Utc::now().timestamp() + 30);
        }
        // Stale timer for generation 1 must NOT wipe generation 2's active secret.
        let wiped = clip
            .wipe_if_generation_matches(1)
            .expect("stale check succeeds");
        assert!(!wiped);
        assert!(clip.status().active_secret_pending_wipe);
    }
}

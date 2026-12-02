//! Zero-TCP-port local OS IPC transport for the Zero-Key Chrome Companion Bridge.
//!
//! - **Windows (`#[cfg(windows)]`):** Uses Win32 `CreateNamedPipeW` with:
//!   1. `PIPE_REJECT_REMOTE_CLIENTS` (kernel blocks all SMB/network clients),
//!   2. `FILE_FLAG_FIRST_PIPE_INSTANCE` on initial server creation (prevents pre-creation pipe
//!      squatting / DACL hijacking by another local process),
//!   3. Explicit protected **Owner-only DACL** (`D:P(A;;GA;;;<CURRENT_USER_SID>)`) built from the
//!      current process token's `TokenUser` SID (`OpenProcessToken` + `GetTokenInformation` +
//!      `ConvertSidToStringSidW` + `ConvertStringSecurityDescriptorToSecurityDescriptorW`),
//!      denying `Everyone`, `Authenticated Users`, `Users`, `Anonymous`, and all other local accounts,
//!   4. Deterministic per-user pipe path `\\.\pipe\zk-wallet-os-<sha256(USER_SID)[..16]>`.
//! - **Unix (`#[cfg(unix)]`):** Uses a `0600` Unix Domain Socket inside a `0700` user runtime dir.
//! - **Zero localhost TCP/HTTP/WebSocket ports are ever opened.**

use crate::framing::{read_frame_async, write_frame_async, FramingError, MAX_IPC_FRAME_BYTES};
use sha2::{Digest, Sha256};
use std::io;
#[cfg(not(windows))]
use std::path::PathBuf;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

/// Default maximum concurrent pipe instances accepted by the local desktop IPC server.
pub const MAX_NAMED_PIPE_INSTANCES: u32 = 16;

/// Default per-frame IPC read/write timeout on a connected pipe stream.
/// Widened to 250s (`> DEFAULT_APPROVAL_TIMEOUT (120s) + DEFAULT_BROADCAST_TIMEOUT (120s) = 240s`)
/// so late desktop user approvals + 25s jitter + 90s Arti Tor broadcast never race the IPC timeout.
pub const IPC_IO_TIMEOUT: Duration = Duration::from_secs(250);

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC endpoint error: {0}")]
    Endpoint(String),

    #[error("IPC security/DACL initialization failed: {0}")]
    Security(String),

    #[error("IPC framing failed: {0}")]
    Framing(#[from] FramingError),

    #[error("IPC I/O failed: {0}")]
    Io(#[from] io::Error),

    #[error("IPC operation timed out")]
    Timeout,
}

/// Platform-native local IPC endpoint address (Windows Named Pipe or Unix Domain Socket path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcEndpoint {
    /// On Windows: `\\.\pipe\zk-wallet-os-...`; on Unix: `/tmp/.../zk-wallet-os.sock`.
    pub address: String,
}

impl IpcEndpoint {
    /// Returns the deterministic per-user default local IPC endpoint (zero TCP ports).
    pub fn default_for_current_user() -> Result<Self, IpcError> {
        #[cfg(windows)]
        {
            let sid = win32_pipe::current_user_sid_string()?;
            let mut hasher = Sha256::new();
            hasher.update(b"zk-wallet-os/v1/windows-pipe/");
            hasher.update(sid.as_bytes());
            let hash = hasher.finalize();
            let suffix = hex::encode(&hash[..8]);
            Ok(Self {
                address: format!(r"\\.\pipe\zk-wallet-os-{suffix}"),
            })
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let base = std::env::var("XDG_RUNTIME_DIR")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var("HOME")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                        .map(|h| PathBuf::from(h).join(".local").join("share"))
                })
                .ok_or_else(|| {
                    IpcError::Security(
                        "neither XDG_RUNTIME_DIR nor HOME is set; refusing world-writable /tmp IPC"
                            .to_string(),
                    )
                })?;
            let uid = std::fs::metadata("/proc/self")
                .or_else(|_| std::fs::metadata(&base))
                .map(|m| m.uid())
                .unwrap_or(0);
            let mut hasher = Sha256::new();
            hasher.update(b"zk-wallet-os/v1/unix-sock/");
            hasher.update(uid.to_le_bytes());
            let suffix = hex::encode(&hasher.finalize()[..8]);
            let path = base
                .join(format!("zk-wallet-os-{suffix}"))
                .join("bridge.sock");
            Ok(Self {
                address: path.to_string_lossy().to_string(),
            })
        }
    }

    /// Creates an explicit named pipe or socket endpoint (validated against TCP/URL strings).
    pub fn custom(address: impl Into<String>) -> Result<Self, IpcError> {
        let addr = address.into();
        #[cfg(windows)]
        {
            if !addr.starts_with(r"\\.\pipe\") || addr.len() <= r"\\.\pipe\".len() {
                return Err(IpcError::Endpoint(
                    "Windows IPC endpoint MUST be a local named pipe under \\\\.\\pipe\\"
                        .to_string(),
                ));
            }
            if addr.contains("..") || addr.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
                return Err(IpcError::Endpoint(
                    "Windows named pipe name contains forbidden characters".to_string(),
                ));
            }
        }
        #[cfg(not(windows))]
        {
            if addr.trim().is_empty() || addr.contains("://") {
                return Err(IpcError::Endpoint(
                    "Unix IPC endpoint must be a local filesystem socket path".to_string(),
                ));
            }
        }
        Ok(Self { address: addr })
    }

    #[cfg(not(windows))]
    pub fn as_path(&self) -> PathBuf {
        PathBuf::from(&self.address)
    }
}

/// Sends one 4-byte LE framed request over the local OS IPC channel and returns the framed response.
pub async fn send_framed_ipc_request(
    endpoint: &IpcEndpoint,
    request_payload: &[u8],
    max_frame_bytes: usize,
) -> Result<Vec<u8>, IpcError> {
    let mut stream = connect_client(endpoint).await?;
    exchange_framed_on_stream(&mut stream, request_payload, max_frame_bytes).await
}

pub async fn exchange_framed_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request_payload: &[u8],
    max_frame_bytes: usize,
) -> Result<Vec<u8>, IpcError> {
    let cap = max_frame_bytes.min(MAX_IPC_FRAME_BYTES);
    tokio::time::timeout(IPC_IO_TIMEOUT, async {
        write_frame_async(stream, request_payload, cap).await?;
        let resp = read_frame_async(stream, cap).await?;
        Ok::<Vec<u8>, IpcError>(resp)
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}

#[cfg(windows)]
pub use win32_pipe::{
    connect_client, create_secure_pipe_instance, current_user_sid_string, inspect_pipe_dacl_sddl,
    verify_pipe_owner_is_current_user, SecureIpcListener, SecureIpcStream,
};

#[cfg(unix)]
pub use unix_sock::{connect_client, SecureIpcListener, SecureIpcStream};

#[cfg(windows)]
mod win32_pipe {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, RawHandle};
    use std::ptr;
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_PIPE_BUSY,
        HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenAppContainerSid, TokenUser, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, TOKEN_APPCONTAINER_INFORMATION,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    pub type SecureIpcStream = NamedPipeServer;

    /// RAII guard for Win32 `LocalAlloc`-allocated pointers (freed via `LocalFree`).
    struct LocalFreeGuard(*mut c_void);
    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by a Win32 API documented to require `LocalFree`.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    /// RAII guard for Win32 kernel `HANDLE`s.
    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned valid Win32 handle.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0u16))
            .collect()
    }

    /// Reads the exact Windows SID string (`S-1-5-21-...`) of the current process token user.
    pub fn current_user_sid_string() -> Result<String, IpcError> {
        let mut token_handle: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `token_handle` receives an owned token.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(IpcError::Security(format!(
                "OpenProcessToken failed with Win32 error 0x{err:08X}"
            )));
        }
        let _token_guard = HandleGuard(token_handle);

        let mut needed: u32 = 0;
        // SAFETY: First call queries exact required buffer byte size.
        let _ = unsafe {
            GetTokenInformation(token_handle, TokenUser, ptr::null_mut(), 0, &mut needed)
        };
        let last_err = unsafe { GetLastError() };
        if needed == 0 || last_err != ERROR_INSUFFICIENT_BUFFER {
            return Err(IpcError::Security(format!(
                "GetTokenInformation size query failed (err=0x{last_err:08X}, needed={needed})"
            )));
        }

        // Align buffer properly to pointer alignment for `TOKEN_USER`.
        let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        let mut returned: u32 = 0;
        // SAFETY: `buf` is pointer-aligned and at least `needed` bytes long.
        let ok = unsafe {
            GetTokenInformation(
                token_handle,
                TokenUser,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut returned,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(IpcError::Security(format!(
                "GetTokenInformation(TokenUser) failed with Win32 error 0x{err:08X}"
            )));
        }

        // SAFETY: Buffer was filled with a valid `TOKEN_USER` structure by Windows.
        let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let user_sid = token_user.User.Sid;
        if user_sid.is_null() {
            return Err(IpcError::Security("TokenUser returned null SID".to_string()));
        }

        let mut wide_sid_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: `user_sid` points inside live `buf`; `wide_sid_ptr` is freed via `LocalFreeGuard`.
        let ok = unsafe { ConvertSidToStringSidW(user_sid, &mut wide_sid_ptr) };
        if ok == 0 || wide_sid_ptr.is_null() {
            let err = unsafe { GetLastError() };
            return Err(IpcError::Security(format!(
                "ConvertSidToStringSidW failed with Win32 error 0x{err:08X}"
            )));
        }
        let _sid_guard = LocalFreeGuard(wide_sid_ptr as *mut c_void);

        // SAFETY: `wide_sid_ptr` is a valid null-terminated UTF-16 string allocated by Windows.
        let sid_str = unsafe {
            let mut len = 0usize;
            while *wide_sid_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_sid_ptr, len);
            String::from_utf16(slice).map_err(|_| {
                IpcError::Security("Windows SID string contained invalid UTF-16".to_string())
            })?
        };
        if !sid_str.starts_with("S-1-") {
            return Err(IpcError::Security(format!(
                "unexpected Windows SID format: {sid_str}"
            )));
        }
        Ok(sid_str)
    }

    /// Reads the current process token's exact AppContainer SID (`S-1-15-2-...`) if and only if
    /// the current process is executing inside a Windows AppContainer (e.g., MSIX or sandbox).
    ///
    /// Returns `Ok(None)` in standard interactive Windows desktop sessions.
    pub fn current_app_container_sid_string() -> Result<Option<String>, IpcError> {
        let mut token_handle: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `token_handle` receives an owned token.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(IpcError::Security(format!(
                "OpenProcessToken failed with Win32 error 0x{err:08X}"
            )));
        }
        let _token_guard = HandleGuard(token_handle);

        let mut needed: u32 = 0;
        let _ = unsafe {
            GetTokenInformation(
                token_handle,
                TokenAppContainerSid,
                ptr::null_mut(),
                0,
                &mut needed,
            )
        };
        if needed == 0 {
            return Ok(None);
        }

        let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        let mut returned: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token_handle,
                TokenAppContainerSid,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut returned,
            )
        };
        if ok == 0 {
            return Ok(None);
        }

        // SAFETY: Buffer contains valid `TOKEN_APPCONTAINER_INFORMATION` returned by Windows.
        let ac_info = unsafe { &*(buf.as_ptr() as *const TOKEN_APPCONTAINER_INFORMATION) };
        let ac_sid = ac_info.TokenAppContainer;
        if ac_sid.is_null() {
            return Ok(None);
        }

        let mut wide_sid_ptr: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(ac_sid, &mut wide_sid_ptr) };
        if ok == 0 || wide_sid_ptr.is_null() {
            return Ok(None);
        }
        let _sid_guard = LocalFreeGuard(wide_sid_ptr as *mut c_void);

        let sid_str = unsafe {
            let mut len = 0usize;
            while *wide_sid_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_sid_ptr, len);
            String::from_utf16(slice).map_err(|_| {
                IpcError::Security("AppContainer SID contained invalid UTF-16".to_string())
            })?
        };
        if !sid_str.starts_with("S-1-15-2-") {
            return Err(IpcError::Security(format!(
                "unexpected AppContainer SID format: {sid_str}"
            )));
        }
        Ok(Some(sid_str))
    }

    /// Builds the strict protected Owner-only SDDL string granting GenericAll (`GA`) ONLY to the
    /// current Windows user SID (and, if this process itself runs inside a specific AppContainer,
    /// its own exact package SID — NEVER `AC` "All Application Packages") while blocking DACL
    /// inheritance (`D:P`).
    pub fn build_owner_only_sddl(
        user_sid: &str,
        own_app_container_sid: Option<&str>,
    ) -> Result<String, IpcError> {
        let valid_sid = |s: &str| {
            s.starts_with("S-1-")
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
        };
        if !valid_sid(user_sid) {
            return Err(IpcError::Security(
                "refusing to build SDDL from malformed user SID".to_string(),
            ));
        }
        // Protected DACL (`D:P`): denies Everyone (WD), Authenticated Users (AU), Builtin Users (BU),
        // Anonymous (AN), All Application Packages (AC), and all other local accounts.
        let mut sddl = format!("D:P(A;;GA;;;{user_sid})");
        if let Some(ac) = own_app_container_sid {
            if !valid_sid(ac) {
                return Err(IpcError::Security(
                    "refusing to build SDDL from malformed AppContainer SID".to_string(),
                ));
            }
            sddl.push_str(&format!("(A;;GA;;;{ac})"));
        }
        Ok(sddl)
    }

    /// Creates one Windows Named Pipe server instance hardened with:
    /// - `PIPE_REJECT_REMOTE_CLIENTS` (dwPipeMode)
    /// - `FILE_FLAG_FIRST_PIPE_INSTANCE` (dwOpenMode, when `first_instance == true`)
    /// - `FILE_FLAG_OVERLAPPED` (required for Tokio IOCP async I/O)
    /// - Explicit Owner-only protected DACL (`D:P(A;;GA;;;<USER_SID>)`) via `SECURITY_ATTRIBUTES`.
    pub fn create_secure_pipe_instance(
        pipe_name: &str,
        first_instance: bool,
    ) -> Result<NamedPipeServer, IpcError> {
        let user_sid = current_user_sid_string()?;
        let own_ac_sid = current_app_container_sid_string()?;
        let sddl = build_owner_only_sddl(&user_sid, own_ac_sid.as_deref())?;
        let sddl_wide = to_wide_null(&sddl);
        let pipe_wide = to_wide_null(pipe_name);

        let mut sd_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `sddl_wide` is null-terminated UTF-16; `sd_ptr` is freed via `LocalFreeGuard`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd_ptr.is_null() {
            let err = unsafe { GetLastError() };
            return Err(IpcError::Security(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: 0x{err:08X}"
            )));
        }
        let _sd_guard = LocalFreeGuard(sd_ptr);

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: 0, // Never leak IPC pipe handles into child processes!
        };

        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // `PIPE_REJECT_REMOTE_CLIENTS` belongs in `dwPipeMode` per Win32 `CreateNamedPipeW` spec.
        let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let sa_ptr = if first_instance {
            &sa as *const SECURITY_ATTRIBUTES
        } else {
            ptr::null()
        };

        // SAFETY: Valid null-terminated wide pipe name & live `SECURITY_ATTRIBUTES` pointing to
        // valid binary security descriptor for the synchronous duration of `CreateNamedPipeW`.
        let handle = unsafe {
            CreateNamedPipeW(
                pipe_wide.as_ptr(),
                open_mode,
                pipe_mode,
                MAX_NAMED_PIPE_INSTANCES,
                65_536,
                65_536,
                0,
                sa_ptr,
            )
        };

        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            let err = io::Error::last_os_error();
            return Err(IpcError::Io(err));
        }

        // SAFETY: `handle` is an owned, freshly created overlapped named pipe server handle.
        // Ownership transfers directly into `tokio::net::windows::named_pipe::NamedPipeServer`.
        let server = unsafe { NamedPipeServer::from_raw_handle(handle as RawHandle) }
            .map_err(IpcError::Io)?;
        Ok(server)
    }

    /// Queries the live kernel DACL SDDL string of an open Win32 Named Pipe handle
    /// (used by adversarial tests to verify Windows enforced our Owner-only DACL).
    pub fn inspect_pipe_dacl_sddl(handle: RawHandle) -> Result<String, IpcError> {
        let mut sd_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `handle` is an open kernel handle; `sd_ptr` is freed via `LocalFreeGuard`.
        let status = unsafe {
            GetSecurityInfo(
                handle as HANDLE,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd_ptr,
            )
        };
        if status != 0 || sd_ptr.is_null() {
            return Err(IpcError::Security(format!(
                "GetSecurityInfo failed with status 0x{status:08X}"
            )));
        }
        let _sd_guard = LocalFreeGuard(sd_ptr);

        let mut wide_sddl: *mut u16 = ptr::null_mut();
        // SAFETY: `sd_ptr` is a valid security descriptor; `wide_sddl` is freed via `LocalFreeGuard`.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd_ptr,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut wide_sddl,
                ptr::null_mut(),
            )
        };
        if ok == 0 || wide_sddl.is_null() {
            let err = unsafe { GetLastError() };
            return Err(IpcError::Security(format!(
                "ConvertSecurityDescriptorToStringSecurityDescriptorW failed: 0x{err:08X}"
            )));
        }
        let _sddl_guard = LocalFreeGuard(wide_sddl as *mut c_void);

        // SAFETY: `wide_sddl` is null-terminated UTF-16 allocated by Windows.
        let sddl = unsafe {
            let mut len = 0usize;
            while *wide_sddl.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_sddl, len);
            String::from_utf16(slice).map_err(|_| {
                IpcError::Security("kernel SDDL contained invalid UTF-16".to_string())
            })?
        };
        Ok(sddl)
    }

    /// Verifies that the kernel Owner SID of an opened Windows Named Pipe handle strictly equals
    /// the current Windows user's SID (defending against pre-startup pipe squatting / MITM by
    /// another local account before the Desktop Wallet OS starts).
    pub fn verify_pipe_owner_is_current_user(handle: RawHandle) -> Result<String, IpcError> {
        let expected_sid = current_user_sid_string()?;
        let mut owner_sid_ptr: *mut c_void = ptr::null_mut();
        let mut sd_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `handle` is an open Win32 kernel pipe handle; `sd_ptr` owns `owner_sid_ptr`
        // and is freed via `LocalFreeGuard` after `ConvertSidToStringSidW` completes.
        let status = unsafe {
            GetSecurityInfo(
                handle as HANDLE,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid_ptr,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd_ptr,
            )
        };
        if status != 0 || sd_ptr.is_null() || owner_sid_ptr.is_null() {
            return Err(IpcError::Security(format!(
                "GetSecurityInfo(OWNER_SECURITY_INFORMATION) failed with status 0x{status:08X}"
            )));
        }
        let _sd_guard = LocalFreeGuard(sd_ptr);

        let mut wide_sid_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: `owner_sid_ptr` points inside live `sd_ptr`; `wide_sid_ptr` is freed via `LocalFreeGuard`.
        let ok = unsafe { ConvertSidToStringSidW(owner_sid_ptr, &mut wide_sid_ptr) };
        if ok == 0 || wide_sid_ptr.is_null() {
            let err = unsafe { GetLastError() };
            return Err(IpcError::Security(format!(
                "ConvertSidToStringSidW(pipe owner) failed with Win32 error 0x{err:08X}"
            )));
        }
        let _sid_guard = LocalFreeGuard(wide_sid_ptr as *mut c_void);

        // SAFETY: `wide_sid_ptr` is a valid null-terminated UTF-16 string allocated by Windows.
        let owner_sid = unsafe {
            let mut len = 0usize;
            while *wide_sid_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_sid_ptr, len);
            String::from_utf16(slice).map_err(|_| {
                IpcError::Security("pipe owner SID contained invalid UTF-16".to_string())
            })?
        };

        if owner_sid != expected_sid {
            return Err(IpcError::Security(format!(
                "named pipe owner SID mismatch (possible pre-startup pipe squatting MITM): expected {expected_sid}, got {owner_sid}"
            )));
        }
        Ok(owner_sid)
    }

    /// Async Windows Named Pipe listener enforcing Owner-only DACL, `PIPE_REJECT_REMOTE_CLIENTS`,
    /// and `FILE_FLAG_FIRST_PIPE_INSTANCE` on initial bind.
    pub struct SecureIpcListener {
        endpoint: IpcEndpoint,
        next_server: Option<NamedPipeServer>,
    }

    impl SecureIpcListener {
        /// Creates the first instance of the hardened named pipe (fails immediately if hijacked).
        pub fn bind(endpoint: IpcEndpoint) -> Result<Self, IpcError> {
            let first = create_secure_pipe_instance(&endpoint.address, true)?;
            Ok(Self {
                endpoint,
                next_server: Some(first),
            })
        }

        pub fn endpoint(&self) -> &IpcEndpoint {
            &self.endpoint
        }

        /// Waits for the next local owner-authenticated client connection and immediately prepares
        /// the next hardened pipe instance so subsequent clients never stall.
        ///
        /// Takes ownership of the connected instance BEFORE attempting to pre-create the next
        /// instance so hitting `MAX_NAMED_PIPE_INSTANCES` can never trap a connected handle.
        pub async fn accept(&mut self) -> Result<SecureIpcStream, IpcError> {
            let server = match self.next_server.take() {
                Some(s) => s,
                None => create_secure_pipe_instance(&self.endpoint.address, false)?,
            };
            server.connect().await?;
            // Best-effort pre-create next listening instance; if temporarily at kernel cap,
            // leave `None` so the next `accept()` creates it after an active slot frees.
            self.next_server = create_secure_pipe_instance(&self.endpoint.address, false).ok();
            Ok(server)
        }
    }

    /// Connects a local client (the `zk-native-host` stdio shim) to the desktop's Named Pipe
    /// and verifies the pipe server's Windows Owner SID matches the current user BEFORE sending
    /// a single byte (anti-squatting MITM verification).
    pub async fn connect_client(endpoint: &IpcEndpoint) -> Result<NamedPipeClient, IpcError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            match ClientOptions::new().open(&endpoint.address) {
                Ok(client) => {
                    verify_pipe_owner_is_current_user(client.as_raw_handle())?;
                    return Ok(client);
                }
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(IpcError::Timeout);
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => return Err(IpcError::Io(e)),
            }
        }
    }
}

#[cfg(unix)]
mod unix_sock {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use tokio::net::{UnixListener, UnixStream};

    pub type SecureIpcStream = UnixStream;

    fn current_euid(reference_path: &std::path::Path) -> Result<u32, IpcError> {
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            return Ok(meta.uid());
        }
        std::fs::metadata(reference_path)
            .map(|m| m.uid())
            .map_err(IpcError::Io)
    }

    pub struct SecureIpcListener {
        endpoint: IpcEndpoint,
        listener: UnixListener,
        owner_uid: u32,
    }

    impl SecureIpcListener {
        pub fn bind(endpoint: IpcEndpoint) -> Result<Self, IpcError> {
            let path = endpoint.as_path();
            let parent = path.parent().ok_or_else(|| {
                IpcError::Endpoint("Unix socket path must have a parent directory".to_string())
            })?;
            if !parent.exists() {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            let parent_meta = std::fs::symlink_metadata(parent)?;
            if parent_meta.file_type().is_symlink() {
                return Err(IpcError::Security(
                    "refusing to bind Unix socket inside symlinked directory".to_string(),
                ));
            }
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            let owner_uid = current_euid(parent)?;
            if parent_meta.uid() != owner_uid {
                return Err(IpcError::Security(
                    "Unix socket parent directory is not owned by current user".to_string(),
                ));
            }
            if let Ok(meta) = std::fs::symlink_metadata(&path) {
                if meta.file_type().is_symlink() || meta.uid() != owner_uid {
                    return Err(IpcError::Security(
                        "refusing to replace symlink or foreign-owned Unix socket".to_string(),
                    ));
                }
                std::fs::remove_file(&path)?;
            }
            let listener = UnixListener::bind(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self {
                endpoint,
                listener,
                owner_uid,
            })
        }

        pub fn endpoint(&self) -> &IpcEndpoint {
            &self.endpoint
        }

        pub async fn accept(&mut self) -> Result<SecureIpcStream, IpcError> {
            let (stream, _addr) = self.listener.accept().await?;
            let cred = stream.peer_cred()?;
            if cred.uid() != self.owner_uid {
                return Err(IpcError::Security(
                    "rejected Unix IPC client with mismatched peer UID".to_string(),
                ));
            }
            Ok(stream)
        }
    }

    impl Drop for SecureIpcListener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.endpoint.as_path());
        }
    }

    pub async fn connect_client(endpoint: &IpcEndpoint) -> Result<UnixStream, IpcError> {
        let path = endpoint.as_path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(IpcError::Security(
                "refusing to connect to symlinked Unix IPC socket".to_string(),
            ));
        }
        let expected_uid = current_euid(&path)?;
        if meta.uid() != expected_uid {
            return Err(IpcError::Security(
                "refusing to connect to Unix IPC socket not owned by current user".to_string(),
            ));
        }
        let stream = UnixStream::connect(&path).await?;
        let cred = stream.peer_cred()?;
        if cred.uid() != expected_uid {
            return Err(IpcError::Security(
                "Unix IPC server peer UID does not match current user".to_string(),
            ));
        }
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use uuid::Uuid;

    #[test]
    fn default_endpoint_is_local_os_ipc_never_tcp() {
        let ep = IpcEndpoint::default_for_current_user().expect("default endpoint");
        assert!(!ep.address.contains("http://"));
        assert!(!ep.address.contains("ws://"));
        assert!(!ep.address.contains("127.0.0.1"));
        assert!(!ep.address.contains("localhost"));
        #[cfg(windows)]
        assert!(ep.address.starts_with(r"\\.\pipe\zk-wallet-os-"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn live_windows_named_pipe_enforces_owner_only_dacl_and_first_instance_anti_hijack() {
        use std::os::windows::io::AsRawHandle;

        let pipe_name = format!(r"\\.\pipe\zk-wallet-os-test-{}", Uuid::new_v4().simple());
        let endpoint = IpcEndpoint::custom(&pipe_name).expect("valid pipe");
        let user_sid = current_user_sid_string().expect("current user SID");

        // 1. Create first instance and inspect actual Windows kernel DACL on the live handle.
        let mut listener = SecureIpcListener::bind(endpoint.clone()).expect("bind secure pipe");
        let server_probe = create_secure_pipe_instance(&pipe_name, false).expect("second instance");
        let kernel_sddl = inspect_pipe_dacl_sddl(server_probe.as_raw_handle()).expect("read DACL");
        drop(server_probe);

        assert!(
            kernel_sddl.starts_with("D:P("),
            "kernel DACL must be protected (D:P), got: {kernel_sddl}"
        );
        assert!(
            kernel_sddl.contains(&user_sid),
            "kernel DACL must grant access to current user SID ({user_sid}), got: {kernel_sddl}"
        );
        for forbidden in ["WD)", "AU)", "BU)", "AN)", "BA)", "SY)", "AC)"] {
            assert!(
                !kernel_sddl.contains(forbidden),
                "kernel DACL MUST NOT grant access to {forbidden}, got: {kernel_sddl}"
            );
        }

        // 2. FILE_FLAG_FIRST_PIPE_INSTANCE MUST reject duplicate first-instance creation
        //    (defending against pipe squatting / DACL hijacking).
        let hijack_attempt = create_secure_pipe_instance(&pipe_name, true);
        assert!(
            hijack_attempt.is_err(),
            "duplicate FILE_FLAG_FIRST_PIPE_INSTANCE must fail with ERROR_ACCESS_DENIED"
        );

        // 3. Real end-to-end framed IPC roundtrip over the live Owner-only Windows Named Pipe.
        let server_task = tokio::spawn(async move {
            let mut conn = listener.accept().await.expect("accept");
            let req = read_frame_async(&mut conn, MAX_IPC_FRAME_BYTES)
                .await
                .expect("read req");
            assert_eq!(req, br#"{"ping":1}"#);
            write_frame_async(&mut conn, br#"{"pong":1}"#, MAX_IPC_FRAME_BYTES)
                .await
                .expect("write resp");
        });

        let resp = send_framed_ipc_request(&endpoint, br#"{"ping":1}"#, MAX_IPC_FRAME_BYTES)
            .await
            .expect("client roundtrip");
        assert_eq!(resp, br#"{"pong":1}"#);
        server_task.await.expect("server task");
    }
}

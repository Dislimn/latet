//! Optional Windows `Wintun` system-wide VPN adapter (strictly opt-in, default OFF).
//!
//! Security & OPSEC rules (Red-Team CRIT-1 & CRIT-2 hardened):
//! - Default wallet VPN traffic uses ZERO drivers and ZERO Administrator privileges (`gotatun` +
//!   `smoltcp` userspace networking). When `system_wide_wintun_enabled == false`, ZERO driver or
//!   OS network calls ever occur.
//! - `validate_wintun_dll_path` strictly validates local-drive paths BEFORE touching the OS
//!   filesystem — rejecting UNC/SMB (`\\server\share`), device paths (`\\?\`, `\\.\`), `..` parent
//!   traversal, ASCII control characters, non-`wintun.dll` filenames, symlinks, AND Windows
//!   `FILE_ATTRIBUTE_REPARSE_POINT` junctions on EVERY ancestor directory as well as the leaf file.
//! - **Honest Fail-Closed Gate (CRIT-1 / CRIT-2):**
//!   1. Upstream `wintun-bindings 0.7.40`'s `load_from_path` invokes `LoadLibraryW` (`DllMain`)
//!      BEFORE running `WinVerifyTrust`, creating an Administrator DLL-hijacking vulnerability if
//!      loaded from user-writable `%APPDATA%`.
//!   2. Creating a Wintun adapter without Win32 IP/default-route/DNS assignment, WFP kill-switch
//!      filters, and full bidirectional `gotatun` packet-ring forwarding would falsely report
//!      Chrome & trading terminals as VPN-protected while traffic leaks over clearnet.
//!
//!   Therefore, `WintunSystemWideAdapter::start` **refuses to load `wintun.dll` or create an
//!   unrouted adapter** and fails closed with an honest actionable message, while keeping LATET's
//!   zero-driver userspace `gotatun + smoltcp` wallet VPN 100% active.

use crate::NetPrivacyError;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

/// Honest availability report surfaced quietly in `Protected ▾`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WintunAvailabilityStatus {
    pub supported_platform: bool,
    pub dll_present: bool,
    pub dll_path: Option<String>,
    pub is_elevated_admin: bool,
    pub active: bool,
    pub detail: String,
}

/// Checks whether a filesystem path entry has the Windows `FILE_ATTRIBUTE_REPARSE_POINT` bit
/// (`0x0400`, covering NTFS junctions, directory symlinks, and file symlinks).
#[cfg(windows)]
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Strict syntactic & filesystem-safe local-drive validator for `wintun.dll`.
///
/// Rejects UNC/SMB paths, Win32 device namespaces, `..` traversal, control characters, symlinks,
/// NTFS junctions / reparse points on EVERY ancestor directory AND leaf file, and non-`wintun.dll`
/// filenames BEFORE any OS loader call or remote-share filesystem probe.
pub fn validate_wintun_dll_path(path: &Path) -> Result<PathBuf, NetPrivacyError> {
    let raw = path.to_str().ok_or_else(|| {
        NetPrivacyError::InvalidConfig("wintun.dll path must be valid UTF-8".to_string())
    })?;
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(NetPrivacyError::InvalidConfig(
            "wintun.dll path contains invalid or control characters".to_string(),
        ));
    }
    if raw.starts_with("\\\\") || raw.starts_with("//") {
        return Err(NetPrivacyError::InvalidConfig(
            "UNC/SMB network paths and Win32 device namespaces are strictly forbidden for wintun.dll"
                .to_string(),
        ));
    }
    if !path.is_absolute() {
        return Err(NetPrivacyError::InvalidConfig(
            "wintun.dll path must be an absolute local-drive path".to_string(),
        ));
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err(NetPrivacyError::InvalidConfig(
                    "parent directory traversal ('..') is forbidden in wintun.dll path".to_string(),
                ));
            }
            Component::Prefix(p) => {
                use std::path::Prefix;
                match p.kind() {
                    Prefix::Disk(_) => {}
                    _ => {
                        return Err(NetPrivacyError::InvalidConfig(
                            "only local drive letters (e.g. C:\\...) are permitted for wintun.dll"
                                .to_string(),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| NetPrivacyError::InvalidConfig("missing wintun.dll filename".to_string()))?;
    if !file_name.eq_ignore_ascii_case("wintun.dll") {
        return Err(NetPrivacyError::InvalidConfig(
            "system-wide Wintun DLL filename must be strictly 'wintun.dll'".to_string(),
        ));
    }

    // Verify EVERY ancestor directory (below root) is a real local directory with ZERO symlinks
    // or NTFS junctions (`FILE_ATTRIBUTE_REPARSE_POINT`).
    let mut cur = PathBuf::new();
    let comps: Vec<Component<'_>> = path.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        cur.push(comp.as_os_str());
        let is_root_only = matches!(comp, Component::Prefix(_) | Component::RootDir);
        if is_root_only {
            continue;
        }
        let is_leaf = idx + 1 == comps.len();
        let meta = std::fs::symlink_metadata(&cur).map_err(|_| {
            NetPrivacyError::InvalidConfig(
                "wintun.dll not found at expected local path (place signed WireGuard LLC wintun.dll in a non-junction local directory)"
                    .to_string(),
            )
        })?;
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            return Err(NetPrivacyError::InvalidConfig(
                "symlinks and NTFS junctions/reparse points are strictly forbidden along the wintun.dll path"
                    .to_string(),
            ));
        }
        if is_leaf {
            if !meta.file_type().is_file() {
                return Err(NetPrivacyError::InvalidConfig(
                    "wintun.dll must be a regular local file (directories/devices rejected)"
                        .to_string(),
                ));
            }
        } else if !meta.file_type().is_dir() {
            return Err(NetPrivacyError::InvalidConfig(
                "ancestor component in wintun.dll path is not a regular directory".to_string(),
            ));
        }
    }
    Ok(path.to_path_buf())
}

/// Checks whether the current process has Windows Administrator elevation (`TokenElevation`).
#[cfg(windows)]
pub fn is_current_process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is a valid out pointer.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 || token.is_null() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len: u32 = 0;
    // SAFETY: `token` is a valid process token opened with `TOKEN_QUERY`; buffer size matches `TOKEN_ELEVATION`.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    // SAFETY: Closes the handle opened by `OpenProcessToken`.
    unsafe {
        let _ = CloseHandle(token);
    }
    ok != 0 && elevation.TokenIsElevated != 0
}

#[cfg(not(windows))]
pub fn is_current_process_elevated() -> bool {
    false
}

/// Default local path where LATET checks for a user-installed signed `wintun.dll`.
pub fn default_wintun_dll_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("wintun").join("wintun.dll")
}

/// Non-destructive availability probe (NEVER loads `wintun.dll` and NEVER falsely claims
/// system-wide Chrome/terminal protection when full OS routing + WFP kill-switch are not active).
pub fn inspect_wintun_availability(
    app_data_dir: &Path,
    custom_dll_path: Option<&Path>,
    _active: bool,
) -> WintunAvailabilityStatus {
    #[cfg(not(windows))]
    {
        let _ = (app_data_dir, custom_dll_path);
        WintunAvailabilityStatus {
            supported_platform: false,
            dll_present: false,
            dll_path: None,
            is_elevated_admin: false,
            active: false,
            detail: "System-Wide Wintun mode is Windows-only; wallet traffic uses zero-driver userspace GotaTun + smoltcp."
                .to_string(),
        }
    }

    #[cfg(windows)]
    {
        let candidate = custom_dll_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| default_wintun_dll_path(app_data_dir));
        let elevated = is_current_process_elevated();
        let dll_present = validate_wintun_dll_path(&candidate).is_ok();
        let detail = "System-Wide Windows Wintun routing (covering Chrome & terminals) is gated off in this build until full Win32 WFP kill-switch + IP/DNS packet-ring forwarding + pre-load Authenticode verification ships. LATET's zero-driver userspace GotaTun + smoltcp VPN still protects 100% of in-app wallet traffic without Administrator privileges."
            .to_string();
        WintunAvailabilityStatus {
            supported_platform: true,
            dll_present,
            dll_path: Some(candidate.display().to_string()),
            is_elevated_admin: elevated,
            active: false,
            detail,
        }
    }
}

/// Optional Windows `Wintun` system-wide TUN adapter wrapper (strictly fail-closed in this build).
#[derive(Debug)]
pub struct WintunSystemWideAdapter {
    adapter_name: String,
}

impl WintunSystemWideAdapter {
    /// Fail-closed gate (Red-Team CRIT-1 & CRIT-2):
    /// Refuses to invoke `LoadLibraryW` before Authenticode verification or create an unrouted
    /// dummy TUN adapter that would mislead users into believing Chrome/terminals are VPN-protected.
    pub fn start(
        app_data_dir: &Path,
        custom_dll_path: Option<&Path>,
    ) -> Result<Self, NetPrivacyError> {
        let candidate = custom_dll_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| default_wintun_dll_path(app_data_dir));
        // Still run strict local path & reparse-point validation first so hostile paths are
        // rejected with their exact security error.
        let _validated = validate_wintun_dll_path(&candidate)?;
        Err(NetPrivacyError::FailClosedUnavailable {
            mode: crate::TransportMode::ZeroVpsMullvadTor,
            reason: "System-Wide Windows Wintun routing is intentionally disabled in this build (refusing unrouted adapter creation and pre-verification LoadLibraryW). Your wallet traffic remains 100% protected via zero-driver userspace GotaTun + smoltcp; use the official Mullvad VPN app if you also need system-wide Chrome/terminal tunneling."
                .to_string(),
        })
    }

    pub fn adapter_name(&self) -> &str {
        &self.adapter_name
    }
}

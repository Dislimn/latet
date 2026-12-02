//! Chrome Native Messaging Host manifest generator & user-scoped (`HKCU` / user dir) installer.
//!
//! Security rules:
//! - `allowed_origins` MUST strictly enumerate exact 32-character lowercase `[a-p]`
//!   Chrome Extension IDs — wildcards or arbitrary URLs are strictly rejected.
//! - Installation requires an existing absolute regular executable file for `zk-native-host`
//!   and operates strictly in user scope (`HKCU` on Windows, user home dir on Linux/macOS)
//!   with ZERO administrator elevation and ZERO open localhost TCP ports.

use crate::protocol::NATIVE_HOST_NAME;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

/// User-scoped Windows Registry key where Chrome discovers native messaging hosts (`HKCU`).
pub const CHROME_WINDOWS_HKCU_REGISTRY_PATH: &str =
    r"HKCU\Software\Google\Chrome\NativeMessagingHosts\org.zkwallet.bridge";

/// User-scoped Windows Registry key for Microsoft Edge native messaging hosts (`HKCU`).
pub const EDGE_WINDOWS_HKCU_REGISTRY_PATH: &str =
    r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\org.zkwallet.bridge";

/// User-scoped Windows Registry key for Brave Browser native messaging hosts (`HKCU`).
pub const BRAVE_WINDOWS_HKCU_REGISTRY_PATH: &str =
    r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\org.zkwallet.bridge";

const CHROME_HKCU_SUBKEY: &str = r"Software\Google\Chrome\NativeMessagingHosts\org.zkwallet.bridge";
const EDGE_HKCU_SUBKEY: &str = r"Software\Microsoft\Edge\NativeMessagingHosts\org.zkwallet.bridge";
const BRAVE_HKCU_SUBKEY: &str =
    r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\org.zkwallet.bridge";

/// Supported Chromium-family desktop browsers for user-scoped Native Messaging registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChromiumBrowserTarget {
    Chrome,
    Edge,
    Brave,
}

impl ChromiumBrowserTarget {
    pub const fn all() -> [Self; 3] {
        [Self::Chrome, Self::Edge, Self::Brave]
    }

    pub const fn windows_hkcu_subkey(self) -> &'static str {
        match self {
            Self::Chrome => CHROME_HKCU_SUBKEY,
            Self::Edge => EDGE_HKCU_SUBKEY,
            Self::Brave => BRAVE_HKCU_SUBKEY,
        }
    }

    pub const fn windows_hkcu_display_path(self) -> &'static str {
        match self {
            Self::Chrome => CHROME_WINDOWS_HKCU_REGISTRY_PATH,
            Self::Edge => EDGE_WINDOWS_HKCU_REGISTRY_PATH,
            Self::Brave => BRAVE_WINDOWS_HKCU_REGISTRY_PATH,
        }
    }
}

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("invalid Chrome extension ID '{0}': expected exactly 32 lowercase [a-p] characters")]
    InvalidExtensionId(String),

    #[error("at least one explicit Chrome extension ID is required in allowed_origins")]
    EmptyAllowedOrigins,

    #[error("native host executable path must be absolute")]
    NonAbsoluteExecutablePath,

    #[error("native host executable path contains forbidden control/NUL characters")]
    InvalidExecutablePathCharacters,

    #[error("native host executable not found at path: {0}")]
    ExecutableNotFound(PathBuf),

    #[error("native host executable path is not a regular file: {0}")]
    ExecutableNotAFile(PathBuf),

    #[error("manifest I/O failed: {0}")]
    Io(String),

    #[error("OS browser registration failed: {0}")]
    RegistrationFailed(String),
}

/// Exact JSON schema required by Chrome Native Messaging (`type: "stdio"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChromeNativeMessagingManifest {
    pub name: String,
    pub description: String,
    pub path: String,
    #[serde(rename = "type")]
    pub host_type: String,
    pub allowed_origins: Vec<String>,
}

/// Per-browser registration state returned by installation & status checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserRegistrationStatus {
    pub browser: ChromiumBrowserTarget,
    pub registration_location: String,
    pub registered: bool,
    pub registered_manifest_path: Option<String>,
    pub matches_expected_manifest: bool,
}

/// Full user-scoped Native Messaging host installation & verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeHostInstallStatus {
    pub manifest_path: String,
    pub manifest_exists: bool,
    pub manifest_valid: bool,
    pub host_executable_path: Option<String>,
    pub host_executable_exists: bool,
    pub allowed_origins: Vec<String>,
    pub browsers: Vec<BrowserRegistrationStatus>,
    pub installed: bool,
    pub error_detail: Option<String>,
}

/// Validates a Chrome Extension ID (exact 32 chars in `'a'..='p'`).
pub fn validate_chrome_extension_id(id: &str) -> Result<(), ManifestError> {
    if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(ManifestError::InvalidExtensionId(id.to_string()));
    }
    Ok(())
}

/// Returns the canonical `<app_data_dir>/native-host/org.zkwallet.bridge.json` manifest path.
pub fn manifest_file_path_in_data_dir(app_data_dir: &Path) -> PathBuf {
    app_data_dir
        .join("native-host")
        .join(format!("{NATIVE_HOST_NAME}.json"))
}

/// Attempts to locate the sibling `zk-native-host` executable next to the running desktop binary.
pub fn default_native_host_executable_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let bin_name = if cfg!(windows) {
        "zk-native-host.exe"
    } else {
        "zk-native-host"
    };
    let candidate = dir.join(bin_name);
    if fs::metadata(&candidate).is_ok_and(|m| m.is_file()) {
        Some(candidate)
    } else {
        None
    }
}

/// Syntactically validates a local filesystem path BEFORE any OS filesystem call:
/// - Must be valid UTF-8 (no lossy replacement) and non-empty.
/// - Must contain zero ASCII control characters (`< 0x20` or `0x7f`).
/// - Must be absolute with zero `..` parent traversal segments.
/// - On Windows, MUST use a local drive prefix (`Prefix::Disk`, e.g. `C:\...`) ONLY — rejecting
///   UNC/SMB network paths (`\\attacker\share`, `\\?\UNC\...`) and device paths (`\\.\...`) so
///   metadata checks can NEVER trigger outbound clearnet SMB (TCP 445) / NTLMv2 leaks.
pub fn validate_strict_local_file_path(path: &Path) -> Result<String, ManifestError> {
    let raw = path
        .to_str()
        .ok_or(ManifestError::InvalidExecutablePathCharacters)?;
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ManifestError::InvalidExecutablePathCharacters);
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(ManifestError::InvalidExecutablePathCharacters);
    }
    if !path.is_absolute() {
        return Err(ManifestError::NonAbsoluteExecutablePath);
    }
    let mut saw_windows_disk = false;
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                return Err(ManifestError::InvalidExecutablePathCharacters);
            }
            #[cfg(windows)]
            std::path::Component::Prefix(prefix) => {
                if !matches!(prefix.kind(), std::path::Prefix::Disk(_)) {
                    return Err(ManifestError::InvalidExecutablePathCharacters);
                }
                saw_windows_disk = true;
            }
            _ => {}
        }
    }
    #[cfg(windows)]
    if !saw_windows_disk {
        return Err(ManifestError::NonAbsoluteExecutablePath);
    }
    #[cfg(not(windows))]
    let _ = saw_windows_disk;
    Ok(raw.to_string())
}

/// Validates that `host_executable_path` is a strict local absolute path (no UNC/SMB, no control
/// chars, no `..`), exists on disk, is NOT a symlink/reparse point, and refers to a regular file.
pub fn validate_existing_host_executable(path: &Path) -> Result<PathBuf, ManifestError> {
    let _ = validate_strict_local_file_path(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ManifestError::ExecutableNotFound(path.to_path_buf())
        } else {
            ManifestError::Io(e.to_string())
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ManifestError::ExecutableNotAFile(path.to_path_buf()));
    }
    Ok(path.to_path_buf())
}

/// Constructs a locked-down Chrome Native Messaging Host manifest JSON bound strictly
/// to the given extension ID(s) and absolute local native host executable path.
pub fn build_chrome_native_manifest(
    host_executable_path: &Path,
    extension_ids: &[&str],
) -> Result<ChromeNativeMessagingManifest, ManifestError> {
    let path_str = validate_strict_local_file_path(host_executable_path)?;
    if extension_ids.is_empty() {
        return Err(ManifestError::EmptyAllowedOrigins);
    }

    let mut seen = BTreeSet::new();
    let mut allowed_origins = Vec::with_capacity(extension_ids.len());
    for id in extension_ids {
        validate_chrome_extension_id(id)?;
        if seen.insert(*id) {
            allowed_origins.push(format!("chrome-extension://{id}/"));
        }
    }

    Ok(ChromeNativeMessagingManifest {
        name: NATIVE_HOST_NAME.to_string(),
        description: "ZK Full-Privacy Solana Wallet OS — Zero-Key Chrome Companion Bridge"
            .to_string(),
        path: path_str,
        host_type: "stdio".to_string(),
        allowed_origins,
    })
}

/// Validates a parsed `ChromeNativeMessagingManifest` against every security rule.
pub fn validate_parsed_manifest(manifest: &ChromeNativeMessagingManifest) -> Result<(), ManifestError> {
    if manifest.name != NATIVE_HOST_NAME {
        return Err(ManifestError::RegistrationFailed(format!(
            "unexpected native host name '{}'",
            manifest.name
        )));
    }
    if manifest.host_type != "stdio" {
        return Err(ManifestError::RegistrationFailed(format!(
            "unsupported native host type '{}'",
            manifest.host_type
        )));
    }
    let _ = validate_strict_local_file_path(Path::new(&manifest.path))?;
    if manifest.allowed_origins.is_empty() {
        return Err(ManifestError::EmptyAllowedOrigins);
    }
    let mut seen = BTreeSet::new();
    for origin in &manifest.allowed_origins {
        let id = origin
            .strip_prefix("chrome-extension://")
            .and_then(|rest| rest.strip_suffix('/'))
            .ok_or_else(|| ManifestError::InvalidExtensionId(origin.clone()))?;
        validate_chrome_extension_id(id)?;
        if !seen.insert(id.to_string()) {
            return Err(ManifestError::RegistrationFailed(format!(
                "duplicate allowed_origin for extension '{id}'"
            )));
        }
    }
    Ok(())
}

/// Atomically writes `manifest` JSON to `manifest_path` using a unique temp file + `sync_all` +
/// atomic replace (`MoveFileExW` on Windows / `rename` on Unix).
pub fn write_manifest_file_atomic(
    manifest_path: &Path,
    manifest: &ChromeNativeMessagingManifest,
) -> Result<(), ManifestError> {
    let parent = manifest_path.parent().ok_or_else(|| {
        ManifestError::Io("manifest path must have a parent directory".to_string())
    })?;
    fs::create_dir_all(parent).map_err(|e| ManifestError::Io(e.to_string()))?;

    let encoded =
        serde_json::to_vec_pretty(manifest).map_err(|e| ManifestError::Io(e.to_string()))?;
    let tmp_path = parent.join(format!(".{NATIVE_HOST_NAME}.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> Result<(), ManifestError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| ManifestError::Io(e.to_string()))?;
        f.write_all(&encoded)
            .map_err(|e| ManifestError::Io(e.to_string()))?;
        f.flush().map_err(|e| ManifestError::Io(e.to_string()))?;
        f.sync_all()
            .map_err(|e| ManifestError::Io(e.to_string()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = atomic_replace_file(&tmp_path, manifest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Installs the Chrome Native Messaging Host manifest into `<app_data_dir>/native-host/org.zkwallet.bridge.json`
/// and registers it in user scope (`HKCU` on Windows; browser user dir on Linux/macOS) for `browsers`
/// (defaulting to `[Chrome]` when empty).
pub fn install_chrome_native_host(
    app_data_dir: &Path,
    host_executable_path: &Path,
    extension_ids: &[&str],
    browsers: &[ChromiumBrowserTarget],
) -> Result<NativeHostInstallStatus, ManifestError> {
    let validated_exe = validate_existing_host_executable(host_executable_path)?;
    let manifest = build_chrome_native_manifest(&validated_exe, extension_ids)?;
    let manifest_path = manifest_file_path_in_data_dir(app_data_dir);
    write_manifest_file_atomic(&manifest_path, &manifest)?;

    let targets: BTreeSet<ChromiumBrowserTarget> = if browsers.is_empty() {
        [ChromiumBrowserTarget::Chrome].into_iter().collect()
    } else {
        browsers.iter().copied().collect()
    };

    for browser in targets {
        register_browser_host(browser, &manifest_path, &manifest)?;
    }

    Ok(inspect_chrome_native_host_install_status(app_data_dir))
}

/// Inspects the current installation & OS registration status across Chrome, Edge, and Brave.
pub fn inspect_chrome_native_host_install_status(app_data_dir: &Path) -> NativeHostInstallStatus {
    let manifest_path = manifest_file_path_in_data_dir(app_data_dir);
    let manifest_path_str = manifest_path.to_string_lossy().to_string();
    let manifest_exists = fs::metadata(&manifest_path).is_ok_and(|m| m.is_file());

    let mut manifest_valid = false;
    let mut host_executable_path = None;
    let mut host_executable_exists = false;
    let mut allowed_origins = Vec::new();
    let mut error_detail = None;

    if manifest_exists {
        match fs::read(&manifest_path) {
            Ok(bytes) => match serde_json::from_slice::<ChromeNativeMessagingManifest>(&bytes) {
                Ok(parsed) => {
                    host_executable_path = Some(parsed.path.clone());
                    allowed_origins = parsed.allowed_origins.clone();
                    match validate_parsed_manifest(&parsed) {
                        Ok(()) => {
                            manifest_valid = true;
                            host_executable_exists = fs::symlink_metadata(Path::new(&parsed.path))
                                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
                        }
                        Err(e) => error_detail = Some(e.to_string()),
                    }
                }
                Err(e) => {
                    error_detail = Some(format!("malformed native host manifest JSON: {e}"));
                }
            },
            Err(e) => {
                error_detail = Some(format!("failed reading native host manifest: {e}"));
            }
        }
    }

    let browsers: Vec<BrowserRegistrationStatus> = ChromiumBrowserTarget::all()
        .into_iter()
        .map(|browser| inspect_browser_registration(browser, &manifest_path))
        .collect();

    let any_browser_matched = browsers.iter().any(|b| b.matches_expected_manifest);
    let installed = manifest_exists && manifest_valid && host_executable_exists && any_browser_matched;

    NativeHostInstallStatus {
        manifest_path: manifest_path_str,
        manifest_exists,
        manifest_valid,
        host_executable_path,
        host_executable_exists,
        allowed_origins,
        browsers,
        installed,
        error_detail,
    }
}

/// Removes user-scoped browser Native Messaging registrations for `browsers` (defaults to all
/// supported browsers when empty) and optionally deletes the local manifest JSON file when no
/// remaining browser registrations point to it.
pub fn uninstall_chrome_native_host(
    app_data_dir: &Path,
    browsers: &[ChromiumBrowserTarget],
    remove_manifest_file: bool,
) -> Result<NativeHostInstallStatus, ManifestError> {
    let targets: BTreeSet<ChromiumBrowserTarget> = if browsers.is_empty() {
        ChromiumBrowserTarget::all().into_iter().collect()
    } else {
        browsers.iter().copied().collect()
    };

    for browser in targets {
        unregister_browser_host(browser)?;
    }

    let manifest_path = manifest_file_path_in_data_dir(app_data_dir);
    if remove_manifest_file && manifest_path.exists() {
        let status_after_unreg = inspect_chrome_native_host_install_status(app_data_dir);
        let any_still_registered = status_after_unreg
            .browsers
            .iter()
            .any(|b| b.matches_expected_manifest);
        if !any_still_registered {
            if let Err(err) = fs::remove_file(&manifest_path) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    return Err(ManifestError::Io(format!(
                        "failed removing native host manifest {}: {err}",
                        manifest_path.display()
                    )));
                }
            }
        }
    }

    Ok(inspect_chrome_native_host_install_status(app_data_dir))
}

#[cfg(windows)]
fn register_browser_host(
    browser: ChromiumBrowserTarget,
    manifest_path: &Path,
    _manifest: &ChromeNativeMessagingManifest,
) -> Result<(), ManifestError> {
    let manifest_str = validate_strict_local_file_path(manifest_path)?;
    win32_registry::write_hkcu_default_string(browser.windows_hkcu_subkey(), &manifest_str)?;
    let read_back = win32_registry::read_hkcu_default_string(browser.windows_hkcu_subkey())?;
    if read_back.as_deref() != Some(manifest_str.as_str()) {
        return Err(ManifestError::RegistrationFailed(format!(
            "Windows HKCU readback mismatch for {}",
            browser.windows_hkcu_display_path()
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn unregister_browser_host(browser: ChromiumBrowserTarget) -> Result<(), ManifestError> {
    let _ = win32_registry::delete_hkcu_key(browser.windows_hkcu_subkey())?;
    Ok(())
}

#[cfg(windows)]
fn inspect_browser_registration(
    browser: ChromiumBrowserTarget,
    expected_manifest_path: &Path,
) -> BrowserRegistrationStatus {
    let expected = expected_manifest_path.to_string_lossy().to_string();
    let read = win32_registry::read_hkcu_default_string(browser.windows_hkcu_subkey())
        .ok()
        .flatten();
    let matches = read
        .as_deref()
        .is_some_and(|val| val.eq_ignore_ascii_case(&expected));
    BrowserRegistrationStatus {
        browser,
        registration_location: browser.windows_hkcu_display_path().to_string(),
        registered: read.is_some(),
        registered_manifest_path: read,
        matches_expected_manifest: matches,
    }
}

#[cfg(not(windows))]
fn unix_browser_manifest_path(browser: ChromiumBrowserTarget) -> Result<PathBuf, ManifestError> {
    let home = std::env::var("HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            ManifestError::RegistrationFailed("HOME environment variable is not set".to_string())
        })?;
    let file_name = format!("{NATIVE_HOST_NAME}.json");
    #[cfg(target_os = "macos")]
    let dir = match browser {
        ChromiumBrowserTarget::Chrome => home
            .join("Library")
            .join("Application Support")
            .join("Google")
            .join("Chrome")
            .join("NativeMessagingHosts"),
        ChromiumBrowserTarget::Edge => home
            .join("Library")
            .join("Application Support")
            .join("Microsoft Edge")
            .join("NativeMessagingHosts"),
        ChromiumBrowserTarget::Brave => home
            .join("Library")
            .join("Application Support")
            .join("BraveSoftware")
            .join("Brave-Browser")
            .join("NativeMessagingHosts"),
    };
    #[cfg(not(target_os = "macos"))]
    let dir = match browser {
        ChromiumBrowserTarget::Chrome => home
            .join(".config")
            .join("google-chrome")
            .join("NativeMessagingHosts"),
        ChromiumBrowserTarget::Edge => home
            .join(".config")
            .join("microsoft-edge")
            .join("NativeMessagingHosts"),
        ChromiumBrowserTarget::Brave => home
            .join(".config")
            .join("BraveSoftware")
            .join("Brave-Browser")
            .join("NativeMessagingHosts"),
    };
    Ok(dir.join(file_name))
}

#[cfg(not(windows))]
fn register_browser_host(
    browser: ChromiumBrowserTarget,
    _manifest_path: &Path,
    manifest: &ChromeNativeMessagingManifest,
) -> Result<(), ManifestError> {
    let target = unix_browser_manifest_path(browser)?;
    write_manifest_file_atomic(&target, manifest)
}

#[cfg(not(windows))]
fn unregister_browser_host(browser: ChromiumBrowserTarget) -> Result<(), ManifestError> {
    let target = unix_browser_manifest_path(browser)?;
    if target.exists() {
        fs::remove_file(&target).map_err(|e| ManifestError::Io(e.to_string()))?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn inspect_browser_registration(
    browser: ChromiumBrowserTarget,
    expected_manifest_path: &Path,
) -> BrowserRegistrationStatus {
    let Ok(target) = unix_browser_manifest_path(browser) else {
        return BrowserRegistrationStatus {
            browser,
            registration_location: "<HOME unset>".to_string(),
            registered: false,
            registered_manifest_path: None,
            matches_expected_manifest: false,
        };
    };
    let target_str = target.to_string_lossy().to_string();
    let registered = fs::metadata(&target).is_ok_and(|m| m.is_file());
    let matches = registered
        && fs::read(&target)
            .ok()
            .zip(fs::read(expected_manifest_path).ok())
            .is_some_and(|(a, b)| a == b);
    BrowserRegistrationStatus {
        browser,
        registration_location: target_str.clone(),
        registered,
        registered_manifest_path: registered.then_some(target_str),
        matches_expected_manifest: matches,
    }
}

#[cfg(windows)]
pub(crate) mod win32_registry {
    use super::ManifestError;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_EXPAND_SZ,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    /// Hard upper bound (64 KiB) on Windows Registry `(Default)` manifest path reads to prevent
    /// unbounded allocations or `u32` overflow from adversarial registry values.
    const MAX_REG_STRING_BYTES: u32 = 65_536;

    struct RegKeyGuard(HKEY);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned registry key opened by `RegCreateKeyExW` / `RegOpenKeyExW`.
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Result<Vec<u16>, ManifestError> {
        if s.contains('\0') {
            return Err(ManifestError::InvalidExecutablePathCharacters);
        }
        Ok(OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0u16))
            .collect())
    }

    /// Creates/opens `HKCU\<subkey>` (user-scoped, zero admin privileges) and writes its `(Default)`
    /// `REG_SZ` string value.
    pub fn write_hkcu_default_string(subkey: &str, value: &str) -> Result<(), ManifestError> {
        let subkey_wide = to_wide_null(subkey)?;
        let value_wide = to_wide_null(value)?;
        let value_bytes_len = u32::try_from(value_wide.len() * std::mem::size_of::<u16>())
            .map_err(|_| ManifestError::RegistrationFailed("registry value too large".to_string()))?;
        if value_bytes_len > MAX_REG_STRING_BYTES {
            return Err(ManifestError::RegistrationFailed(
                "registry value exceeds 64 KiB safety cap".to_string(),
            ));
        }

        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: All pointers reference valid null-terminated UTF-16 buffers that outlive the call.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_wide.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_QUERY_VALUE,
                ptr::null(),
                &mut hkey,
                ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS || hkey.is_null() {
            return Err(ManifestError::RegistrationFailed(format!(
                "RegCreateKeyExW(HKCU\\{subkey}) failed with Win32 status {status}"
            )));
        }
        let _guard = RegKeyGuard(hkey);

        // SAFETY: `hkey` is an open writable registry key; `value_wide` is null-terminated UTF-16.
        let set_status = unsafe {
            RegSetValueExW(
                hkey,
                ptr::null(),
                0,
                REG_SZ,
                value_wide.as_ptr() as *const u8,
                value_bytes_len,
            )
        };
        if set_status != ERROR_SUCCESS {
            return Err(ManifestError::RegistrationFailed(format!(
                "RegSetValueExW(HKCU\\{subkey}) failed with Win32 status {set_status}"
            )));
        }
        Ok(())
    }

    /// Reads the `(Default)` `REG_SZ` / `REG_EXPAND_SZ` string value of `HKCU\<subkey>`, returning
    /// `Ok(None)` if the key or value does not exist.
    pub fn read_hkcu_default_string(subkey: &str) -> Result<Option<String>, ManifestError> {
        let subkey_wide = to_wide_null(subkey)?;
        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: `subkey_wide` is null-terminated UTF-16; `hkey` receives owned handle on success.
        let open_status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey_wide.as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut hkey,
            )
        };
        if open_status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if open_status != ERROR_SUCCESS || hkey.is_null() {
            return Err(ManifestError::RegistrationFailed(format!(
                "RegOpenKeyExW(HKCU\\{subkey}) failed with Win32 status {open_status}"
            )));
        }
        let _guard = RegKeyGuard(hkey);

        let mut reg_type: u32 = 0;
        let mut byte_len: u32 = 0;
        // SAFETY: First call queries required buffer size in bytes.
        let size_status = unsafe {
            RegQueryValueExW(
                hkey,
                ptr::null(),
                ptr::null_mut(),
                &mut reg_type,
                ptr::null_mut(),
                &mut byte_len,
            )
        };
        if size_status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if size_status != ERROR_SUCCESS {
            return Err(ManifestError::RegistrationFailed(format!(
                "RegQueryValueExW size query failed with Win32 status {size_status}"
            )));
        }
        if (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) || byte_len == 0 {
            return Ok(None);
        }

        for _attempt in 0..3 {
            if byte_len > MAX_REG_STRING_BYTES {
                return Err(ManifestError::RegistrationFailed(format!(
                    "registry string length ({byte_len} bytes) exceeds {MAX_REG_STRING_BYTES}-byte safety cap"
                )));
            }
            let u16_len = (byte_len as usize).div_ceil(2);
            let mut buf = vec![0u16; u16_len];
            let mut actual_bytes = (buf.len() * 2) as u32;
            // SAFETY: `buf` is at least `byte_len` bytes long and aligned for UTF-16 `u16` writes.
            let read_status = unsafe {
                RegQueryValueExW(
                    hkey,
                    ptr::null(),
                    ptr::null_mut(),
                    &mut reg_type,
                    buf.as_mut_ptr() as *mut u8,
                    &mut actual_bytes,
                )
            };
            if read_status == ERROR_MORE_DATA {
                byte_len = actual_bytes;
                continue;
            }
            if read_status == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if read_status != ERROR_SUCCESS {
                return Err(ManifestError::RegistrationFailed(format!(
                    "RegQueryValueExW read failed with Win32 status {read_status}"
                )));
            }
            if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
                return Ok(None);
            }
            let words = (actual_bytes as usize) / 2;
            let slice = &buf[..words.min(buf.len())];
            let trimmed = match slice.iter().position(|&c| c == 0) {
                Some(pos) => &slice[..pos],
                None => slice,
            };
            let decoded = String::from_utf16(trimmed).map_err(|_| {
                ManifestError::RegistrationFailed(
                    "registry value contained invalid UTF-16".to_string(),
                )
            })?;
            return Ok(Some(decoded));
        }

        Err(ManifestError::RegistrationFailed(
            "registry value mutated concurrently beyond retry limit".to_string(),
        ))
    }

    /// Deletes `HKCU\<subkey>`, returning `Ok(false)` cleanly if the key does not exist.
    pub fn delete_hkcu_key(subkey: &str) -> Result<bool, ManifestError> {
        let subkey_wide = to_wide_null(subkey)?;
        // SAFETY: `subkey_wide` is a valid null-terminated UTF-16 string.
        let status = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, subkey_wide.as_ptr()) };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if status != ERROR_SUCCESS {
            return Err(ManifestError::RegistrationFailed(format!(
                "RegDeleteKeyW(HKCU\\{subkey}) failed with Win32 status {status}"
            )));
        }
        Ok(true)
    }
}

#[cfg(windows)]
fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), ManifestError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0u16)).collect()
    }

    let src_wide = to_wide_null(src.as_os_str());
    let dst_wide = to_wide_null(dst.as_os_str());
    // SAFETY: Both pointers reference valid null-terminated UTF-16 buffers that outlive the call.
    let ok = unsafe {
        MoveFileExW(
            src_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(ManifestError::Io(format!("MoveFileExW failed: {err}")));
    }
    Ok(())
}

#[cfg(not(windows))]
fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), ManifestError> {
    fs::rename(src, dst).map_err(|e| ManifestError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn manifest_enforces_exact_extension_id_and_absolute_path() {
        let exe = if cfg!(windows) {
            PathBuf::from(r"C:\Program Files\ZK Wallet OS\zk-native-host.exe")
        } else {
            PathBuf::from("/usr/local/bin/zk-native-host")
        };

        let m = build_chrome_native_manifest(&exe, &["abcdefghijklmnopabcdefghijklmnop"])
            .expect("valid manifest");
        assert_eq!(m.name, "org.zkwallet.bridge");
        assert_eq!(m.host_type, "stdio");
        assert_eq!(
            m.allowed_origins,
            vec!["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]
        );

        // Reject wildcards, non-[a-p] chars, wrong lengths, empty list, relative paths.
        assert!(build_chrome_native_manifest(&exe, &["*"]).is_err());
        assert!(
            build_chrome_native_manifest(&exe, &["zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"]).is_err()
        );
        assert!(build_chrome_native_manifest(&exe, &["abc"]).is_err());
        assert!(build_chrome_native_manifest(&exe, &[]).is_err());
        assert!(build_chrome_native_manifest(
            Path::new("relative/zk-native-host.exe"),
            &["abcdefghijklmnopabcdefghijklmnop"]
        )
        .is_err());
    }

    #[test]
    fn installer_rejects_missing_directory_or_relative_executable_and_writes_manifest_atomically() {
        let dir = tempdir().expect("tempdir");
        let missing_exe = dir.path().join("does-not-exist.exe");
        assert!(matches!(
            validate_existing_host_executable(&missing_exe),
            Err(ManifestError::ExecutableNotFound(_))
        ));
        assert!(matches!(
            validate_existing_host_executable(dir.path()),
            Err(ManifestError::ExecutableNotAFile(_))
        ));
        assert!(matches!(
            validate_existing_host_executable(Path::new("relative/zk-native-host.exe")),
            Err(ManifestError::NonAbsoluteExecutablePath)
        ));

        let fake_exe = dir.path().join("zk-native-host.exe");
        fs::write(&fake_exe, b"MZ-test-stub").expect("write stub");
        let valid_exe = validate_existing_host_executable(&fake_exe).expect("valid exe");
        let manifest = build_chrome_native_manifest(
            &valid_exe,
            &[
                "abcdefghijklmnopabcdefghijklmnop",
                "abcdefghijklmnopabcdefghijklmnop",
            ],
        )
        .expect("manifest");
        // Duplicates are deduplicated cleanly.
        assert_eq!(manifest.allowed_origins.len(), 1);

        let manifest_path = manifest_file_path_in_data_dir(dir.path());
        write_manifest_file_atomic(&manifest_path, &manifest).expect("atomic write");
        assert!(manifest_path.exists());
        let parsed: ChromeNativeMessagingManifest =
            serde_json::from_slice(&fs::read(&manifest_path).expect("read")).expect("json");
        assert_eq!(parsed, manifest);
        validate_parsed_manifest(&parsed).expect("valid parsed manifest");
    }

    #[cfg(windows)]
    #[test]
    fn windows_hkcu_registry_helper_roundtrips_and_cleans_up_scratch_subkey() {
        let nonce = Uuid::new_v4().simple().to_string();
        let parent_key = format!(r"Software\ZKWalletTest\{nonce}");
        let leaf_key = format!(r"{parent_key}\org.zkwallet.bridge");
        let expected_path = r"C:\Users\test\AppData\Roaming\ZK\native-host\org.zkwallet.bridge.json";

        // Ensure nonexistent key reads back as Ok(None) cleanly.
        assert_eq!(
            win32_registry::read_hkcu_default_string(&leaf_key).expect("initial read"),
            None
        );

        win32_registry::write_hkcu_default_string(&leaf_key, expected_path)
            .expect("write HKCU scratch key");
        let read_back = win32_registry::read_hkcu_default_string(&leaf_key)
            .expect("read HKCU scratch key");
        assert_eq!(read_back.as_deref(), Some(expected_path));

        // Clean up leaf, test parent, and root test container (if empty).
        assert!(win32_registry::delete_hkcu_key(&leaf_key).expect("delete leaf"));
        assert!(!win32_registry::delete_hkcu_key(&leaf_key).expect("idempotent second delete"));
        let _ = win32_registry::delete_hkcu_key(&parent_key);
        let _ = win32_registry::delete_hkcu_key(r"Software\ZKWalletTest");
        assert_eq!(
            win32_registry::read_hkcu_default_string(&leaf_key).expect("post-delete read"),
            None
        );
    }
}

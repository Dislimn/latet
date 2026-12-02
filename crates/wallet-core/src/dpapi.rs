//! OS-level key protection wrapping the vault's random device pepper.
//!
//! - On Windows (`#[cfg(windows)]`), wraps and unwraps secrets using real Win32 DPAPI
//!   (`CryptProtectData` / `CryptUnprotectData`) bound to the current Windows user account
//!   and machine, with `CRYPTPROTECT_UI_FORBIDDEN` and application-specific entropy.
//! - On other platforms, exposes the `OsKeyProtector` trait so macOS Keychain or
//!   Linux Secret Service adapters can plug in cleanly.

use crate::error::WalletError;
use zeroize::Zeroizing;

/// Application-specific domain entropy mixed into Windows DPAPI protection.
const DPAPI_DOMAIN_ENTROPY: &[u8] = b"ZK-Solana-Wallet-OS-Vault-DPAPI-v1";

/// Abstraction for binding a random vault `device_pepper` to the local OS user/machine.
pub trait OsKeyProtector: Send + Sync {
    /// Human-readable identifier stored in vault status diagnostics (e.g. `"windows-dpapi"`).
    fn backend_name(&self) -> &'static str;

    /// Protects plaintext secret bytes with OS-managed user/machine key wrapping.
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, WalletError>;

    /// Unprotects previously wrapped secret bytes, returning a zeroizing buffer.
    fn unprotect(&self, protected: &[u8]) -> Result<Zeroizing<Vec<u8>>, WalletError>;
}

/// Returns the default OS key protector for the current target platform.
pub fn default_os_key_protector() -> Box<dyn OsKeyProtector> {
    #[cfg(windows)]
    {
        Box::new(WindowsDpapiProtector)
    }
    #[cfg(not(windows))]
    {
        Box::new(FallbackSoftwareProtector)
    }
}

/// Real Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) protector.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsDpapiProtector;

#[cfg(windows)]
impl OsKeyProtector for WindowsDpapiProtector {
    fn backend_name(&self) -> &'static str {
        "windows-dpapi"
    }

    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, WalletError> {
        use std::ptr;
        use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
        use windows_sys::Win32::Security::Cryptography::{
            CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        let cb_in = u32::try_from(plaintext.len()).map_err(|_| {
            WalletError::OsKeyProtectionFailed("plaintext exceeds u32 DPAPI limit".to_string())
        })?;
        let cb_entropy = u32::try_from(DPAPI_DOMAIN_ENTROPY.len()).map_err(|_| {
            WalletError::OsKeyProtectionFailed("entropy exceeds u32 DPAPI limit".to_string())
        })?;

        let data_in = CRYPT_INTEGER_BLOB {
            cbData: cb_in,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let entropy = CRYPT_INTEGER_BLOB {
            cbData: cb_entropy,
            pbData: DPAPI_DOMAIN_ENTROPY.as_ptr() as *mut u8,
        };
        let mut data_out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: `data_in`, `entropy`, and `data_out` are valid stack structs pointing to
        // live immutable slices of exact declared lengths. `data_out.pbData` is freed via
        // `LocalFree` immediately after copying into owned memory.
        let ok = unsafe {
            CryptProtectData(
                &data_in,
                ptr::null(),
                &entropy,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };

        if ok == 0 {
            // SAFETY: `GetLastError` reads thread-local Win32 error state.
            let code = unsafe { GetLastError() };
            return Err(WalletError::OsKeyProtectionFailed(format!(
                "CryptProtectData failed with Win32 error 0x{code:08X}"
            )));
        }

        if data_out.pbData.is_null() || data_out.cbData == 0 {
            return Err(WalletError::OsKeyProtectionFailed(
                "CryptProtectData returned empty buffer".to_string(),
            ));
        }

        // SAFETY: Windows allocated `data_out.cbData` valid bytes at `data_out.pbData`.
        let out = unsafe {
            let slice = std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
            let vec = slice.to_vec();
            LocalFree(data_out.pbData as *mut core::ffi::c_void);
            vec
        };

        Ok(out)
    }

    fn unprotect(&self, protected: &[u8]) -> Result<Zeroizing<Vec<u8>>, WalletError> {
        use std::ptr;
        use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
        use windows_sys::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };
        use zeroize::Zeroize;

        let cb_in = u32::try_from(protected.len()).map_err(|_| {
            WalletError::OsKeyProtectionFailed("protected blob exceeds u32 limit".to_string())
        })?;
        let cb_entropy = u32::try_from(DPAPI_DOMAIN_ENTROPY.len()).map_err(|_| {
            WalletError::OsKeyProtectionFailed("entropy exceeds u32 DPAPI limit".to_string())
        })?;

        let data_in = CRYPT_INTEGER_BLOB {
            cbData: cb_in,
            pbData: protected.as_ptr() as *mut u8,
        };
        let entropy = CRYPT_INTEGER_BLOB {
            cbData: cb_entropy,
            pbData: DPAPI_DOMAIN_ENTROPY.as_ptr() as *mut u8,
        };
        let mut data_out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: Valid pointers & lengths; output buffer is zeroized and freed via `LocalFree`.
        let ok = unsafe {
            CryptUnprotectData(
                &data_in,
                ptr::null_mut(),
                &entropy,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };

        if ok == 0 {
            // SAFETY: Thread-local Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(WalletError::OsKeyProtectionFailed(format!(
                "CryptUnprotectData failed with Win32 error 0x{code:08X}"
            )));
        }

        if data_out.pbData.is_null() || data_out.cbData == 0 {
            return Err(WalletError::OsKeyProtectionFailed(
                "CryptUnprotectData returned empty buffer".to_string(),
            ));
        }

        // SAFETY: Windows allocated `data_out.cbData` mutable bytes at `data_out.pbData`.
        // We copy into a `Zeroizing<Vec<u8>>`, wipe Windows' heap allocation in place, then `LocalFree`.
        let out = unsafe {
            let slice =
                std::slice::from_raw_parts_mut(data_out.pbData, data_out.cbData as usize);
            let vec = Zeroizing::new(slice.to_vec());
            slice.zeroize();
            LocalFree(data_out.pbData as *mut core::ffi::c_void);
            vec
        };

        Ok(out)
    }
}

/// Non-Windows fallback adapter until macOS Keychain / Linux Secret Service bindings are added.
#[cfg(not(windows))]
#[derive(Debug, Default, Clone, Copy)]
pub struct FallbackSoftwareProtector;

#[cfg(not(windows))]
impl OsKeyProtector for FallbackSoftwareProtector {
    fn backend_name(&self) -> &'static str {
        "software-passthrough-non-windows"
    }

    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, WalletError> {
        let mut out = Vec::with_capacity(DPAPI_DOMAIN_ENTROPY.len() + plaintext.len());
        out.extend_from_slice(DPAPI_DOMAIN_ENTROPY);
        out.extend_from_slice(plaintext);
        Ok(out)
    }

    fn unprotect(&self, protected: &[u8]) -> Result<Zeroizing<Vec<u8>>, WalletError> {
        let rest = protected.strip_prefix(DPAPI_DOMAIN_ENTROPY).ok_or_else(|| {
            WalletError::OsKeyProtectionFailed("invalid software-protected blob".to_string())
        })?;
        Ok(Zeroizing::new(rest.to_vec()))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn real_windows_dpapi_roundtrip_and_tamper_rejection() {
        let dpapi = WindowsDpapiProtector;
        let secret = [0xA5u8; 32];
        let wrapped = dpapi.protect(&secret).expect("DPAPI protect must succeed");
        assert_ne!(wrapped.as_slice(), &secret);

        let unwrapped = dpapi.unprotect(&wrapped).expect("DPAPI unprotect must succeed");
        assert_eq!(unwrapped.as_slice(), &secret);

        let mut tampered = wrapped.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xFF;
        assert!(
            dpapi.unprotect(&tampered).is_err(),
            "tampered DPAPI blob must fail authentication"
        );
    }
}

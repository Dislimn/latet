//! Pinned SHA-256 integrity verification and atomic installation lifecycle for Privacy Cash
//! Circom artifacts (`transaction2.wasm` and `transaction2.zkey`).
//!
//! Security guarantees:
//! - Enforces exact byte size (`3,208,099` B / `16,461,496` B) AND streaming SHA-256 checksums
//!   against pinned Privacy Cash digests BEFORE any file is atomically moved into place.
//! - Uses RAII temp-file cleanup guards so any size overflow, I/O failure, or checksum mismatch
//!   deletes temporary staging files immediately without touching existing installed artifacts.
//! - Uses Win32 `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` on Windows.

use crate::ProverError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Canonical filename for Privacy Cash Circom WASM witness calculator.
pub const PRIVACY_CASH_WASM_FILENAME: &str = "transaction2.wasm";

/// Canonical filename for Privacy Cash SnarkJS Groth16 proving key.
pub const PRIVACY_CASH_ZKEY_FILENAME: &str = "transaction2.zkey";

/// Exact verified byte size of Privacy Cash `transaction2.wasm`
/// (verified identical across `Privacy-Cash/privacy-cash` and `Privacy-Cash/privacy-cash-sdk`).
pub const PRIVACY_CASH_WASM_EXACT_BYTES: u64 = 3_208_099;

/// Exact verified byte size of Privacy Cash `transaction2.zkey`
/// (verified identical across `Privacy-Cash/privacy-cash` and `Privacy-Cash/privacy-cash-sdk`).
pub const PRIVACY_CASH_ZKEY_EXACT_BYTES: u64 = 16_461_496;

/// Backward-compatible constants exposed to desktop UI telemetry.
pub const EXPECTED_WASM_APPROX_BYTES: u64 = PRIVACY_CASH_WASM_EXACT_BYTES;
pub const EXPECTED_ZKEY_APPROX_BYTES: u64 = PRIVACY_CASH_ZKEY_EXACT_BYTES;

/// Pinned SHA-256 digest of official Privacy Cash `transaction2.wasm`.
pub const PRIVACY_CASH_WASM_SHA256: &str =
    "a277631b7616c2c0bfd78a1648b069972ac6020e5509ae8f9bfc8772bdc70ec1";

/// Pinned SHA-256 digest of official Privacy Cash `transaction2.zkey`.
pub const PRIVACY_CASH_ZKEY_SHA256: &str =
    "4aa7aa5c1c28ed1f00fee84f49c1686f53210fd999ef7c8db6cfcd298af4e693";

/// Canonical pinned official Privacy Cash `transaction2.wasm` download URL
/// (`Privacy-Cash/privacy-cash-sdk@769e2b5e99f4c590d516054d829b80263f0e56c7`, verified HTTP 206
/// `Accept-Ranges: bytes` + bit-for-bit SHA-256 match with `PRIVACY_CASH_WASM_SHA256`).
pub const OFFICIAL_PRIVACY_CASH_WASM_URL: &str =
    "https://raw.githubusercontent.com/Privacy-Cash/privacy-cash-sdk/769e2b5e99f4c590d516054d829b80263f0e56c7/circuit2/transaction2.wasm";

/// Canonical pinned official Privacy Cash `transaction2.zkey` download URL
/// (`Privacy-Cash/privacy-cash-sdk@769e2b5e99f4c590d516054d829b80263f0e56c7`, verified HTTP 206
/// `Accept-Ranges: bytes` + bit-for-bit SHA-256 match with `PRIVACY_CASH_ZKEY_SHA256`).
pub const OFFICIAL_PRIVACY_CASH_ZKEY_URL: &str =
    "https://raw.githubusercontent.com/Privacy-Cash/privacy-cash-sdk/769e2b5e99f4c590d516054d829b80263f0e56c7/circuit2/transaction2.zkey";

/// Pinned local Circom artifact locations and mandatory SHA-256 checksums.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitArtifactManifest {
    pub wasm_path: PathBuf,
    pub wasm_sha256_hex: String,
    pub zkey_path: PathBuf,
    pub zkey_sha256_hex: String,
}

impl CircuitArtifactManifest {
    /// Constructs a manifest pinned to the exact verified Privacy Cash `transaction2` checksums.
    pub fn privacy_cash_pinned(wasm_path: impl Into<PathBuf>, zkey_path: impl Into<PathBuf>) -> Self {
        Self {
            wasm_path: wasm_path.into(),
            wasm_sha256_hex: PRIVACY_CASH_WASM_SHA256.to_string(),
            zkey_path: zkey_path.into(),
            zkey_sha256_hex: PRIVACY_CASH_ZKEY_SHA256.to_string(),
        }
    }
}

/// Pinned size + SHA-256 specification for a `(transaction2.wasm, transaction2.zkey)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitArtifactSpec {
    pub wasm_exact_bytes: u64,
    pub wasm_sha256_hex: String,
    pub zkey_exact_bytes: u64,
    pub zkey_sha256_hex: String,
}

impl CircuitArtifactSpec {
    /// Returns the production specification pinned to official Privacy Cash `transaction2` artifacts.
    pub fn privacy_cash_pinned() -> Self {
        Self {
            wasm_exact_bytes: PRIVACY_CASH_WASM_EXACT_BYTES,
            wasm_sha256_hex: PRIVACY_CASH_WASM_SHA256.to_string(),
            zkey_exact_bytes: PRIVACY_CASH_ZKEY_EXACT_BYTES,
            zkey_sha256_hex: PRIVACY_CASH_ZKEY_SHA256.to_string(),
        }
    }
}

/// Verification state of a single circuit artifact or the overall circuit pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitArtifactState {
    Ready,
    Missing,
    Corrupted,
}

/// Directory source from which verified circuit artifacts were resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitArtifactSource {
    AppDataDir,
    BundledResourceDir,
    None,
}

/// Structured inspection report for local Privacy Cash circuit artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitArtifactInspection {
    pub status: CircuitArtifactState,
    pub source: CircuitArtifactSource,
    pub circuits_dir: PathBuf,
    pub wasm_path: PathBuf,
    pub zkey_path: PathBuf,
    pub wasm_state: CircuitArtifactState,
    pub zkey_state: CircuitArtifactState,
    pub wasm_actual_bytes: Option<u64>,
    pub zkey_actual_bytes: Option<u64>,
    pub wasm_expected_bytes: u64,
    pub zkey_expected_bytes: u64,
    pub wasm_expected_sha256: String,
    pub zkey_expected_sha256: String,
    pub error_detail: Option<String>,
}

/// RAII staging handle for streaming a circuit artifact into a unique temporary file while
/// enforcing an exact byte cap and computing a streaming SHA-256 digest.
///
/// Automatically deletes the temporary file on drop unless `commit_to` succeeds.
pub struct StagedArtifactFile {
    temp_path: PathBuf,
    artifact_name: String,
    expected_bytes: u64,
    expected_sha256_hex: String,
    file: Option<File>,
    hasher: Sha256,
    written_bytes: u64,
    verified: bool,
    committed: bool,
}

fn validate_plain_artifact_name(artifact_name: &str) -> Result<(), ProverError> {
    if artifact_name.is_empty()
        || artifact_name == "."
        || artifact_name == ".."
        || artifact_name.contains('/')
        || artifact_name.contains('\\')
        || artifact_name.contains("..")
        || artifact_name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ProverError::Io(format!(
            "invalid artifact filename '{artifact_name}'"
        )));
    }
    Ok(())
}

/// Validates a local source artifact file path BEFORE touching the filesystem so Windows UNC/SMB
/// network paths (`\\attacker\share\...`) can NEVER trigger outbound clearnet TCP 445 traffic or
/// NTLMv2 leaks, and rejects control characters, non-UTF-8 paths, and parent-dir traversal (`..`).
pub fn validate_local_artifact_source_path(src_path: &Path) -> Result<(), ProverError> {
    let raw = src_path.to_str().ok_or_else(|| {
        ProverError::Io("source artifact path must be valid UTF-8".to_string())
    })?;
    if raw.trim().is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ProverError::Io(
            "source artifact path contains empty or forbidden control characters".to_string(),
        ));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(ProverError::Io(
            "network UNC/SMB paths are forbidden for local circuit artifacts".to_string(),
        ));
    }
    for comp in src_path.components() {
        match comp {
            std::path::Component::ParentDir => {
                return Err(ProverError::Io(
                    "parent directory traversal ('..') is forbidden in source artifact path"
                        .to_string(),
                ));
            }
            #[cfg(windows)]
            std::path::Component::Prefix(prefix)
                if !matches!(prefix.kind(), std::path::Prefix::Disk(_)) =>
            {
                return Err(ProverError::Io(
                    "only local drive-letter paths (e.g. C:\\...) are permitted for circuit artifacts (UNC/device paths forbidden)"
                        .to_string(),
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

impl StagedArtifactFile {
    /// Opens a fresh exclusive temporary file inside `circuits_dir` for streaming verification.
    pub fn begin(
        circuits_dir: &Path,
        artifact_name: &str,
        expected_bytes: u64,
        expected_sha256_hex: &str,
    ) -> Result<Self, ProverError> {
        validate_plain_artifact_name(artifact_name)?;
        fs::create_dir_all(circuits_dir).map_err(|e| ProverError::Io(e.to_string()))?;
        let temp_name = format!(".{artifact_name}.{}.tmp", Uuid::new_v4());
        let temp_path = circuits_dir.join(temp_name);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .map_err(|e| ProverError::Io(e.to_string()))?;

        Ok(Self {
            temp_path,
            artifact_name: artifact_name.to_string(),
            expected_bytes,
            expected_sha256_hex: expected_sha256_hex.to_ascii_lowercase(),
            file: Some(file),
            hasher: Sha256::new(),
            written_bytes: 0,
            verified: false,
            committed: false,
        })
    }

    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    pub fn written_bytes(&self) -> u64 {
        self.written_bytes
    }

    pub fn expected_bytes(&self) -> u64 {
        self.expected_bytes
    }

    /// Appends `chunk` to the staged temp file, enforcing `written + chunk.len() <= expected_bytes`
    /// BEFORE writing to disk (preventing unbounded disk-fill / OOM attacks).
    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), ProverError> {
        if self.verified || self.committed {
            return Err(ProverError::Io(
                "cannot write to an already finalized staged artifact".to_string(),
            ));
        }
        let next_total = self
            .written_bytes
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| ProverError::SizeMismatch {
                artifact: self.artifact_name.clone(),
                expected: self.expected_bytes,
                actual: u64::MAX,
            })?;
        if next_total > self.expected_bytes {
            return Err(ProverError::SizeMismatch {
                artifact: self.artifact_name.clone(),
                expected: self.expected_bytes,
                actual: next_total,
            });
        }
        if !chunk.is_empty() {
            let file = self.file.as_mut().ok_or_else(|| {
                ProverError::Io("staged artifact file handle already closed".to_string())
            })?;
            file.write_all(chunk)
                .map_err(|e| ProverError::Io(e.to_string()))?;
            self.hasher.update(chunk);
            self.written_bytes = next_total;
        }
        Ok(())
    }

    /// Streams all bytes from `src_path` in 64 KiB chunks into this staged temp file, aborting
    /// immediately if the source is a UNC/symlink/non-regular path or exceeds `expected_bytes`.
    pub fn stream_from_file(&mut self, src_path: &Path) -> Result<(), ProverError> {
        validate_local_artifact_source_path(src_path)?;
        let sym_meta = fs::symlink_metadata(src_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ProverError::MissingArtifact(src_path.to_path_buf())
            } else {
                ProverError::Io(e.to_string())
            }
        })?;
        if sym_meta.file_type().is_symlink() {
            return Err(ProverError::Io(format!(
                "symlinks/reparse points are forbidden for local circuit artifacts: {}",
                src_path.display()
            )));
        }
        if !sym_meta.is_file() {
            return Err(ProverError::Io(format!(
                "source artifact path is not a regular file: {}",
                src_path.display()
            )));
        }

        let mut reader = File::open(src_path).map_err(|e| ProverError::Io(e.to_string()))?;
        let open_meta = reader.metadata().map_err(|e| ProverError::Io(e.to_string()))?;
        if !open_meta.is_file() {
            return Err(ProverError::Io(format!(
                "opened source artifact is not a regular file: {}",
                src_path.display()
            )));
        }
        if open_meta.len() != self.expected_bytes {
            return Err(ProverError::SizeMismatch {
                artifact: self.artifact_name.clone(),
                expected: self.expected_bytes,
                actual: open_meta.len(),
            });
        }

        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| ProverError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            self.write_chunk(&buf[..n])?;
        }
        Ok(())
    }

    /// Flushes and closes the temp file handle, then verifies exact byte count AND streaming
    /// SHA-256 digest. If verification fails, `Drop` immediately removes the temp file.
    pub fn verify_ready_to_commit(&mut self) -> Result<(), ProverError> {
        if self.verified {
            return Ok(());
        }
        if let Some(mut file) = self.file.take() {
            file.flush().map_err(|e| ProverError::Io(e.to_string()))?;
            file.sync_all()
                .map_err(|e| ProverError::Io(e.to_string()))?;
            drop(file);
        }

        if self.written_bytes != self.expected_bytes {
            return Err(ProverError::SizeMismatch {
                artifact: self.artifact_name.clone(),
                expected: self.expected_bytes,
                actual: self.written_bytes,
            });
        }

        let actual_hex = hex::encode(self.hasher.clone().finalize());
        if !actual_hex.eq_ignore_ascii_case(&self.expected_sha256_hex) {
            return Err(ProverError::ChecksumMismatch {
                artifact: self.artifact_name.clone(),
                expected: self.expected_sha256_hex.clone(),
                actual: actual_hex,
            });
        }

        self.verified = true;
        Ok(())
    }

    /// Atomically moves this verified temp file into `final_path`.
    pub fn commit_to(mut self, final_path: &Path) -> Result<(), ProverError> {
        self.verify_ready_to_commit()?;
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent).map_err(|e| ProverError::Io(e.to_string()))?;
        }
        atomic_replace_file(&self.temp_path, final_path)?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for StagedArtifactFile {
    fn drop(&mut self) {
        // Close handle before attempting unlink (mandatory on Windows).
        let _ = self.file.take();
        if !self.committed {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

/// Manages local circuit artifact discovery (`<app_data_dir>/circuits/` with optional fallback
/// to Tauri's bundled `<resource_dir>/circuits/`) and fail-closed SHA-256-verified installation.
#[derive(Debug, Clone)]
pub struct CircuitArtifactManager {
    app_data_circuits_dir: PathBuf,
    bundled_resource_circuits_dir: Option<PathBuf>,
    spec: CircuitArtifactSpec,
}

impl CircuitArtifactManager {
    /// Creates a production artifact manager pinned to Privacy Cash's exact SHA-256 digests and sizes.
    pub fn privacy_cash_in_dirs(
        app_data_dir: impl AsRef<Path>,
        bundled_resource_dir: Option<&Path>,
    ) -> Self {
        Self::with_spec(
            app_data_dir,
            bundled_resource_dir,
            CircuitArtifactSpec::privacy_cash_pinned(),
        )
    }

    /// Creates a manager with an explicit `CircuitArtifactSpec` (useful for deterministic tests).
    pub fn with_spec(
        app_data_dir: impl AsRef<Path>,
        bundled_resource_dir: Option<&Path>,
        spec: CircuitArtifactSpec,
    ) -> Self {
        Self {
            app_data_circuits_dir: app_data_dir.as_ref().join("circuits"),
            bundled_resource_circuits_dir: bundled_resource_dir.map(|d| d.join("circuits")),
            spec,
        }
    }

    pub fn app_data_circuits_dir(&self) -> &Path {
        &self.app_data_circuits_dir
    }

    pub fn bundled_resource_circuits_dir(&self) -> Option<&Path> {
        self.bundled_resource_circuits_dir.as_deref()
    }

    pub fn spec(&self) -> &CircuitArtifactSpec {
        &self.spec
    }

    pub fn primary_wasm_path(&self) -> PathBuf {
        self.app_data_circuits_dir.join(PRIVACY_CASH_WASM_FILENAME)
    }

    pub fn primary_zkey_path(&self) -> PathBuf {
        self.app_data_circuits_dir.join(PRIVACY_CASH_ZKEY_FILENAME)
    }

    /// Inspects `<app_data_dir>/circuits/` first, falling back to `<resource_dir>/circuits/`
    /// when primary has neither artifact present.
    pub fn inspect(&self) -> CircuitArtifactInspection {
        let primary = inspect_dir(
            &self.app_data_circuits_dir,
            CircuitArtifactSource::AppDataDir,
            &self.spec,
        );
        let primary_completely_empty = primary.wasm_state == CircuitArtifactState::Missing
            && primary.zkey_state == CircuitArtifactState::Missing;

        if primary_completely_empty {
            if let Some(ref bundled_dir) = self.bundled_resource_circuits_dir {
                let bundled = inspect_dir(
                    bundled_dir,
                    CircuitArtifactSource::BundledResourceDir,
                    &self.spec,
                );
                if bundled.wasm_state != CircuitArtifactState::Missing
                    || bundled.zkey_state != CircuitArtifactState::Missing
                {
                    return bundled;
                }
            }
            return CircuitArtifactInspection {
                source: CircuitArtifactSource::None,
                ..primary
            };
        }

        primary
    }

    /// Resolves a verified `CircuitArtifactManifest` or fails closed with a specific `ProverError`.
    pub fn resolve_verified_manifest(&self) -> Result<CircuitArtifactManifest, ProverError> {
        let info = self.inspect();
        match info.status {
            CircuitArtifactState::Ready => Ok(CircuitArtifactManifest {
                wasm_path: info.wasm_path,
                wasm_sha256_hex: self.spec.wasm_sha256_hex.clone(),
                zkey_path: info.zkey_path,
                zkey_sha256_hex: self.spec.zkey_sha256_hex.clone(),
            }),
            CircuitArtifactState::Missing => {
                let missing = if info.wasm_state == CircuitArtifactState::Missing {
                    info.wasm_path
                } else {
                    info.zkey_path
                };
                Err(ProverError::MissingArtifact(missing))
            }
            CircuitArtifactState::Corrupted => {
                // Re-run explicit exact verification to surface exact SizeMismatch / ChecksumMismatch.
                verify_single_file_strict(
                    &info.wasm_path,
                    PRIVACY_CASH_WASM_FILENAME,
                    self.spec.wasm_exact_bytes,
                    &self.spec.wasm_sha256_hex,
                )?;
                verify_single_file_strict(
                    &info.zkey_path,
                    PRIVACY_CASH_ZKEY_FILENAME,
                    self.spec.zkey_exact_bytes,
                    &self.spec.zkey_sha256_hex,
                )?;
                Err(ProverError::Io(
                    info.error_detail
                        .unwrap_or_else(|| "circuit artifacts failed integrity verification".to_string()),
                ))
            }
        }
    }

    /// Opens a pair of RAII staged temp files inside `<app_data_dir>/circuits/` ready for
    /// streaming installation (e.g., from local files or from a fail-closed privacy download).
    pub fn begin_staged_pair(
        &self,
    ) -> Result<(StagedArtifactFile, StagedArtifactFile), ProverError> {
        let wasm = StagedArtifactFile::begin(
            &self.app_data_circuits_dir,
            PRIVACY_CASH_WASM_FILENAME,
            self.spec.wasm_exact_bytes,
            &self.spec.wasm_sha256_hex,
        )?;
        let zkey = StagedArtifactFile::begin(
            &self.app_data_circuits_dir,
            PRIVACY_CASH_ZKEY_FILENAME,
            self.spec.zkey_exact_bytes,
            &self.spec.zkey_sha256_hex,
        )?;
        Ok((wasm, zkey))
    }

    /// Verifies BOTH staged artifacts (exact size + streaming SHA-256) BEFORE atomically moving
    /// either file into `<app_data_dir>/circuits/`. Deletes BOTH temp files on any failure and
    /// rolls back `transaction2.wasm` if committing `transaction2.zkey` fails so bundled fallback
    /// can never be masked by a half-installed pair.
    pub fn commit_staged_pair(
        &self,
        mut wasm: StagedArtifactFile,
        mut zkey: StagedArtifactFile,
    ) -> Result<CircuitArtifactInspection, ProverError> {
        wasm.verify_ready_to_commit()?;
        zkey.verify_ready_to_commit()?;

        let wasm_dst = self.primary_wasm_path();
        let zkey_dst = self.primary_zkey_path();

        let wasm_backup_path = if wasm_dst.exists() {
            let backup = self
                .app_data_circuits_dir
                .join(format!(".{PRIVACY_CASH_WASM_FILENAME}.rollback.{}.tmp", Uuid::new_v4()));
            fs::copy(&wasm_dst, &backup).map_err(|e| ProverError::Io(e.to_string()))?;
            Some(backup)
        } else {
            None
        };

        if let Err(err) = wasm.commit_to(&wasm_dst) {
            if let Some(ref backup) = wasm_backup_path {
                let _ = fs::remove_file(backup);
            }
            return Err(err);
        }

        if let Err(err) = zkey.commit_to(&zkey_dst) {
            match wasm_backup_path {
                Some(ref backup) => {
                    if atomic_replace_file(backup, &wasm_dst).is_err() {
                        let _ = fs::remove_file(backup);
                    }
                }
                None => {
                    let _ = fs::remove_file(&wasm_dst);
                }
            }
            return Err(err);
        }

        if let Some(ref backup) = wasm_backup_path {
            let _ = fs::remove_file(backup);
        }

        Ok(self.inspect())
    }

    /// Copies local `wasm_src` and `zkey_src` into temp files inside `<app_data_dir>/circuits/`,
    /// enforces exact byte sizes & streaming SHA-256 checksums BEFORE atomic rename, and deletes
    /// temp files immediately on any mismatch.
    pub fn install_from_local_files(
        &self,
        wasm_src: &Path,
        zkey_src: &Path,
    ) -> Result<CircuitArtifactInspection, ProverError> {
        let (mut wasm_stage, mut zkey_stage) = self.begin_staged_pair()?;
        wasm_stage.stream_from_file(wasm_src)?;
        zkey_stage.stream_from_file(zkey_src)?;
        self.commit_staged_pair(wasm_stage, zkey_stage)
    }
}

fn inspect_single_file(
    path: &Path,
    artifact_name: &str,
    expected_bytes: u64,
    expected_sha256: &str,
) -> (CircuitArtifactState, Option<u64>, Option<String>) {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (CircuitArtifactState::Missing, None, None);
        }
        Err(e) => {
            return (
                CircuitArtifactState::Corrupted,
                None,
                Some(format!("failed reading metadata for {artifact_name}: {e}")),
            );
        }
    };
    if !meta.is_file() {
        return (
            CircuitArtifactState::Corrupted,
            None,
            Some(format!("{artifact_name} path is not a regular file")),
        );
    }
    let actual_len = meta.len();
    if actual_len != expected_bytes {
        return (
            CircuitArtifactState::Corrupted,
            Some(actual_len),
            Some(format!(
                "{artifact_name} byte size mismatch: expected {expected_bytes}, got {actual_len}"
            )),
        );
    }
    match sha256_file_hex(path) {
        Ok(actual_hash) if actual_hash.eq_ignore_ascii_case(expected_sha256) => {
            (CircuitArtifactState::Ready, Some(actual_len), None)
        }
        Ok(actual_hash) => (
            CircuitArtifactState::Corrupted,
            Some(actual_len),
            Some(format!(
                "{artifact_name} SHA-256 mismatch: expected {}, got {actual_hash}",
                expected_sha256.to_ascii_lowercase()
            )),
        ),
        Err(e) => (
            CircuitArtifactState::Corrupted,
            Some(actual_len),
            Some(e.to_string()),
        ),
    }
}

fn verify_single_file_strict(
    path: &Path,
    artifact_name: &str,
    expected_bytes: u64,
    expected_sha256: &str,
) -> Result<(), ProverError> {
    let meta = fs::metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ProverError::MissingArtifact(path.to_path_buf())
        } else {
            ProverError::Io(e.to_string())
        }
    })?;
    if !meta.is_file() {
        return Err(ProverError::Io(format!(
            "{artifact_name} is not a regular file"
        )));
    }
    if meta.len() != expected_bytes {
        return Err(ProverError::SizeMismatch {
            artifact: artifact_name.to_string(),
            expected: expected_bytes,
            actual: meta.len(),
        });
    }
    let actual = sha256_file_hex(path)?;
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(ProverError::ChecksumMismatch {
            artifact: artifact_name.to_string(),
            expected: expected_sha256.to_ascii_lowercase(),
            actual,
        });
    }
    Ok(())
}

fn inspect_dir(
    dir: &Path,
    source: CircuitArtifactSource,
    spec: &CircuitArtifactSpec,
) -> CircuitArtifactInspection {
    let wasm_path = dir.join(PRIVACY_CASH_WASM_FILENAME);
    let zkey_path = dir.join(PRIVACY_CASH_ZKEY_FILENAME);

    let (wasm_state, wasm_actual_bytes, wasm_err) = inspect_single_file(
        &wasm_path,
        PRIVACY_CASH_WASM_FILENAME,
        spec.wasm_exact_bytes,
        &spec.wasm_sha256_hex,
    );
    let (zkey_state, zkey_actual_bytes, zkey_err) = inspect_single_file(
        &zkey_path,
        PRIVACY_CASH_ZKEY_FILENAME,
        spec.zkey_exact_bytes,
        &spec.zkey_sha256_hex,
    );

    let status = if wasm_state == CircuitArtifactState::Ready
        && zkey_state == CircuitArtifactState::Ready
    {
        CircuitArtifactState::Ready
    } else if wasm_state == CircuitArtifactState::Corrupted
        || zkey_state == CircuitArtifactState::Corrupted
    {
        CircuitArtifactState::Corrupted
    } else {
        CircuitArtifactState::Missing
    };

    let error_detail = match (wasm_err, zkey_err) {
        (Some(a), Some(b)) => Some(format!("{a}; {b}")),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    CircuitArtifactInspection {
        status,
        source,
        circuits_dir: dir.to_path_buf(),
        wasm_path,
        zkey_path,
        wasm_state,
        zkey_state,
        wasm_actual_bytes,
        zkey_actual_bytes,
        wasm_expected_bytes: spec.wasm_exact_bytes,
        zkey_expected_bytes: spec.zkey_exact_bytes,
        wasm_expected_sha256: spec.wasm_sha256_hex.to_ascii_lowercase(),
        zkey_expected_sha256: spec.zkey_sha256_hex.to_ascii_lowercase(),
        error_detail,
    }
}

/// Computes the streaming SHA-256 hex digest of a local file without loading large `.zkey` files into RAM.
pub fn sha256_file_hex(path: &Path) -> Result<String, ProverError> {
    if !path.exists() {
        return Err(ProverError::MissingArtifact(path.to_path_buf()));
    }
    let mut file = File::open(path).map_err(|e| ProverError::Io(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| ProverError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verifies both `transaction2.wasm` and `transaction2.zkey` against their pinned SHA-256 checksums.
pub fn verify_circuit_artifacts(manifest: &CircuitArtifactManifest) -> Result<(), ProverError> {
    let wasm_actual = sha256_file_hex(&manifest.wasm_path)?;
    if !wasm_actual.eq_ignore_ascii_case(&manifest.wasm_sha256_hex) {
        return Err(ProverError::ChecksumMismatch {
            artifact: PRIVACY_CASH_WASM_FILENAME.to_string(),
            expected: manifest.wasm_sha256_hex.to_ascii_lowercase(),
            actual: wasm_actual,
        });
    }

    let zkey_actual = sha256_file_hex(&manifest.zkey_path)?;
    if !zkey_actual.eq_ignore_ascii_case(&manifest.zkey_sha256_hex) {
        return Err(ProverError::ChecksumMismatch {
            artifact: PRIVACY_CASH_ZKEY_FILENAME.to_string(),
            expected: manifest.zkey_sha256_hex.to_ascii_lowercase(),
            actual: zkey_actual,
        });
    }

    Ok(())
}

#[cfg(windows)]
fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), ProverError> {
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
    // SAFETY: Both pointers reference valid null-terminated UTF-16 buffers that outlive
    // the synchronous Win32 `MoveFileExW` call.
    let ok = unsafe {
        MoveFileExW(
            src_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(src);
        return Err(ProverError::Io(format!("MoveFileExW failed: {err}")));
    }
    Ok(())
}

#[cfg(not(windows))]
fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), ProverError> {
    fs::rename(src, dst).map_err(|e| ProverError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn hash_bytes(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn count_tmp_files(dir: &Path) -> usize {
        if !dir.exists() {
            return 0;
        }
        fs::read_dir(dir)
            .expect("read_dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count()
    }

    #[test]
    fn circuit_artifact_manager_installs_valid_and_cleans_temp_on_tamper_or_wrong_size() {
        let app_dir = tempdir().expect("app_dir");
        let src_dir = tempdir().expect("src_dir");

        let wasm_bytes = b"synthetic-valid-wasm-payload-0123456789".to_vec();
        let zkey_bytes = b"synthetic-valid-zkey-payload-abcdefghijklmnopqrstuvwxyz".to_vec();
        let spec = CircuitArtifactSpec {
            wasm_exact_bytes: wasm_bytes.len() as u64,
            wasm_sha256_hex: hash_bytes(&wasm_bytes),
            zkey_exact_bytes: zkey_bytes.len() as u64,
            zkey_sha256_hex: hash_bytes(&zkey_bytes),
        };

        let mgr = CircuitArtifactManager::with_spec(app_dir.path(), None, spec);
        let initial = mgr.inspect();
        assert_eq!(initial.status, CircuitArtifactState::Missing);
        assert_eq!(initial.source, CircuitArtifactSource::None);
        assert!(mgr.resolve_verified_manifest().is_err());

        // Write valid source files and install.
        let src_wasm = src_dir.path().join("in.wasm");
        let src_zkey = src_dir.path().join("in.zkey");
        fs::write(&src_wasm, &wasm_bytes).expect("write wasm");
        fs::write(&src_zkey, &zkey_bytes).expect("write zkey");

        let installed = mgr
            .install_from_local_files(&src_wasm, &src_zkey)
            .expect("valid install must succeed");
        assert_eq!(installed.status, CircuitArtifactState::Ready);
        assert_eq!(installed.source, CircuitArtifactSource::AppDataDir);
        assert_eq!(installed.wasm_actual_bytes, Some(wasm_bytes.len() as u64));
        assert_eq!(installed.zkey_actual_bytes, Some(zkey_bytes.len() as u64));
        assert_eq!(count_tmp_files(mgr.app_data_circuits_dir()), 0);

        // Adversarial 1: wrong SHA-256 (same exact byte length!) MUST fail closed,
        // leave zero temp files behind, and NOT overwrite already-installed valid files.
        let mut bad_zkey = zkey_bytes.clone();
        bad_zkey[0] ^= 0xFF;
        let bad_zkey_path = src_dir.path().join("bad_hash.zkey");
        fs::write(&bad_zkey_path, &bad_zkey).expect("write bad zkey");
        let err = mgr
            .install_from_local_files(&src_wasm, &bad_zkey_path)
            .expect_err("tampered zkey must fail");
        assert!(matches!(err, ProverError::ChecksumMismatch { artifact, .. } if artifact == PRIVACY_CASH_ZKEY_FILENAME));
        assert_eq!(
            count_tmp_files(mgr.app_data_circuits_dir()),
            0,
            "temp files must be deleted immediately on checksum mismatch"
        );
        // Existing installed artifacts must still verify Ready.
        assert_eq!(mgr.inspect().status, CircuitArtifactState::Ready);

        // Adversarial 2: oversized / wrong-size file MUST fail closed with SizeMismatch and 0 temp files.
        let mut oversized_wasm = wasm_bytes.clone();
        oversized_wasm.push(0x42);
        let oversized_path = src_dir.path().join("oversized.wasm");
        fs::write(&oversized_path, &oversized_wasm).expect("write oversized");
        let err2 = mgr
            .install_from_local_files(&oversized_path, &src_zkey)
            .expect_err("wrong size must fail");
        assert!(matches!(err2, ProverError::SizeMismatch { artifact, .. } if artifact == PRIVACY_CASH_WASM_FILENAME));
        assert_eq!(count_tmp_files(mgr.app_data_circuits_dir()), 0);

        // Adversarial 3: streaming write exceeding exact cap aborts immediately & cleans temp file.
        let (mut w_stage, _z_stage) = mgr.begin_staged_pair().expect("stage");
        let tmp_path = w_stage.temp_path().to_path_buf();
        assert!(tmp_path.exists());
        assert!(matches!(
            w_stage.write_chunk(&oversized_wasm),
            Err(ProverError::SizeMismatch { .. })
        ));
        drop(w_stage);
        drop(_z_stage);
        assert!(
            !tmp_path.exists(),
            "RAII guard must remove temp file immediately on drop"
        );
        assert_eq!(count_tmp_files(mgr.app_data_circuits_dir()), 0);
    }

    #[test]
    fn circuit_artifact_manager_falls_back_to_bundled_resource_dir_when_app_data_empty() {
        let app_dir = tempdir().expect("app_dir");
        let res_dir = tempdir().expect("res_dir");

        let wasm_bytes = b"bundled-wasm-123456".to_vec();
        let zkey_bytes = b"bundled-zkey-abcdef".to_vec();
        let spec = CircuitArtifactSpec {
            wasm_exact_bytes: wasm_bytes.len() as u64,
            wasm_sha256_hex: hash_bytes(&wasm_bytes),
            zkey_exact_bytes: zkey_bytes.len() as u64,
            zkey_sha256_hex: hash_bytes(&zkey_bytes),
        };

        let bundled_circuits = res_dir.path().join("circuits");
        fs::create_dir_all(&bundled_circuits).expect("mkdir");
        fs::write(bundled_circuits.join(PRIVACY_CASH_WASM_FILENAME), &wasm_bytes).expect("wasm");
        fs::write(bundled_circuits.join(PRIVACY_CASH_ZKEY_FILENAME), &zkey_bytes).expect("zkey");

        let mgr = CircuitArtifactManager::with_spec(app_dir.path(), Some(res_dir.path()), spec);
        let status = mgr.inspect();
        assert_eq!(status.status, CircuitArtifactState::Ready);
        assert_eq!(status.source, CircuitArtifactSource::BundledResourceDir);
        let manifest = mgr.resolve_verified_manifest().expect("manifest");
        assert_eq!(
            manifest.wasm_path,
            bundled_circuits.join(PRIVACY_CASH_WASM_FILENAME)
        );
    }
}

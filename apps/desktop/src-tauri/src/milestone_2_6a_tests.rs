//! Milestone 2.6a — Reproducible Windows Installer, Bundled Verified Circuits,
//! Real Multi-Resolution LATET Icons, Release Hardening & Non-Destructive Chrome Bridge Pause Tests.

use crate::commands::{
    generate_chrome_native_manifest_inner, get_bridge_status_inner,
    get_chrome_native_host_install_status_inner, get_circuit_status_inner,
    install_chrome_native_host_inner, resolve_bridge_approval_inner,
    uninstall_chrome_native_host_inner,
};
use crate::state::DesktopAppState;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;
use zk_prover_client::{
    CircuitArtifactManager, CircuitArtifactSource, CircuitArtifactSpec, CircuitArtifactState,
    PRIVACY_CASH_WASM_FILENAME, PRIVACY_CASH_ZKEY_FILENAME,
};
use zk_wallet_core::types::NetworkKind;
use zk_wallet_core::vault::Argon2Params;

fn collect_files_recursive(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(name, "node_modules" | "dist" | "target" | ".git") {
                continue;
            }
            collect_files_recursive(&path, exts, out);
        } else if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            if exts.iter().any(|e| e.eq_ignore_ascii_case(ext)) {
                out.push(path);
            }
        }
    }
}

fn assert_hardened_tauri_config(conf: &serde_json::Value, label: &str) {
    let windows = conf
        .pointer("/app/windows")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("{label}: app.windows must be a non-empty array"));
    assert!(
        !windows.is_empty(),
        "{label}: app.windows must contain the main window"
    );
    for (idx, w) in windows.iter().enumerate() {
        assert_eq!(
            w.get("contentProtected").and_then(serde_json::Value::as_bool),
            Some(true),
            "{label}: app.windows[{idx}].contentProtected MUST be true"
        );
    }

    let csp = conf
        .pointer("/app/security/csp")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("{label}: app.security.csp must be set"));
    for required in [
        "default-src 'self'",
        "connect-src 'none'",
        "form-action 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "object-src 'none'",
    ] {
        assert!(
            csp.contains(required),
            "{label}: CSP missing mandatory directive '{required}': {csp}"
        );
    }

    let icons = conf
        .pointer("/bundle/icon")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("{label}: bundle.icon must be an array"));
    let icon_strs: Vec<&str> = icons
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    for expected_icon in [
        "icons/32x32.png",
        "icons/128x128.png",
        "icons/128x128@2x.png",
        "icons/icon.ico",
        "icons/icon.png",
    ] {
        assert!(
            icon_strs.contains(&expected_icon),
            "{label}: bundle.icon missing '{expected_icon}': {icon_strs:?}"
        );
    }
}

fn verify_png_dimensions(path: &Path, expected_w: u32, expected_h: u32) {
    let bytes = fs::read(path)
        .unwrap_or_else(|e| panic!("failed reading PNG {}: {e}", path.display()));
    assert!(
        bytes.len() > 700,
        "PNG {} looks like a placeholder ({} bytes)",
        path.display(),
        bytes.len()
    );
    assert_eq!(
        &bytes[..8],
        &[137, 80, 78, 71, 13, 10, 26, 10],
        "PNG {} invalid PNG signature",
        path.display()
    );
    assert_eq!(
        &bytes[12..16],
        b"IHDR",
        "PNG {} missing IHDR chunk",
        path.display()
    );
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    assert_eq!(
        (w, h),
        (expected_w, expected_h),
        "PNG {} dimensions mismatch",
        path.display()
    );
}

#[test]
fn static_audit_release_configs_icons_feature_flags_and_zero_leak_invariants() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")); // apps/desktop/src-tauri
    let desktop_dir = manifest_dir.parent().expect("apps/desktop");
    let repo_root = desktop_dir
        .parent()
        .and_then(Path::parent)
        .expect("repo root");

    // 1. Audit BOTH tauri.conf.json AND tauri.release.conf.json.
    let base_conf: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(manifest_dir.join("tauri.conf.json")).expect("read tauri.conf.json"),
    )
    .expect("parse tauri.conf.json");
    let rel_conf: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(manifest_dir.join("tauri.release.conf.json"))
            .expect("read tauri.release.conf.json"),
    )
    .expect("parse tauri.release.conf.json");

    assert_hardened_tauri_config(&base_conf, "tauri.conf.json");
    assert_hardened_tauri_config(&rel_conf, "tauri.release.conf.json");

    // 2. Verify release bundle targets, circuit resource mappings (zero path traversal), and NSIS/WiX hardening.
    assert_eq!(
        rel_conf
            .pointer("/bundle/active")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    let targets: Vec<&str> = rel_conf
        .pointer("/bundle/targets")
        .and_then(serde_json::Value::as_array)
        .expect("bundle.targets array")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(targets.contains(&"nsis"), "release targets must include nsis");
    assert!(targets.contains(&"msi"), "release targets must include msi");

    let resources = rel_conf
        .pointer("/bundle/resources")
        .and_then(serde_json::Value::as_object)
        .expect("bundle.resources object map");
    assert_eq!(
        resources
            .get("resources/circuits/transaction2.wasm")
            .and_then(serde_json::Value::as_str),
        Some("circuits/transaction2.wasm")
    );
    assert_eq!(
        resources
            .get("resources/circuits/transaction2.zkey")
            .and_then(serde_json::Value::as_str),
        Some("circuits/transaction2.zkey")
    );
    for (src, dst) in resources {
        let dst_str = dst.as_str().expect("resource target string");
        assert!(
            !src.contains("..") && !dst_str.contains("..") && !dst_str.starts_with('/'),
            "path traversal or absolute path forbidden in bundle.resources: {src} -> {dst_str}"
        );
    }

    assert_eq!(
        rel_conf
            .pointer("/bundle/windows/nsis/installMode")
            .and_then(serde_json::Value::as_str),
        Some("currentUser"),
        "NSIS must install per-user without UAC admin elevation"
    );
    assert_eq!(
        rel_conf
            .pointer("/bundle/windows/allowDowngrades")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_eq!(
        rel_conf
            .pointer("/bundle/windows/wix/language")
            .and_then(serde_json::Value::as_str),
        Some("en-US")
    );
    let webview_mode = rel_conf
        .pointer("/bundle/windows/webviewInstallMode/type")
        .and_then(serde_json::Value::as_str)
        .expect("bundle.windows.webviewInstallMode.type");
    assert_ne!(
        webview_mode, "downloadBootstrapper",
        "Red-Team HIGH-4: downloadBootstrapper injects an unverified elevated PowerShell %TEMP% download custom action"
    );
    assert!(
        matches!(
            webview_mode,
            "embedBootstrapper" | "offlineInstaller" | "skip" | "fixedRuntime"
        ),
        "invalid hardened Tauri v2 webviewInstallMode.type: {webview_mode}"
    );

    // Red-Team MEDIUM-2: verify elevated MSI isolates its HKLM install scope from NSIS HKCU paths.
    let wix_frags: Vec<&str> = rel_conf
        .pointer("/bundle/windows/wix/fragmentPaths")
        .and_then(serde_json::Value::as_array)
        .expect("wix.fragmentPaths array")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(wix_frags.contains(&"wix/isolate-msi-scope.wxs"));
    let wix_groups: Vec<&str> = rel_conf
        .pointer("/bundle/windows/wix/componentGroupRefs")
        .and_then(serde_json::Value::as_array)
        .expect("wix.componentGroupRefs array")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(wix_groups.contains(&"MsiScopeIsolation"));
    let wxs = fs::read_to_string(manifest_dir.join("wix").join("isolate-msi-scope.wxs"))
        .expect("read isolate-msi-scope.wxs");
    assert!(wxs.contains("ClearInheritedNsisInstallDir"));
    assert!(wxs.contains("Root=\"HKLM\""));

    // Red-Team HIGH-3: verify desktop crate emits rlib only (no unused unsigned cdylib DLL).
    let desktop_cargo =
        fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read desktop Cargo.toml");
    assert!(
        desktop_cargo.contains("crate-type = [\"rlib\"]"),
        "Red-Team HIGH-3: desktop Cargo.toml must use crate-type = [\"rlib\"] so WiX does not package an unused unsigned DLL"
    );
    assert!(
        !desktop_cargo.contains("\"cdylib\"") && !desktop_cargo.contains("\"staticlib\""),
        "Red-Team HIGH-3: desktop Cargo.toml must not declare mobile cdylib/staticlib crate types"
    );

    // Red-Team LOW-2: verify default capability does NOT expose core:window:allow-set-content-protected.
    let cap_json = fs::read_to_string(manifest_dir.join("capabilities").join("default.json"))
        .expect("read capabilities/default.json");
    assert!(
        !cap_json.contains("allow-set-content-protected"),
        "Red-Team LOW-2: screen-capture protection MUST only toggle through audited Rust IPC commands::set_content_protection"
    );

    // 3. Verify real multi-resolution LATET PNG & ICO icons replaced tiny placeholders.
    let icons_dir = manifest_dir.join("icons");
    verify_png_dimensions(&icons_dir.join("32x32.png"), 32, 32);
    verify_png_dimensions(&icons_dir.join("128x128.png"), 128, 128);
    verify_png_dimensions(&icons_dir.join("128x128@2x.png"), 256, 256);
    verify_png_dimensions(&icons_dir.join("icon.png"), 512, 512);

    let ico_bytes = fs::read(icons_dir.join("icon.ico")).expect("read icon.ico");
    assert!(
        ico_bytes.len() > 4096,
        "icon.ico must be a multi-resolution ICO, got {} bytes",
        ico_bytes.len()
    );
    assert_eq!(&ico_bytes[0..4], &[0, 0, 1, 0], "invalid ICO header");
    let frame_count = u16::from_le_bytes([ico_bytes[4], ico_bytes[5]]);
    assert!(
        frame_count >= 6,
        "icon.ico must embed at least 6 frames (16..256), got {frame_count}"
    );
    let mut ico_dims = Vec::new();
    for i in 0..frame_count as usize {
        let base = 6 + i * 16;
        let w = if ico_bytes[base] == 0 {
            256u16
        } else {
            ico_bytes[base] as u16
        };
        let h = if ico_bytes[base + 1] == 0 {
            256u16
        } else {
            ico_bytes[base + 1] as u16
        };
        assert_eq!(w, h, "ICO frame {i} must be square");
        ico_dims.push(w);
    }
    for required_dim in [16u16, 32, 48, 64, 128, 256] {
        assert!(
            ico_dims.contains(&required_dim),
            "icon.ico missing {required_dim}x{required_dim} frame (found: {ico_dims:?})"
        );
    }

    // 4. Verify WebView frontend has ZERO direct networking / dangerous DOM / localStorage / CDN calls,
    //    and non-destructively pauses Chrome Bridge UI via `apps/desktop/src/features.ts`.
    let features_ts =
        fs::read_to_string(desktop_dir.join("src").join("features.ts")).expect("read features.ts");
    assert!(
        features_ts.contains("browserBridgeUi: false"),
        "apps/desktop/src/features.ts must default browserBridgeUi to false"
    );

    let mut frontend_files = Vec::new();
    collect_files_recursive(
        &desktop_dir.join("src"),
        &["ts", "tsx", "js", "mjs", "cjs"],
        &mut frontend_files,
    );
    let forbidden_frontend = [
        "fetch(",
        "window.fetch",
        "globalThis.fetch",
        "XMLHttpRequest",
        "WebSocket",
        "sendBeacon(",
        "innerHTML",
        "eval(",
        "localStorage",
    ];
    for file in &frontend_files {
        let content = fs::read_to_string(file).expect("read frontend src");
        for pat in forbidden_frontend {
            assert!(
                !content.contains(pat),
                "SECURITY VIOLATION: forbidden pattern '{pat}' found in {}",
                file.display()
            );
        }
    }

    let index_html =
        fs::read_to_string(desktop_dir.join("index.html")).expect("read index.html");
    assert!(
        !index_html.contains("http://") && !index_html.contains("https://"),
        "apps/desktop/index.html must not load external CDN scripts or styles"
    );

    // 5. Verify zero desktop TcpListener::bind in non-test runtime files.
    let mut rust_files = Vec::new();
    collect_files_recursive(&manifest_dir.join("src"), &["rs"], &mut rust_files);
    for file in &rust_files {
        let fname = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname.contains("_tests.rs") {
            continue;
        }
        let content = fs::read_to_string(file).expect("read rust src");
        assert!(
            !content.contains("TcpListener::bind"),
            "SECURITY VIOLATION: TcpListener::bind found in {}",
            file.display()
        );
    }

    // 6. Verify .gitignore excludes staged 20 MB circuits, code-signing keys, debug symbols,
    //    and built Windows installers; root Cargo.toml includes tuned [profile.release];
    //    and release scripts satisfy Red-Team CRITICAL-1 / HIGH-1 / MEDIUM-1 / MEDIUM-3 / MEDIUM-4 / LOW-3.
    let gitignore = fs::read_to_string(repo_root.join(".gitignore")).expect("read .gitignore");
    for pat in [
        "apps/desktop/src-tauri/resources/circuits/*.wasm",
        "apps/desktop/src-tauri/resources/circuits/*.zkey",
        "release-artifacts/",
        "*.pfx",
        "*.p12",
        "*.snk",
        "*.keystore",
        "*.jks",
        "*.wasm",
        "*.zkey",
        "*.msi",
        "*.exe",
        "*.dll",
        "*.pdb",
    ] {
        assert!(
            gitignore.contains(pat),
            ".gitignore missing mandatory release exclusion '{pat}'"
        );
    }

    let build_ps1 = fs::read_to_string(repo_root.join("scripts").join("build-windows-release.ps1"))
        .expect("read build-windows-release.ps1");
    assert!(
        !build_ps1.contains("\"/p\""),
        "Red-Team HIGH-1: build-windows-release.ps1 MUST NEVER pass PFX passwords via /p on child process command line"
    );
    assert!(build_ps1.contains("signCommand"), "Red-Team CRITICAL-1: must drive signing inside tauri build");
    assert!(build_ps1.contains("\"/tw\""), "Red-Team MEDIUM-3: signtool verify must require RFC 3161 timestamp (/tw)");
    assert!(build_ps1.contains("Get-AuthenticodeSignature"), "Red-Team MEDIUM-3: must verify Microsoft signature on signtool.exe");
    assert!(build_ps1.contains("--remap-path-prefix="), "Red-Team MEDIUM-1: must strip local builder paths");
    assert!(build_ps1.contains("/DEBUG:NONE"), "Red-Team MEDIUM-1: must omit PDB debug directory");
    assert!(build_ps1.contains("Assert-NoLeakedBuilderPaths"), "Red-Team MEDIUM-1: must scan release exe for leaked builder paths");

    let stage_ps1 = fs::read_to_string(repo_root.join("scripts").join("stage-release-circuits.ps1"))
        .expect("read stage-release-circuits.ps1");
    assert!(stage_ps1.contains("MoveFileExW"), "Red-Team MEDIUM-4: must use atomic Win32 MoveFileExW");
    assert!(stage_ps1.contains("DriveType]::Network"), "Red-Team MEDIUM-4: must block mapped SMB network drives");
    assert!(stage_ps1.contains("Tls13"), "Red-Team LOW-3: must preserve TLS 1.3 when available");

    let root_cargo =
        fs::read_to_string(repo_root.join("Cargo.toml")).expect("read root Cargo.toml");
    assert!(root_cargo.contains("[profile.release]"));
    assert!(root_cargo.contains("lto = \"thin\""));
    assert!(root_cargo.contains("strip = \"symbols\""));
}

#[tokio::test]
async fn desktop_bundled_resource_dir_resolves_verified_circuits_and_rejects_tampering() {
    let app_dir = tempdir().expect("app_dir");
    let res_dir = tempdir().expect("res_dir");
    let bundled_circuits = res_dir.path().join("circuits");
    fs::create_dir_all(&bundled_circuits).expect("mkdir bundled circuits");

    // 1. Tampered/wrong-size bundled circuits in production pinned mode MUST fail closed.
    let wasm_path = bundled_circuits.join(PRIVACY_CASH_WASM_FILENAME);
    let zkey_path = bundled_circuits.join(PRIVACY_CASH_ZKEY_FILENAME);
    fs::write(&wasm_path, b"corrupted-wasm-payload").expect("write bad wasm");
    fs::write(&zkey_path, b"corrupted-zkey-payload").expect("write bad zkey");

    let mut state = DesktopAppState::open_in_dir_with_options(
        app_dir.path(),
        Some(res_dir.path()),
        Argon2Params::fast_for_tests(),
        None,
    )
    .expect("open desktop state with bundled resource dir");
    let (vault, _mnemonic) = state
        .vault_storage
        .create_new("Milestone-2-6a-Bundled-Circuits-Pass!", NetworkKind::Devnet)
        .expect("create vault");
    state.install_unlocked_vault(vault).expect("install vault");

    let tampered_status = get_circuit_status_inner(&state);
    assert_eq!(tampered_status.status, CircuitArtifactState::Corrupted);
    assert_eq!(
        tampered_status.source,
        CircuitArtifactSource::BundledResourceDir
    );
    assert!(
        state.ensure_prover_loaded().await.is_err(),
        "ensure_prover_loaded MUST fail closed on tampered bundled circuits"
    );

    // 2. Valid bundled circuits with matching SHA-256 & empty <app_data_dir>/circuits/
    //    MUST resolve cleanly as Ready + BundledResourceDir, and 1-bit tamper flips to Corrupted.
    let valid_wasm = b"deterministic-bundled-wasm-payload-0123456789abcdef".to_vec();
    let valid_zkey = b"deterministic-bundled-zkey-payload-fedcba9876543210".to_vec();
    fs::write(&wasm_path, &valid_wasm).expect("write valid wasm");
    fs::write(&zkey_path, &valid_zkey).expect("write valid zkey");

    let spec = CircuitArtifactSpec {
        wasm_exact_bytes: valid_wasm.len() as u64,
        wasm_sha256_hex: hex::encode(Sha256::digest(&valid_wasm)),
        zkey_exact_bytes: valid_zkey.len() as u64,
        zkey_sha256_hex: hex::encode(Sha256::digest(&valid_zkey)),
    };
    state.circuit_manager =
        CircuitArtifactManager::with_spec(app_dir.path(), Some(res_dir.path()), spec);

    let ready_status = get_circuit_status_inner(&state);
    assert_eq!(ready_status.status, CircuitArtifactState::Ready);
    assert_eq!(
        ready_status.source,
        CircuitArtifactSource::BundledResourceDir
    );
    assert!(ready_status.error_detail.is_none());
    let resolved = state
        .circuit_manager
        .resolve_verified_manifest()
        .expect("verified bundled manifest");
    assert_eq!(resolved.wasm_path, wasm_path);
    assert_eq!(resolved.zkey_path, zkey_path);

    // Flip 1 bit in bundled zkey (preserving exact byte length!) -> MUST fail closed as Corrupted.
    let mut bit_flipped_zkey = valid_zkey;
    bit_flipped_zkey[0] ^= 0x01;
    fs::write(&zkey_path, &bit_flipped_zkey).expect("write tampered zkey");

    let post_tamper = get_circuit_status_inner(&state);
    assert_eq!(post_tamper.status, CircuitArtifactState::Corrupted);
    assert_eq!(
        post_tamper.source,
        CircuitArtifactSource::BundledResourceDir
    );
    assert!(state.circuit_manager.resolve_verified_manifest().is_err());
    assert!(state.ensure_prover_loaded().await.is_err());

    // 3. When real release circuits are staged in `apps/desktop/src-tauri/resources/circuits/`,
    //    verify unmodified production `DesktopAppState::open_in_dir_with_options` resolves them as
    //    Ready + BundledResourceDir with exact pinned Privacy Cash SHA-256 digests!
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let real_resources_dir = manifest_dir.join("resources");
    let real_wasm = real_resources_dir
        .join("circuits")
        .join(PRIVACY_CASH_WASM_FILENAME);
    let real_zkey = real_resources_dir
        .join("circuits")
        .join(PRIVACY_CASH_ZKEY_FILENAME);
    if real_wasm.is_file() && real_zkey.is_file() {
        let fresh_app_dir = tempdir().expect("fresh_app_dir");
        let prod_state = DesktopAppState::open_in_dir_with_options(
            fresh_app_dir.path(),
            Some(&real_resources_dir),
            Argon2Params::fast_for_tests(),
            None,
        )
        .expect("open prod state");
        let prod_status = get_circuit_status_inner(&prod_state);
        assert_eq!(
            prod_status.status,
            CircuitArtifactState::Ready,
            "staged release circuits MUST pass production pinned SHA-256 verification: {:?}",
            prod_status.error_detail
        );
        assert_eq!(
            prod_status.source,
            CircuitArtifactSource::BundledResourceDir
        );
    }
}

#[test]
fn desktop_default_state_keeps_bridge_ipc_inactive_and_enforces_fail_closed_bridge_guards() {
    let dir = tempdir().expect("tempdir");
    let state =
        DesktopAppState::open_in_dir(dir.path(), Argon2Params::fast_for_tests()).expect("open");

    assert!(
        state.bridge_ipc_server.lock().expect("lock").is_none(),
        "default desktop state must not bind an OS Named Pipe unless explicitly started"
    );
    assert!(
        state.bridge_ipc_error.lock().expect("lock").is_none(),
        "paused bridge must not report a spurious IPC error"
    );
    assert!(
        state.bridge_approvals.list_pending().is_empty(),
        "paused bridge must have zero pending approvals"
    );

    // Red-Team HIGH-2 & LOW-1: Locked vault MUST fail closed on all mutating bridge IPC commands
    // regardless of feature flag, and `feature_enabled` must accurately reflect compile-time state.
    let status = get_bridge_status_inner(&state);
    assert_eq!(status.feature_enabled, cfg!(feature = "browser-bridge"));
    assert!(!status.active);
    assert!(status.zero_tcp_ports);
    assert!(status.ipc_error.is_none());

    let locked_nh = get_chrome_native_host_install_status_inner(&state);
    assert!(!locked_nh.installed);
    assert!(locked_nh.browsers.is_empty());

    assert!(install_chrome_native_host_inner(
        &state,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        Some("C:\\Windows\\System32\\cmd.exe".to_string()),
        None,
    )
    .is_err());
    assert!(uninstall_chrome_native_host_inner(&state, None, Some(false)).is_err());
    assert!(generate_chrome_native_manifest_inner(
        &state,
        "C:\\Windows\\System32\\cmd.exe".to_string(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
    )
    .is_err());
    assert!(resolve_bridge_approval_inner(&state, "fake-id".to_string(), true).is_err());

    // Unlock vault: when `browser-bridge` feature is OFF (default production build), ALL mutating
    // bridge commands MUST STILL fail closed (zero HKCU registry / manifest mutation surface!).
    let (vault, _mnemonic) = state
        .vault_storage
        .create_new("RedTeam-H2-Bridge-Guard-Pass!", NetworkKind::Devnet)
        .expect("create vault");
    state.install_unlocked_vault(vault).expect("unlock");

    if !cfg!(feature = "browser-bridge") {
        let err = install_chrome_native_host_inner(
            &state,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            Some("C:\\Windows\\System32\\cmd.exe".to_string()),
            None,
        )
        .expect_err("default build MUST reject install_chrome_native_host even when unlocked");
        assert!(err.contains("paused"));
        assert!(uninstall_chrome_native_host_inner(&state, None, Some(false)).is_err());
        assert!(generate_chrome_native_manifest_inner(
            &state,
            "C:\\Windows\\System32\\cmd.exe".to_string(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        )
        .is_err());
        assert!(resolve_bridge_approval_inner(&state, "fake-id".to_string(), true).is_err());
        let nh = get_chrome_native_host_install_status_inner(&state);
        assert!(!nh.installed);
    }
}

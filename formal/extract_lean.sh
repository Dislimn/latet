#!/usr/bin/env bash
# Reproducible Stage-2 extraction script: extracts the 4 live production pure-Rust cores
# via Charon -> Aeneas directly into `formal/lean/ZkFvCores/{Types,Funs}.lean`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHARON_BIN="${CHARON_BIN:-$HOME/aeneas/charon/bin/charon}"
AENEAS_BIN="${AENEAS_BIN:-$HOME/aeneas/bin/aeneas}"
TARGET_DIR="${CHARON_TARGET_DIR:-/tmp/zk-charon-target}"
LLBC_OUT="${LLBC_OUT:-/tmp/zk_fv_cores.llbc}"
LEAN_OUT="$SCRIPT_DIR/lean/ZkFvCores"

mkdir -p "$LEAN_OUT"
cd "$SCRIPT_DIR/fv-cores"

"$CHARON_BIN" cargo --preset=aeneas \
  --exclude 'zk_fv_cores::_::{core::fmt::Debug for _}' \
  --exclude 'zk_fv_cores::_::{core::fmt::Display for _}' \
  --exclude 'zk_fv_cores::_::{core::error::Error for _}' \
  --exclude 'zk_fv_cores::clean_sweep_plan::{core::cmp::PartialEq<zk_fv_cores::clean_sweep_plan::CleanSweepPlanError> for zk_fv_cores::clean_sweep_plan::CleanSweepPlanError}' \
  --exclude 'zk_fv_cores::clean_sweep_plan::{core::cmp::Eq for zk_fv_cores::clean_sweep_plan::CleanSweepPlanError}' \
  --dest-file "$LLBC_OUT" \
  -- --target-dir "$TARGET_DIR"

TMP_OUT="$(mktemp -d)"
trap 'rm -rf "$TMP_OUT"' EXIT

"$AENEAS_BIN" -backend lean -split-files -dest "$TMP_OUT" "$LLBC_OUT"

cp -f "$TMP_OUT/Types.lean" "$LEAN_OUT/Types.lean"
cp -f "$TMP_OUT/Funs.lean" "$LEAN_OUT/Funs.lean"
echo "Extracted live Rust cores -> $LEAN_OUT/{Types,Funs}.lean"

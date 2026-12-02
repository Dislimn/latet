//! Plain SQLite public on-chain sync cache (`rusqlite` `bundled`, zero OpenSSL).
//!
//! Split-storage security invariant (`HANDOFF.md`, `VERIFICATION_LOG.md` Step 3):
//! - This database stores STRICTLY PUBLIC on-chain Solana / Privacy Cash state:
//!   commitments, encrypted outputs, spent nullifiers, historical Merkle roots, and sync checkpoints.
//! - NO private keys, NO mnemonics, NO viewing secrets, NO decrypted amounts, and NO user-ownership
//!   flags may EVER be written to this database.
//! - Enforces strictly sequential leaf indexing (`0, 1, 2, ...`) so our native Rust client
//!   never needs `/utxos/indices`, `/merkle/proofv2?commitments=...`, or per-user nullifier RPC batches.

use crate::error::WalletError;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Privacy Cash Merkle tree height stored in on-chain frontier snapshots (`26` filled subtrees).
pub const PRIVACY_CASH_FRONTIER_HEIGHT: usize = 26;

/// Exact byte length of serialized height-26 frontier subtrees (`26 * 32 = 832` bytes).
pub const PRIVACY_CASH_FRONTIER_SUBTREES_BYTES: usize = PRIVACY_CASH_FRONTIER_HEIGHT * 32;

/// Public on-chain Privacy Cash leaf record synced sequentially into SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitmentRecord {
    pub rail_id: String,
    pub leaf_index: u64,
    pub commitment: [u8; 32],
    pub encrypted_output: Vec<u8>,
    pub slot: u64,
    pub tx_signature: String,
}

/// Strictly public on-chain `MerkleTreeAccount` left-frontier snapshot persisted in SQLite.
///
/// Enables instant (~2s) Mainnet bootstrap for new wallets with zero private keys or ownership
/// metadata ever written to SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleFrontierSnapshot {
    pub rail_id: String,
    pub base_index: u64,
    pub subtrees: [[u8; 32]; PRIVACY_CASH_FRONTIER_HEIGHT],
    pub frontier_root: [u8; 32],
    pub anchor_slot: u64,
    pub anchor_signature: Option<String>,
    pub created_at_unix: i64,
}

/// Public on-chain sync progress checkpoint for a given Privacy Rail and network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCheckpoint {
    pub rail_id: String,
    pub network: String,
    pub last_slot: u64,
    pub last_leaf_index: Option<u64>,
    pub last_root_hex: String,
    /// Last processed public pool transaction signature (used for `getSignaturesForAddress`
    /// `until` incremental pagination and crash-safe chunked resume).
    #[serde(default)]
    pub last_signature: Option<String>,
    pub updated_at_unix: i64,
}

/// Aggregate public cache statistics safe to render in the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicCacheStats {
    pub commitment_count: u64,
    pub spent_nullifier_count: u64,
    pub merkle_root_count: u64,
    pub checkpoints: Vec<SyncCheckpoint>,
}

/// Handle to the plain public SQLite sync database.
pub struct PublicSyncCache {
    conn: Connection,
}

impl PublicSyncCache {
    /// Opens (or creates) the plain SQLite public cache at `path` with WAL mode enabled.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WalletError> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            std::fs::create_dir_all(parent).map_err(|e| WalletError::Io(e.to_string()))?;
        }
        let conn = Connection::open(path_ref)
            .map_err(|e| WalletError::PublicCache(format!("failed to open SQLite cache: {e}")))?;
        let cache = Self { conn };
        cache.init_schema()?;
        Ok(cache)
    }

    /// Opens an in-memory SQLite public cache (handy for tests and ephemeral verification).
    pub fn open_in_memory() -> Result<Self, WalletError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| WalletError::PublicCache(format!("failed to open in-memory cache: {e}")))?;
        let cache = Self { conn };
        cache.init_schema()?;
        Ok(cache)
    }

    fn init_schema(&self) -> Result<(), WalletError> {
        self.conn
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA foreign_keys = ON;

                 CREATE TABLE IF NOT EXISTS sync_checkpoints (
                     rail_id TEXT PRIMARY KEY,
                     network TEXT NOT NULL,
                     last_slot INTEGER NOT NULL,
                     last_leaf_index INTEGER,
                     last_root_hex TEXT NOT NULL,
                     last_signature TEXT,
                     updated_at_unix INTEGER NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS merkle_commitments (
                     rail_id TEXT NOT NULL,
                     leaf_index INTEGER NOT NULL,
                     commitment BLOB NOT NULL CHECK(length(commitment) = 32),
                     encrypted_output BLOB NOT NULL,
                     slot INTEGER NOT NULL,
                     tx_signature TEXT NOT NULL,
                     PRIMARY KEY (rail_id, leaf_index)
                 );

                 CREATE INDEX IF NOT EXISTS idx_commitments_slot
                     ON merkle_commitments (rail_id, slot);

                 CREATE TABLE IF NOT EXISTS spent_nullifiers (
                     rail_id TEXT NOT NULL,
                     nullifier BLOB NOT NULL CHECK(length(nullifier) = 32),
                     slot INTEGER NOT NULL,
                     tx_signature TEXT NOT NULL,
                     PRIMARY KEY (rail_id, nullifier)
                 );

                 CREATE TABLE IF NOT EXISTS merkle_roots (
                     rail_id TEXT NOT NULL,
                     root_index INTEGER NOT NULL,
                     root BLOB NOT NULL CHECK(length(root) = 32),
                     leaf_count INTEGER NOT NULL,
                     PRIMARY KEY (rail_id, root_index)
                 );

                 CREATE TABLE IF NOT EXISTS merkle_frontiers (
                     rail_id TEXT PRIMARY KEY,
                     base_index INTEGER NOT NULL CHECK(base_index >= 0),
                     subtrees_blob BLOB NOT NULL CHECK(length(subtrees_blob) = 832),
                     frontier_root BLOB NOT NULL CHECK(length(frontier_root) = 32),
                     anchor_slot INTEGER NOT NULL CHECK(anchor_slot >= 0),
                     anchor_signature TEXT,
                     created_at_unix INTEGER NOT NULL
                 );",
            )
            .map_err(|e| WalletError::PublicCache(format!("schema init failed: {e}")))?;

        // Idempotent migration for pre-Milestone-2.5 SQLite databases missing `last_signature`.
        let has_last_sig: bool = {
            let mut stmt = self
                .conn
                .prepare("PRAGMA table_info(sync_checkpoints)")
                .map_err(|e| WalletError::PublicCache(format!("schema inspect failed: {e}")))?;
            let cols = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| WalletError::PublicCache(format!("schema inspect failed: {e}")))?;
            let mut found = false;
            for col in cols {
                if col.map_err(|e| WalletError::PublicCache(e.to_string()))? == "last_signature" {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_last_sig {
            self.conn
                .execute(
                    "ALTER TABLE sync_checkpoints ADD COLUMN last_signature TEXT",
                    [],
                )
                .map_err(|e| {
                    WalletError::PublicCache(format!("schema migration (last_signature) failed: {e}"))
                })?;
        }
        Ok(())
    }

    /// Atomically persists a verified public on-chain `MerkleTreeAccount` left-frontier snapshot,
    /// its verified root in `merkle_roots`, and the initial `SyncCheckpoint` inside one SQLite
    /// transaction.
    ///
    /// Fails closed if commitments already exist for `rail_id` or a frontier is already recorded
    /// (call `reset_rail_for_full_resync` explicitly before replacing an existing rail state).
    #[allow(clippy::too_many_arguments)]
    pub fn init_frontier_snapshot(
        &mut self,
        rail_id: &str,
        network: &str,
        base_index: u64,
        subtrees: &[[u8; 32]; PRIVACY_CASH_FRONTIER_HEIGHT],
        frontier_root: &[u8; 32],
        anchor_slot: u64,
        anchor_signature: Option<&str>,
    ) -> Result<MerkleFrontierSnapshot, WalletError> {
        let base_i64 = i64::try_from(base_index)
            .map_err(|_| WalletError::PublicCache("frontier base_index exceeds i64".to_string()))?;
        let slot_i64 = i64::try_from(anchor_slot)
            .map_err(|_| WalletError::PublicCache("frontier anchor_slot exceeds i64".to_string()))?;
        let last_leaf_i64 = match base_index.checked_sub(1) {
            Some(v) => Some(i64::try_from(v).map_err(|_| {
                WalletError::PublicCache("frontier last_leaf_index exceeds i64".to_string())
            })?),
            None => None,
        };

        let mut subtrees_blob = Vec::with_capacity(PRIVACY_CASH_FRONTIER_SUBTREES_BYTES);
        for node in subtrees {
            subtrees_blob.extend_from_slice(node);
        }
        debug_assert_eq!(subtrees_blob.len(), PRIVACY_CASH_FRONTIER_SUBTREES_BYTES);

        let now = Utc::now().timestamp();
        let root_hex = hex::encode(frontier_root);

        let tx = self
            .conn
            .transaction()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let existing_frontier: Option<i64> = tx
            .query_row(
                "SELECT base_index FROM merkle_frontiers WHERE rail_id = ?1",
                params![rail_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        if existing_frontier.is_some() {
            return Err(WalletError::PublicCache(format!(
                "frontier snapshot already exists for rail '{rail_id}'; reset rail explicitly before re-initializing"
            )));
        }

        let existing_commitments: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM merkle_commitments WHERE rail_id = ?1",
                params![rail_id],
                |row| row.get(0),
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        if existing_commitments > 0 {
            return Err(WalletError::PublicCache(format!(
                "cannot initialize frontier for rail '{rail_id}' while {existing_commitments} commitment(s) already exist; reset rail explicitly first"
            )));
        }

        tx.execute(
            "INSERT INTO merkle_frontiers
             (rail_id, base_index, subtrees_blob, frontier_root, anchor_slot, anchor_signature, created_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rail_id,
                base_i64,
                &subtrees_blob[..],
                &frontier_root[..],
                slot_i64,
                anchor_signature,
                now
            ],
        )
        .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        tx.execute(
            "INSERT OR REPLACE INTO merkle_roots (rail_id, root_index, root, leaf_count)
             VALUES (?1, 0, ?2, ?3)",
            params![rail_id, &frontier_root[..], base_i64],
        )
        .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        tx.execute(
            "INSERT OR REPLACE INTO sync_checkpoints
             (rail_id, network, last_slot, last_leaf_index, last_root_hex, last_signature, updated_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rail_id,
                network,
                slot_i64,
                last_leaf_i64,
                root_hex,
                anchor_signature,
                now
            ],
        )
        .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        tx.commit()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        Ok(MerkleFrontierSnapshot {
            rail_id: rail_id.to_string(),
            base_index,
            subtrees: *subtrees,
            frontier_root: *frontier_root,
            anchor_slot,
            anchor_signature: anchor_signature.map(ToString::to_string),
            created_at_unix: now,
        })
    }

    /// Loads the persisted public on-chain frontier snapshot for `rail_id`, if any.
    pub fn get_frontier_snapshot(
        &self,
        rail_id: &str,
    ) -> Result<Option<MerkleFrontierSnapshot>, WalletError> {
        struct RawFrontierRow {
            base_i64: i64,
            subtrees_blob: Vec<u8>,
            root_vec: Vec<u8>,
            slot_i64: i64,
            anchor_signature: Option<String>,
            created_at_unix: i64,
        }
        let row: Option<RawFrontierRow> = self
            .conn
            .query_row(
                "SELECT base_index, subtrees_blob, frontier_root, anchor_slot, anchor_signature, created_at_unix
                 FROM merkle_frontiers WHERE rail_id = ?1",
                params![rail_id],
                |r| {
                    Ok(RawFrontierRow {
                        base_i64: r.get(0)?,
                        subtrees_blob: r.get(1)?,
                        root_vec: r.get(2)?,
                        slot_i64: r.get(3)?,
                        anchor_signature: r.get(4)?,
                        created_at_unix: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let Some(RawFrontierRow {
            base_i64,
            subtrees_blob,
            root_vec,
            slot_i64,
            anchor_signature,
            created_at_unix,
        }) = row
        else {
            return Ok(None);
        };

        if base_i64 < 0 || slot_i64 < 0 {
            return Err(WalletError::PublicCache(
                "negative frontier base_index or anchor_slot in SQLite".to_string(),
            ));
        }
        if subtrees_blob.len() != PRIVACY_CASH_FRONTIER_SUBTREES_BYTES {
            return Err(WalletError::PublicCache(format!(
                "corrupted frontier subtrees_blob length in SQLite: expected {}, got {}",
                PRIVACY_CASH_FRONTIER_SUBTREES_BYTES,
                subtrees_blob.len()
            )));
        }
        let frontier_root: [u8; 32] = root_vec.try_into().map_err(|_| {
            WalletError::PublicCache("corrupted frontier_root length in SQLite".to_string())
        })?;
        let mut subtrees = [[0u8; 32]; PRIVACY_CASH_FRONTIER_HEIGHT];
        for (i, slot) in subtrees.iter_mut().enumerate() {
            let start = i * 32;
            slot.copy_from_slice(&subtrees_blob[start..start + 32]);
        }

        Ok(Some(MerkleFrontierSnapshot {
            rail_id: rail_id.to_string(),
            base_index: base_i64 as u64,
            subtrees,
            frontier_root,
            anchor_slot: slot_i64 as u64,
            anchor_signature,
            created_at_unix,
        }))
    }

    /// Atomically clears all public cache rows for `rail_id` (frontier, commitments, spent
    /// nullifiers, Merkle roots, and sync checkpoint) so an imported or switched wallet can cleanly
    /// re-sync from genesis or from a fresh frontier.
    pub fn reset_rail_for_full_resync(&mut self, rail_id: &str) -> Result<(), WalletError> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        tx.execute(
            "DELETE FROM merkle_frontiers WHERE rail_id = ?1",
            params![rail_id],
        )
        .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        tx.execute(
            "DELETE FROM merkle_commitments WHERE rail_id = ?1",
            params![rail_id],
        )
        .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        tx.execute(
            "DELETE FROM spent_nullifiers WHERE rail_id = ?1",
            params![rail_id],
        )
        .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        tx.execute(
            "DELETE FROM merkle_roots WHERE rail_id = ?1",
            params![rail_id],
        )
        .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        tx.execute(
            "DELETE FROM sync_checkpoints WHERE rail_id = ?1",
            params![rail_id],
        )
        .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        tx.commit()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        Ok(())
    }

    /// Returns the next expected sequential leaf index (`frontier_base_index` if no post-frontier
    /// commitments exist yet, or `(max + 1).max(frontier_base_index)` otherwise).
    pub fn next_expected_leaf_index(&self, rail_id: &str) -> Result<u64, WalletError> {
        let frontier_base: u64 = self
            .conn
            .query_row(
                "SELECT base_index FROM merkle_frontiers WHERE rail_id = ?1",
                params![rail_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?
            .map(|v| {
                if v < 0 {
                    Err(WalletError::PublicCache(
                        "negative frontier base_index corrupted in SQLite".to_string(),
                    ))
                } else {
                    Ok(v as u64)
                }
            })
            .transpose()?
            .unwrap_or(0);

        let max_idx: Option<i64> = self
            .conn
            .query_row(
                "SELECT MAX(leaf_index) FROM merkle_commitments WHERE rail_id = ?1",
                params![rail_id],
                |row| row.get(0),
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        match max_idx {
            None => Ok(frontier_base),
            Some(v) if v >= 0 => Ok(((v as u64).saturating_add(1)).max(frontier_base)),
            Some(_) => Err(WalletError::PublicCache(
                "negative leaf_index corrupted in SQLite".to_string(),
            )),
        }
    }

    /// Appends a strictly sequential batch of public commitments into SQLite inside one transaction.
    ///
    /// Rejects any gap or out-of-order leaf index so the local Poseidon Merkle tree remains 100% sound.
    pub fn append_sequential_commitments(
        &mut self,
        rail_id: &str,
        records: &[CommitmentRecord],
    ) -> Result<u64, WalletError> {
        let mut expected = self.next_expected_leaf_index(rail_id)?;
        let tx = self
            .conn
            .transaction()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        for rec in records {
            if rec.rail_id != rail_id {
                return Err(WalletError::PublicCache(format!(
                    "mismatched rail_id in batch: expected {rail_id}, got {}",
                    rec.rail_id
                )));
            }
            if rec.leaf_index != expected {
                return Err(WalletError::NonSequentialLeaf {
                    expected,
                    actual: rec.leaf_index,
                });
            }
            let leaf_i64 = i64::try_from(rec.leaf_index)
                .map_err(|_| WalletError::PublicCache("leaf_index exceeds i64".to_string()))?;
            let slot_i64 = i64::try_from(rec.slot)
                .map_err(|_| WalletError::PublicCache("slot exceeds i64".to_string()))?;

            tx.execute(
                "INSERT INTO merkle_commitments
                 (rail_id, leaf_index, commitment, encrypted_output, slot, tx_signature)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    rec.rail_id,
                    leaf_i64,
                    &rec.commitment[..],
                    &rec.encrypted_output[..],
                    slot_i64,
                    rec.tx_signature
                ],
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

            expected = expected
                .checked_add(1)
                .ok_or(crate::policy::PolicyViolation::ArithmeticOverflow)?;
        }

        tx.commit()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        Ok(expected)
    }

    /// Records a public spent nullifier observed on-chain (idempotent on duplicate replay).
    pub fn record_spent_nullifier(
        &self,
        rail_id: &str,
        nullifier: &[u8; 32],
        slot: u64,
        tx_signature: &str,
    ) -> Result<(), WalletError> {
        let slot_i64 = i64::try_from(slot)
            .map_err(|_| WalletError::PublicCache("slot exceeds i64".to_string()))?;
        self.conn
            .execute(
                "INSERT OR IGNORE INTO spent_nullifiers (rail_id, nullifier, slot, tx_signature)
                 VALUES (?1, ?2, ?3, ?4)",
                params![rail_id, &nullifier[..], slot_i64, tx_signature],
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        Ok(())
    }

    /// Checks locally whether a nullifier has already been spent on-chain (ZERO RPC calls!).
    pub fn is_nullifier_spent(
        &self,
        rail_id: &str,
        nullifier: &[u8; 32],
    ) -> Result<bool, WalletError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM spent_nullifiers WHERE rail_id = ?1 AND nullifier = ?2",
                params![rail_id, &nullifier[..]],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        Ok(found.is_some())
    }

    /// Stores a public historical Merkle root snapshot.
    pub fn record_merkle_root(
        &self,
        rail_id: &str,
        root_index: u64,
        root: &[u8; 32],
        leaf_count: u64,
    ) -> Result<(), WalletError> {
        let idx_i64 = i64::try_from(root_index)
            .map_err(|_| WalletError::PublicCache("root_index exceeds i64".to_string()))?;
        let count_i64 = i64::try_from(leaf_count)
            .map_err(|_| WalletError::PublicCache("leaf_count exceeds i64".to_string()))?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO merkle_roots (rail_id, root_index, root, leaf_count)
                 VALUES (?1, ?2, ?3, ?4)",
                params![rail_id, idx_i64, &root[..], count_i64],
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        Ok(())
    }

    /// Returns the highest cryptographically verified `leaf_count` recorded in `merkle_roots`
    /// (or the verified `merkle_frontiers.base_index` floor) for `rail_id` (`0` if no on-chain
    /// root verification has succeeded yet).
    ///
    /// Security invariant (CRITICAL-1): UTXO scanning and balance calculation MUST strictly
    /// bound reads to `leaf_index < verified_leaf_count_for_rail(rail_id)` so unverified
    /// partial-sync chunks can NEVER spoof balances or inject replayed notes.
    pub fn verified_leaf_count_for_rail(&self, rail_id: &str) -> Result<u64, WalletError> {
        let frontier_base: u64 = self
            .conn
            .query_row(
                "SELECT base_index FROM merkle_frontiers WHERE rail_id = ?1",
                params![rail_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?
            .map(|v| {
                if v < 0 {
                    Err(WalletError::PublicCache(
                        "negative frontier base_index corrupted in SQLite".to_string(),
                    ))
                } else {
                    Ok(v as u64)
                }
            })
            .transpose()?
            .unwrap_or(0);

        let count: Option<i64> = self
            .conn
            .query_row(
                "SELECT MAX(leaf_count) FROM merkle_roots WHERE rail_id = ?1",
                params![rail_id],
                |row| row.get(0),
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        let root_verified = match count {
            Some(v) if v > 0 => v as u64,
            _ => 0,
        };
        Ok(root_verified.max(frontier_base))
    }

    /// Atomically rolls back any unverified tail leaves, nullifiers, and checkpoints beyond the
    /// highest verified `merkle_roots` snapshot (and never below a verified `merkle_frontiers`
    /// snapshot) for `rail_id`, returning the verified leaf count.
    ///
    /// Security invariant (CRITICAL-1): prevents a malicious or corrupted RPC from permanently
    /// bricking SQLite with forged leaves after a `MerkleRootMismatch` or `SyncGap`, while
    /// preserving any cryptographically verified on-chain frontier snapshot intact.
    pub fn rollback_unverified_tail(&mut self, rail_id: &str) -> Result<u64, WalletError> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let frontier: Option<(u64, Vec<u8>, u64, Option<String>)> = tx
            .query_row(
                "SELECT base_index, frontier_root, anchor_slot, anchor_signature
                 FROM merkle_frontiers WHERE rail_id = ?1",
                params![rail_id],
                |row| {
                    let base: i64 = row.get(0)?;
                    let root: Vec<u8> = row.get(1)?;
                    let slot: i64 = row.get(2)?;
                    let sig: Option<String> = row.get(3)?;
                    Ok((base, root, slot, sig))
                },
            )
            .optional()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?
            .map(|(base, root, slot, sig)| {
                if base < 0 || slot < 0 {
                    Err(WalletError::PublicCache(
                        "negative frontier base_index or anchor_slot in SQLite".to_string(),
                    ))
                } else {
                    Ok((base as u64, root, slot as u64, sig))
                }
            })
            .transpose()?;

        let latest_verified: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT leaf_count, root FROM merkle_roots
                 WHERE rail_id = ?1
                 ORDER BY leaf_count DESC LIMIT 1",
                params![rail_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let existing_net: Option<String> = tx
            .query_row(
                "SELECT network FROM sync_checkpoints WHERE rail_id = ?1",
                params![rail_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        let network = existing_net.unwrap_or_else(|| {
            if rail_id.contains("devnet") {
                "devnet".to_string()
            } else {
                "mainnet".to_string()
            }
        });

        // If a verified frontier exists and no post-frontier root beyond `base_index` has been
        // verified yet, roll back cleanly to the verified frontier (preserving `merkle_frontiers`!).
        if let Some((f_base, f_root, f_slot, f_sig)) = frontier.as_ref() {
            let root_verified_count = latest_verified
                .as_ref()
                .and_then(|(cnt, _)| if *cnt > 0 { Some(*cnt as u64) } else { None })
                .unwrap_or(0);
            if root_verified_count <= *f_base {
                let f_base_i64 = i64::try_from(*f_base)
                    .map_err(|_| WalletError::PublicCache("frontier base_index exceeds i64".to_string()))?;
                let f_slot_i64 = i64::try_from(*f_slot)
                    .map_err(|_| WalletError::PublicCache("frontier anchor_slot exceeds i64".to_string()))?;
                let last_leaf_i64 = match f_base.checked_sub(1) {
                    Some(v) => Some(i64::try_from(v).map_err(|_| {
                        WalletError::PublicCache("frontier last_leaf_index exceeds i64".to_string())
                    })?),
                    None => None,
                };
                tx.execute(
                    "DELETE FROM merkle_commitments WHERE rail_id = ?1",
                    params![rail_id],
                )
                .map_err(|e| WalletError::PublicCache(e.to_string()))?;
                tx.execute(
                    "DELETE FROM spent_nullifiers WHERE rail_id = ?1",
                    params![rail_id],
                )
                .map_err(|e| WalletError::PublicCache(e.to_string()))?;
                tx.execute(
                    "DELETE FROM merkle_roots WHERE rail_id = ?1 AND leaf_count > ?2",
                    params![rail_id, f_base_i64],
                )
                .map_err(|e| WalletError::PublicCache(e.to_string()))?;
                tx.execute(
                    "INSERT OR REPLACE INTO merkle_roots (rail_id, root_index, root, leaf_count)
                     VALUES (?1, 0, ?2, ?3)",
                    params![rail_id, &f_root[..], f_base_i64],
                )
                .map_err(|e| WalletError::PublicCache(e.to_string()))?;
                let now = Utc::now().timestamp();
                tx.execute(
                    "INSERT OR REPLACE INTO sync_checkpoints
                     (rail_id, network, last_slot, last_leaf_index, last_root_hex, last_signature, updated_at_unix)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        rail_id,
                        network,
                        f_slot_i64,
                        last_leaf_i64,
                        hex::encode(f_root),
                        f_sig.as_deref(),
                        now
                    ],
                )
                .map_err(|e| WalletError::PublicCache(e.to_string()))?;
                tx.commit()
                    .map_err(|e| WalletError::PublicCache(e.to_string()))?;
                return Ok(*f_base);
            }
        }

        let verified_count = match latest_verified {
            Some((cnt, _)) if cnt > 0 => cnt as u64,
            _ => {
                tx.execute(
                    "DELETE FROM merkle_commitments WHERE rail_id = ?1",
                    params![rail_id],
                )
                .map_err(|e| WalletError::PublicCache(e.to_string()))?;
                tx.execute(
                    "DELETE FROM spent_nullifiers WHERE rail_id = ?1",
                    params![rail_id],
                )
                .map_err(|e| WalletError::PublicCache(e.to_string()))?;
                tx.execute(
                    "DELETE FROM sync_checkpoints WHERE rail_id = ?1",
                    params![rail_id],
                )
                .map_err(|e| WalletError::PublicCache(e.to_string()))?;
                tx.commit()
                    .map_err(|e| WalletError::PublicCache(e.to_string()))?;
                return Ok(0);
            }
        };

        let (_, verified_root_bytes) = latest_verified.expect("checked Some above");
        let verified_count_i64 = i64::try_from(verified_count)
            .map_err(|_| WalletError::PublicCache("verified_count exceeds i64".to_string()))?;
        let last_verified_leaf_i64 = verified_count_i64 - 1;

        tx.execute(
            "DELETE FROM merkle_commitments WHERE rail_id = ?1 AND leaf_index >= ?2",
            params![rail_id, verified_count_i64],
        )
        .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let tail_meta: Option<(i64, String)> = tx
            .query_row(
                "SELECT slot, tx_signature FROM merkle_commitments
                 WHERE rail_id = ?1 AND leaf_index = ?2",
                params![rail_id, last_verified_leaf_i64],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let (verified_slot_i64, verified_sig) = match tail_meta {
            Some((slot_i64, sig)) => (slot_i64.max(0), Some(sig)),
            None => match frontier {
                Some((_, _, f_slot, f_sig)) => (
                    i64::try_from(f_slot).map_err(|_| {
                        WalletError::PublicCache("frontier anchor_slot exceeds i64".to_string())
                    })?,
                    f_sig,
                ),
                None => (0i64, None),
            },
        };

        tx.execute(
            "DELETE FROM spent_nullifiers
             WHERE rail_id = ?1
               AND (slot > ?2
                    OR (slot = ?2
                        AND tx_signature NOT IN (
                            SELECT tx_signature FROM merkle_commitments WHERE rail_id = ?1
                        )))",
            params![rail_id, verified_slot_i64],
        )
        .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let root_hex = hex::encode(&verified_root_bytes);
        let now = Utc::now().timestamp();
        tx.execute(
            "INSERT OR REPLACE INTO sync_checkpoints
             (rail_id, network, last_slot, last_leaf_index, last_root_hex, last_signature, updated_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rail_id,
                network,
                verified_slot_i64,
                Some(last_verified_leaf_i64),
                root_hex,
                verified_sig.as_deref(),
                now
            ],
        )
        .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        tx.commit()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        Ok(verified_count)
    }

    /// Upserts a public sync progress checkpoint (preserving any existing `last_signature` if not overridden).
    pub fn upsert_checkpoint(
        &self,
        rail_id: &str,
        network: &str,
        last_slot: u64,
        last_leaf_index: Option<u64>,
        last_root_hex: &str,
    ) -> Result<(), WalletError> {
        let existing_sig = self.get_checkpoint(rail_id)?.and_then(|c| c.last_signature);
        self.upsert_checkpoint_with_signature(
            rail_id,
            network,
            last_slot,
            last_leaf_index,
            last_root_hex,
            existing_sig.as_deref(),
        )
    }

    /// Upserts a public sync progress checkpoint including the last processed pool transaction
    /// signature (used for `getSignaturesForAddress` `until` pagination and resumable chunked sync).
    pub fn upsert_checkpoint_with_signature(
        &self,
        rail_id: &str,
        network: &str,
        last_slot: u64,
        last_leaf_index: Option<u64>,
        last_root_hex: &str,
        last_signature: Option<&str>,
    ) -> Result<(), WalletError> {
        let slot_i64 = i64::try_from(last_slot)
            .map_err(|_| WalletError::PublicCache("slot exceeds i64".to_string()))?;
        let leaf_i64 = match last_leaf_index {
            Some(v) => Some(
                i64::try_from(v)
                    .map_err(|_| WalletError::PublicCache("leaf_index exceeds i64".to_string()))?,
            ),
            None => None,
        };
        let now = Utc::now().timestamp();
        self.conn
            .execute(
                "INSERT OR REPLACE INTO sync_checkpoints
                 (rail_id, network, last_slot, last_leaf_index, last_root_hex, last_signature, updated_at_unix)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    rail_id,
                    network,
                    slot_i64,
                    leaf_i64,
                    last_root_hex,
                    last_signature,
                    now
                ],
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        Ok(())
    }

    /// Atomically commits a sequential chunk of public commitments, spent nullifiers, and the
    /// updated `(last_slot, last_leaf_index, last_root_hex, last_signature)` checkpoint inside a
    /// single SQLite transaction so an interrupted or rate-limited sync resumes cleanly without
    /// duplicating or skipping leaves.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_sync_chunk(
        &mut self,
        rail_id: &str,
        network: &str,
        commitments: &[CommitmentRecord],
        nullifiers: &[([u8; 32], u64, String)],
        last_slot: u64,
        last_leaf_index: Option<u64>,
        last_root_hex: &str,
        last_signature: Option<&str>,
    ) -> Result<(u64, usize), WalletError> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let frontier_base: u64 = tx
            .query_row(
                "SELECT base_index FROM merkle_frontiers WHERE rail_id = ?1",
                params![rail_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?
            .map(|v| {
                if v < 0 {
                    Err(WalletError::PublicCache(
                        "negative frontier base_index corrupted in SQLite".to_string(),
                    ))
                } else {
                    Ok(v as u64)
                }
            })
            .transpose()?
            .unwrap_or(0);

        let max_idx: Option<i64> = tx
            .query_row(
                "SELECT MAX(leaf_index) FROM merkle_commitments WHERE rail_id = ?1",
                params![rail_id],
                |row| row.get(0),
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        let mut expected = match max_idx {
            None => frontier_base,
            Some(v) if v >= 0 => ((v as u64).saturating_add(1)).max(frontier_base),
            Some(_) => {
                return Err(WalletError::PublicCache(
                    "negative leaf_index corrupted in SQLite".to_string(),
                ));
            }
        };

        let mut inserted_commitments = 0u64;
        for rec in commitments {
            if rec.rail_id != rail_id {
                return Err(WalletError::PublicCache(format!(
                    "mismatched rail_id in sync chunk: expected {rail_id}, got {}",
                    rec.rail_id
                )));
            }
            if rec.leaf_index != expected {
                return Err(WalletError::NonSequentialLeaf {
                    expected,
                    actual: rec.leaf_index,
                });
            }
            let leaf_i64 = i64::try_from(rec.leaf_index)
                .map_err(|_| WalletError::PublicCache("leaf_index exceeds i64".to_string()))?;
            let slot_i64 = i64::try_from(rec.slot)
                .map_err(|_| WalletError::PublicCache("slot exceeds i64".to_string()))?;
            tx.execute(
                "INSERT INTO merkle_commitments
                 (rail_id, leaf_index, commitment, encrypted_output, slot, tx_signature)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    rec.rail_id,
                    leaf_i64,
                    &rec.commitment[..],
                    &rec.encrypted_output[..],
                    slot_i64,
                    rec.tx_signature
                ],
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
            expected = expected
                .checked_add(1)
                .ok_or(crate::policy::PolicyViolation::ArithmeticOverflow)?;
            inserted_commitments = inserted_commitments.saturating_add(1);
        }

        let mut inserted_nullifiers = 0usize;
        for (nullifier, slot, sig) in nullifiers {
            let slot_i64 = i64::try_from(*slot)
                .map_err(|_| WalletError::PublicCache("slot exceeds i64".to_string()))?;
            let changed = tx
                .execute(
                    "INSERT OR IGNORE INTO spent_nullifiers (rail_id, nullifier, slot, tx_signature)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![rail_id, &nullifier[..], slot_i64, sig],
                )
                .map_err(|e| WalletError::PublicCache(e.to_string()))?;
            inserted_nullifiers += changed;
        }

        let slot_i64 = i64::try_from(last_slot)
            .map_err(|_| WalletError::PublicCache("slot exceeds i64".to_string()))?;
        let leaf_i64 = match last_leaf_index {
            Some(v) => Some(
                i64::try_from(v)
                    .map_err(|_| WalletError::PublicCache("leaf_index exceeds i64".to_string()))?,
            ),
            None => None,
        };
        let now = Utc::now().timestamp();
        tx.execute(
            "INSERT OR REPLACE INTO sync_checkpoints
             (rail_id, network, last_slot, last_leaf_index, last_root_hex, last_signature, updated_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rail_id,
                network,
                slot_i64,
                leaf_i64,
                last_root_hex,
                last_signature,
                now
            ],
        )
        .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        tx.commit()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        Ok((inserted_commitments, inserted_nullifiers))
    }

    /// Returns aggregate counts and checkpoints for the UI dashboard.
    pub fn stats(&self) -> Result<PublicCacheStats, WalletError> {
        let commitment_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM merkle_commitments", [], |r| r.get(0))
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        let spent_nullifier_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM spent_nullifiers", [], |r| r.get(0))
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        let merkle_root_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM merkle_roots", [], |r| r.get(0))
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let mut stmt = self
            .conn
            .prepare(
                "SELECT rail_id, network, last_slot, last_leaf_index, last_root_hex, last_signature, updated_at_unix
                 FROM sync_checkpoints ORDER BY rail_id ASC",
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let rows = stmt
            .query_map([], |row| {
                let last_slot: i64 = row.get(2)?;
                let last_leaf: Option<i64> = row.get(3)?;
                Ok(SyncCheckpoint {
                    rail_id: row.get(0)?,
                    network: row.get(1)?,
                    last_slot: last_slot.max(0) as u64,
                    last_leaf_index: last_leaf.map(|v| v.max(0) as u64),
                    last_root_hex: row.get(4)?,
                    last_signature: row.get(5)?,
                    updated_at_unix: row.get(6)?,
                })
            })
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let mut checkpoints = Vec::new();
        for item in rows {
            checkpoints.push(item.map_err(|e| WalletError::PublicCache(e.to_string()))?);
        }

        Ok(PublicCacheStats {
            commitment_count: commitment_count.max(0) as u64,
            spent_nullifier_count: spent_nullifier_count.max(0) as u64,
            merkle_root_count: merkle_root_count.max(0) as u64,
            checkpoints,
        })
    }

    /// Loads sequential public commitments for `rail_id` starting at `start_leaf_index` (inclusive).
    pub fn load_commitments_from(
        &self,
        rail_id: &str,
        start_leaf_index: u64,
    ) -> Result<Vec<CommitmentRecord>, WalletError> {
        let start_i64 = i64::try_from(start_leaf_index)
            .map_err(|_| WalletError::PublicCache("start_leaf_index exceeds i64".to_string()))?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT rail_id, leaf_index, commitment, encrypted_output, slot, tx_signature
                 FROM merkle_commitments
                 WHERE rail_id = ?1 AND leaf_index >= ?2
                 ORDER BY leaf_index ASC",
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let rows = stmt
            .query_map(params![rail_id, start_i64], |row| {
                let leaf_idx: i64 = row.get(1)?;
                let comm_vec: Vec<u8> = row.get(2)?;
                let enc_vec: Vec<u8> = row.get(3)?;
                let slot_i64: i64 = row.get(4)?;
                Ok((
                    row.get::<_, String>(0)?,
                    leaf_idx,
                    comm_vec,
                    enc_vec,
                    slot_i64,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let (rid, leaf_idx, comm_vec, encrypted_output, slot_i64, tx_signature) =
                row.map_err(|e| WalletError::PublicCache(e.to_string()))?;
            let commitment: [u8; 32] = comm_vec.try_into().map_err(|_| {
                WalletError::PublicCache("corrupted commitment length in SQLite".to_string())
            })?;
            out.push(CommitmentRecord {
                rail_id: rid,
                leaf_index: leaf_idx.max(0) as u64,
                commitment,
                encrypted_output,
                slot: slot_i64.max(0) as u64,
                tx_signature,
            });
        }
        Ok(out)
    }

    /// Loads sequential public commitments for `rail_id` strictly within
    /// `[start_leaf_index, end_leaf_index_exclusive)` (used to bound UTXO scanning exclusively to
    /// leaves covered by a cryptographically verified on-chain Merkle root).
    pub fn load_commitments_range(
        &self,
        rail_id: &str,
        start_leaf_index: u64,
        end_leaf_index_exclusive: u64,
    ) -> Result<Vec<CommitmentRecord>, WalletError> {
        if start_leaf_index >= end_leaf_index_exclusive {
            return Ok(Vec::new());
        }
        let start_i64 = i64::try_from(start_leaf_index)
            .map_err(|_| WalletError::PublicCache("start_leaf_index exceeds i64".to_string()))?;
        let end_i64 = i64::try_from(end_leaf_index_exclusive)
            .map_err(|_| WalletError::PublicCache("end_leaf_index exceeds i64".to_string()))?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT rail_id, leaf_index, commitment, encrypted_output, slot, tx_signature
                 FROM merkle_commitments
                 WHERE rail_id = ?1 AND leaf_index >= ?2 AND leaf_index < ?3
                 ORDER BY leaf_index ASC",
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let rows = stmt
            .query_map(params![rail_id, start_i64, end_i64], |row| {
                let leaf_idx: i64 = row.get(1)?;
                let comm_vec: Vec<u8> = row.get(2)?;
                let enc_vec: Vec<u8> = row.get(3)?;
                let slot_i64: i64 = row.get(4)?;
                Ok((
                    row.get::<_, String>(0)?,
                    leaf_idx,
                    comm_vec,
                    enc_vec,
                    slot_i64,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let (rid, leaf_idx, comm_vec, encrypted_output, slot_i64, tx_signature) =
                row.map_err(|e| WalletError::PublicCache(e.to_string()))?;
            let commitment: [u8; 32] = comm_vec.try_into().map_err(|_| {
                WalletError::PublicCache("corrupted commitment length in SQLite".to_string())
            })?;
            out.push(CommitmentRecord {
                rail_id: rid,
                leaf_index: leaf_idx.max(0) as u64,
                commitment,
                encrypted_output,
                slot: slot_i64.max(0) as u64,
                tx_signature,
            });
        }
        Ok(out)
    }

    /// Batch-records multiple public spent nullifiers inside one SQLite transaction.
    pub fn record_spent_nullifiers_batch(
        &mut self,
        rail_id: &str,
        entries: &[([u8; 32], u64, String)],
    ) -> Result<usize, WalletError> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        let mut inserted = 0usize;
        for (nullifier, slot, sig) in entries {
            let slot_i64 = i64::try_from(*slot)
                .map_err(|_| WalletError::PublicCache("slot exceeds i64".to_string()))?;
            let changed = tx
                .execute(
                    "INSERT OR IGNORE INTO spent_nullifiers (rail_id, nullifier, slot, tx_signature)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![rail_id, &nullifier[..], slot_i64, sig],
                )
                .map_err(|e| WalletError::PublicCache(e.to_string()))?;
            inserted += changed;
        }
        tx.commit()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        Ok(inserted)
    }

    /// Returns the public sync checkpoint for `rail_id`, if any.
    pub fn get_checkpoint(&self, rail_id: &str) -> Result<Option<SyncCheckpoint>, WalletError> {
        self.conn
            .query_row(
                "SELECT rail_id, network, last_slot, last_leaf_index, last_root_hex, last_signature, updated_at_unix
                 FROM sync_checkpoints WHERE rail_id = ?1",
                params![rail_id],
                |row| {
                    let last_slot: i64 = row.get(2)?;
                    let last_leaf: Option<i64> = row.get(3)?;
                    Ok(SyncCheckpoint {
                        rail_id: row.get(0)?,
                        network: row.get(1)?,
                        last_slot: last_slot.max(0) as u64,
                        last_leaf_index: last_leaf.map(|v| v.max(0) as u64),
                        last_root_hex: row.get(4)?,
                        last_signature: row.get(5)?,
                        updated_at_unix: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(|e| WalletError::PublicCache(e.to_string()))
    }

    /// Returns the total synced commitment count for `rail_id`.
    pub fn commitment_count_for_rail(&self, rail_id: &str) -> Result<u64, WalletError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM merkle_commitments WHERE rail_id = ?1",
                params![rail_id],
                |r| r.get(0),
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        Ok(count.max(0) as u64)
    }

    /// Returns the total synced spent nullifier count for `rail_id`.
    pub fn spent_nullifier_count_for_rail(&self, rail_id: &str) -> Result<u64, WalletError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM spent_nullifiers WHERE rail_id = ?1",
                params![rail_id],
                |r| r.get(0),
            )
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        Ok(count.max(0) as u64)
    }

    /// Returns the latest stored Merkle root and leaf count for `rail_id` (ordered by
    /// `leaf_count DESC` so 100-root ring-buffer wrap-around never returns a stale root; Red-Team MEDIUM-2).
    pub fn latest_merkle_root(&self, rail_id: &str) -> Result<Option<([u8; 32], u64)>, WalletError> {
        let row: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT root, leaf_count FROM merkle_roots
                 WHERE rail_id = ?1 ORDER BY leaf_count DESC LIMIT 1",
                params![rail_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        match row {
            None => Ok(None),
            Some((root_vec, leaf_count)) => {
                let root: [u8; 32] = root_vec.try_into().map_err(|_| {
                    WalletError::PublicCache("corrupted root length in SQLite".to_string())
                })?;
                Ok(Some((root, leaf_count.max(0) as u64)))
            }
        }
    }

    /// Lists all SQLite table and column names for automated schema-isolation auditing.
    pub fn audit_schema_columns(&self) -> Result<Vec<(String, String)>, WalletError> {
        let mut tables_stmt = self
            .conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;
        let tables: Vec<String> = tables_stmt
            .query_map([], |row| row.get(0))
            .map_err(|e| WalletError::PublicCache(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| WalletError::PublicCache(e.to_string()))?;

        let mut out = Vec::new();
        for table in tables {
            let pragma = format!("PRAGMA table_info({table})");
            let mut cols_stmt = self
                .conn
                .prepare(&pragma)
                .map_err(|e| WalletError::PublicCache(e.to_string()))?;
            let cols: Vec<String> = cols_stmt
                .query_map([], |row| row.get(1))
                .map_err(|e| WalletError::PublicCache(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| WalletError::PublicCache(e.to_string()))?;
            for col in cols {
                out.push((table.clone(), col));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frontier_snapshot_lifecycle_rollback_preservation_and_reset() {
        let mut cache = PublicSyncCache::open_in_memory().expect("open");
        let rail = "privacy-cash-mainnet-sol";
        let mut subtrees = [[0u8; 32]; PRIVACY_CASH_FRONTIER_HEIGHT];
        for (i, s) in subtrees.iter_mut().enumerate() {
            s[0] = (i as u8) + 1;
            s[31] = 0xA5;
        }
        let frontier_root = [0x42u8; 32];

        // 1. Atomic init at base_index = 913_500
        let snap = cache
            .init_frontier_snapshot(
                rail,
                "mainnet",
                913_500,
                &subtrees,
                &frontier_root,
                300_000_000,
                Some("AnchorSig11111111111111111111111111111111111111111111111111111111111111"),
            )
            .expect("init frontier");
        assert_eq!(snap.base_index, 913_500);
        assert_eq!(snap.subtrees, subtrees);
        assert_eq!(snap.frontier_root, frontier_root);
        assert_eq!(snap.anchor_slot, 300_000_000);

        // Round-trip read
        let loaded = cache
            .get_frontier_snapshot(rail)
            .expect("get")
            .expect("some");
        assert_eq!(loaded, snap);

        // Re-initializing an existing frontier MUST fail closed.
        assert!(cache
            .init_frontier_snapshot(rail, "mainnet", 913_500, &subtrees, &frontier_root, 300_000_000, None)
            .is_err());

        assert_eq!(cache.next_expected_leaf_index(rail).expect("next"), 913_500);
        assert_eq!(cache.verified_leaf_count_for_rail(rail).expect("verified"), 913_500);
        let cp = cache.get_checkpoint(rail).expect("cp").expect("some cp");
        assert_eq!(cp.last_leaf_index, Some(913_499));
        assert_eq!(cp.last_slot, 300_000_000);
        assert_eq!(
            cp.last_signature.as_deref(),
            Some("AnchorSig11111111111111111111111111111111111111111111111111111111111111")
        );

        // 2. Reject pre-frontier leaf index 913_499 and gap 913_501
        let bad_pre = CommitmentRecord {
            rail_id: rail.to_string(),
            leaf_index: 913_499,
            commitment: [1u8; 32],
            encrypted_output: vec![9, 9],
            slot: 300_000_001,
            tx_signature: "SigPre".to_string(),
        };
        assert!(cache
            .commit_sync_chunk(rail, "mainnet", &[bad_pre], &[], 300_000_001, Some(913_499), "00", Some("SigPre"))
            .is_err());

        // 3. Commit an unverified chunk (913_500, 913_501) + nullifier, WITHOUT recording merkle_roots
        let unverified_chunk = vec![
            CommitmentRecord {
                rail_id: rail.to_string(),
                leaf_index: 913_500,
                commitment: [0x11u8; 32],
                encrypted_output: vec![1, 2],
                slot: 300_000_010,
                tx_signature: "BadSig1".to_string(),
            },
            CommitmentRecord {
                rail_id: rail.to_string(),
                leaf_index: 913_501,
                commitment: [0x22u8; 32],
                encrypted_output: vec![3, 4],
                slot: 300_000_010,
                tx_signature: "BadSig1".to_string(),
            },
        ];
        cache
            .commit_sync_chunk(
                rail,
                "mainnet",
                &unverified_chunk,
                &[([0xEEu8; 32], 300_000_010, "BadSig1".to_string())],
                300_000_010,
                Some(913_501),
                "deadbeef",
                Some("BadSig1"),
            )
            .expect("commit unverified chunk");
        assert_eq!(cache.next_expected_leaf_index(rail).expect("next"), 913_502);
        // CRITICAL-1: verified_leaf_count MUST remain 913_500!
        assert_eq!(cache.verified_leaf_count_for_rail(rail).expect("verified"), 913_500);

        // 4. Rollback unverified tail MUST restore back to 913_500 + anchor_slot/sig and KEEP frontier!
        let rolled = cache.rollback_unverified_tail(rail).expect("rollback");
        assert_eq!(rolled, 913_500);
        assert!(cache.get_frontier_snapshot(rail).expect("frontier").is_some());
        assert_eq!(cache.next_expected_leaf_index(rail).expect("next"), 913_500);
        assert_eq!(cache.commitment_count_for_rail(rail).expect("cnt"), 0);
        assert_eq!(cache.spent_nullifier_count_for_rail(rail).expect("nf"), 0);
        let cp_after = cache.get_checkpoint(rail).expect("cp").expect("some");
        assert_eq!(cp_after.last_leaf_index, Some(913_499));
        assert_eq!(cp_after.last_slot, 300_000_000);
        assert_eq!(
            cp_after.last_signature.as_deref(),
            Some("AnchorSig11111111111111111111111111111111111111111111111111111111111111")
        );

        // 5. Commit & verify 4 post-frontier leaves (913_500..913_504), then fail & rollback 913_504..913_506!
        let verified_chunk: Vec<CommitmentRecord> = (913_500..913_504)
            .map(|idx| CommitmentRecord {
                rail_id: rail.to_string(),
                leaf_index: idx,
                commitment: [idx as u8; 32],
                encrypted_output: vec![7, 8],
                slot: 300_000_020,
                tx_signature: "GoodSig1".to_string(),
            })
            .collect();
        let root_913_504 = [0x99u8; 32];
        cache
            .commit_sync_chunk(
                rail,
                "mainnet",
                &verified_chunk,
                &[([0xAAu8; 32], 300_000_020, "GoodSig1".to_string())],
                300_000_020,
                Some(913_503),
                &hex::encode(root_913_504),
                Some("GoodSig1"),
            )
            .expect("commit verified");
        cache
            .record_merkle_root(rail, 4, &root_913_504, 913_504)
            .expect("record root");
        assert_eq!(cache.next_expected_leaf_index(rail).expect("next"), 913_504);
        assert_eq!(cache.verified_leaf_count_for_rail(rail).expect("verified"), 913_504);

        let bad_tail = vec![CommitmentRecord {
            rail_id: rail.to_string(),
            leaf_index: 913_504,
            commitment: [0xFFu8; 32],
            encrypted_output: vec![0xFF],
            slot: 300_000_030,
            tx_signature: "ForgedSig2".to_string(),
        }];
        cache
            .commit_sync_chunk(
                rail,
                "mainnet",
                &bad_tail,
                &[([0xBBu8; 32], 300_000_030, "ForgedSig2".to_string())],
                300_000_030,
                Some(913_504),
                "badbad",
                Some("ForgedSig2"),
            )
            .expect("commit bad tail");
        let rolled2 = cache.rollback_unverified_tail(rail).expect("rollback2");
        assert_eq!(rolled2, 913_504);
        assert!(cache.get_frontier_snapshot(rail).expect("frontier").is_some());
        assert_eq!(cache.next_expected_leaf_index(rail).expect("next"), 913_504);
        assert_eq!(cache.commitment_count_for_rail(rail).expect("cnt"), 4);
        assert!(cache.is_nullifier_spent(rail, &[0xAAu8; 32]).expect("good nf"));
        assert!(!cache.is_nullifier_spent(rail, &[0xBBu8; 32]).expect("bad nf rolled back"));
        let cp2 = cache.get_checkpoint(rail).expect("cp2").expect("some");
        assert_eq!(cp2.last_leaf_index, Some(913_503));
        assert_eq!(cp2.last_signature.as_deref(), Some("GoodSig1"));

        // 6. Full resync reset clears everything cleanly
        cache.reset_rail_for_full_resync(rail).expect("reset");
        assert!(cache.get_frontier_snapshot(rail).expect("no frontier").is_none());
        assert_eq!(cache.next_expected_leaf_index(rail).expect("next 0"), 0);
        assert_eq!(cache.verified_leaf_count_for_rail(rail).expect("verified 0"), 0);
        assert_eq!(cache.commitment_count_for_rail(rail).expect("cnt 0"), 0);
        assert!(cache.get_checkpoint(rail).expect("no cp").is_none());
    }

    #[test]
    fn init_frontier_rejects_non_empty_historical_rail() {
        let mut cache = PublicSyncCache::open_in_memory().expect("open");
        let rail = "privacy-cash-devnet-sol";
        cache
            .append_sequential_commitments(
                rail,
                &[CommitmentRecord {
                    rail_id: rail.to_string(),
                    leaf_index: 0,
                    commitment: [1u8; 32],
                    encrypted_output: vec![1],
                    slot: 10,
                    tx_signature: "sig0".to_string(),
                }],
            )
            .expect("append 0");
        let subtrees = [[0u8; 32]; PRIVACY_CASH_FRONTIER_HEIGHT];
        assert!(cache
            .init_frontier_snapshot(rail, "devnet", 100, &subtrees, &[0u8; 32], 50, None)
            .is_err());
    }

    #[test]
    fn red_team_m2_5b_medium2_latest_merkle_root_orders_by_leaf_count_after_ring_wrap() {
        let cache = PublicSyncCache::open_in_memory().expect("open");
        let rail = "privacy-cash-mainnet-sol";
        let root_early = [0x11u8; 32];
        let root_wrapped = [0x99u8; 32];
        // root_index = 4 at leaf_count = 913_504, then ring wraps to root_index = 0 at leaf_count = 913_600.
        cache
            .record_merkle_root(rail, 4, &root_early, 913_504)
            .expect("record early");
        cache
            .record_merkle_root(rail, 0, &root_wrapped, 913_600)
            .expect("record wrapped");
        let (latest_root, latest_count) = cache
            .latest_merkle_root(rail)
            .expect("query")
            .expect("some");
        assert_eq!(latest_root, root_wrapped);
        assert_eq!(latest_count, 913_600);
    }
}

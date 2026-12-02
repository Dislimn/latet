//! Complete 9-asset Privacy Cash Solana L1 registry (Mainnet & Devnet mints)
//! verified directly against `Privacy-Cash/privacy-cash/anchor/programs/zkcash/src/lib.rs:40-62`,
//! `Privacy-Cash/privacy-cash-sdk/src/utils/constants.ts:36-142`, and live `api3.privacycash.org/config`.

use crate::{RailError, SupportedAsset};
use ark_bn254::Fr;
use ark_ff::PrimeField;
use num_bigint::BigUint;
use num_traits::Num;
use serde::{Deserialize, Serialize};
use zk_wallet_core::{NetworkKind, SolanaPubkey};

/// Native SOL pseudo-mint address used inside Privacy Cash's `ExtData` & Circom circuit
/// (`anchor/programs/zkcash/src/utils.rs:14`).
pub const PRIVACY_CASH_SOL_MINT_STR: &str = "11111111111111111111111111111112";

/// Standard SPL Token Program ID (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`).
pub const SPL_TOKEN_PROGRAM_ID_STR: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";

/// Standard SPL Associated Token Account Program ID (`ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`).
pub const SPL_ASSOCIATED_TOKEN_PROGRAM_ID_STR: &str =
    "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

/// Solana System Program ID (`11111111111111111111111111111111`).
pub const SYSTEM_PROGRAM_ID_STR: &str = "11111111111111111111111111111111";

/// Solana Compute Budget Program ID (`ComputeBudget111111111111111111111111111111`).
pub const COMPUTE_BUDGET_PROGRAM_ID_STR: &str = "ComputeBudget111111111111111111111111111111";

/// Full asset descriptor for a Privacy Cash supported Solana asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyCashAssetSpec {
    pub symbol: &'static str,
    pub name: &'static str,
    pub decimals: u8,
    pub is_native_sol: bool,
    pub yield_bearing: bool,
    /// Whether new deposits are enabled (note: `stORE-legacy` is withdraw-only per `depositSPL.ts:40`).
    pub deposits_enabled: bool,
    pub mainnet_mint: &'static str,
    pub devnet_mint: &'static str,
    /// Relayer API token query key (handles Privacy Cash's `store`/`newstore` alias quirk).
    pub relayer_token_key: &'static str,
    /// Default minimum public withdrawal in base units (matches live `api3.privacycash.org/config`).
    pub default_min_withdrawal_units: u64,
    /// Fallback flat relayer rent fee in base units when live config is unavailable.
    pub default_flat_fee_units: u64,
    pub notes: &'static str,
}

impl PrivacyCashAssetSpec {
    pub fn mint_str(&self, network: NetworkKind) -> &'static str {
        match network {
            NetworkKind::Mainnet => self.mainnet_mint,
            NetworkKind::Devnet => self.devnet_mint,
        }
    }

    pub fn mint_pubkey(&self, network: NetworkKind) -> SolanaPubkey {
        SolanaPubkey::from_base58(self.mint_str(network))
            .expect("verified static Privacy Cash mint pubkey must be valid base58")
    }

    pub fn units_per_token(&self) -> u64 {
        10u64.pow(self.decimals as u32)
    }

    pub fn to_supported_asset(&self) -> SupportedAsset {
        SupportedAsset {
            symbol: self.symbol.to_string(),
            name: self.name.to_string(),
            decimals: self.decimals,
            yield_bearing: self.yield_bearing,
            notes: self.notes.to_string(),
        }
    }
}

/// Verified 9-asset Privacy Cash Solana L1 allowlist (`lib.rs:40-62`).
pub const PRIVACY_CASH_ASSETS: &[PrivacyCashAssetSpec] = &[
    PrivacyCashAssetSpec {
        symbol: "SOL",
        name: "Solana",
        decimals: 9,
        is_native_sol: true,
        yield_bearing: false,
        deposits_enabled: true,
        mainnet_mint: PRIVACY_CASH_SOL_MINT_STR,
        devnet_mint: PRIVACY_CASH_SOL_MINT_STR,
        relayer_token_key: "sol",
        default_min_withdrawal_units: 10_000_000, // 0.01 SOL
        default_flat_fee_units: 6_000_000,        // 0.006 SOL
        notes: "Native SOL shielded pool (0.35% + 0.006 SOL gross-up withdrawal)",
    },
    PrivacyCashAssetSpec {
        symbol: "USDC",
        name: "USD Coin",
        decimals: 6,
        is_native_sol: false,
        yield_bearing: false,
        deposits_enabled: true,
        mainnet_mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        devnet_mint: "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
        relayer_token_key: "usdc",
        default_min_withdrawal_units: 2_000_000, // 2 USDC
        default_flat_fee_units: 423_000,         // ~0.423 USDC
        notes: "SPL USDC (0-SOL stealth receives use 1-tx atomic flash-sponsor)",
    },
    PrivacyCashAssetSpec {
        symbol: "USDT",
        name: "Tether USD",
        decimals: 6,
        is_native_sol: false,
        yield_bearing: false,
        deposits_enabled: true,
        mainnet_mint: "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
        devnet_mint: "EcFc2cMyZxaKBkFK1XooxiyDyCPneLXiMwSJiVY6eTad",
        relayer_token_key: "usdt",
        default_min_withdrawal_units: 2_000_000, // 2 USDT
        default_flat_fee_units: 423_000,         // ~0.423 USDT
        notes: "SPL USDT",
    },
    PrivacyCashAssetSpec {
        symbol: "jlWSOL",
        name: "Jupiter Lend Wrapped SOL",
        decimals: 9,
        is_native_sol: false,
        yield_bearing: true,
        deposits_enabled: true,
        mainnet_mint: "2uQsyo1fXXQkDtcpXnLofWy88PxcvnfH2L8FPSE62FVU",
        devnet_mint: "8wBeZG358JQxdsPUVaRJY1viRPkx8Auoh8NvpFscbQka",
        relayer_token_key: "jlwsol",
        default_min_withdrawal_units: 10_000_000, // 0.01 jlWSOL
        default_flat_fee_units: 5_703_000,        // ~0.005703 jlWSOL
        notes: "Yield-bearing shielded SOL via Jupiter Lend",
    },
    PrivacyCashAssetSpec {
        symbol: "jlUSDC",
        name: "Jupiter Lend USDC",
        decimals: 6,
        is_native_sol: false,
        yield_bearing: true,
        deposits_enabled: true,
        mainnet_mint: "9BEcn9aPEmhSPbPQeFGjidRiEKki46fVQDyPpSQXPA2D",
        devnet_mint: "Fv7iYNEmq277whRwAFbCqNY3Qz9r73gwDRLrw5yiNmtf",
        relayer_token_key: "jlusdc",
        default_min_withdrawal_units: 2_000_000, // 2 jlUSDC
        default_flat_fee_units: 395_000,         // ~0.395 jlUSDC
        notes: "Yield-bearing shielded USDC via Jupiter Lend",
    },
    PrivacyCashAssetSpec {
        symbol: "ORE",
        name: "ORE",
        decimals: 11,
        is_native_sol: false,
        yield_bearing: false,
        deposits_enabled: true,
        mainnet_mint: "oreoU2P8bN6jkk3jbaiVxYnG1dCXcYxwhwyK9jSybcp",
        devnet_mint: "6zxkY8UygHKBf64LJDXnzcYr9wdvyqScmj7oGPBFw58Z",
        relayer_token_key: "ore",
        default_min_withdrawal_units: 2_000_000_000, // 0.02 ORE
        default_flat_fee_units: 528_000_000,         // ~0.00528 ORE
        notes: "Allowed SPL token in Privacy Cash Mainnet/Devnet pool",
    },
    PrivacyCashAssetSpec {
        symbol: "stORE",
        name: "Staked ORE",
        decimals: 11,
        is_native_sol: false,
        yield_bearing: true,
        deposits_enabled: true,
        mainnet_mint: "storenSbvkfzircixnaosc5CbzNZVrHJ6S3EKrS1yqR",
        devnet_mint: "CHsGYtQsbWprz1HaxCtCCgpJmsXsLuyNzBZokRwaaiP3",
        relayer_token_key: "newstore",
        default_min_withdrawal_units: 2_000_000_000, // 0.02 stORE
        default_flat_fee_units: 521_000_000,         // ~0.00521 stORE
        notes: "Staked ORE (maps to relayer key 'newstore')",
    },
    PrivacyCashAssetSpec {
        symbol: "stORE-legacy",
        name: "Legacy Staked ORE",
        decimals: 11,
        is_native_sol: false,
        yield_bearing: false,
        deposits_enabled: false,
        mainnet_mint: "sTorERYB6xAZ1SSbwpK3zoK2EEwbBrc7TZAzg1uCGiH",
        devnet_mint: "5MvqBFU5zeHaEfRuAFW2RhqidHLb7Ejsa6sUwPQQXcj1",
        relayer_token_key: "store",
        default_min_withdrawal_units: 2_000_000_000, // 0.02 legacy stORE
        default_flat_fee_units: 491_000_000,         // ~0.00491 legacy stORE
        notes: "Legacy stORE mint (withdraw-only; deposits disabled in SDK)",
    },
    PrivacyCashAssetSpec {
        symbol: "ZEC",
        name: "Wrapped Zcash (Solana SPL)",
        decimals: 8,
        is_native_sol: false,
        yield_bearing: false,
        deposits_enabled: true,
        mainnet_mint: "A7bdiYdS5GjqGFtxf17ppRHtDKPkkRqbKtR27dxvQXaS",
        devnet_mint: "Vu3Lcx3chdCHmy9KCCdd19DdJsLejHAZxm1E1bTgE16",
        relayer_token_key: "zec",
        default_min_withdrawal_units: 1_000_000, // 0.01 ZEC
        default_flat_fee_units: 59_000,          // ~0.00059 ZEC
        notes: "Allowed SPL token in Privacy Cash Mainnet/Devnet pool",
    },
];

/// Resolves an asset spec by symbol (case-insensitive, supports SDK aliases `newstore` / `legacyStore`).
pub fn resolve_asset_by_symbol(symbol: &str) -> Result<&'static PrivacyCashAssetSpec, RailError> {
    let norm = symbol.trim().to_ascii_lowercase();
    let canonical = match norm.as_str() {
        "newstore" => "store",
        "legacystore" | "store-legacy" | "store_legacy" => "store-legacy",
        other => other,
    };
    PRIVACY_CASH_ASSETS
        .iter()
        .find(|a| a.symbol.eq_ignore_ascii_case(canonical))
        .ok_or_else(|| RailError::UnsupportedAsset(symbol.to_string()))
}

/// Resolves an asset spec by on-chain mint pubkey for `network`.
pub fn resolve_asset_by_mint(
    mint: &SolanaPubkey,
    network: NetworkKind,
) -> Result<&'static PrivacyCashAssetSpec, RailError> {
    let mint_b58 = mint.to_base58();
    PRIVACY_CASH_ASSETS
        .iter()
        .find(|a| a.mint_str(network) == mint_b58)
        .ok_or(RailError::UnsupportedAsset(mint_b58))
}

/// Returns the deterministic `PublicSyncCache` `rail_id` partition for `(network, asset)`.
///
/// Each of Privacy Cash's 9 supported assets has its own independent height-26 on-chain Merkle tree
/// (`[b"merkle_tree"]` for SOL, `[b"merkle_tree", mint]` for SPL).
pub fn cache_rail_id(network: NetworkKind, asset: &PrivacyCashAssetSpec) -> String {
    let net = match network {
        NetworkKind::Mainnet => "mainnet",
        NetworkKind::Devnet => "devnet",
    };
    format!("privacy-cash:{net}:{}", asset.symbol)
}

/// Encodes a Solana mint pubkey into Privacy Cash's exact Circom circuit `mintAddress` `Fr` element!
///
/// Primary-source verified (`Privacy-Cash/privacy-cash-sdk/src/utils/utils.ts:214-227`):
/// - Native SOL (`11111111111111111111111111111112`): parsed as the literal base-10 integer
///   `11111111111111111111111111111112` in BN254 `Fr` (NOT the raw 32-byte pubkey `[0..0, 1]`).
/// - SPL tokens: first **31 bytes** (248 bits) of the mint pubkey interpreted as an unsigned
///   big-endian integer in BN254 `Fr`.
pub fn mint_address_to_circuit_field(mint: &SolanaPubkey) -> Fr {
    if mint.to_base58() == PRIVACY_CASH_SOL_MINT_STR {
        let big = BigUint::from_str_radix(PRIVACY_CASH_SOL_MINT_STR, 10)
            .expect("decimal SOL mint literal");
        let bytes_be = big.to_bytes_be();
        return Fr::from_be_bytes_mod_order(&bytes_be);
    }
    let raw = mint.to_bytes();
    Fr::from_be_bytes_mod_order(&raw[..31])
}

/// Decimal string representation of `mint_address_to_circuit_field` for Circom witness JSON.
pub fn mint_address_to_circuit_decimal(mint: &SolanaPubkey) -> String {
    if mint.to_base58() == PRIVACY_CASH_SOL_MINT_STR {
        return PRIVACY_CASH_SOL_MINT_STR.to_string();
    }
    let raw = mint.to_bytes();
    BigUint::from_bytes_be(&raw[..31]).to_str_radix(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_9_assets_parse_valid_mainnet_and_devnet_pubkeys() {
        assert_eq!(PRIVACY_CASH_ASSETS.len(), 9);
        for asset in PRIVACY_CASH_ASSETS {
            let main_pk = asset.mint_pubkey(NetworkKind::Mainnet);
            let dev_pk = asset.mint_pubkey(NetworkKind::Devnet);
            assert_eq!(main_pk.to_base58(), asset.mainnet_mint);
            assert_eq!(dev_pk.to_base58(), asset.devnet_mint);
            assert_eq!(
                resolve_asset_by_symbol(asset.symbol).expect("by symbol").symbol,
                asset.symbol
            );
            assert_eq!(
                resolve_asset_by_mint(&main_pk, NetworkKind::Mainnet)
                    .expect("by mainnet mint")
                    .symbol,
                asset.symbol
            );
            assert_eq!(
                resolve_asset_by_mint(&dev_pk, NetworkKind::Devnet)
                    .expect("by devnet mint")
                    .symbol,
                asset.symbol
            );
        }
        assert_eq!(
            resolve_asset_by_symbol("newstore").expect("alias").symbol,
            "stORE"
        );
        assert_eq!(
            resolve_asset_by_symbol("legacyStore").expect("alias").symbol,
            "stORE-legacy"
        );
        assert!(!resolve_asset_by_symbol("stORE-legacy").expect("legacy").deposits_enabled);
    }

    #[test]
    fn sol_and_spl_mint_field_encoding_matches_privacy_cash_sdk() {
        let sol = SolanaPubkey::from_base58(PRIVACY_CASH_SOL_MINT_STR).expect("sol");
        assert_eq!(
            mint_address_to_circuit_decimal(&sol),
            "11111111111111111111111111111112"
        );
        // SOL field element must NOT equal Fr::from(1u64) (the base58-decoded raw bytes).
        assert_ne!(mint_address_to_circuit_field(&sol), Fr::from(1u64));

        // USDC mainnet mint: first 31 bytes big-endian (< 2^248 < Fr::MODULUS).
        let usdc = resolve_asset_by_symbol("USDC")
            .expect("usdc")
            .mint_pubkey(NetworkKind::Mainnet);
        let expected_usdc = BigUint::from_bytes_be(&usdc.to_bytes()[..31]);
        assert_eq!(
            mint_address_to_circuit_decimal(&usdc),
            expected_usdc.to_str_radix(10)
        );
        assert_eq!(
            mint_address_to_circuit_field(&usdc),
            Fr::from_be_bytes_mod_order(&usdc.to_bytes()[..31])
        );
    }
}

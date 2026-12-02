# Plan A Split-Plane Privacy Network — Production Deployment & Self-Hosted `.onion` Guide

**Target Architecture:** `docs/ARCHITECTURE.md` §7 (Milestone 2.2)  
**Zero-OpenSSL Binaries:**
- **`services/privacy-gateway` (`zk-privacy-gateway`)** — Stateless RFC 9458 OHTTP + Tor v3 `.onion` Gateway with strict upstream allowlisting, DNS-rebinding anti-SSRF defense, RFC 9292 fixed-size BHTTP response padding (`4 KiB`/`8 KiB`), automatic periodic X25519 key rotation, and zero-PII logging.
- **`services/ohttp-relay` (`zk-ohttp-relay`)** — Independent stateless RFC 9458 OHTTP Relay stripping 100% of client-identifying/proxy headers and caching validated `application/ohttp-keys` with zero-PII logging.

> [!IMPORTANT]
> **Desktop Zero-Localhost-TCP Invariant:** Neither `zk-privacy-gateway` nor `zk-ohttp-relay` is bundled or spawned inside `apps/desktop`. They are standalone server binaries operated on independent infrastructure (or on a power user's own server).

---

## 1. Two-Plane Traffic Architecture

```text
[Plane 1 — Global Public Reads ONLY (0 user addresses, 0 tx sigs, 0 ZK proofs)]
Desktop Wallet (4 KiB/8 KiB BHTTP)
  ─▶ Operator A: Independent zk-ohttp-relay (HTTPS, strips ALL client headers, caches /ohttp-keys)
  ─▶ Operator B: Stateless zk-privacy-gateway (HTTPS, decapsulates BHTTP, allowlisted upstream)
  ─▶ Public Solana RPC (getSlot, getLatestBlockhash, shared Privacy Cash tree/config/ALT sync) / Circuit CDN

[Plane 2 — EVERY Address-Touching Read & Write (per-compartment Tor IsolationToken)]
Desktop Wallet (4 KiB/8 KiB BHTTP + optional 2–15s CSPRNG write jitter)
  ─▶ Pre-warmed Embedded Arti Tor (6-hop .onion rendezvous, remote DNS only)
  ─▶ Operator B (or self-hosted): Tor v3 Onion Service ─▶ zk-privacy-gateway (127.0.0.1:8080)
  ─▶ Solana RPC (Ghost/Stealth/Ledger balances, ATAs, sendTransaction) / Privacy Cash Relayer

[Power-User Escape Hatch — Zero Third-Party Gateways for Plane 2 RPC]
Desktop Wallet ─▶ Pre-warmed Embedded Arti Tor (IsolationToken) ─▶ User's Own Validator/RPC .onion:8899
```

---

## 2. Non-Collusion & Trust Boundary Disclosure

| Component | What It Sees | What It NEVER Sees | Trust Assumption |
| :--- | :--- | :--- | :--- |
| **Operator A — `zk-ohttp-relay` (Plane 1 only)** | Client IP (until Milestone 2.4 Mullvad tunnel is active), opaque HPKE ciphertext length (uniform 4 KiB/8 KiB buckets). | Inner URL, RPC method, Solana addresses (Plane 1 carries ZERO user addresses), decrypted payloads. | Non-collusion with Operator B on Plane 1 global public reads. |
| **Operator B — `zk-privacy-gateway` (Plane 1 HTTPS)** | Decapsulated Plane 1 global public reads (identical across all pool users). | Client IP (stripped by Operator A), user wallet addresses, tx signatures, ZK proofs. | Strict allowlist enforced; zero PII logging. |
| **Operator B — `zk-privacy-gateway` (Plane 2 `.onion`)** | Decapsulated single-compartment RPC/relayer call (no cross-compartment linkage thanks to distinct Tor `IsolationToken` circuits AND per-compartment `OhttpKeyConfigStore` partitioning defeating RFC 9458 §8.1 cross-compartment key-tagging). | Client IP (hidden behind 6-hop Tor v3 onion service), wallet seed/viewing keys, cross-compartment links (each compartment fetches & uses its own isolated key store over its own circuit; `EphemeralOperation` is one-shot uncached). | Even a malicious `.onion` gateway attempting unique per-circuit key-tagging cannot link unrelated compartments or learn client IP; eliminated entirely for RPC when using a self-hosted `.onion` Solana node. |

---

## 3. Operator B Deployment — Stateless `.onion` Gateway (`zk-privacy-gateway`)

### 3.1 Build Standalone Release Binary (Zero OpenSSL)
```bash
cargo build --release -p zk-privacy-gateway
# Binary output: target/release/zk-privacy-gateway
```

### 3.2 Tor v3 Onion Service Configuration (`/etc/tor/torrc`)
Run Tor on the Gateway host exposing port `80` strictly to localhost `127.0.0.1:8080` (do NOT bind `zk-privacy-gateway` directly to `0.0.0.0`):
```ini
# /etc/tor/torrc
HiddenServiceDir /var/lib/tor/zk_privacy_gateway/
HiddenServiceVersion 3
HiddenServicePort 80 127.0.0.1:8080
```
Reload Tor and read the generated v3 `.onion` address:
```bash
sudo systemctl reload tor
sudo cat /var/lib/tor/zk_privacy_gateway/hostname
# Example: <56-char-v3-id>.onion
```

### 3.3 Run `zk-privacy-gateway` (Hardened Environment + `systemd`)
Explicitly enumerate ONLY trusted Solana RPC and Privacy Cash relayer hostnames in `ZK_GATEWAY_ALLOWED_HOSTS` (bare hostnames permit HTTPS port `443` ONLY; non-443 ports require explicit `host:port` opt-in; `.onion` entries are rejected to prevent clearnet OS DNS leaks). The forwarder strictly rejects non-allowlisted hosts/ports with HTTP `403`, blocks RFC 1918 / loopback / cloud metadata `169.254.169.254` / 6to4 / Teredo both syntactically and at DNS resolution time, blocks dot-segment / double-encoding / duplicate-JSON-key / BOM smuggling, disables redirects/cookies/keep-alive (`15s` header & body read timeouts, `60s` connection lifetime cap), and rotates X25519 HPKE keys automatically:

```ini
# /etc/systemd/system/zk-privacy-gateway.service
[Unit]
Description=ZK Stateless OHTTP & Tor v3 Privacy Gateway
After=network-online.target tor.service

[Service]
Type=simple
User=zk-gateway
Group=zk-gateway
Environment="ZK_GATEWAY_BIND=127.0.0.1:8080"
Environment="ZK_GATEWAY_ALLOWED_HOSTS=api.mainnet-beta.solana.com,api.devnet.solana.com,api3.privacycash.org"
Environment="ZK_GATEWAY_PADDING_BUCKET_BYTES=4096"
Environment="ZK_GATEWAY_ROTATION_SECS=86400"
ExecStart=/usr/local/bin/zk-privacy-gateway
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

> [!NOTE]
> **Optional Plane 1 HTTPS Front:** If Operator B also exposes this stateless gateway for **Plane 1** global public reads to Operator A's independent Relay, terminate TLS with Caddy/nginx in front of `127.0.0.1:8080` with **access logs disabled (`access_log off;`)** and restrict inbound access to Operator A's Relay (or public HTTPS with zero client-IP logging).

---

## 4. Operator A Deployment — Independent Stateless OHTTP Relay (`zk-ohttp-relay`)

Operator A MUST be a **legally and operationally independent host/entity** from Operator B. The Desktop Wallet enforces `canonical_url_host(ohttp_relay_url) != canonical_url_host(ohttp_gateway_url)` and forbids clearnet `ohttp_key_config_url` from dialing Operator B's host directly.

### 4.1 Build Standalone Release Binary (Zero OpenSSL)
```bash
cargo build --release -p zk-ohttp-relay
# Binary output: target/release/zk-ohttp-relay
```

### 4.2 Run `zk-ohttp-relay` Behind TLS Reverse Proxy (Access Logs Off)
```ini
# /etc/systemd/system/zk-ohttp-relay.service
[Unit]
Description=ZK Independent Stateless RFC 9458 OHTTP Relay
After=network-online.target

[Service]
Type=simple
User=zk-relay
Group=zk-relay
Environment="ZK_RELAY_BIND=127.0.0.1:8081"
Environment="ZK_RELAY_UPSTREAM_GATEWAY_URL=https://gateway.operator-b.example/ohttp-relay"
Environment="ZK_RELAY_UPSTREAM_KEY_CONFIG_URL=https://gateway.operator-b.example/ohttp-keys"
Environment="ZK_RELAY_KEY_CACHE_TTL_SECS=300"
ExecStart=/usr/local/bin/zk-ohttp-relay
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

Terminate HTTPS on Operator A (e.g., Caddy with `log { output discard }` or nginx with `access_log off;`) proxying `/ohttp-relay` and `/ohttp-keys` to `127.0.0.1:8081`. Note that `zk-ohttp-relay` strips ALL incoming HTTP headers (`X-Forwarded-For`, `Forwarded`, `Via`, `Cookie`, `User-Agent`, `CF-Connecting-IP`) before dialing Operator B's Gateway, disables HTTP/1.1 keep-alive with `15s` header/body read timeouts and `60s` connection lifetime cap, coalesces concurrent `/ohttp-keys` refreshes via single-flight locking, and enforces a `5s` cache-invalidation cooldown against unauthenticated `[0xFF]` cache-busting DoS.

---

## 5. Desktop Client Configuration Example (`NetworkPrivacyConfig`)

```json
{
  "mode": "plan_a_split_plane",
  "ohttp_relay_url": "https://relay.operator-a.example/ohttp-relay",
  "ohttp_gateway_url": "https://gateway.operator-b.example/ohttp-relay",
  "ohttp_key_config_url": "https://relay.operator-a.example/ohttp-keys",
  "rpc_url": "https://api.mainnet-beta.solana.com",
  "onion_gateway_url": "http://<operator-b-56-char-v3-id>.onion/ohttp-relay",
  "onion_gateway_key_config_url": "http://<operator-b-56-char-v3-id>.onion/ohttp-keys",
  "custom_onion_rpc_url": null,
  "padding_bucket_bytes": 4096,
  "broadcast_jitter": {
    "enabled": true,
    "min_delay_ms": 2000,
    "max_delay_ms": 15000
  },
  "decoy_polling": {
    "enabled": true,
    "min_interval_ms": 4000,
    "max_interval_ms": 18000
  }
}
```

---

## 6. Power-User Self-Hosted `.onion` Solana RPC Guide (Bypass All Hosted Gateways)

Power users running their own Solana RPC node (or private Agave/Firedancer RPC proxy) can eliminate third-party RPC visibility completely on Plane 2:

1. Bind your Solana RPC strictly to loopback (`--rpc-bind-address 127.0.0.1 --rpc-port 8899`).
2. Expose it strictly as a Tor v3 Onion Service (optionally with Tor v3 Client Authorization):
   ```ini
   # /etc/tor/torrc on your Solana RPC server
   HiddenServiceDir /var/lib/tor/solana_rpc_onion/
   HiddenServiceVersion 3
   HiddenServicePort 8899 127.0.0.1:8899
   ```
3. Copy `/var/lib/tor/solana_rpc_onion/hostname` and set `custom_onion_rpc_url` in ZK Desktop Wallet:
   ```json
   "custom_onion_rpc_url": "http://<your-56-char-rpc-v3-id>.onion:8899/"
   ```
4. **Effect:** Every Plane 2 Solana JSON-RPC read & `sendTransaction` write bypasses hosted `.onion` gateways completely and routes directly over pre-warmed `ArtiTorTransport` with strict per-compartment `IsolationToken`s. Non-RPC Privacy Cash relayer endpoints still route over `onion_gateway_url` (or your own `.onion` relayer URL).

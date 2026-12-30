# External Security Audit Scope — OnionCoin (`UTXO_ONION_STREAM` + `Chrono-Bond BFT`)

This document defines the exact audit boundary and verification checklist required before any public multi-operator testnet or mainnet launch.

## 1. Automated Pre-Audit Coverage (Verified in CI)
- **Dependency advisory scan:** `rustsec/audit-check@v2` (`cargo audit`) on `Cargo.lock`.
- **Static & type safety:** `cargo clippy --workspace --all-targets -- -D warnings` (zero floats in consensus, checked integer arithmetic, typed `thiserror` validation).
- **Executable equivalence oracle:** `python3 reference/onion_bft_prototype_v2.py` (6 adversarial scenarios + 0-hash `SETTLE_COOP` audit).
- **Multi-node TCP integration:** 4-node loopback TCP BFT cluster tests + adversarial slashed/forged vote rejection (`crates/onion-node`).

## 2. In-Scope Crates & Critical Invariants (`docs/SPEC.md` + `AGENTS.md`)
- `crates/onion-core` — domain-separated BLAKE3 hashing, `UTXO_ONION_STREAM` transitions, conservation of value (`emission == 0` post-genesis).
- `crates/onion-bft` — Dual-Path BFT quorum certificates (`(2 * total_active_weight) / 3 + 1`), deterministic 90%/10% slashing, quadratic Inactivity Leak, strict logical clock (zero wall-clock).
- `crates/onion-node` — TCP framing, atomic persistence, peer vote verification.

## 3. Pre-Audit Finding Resolved
- **`RUSTSEC-2026-0387` (`crypto-bigint v0.5.5` via `k256 v0.13.4`) — RESOLVED:** Constant-time timing variability detected by CI `cargo-audit` was eliminated by migrating `crates/onion-crypto` to audited constant-time `libsecp256k1` (`secp256k1` 0.30, BIP-340 Schnorr). `cargo-audit` now enforces **zero advisories and zero ignores**.

## 4. Open-Source Audit Grant Pathways
- **[OSTIF](https://ostif.org/)** — facilitates grant-funded security audits for open-source cryptographic infrastructure.
- **[OpenSats](https://opensats.org/apply)** / **[Brink](https://brink.dev/)** / **[Vinteum](https://vinteum.org/)** — non-profit grant funding for open-source Bitcoin/cryptography research & engineering (including Latin America via Vinteum).

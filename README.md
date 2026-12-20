# OnionCoin (`UTXO_ONION_STREAM` + `Chrono-Bond BFT`)

> **Português (pt-BR):** [README.pt-BR.md](README.pt-BR.md) · **Security:** [SECURITY.md](SECURITY.md) · **Specification:** [docs/SPEC.md](docs/SPEC.md) · **Audit Report:** [docs/AUDIT_REPORT.md](docs/AUDIT_REPORT.md)

Deterministic-finality (1-RTT) UTXO micropayment and M2M clearing protocol designed for AI agents and GPU/inference providers — zero PoW, zero post-genesis inflation, non-compounding capped validator bonds (anti-plutocracy), and zero wall-clock timestamps in consensus.

## Repository Layout

```text
OnionCoin/
├── AGENTS.md                         # Permanent protocol rules & engineering invariants
├── SECURITY.md                       # Security policy & honest prototype boundaries
├── Cargo.toml                        # Rust workspace (4 crates)
├── docs/
│   ├── SPEC.md                       # Consolidated technical specification (v0.2)
│   └── AUDIT_REPORT.md               # F1–F10 design audit + Python vs Rust benchmarks
├── reference/
│   └── onion_bft_prototype_v2.py     # Executable Python behavioral oracle (real Ed25519, 0 deps)
└── crates/
    ├── onion-crypto/                 # Length-prefixed BLAKE3 framing + BIP-340 Schnorr (k256)
    ├── onion-core/                   # UTXO_ONION_STREAM + Chrono-Bond BFT state machines
    ├── onion-node/                   # Multi-node TCP daemon (tokio::net), atomic disk store & CLI
    └── onion-bench/                  # Criterion benchmarks (~2.97M onion_steps/s)
```

## Quick Start

### 1. Python Behavioral Oracle (zero external dependencies)
```bash
python3 reference/onion_bft_prototype_v2.py
```

### 2. Rust Workspace Tests, Clippy & Benchmarks
```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo bench -p onion-bench --bench onion_bench
```

### 3. `onioncoin` CLI — Devnet Receipt & Live 4-Validator TCP Cluster
```bash
# Deterministic devnet receipt (onioncoin-session-v1, verifiable by cypherverify)
cargo run -p onion-node --bin onioncoin -- simulate --steps 128 --claimed 73 --out session.json
cargo run -p onion-node --bin onioncoin -- verify-receipt session.json

# Live 4-node TCP cluster with atomic on-disk persistence (onioncoin-state-v1) & crash/restart check
cargo run -p onion-node --bin onioncoin -- cluster-demo \
  --data-dir ./cluster_data --steps 128 --claimed 73 --out ./cluster_data/receipt.json

# Standalone persistent TCP validator daemon + remote status query
cargo run -p onion-node --bin onioncoin -- init-genesis --state ./node0.state.json
cargo run -p onion-node --bin onioncoin -- serve --bind 127.0.0.1:19440 \
  --state ./node0.state.json \
  --seed-hex 010000000000000000000000000000c00000000000000000000000000000005a
cargo run -p onion-node --bin onioncoin -- status --peer 127.0.0.1:19440
```

## Economic Viability Layer (`v0.2` — AI Token Economy)

- **Non-inflationary `QC Fee Split` (`distribute_qc_fee`):** settlement fees paid in native `ONION` are divided across verified `QuorumCertificate` signers (`share = fee / k` credited to `validator_fee_rewards`, separate from `bond` so voting weight never compounds), while integer remainder `fee % k` is permanently burned.
- **Million-token LLM scaling (`tokens_per_step` + `ROLLOVER_COOP_V2`):** `4096 * 512 = 2,097,152` LLM tokens per stream without requiring STARK proofs, plus atomic $O(1)$ cooperative rollover executing **0 onion hashes** on-chain.
- **Multi-Asset Streams (`asset_id` / `SATD_ASSET_ID`):** allows stream principal to be denominated in pegged units (`SATD`) eliminating GPU/electricity FX risk while keeping native `ONION` mandatory for validator bonds and consensus fees.

## Honest Limits

Experimental research / local devnet prototype: it has **not** undergone an independent external cryptographic audit and must **not** hold real production funds. See [SECURITY.md](SECURITY.md).

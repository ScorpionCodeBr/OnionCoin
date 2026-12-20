# OnionCoin (`UTXO_ONION_STREAM` + `Chrono-Bond BFT`)

> **English:** [README.md](README.md) · **Segurança:** [SECURITY.md](SECURITY.md) · **Especificação:** [docs/SPEC.md](docs/SPEC.md) · **Auditoria:** [docs/AUDIT_REPORT.md](docs/AUDIT_REPORT.md)

Protocolo UTXO de finalidade determinística (1 RTT) projetado para micropagamentos P2P e *clearing* M2M entre agentes de IA e provedores de inferência/GPU, sem PoW, sem inflação pós-gênese, sem juros compostos sobre fiança (anti-plutocracia) e sem *wall-clock* no consenso.

## Estrutura do Repositório

```text
OnionCoin/
├── AGENTS.md                         # Regras permanentes e invariantes de protocolo
├── SECURITY.md                       # Política de segurança e limites honestos
├── Cargo.toml                        # Workspace Rust (4 crates)
├── docs/
│   ├── SPEC.md                       # Especificação técnica consolidada (v0.2)
│   └── AUDIT_REPORT.md               # Auditoria F1–F10 + comparativo Python × Rust
├── reference/
│   └── onion_bft_prototype_v2.py     # Oráculo comportamental Python (Ed25519 real, 0 deps)
└── crates/
    ├── onion-crypto/                 # Framing length-prefixed BLAKE3 + Schnorr/BIP-340 (k256)
    ├── onion-core/                   # Máquinas de estado UTXO_ONION_STREAM + Chrono-Bond BFT
    ├── onion-node/                   # Daemon TCP multi-nó (tokio::net), persistência atômica e CLI
    └── onion-bench/                  # Benchmarks Criterion (2,97M passos/s)
```

## Execução Rápida

### 1. Oráculo comportamental em Python (sem dependências externas)
```bash
python3 reference/onion_bft_prototype_v2.py
```

### 2. Testes, Clippy e Benchmarks do Workspace Rust
```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo bench -p onion-bench --bench onion_bench
```

### 3. CLI `onioncoin` — Sessão Devnet e Cluster TCP Real (4 Validadores + Disco)
```bash
# Simulação determinística (gera recibo onioncoin-session-v1 compatível com cypherverify)
cargo run -p onion-node --bin onioncoin -- simulate --steps 128 --claimed 73 --out session.json
cargo run -p onion-node --bin onioncoin -- verify-receipt session.json

# Cluster TCP real de 4 nós com persistência atômica (onioncoin-state-v1), tolerância a falhas e restart do disco
cargo run -p onion-node --bin onioncoin -- cluster-demo \
  --data-dir ./cluster_data --steps 128 --claimed 73 --out ./cluster_data/receipt.json

# Operar um daemon standalone persistente e consultá-lo via TCP
cargo run -p onion-node --bin onioncoin -- init-genesis --state ./node0.state.json
cargo run -p onion-node --bin onioncoin -- serve --bind 127.0.0.1:19440 \
  --state ./node0.state.json \
  --seed-hex 010000000000000000000000000000c00000000000000000000000000000005a
cargo run -p onion-node --bin onioncoin -- status --peer 127.0.0.1:19440
```

## Camada Econômica (`v0.2` — Economia de Tokens de IA)

- **`QC Fee Split` sem inflação (`distribute_qc_fee`):** taxas pagas em `ONION` nativo são divididas por inteiro entre os signatários do `QuorumCertificate` (`share = fee / k` em `validator_fee_rewards`, separado de `bond` $\Rightarrow$ zero juros compostos), com o resíduo `fee % k` queimado permanentemente.
- **Escala para milhões de tokens (`tokens_per_step` + `ROLLOVER_COOP_V2`):** `4096 * 512 = 2.097.152` tokens de LLM por stream sem exigir provas STARK, com renovação cooperativa atômica $O(1)$ (**0 hashes da cebola**).
- **Streams Multi-Ativo (`asset_id` / `SATD_ASSET_ID`):** permite denominar o principal do stream em unidade estável (`SATD`) eliminando o risco cambial do provedor de GPU, mantendo `ONION` nativo obrigatório para `bond` e `fee`.

## Limites Honestos

Protótipo experimental / devnet local: não passou por auditoria criptográfica externa independente e não deve custodiar fundos reais em produção. Veja [SECURITY.md](SECURITY.md).

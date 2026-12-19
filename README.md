# OnionCoin — Starter Kit para Google Antigravity

Pacote inicial limpo e autossuficiente do protocolo **OnionCoin** (`UTXO_ONION_STREAM` + `Chrono-Bond BFT`), estruturado para desenvolvimento assistido por agentes no **Google Antigravity**.

## Estrutura do Projeto

```text
OnionCoin/
├── AGENTS.md                         # Regras permanentes e invariantes (carregado automaticamente pelo Antigravity)
├── README.md                         # Guia rápido de uso e prompt inicial
├── .gitignore                        # Regras de exclusão para Python, Rust e IDEs
├── docs/
│   └── SPEC.md                       # Especificação técnica consolidada + auditoria adversarial
└── reference/
    └── onion_bft_prototype_v2.py     # Oráculo executável em Python (6 testes adversariais + benchmark)
```

## Como Começar

1. Extraia este pacote e inicialize o versionamento Git:
   ```bash
   cd OnionCoin
   git init
   git add .
   git commit -m "chore: initial OnionCoin spec, AGENTS rules and Python oracle v2"
   ```
2. Valide o oráculo localmente (Python 3.9+, sem dependências externas):
   ```bash
   python reference/onion_bft_prototype_v2.py
   ```
3. Abra a pasta `OnionCoin` no **Google Antigravity** (Desktop/CLI ou suba para o GitHub e anexe nos Remote Agents).
4. Cole o prompt inicial abaixo em modo **Plan**:

```text
Leia `AGENTS.md` e `docs/SPEC.md` integralmente. Em seguida, execute `python reference/onion_bft_prototype_v2.py` no terminal para validar a linha de base e registrar o benchmark atual.

Antes de criar qualquer código em Rust, produza um Implementation Plan detalhando:
1. Estrutura do workspace Cargo e dependências mínimas (priorizando BLAKE3 nativo e assinaturas Schnorr/secp256k1).
2. Mapeamento 1:1 das máquinas de estado de `UTXO_ONION_STREAM` e `Chrono-Bond BFT` (incluindo Inactivity Leak e slashing determinístico).
3. Plano de testes cobrindo os mesmos 6 cenários adversariais do protótipo Python + benchmark com Criterion.

Aguarde minha aprovação do plano antes de criar os arquivos `.rs`.
```

## Status da Auditoria e Linha de Base

- `docs/SPEC.md` e `reference/onion_bft_prototype_v2.py` foram reconstruídos a partir das invariantes de `AGENTS.md` (zero dependências externas, Ed25519 real via `reference/_ed25519.py`).
- `docs/AUDIT_REPORT.md` documenta **10 falhas/lacunas de projeto (`F1–F10`)** corrigidas no oráculo e na especificação, além do **Implementation Plan do workspace Rust** (nenhum `.rs` criado ainda, respeitando `AGENTS.md` §4).
- Última execução local: **6/6 testes adversariais OK** (`207367 onion_steps/s`, `SETTLE_COOP` com **0 hashes da cebola**).

## Workspace Rust (`v0.1`)

- `crates/onion-crypto`: framing canônico com prefixo de domínio/tamanho (`BLAKE3`) e assinaturas **Schnorr/BIP-340** (`k256`).
- `crates/onion-core`: máquinas de estado `UTXO_ONION_STREAM` e `Chrono-Bond BFT` com aritmética inteira checada (`checked_*`/`saturating_mul`), zero `unsafe`, zero `f32`/`f64` e zero wall-clock.
- `crates/onion-node`: roteador assíncrono Fast-Path BCB (`tokio`) com detecção automática de equivocação (`EquivocationProof`).
- `crates/onion-bench`: benchmarks `criterion` (`verify_onion_claim_200`: **67.38 µs**, **14,3×** mais rápido que o oráculo Python).

```bash
cargo test --workspace
cargo bench -p onion-bench --bench onion_bench
```

### CLI Executável (`onioncoin`) e Integração com `cypherverify`

Gera um recibo determinístico de sessão devnet (`onioncoin-session-v1`) com
JSON canônico e `sha256` verificável tanto pela própria CLI quanto pelo
`cypherverify`:

```bash
cargo run -p onion-node --bin onioncoin -- simulate --steps 128 --claimed 73 --out session.json
cargo run -p onion-node --bin onioncoin -- verify-receipt session.json
```

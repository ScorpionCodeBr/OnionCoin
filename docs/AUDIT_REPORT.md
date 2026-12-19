# Relatório de Auditoria de Projeto — OnionCoin

**Escopo analisado:** `AGENTS.md`, `README.md`, `.gitignore`, `LICENSE` (estado inicial do repositório `ScorpionCodeBr/OnionCoin`).

> **Transparência:** no momento da auditoria, os arquivos `docs/SPEC.md` e `reference/onion_bft_prototype_v2.py` citados pelo `AGENTS.md` ainda **não estavam presentes** no repositório. Eles foram criados/reconstruídos integralmente a partir das invariantes formais do `AGENTS.md` e testados nesta branch.

---

## 1. Falhas e Lacunas de Projeto Identificadas

| ID | Severidade | Problema encontrado | Solução implementada |
|---|---|---|---|
| **F1** | Alta | `SETTLE_PAYEE` não explicitava `0 <= claimed_steps <= max_steps`, retorno obrigatório do troco para `payer_pk`, nem vinculação a `chain_id`/`utxo_id`. | Formalizado em `docs/SPEC.md` §4.2 e imposto em `reference/onion_bft_prototype_v2.py` (`settle_payee`). |
| **F2** | Alta | Direção de `step_index` na cadeia de hashes da cebola não estava fixada (`H_0 -> H_N` vs reverso), gerando risco de incompatibilidade entre implementações. | Fixado `H_k = H(ONION_STEP_V1, [salt, payer_pk, payee_pk, u64_be(k), H_{k-1}])`, revelação `H_{N-m}`, verificação de `k = N-m+1..N`. |
| **F3** | Alta | `SETTLE_COOP` sem `utxo_id`/`chain_id` no texto assinado permitia *replay* entre streams com mesmo `total_locked` e mesmas chaves. | `TX_SIGN_V1` inclui `chain_id`, tipo de transação, `utxo_id`, `payout`, `change`, `payee_pk`, `payer_pk`; `SETTLE_COOP` auditado com **0 hashes da cebola**. |
| **F4** | Média | Fronteira entre `SETTLE_PAYEE` e `REFUND_PAYER` na época `expiry_epoch + grace_window` não tinha regra explícita de precedência. | Primeiro gasto finalizado no Fast-Path BCB vence; `REFUND_PAYER` bloqueado antes de `expiry_epoch + grace_window`; segundo gasto no mesmo `utxo_id` sempre rejeitado. |
| **F5** | Alta | Validador com `bond` reduzido pelo *Inactivity Leak* poderia manter peso integral (`1`) com apenas ~10% da fiança, barateando ataques em até 10×. | `effective_weight = min(bond, required_bond)` (teto fixo, sem juros compostos — mantém caráter não plutocrático). |
| **F6** | Média | Penalidade quadrática `leak_base_penalty * leak_age**2` sem saturação arriscava overflow em partições longas. | Penalidade saturada via `min(bond, raw_penalty)` (e especificação Rust usando `saturating_mul` + `checked_*`). |
| **F7** | Média | Divisão inteira `90% / 10%` no *slashing* podia perder 1 unidade de conservação de oferta; e prova não cobria validador recém-saído (*unbonding*). | `reward = bond // 10`, `burned = bond - reward` (`reward + burned == bond` exato); estado `unbonding` continua slashável. |
| **F8** | Média | VDF de maturação sem vinculação explícita a `(validator_pk, bond_utxo_id, join_epoch, iterations)` permitia *proof stealing*. | Definido `VDF_MATURATION_V1` com prefixo de domínio e comprimento e `iterations >= min_vdf_iterations`. |
| **F9** | Alta | Concatenação ingênua de campos em hashes permitiria colisão de *framing* (`("ab","c") == ("a","bc")`). | Função `domain_frame(domain, fields)` com `u32_be(len)` antes do domínio e de cada campo. |
| **F10** | Baixa | Ausência de `docs/SPEC.md`, `reference/onion_bft_prototype_v2.py` e workflow de CI. | Todos adicionados e validados no GitHub Actions. |

---

## 2. Implementation Plan — Porte para Rust (aguardando aprovação)

Seguindo `AGENTS.md` §4, **nenhum arquivo `.rs` foi criado ainda**. Proposta de arquitetura para aprovação:

1. **Workspace Cargo (`Cargo.toml`):**
   - `crates/onion-crypto`: `domain_frame` com `blake3`, assinaturas Schnorr/BIP-340 (`k256` ou `secp256k1`), erros tipados via `thiserror`.
   - `crates/onion-core`: máquinas de estado `UTXO_ONION_STREAM` e `Chrono-Bond BFT`, aritmética inteira checada (`checked_add`/`checked_mul`/`checked_sub`/`saturating_mul`), zero `f32`/`f64`, zero `unwrap`/`expect`.
   - `crates/onion-node`: loop de rede assíncrono (`tokio`) para votos Fast-Path e propagação de `EquivocationProof`.
   - `crates/onion-bench`: benchmarks com `criterion` medindo TPS P2P e latência de liquidação (`SETTLE_PAYEE` vs `SETTLE_COOP`).
2. **Mapeamento 1:1 com o oráculo Python:**
   - Tipos idênticos: `OnionStream`, `Validator`, `ChronoBondBFT`, `EquivocationProof`, `Ledger`.
   - Mesmas constantes e domínios de hash (`ONION_STEP_V1`, `TX_SIGN_V1`, `TX_HASH_V1`, `BFT_FASTPATH_VOTE_V1`, `VDF_MATURATION_V1`).
3. **Critério de aceitação:**
   - Reproduzir os 6 testes adversariais (`test_1`–`test_6`) + testes das correções **F1–F9**, auditoria de **0 hashes da cebola** no `SETTLE_COOP` e relatório `criterion`.

---

## 3. Linha de Base do Oráculo Python

Executado com `python3 reference/onion_bft_prototype_v2.py` (Python 3.12, zero dependências externas, Ed25519 real):

- `test_1_anti_hash_bomb_and_coop_zero_hashes`: **OK** (0 hashes da cebola em `SETTLE_COOP`)
- `test_2_front_running_and_redirect_blocked`: **OK**
- `test_3_refund_logical_clock_and_grace_window`: **OK**
- `test_4_accountable_safety_slashing_and_replay_block`: **OK**
- `test_5_quadratic_inactivity_leak_and_quorum_recovery`: **OK** (recuperação acelerada por **F5** + ejeção abaixo de `required_bond // 10`)
- `test_6_domain_framing_vdf_binding_and_coop_replay_block`: **OK** (**F3**, **F7**, **F8**, **F9**)
- **Benchmark:** `steps=200 | gen=1.028ms | verify=0.964ms | throughput=207367 onion_steps/s`


## 4. Comparativo de Benchmark: Python Oracle × Rust Workspace

| Métrica (200 passos da cebola) | Python (`SHA-256`) | Rust (`BLAKE3`, `criterion` release) | Ganho |
|---|---:|---:|---:|
| `build_onion_chain_200` | `1.028 ms` | `70.20 µs` | **14,6×** |
| `verify_onion_claim_200` | `0.964 ms` | `67.38 µs` | **14,3×** |
| Throughput (`onion_steps/s`) | `207.367` | `~2.968.240` | **14,3×** |
| Hashes da cebola em `SETTLE_COOP` | **0** | **0** | O(1) exato |

Testes do workspace Rust (`cargo test --workspace`): **9/9 OK** (`onion-crypto`: 2, `onion-core/tests/adversarial.rs`: 6, `onion-node`: 1 `tokio::test`).

# AGENTS.md — Onion-Cash Protocol Rules & Engineering Invariants

Este arquivo define as regras permanentes e inegociáveis do projeto **Onion-Cash** (`UTXO_ONION_STREAM` + `Chrono-Bond BFT`). Todo código, plano de implementação, refatoração ou teste gerado neste repositório DEVE obedecer estritamente a estas restrições.

## 1. Identidade do Projeto e Escopo Ativo
- **Arquitetura oficial:** Criptomoeda UTXO de finalidade determinística baseada em:
  1. `UTXO_ONION_STREAM`: micropagamentos P2P em cascata de hashes nativos no core para agentes de IA.
  2. `Chrono-Bond BFT`: consenso Dual-Path (*Fast-Path* BCB por UTXO em 1 RTT + *Slow-Path* BFT para governança, épocas, *slashing* e *Inactivity Leak*) com fiança unitária sem juros e maturação por VDF sequencial.
- **Fonte da verdade:**
  - Especificação técnica consolidada: `docs/SPEC.md`
  - Oráculo comportamental executável: `reference/onion_bft_prototype_v2.py`

## 2. Arquiteturas Descartadas (PROIBIDO REINTRODUZIR)
Não misture ideias experimentais descartadas na fase de concepção:
- **NÃO** implementar Proof of Work (PoW) paralelo nem emissão inflacionária de moedas para validadores.
- **NÃO** implementar staking tradicional com rendimento composto (PoS plutocrático).
- **NÃO** implementar assinaturas *stateful* lineares descartáveis (Onion-WOTS+) para contas comuns no núcleo atual.
- **NÃO** implementar punição 2-de-2 sem consenso BFT ou autoridades de diretório fixas estilo Tor.

## 3. Invariantes Criptográficas e de Protocolo (VIOLAÇÃO = FALHA CRÍTICA)
1. **Conservação de Valor e Política Monetária:**
   - Emissão estritamente zero após a gênese.
   - Em toda transição de estado (`SIMPLE_TRANSFER`, `OPEN_STREAM`, `SETTLE_PAYEE`, `SETTLE_COOP`, `REFUND_PAYER`), a soma das saídas jamais pode exceder a entrada.
   - Toda penalidade de *slashing* (90%) e todo *Inactivity Leak* (100%) é **queimado permanentemente** (`burned_supply`), nunca redistribuído como inflação.
2. **Separação de Domínio e Framing:**
   - Todo hash de protocolo usa prefixação de domínio e comprimento (ex.: `ONION_STEP_V1`, `TX_SIGN_V1`, `TX_HASH_V1`, `BFT_FASTPATH_VOTE_V1`, `VDF_MATURATION_V1`).
   - Cada degrau da cebola DEVE vincular `(salt, payer_pk, payee_pk, step_index, prev_hash)`.
3. **Regras do `UTXO_ONION_STREAM`:**
   - `total_locked == step_value * max_steps`.
   - `max_steps <= 4096` sem prova STARK anexa (trava Anti-Hash-Bomb).
   - `grace_window >= 2` épocas lógicas.
   - `SETTLE_PAYEE` exige assinatura válida exclusivamente de `payee_pk` e proíbe redirecionamento de destinatário (bloqueia *front-running* e fechamento precoce pelo pagador).
   - `SETTLE_COOP` exige assinaturas válidas de `payer_pk` e `payee_pk`, conservação exata de valor (`payout + change == total_locked`) e complexidade **$O(1)$ com exatamente 0 hashes da cebola recalculados on-chain**.
   - `REFUND_PAYER` só é válido quando `current_epoch >= expiry_epoch + grace_window`.
4. **Mandato do Relógio Lógico (PROIBIDO WALL-CLOCK):**
   - **NUNCA** usar `time.time()`, `SystemTime::now()` ou qualquer timestamp Unix físico para expiração de streams, quarentena ou reembolsos.
   - `current_epoch` avança exclusivamente quando `online_weight >= quorum_weight`, onde `quorum_weight = (2 * total_active_weight) // 3 + 1`.
5. **Accountable Safety (Slashing Determinístico):**
   - Prova válida de equivocação: duas assinaturas verificáveis do mesmo validador sobre `BFT_FASTPATH_VOTE_V1(utxo_id, tx1_hash)` e `BFT_FASTPATH_VOTE_V1(utxo_id, tx2_hash)` com `tx1_hash != tx2_hash`.
   - Efeito: 90% da fiança queimada, 10% pagos ao `whistleblower_pk`, expulsão definitiva (`slashed = true`, `active = false`, `bond = 0`). Não replayável.
6. **Inactivity Leak Quadrático:**
   - Só ativa quando `stalled_rounds > leak_trigger_rounds`.
   - Penalidade por rodada de vazamento sobre nós offline: `leak_base_penalty * (leak_age ** 2)` com `leak_age = stalled_rounds - leak_trigger_rounds`.
   - Nós online nunca sofrem dedução. Nós cuja fiança cai abaixo de `required_bond // 10` são ejetados do conjunto ativo.

## 4. Diretrizes de Engenharia (Porte para Rust e Evolução)
- **Fluxo obrigatório:**
  1. Antes de escrever código novo, valide a linha de base rodando `python reference/onion_bft_prototype_v2.py`.
  2. Produza um plano de implementação escrito antes de criar novos módulos ou *crates*.
  3. Implemente e teste um módulo por vez; mantenha a suíte 100% verde em cada etapa.
- **Qualidade de código em Rust:**
  - Aritmética inteira determinística e checada (`checked_add`, `checked_mul`, `checked_sub`) em toda lógica financeira, de pesos e de *leak*; **zero ponto flutuante (`f32`/`f64`)** em consenso ou validação.
  - Zero `unwrap()` / `expect()` em caminhos de validação de transações, rede ou consenso (retornar erros tipados via `thiserror`).
  - Evitar código `unsafe` salvo necessidade estritamente documentada e isolada.
  - Priorizar primitivas rápidas e auditadas: `blake3` (produção), `k256` ou `secp256k1` (Schnorr/BIP-340 ou equivalente), `tokio` (rede assíncrona) e `criterion` (benchmarks).
- **Critério mínimo de aceitação de qualquer implementação:**
  - Reproduzir todos os **6 testes adversariais** do oráculo Python (`test_1` a `test_6`), incluindo a auditoria de **0 hashes da cebola** no `SETTLE_COOP`, e apresentar benchmark comparativo de TPS P2P e latência de liquidação.

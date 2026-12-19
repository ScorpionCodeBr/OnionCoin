# OnionCoin — Especificação Técnica Consolidada (v0.1)

> **Nota de proveniência:** Este documento consolida formalmente as invariantes de `AGENTS.md` e fecha as ambiguidades/falhas de projeto detectadas na auditoria (`docs/AUDIT_REPORT.md`, itens **F1–F10**). Caso o `docs/SPEC.md` original seja enviado posteriormente, este arquivo deve ser comparado e mesclado.

## 1. Visão Geral

**OnionCoin** é um protocolo UTXO de finalidade determinística projetado para micropagamentos P2P entre agentes de IA, composto por duas camadas:

1. **`UTXO_ONION_STREAM`** — canais/streams de micropagamentos em cascata de hashes com liquidação cooperativa $O(1)$ (0 hashes on-chain).
2. **`Chrono-Bond BFT`** — consenso Dual-Path:
   - **Fast-Path BCB** (1 RTT por UTXO): finalidade imediata por quórum de validadores ativos.
   - **Slow-Path BFT**: épocas lógicas, governança, maturação por VDF, *slashing* determinístico e *Inactivity Leak* quadrático.

### Arquiteturas explicitamente proibidas
- Proof of Work (PoW) paralelo ou emissão inflacionária.
- Staking com rendimento composto (PoS plutocrático).
- Assinaturas *stateful* descartáveis (Onion-WOTS+) para contas comuns no núcleo.
- Punição 2-de-2 sem consenso BFT ou diretórios fixos estilo Tor.

---

## 2. Política Monetária e Conservação de Valor

- **Emissão pós-gênese:** estritamente `0`.
- **Unidades:** inteiros sem sinal (`int` em Python / `u64` ou `u128` checado em Rust). **Zero ponto flutuante** em consenso ou validação.
- **Equação global de oferta:**
  $$\text{circulating\_supply} + \text{burned\_supply} = \text{genesis\_supply}$$
- **Taxas e penalidades:**
  - *Slashing*: `reward = bond // 10`, `burned = bond - reward` → garante `reward + burned == bond` exato (corrige **F7**).
  - *Inactivity Leak*: `100%` da dedução é somada a `burned_supply`.
  - Transações: `sum(outputs) <= input_value`; qualquer diferença residual (se houver) é **queimada** (nunca cunhada).

---

## 3. Codificação Canônica, Separação de Domínio e Framing (corrige F9)

Todo hash de protocolo utiliza **prefixo de domínio** seguido de campos com **prefixo de tamanho** (`u32` big-endian):

```text
frame(domain, [f1, f2, ...]) =
    u32_be(len(domain)) || domain ||
    u32_be(len(f1))     || f1     ||
    u32_be(len(f2))     || f2     || ...
```

Domínios reservados:
- `ONION_STEP_V1`
- `TX_SIGN_V1`
- `TX_HASH_V1`
- `BFT_FASTPATH_VOTE_V1`
- `VDF_MATURATION_V1`

Na referência Python, o hash base é SHA-256 (zero dependências externas). Na futura implementação Rust, recomenda-se BLAKE3 mantendo exatamente o mesmo *framing* com prefixo de domínio e comprimento.

Assinaturas na referência Python utilizam **Ed25519** (`reference/_ed25519.py`). No porte Rust, recomenda-se Schnorr/BIP-340 (`k256` ou `secp256k1`) com separação de domínio equivalente.

---

## 4. `UTXO_ONION_STREAM`

### 4.1 Direção da cadeia de hashes (corrige F2)

- O pagador escolhe um segredo aleatório `H_0` (`32 bytes`) e um `salt` (`32 bytes`).
- Para `k = 1, 2, ..., max_steps`:
  ```text
  H_k = H(ONION_STEP_V1, [salt, payer_pk, payee_pk, u64_be(k), H_{k-1}])
  ```
- O UTXO do stream armazena `tip_hash = H_{max_steps}` e `max_steps` (`1 <= max_steps <= 4096` sem prova STARK).
- Para pagar `m` micropassos (`1 <= m <= max_steps`), o pagador revela `preimage = H_{max_steps - m}` off-chain.
- Para liquidar `claimed_steps = m`, o validador recalcula exatamente `m` passos:
  `k = (max_steps - m + 1) ... max_steps`, partindo de `preimage`, e exige que o resultado final seja igual a `tip_hash`.

### 4.2 Transações e Invariantes

1. **`SIMPLE_TRANSFER`**: transfere um UTXO comum com assinatura do dono (`TX_SIGN_V1` vinculando `chain_id`, `utxo_id`, saídas e `fee`).
2. **`OPEN_STREAM`**: bloqueia `total_locked = step_value * max_steps`, exigindo:
   - `step_value > 0`, `1 <= max_steps <= 4096` (trava Anti-Hash-Bomb),
   - `grace_window >= 2` (épocas lógicas),
   - `expiry_epoch > current_epoch`,
   - assinatura válida de `payer_pk`.
3. **`SETTLE_PAYEE`** (corrige **F1** e **F4**):
   - Exige `0 <= claimed_steps <= max_steps`.
   - Exige assinatura válida **exclusivamente** de `payee_pk` sobre `TX_SIGN_V1(chain_id, "SETTLE_PAYEE", utxo_id, claimed_steps, payout, change, payee_pk, payer_pk)`.
   - `payout = claimed_steps * step_value` → **obrigatoriamente** para `payee_pk` (proíbe redirecionamento).
   - `change = total_locked - payout` → **obrigatoriamente** para `payer_pk`.
   - Recalcula `claimed_steps` hashes da cebola e verifica `result == tip_hash`.
   - Não é permitida após o stream já ter sido consumido (ex.: por `REFUND_PAYER` ou `SETTLE_COOP` finalizado).
4. **`SETTLE_COOP`** (corrige **F3**):
   - Exige assinaturas válidas de **`payer_pk` E `payee_pk`** sobre `TX_SIGN_V1(chain_id, "SETTLE_COOP", utxo_id, payout, change, payee_pk, payer_pk)`.
   - Conservação exata: `payout + change == total_locked`.
   - **Complexidade $O(1)$:** **0 hashes da cebola** recalculados on-chain.
5. **`REFUND_PAYER`** (corrige **F4**):
   - Válido apenas quando `current_epoch >= expiry_epoch + grace_window`.
   - Devolve `total_locked` integralmente para `payer_pk`, exigindo assinatura de `payer_pk`.

---

## 5. `Chrono-Bond BFT`

### 5.1 Relógio Lógico (proibido wall-clock)
- Nenhum timestamp físico (`time.time()`, `SystemTime::now()`) participa do consenso.
- O peso efetivo de um validador ativo é:
  ```text
  effective_weight(v) = min(v.bond, required_bond)   # se v.active and not v.slashed
  ```
  Isso impede que um validador com `bond` reduzido por *Inactivity Leak* mantenha poder de voto integral desproporcional ao risco (**corrige F5**), sem permitir plutocracia (teto = `required_bond`, sem juros compostos).
- Quórum:
  ```text
  quorum_weight = (2 * total_active_weight) // 3 + 1
  ```
- `current_epoch` avança somente em rodadas em que `online_weight >= quorum_weight`.

### 5.2 Maturação por VDF (corrige F8)
- Entrada no conjunto ativo exige prova vinculada a `(validator_pk, bond_utxo_id, join_epoch, iterations)` com domínio `VDF_MATURATION_V1` e `iterations >= min_vdf_iterations`.
- Impede *proof stealing* (reuso de prova de outro validador) e entrada instantânea (anti-Sybil).

### 5.3 Fast-Path BCB e *Accountable Safety* (Slashing) (corrige F7)
- Cada voto do Fast-Path assina `frame("BFT_FASTPATH_VOTE_V1", [chain_id, utxo_id, tx_hash])`.
- Se o mesmo `validator_pk` (ativo ou em janela de *unbonding*) assinar dois `tx_hash` distintos para o mesmo `utxo_id`, qualquer observador pode submeter uma `EquivocationProof`.
- Efeito determinístico e não replayável:
  - `reward = validator.bond // 10` → pago ao `whistleblower_pk`.
  - `burned = validator.bond - reward` → somado a `burned_supply`.
  - `validator.bond = 0`, `validator.active = False`, `validator.slashed = True`.

### 5.4 *Inactivity Leak* Quadrático (corrige F6)
- Ativa quando `stalled_rounds > leak_trigger_rounds`.
- `leak_age = stalled_rounds - leak_trigger_rounds`.
- Penalidade saturada (evita overflow com `leak_age` alto):
  ```text
  raw_penalty = leak_base_penalty * (leak_age * leak_age)
  penalty = min(validator.bond, raw_penalty)
  ```
- Aplicada **apenas** a nós offline; 100% queimada em `burned_supply`.
- Nós com `bond < required_bond // 10` são ejetados do conjunto ativo (`active = False`).

---

## 6. Camada de Viabilidade Econômica (`v0.2`)

Estende o núcleo para operar como rede sustentável de *clearing* M2M na economia de tokens de IA, preservando 100% das invariantes de `AGENTS.md`:

1. **`QC Fee Split` não inflacionário (`distribute_qc_fee`):**
   - `SIMPLE_TRANSFER_V2`, `OPEN_STREAM_V2` e `ROLLOVER_COOP_V2` permitem declarar `fee_native: u64` em `ONION` nativo (`NATIVE_ASSET_ID = 0x00..00`).
   - Dado um `QuorumCertificate` válido com $k$ signatários: `share = fee_native / k` é creditado em `validator_fee_rewards[pk]` (saldo sacável separado de `bond` — **nunca** aumenta `effective_weight`, proibindo juros compostos/plutocracia) e `rem = fee_native % k` é queimado permanentemente em `burned_supply`.
   - `SETTLE_COOP` permanece com `fee = 0` para incentivar fechamento cooperativo.
2. **Escala para milhões de tokens (`tokens_per_step` + `ROLLOVER_COOP_V2`):**
   - `OnionStream` inclui `tokens_per_step: u64` (ex.: `512` tokens de LLM por pré-imagem BLAKE3 $\Rightarrow$ `4096 * 512 = 2.097.152` tokens por stream sem exigir STARK).
   - `ROLLOVER_COOP_V2` liquida cooperativamente o stream atual e abre o próximo em **uma única transição $O(1)$ com 0 hashes da cebola**, reaproveitando `carry_over`.
3. **Liquidação Multi-Ativo (`asset_id: Hash32`):**
   - `NATIVE_ASSET_ID` (`0x00..00`) é obrigatório para `bond` de validadores e `fee_native` de consenso (demanda estrutural pelo token `ONION`).
   - Ativos estáveis registrados (ex.: `SATD_ASSET_ID`, pareado ao `satoshi-dollar`) podem denominar o principal do stream (`total_locked`), eliminando o risco cambial do provedor de GPU/energia com conservação exata verificada por ativo (`verify_all_asset_supplies`).

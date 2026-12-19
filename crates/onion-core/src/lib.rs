//! OnionCoin core state machines: `UTXO_ONION_STREAM` and `Chrono-Bond BFT`.
//!
//! Invariants enforced (see `AGENTS.md` and `docs/AUDIT_REPORT.md` F1-F9):
//! - Zero post-genesis emission; exact value conservation (`checked_*`).
//! - Zero wall-clock usage; logical epoch advances only with quorum weight.
//! - Zero floating-point arithmetic in consensus, balances, weights, or leaks.
//! - Zero `unsafe`, zero `unwrap()`/`expect()` on validation/consensus paths.
//! - `SETTLE_COOP` is strictly O(1) with **0 onion hashes** executed.

use std::collections::{BTreeMap, BTreeSet};

use onion_crypto::{
    domain_frame, domain_hash, verify, CryptoError, Hash32, PubKey32, Sig64, DOM_BFT_VOTE,
    DOM_ONION_STEP, DOM_TX_HASH, DOM_TX_SIGN, DOM_VDF,
};
use thiserror::Error;

pub const CHAIN_ID: &[u8] = b"onioncoin-devnet-v1";
pub const MAX_STEPS_LIMIT: u64 = 4096;
pub const MIN_GRACE_WINDOW: u64 = 2;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OnionError {
    #[error("erro criptográfico: {0}")]
    Crypto(#[from] CryptoError),
    #[error("overflow aritmético detectado")]
    Overflow,
    #[error("max_steps deve estar em [1, {MAX_STEPS_LIMIT}] (trava Anti-Hash-Bomb)")]
    InvalidMaxSteps,
    #[error("grace_window deve ser >= {MIN_GRACE_WINDOW} épocas lógicas")]
    InvalidGraceWindow,
    #[error("step_value deve ser positivo")]
    InvalidStepValue,
    #[error("valor de transferência deve ser positivo")]
    InvalidTransferAmount,
    #[error("expiry_epoch deve ser maior que current_epoch")]
    ExpiryNotInFuture,
    #[error("saldo insuficiente")]
    InsufficientBalance,
    #[error("stream inexistente ou já gasto")]
    StreamUnavailable,
    #[error("claimed_steps fora de [0, max_steps]")]
    InvalidClaimedSteps,
    #[error("SETTLE_PAYEE proíbe redirecionamento de destinatário")]
    RecipientRedirectForbidden,
    #[error("SETTLE_COOP viola conservação exata de valor")]
    ValueConservationViolated,
    #[error("assinatura inválida em {0}")]
    InvalidSignature(&'static str),
    #[error("prova de pré-imagem da cebola inválida")]
    InvalidOnionPreimage,
    #[error("REFUND_PAYER bloqueado antes de expiry_epoch + grace_window")]
    RefundTooEarly,
    #[error("fiança abaixo de required_bond")]
    BondTooLow,
    #[error("iterações VDF abaixo do mínimo")]
    VdfIterationsTooLow,
    #[error("prova VDF inválida ou de outro validador")]
    InvalidVdfProof,
    #[error("validador já registrado")]
    DuplicateValidator,
    #[error("validador inexistente ou já punido (replay bloqueado)")]
    ValidatorNotSlashable,
    #[error("validador fora do conjunto ativo/unbonding")]
    ValidatorNotActive,
    #[error("equivocação exige tx1_hash != tx2_hash")]
    SameTransactionVote,
    #[error("certificado de quórum inválido ou peso insuficiente")]
    QuorumNotReached,
}

pub fn onion_step(
    salt: &Hash32,
    payer_pk: &PubKey32,
    payee_pk: &PubKey32,
    step_index: u64,
    prev_hash: &Hash32,
) -> Result<Hash32, OnionError> {
    let idx = step_index.to_be_bytes();
    Ok(domain_hash(
        DOM_ONION_STEP,
        &[salt, payer_pk, payee_pk, &idx, prev_hash],
    )?)
}

/// Generate chain `[H_0, H_1, ..., H_{max_steps}]` (fix F2: explicit direction).
pub fn build_onion_chain(
    secret: Hash32,
    salt: &Hash32,
    payer_pk: &PubKey32,
    payee_pk: &PubKey32,
    max_steps: u64,
) -> Result<Vec<Hash32>, OnionError> {
    if !(1..=MAX_STEPS_LIMIT).contains(&max_steps) {
        return Err(OnionError::InvalidMaxSteps);
    }
    let cap = usize::try_from(max_steps)
        .map_err(|_| OnionError::Overflow)?
        .checked_add(1)
        .ok_or(OnionError::Overflow)?;
    let mut chain = Vec::with_capacity(cap);
    chain.push(secret);
    let mut cur = secret;
    for k in 1..=max_steps {
        cur = onion_step(salt, payer_pk, payee_pk, k, &cur)?;
        chain.push(cur);
    }
    Ok(chain)
}

/// Verify `claimed_steps` steps from `preimage = H_{max_steps - claimed_steps}` to `tip_hash`.
#[allow(clippy::too_many_arguments)]
pub fn verify_onion_claim(
    salt: &Hash32,
    payer_pk: &PubKey32,
    payee_pk: &PubKey32,
    max_steps: u64,
    claimed_steps: u64,
    preimage: &Hash32,
    tip_hash: &Hash32,
    hash_counter: &mut u64,
) -> Result<bool, OnionError> {
    if claimed_steps > max_steps {
        return Ok(false);
    }
    let mut cur = *preimage;
    let start = max_steps
        .checked_sub(claimed_steps)
        .and_then(|v| v.checked_add(1))
        .ok_or(OnionError::Overflow)?;
    for k in start..=max_steps {
        cur = onion_step(salt, payer_pk, payee_pk, k, &cur)?;
        *hash_counter = hash_counter.saturating_add(1);
    }
    Ok(cur == *tip_hash)
}

/// Deterministic sequential VDF proof bound to `(chain_id, pk, utxo, epoch, iterations)` (F8).
pub fn vdf_maturation_proof(
    validator_pk: &PubKey32,
    bond_utxo_id: &Hash32,
    join_epoch: u64,
    iterations: u64,
) -> Result<Hash32, OnionError> {
    let ep = join_epoch.to_be_bytes();
    let it = iterations.to_be_bytes();
    let mut cur = domain_hash(DOM_VDF, &[CHAIN_ID, validator_pk, bond_utxo_id, &ep, &it])?;
    for i in 0..iterations {
        let ib = i.to_be_bytes();
        cur = domain_hash(DOM_VDF, &[&cur, &ib])?;
    }
    Ok(cur)
}

pub fn vote_message(utxo_id: &Hash32, tx_hash: &Hash32) -> Result<Vec<u8>, OnionError> {
    Ok(domain_frame(DOM_BFT_VOTE, &[CHAIN_ID, utxo_id, tx_hash])?)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validator {
    pub pk: PubKey32,
    pub bond: u64,
    pub active: bool,
    pub unbonding: bool,
    pub slashed: bool,
}

impl Validator {
    /// Fix F5: cap at `required_bond` (no plutocracy) and scale down with leak.
    pub fn effective_weight(&self, required_bond: u64) -> u64 {
        if !self.active || self.slashed {
            0
        } else {
            self.bond.min(required_bond)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationProof {
    pub validator_pk: PubKey32,
    pub utxo_id: Hash32,
    pub tx1_hash: Hash32,
    pub sig1: Sig64,
    pub tx2_hash: Hash32,
    pub sig2: Sig64,
}

#[derive(Debug, Clone)]
pub struct ChronoBondBFT {
    pub validators: BTreeMap<PubKey32, Validator>,
    pub required_bond: u64,
    pub leak_trigger_rounds: u64,
    pub leak_base_penalty: u64,
    pub min_vdf_iterations: u64,
    pub current_epoch: u64,
    pub stalled_rounds: u64,
    pub burned_supply: u64,
    pub whistleblower_rewards: BTreeMap<PubKey32, u64>,
    pub slashed_events: u64,
}

impl ChronoBondBFT {
    pub fn new(validators: BTreeMap<PubKey32, Validator>) -> Self {
        Self {
            validators,
            required_bond: 10_000,
            leak_trigger_rounds: 2,
            leak_base_penalty: 500,
            min_vdf_iterations: 8,
            current_epoch: 0,
            stalled_rounds: 0,
            burned_supply: 0,
            whistleblower_rewards: BTreeMap::new(),
            slashed_events: 0,
        }
    }

    pub fn total_active_weight(&self) -> Result<u64, OnionError> {
        let mut total = 0u64;
        for v in self.validators.values() {
            total = total
                .checked_add(v.effective_weight(self.required_bond))
                .ok_or(OnionError::Overflow)?;
        }
        Ok(total)
    }

    pub fn quorum_weight(&self) -> Result<u64, OnionError> {
        let total = u128::from(self.total_active_weight()?);
        let q = (total.checked_mul(2).ok_or(OnionError::Overflow)? / 3)
            .checked_add(1)
            .ok_or(OnionError::Overflow)?;
        u64::try_from(q).map_err(|_| OnionError::Overflow)
    }

    pub fn register_validator(
        &mut self,
        validator_pk: PubKey32,
        bond_utxo_id: Hash32,
        bond: u64,
        join_epoch: u64,
        iterations: u64,
        proof: Hash32,
    ) -> Result<(), OnionError> {
        if bond < self.required_bond {
            return Err(OnionError::BondTooLow);
        }
        if iterations < self.min_vdf_iterations {
            return Err(OnionError::VdfIterationsTooLow);
        }
        let expected = vdf_maturation_proof(&validator_pk, &bond_utxo_id, join_epoch, iterations)?;
        if proof != expected {
            return Err(OnionError::InvalidVdfProof);
        }
        if self.validators.contains_key(&validator_pk) {
            return Err(OnionError::DuplicateValidator);
        }
        self.validators.insert(
            validator_pk,
            Validator {
                pk: validator_pk,
                bond,
                active: true,
                unbonding: false,
                slashed: false,
            },
        );
        Ok(())
    }

    /// Advance logical epoch iff `online_weight >= quorum_weight` (zero wall-clock).
    pub fn advance_round(&mut self, online_pks: &[PubKey32]) -> Result<bool, OnionError> {
        let online_set: BTreeSet<PubKey32> = online_pks.iter().copied().collect();
        let mut online_weight = 0u64;
        for pk in &online_set {
            if let Some(v) = self.validators.get(pk) {
                online_weight = online_weight
                    .checked_add(v.effective_weight(self.required_bond))
                    .ok_or(OnionError::Overflow)?;
            }
        }
        let total = self.total_active_weight()?;
        let quorum = self.quorum_weight()?;
        if total > 0 && online_weight >= quorum {
            self.current_epoch = self
                .current_epoch
                .checked_add(1)
                .ok_or(OnionError::Overflow)?;
            self.stalled_rounds = 0;
            return Ok(true);
        }

        self.stalled_rounds = self
            .stalled_rounds
            .checked_add(1)
            .ok_or(OnionError::Overflow)?;
        if self.stalled_rounds > self.leak_trigger_rounds {
            let leak_age = self.stalled_rounds - self.leak_trigger_rounds;
            // Fix F6: saturating arithmetic prevents overflow during long partitions.
            let raw_penalty = self
                .leak_base_penalty
                .saturating_mul(leak_age.saturating_mul(leak_age));
            let min_active_bond = self.required_bond / 10;
            for (pk, val) in self.validators.iter_mut() {
                if !val.active || val.slashed || online_set.contains(pk) {
                    continue;
                }
                let penalty = val.bond.min(raw_penalty);
                val.bond -= penalty;
                self.burned_supply = self
                    .burned_supply
                    .checked_add(penalty)
                    .ok_or(OnionError::Overflow)?;
                if val.bond < min_active_bond {
                    val.active = false;
                }
            }
        }
        Ok(false)
    }

    /// Deterministically slash an equivocating validator (90% burned, 10% reward, exact F7).
    pub fn slash_equivocation(
        &mut self,
        proof: &EquivocationProof,
        whistleblower_pk: PubKey32,
    ) -> Result<(u64, u64), OnionError> {
        let Some(val) = self.validators.get(&proof.validator_pk) else {
            return Err(OnionError::ValidatorNotSlashable);
        };
        if val.slashed {
            return Err(OnionError::ValidatorNotSlashable);
        }
        if !(val.active || val.unbonding) {
            return Err(OnionError::ValidatorNotActive);
        }
        if proof.tx1_hash == proof.tx2_hash {
            return Err(OnionError::SameTransactionVote);
        }
        let m1 = vote_message(&proof.utxo_id, &proof.tx1_hash)?;
        let m2 = vote_message(&proof.utxo_id, &proof.tx2_hash)?;
        if !verify(&proof.validator_pk, &m1, &proof.sig1)
            || !verify(&proof.validator_pk, &m2, &proof.sig2)
        {
            return Err(OnionError::InvalidSignature("EquivocationProof"));
        }

        let val = self
            .validators
            .get_mut(&proof.validator_pk)
            .ok_or(OnionError::ValidatorNotSlashable)?;
        let bond = val.bond;
        let reward = bond / 10;
        let burned = bond.checked_sub(reward).ok_or(OnionError::Overflow)?;
        val.bond = 0;
        val.active = false;
        val.unbonding = false;
        val.slashed = true;
        self.burned_supply = self
            .burned_supply
            .checked_add(burned)
            .ok_or(OnionError::Overflow)?;
        let entry = self.whistleblower_rewards.entry(whistleblower_pk).or_insert(0);
        *entry = entry.checked_add(reward).ok_or(OnionError::Overflow)?;
        self.slashed_events = self
            .slashed_events
            .checked_add(1)
            .ok_or(OnionError::Overflow)?;
        Ok((burned, reward))
    }

    /// Verify a 1-RTT Fast-Path BCB Quorum Certificate over `(utxo_id, tx_hash)`.
    pub fn verify_quorum_certificate(&self, qc: &QuorumCertificate) -> Result<u64, OnionError> {
        let total = self.total_active_weight()?;
        let quorum = self.quorum_weight()?;
        if total == 0 || qc.signatures.is_empty() {
            return Err(OnionError::QuorumNotReached);
        }
        let msg = vote_message(&qc.utxo_id, &qc.tx_hash)?;
        let mut certified_weight = 0u64;
        for (pk, sig) in &qc.signatures {
            let Some(val) = self.validators.get(pk) else {
                return Err(OnionError::ValidatorNotActive);
            };
            let w = val.effective_weight(self.required_bond);
            if w == 0 {
                return Err(OnionError::ValidatorNotActive);
            }
            if !verify(pk, &msg, sig) {
                return Err(OnionError::InvalidSignature("QuorumCertificate"));
            }
            certified_weight = certified_weight.checked_add(w).ok_or(OnionError::Overflow)?;
        }
        if certified_weight < quorum {
            return Err(OnionError::QuorumNotReached);
        }
        Ok(certified_weight)
    }
}

/// 1-RTT Fast-Path BCB Quorum Certificate binding an exact spend `tx_hash` to `utxo_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumCertificate {
    pub utxo_id: Hash32,
    pub tx_hash: Hash32,
    pub epoch: u64,
    pub certified_weight: u64,
    pub quorum_weight: u64,
    pub signatures: BTreeMap<PubKey32, Sig64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionStream {
    pub utxo_id: Hash32,
    pub payer_pk: PubKey32,
    pub payee_pk: PubKey32,
    pub salt: Hash32,
    pub tip_hash: Hash32,
    pub step_value: u64,
    pub max_steps: u64,
    pub expiry_epoch: u64,
    pub grace_window: u64,
    pub spent: bool,
}

impl OnionStream {
    pub fn total_locked(&self) -> Result<u64, OnionError> {
        self.step_value
            .checked_mul(self.max_steps)
            .ok_or(OnionError::Overflow)
    }
}

#[derive(Debug, Clone)]
pub struct Ledger {
    pub bft: ChronoBondBFT,
    pub balances: BTreeMap<PubKey32, u64>,
    pub genesis_supply: u64,
    pub streams: BTreeMap<Hash32, OnionStream>,
    pub onion_hashes_executed: u64,
    next_id: u64,
}

impl Ledger {
    pub fn new(bft: ChronoBondBFT, balances: BTreeMap<PubKey32, u64>) -> Result<Self, OnionError> {
        let mut genesis = 0u64;
        for v in balances.values() {
            genesis = genesis.checked_add(*v).ok_or(OnionError::Overflow)?;
        }
        for v in bft.validators.values() {
            genesis = genesis.checked_add(v.bond).ok_or(OnionError::Overflow)?;
        }
        Ok(Self {
            bft,
            balances,
            genesis_supply: genesis,
            streams: BTreeMap::new(),
            onion_hashes_executed: 0,
            next_id: 1,
        })
    }

    pub fn next_id(&self) -> u64 {
        self.next_id
    }

    /// Restore a persisted ledger snapshot and immediately verify exact supply conservation.
    pub fn restore(
        bft: ChronoBondBFT,
        balances: BTreeMap<PubKey32, u64>,
        genesis_supply: u64,
        streams: BTreeMap<Hash32, OnionStream>,
        onion_hashes_executed: u64,
        next_id: u64,
    ) -> Result<Self, OnionError> {
        let ledger = Self {
            bft,
            balances,
            genesis_supply,
            streams,
            onion_hashes_executed,
            next_id: next_id.max(1),
        };
        if ledger.total_supply_check()? != genesis_supply {
            return Err(OnionError::ValueConservationViolated);
        }
        Ok(ledger)
    }

    pub fn sign_msg(tx_type: &[u8], fields: &[&[u8]]) -> Result<Vec<u8>, OnionError> {
        let mut all = Vec::with_capacity(fields.len().saturating_add(2));
        all.push(CHAIN_ID);
        all.push(tx_type);
        all.extend_from_slice(fields);
        Ok(domain_frame(DOM_TX_SIGN, &all)?)
    }

    pub fn total_supply_check(&self) -> Result<u64, OnionError> {
        let mut total = self.bft.burned_supply;
        for v in self.balances.values() {
            total = total.checked_add(*v).ok_or(OnionError::Overflow)?;
        }
        for s in self.streams.values() {
            if !s.spent {
                total = total
                    .checked_add(s.total_locked()?)
                    .ok_or(OnionError::Overflow)?;
            }
        }
        for v in self.bft.validators.values() {
            total = total.checked_add(v.bond).ok_or(OnionError::Overflow)?;
        }
        for r in self.bft.whistleblower_rewards.values() {
            total = total.checked_add(*r).ok_or(OnionError::Overflow)?;
        }
        Ok(total)
    }

    /// Execute an atomic P2P balance transfer signed by `sender_pk` with exact conservation.
    pub fn simple_transfer(
        &mut self,
        sender_pk: PubKey32,
        receiver_pk: PubKey32,
        amount: u64,
        nonce: u64,
        sig: &Sig64,
    ) -> Result<Hash32, OnionError> {
        if amount == 0 {
            return Err(OnionError::InvalidTransferAmount);
        }
        let sender_bal = self.balances.get(&sender_pk).copied().unwrap_or(0);
        if sender_bal < amount {
            return Err(OnionError::InsufficientBalance);
        }
        let ab = amount.to_be_bytes();
        let nb = nonce.to_be_bytes();
        let msg = Self::sign_msg(b"SIMPLE_TRANSFER", &[&sender_pk, &receiver_pk, &ab, &nb])?;
        if !verify(&sender_pk, &msg, sig) {
            return Err(OnionError::InvalidSignature("SIMPLE_TRANSFER"));
        }
        self.balances.insert(sender_pk, sender_bal - amount);
        self.credit(receiver_pk, amount)?;
        Ok(domain_hash(DOM_TX_HASH, &[&msg])?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_stream(
        &mut self,
        payer_pk: PubKey32,
        payee_pk: PubKey32,
        salt: Hash32,
        tip_hash: Hash32,
        step_value: u64,
        max_steps: u64,
        expiry_epoch: u64,
        grace_window: u64,
        payer_sig: &Sig64,
    ) -> Result<Hash32, OnionError> {
        if step_value == 0 {
            return Err(OnionError::InvalidStepValue);
        }
        if !(1..=MAX_STEPS_LIMIT).contains(&max_steps) {
            return Err(OnionError::InvalidMaxSteps);
        }
        if grace_window < MIN_GRACE_WINDOW {
            return Err(OnionError::InvalidGraceWindow);
        }
        if expiry_epoch <= self.bft.current_epoch {
            return Err(OnionError::ExpiryNotInFuture);
        }
        let total = step_value
            .checked_mul(max_steps)
            .ok_or(OnionError::Overflow)?;
        let payer_bal = self.balances.get(&payer_pk).copied().unwrap_or(0);
        if payer_bal < total {
            return Err(OnionError::InsufficientBalance);
        }
        let sv = step_value.to_be_bytes();
        let ms = max_steps.to_be_bytes();
        let ex = expiry_epoch.to_be_bytes();
        let gw = grace_window.to_be_bytes();
        let msg = Self::sign_msg(
            b"OPEN_STREAM",
            &[&payer_pk, &payee_pk, &salt, &tip_hash, &sv, &ms, &ex, &gw],
        )?;
        if !verify(&payer_pk, &msg, payer_sig) {
            return Err(OnionError::InvalidSignature("OPEN_STREAM"));
        }
        let id_bytes = self.next_id.to_be_bytes();
        let utxo_id = domain_hash(DOM_TX_HASH, &[&msg, &id_bytes])?;
        self.next_id = self.next_id.checked_add(1).ok_or(OnionError::Overflow)?;
        self.balances.insert(payer_pk, payer_bal - total);
        self.streams.insert(
            utxo_id,
            OnionStream {
                utxo_id,
                payer_pk,
                payee_pk,
                salt,
                tip_hash,
                step_value,
                max_steps,
                expiry_epoch,
                grace_window,
                spent: false,
            },
        );
        Ok(utxo_id)
    }

    pub fn settle_payee(
        &mut self,
        utxo_id: &Hash32,
        claimed_steps: u64,
        preimage: &Hash32,
        payee_sig: &Sig64,
        recipient_override: Option<PubKey32>,
    ) -> Result<(u64, u64), OnionError> {
        let stream = self
            .streams
            .get(utxo_id)
            .filter(|s| !s.spent)
            .ok_or(OnionError::StreamUnavailable)?
            .clone();
        if let Some(target) = recipient_override {
            if target != stream.payee_pk {
                return Err(OnionError::RecipientRedirectForbidden);
            }
        }
        if claimed_steps > stream.max_steps {
            return Err(OnionError::InvalidClaimedSteps);
        }
        let total = stream.total_locked()?;
        let payout = claimed_steps
            .checked_mul(stream.step_value)
            .ok_or(OnionError::Overflow)?;
        let change = total.checked_sub(payout).ok_or(OnionError::Overflow)?;
        let cs = claimed_steps.to_be_bytes();
        let pb = payout.to_be_bytes();
        let cb = change.to_be_bytes();
        let msg = Self::sign_msg(
            b"SETTLE_PAYEE",
            &[utxo_id, &cs, &pb, &cb, &stream.payee_pk, &stream.payer_pk],
        )?;
        if !verify(&stream.payee_pk, &msg, payee_sig) {
            return Err(OnionError::InvalidSignature("SETTLE_PAYEE"));
        }
        let ok = verify_onion_claim(
            &stream.salt,
            &stream.payer_pk,
            &stream.payee_pk,
            stream.max_steps,
            claimed_steps,
            preimage,
            &stream.tip_hash,
            &mut self.onion_hashes_executed,
        )?;
        if !ok {
            return Err(OnionError::InvalidOnionPreimage);
        }
        if let Some(entry) = self.streams.get_mut(utxo_id) {
            entry.spent = true;
        }
        self.credit(stream.payee_pk, payout)?;
        self.credit(stream.payer_pk, change)?;
        Ok((payout, change))
    }

    /// Strictly O(1): **0 onion hashes** executed on-chain.
    pub fn settle_coop(
        &mut self,
        utxo_id: &Hash32,
        payout: u64,
        change: u64,
        payer_sig: &Sig64,
        payee_sig: &Sig64,
    ) -> Result<(u64, u64), OnionError> {
        let stream = self
            .streams
            .get(utxo_id)
            .filter(|s| !s.spent)
            .ok_or(OnionError::StreamUnavailable)?
            .clone();
        let sum = payout.checked_add(change).ok_or(OnionError::Overflow)?;
        if sum != stream.total_locked()? {
            return Err(OnionError::ValueConservationViolated);
        }
        let pb = payout.to_be_bytes();
        let cb = change.to_be_bytes();
        let msg = Self::sign_msg(
            b"SETTLE_COOP",
            &[utxo_id, &pb, &cb, &stream.payee_pk, &stream.payer_pk],
        )?;
        if !verify(&stream.payer_pk, &msg, payer_sig) || !verify(&stream.payee_pk, &msg, payee_sig) {
            return Err(OnionError::InvalidSignature("SETTLE_COOP"));
        }
        if let Some(entry) = self.streams.get_mut(utxo_id) {
            entry.spent = true;
        }
        self.credit(stream.payee_pk, payout)?;
        self.credit(stream.payer_pk, change)?;
        Ok((payout, change))
    }

    pub fn refund_payer(&mut self, utxo_id: &Hash32, payer_sig: &Sig64) -> Result<u64, OnionError> {
        let stream = self
            .streams
            .get(utxo_id)
            .filter(|s| !s.spent)
            .ok_or(OnionError::StreamUnavailable)?
            .clone();
        let unlock = stream
            .expiry_epoch
            .checked_add(stream.grace_window)
            .ok_or(OnionError::Overflow)?;
        if self.bft.current_epoch < unlock {
            return Err(OnionError::RefundTooEarly);
        }
        let total = stream.total_locked()?;
        let tb = total.to_be_bytes();
        let msg = Self::sign_msg(b"REFUND_PAYER", &[utxo_id, &stream.payer_pk, &tb])?;
        if !verify(&stream.payer_pk, &msg, payer_sig) {
            return Err(OnionError::InvalidSignature("REFUND_PAYER"));
        }
        if let Some(entry) = self.streams.get_mut(utxo_id) {
            entry.spent = true;
        }
        self.credit(stream.payer_pk, total)?;
        Ok(total)
    }

    fn credit(&mut self, pk: PubKey32, amount: u64) -> Result<(), OnionError> {
        let entry = self.balances.entry(pk).or_insert(0);
        *entry = entry.checked_add(amount).ok_or(OnionError::Overflow)?;
        Ok(())
    }
}

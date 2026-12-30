//! Async Fast-Path BCB vote collector and 1-RTT Quorum Certificate aggregator using `tokio`.
//!
//! Tracks signed votes `(validator_pk, utxo_id) -> (tx_hash, sig)`.
//! - If the same validator submits two distinct `tx_hash` values for the same
//!   `utxo_id`, it immediately emits a verifiable [`EquivocationProof`] so the
//!   Slow-Path BFT can slash the offender.
//! - When `ingest_with_bft` accumulates `certified_weight >= quorum_weight` for
//!   `(utxo_id, tx_hash)`, it emits a deterministic [`QuorumCertificate`]
//!   (1-RTT finality).

pub mod net;
pub mod store;

use std::collections::BTreeMap;
use std::sync::Arc;

use onion_core::{
    vote_message, ChronoBondBFT, EquivocationProof, OnionError, QuorumCertificate,
};
use onion_crypto::{verify, Hash32, PubKey32, Sig64};
use tokio::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastPathVote {
    pub validator_pk: PubKey32,
    pub utxo_id: Hash32,
    pub tx_hash: Hash32,
    pub sig: Sig64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoteOutcome {
    Accepted,
    Duplicate,
    Finalized(Box<QuorumCertificate>),
    Equivocation(Box<EquivocationProof>),
}

#[derive(Default)]
struct RouterState {
    by_validator: BTreeMap<(PubKey32, Hash32), (Hash32, Sig64)>,
    by_tx: BTreeMap<(Hash32, Hash32), BTreeMap<PubKey32, Sig64>>,
}

#[derive(Clone, Default)]
pub struct VoteRouter {
    state: Arc<Mutex<RouterState>>,
}

impl VoteRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn ingest(&self, vote: FastPathVote) -> Result<VoteOutcome, OnionError> {
        let msg = vote_message(&vote.utxo_id, &vote.tx_hash)?;
        if !verify(&vote.validator_pk, &msg, &vote.sig) {
            return Err(OnionError::InvalidSignature("FastPathVote"));
        }
        let mut guard = self.state.lock().await;
        Self::record_vote(&mut guard, vote)
    }

    /// Ingest a signed vote against an active [`ChronoBondBFT`] validator set
    /// and emit [`VoteOutcome::Finalized`] as soon as 1-RTT quorum is reached.
    pub async fn ingest_with_bft(
        &self,
        bft: &ChronoBondBFT,
        vote: FastPathVote,
    ) -> Result<VoteOutcome, OnionError> {
        let Some(val) = bft.validators.get(&vote.validator_pk) else {
            return Err(OnionError::ValidatorNotActive);
        };
        if val.effective_weight(bft.required_bond) == 0 {
            return Err(OnionError::ValidatorNotActive);
        }
        let msg = vote_message(&vote.utxo_id, &vote.tx_hash)?;
        if !verify(&vote.validator_pk, &msg, &vote.sig) {
            return Err(OnionError::InvalidSignature("FastPathVote"));
        }

        let mut guard = self.state.lock().await;
        let utxo_id = vote.utxo_id;
        let tx_hash = vote.tx_hash;
        let base = Self::record_vote(&mut guard, vote)?;
        if !matches!(base, VoteOutcome::Accepted) {
            return Ok(base);
        }

        let quorum = bft.quorum_weight()?;
        let sigs = guard
            .by_tx
            .get(&(utxo_id, tx_hash))
            .cloned()
            .unwrap_or_default();
        let mut weight = 0u64;
        let mut active_sigs = BTreeMap::new();
        for (pk, sig) in sigs {
            if let Some(v) = bft.validators.get(&pk) {
                let w = v.effective_weight(bft.required_bond);
                if w > 0 {
                    weight = weight.checked_add(w).ok_or(OnionError::Overflow)?;
                    active_sigs.insert(pk, sig);
                }
            }
        }
        if weight >= quorum {
            let qc = QuorumCertificate {
                utxo_id,
                tx_hash,
                epoch: bft.current_epoch,
                certified_weight: weight,
                quorum_weight: quorum,
                signatures: active_sigs,
            };
            bft.verify_quorum_certificate(&qc)?;
            return Ok(VoteOutcome::Finalized(Box::new(qc)));
        }
        Ok(VoteOutcome::Accepted)
    }

    fn record_vote(guard: &mut RouterState, vote: FastPathVote) -> Result<VoteOutcome, OnionError> {
        let key = (vote.validator_pk, vote.utxo_id);
        match guard.by_validator.get(&key) {
            None => {
                guard.by_validator.insert(key, (vote.tx_hash, vote.sig));
                guard
                    .by_tx
                    .entry((vote.utxo_id, vote.tx_hash))
                    .or_default()
                    .insert(vote.validator_pk, vote.sig);
                Ok(VoteOutcome::Accepted)
            }
            Some((prev_tx, _)) if *prev_tx == vote.tx_hash => Ok(VoteOutcome::Duplicate),
            Some((prev_tx, prev_sig)) => Ok(VoteOutcome::Equivocation(Box::new(
                EquivocationProof {
                    validator_pk: vote.validator_pk,
                    utxo_id: vote.utxo_id,
                    tx1_hash: *prev_tx,
                    sig1: *prev_sig,
                    tx2_hash: vote.tx_hash,
                    sig2: vote.sig,
                },
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onion_core::Validator;
    use onion_crypto::{derive_keypair, sign};

    #[tokio::test]
    async fn detects_equivocation_in_fast_path() {
        let seed = [0x17u8; 32];
        let (sk, pk) = derive_keypair(&seed).expect("seed");
        let utxo = [0x01; 32];
        let t1 = [0xAA; 32];
        let t2 = [0xBB; 32];
        let router = VoteRouter::new();

        let v1 = FastPathVote {
            validator_pk: pk,
            utxo_id: utxo,
            tx_hash: t1,
            sig: sign(&sk, &vote_message(&utxo, &t1).expect("m1")),
        };
        let v2 = FastPathVote {
            validator_pk: pk,
            utxo_id: utxo,
            tx_hash: t2,
            sig: sign(&sk, &vote_message(&utxo, &t2).expect("m2")),
        };

        assert_eq!(router.ingest(v1.clone()).await.expect("v1"), VoteOutcome::Accepted);
        assert_eq!(router.ingest(v1).await.expect("dup"), VoteOutcome::Duplicate);
        assert!(matches!(
            router.ingest(v2).await.expect("eq"),
            VoteOutcome::Equivocation(_)
        ));
    }

    #[tokio::test]
    async fn aggregates_quorum_certificate_in_one_rtt() {
        let keys: Vec<_> = (1u8..=4)
            .map(|i| {
                let mut s = [0u8; 32];
                s[0] = i;
                s[31] = 0x77;
                derive_keypair(&s).expect("kp")
            })
            .collect();
        let mut vals = BTreeMap::new();
        for (_, pk) in &keys {
            vals.insert(
                *pk,
                Validator {
                    pk: *pk,
                    bond: 10_000,
                    active: true,
                    unbonding: false,
                    slashed: false,
                },
            );
        }
        let bft = ChronoBondBFT::new(vals);
        let router = VoteRouter::new();
        let utxo = [0x42; 32];
        let tx = [0x99; 32];
        let msg = vote_message(&utxo, &tx).expect("msg");

        // 4 validators of 10_000 => total 40_000 => quorum = 26_667 (needs 3 votes)
        for (idx, (sk, pk)) in keys.iter().take(3).enumerate() {
            let out = router
                .ingest_with_bft(
                    &bft,
                    FastPathVote {
                        validator_pk: *pk,
                        utxo_id: utxo,
                        tx_hash: tx,
                        sig: sign(sk, &msg),
                    },
                )
                .await
                .expect("vote");
            if idx < 2 {
                assert_eq!(out, VoteOutcome::Accepted);
            } else {
                let VoteOutcome::Finalized(qc) = out else {
                    panic!("expected Finalized on 3rd validator vote");
                };
                assert_eq!(qc.certified_weight, 30_000);
                assert_eq!(bft.verify_quorum_certificate(&qc).expect("qc"), 30_000);
            }
        }
    }

    #[tokio::test]
    async fn rejects_slashed_and_forged_votes_in_bft_router() {
        let (sk_active, pk_active) = derive_keypair(&[0x31u8; 32]).expect("kp1");
        let (sk_slashed, pk_slashed) = derive_keypair(&[0x32u8; 32]).expect("kp2");
        let (sk_unknown, pk_unknown) = derive_keypair(&[0x33u8; 32]).expect("kp3");

        let mut vals = BTreeMap::new();
        vals.insert(
            pk_active,
            Validator {
                pk: pk_active,
                bond: 10_000,
                active: true,
                unbonding: false,
                slashed: false,
            },
        );
        vals.insert(
            pk_slashed,
            Validator {
                pk: pk_slashed,
                bond: 0,
                active: false,
                unbonding: false,
                slashed: true,
            },
        );
        let bft = ChronoBondBFT::new(vals);
        let router = VoteRouter::new();
        let utxo = [0x55; 32];
        let tx = [0x66; 32];
        let msg = vote_message(&utxo, &tx).expect("msg");

        // Unknown validator rejected
        let err_unknown = router
            .ingest_with_bft(
                &bft,
                FastPathVote {
                    validator_pk: pk_unknown,
                    utxo_id: utxo,
                    tx_hash: tx,
                    sig: sign(&sk_unknown, &msg),
                },
            )
            .await;
        assert!(matches!(err_unknown, Err(OnionError::ValidatorNotActive)));

        // Slashed validator rejected
        let err_slashed = router
            .ingest_with_bft(
                &bft,
                FastPathVote {
                    validator_pk: pk_slashed,
                    utxo_id: utxo,
                    tx_hash: tx,
                    sig: sign(&sk_slashed, &msg),
                },
            )
            .await;
        assert!(matches!(err_slashed, Err(OnionError::ValidatorNotActive)));

        // Forged signature from active validator rejected
        let err_forged = router
            .ingest_with_bft(
                &bft,
                FastPathVote {
                    validator_pk: pk_active,
                    utxo_id: utxo,
                    tx_hash: tx,
                    sig: sign(&sk_unknown, &msg),
                },
            )
            .await;
        assert!(matches!(err_forged, Err(OnionError::InvalidSignature(_))));

        // Valid signature from active validator accepted & finalized (single active validator)
        let ok = router
            .ingest_with_bft(
                &bft,
                FastPathVote {
                    validator_pk: pk_active,
                    utxo_id: utxo,
                    tx_hash: tx,
                    sig: sign(&sk_active, &msg),
                },
            )
            .await
            .expect("valid vote");
        assert!(matches!(ok, VoteOutcome::Finalized(_)));
    }
}

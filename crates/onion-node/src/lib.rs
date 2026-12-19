//! Async Fast-Path BCB vote collector using `tokio`.
//!
//! Tracks signed votes `(validator_pk, utxo_id) -> (tx_hash, sig)`. If the same
//! validator submits two distinct `tx_hash` values for the same `utxo_id`, it
//! immediately emits a verifiable [`EquivocationProof`] so the Slow-Path BFT
//! can slash the offender.

use std::collections::BTreeMap;
use std::sync::Arc;

use onion_core::{vote_message, EquivocationProof, OnionError};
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
    Equivocation(Box<EquivocationProof>),
}

#[derive(Clone, Default)]
pub struct VoteRouter {
    seen: Arc<Mutex<BTreeMap<(PubKey32, Hash32), (Hash32, Sig64)>>>,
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
        let mut guard = self.seen.lock().await;
        let key = (vote.validator_pk, vote.utxo_id);
        match guard.get(&key) {
            None => {
                guard.insert(key, (vote.tx_hash, vote.sig));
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
}

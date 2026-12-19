//! Real TCP Fast-Path BCB / Slow-Path BFT validator daemon and client (`tokio::net`).
//!
//! Framing: length-prefixed (`u32` big-endian, capped at `MAX_FRAME_BYTES = 1 MiB`)
//! JSON messages over TCP. Every validator daemon holds:
//! - its own BIP-340 Schnorr [`SigningKey`],
//! - a persistent [`Ledger`] backed by [`crate::store::save_ledger_atomic`],
//! - a local vote memory preventing accidental self-equivocation while exposing
//!   explicit equivocation proofs when conflicting votes are observed.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use onion_core::{
    vote_message, EquivocationProof, Ledger, OnionError, QuorumCertificate, RolloverNewStream,
};
use onion_crypto::{domain_hash, sign, verify, Hash32, PubKey32, Sig64, SigningKey, DOM_TX_HASH};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::store::{
    hex_decode_fixed, hex_encode, load_ledger_verified, save_ledger_atomic, StoreError,
};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum NetError {
    #[error("erro de I/O de rede: {0}")]
    Io(#[from] std::io::Error),
    #[error("timeout de rede")]
    Timeout,
    #[error("frame TCP excede limite de {MAX_FRAME_BYTES} bytes ({0})")]
    FrameTooLarge(usize),
    #[error("JSON de protocolo inválido: {0}")]
    Json(#[from] serde_json::Error),
    #[error("erro de persistência: {0}")]
    Store(#[from] StoreError),
    #[error("erro de protocolo OnionCoin: {0}")]
    Protocol(#[from] OnionError),
    #[error("rejeitado pelo validador remoto: {0}")]
    RemoteRejected(String),
    #[error("quórum 1-RTT não atingido ({certified} < {quorum}); erros: {errors:?}")]
    QuorumFailed {
        certified: u64,
        quorum: u64,
        errors: Vec<String>,
    },
}

/// Wire transactions executed & signed on every validator node in 1 RTT.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WireTx {
    SimpleTransfer {
        utxo_anchor: String,
        sender_pk: String,
        receiver_pk: String,
        amount: u64,
        nonce: u64,
        sig: String,
    },
    OpenStream {
        payer_pk: String,
        payee_pk: String,
        salt: String,
        tip_hash: String,
        step_value: u64,
        max_steps: u64,
        expiry_epoch: u64,
        grace_window: u64,
        payer_sig: String,
    },
    SettlePayee {
        utxo_id: String,
        claimed_steps: u64,
        preimage: String,
        payee_sig: String,
    },
    SettleCoop {
        utxo_id: String,
        payout: u64,
        change: u64,
        payer_sig: String,
        payee_sig: String,
    },
    RefundPayer {
        utxo_id: String,
        payer_sig: String,
    },
    SlashEquivocation {
        validator_pk: String,
        utxo_id: String,
        tx1_hash: String,
        sig1: String,
        tx2_hash: String,
        sig2: String,
        whistleblower_pk: String,
    },
    AdvanceRound {
        online_pks: Vec<String>,
    },
    OpenStreamV2 {
        payer_pk: String,
        payee_pk: String,
        asset_id: String,
        salt: String,
        tip_hash: String,
        step_value: u64,
        max_steps: u64,
        tokens_per_step: u64,
        expiry_epoch: u64,
        grace_window: u64,
        fee_native: u64,
        payer_sig: String,
    },
    RolloverCoop {
        old_utxo_id: String,
        payout: u64,
        carry_over: u64,
        salt: String,
        tip_hash: String,
        step_value: u64,
        max_steps: u64,
        tokens_per_step: u64,
        expiry_epoch: u64,
        grace_window: u64,
        fee_native: u64,
        payer_sig: String,
        payee_sig: String,
    },
    DistributeQcFee {
        utxo_id: String,
        tx_hash: String,
        epoch: u64,
        certified_weight: u64,
        quorum_weight: u64,
        signatures: BTreeMap<String, String>,
        fee_native: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WireRequest {
    Status,
    SubmitTx { tx: WireTx },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WireResponse {
    StatusOk {
        validator_pk: String,
        epoch: u64,
        genesis_supply: u64,
        burned_supply: u64,
        active_validators: usize,
        quorum_weight: u64,
        onion_hashes_executed: u64,
        state_sha256: String,
    },
    VoteOk {
        validator_pk: String,
        utxo_id: String,
        tx_hash: String,
        sig: String,
        epoch: u64,
        state_sha256: String,
    },
    Error {
        reason: String,
    },
}

async fn write_frame<W: AsyncWriteExt + Unpin>(stream: &mut W, payload: &[u8]) -> Result<(), NetError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(NetError::FrameTooLarge(payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| NetError::FrameTooLarge(payload.len()))?;
    timeout(IO_TIMEOUT, stream.write_all(&len.to_be_bytes()))
        .await
        .map_err(|_| NetError::Timeout)??;
    timeout(IO_TIMEOUT, stream.write_all(payload))
        .await
        .map_err(|_| NetError::Timeout)??;
    timeout(IO_TIMEOUT, stream.flush())
        .await
        .map_err(|_| NetError::Timeout)??;
    Ok(())
}

async fn read_frame<R: AsyncReadExt + Unpin>(stream: &mut R) -> Result<Vec<u8>, NetError> {
    let mut len_buf = [0u8; 4];
    timeout(IO_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| NetError::Timeout)??;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(NetError::FrameTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    timeout(IO_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .map_err(|_| NetError::Timeout)??;
    Ok(buf)
}

struct DaemonInner {
    sk: SigningKey,
    pk: PubKey32,
    ledger: Ledger,
    state_path: PathBuf,
    last_sha256: String,
    voted_utxos: BTreeMap<Hash32, (Hash32, Sig64)>,
}

pub struct ValidatorHandle {
    pub local_addr: SocketAddr,
    pub validator_pk: PubKey32,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: JoinHandle<()>,
}

impl ValidatorHandle {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join.await;
    }
}

/// Spawn a TCP validator daemon backed by a persistent `onioncoin-state-v1` file on disk.
/// If `state_path` already exists, it is loaded and verified; otherwise `initial_ledger` is saved.
pub async fn spawn_validator_daemon(
    bind_addr: &str,
    sk: SigningKey,
    pk: PubKey32,
    state_path: PathBuf,
    initial_ledger: Option<Ledger>,
) -> Result<ValidatorHandle, NetError> {
    let (ledger, sha) = if state_path.exists() {
        load_ledger_verified(&state_path)?
    } else if let Some(init) = initial_ledger {
        let sha = save_ledger_atomic(&state_path, &init)?;
        (init, sha)
    } else {
        return Err(NetError::RemoteRejected(
            "arquivo de estado inexistente e nenhum ledger inicial fornecido".to_string(),
        ));
    };

    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let inner = Arc::new(Mutex::new(DaemonInner {
        sk,
        pk,
        ledger,
        state_path,
        last_sha256: sha,
        voted_utxos: BTreeMap::new(),
    }));
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accept_res = listener.accept() => {
                    let Ok((mut socket, _peer)) = accept_res else {
                        continue;
                    };
                    let state = Arc::clone(&inner);
                    tokio::spawn(async move {
                        if let Ok(raw) = read_frame(&mut socket).await {
                            let resp = match serde_json::from_slice::<WireRequest>(&raw) {
                                Ok(req) => handle_request(&state, req).await,
                                Err(e) => WireResponse::Error { reason: format!("JSON inválido: {e}") },
                            };
                            if let Ok(encoded) = serde_json::to_vec(&resp) {
                                let _ = write_frame(&mut socket, &encoded).await;
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(ValidatorHandle {
        local_addr,
        validator_pk: pk,
        shutdown_tx: Some(shutdown_tx),
        join,
    })
}

async fn handle_request(state: &Arc<Mutex<DaemonInner>>, req: WireRequest) -> WireResponse {
    let mut guard = state.lock().await;
    match req {
        WireRequest::Status => {
            let quorum = match guard.ledger.bft.quorum_weight() {
                Ok(q) => q,
                Err(e) => return WireResponse::Error { reason: e.to_string() },
            };
            WireResponse::StatusOk {
                validator_pk: hex_encode(&guard.pk),
                epoch: guard.ledger.bft.current_epoch,
                genesis_supply: guard.ledger.genesis_supply,
                burned_supply: guard.ledger.bft.burned_supply,
                active_validators: guard.ledger.bft.validators.values().filter(|v| v.active).count(),
                quorum_weight: quorum,
                onion_hashes_executed: guard.ledger.onion_hashes_executed,
                state_sha256: guard.last_sha256.clone(),
            }
        }
        WireRequest::SubmitTx { tx } => match apply_and_vote(&mut guard, tx) {
            Ok(resp) => resp,
            Err(e) => WireResponse::Error {
                reason: e.to_string(),
            },
        },
    }
}

fn apply_and_vote(inner: &mut DaemonInner, tx: WireTx) -> Result<WireResponse, NetError> {
    let (utxo_id, tx_hash) = match tx {
        WireTx::SimpleTransfer {
            utxo_anchor,
            sender_pk,
            receiver_pk,
            amount,
            nonce,
            sig,
        } => {
            let anchor: Hash32 = hex_decode_fixed(&utxo_anchor, "utxo_anchor")?;
            let spk: PubKey32 = hex_decode_fixed(&sender_pk, "sender_pk")?;
            let rpk: PubKey32 = hex_decode_fixed(&receiver_pk, "receiver_pk")?;
            let s: Sig64 = hex_decode_fixed(&sig, "sig")?;
            if let Some((prev_tx, prev_sig)) = inner.voted_utxos.get(&anchor) {
                return replay_or_reject(inner, anchor, *prev_tx, *prev_sig, spk, rpk, amount, nonce);
            }
            let txh = inner.ledger.simple_transfer(spk, rpk, amount, nonce, &s)?;
            (anchor, txh)
        }
        WireTx::OpenStream {
            payer_pk,
            payee_pk,
            salt,
            tip_hash,
            step_value,
            max_steps,
            expiry_epoch,
            grace_window,
            payer_sig,
        } => {
            let ppk: PubKey32 = hex_decode_fixed(&payer_pk, "payer_pk")?;
            let qpk: PubKey32 = hex_decode_fixed(&payee_pk, "payee_pk")?;
            let slt: Hash32 = hex_decode_fixed(&salt, "salt")?;
            let tip: Hash32 = hex_decode_fixed(&tip_hash, "tip_hash")?;
            let sig: Sig64 = hex_decode_fixed(&payer_sig, "payer_sig")?;
            let uid = inner.ledger.open_stream(
                ppk,
                qpk,
                slt,
                tip,
                step_value,
                max_steps,
                expiry_epoch,
                grace_window,
                &sig,
            )?;
            let txh = domain_hash(DOM_TX_HASH, &[b"OPEN_STREAM", &uid]).map_err(OnionError::from)?;
            (uid, txh)
        }
        WireTx::SettlePayee {
            utxo_id,
            claimed_steps,
            preimage,
            payee_sig,
        } => {
            let uid: Hash32 = hex_decode_fixed(&utxo_id, "utxo_id")?;
            let pre: Hash32 = hex_decode_fixed(&preimage, "preimage")?;
            let sig: Sig64 = hex_decode_fixed(&payee_sig, "payee_sig")?;
            inner
                .ledger
                .settle_payee(&uid, claimed_steps, &pre, &sig, None)?;
            let cb = claimed_steps.to_be_bytes();
            let txh =
                domain_hash(DOM_TX_HASH, &[b"SETTLE_PAYEE", &uid, &cb]).map_err(OnionError::from)?;
            (uid, txh)
        }
        WireTx::SettleCoop {
            utxo_id,
            payout,
            change,
            payer_sig,
            payee_sig,
        } => {
            let uid: Hash32 = hex_decode_fixed(&utxo_id, "utxo_id")?;
            let sp: Sig64 = hex_decode_fixed(&payer_sig, "payer_sig")?;
            let sq: Sig64 = hex_decode_fixed(&payee_sig, "payee_sig")?;
            inner.ledger.settle_coop(&uid, payout, change, &sp, &sq)?;
            let pb = payout.to_be_bytes();
            let cb = change.to_be_bytes();
            let txh = domain_hash(DOM_TX_HASH, &[b"SETTLE_COOP", &uid, &pb, &cb])
                .map_err(OnionError::from)?;
            (uid, txh)
        }
        WireTx::RefundPayer { utxo_id, payer_sig } => {
            let uid: Hash32 = hex_decode_fixed(&utxo_id, "utxo_id")?;
            let sp: Sig64 = hex_decode_fixed(&payer_sig, "payer_sig")?;
            inner.ledger.refund_payer(&uid, &sp)?;
            let txh = domain_hash(DOM_TX_HASH, &[b"REFUND_PAYER", &uid]).map_err(OnionError::from)?;
            (uid, txh)
        }
        WireTx::SlashEquivocation {
            validator_pk,
            utxo_id,
            tx1_hash,
            sig1,
            tx2_hash,
            sig2,
            whistleblower_pk,
        } => {
            let vpk: PubKey32 = hex_decode_fixed(&validator_pk, "validator_pk")?;
            let uid: Hash32 = hex_decode_fixed(&utxo_id, "utxo_id")?;
            let t1: Hash32 = hex_decode_fixed(&tx1_hash, "tx1_hash")?;
            let s1: Sig64 = hex_decode_fixed(&sig1, "sig1")?;
            let t2: Hash32 = hex_decode_fixed(&tx2_hash, "tx2_hash")?;
            let s2: Sig64 = hex_decode_fixed(&sig2, "sig2")?;
            let wb: PubKey32 = hex_decode_fixed(&whistleblower_pk, "whistleblower_pk")?;
            let proof = EquivocationProof {
                validator_pk: vpk,
                utxo_id: uid,
                tx1_hash: t1,
                sig1: s1,
                tx2_hash: t2,
                sig2: s2,
            };
            inner.ledger.bft.slash_equivocation(&proof, wb)?;
            let txh =
                domain_hash(DOM_TX_HASH, &[b"SLASH", &vpk, &uid, &t1, &t2]).map_err(OnionError::from)?;
            (uid, txh)
        }
        WireTx::AdvanceRound { online_pks } => {
            let mut pks = Vec::with_capacity(online_pks.len());
            for raw in online_pks {
                pks.push(hex_decode_fixed(&raw, "online_pk")?);
            }
            inner.ledger.bft.advance_round(&pks)?;
            let ep = inner.ledger.bft.current_epoch.to_be_bytes();
            let sr = inner.ledger.bft.stalled_rounds.to_be_bytes();
            let uid = domain_hash(DOM_TX_HASH, &[b"EPOCH_ROUND", &ep, &sr]).map_err(OnionError::from)?;
            (uid, uid)
        }
        WireTx::OpenStreamV2 {
            payer_pk,
            payee_pk,
            asset_id,
            salt,
            tip_hash,
            step_value,
            max_steps,
            tokens_per_step,
            expiry_epoch,
            grace_window,
            fee_native,
            payer_sig,
        } => {
            let ppk: PubKey32 = hex_decode_fixed(&payer_pk, "payer_pk")?;
            let qpk: PubKey32 = hex_decode_fixed(&payee_pk, "payee_pk")?;
            let aid: Hash32 = hex_decode_fixed(&asset_id, "asset_id")?;
            let slt: Hash32 = hex_decode_fixed(&salt, "salt")?;
            let tip: Hash32 = hex_decode_fixed(&tip_hash, "tip_hash")?;
            let sig: Sig64 = hex_decode_fixed(&payer_sig, "payer_sig")?;
            let uid = inner.ledger.open_stream_v2(
                ppk,
                qpk,
                aid,
                slt,
                tip,
                step_value,
                max_steps,
                tokens_per_step,
                expiry_epoch,
                grace_window,
                fee_native,
                &sig,
            )?;
            let txh = domain_hash(DOM_TX_HASH, &[b"OPEN_STREAM_V2", &uid]).map_err(OnionError::from)?;
            (uid, txh)
        }
        WireTx::RolloverCoop {
            old_utxo_id,
            payout,
            carry_over,
            salt,
            tip_hash,
            step_value,
            max_steps,
            tokens_per_step,
            expiry_epoch,
            grace_window,
            fee_native,
            payer_sig,
            payee_sig,
        } => {
            let old_uid: Hash32 = hex_decode_fixed(&old_utxo_id, "old_utxo_id")?;
            let slt: Hash32 = hex_decode_fixed(&salt, "salt")?;
            let tip: Hash32 = hex_decode_fixed(&tip_hash, "tip_hash")?;
            let sp: Sig64 = hex_decode_fixed(&payer_sig, "payer_sig")?;
            let sq: Sig64 = hex_decode_fixed(&payee_sig, "payee_sig")?;
            let new_uid = inner.ledger.rollover_coop(
                &old_uid,
                payout,
                carry_over,
                RolloverNewStream {
                    salt: slt,
                    tip_hash: tip,
                    step_value,
                    max_steps,
                    tokens_per_step,
                    expiry_epoch,
                    grace_window,
                },
                fee_native,
                &sp,
                &sq,
            )?;
            let txh =
                domain_hash(DOM_TX_HASH, &[b"ROLLOVER_COOP_V2", &old_uid, &new_uid]).map_err(OnionError::from)?;
            (old_uid, txh)
        }
        WireTx::DistributeQcFee {
            utxo_id,
            tx_hash,
            epoch,
            certified_weight,
            quorum_weight,
            signatures,
            fee_native,
        } => {
            let uid: Hash32 = hex_decode_fixed(&utxo_id, "qc.utxo_id")?;
            let txh: Hash32 = hex_decode_fixed(&tx_hash, "qc.tx_hash")?;
            let mut sig_map = BTreeMap::new();
            for (k, v) in signatures {
                sig_map.insert(hex_decode_fixed(&k, "qc.pk")?, hex_decode_fixed(&v, "qc.sig")?);
            }
            let qc = QuorumCertificate {
                utxo_id: uid,
                tx_hash: txh,
                epoch,
                certified_weight,
                quorum_weight,
                signatures: sig_map,
            };
            inner.ledger.bft.distribute_qc_fee(&qc, fee_native)?;
            let fb = fee_native.to_be_bytes();
            let fee_uid =
                domain_hash(DOM_TX_HASH, &[b"QC_FEE_SPLIT", &uid, &txh, &fb]).map_err(OnionError::from)?;
            (fee_uid, fee_uid)
        }
    };

    let sha = save_ledger_atomic(&inner.state_path, &inner.ledger)?;
    inner.last_sha256 = sha.clone();
    let msg = vote_message(&utxo_id, &tx_hash)?;
    let sig = sign(&inner.sk, &msg);
    inner.voted_utxos.insert(utxo_id, (tx_hash, sig));

    Ok(WireResponse::VoteOk {
        validator_pk: hex_encode(&inner.pk),
        utxo_id: hex_encode(&utxo_id),
        tx_hash: hex_encode(&tx_hash),
        sig: hex_encode(&sig),
        epoch: inner.ledger.bft.current_epoch,
        state_sha256: sha,
    })
}

#[allow(clippy::too_many_arguments)]
fn replay_or_reject(
    inner: &DaemonInner,
    anchor: Hash32,
    prev_tx: Hash32,
    prev_sig: Sig64,
    spk: PubKey32,
    rpk: PubKey32,
    amount: u64,
    nonce: u64,
) -> Result<WireResponse, NetError> {
    let ab = amount.to_be_bytes();
    let nb = nonce.to_be_bytes();
    let msg = Ledger::sign_msg(b"SIMPLE_TRANSFER", &[&spk, &rpk, &ab, &nb])?;
    let candidate = domain_hash(DOM_TX_HASH, &[&msg]).map_err(OnionError::from)?;
    if candidate != prev_tx {
        return Err(NetError::RemoteRejected(
            "tentativa de gasto duplo no mesmo utxo_anchor recusada pelo validador honesto".to_string(),
        ));
    }
    Ok(WireResponse::VoteOk {
        validator_pk: hex_encode(&inner.pk),
        utxo_id: hex_encode(&anchor),
        tx_hash: hex_encode(&prev_tx),
        sig: hex_encode(&prev_sig),
        epoch: inner.ledger.bft.current_epoch,
        state_sha256: inner.last_sha256.clone(),
    })
}

/// Send a single TCP request to a validator daemon and decode its response.
pub async fn send_request(addr: SocketAddr, req: &WireRequest) -> Result<WireResponse, NetError> {
    let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| NetError::Timeout)??;
    let bytes = serde_json::to_vec(req)?;
    write_frame(&mut stream, &bytes).await?;
    let resp_bytes = read_frame(&mut stream).await?;
    let resp: WireResponse = serde_json::from_slice(&resp_bytes)?;
    Ok(resp)
}

/// Broadcast `tx` concurrently (1 RTT) to all validator TCP addresses, verify
/// each returned BIP-340 Schnorr vote against `reference_ledger.bft`, and build
/// a real [`QuorumCertificate`].
pub async fn broadcast_fast_path_tx(
    peers: &[SocketAddr],
    reference_ledger: &Ledger,
    tx: WireTx,
) -> Result<(QuorumCertificate, Vec<String>), NetError> {
    let req = WireRequest::SubmitTx { tx };
    let mut tasks = Vec::with_capacity(peers.len());
    for addr in peers.iter().copied() {
        let r = req.clone();
        tasks.push(tokio::spawn(async move { (addr, send_request(addr, &r).await) }));
    }

    let mut votes_by_key: BTreeMap<(Hash32, Hash32), BTreeMap<PubKey32, Sig64>> = BTreeMap::new();
    let mut state_hashes = Vec::new();
    let mut errors = Vec::new();

    for task in tasks {
        let Ok((addr, outcome)) = task.await else {
            errors.push("join error".to_string());
            continue;
        };
        match outcome {
            Ok(WireResponse::VoteOk {
                validator_pk,
                utxo_id,
                tx_hash,
                sig,
                state_sha256,
                ..
            }) => {
                let vpk: PubKey32 = hex_decode_fixed(&validator_pk, "vote.validator_pk")?;
                let uid: Hash32 = hex_decode_fixed(&utxo_id, "vote.utxo_id")?;
                let txh: Hash32 = hex_decode_fixed(&tx_hash, "vote.tx_hash")?;
                let s: Sig64 = hex_decode_fixed(&sig, "vote.sig")?;
                let msg = vote_message(&uid, &txh)?;
                if verify(&vpk, &msg, &s) {
                    votes_by_key.entry((uid, txh)).or_default().insert(vpk, s);
                    state_hashes.push(state_sha256);
                } else {
                    errors.push(format!("{addr}: assinatura Schnorr inválida"));
                }
            }
            Ok(WireResponse::Error { reason }) => errors.push(format!("{addr}: {reason}")),
            Ok(WireResponse::StatusOk { .. }) => errors.push(format!("{addr}: resposta inesperada")),
            Err(e) => errors.push(format!("{addr}: {e}")),
        }
    }

    let quorum = reference_ledger.bft.quorum_weight()?;
    let mut best_certified = 0u64;

    for ((uid, txh), sigs) in votes_by_key {
        let mut weight = 0u64;
        let mut valid_sigs = BTreeMap::new();
        for (pk, sig) in sigs {
            if let Some(v) = reference_ledger.bft.validators.get(&pk) {
                let w = v.effective_weight(reference_ledger.bft.required_bond);
                if w > 0 {
                    weight = weight.saturating_add(w);
                    valid_sigs.insert(pk, sig);
                }
            }
        }
        best_certified = best_certified.max(weight);
        if weight >= quorum {
            let qc = QuorumCertificate {
                utxo_id: uid,
                tx_hash: txh,
                epoch: reference_ledger.bft.current_epoch,
                certified_weight: weight,
                quorum_weight: quorum,
                signatures: valid_sigs,
            };
            reference_ledger.bft.verify_quorum_certificate(&qc)?;
            state_hashes.sort();
            return Ok((qc, state_hashes));
        }
    }

    Err(NetError::QuorumFailed {
        certified: best_certified,
        quorum,
        errors,
    })
}

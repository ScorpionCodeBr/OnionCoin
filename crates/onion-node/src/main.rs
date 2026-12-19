//! Executable CLI (`onioncoin`) supporting:
//! - `simulate`: deterministic offline devnet receipt (`onioncoin-session-v1`),
//! - `cluster-demo`: real 4-node TCP (`tokio::net`) cluster with persistent
//!   on-disk `onioncoin-state-v1` files per validator, 1-RTT Quorum Certificates
//!   over actual TCP sockets, and restart/reload verification (`onioncoin-cluster-v1`),
//! - `init-genesis`: write an initial verified `onioncoin-state-v1` file + key metadata,
//! - `serve`: run a standalone persistent TCP validator daemon,
//! - `status`: query a live TCP validator daemon over the network,
//! - `verify-receipt`: offline canonical SHA-256 verification of any receipt or state file.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use onion_core::{
    build_onion_chain, vdf_maturation_proof, vote_message, ChronoBondBFT, Ledger, OnionError,
    QuorumCertificate, RolloverNewStream, Validator, SATD_ASSET_ID,
};
use onion_crypto::{derive_keypair, domain_hash, sign, PubKey32, SigningKey, DOM_TX_HASH};
use onion_node::net::{
    broadcast_fast_path_tx, send_request, spawn_validator_daemon, WireRequest, WireResponse, WireTx,
};
use onion_node::store::{
    attach_canonical_sha256, hex_decode_fixed, hex_encode, load_ledger_verified,
    save_ledger_atomic, verify_canonical_sha256,
};
use onion_node::{FastPathVote, VoteOutcome, VoteRouter};
use serde_json::{json, Value};

const SESSION_SCHEMA: &str = "onioncoin-session-v1";
const CLUSTER_SCHEMA: &str = "onioncoin-cluster-v1";

fn kp(tag: u8) -> Result<(SigningKey, PubKey32), String> {
    let mut seed = [0u8; 32];
    seed[0] = tag;
    seed[15] = 0xC0;
    seed[31] = 0x5A;
    derive_keypair(&seed).map_err(|e| e.to_string())
}

fn build_default_devnet_ledger() -> Result<
    (
        Ledger,
        Vec<(SigningKey, PubKey32)>,
        (SigningKey, PubKey32),
        (SigningKey, PubKey32),
        (SigningKey, PubKey32),
    ),
    String,
> {
    let v_genesis: Vec<_> = (1u8..=3).map(kp).collect::<Result<Vec<_>, _>>()?;
    let v4 = kp(4)?;
    let mut val_map = BTreeMap::new();
    for (_, pk) in &v_genesis {
        val_map.insert(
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
    let mut bft = ChronoBondBFT::new(val_map);
    let v4_bond_utxo = [0x44u8; 32];
    let v4_vdf = vdf_maturation_proof(&v4.1, &v4_bond_utxo, 0, bft.min_vdf_iterations)
        .map_err(|e| e.to_string())?;
    bft.register_validator(v4.1, v4_bond_utxo, 10_000, 0, bft.min_vdf_iterations, v4_vdf)
        .map_err(|e| e.to_string())?;

    let mut all_validators = v_genesis;
    all_validators.push(v4);

    let payer = kp(10)?;
    let payee = kp(11)?;
    let whistleblower = kp(12)?;

    let mut balances = BTreeMap::new();
    balances.insert(payer.1, 100_000);
    balances.insert(payee.1, 0);
    balances.insert(whistleblower.1, 0);

    let mut ledger = Ledger::new(bft, balances).map_err(|e| e.to_string())?;
    let mut satd_holders = BTreeMap::new();
    satd_holders.insert(payer.1, 500_000);
    ledger
        .register_pegged_asset(SATD_ASSET_ID, satd_holders)
        .map_err(|e| e.to_string())?;
    Ok((ledger, all_validators, payer, payee, whistleblower))
}

async fn certify_in_fast_path(
    router: &VoteRouter,
    bft: &ChronoBondBFT,
    validators: &[(SigningKey, PubKey32)],
    utxo_id: [u8; 32],
    tx_hash: [u8; 32],
) -> Result<QuorumCertificate, OnionError> {
    let msg = vote_message(&utxo_id, &tx_hash)?;
    for (sk, pk) in validators {
        let vote = FastPathVote {
            validator_pk: *pk,
            utxo_id,
            tx_hash,
            sig: sign(sk, &msg),
        };
        if let VoteOutcome::Finalized(qc) = router.ingest_with_bft(bft, vote).await? {
            return Ok(*qc);
        }
    }
    Err(OnionError::QuorumNotReached)
}

async fn run_devnet_simulation(steps: u64, claimed: u64) -> Result<Value, String> {
    let (mut ledger, all_validators, payer, payee, whistleblower) = build_default_devnet_ledger()?;
    let router = VoteRouter::new();

    let transfer_msg = Ledger::sign_msg(
        b"SIMPLE_TRANSFER",
        &[&payer.1, &payee.1, &2_500u64.to_be_bytes(), &1u64.to_be_bytes()],
    )
    .map_err(|e| e.to_string())?;
    let transfer_tx = ledger
        .simple_transfer(payer.1, payee.1, 2_500, 1, &sign(&payer.0, &transfer_msg))
        .map_err(|e| e.to_string())?;
    let transfer_qc = certify_in_fast_path(
        &router,
        &ledger.bft,
        &all_validators[..3],
        [0x01; 32],
        transfer_tx,
    )
    .await
    .map_err(|e| e.to_string())?;

    let step_value = 10u64;
    let salt1 = [0xA1u8; 32];
    let chain1 = build_onion_chain([0x11u8; 32], &salt1, &payer.1, &payee.1, steps)
        .map_err(|e| e.to_string())?;
    let tip1 = chain1[chain1.len() - 1];
    let open1_msg = Ledger::sign_msg(
        b"OPEN_STREAM",
        &[
            &payer.1,
            &payee.1,
            &salt1,
            &tip1,
            &step_value.to_be_bytes(),
            &steps.to_be_bytes(),
            &5u64.to_be_bytes(),
            &2u64.to_be_bytes(),
        ],
    )
    .map_err(|e| e.to_string())?;
    let stream1_id = ledger
        .open_stream(
            payer.1,
            payee.1,
            salt1,
            tip1,
            step_value,
            steps,
            5,
            2,
            &sign(&payer.0, &open1_msg),
        )
        .map_err(|e| e.to_string())?;

    let idx = usize::try_from(steps.saturating_sub(claimed)).map_err(|e| e.to_string())?;
    let payout1 = claimed * step_value;
    let change1 = (steps - claimed) * step_value;
    let settle1_msg = Ledger::sign_msg(
        b"SETTLE_PAYEE",
        &[
            &stream1_id,
            &claimed.to_be_bytes(),
            &payout1.to_be_bytes(),
            &change1.to_be_bytes(),
            &payee.1,
            &payer.1,
        ],
    )
    .map_err(|e| e.to_string())?;
    let hashes_before_payee = ledger.onion_hashes_executed;
    ledger
        .settle_payee(
            &stream1_id,
            claimed,
            &chain1[idx],
            &sign(&payee.0, &settle1_msg),
            None,
        )
        .map_err(|e| e.to_string())?;
    let payee_hashes = ledger.onion_hashes_executed - hashes_before_payee;
    let settle1_tx = domain_hash(DOM_TX_HASH, &[&settle1_msg]).map_err(|e| e.to_string())?;
    let stream1_qc = certify_in_fast_path(
        &router,
        &ledger.bft,
        &all_validators[..3],
        stream1_id,
        settle1_tx,
    )
    .await
    .map_err(|e| e.to_string())?;

    let salt2 = [0xB2u8; 32];
    let chain2 = build_onion_chain([0x22u8; 32], &salt2, &payer.1, &payee.1, steps)
        .map_err(|e| e.to_string())?;
    let tip2 = chain2[chain2.len() - 1];
    let open2_msg = Ledger::sign_msg(
        b"OPEN_STREAM",
        &[
            &payer.1,
            &payee.1,
            &salt2,
            &tip2,
            &step_value.to_be_bytes(),
            &steps.to_be_bytes(),
            &6u64.to_be_bytes(),
            &2u64.to_be_bytes(),
        ],
    )
    .map_err(|e| e.to_string())?;
    let stream2_id = ledger
        .open_stream(
            payer.1,
            payee.1,
            salt2,
            tip2,
            step_value,
            steps,
            6,
            2,
            &sign(&payer.0, &open2_msg),
        )
        .map_err(|e| e.to_string())?;

    let total2 = steps * step_value;
    let coop_payout = total2 / 2;
    let coop_change = total2 - coop_payout;
    let coop_msg = Ledger::sign_msg(
        b"SETTLE_COOP",
        &[
            &stream2_id,
            &coop_payout.to_be_bytes(),
            &coop_change.to_be_bytes(),
            &payee.1,
            &payer.1,
        ],
    )
    .map_err(|e| e.to_string())?;
    let hashes_before_coop = ledger.onion_hashes_executed;
    ledger
        .settle_coop(
            &stream2_id,
            coop_payout,
            coop_change,
            &sign(&payer.0, &coop_msg),
            &sign(&payee.0, &coop_msg),
        )
        .map_err(|e| e.to_string())?;
    let coop_hashes = ledger.onion_hashes_executed - hashes_before_coop;

    let rogue = &all_validators[3];
    let contested_utxo = [0xEEu8; 32];
    let fork_a = [0xA0u8; 32];
    let fork_b = [0xB0u8; 32];
    let _ = router
        .ingest_with_bft(
            &ledger.bft,
            FastPathVote {
                validator_pk: rogue.1,
                utxo_id: contested_utxo,
                tx_hash: fork_a,
                sig: sign(&rogue.0, &vote_message(&contested_utxo, &fork_a).map_err(|e| e.to_string())?),
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    let eq_outcome = router
        .ingest_with_bft(
            &ledger.bft,
            FastPathVote {
                validator_pk: rogue.1,
                utxo_id: contested_utxo,
                tx_hash: fork_b,
                sig: sign(&rogue.0, &vote_message(&contested_utxo, &fork_b).map_err(|e| e.to_string())?),
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    let VoteOutcome::Equivocation(proof) = eq_outcome else {
        return Err("esperava detecção automática de EquivocationProof".to_string());
    };
    let (slashed_burned, whistleblower_reward) = ledger
        .bft
        .slash_equivocation(&proof, whistleblower.1)
        .map_err(|e| e.to_string())?;

    let honest_pks: Vec<PubKey32> = all_validators[..3].iter().map(|(_, pk)| *pk).collect();
    let advanced = ledger
        .bft
        .advance_round(&honest_pks)
        .map_err(|e| e.to_string())?;
    if !advanced {
        return Err("quórum honesto deveria avançar a época lógica".to_string());
    }

    let supply_check = ledger.total_supply_check().map_err(|e| e.to_string())?;
    if supply_check != ledger.genesis_supply {
        return Err("violação de conservação de oferta!".to_string());
    }

    // 7. Economic Layer v0.2: SATD-pegged AI stream (512 LLM tokens/step) + QC Fee Split + O(1) ROLLOVER_COOP.
    let salt3 = [0xC3u8; 32];
    let chain3 = build_onion_chain([0x33u8; 32], &salt3, &payer.1, &payee.1, steps)
        .map_err(|e| e.to_string())?;
    let tip3 = chain3[chain3.len() - 1];
    let fee_open = 31u64; // 31 / 3 honest signers = 10 each, remainder 1 burned!
    let open3_msg = Ledger::sign_msg(
        b"OPEN_STREAM_V2",
        &[
            &payer.1,
            &payee.1,
            &SATD_ASSET_ID,
            &salt3,
            &tip3,
            &50u64.to_be_bytes(),
            &steps.to_be_bytes(),
            &512u64.to_be_bytes(),
            &5u64.to_be_bytes(),
            &2u64.to_be_bytes(),
            &fee_open.to_be_bytes(),
        ],
    )
    .map_err(|e| e.to_string())?;
    let stream3_id = ledger
        .open_stream_v2(
            payer.1,
            payee.1,
            SATD_ASSET_ID,
            salt3,
            tip3,
            50,
            steps,
            512,
            5,
            2,
            fee_open,
            &sign(&payer.0, &open3_msg),
        )
        .map_err(|e| e.to_string())?;
    let open3_tx = domain_hash(DOM_TX_HASH, &[b"OPEN_STREAM_V2", &stream3_id]).map_err(|e| e.to_string())?;
    let open3_qc = certify_in_fast_path(
        &router,
        &ledger.bft,
        &all_validators[..3],
        stream3_id,
        open3_tx,
    )
    .await
    .map_err(|e| e.to_string())?;
    let (fee_share_per_validator, fee_remainder_burned) = ledger
        .bft
        .distribute_qc_fee(&open3_qc, fee_open)
        .map_err(|e| e.to_string())?;

    let satd_locked = steps * 50;
    let satd_payout = satd_locked / 2;
    let satd_carry = satd_locked - satd_payout;
    let salt4 = [0xD4u8; 32];
    let chain4 = build_onion_chain([0x44u8; 32], &salt4, &payer.1, &payee.1, steps)
        .map_err(|e| e.to_string())?;
    let tip4 = chain4[chain4.len() - 1];
    let next_spec = RolloverNewStream {
        salt: salt4,
        tip_hash: tip4,
        step_value: 50,
        max_steps: steps,
        tokens_per_step: 512,
        expiry_epoch: 7,
        grace_window: 2,
    };
    let roll_msg = Ledger::sign_msg(
        b"ROLLOVER_COOP_V2",
        &[
            &stream3_id,
            &SATD_ASSET_ID,
            &satd_payout.to_be_bytes(),
            &satd_carry.to_be_bytes(),
            &next_spec.salt,
            &next_spec.tip_hash,
            &next_spec.step_value.to_be_bytes(),
            &next_spec.max_steps.to_be_bytes(),
            &next_spec.tokens_per_step.to_be_bytes(),
            &next_spec.expiry_epoch.to_be_bytes(),
            &next_spec.grace_window.to_be_bytes(),
            &15u64.to_be_bytes(),
            &payee.1,
            &payer.1,
        ],
    )
    .map_err(|e| e.to_string())?;
    let hashes_before_roll = ledger.onion_hashes_executed;
    let stream4_id = ledger
        .rollover_coop(
            &stream3_id,
            satd_payout,
            satd_carry,
            next_spec,
            15,
            &sign(&payer.0, &roll_msg),
            &sign(&payee.0, &roll_msg),
        )
        .map_err(|e| e.to_string())?;
    let rollover_hashes = ledger.onion_hashes_executed - hashes_before_roll;
    let roll_tx =
        domain_hash(DOM_TX_HASH, &[b"ROLLOVER_COOP_V2", &stream3_id, &stream4_id]).map_err(|e| e.to_string())?;
    let roll_qc = certify_in_fast_path(
        &router,
        &ledger.bft,
        &all_validators[..3],
        stream4_id,
        roll_tx,
    )
    .await
    .map_err(|e| e.to_string())?;
    let (roll_share, roll_rem) = ledger
        .bft
        .distribute_qc_fee(&roll_qc, 15)
        .map_err(|e| e.to_string())?;

    let final_supply = ledger.total_supply_check().map_err(|e| e.to_string())?;
    if final_supply != ledger.genesis_supply {
        return Err("violação de conservação de ONION após camada econômica!".to_string());
    }
    ledger
        .verify_all_asset_supplies()
        .map_err(|e| e.to_string())?;
    let token_capacity = ledger.streams[&stream4_id]
        .max_token_capacity()
        .map_err(|e| e.to_string())?;

    let Value::Object(root) = json!({
        "schema": SESSION_SCHEMA,
        "chain_id": "onioncoin-devnet-v1",
        "logical_epoch": ledger.bft.current_epoch,
        "supply": {
            "genesis_supply": ledger.genesis_supply,
            "accounted_supply": final_supply,
            "burned_supply": ledger.bft.burned_supply,
            "conservation_ok": final_supply == ledger.genesis_supply,
        },
        "balances": {
            "payer_alpha": ledger.balances.get(&payer.1).copied().unwrap_or(0),
            "payee_beta": ledger.balances.get(&payee.1).copied().unwrap_or(0),
            "payer_alpha_satd": ledger.asset_balance(&SATD_ASSET_ID, &payer.1),
            "payee_beta_satd": ledger.asset_balance(&SATD_ASSET_ID, &payee.1),
            "whistleblower_gamma_reward": whistleblower_reward,
        },
        "economic_layer_v0_2": {
            "pegged_asset_id": hex_encode(&SATD_ASSET_ID),
            "tokens_per_step": 512,
            "llm_token_capacity_per_stream": token_capacity,
            "qc_fee_per_honest_validator": fee_share_per_validator + roll_share,
            "qc_fee_remainder_burned": fee_remainder_burned + roll_rem,
            "rollover_coop_new_stream_id": hex_encode(&stream4_id),
            "rollover_coop_onion_hashes_on_chain": rollover_hashes,
        },
        "fast_path_finality": {
            "simple_transfer_tx": hex_encode(&transfer_tx),
            "simple_transfer_qc_weight": transfer_qc.certified_weight,
            "stream_settle_payee_qc_weight": stream1_qc.certified_weight,
            "quorum_weight_at_transfer": transfer_qc.quorum_weight,
        },
        "onion_streams": {
            "max_steps_per_stream": steps,
            "stream_1_id": hex_encode(&stream1_id),
            "stream_1_claimed_steps": claimed,
            "stream_1_onion_hashes_on_chain": payee_hashes,
            "stream_2_id": hex_encode(&stream2_id),
            "stream_2_coop_onion_hashes_on_chain": coop_hashes,
        },
        "accountable_safety": {
            "slashed_validator_pk": hex_encode(&rogue.1),
            "slashed_burned": slashed_burned,
            "whistleblower_reward": whistleblower_reward,
            "remaining_active_validators": ledger.bft.validators.values().filter(|v| v.active).count(),
        }
    }) else {
        return Err("erro interno construindo objeto JSON".to_string());
    };

    attach_canonical_sha256(root).map_err(|e| e.to_string())
}

/// Real 4-node TCP (`tokio::net`) + persistent-disk (`onioncoin-state-v1`) end-to-end cluster run.
async fn run_live_tcp_cluster(data_dir: &Path, steps: u64, claimed: u64) -> Result<Value, String> {
    fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let (genesis_ledger, validators, payer, payee, whistleblower) = build_default_devnet_ledger()?;

    // 1. Spawn 4 real TCP validator daemons on 127.0.0.1:0, each with its own disk snapshot.
    let mut handles = Vec::with_capacity(validators.len());
    let mut state_paths = Vec::with_capacity(validators.len());
    for (idx, (sk, pk)) in validators.iter().enumerate() {
        let state_file = data_dir.join(format!("validator_{idx}.state.json"));
        if state_file.exists() {
            let _ = fs::remove_file(&state_file);
        }
        let h = spawn_validator_daemon(
            "127.0.0.1:0",
            sk.clone(),
            *pk,
            state_file.clone(),
            Some(genesis_ledger.clone()),
        )
        .await
        .map_err(|e| e.to_string())?;
        handles.push(h);
        state_paths.push(state_file);
    }
    let addrs: Vec<SocketAddr> = handles.iter().map(|h| h.local_addr).collect();
    let mut ref_ledger = genesis_ledger.clone();

    // 2. Broadcast SIMPLE_TRANSFER over TCP to all 4 validators concurrently (1 RTT).
    let transfer_msg = Ledger::sign_msg(
        b"SIMPLE_TRANSFER",
        &[&payer.1, &payee.1, &2_500u64.to_be_bytes(), &1u64.to_be_bytes()],
    )
    .map_err(|e| e.to_string())?;
    let transfer_sig = sign(&payer.0, &transfer_msg);
    let (qc_transfer, _) = broadcast_fast_path_tx(
        &addrs,
        &ref_ledger,
        WireTx::SimpleTransfer {
            utxo_anchor: hex_encode(&[0x01; 32]),
            sender_pk: hex_encode(&payer.1),
            receiver_pk: hex_encode(&payee.1),
            amount: 2_500,
            nonce: 1,
            sig: hex_encode(&transfer_sig),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    ref_ledger
        .simple_transfer(payer.1, payee.1, 2_500, 1, &transfer_sig)
        .map_err(|e| e.to_string())?;

    // 3. Open stream #1 & settle unilaterally via SETTLE_PAYEE over TCP.
    let step_value = 10u64;
    let salt1 = [0xA1u8; 32];
    let chain1 = build_onion_chain([0x11u8; 32], &salt1, &payer.1, &payee.1, steps)
        .map_err(|e| e.to_string())?;
    let tip1 = chain1[chain1.len() - 1];
    let open1_msg = Ledger::sign_msg(
        b"OPEN_STREAM",
        &[
            &payer.1,
            &payee.1,
            &salt1,
            &tip1,
            &step_value.to_be_bytes(),
            &steps.to_be_bytes(),
            &5u64.to_be_bytes(),
            &2u64.to_be_bytes(),
        ],
    )
    .map_err(|e| e.to_string())?;
    let open1_sig = sign(&payer.0, &open1_msg);
    let (qc_open1, _) = broadcast_fast_path_tx(
        &addrs,
        &ref_ledger,
        WireTx::OpenStream {
            payer_pk: hex_encode(&payer.1),
            payee_pk: hex_encode(&payee.1),
            salt: hex_encode(&salt1),
            tip_hash: hex_encode(&tip1),
            step_value,
            max_steps: steps,
            expiry_epoch: 5,
            grace_window: 2,
            payer_sig: hex_encode(&open1_sig),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let stream1_id = ref_ledger
        .open_stream(payer.1, payee.1, salt1, tip1, step_value, steps, 5, 2, &open1_sig)
        .map_err(|e| e.to_string())?;
    if stream1_id != qc_open1.utxo_id {
        return Err("utxo_id divergente entre cliente e validadores TCP".to_string());
    }

    let idx = usize::try_from(steps.saturating_sub(claimed)).map_err(|e| e.to_string())?;
    let payout1 = claimed * step_value;
    let change1 = (steps - claimed) * step_value;
    let settle1_msg = Ledger::sign_msg(
        b"SETTLE_PAYEE",
        &[
            &stream1_id,
            &claimed.to_be_bytes(),
            &payout1.to_be_bytes(),
            &change1.to_be_bytes(),
            &payee.1,
            &payer.1,
        ],
    )
    .map_err(|e| e.to_string())?;
    let settle1_sig = sign(&payee.0, &settle1_msg);
    let (qc_settle1, _) = broadcast_fast_path_tx(
        &addrs,
        &ref_ledger,
        WireTx::SettlePayee {
            utxo_id: hex_encode(&stream1_id),
            claimed_steps: claimed,
            preimage: hex_encode(&chain1[idx]),
            payee_sig: hex_encode(&settle1_sig),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    ref_ledger
        .settle_payee(&stream1_id, claimed, &chain1[idx], &settle1_sig, None)
        .map_err(|e| e.to_string())?;

    // 4. Open stream #2 & settle cooperatively (SETTLE_COOP: 0 onion hashes) over TCP,
    //    even while validator #4 is offline (testing BFT fault tolerance: 3/4 online >= 2/3+1).
    let online_addrs = &addrs[..3];
    let salt2 = [0xB2u8; 32];
    let chain2 = build_onion_chain([0x22u8; 32], &salt2, &payer.1, &payee.1, steps)
        .map_err(|e| e.to_string())?;
    let tip2 = chain2[chain2.len() - 1];
    let open2_msg = Ledger::sign_msg(
        b"OPEN_STREAM",
        &[
            &payer.1,
            &payee.1,
            &salt2,
            &tip2,
            &step_value.to_be_bytes(),
            &steps.to_be_bytes(),
            &6u64.to_be_bytes(),
            &2u64.to_be_bytes(),
        ],
    )
    .map_err(|e| e.to_string())?;
    let open2_sig = sign(&payer.0, &open2_msg);
    let _ = broadcast_fast_path_tx(
        online_addrs,
        &ref_ledger,
        WireTx::OpenStream {
            payer_pk: hex_encode(&payer.1),
            payee_pk: hex_encode(&payee.1),
            salt: hex_encode(&salt2),
            tip_hash: hex_encode(&tip2),
            step_value,
            max_steps: steps,
            expiry_epoch: 6,
            grace_window: 2,
            payer_sig: hex_encode(&open2_sig),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let stream2_id = ref_ledger
        .open_stream(payer.1, payee.1, salt2, tip2, step_value, steps, 6, 2, &open2_sig)
        .map_err(|e| e.to_string())?;

    let total2 = steps * step_value;
    let coop_payout = total2 / 2;
    let coop_change = total2 - coop_payout;
    let coop_msg = Ledger::sign_msg(
        b"SETTLE_COOP",
        &[
            &stream2_id,
            &coop_payout.to_be_bytes(),
            &coop_change.to_be_bytes(),
            &payee.1,
            &payer.1,
        ],
    )
    .map_err(|e| e.to_string())?;
    let sp = sign(&payer.0, &coop_msg);
    let sq = sign(&payee.0, &coop_msg);
    let (qc_coop, _) = broadcast_fast_path_tx(
        online_addrs,
        &ref_ledger,
        WireTx::SettleCoop {
            utxo_id: hex_encode(&stream2_id),
            payout: coop_payout,
            change: coop_change,
            payer_sig: hex_encode(&sp),
            payee_sig: hex_encode(&sq),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    ref_ledger
        .settle_coop(&stream2_id, coop_payout, coop_change, &sp, &sq)
        .map_err(|e| e.to_string())?;

    // 5. Broadcast an EquivocationProof over TCP to the 3 honest nodes and advance the epoch.
    let rogue = &validators[3];
    let contested = [0xEEu8; 32];
    let fa = [0xA0u8; 32];
    let fb = [0xB0u8; 32];
    let sa = sign(&rogue.0, &vote_message(&contested, &fa).map_err(|e| e.to_string())?);
    let sb = sign(&rogue.0, &vote_message(&contested, &fb).map_err(|e| e.to_string())?);
    let _ = broadcast_fast_path_tx(
        online_addrs,
        &ref_ledger,
        WireTx::SlashEquivocation {
            validator_pk: hex_encode(&rogue.1),
            utxo_id: hex_encode(&contested),
            tx1_hash: hex_encode(&fa),
            sig1: hex_encode(&sa),
            tx2_hash: hex_encode(&fb),
            sig2: hex_encode(&sb),
            whistleblower_pk: hex_encode(&whistleblower.1),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let honest_hex: Vec<String> = validators[..3].iter().map(|(_, pk)| hex_encode(pk)).collect();
    let (_, honest_state_hashes) = broadcast_fast_path_tx(
        online_addrs,
        &ref_ledger,
        WireTx::AdvanceRound {
            online_pks: honest_hex,
        },
    )
    .await
    .map_err(|e| e.to_string())?;

    // 6. Shut down all TCP daemons, restart validator #0 FROM DISK ONLY (`initial_ledger = None`),
    //    and query its live status over TCP to prove real crash/restart persistence.
    for h in handles {
        h.shutdown().await;
    }
    let restarted = spawn_validator_daemon(
        "127.0.0.1:0",
        validators[0].0.clone(),
        validators[0].1,
        state_paths[0].clone(),
        None,
    )
    .await
    .map_err(|e| e.to_string())?;
    let status_resp = send_request(restarted.local_addr, &WireRequest::Status)
        .await
        .map_err(|e| e.to_string())?;
    restarted.shutdown().await;

    let WireResponse::StatusOk {
        epoch,
        genesis_supply,
        burned_supply,
        active_validators,
        onion_hashes_executed,
        state_sha256,
        ..
    } = status_resp
    else {
        return Err("resposta Status inesperada após restart do disco".to_string());
    };

    // Verify all 3 honest validators converged to the exact same on-disk state_sha256.
    let mut disk_hashes = Vec::new();
    for p in &state_paths[..3] {
        let (loaded, sha) = load_ledger_verified(p).map_err(|e| e.to_string())?;
        if loaded.total_supply_check().map_err(|e| e.to_string())? != genesis_supply {
            return Err("violação de conservação de oferta ao recarregar disco".to_string());
        }
        disk_hashes.push(sha);
    }
    let converged = disk_hashes.windows(2).all(|w| w[0] == w[1])
        && honest_state_hashes.iter().all(|h| h == &state_sha256);
    if !converged {
        return Err("divergência de estado entre validadores honestos!".to_string());
    }

    let Value::Object(root) = json!({
        "schema": CLUSTER_SCHEMA,
        "transport": "tcp-length-prefixed-json",
        "persistence_schema": "onioncoin-state-v1",
        "validators_spawned": 4,
        "honest_quorum_nodes": 3,
        "converged_state_sha256": state_sha256,
        "all_honest_nodes_identical_on_disk": converged,
        "restarted_from_disk_ok": true,
        "post_restart_status": {
            "epoch": epoch,
            "genesis_supply": genesis_supply,
            "burned_supply": burned_supply,
            "active_validators": active_validators,
            "onion_hashes_executed": onion_hashes_executed,
        },
        "quorum_certificates": {
            "simple_transfer_certified_weight": qc_transfer.certified_weight,
            "stream_1_settle_payee_certified_weight": qc_settle1.certified_weight,
            "stream_2_settle_coop_certified_weight": qc_coop.certified_weight,
        }
    }) else {
        return Err("erro interno construindo recibo de cluster".to_string());
    };

    attach_canonical_sha256(root).map_err(|e| e.to_string())
}

fn print_usage() {
    eprintln!(
        "Uso:
  onioncoin simulate [--steps N] [--claimed M] [--out ARQUIVO.json]
  onioncoin cluster-demo --data-dir PASTA [--steps N] [--claimed M] [--out RECIBO.json]
  onioncoin init-genesis --state ARQUIVO.state.json
  onioncoin serve --bind HOST:PORT --state ARQUIVO.state.json --seed-hex SEED64
  onioncoin status --peer HOST:PORT
  onioncoin verify-receipt ARQUIVO.json"
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }
    match args[0].as_str() {
        "simulate" => {
            let mut steps = 64u64;
            let mut claimed = 37u64;
            let mut out_path: Option<PathBuf> = None;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--steps" if i + 1 < args.len() => {
                        let Ok(v) = args[i + 1].parse::<u64>() else {
                            eprintln!("Erro: --steps inválido");
                            return ExitCode::from(2);
                        };
                        steps = v;
                        i += 2;
                    }
                    "--claimed" if i + 1 < args.len() => {
                        let Ok(v) = args[i + 1].parse::<u64>() else {
                            eprintln!("Erro: --claimed inválido");
                            return ExitCode::from(2);
                        };
                        claimed = v;
                        i += 2;
                    }
                    "--out" if i + 1 < args.len() => {
                        out_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    other => {
                        eprintln!("Argumento desconhecido: {other}");
                        print_usage();
                        return ExitCode::from(2);
                    }
                }
            }
            if claimed > steps || steps == 0 {
                eprintln!("Erro: exige 1 <= steps <= 4096 e 0 <= claimed <= steps");
                return ExitCode::from(2);
            }
            emit_doc(run_devnet_simulation(steps, claimed).await, out_path, "Sessão devnet")
        }
        "cluster-demo" => {
            let mut steps = 64u64;
            let mut claimed = 37u64;
            let mut data_dir: Option<PathBuf> = None;
            let mut out_path: Option<PathBuf> = None;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--data-dir" if i + 1 < args.len() => {
                        data_dir = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--steps" if i + 1 < args.len() => {
                        let Ok(v) = args[i + 1].parse::<u64>() else {
                            eprintln!("Erro: --steps inválido");
                            return ExitCode::from(2);
                        };
                        steps = v;
                        i += 2;
                    }
                    "--claimed" if i + 1 < args.len() => {
                        let Ok(v) = args[i + 1].parse::<u64>() else {
                            eprintln!("Erro: --claimed inválido");
                            return ExitCode::from(2);
                        };
                        claimed = v;
                        i += 2;
                    }
                    "--out" if i + 1 < args.len() => {
                        out_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    other => {
                        eprintln!("Argumento desconhecido: {other}");
                        print_usage();
                        return ExitCode::from(2);
                    }
                }
            }
            let Some(dir) = data_dir else {
                eprintln!("Erro: informe --data-dir PASTA");
                return ExitCode::from(2);
            };
            if claimed > steps || steps == 0 {
                eprintln!("Erro: exige 1 <= steps <= 4096 e 0 <= claimed <= steps");
                return ExitCode::from(2);
            }
            emit_doc(
                run_live_tcp_cluster(&dir, steps, claimed).await,
                out_path,
                "Cluster TCP multi-nó",
            )
        }
        "init-genesis" => {
            let mut state_path: Option<PathBuf> = None;
            let mut i = 1usize;
            while i < args.len() {
                if args[i] == "--state" && i + 1 < args.len() {
                    state_path = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                } else {
                    print_usage();
                    return ExitCode::from(2);
                }
            }
            let Some(p) = state_path else {
                print_usage();
                return ExitCode::from(2);
            };
            let (ledger, validators, _, _, _) = match build_default_devnet_ledger() {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Erro: {e}");
                    return ExitCode::from(1);
                }
            };
            match save_ledger_atomic(&p, &ledger) {
                Ok(sha) => {
                    println!(
                        "[OK] Gênese gravada em {} ({} validadores) | sha256={sha}",
                        p.display(),
                        validators.len()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Erro salvando gênese: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "serve" => {
            let mut bind: Option<String> = None;
            let mut state: Option<PathBuf> = None;
            let mut seed_hex: Option<String> = None;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--bind" if i + 1 < args.len() => {
                        bind = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--state" if i + 1 < args.len() => {
                        state = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--seed-hex" if i + 1 < args.len() => {
                        seed_hex = Some(args[i + 1].clone());
                        i += 2;
                    }
                    _ => {
                        print_usage();
                        return ExitCode::from(2);
                    }
                }
            }
            let (Some(bind), Some(state), Some(seed_hex)) = (bind, state, seed_hex) else {
                print_usage();
                return ExitCode::from(2);
            };
            let seed: [u8; 32] = match hex_decode_fixed(&seed_hex, "seed-hex") {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Erro: {e}");
                    return ExitCode::from(2);
                }
            };
            let (sk, pk) = match derive_keypair(&seed) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("Erro: {e}");
                    return ExitCode::from(2);
                }
            };
            let init = if state.exists() {
                None
            } else {
                build_default_devnet_ledger().ok().map(|t| t.0)
            };
            let handle = match spawn_validator_daemon(&bind, sk, pk, state, init).await {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("Erro iniciando daemon: {e}");
                    return ExitCode::from(1);
                }
            };
            println!(
                "[ONIONCOIN DAEMON] escutando em {} | validator_pk={}",
                handle.local_addr,
                hex_encode(&handle.validator_pk)
            );
            // Keep running until interrupted (Ctrl+C).
            std::future::pending::<()>().await;
            ExitCode::SUCCESS
        }
        "status" => {
            if args.len() != 3 || args[1] != "--peer" {
                print_usage();
                return ExitCode::from(2);
            }
            let Ok(addr) = args[2].parse::<SocketAddr>() else {
                eprintln!("Erro: endereço HOST:PORT inválido");
                return ExitCode::from(2);
            };
            match send_request(addr, &WireRequest::Status).await {
                Ok(resp) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_string())
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Erro consultando peer {addr}: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "verify-receipt" if args.len() == 2 => {
            let path = PathBuf::from(&args[1]);
            let raw = match fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[FALHOU] erro lendo {}: {e}", path.display());
                    return ExitCode::from(1);
                }
            };
            match verify_canonical_sha256(&raw) {
                Ok((obj, digest)) => {
                    let schema = obj
                        .get("schema")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    println!("[OK] ({schema}) recibo/estado SHA-256 íntegro: {digest}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[FALHOU] {e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}

fn emit_doc(res: Result<Value, String>, out_path: Option<PathBuf>, label: &str) -> ExitCode {
    match res {
        Ok(doc) => {
            let pretty = match serde_json::to_string_pretty(&doc) {
                Ok(s) => format!("{s}\n"),
                Err(e) => {
                    eprintln!("Erro serializando saída: {e}");
                    return ExitCode::from(1);
                }
            };
            if let Some(p) = out_path {
                if let Err(e) = fs::write(&p, &pretty) {
                    eprintln!("Erro gravando {}: {e}", p.display());
                    return ExitCode::from(1);
                }
                let sha = doc.get("sha256").and_then(Value::as_str).unwrap_or("?");
                println!("[OK] {label} gravado em {} | sha256={sha}", p.display());
            } else {
                print!("{pretty}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Erro: {e}");
            ExitCode::from(1)
        }
    }
}

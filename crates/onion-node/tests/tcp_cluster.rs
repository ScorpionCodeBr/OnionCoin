//! End-to-end integration tests for real TCP validator daemons (`tokio::net`)
//! and atomic on-disk persistence (`onioncoin-state-v1`).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;

use onion_core::{build_onion_chain, ChronoBondBFT, Ledger, Validator};
use onion_crypto::{derive_keypair, sign, PubKey32, SigningKey};
use onion_node::net::{
    broadcast_fast_path_tx, send_request, spawn_validator_daemon, WireRequest, WireResponse, WireTx,
};
use onion_node::store::{hex_encode, load_ledger_verified, save_ledger_atomic};

fn kp(tag: u8) -> (SigningKey, PubKey32) {
    let mut seed = [0u8; 32];
    seed[0] = tag;
    seed[19] = 0xAB;
    seed[31] = 0x7E;
    derive_keypair(&seed).expect("seed")
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("onioncoin_test_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[test]
fn store_persists_and_rejects_tampering() {
    let dir = temp_dir("store");
    let v1 = kp(1);
    let payer = kp(10);
    let mut vals = BTreeMap::new();
    vals.insert(
        v1.1,
        Validator {
            pk: v1.1,
            bond: 10_000,
            active: true,
            unbonding: false,
            slashed: false,
        },
    );
    let mut balances = BTreeMap::new();
    balances.insert(payer.1, 50_000);
    let ledger = Ledger::new(ChronoBondBFT::new(vals), balances).expect("ledger");

    let path = dir.join("node.state.json");
    let sha = save_ledger_atomic(&path, &ledger).expect("save");
    let (restored, sha2) = load_ledger_verified(&path).expect("load");
    assert_eq!(sha, sha2);
    assert_eq!(restored.genesis_supply, 60_000);

    // Tamper balance on disk without updating sha256 -> must be refused.
    let tampered = fs::read_to_string(&path)
        .expect("read")
        .replace("50000", "99999");
    fs::write(&path, tampered).expect("write");
    assert!(load_ledger_verified(&path).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn four_node_tcp_cluster_reaches_quorum_and_survives_restart() {
    let dir = temp_dir("tcp_cluster");
    let v_keys: Vec<_> = (1u8..=4).map(kp).collect();
    let payer = kp(10);
    let payee = kp(11);

    let mut vals = BTreeMap::new();
    for (_, pk) in &v_keys {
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
    let mut balances = BTreeMap::new();
    balances.insert(payer.1, 80_000);
    balances.insert(payee.1, 0);
    let genesis = Ledger::new(ChronoBondBFT::new(vals), balances).expect("genesis");

    let mut handles = Vec::new();
    let mut paths = Vec::new();
    for (idx, (sk, pk)) in v_keys.iter().enumerate() {
        let p = dir.join(format!("v{idx}.state.json"));
        let h = spawn_validator_daemon(
            "127.0.0.1:0",
            sk.clone(),
            *pk,
            p.clone(),
            Some(genesis.clone()),
        )
        .await
        .expect("spawn");
        handles.push(h);
        paths.push(p);
    }
    let addrs: Vec<SocketAddr> = handles.iter().map(|h| h.local_addr).collect();
    let mut ref_ledger = genesis.clone();

    // 1. Open stream over real TCP with 1 node down (3 of 4 online => 30_000 >= quorum 26_667).
    let online = &addrs[..3];
    let salt = [0x55; 32];
    let chain = build_onion_chain([0x33; 32], &salt, &payer.1, &payee.1, 20).expect("chain");
    let tip = chain[20];
    let open_msg = Ledger::sign_msg(
        b"OPEN_STREAM",
        &[
            &payer.1,
            &payee.1,
            &salt,
            &tip,
            &10u64.to_be_bytes(),
            &20u64.to_be_bytes(),
            &4u64.to_be_bytes(),
            &2u64.to_be_bytes(),
        ],
    )
    .expect("msg");
    let open_sig = sign(&payer.0, &open_msg);
    let (qc_open, _) = broadcast_fast_path_tx(
        online,
        &ref_ledger,
        WireTx::OpenStream {
            payer_pk: hex_encode(&payer.1),
            payee_pk: hex_encode(&payee.1),
            salt: hex_encode(&salt),
            tip_hash: hex_encode(&tip),
            step_value: 10,
            max_steps: 20,
            expiry_epoch: 4,
            grace_window: 2,
            payer_sig: hex_encode(&open_sig),
        },
    )
    .await
    .expect("open over tcp");
    assert_eq!(qc_open.certified_weight, 30_000);
    let uid = ref_ledger
        .open_stream(payer.1, payee.1, salt, tip, 10, 20, 4, 2, &open_sig)
        .expect("ref open");

    // 2. Settle 12 steps unilaterally over TCP.
    let settle_msg = Ledger::sign_msg(
        b"SETTLE_PAYEE",
        &[
            &uid,
            &12u64.to_be_bytes(),
            &120u64.to_be_bytes(),
            &80u64.to_be_bytes(),
            &payee.1,
            &payer.1,
        ],
    )
    .expect("smsg");
    let settle_sig = sign(&payee.0, &settle_msg);
    let (qc_settle, state_hashes) = broadcast_fast_path_tx(
        online,
        &ref_ledger,
        WireTx::SettlePayee {
            utxo_id: hex_encode(&uid),
            claimed_steps: 12,
            preimage: hex_encode(&chain[8]),
            payee_sig: hex_encode(&settle_sig),
        },
    )
    .await
    .expect("settle over tcp");
    assert_eq!(qc_settle.certified_weight, 30_000);
    assert_eq!(state_hashes.len(), 3);
    assert!(state_hashes.windows(2).all(|w| w[0] == w[1]));

    // 3. Kill all daemons, restart node #0 purely from disk (`initial_ledger = None`), check TCP Status.
    for h in handles {
        h.shutdown().await;
    }
    let restarted = spawn_validator_daemon(
        "127.0.0.1:0",
        v_keys[0].0.clone(),
        v_keys[0].1,
        paths[0].clone(),
        None,
    )
    .await
    .expect("restart from disk");
    let resp = send_request(restarted.local_addr, &WireRequest::Status)
        .await
        .expect("status");
    restarted.shutdown().await;

    let WireResponse::StatusOk {
        onion_hashes_executed,
        state_sha256,
        ..
    } = resp
    else {
        panic!("expected StatusOk");
    };
    assert_eq!(onion_hashes_executed, 12);
    assert_eq!(state_sha256, state_hashes[0]);

    let (disk_ledger, _) = load_ledger_verified(&paths[0]).expect("disk load");
    assert_eq!(disk_ledger.balances[&payee.1], 120);
    assert_eq!(disk_ledger.balances[&payer.1], 79_880);
    let _ = fs::remove_dir_all(&dir);
}

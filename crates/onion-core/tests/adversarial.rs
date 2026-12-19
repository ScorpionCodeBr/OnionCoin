//! 6 mandatory adversarial tests + F1-F9 checks mirroring the Python oracle.

use std::collections::BTreeMap;

use onion_core::{
    build_onion_chain, vdf_maturation_proof, vote_message, ChronoBondBFT, EquivocationProof,
    Ledger, OnionError, Validator,
};
use onion_crypto::{derive_keypair, domain_hash, sign, Hash32, PubKey32, DOM_TX_HASH};

fn kp(tag: u8) -> (onion_crypto::SigningKey, PubKey32) {
    let mut seed = [0u8; 32];
    seed[0] = tag;
    seed[31] = 0x5A;
    derive_keypair(&seed).expect("valid seed")
}

fn make_world() -> (
    Vec<(onion_crypto::SigningKey, PubKey32)>,
    Ledger,
    (onion_crypto::SigningKey, PubKey32),
    (onion_crypto::SigningKey, PubKey32),
    (onion_crypto::SigningKey, PubKey32),
) {
    let v_keys: Vec<_> = (1..=4).map(kp).collect();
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
    let bft = ChronoBondBFT::new(vals);
    let payer = kp(10);
    let payee = kp(11);
    let wb = kp(12);
    let mut balances = BTreeMap::new();
    balances.insert(payer.1, 100_000);
    balances.insert(payee.1, 0);
    balances.insert(wb.1, 0);
    let ledger = Ledger::new(bft, balances).expect("ledger");
    (v_keys, ledger, payer, payee, wb)
}

fn open(
    ledger: &mut Ledger,
    payer: &(onion_crypto::SigningKey, PubKey32),
    payee_pk: PubKey32,
    step_value: u64,
    max_steps: u64,
    expiry: u64,
    grace: u64,
    salt: Hash32,
) -> Result<(Hash32, Vec<Hash32>), OnionError> {
    let secret = [0x42u8; 32];
    let chain = build_onion_chain(secret, &salt, &payer.1, &payee_pk, max_steps)?;
    let tip = chain[chain.len() - 1];
    let msg = Ledger::sign_msg(
        b"OPEN_STREAM",
        &[
            &payer.1,
            &payee_pk,
            &salt,
            &tip,
            &step_value.to_be_bytes(),
            &max_steps.to_be_bytes(),
            &expiry.to_be_bytes(),
            &grace.to_be_bytes(),
        ],
    )?;
    let sig = sign(&payer.0, &msg);
    let uid = ledger.open_stream(
        payer.1, payee_pk, salt, tip, step_value, max_steps, expiry, grace, &sig,
    )?;
    Ok((uid, chain))
}

#[test]
fn test_1_anti_hash_bomb_and_coop_zero_hashes() {
    let (_, mut ledger, payer, payee, _) = make_world();
    assert!(open(&mut ledger, &payer, payee.1, 1, 4097, 5, 2, [1; 32]).is_err());

    let (uid, _) = open(&mut ledger, &payer, payee.1, 5, 100, 5, 2, [2; 32]).expect("open");
    let before = ledger.onion_hashes_executed;
    let msg = Ledger::sign_msg(
        b"SETTLE_COOP",
        &[
            &uid,
            &300u64.to_be_bytes(),
            &200u64.to_be_bytes(),
            &payee.1,
            &payer.1,
        ],
    )
    .expect("msg");
    ledger
        .settle_coop(&uid, 300, 200, &sign(&payer.0, &msg), &sign(&payee.0, &msg))
        .expect("coop");
    assert_eq!(ledger.onion_hashes_executed - before, 0);
    assert_eq!(ledger.total_supply_check().expect("sup"), ledger.genesis_supply);
}

#[test]
fn test_2_front_running_and_redirect_blocked() {
    let (_, mut ledger, payer, payee, wb) = make_world();
    let (uid, chain) = open(&mut ledger, &payer, payee.1, 10, 10, 5, 2, [3; 32]).expect("open");
    let claimed = 6u64;
    let msg = Ledger::sign_msg(
        b"SETTLE_PAYEE",
        &[
            &uid,
            &claimed.to_be_bytes(),
            &60u64.to_be_bytes(),
            &40u64.to_be_bytes(),
            &payee.1,
            &payer.1,
        ],
    )
    .expect("msg");
    assert!(ledger
        .settle_payee(&uid, claimed, &chain[4], &sign(&payer.0, &msg), None)
        .is_err());
    assert!(ledger
        .settle_payee(&uid, claimed, &chain[4], &sign(&payee.0, &msg), Some(wb.1))
        .is_err());
    let (payout, change) = ledger
        .settle_payee(&uid, claimed, &chain[4], &sign(&payee.0, &msg), None)
        .expect("settle");
    assert_eq!((payout, change), (60, 40));
    assert_eq!(ledger.total_supply_check().expect("sup"), ledger.genesis_supply);
}

#[test]
fn test_3_refund_logical_clock_and_grace_window() {
    let (v_keys, mut ledger, payer, payee, _) = make_world();
    let pks: Vec<PubKey32> = v_keys.iter().map(|(_, pk)| *pk).collect();
    let (uid, _) = open(&mut ledger, &payer, payee.1, 10, 16, 3, 2, [4; 32]).expect("open");
    let msg = Ledger::sign_msg(
        b"REFUND_PAYER",
        &[&uid, &payer.1, &160u64.to_be_bytes()],
    )
    .expect("msg");
    let sig = sign(&payer.0, &msg);
    for _ in 0..4 {
        assert!(ledger.bft.advance_round(&pks).expect("round"));
    }
    assert!(ledger.refund_payer(&uid, &sig).is_err());
    assert!(ledger.bft.advance_round(&pks).expect("round"));
    assert_eq!(ledger.refund_payer(&uid, &sig).expect("refund"), 160);
    assert_eq!(ledger.total_supply_check().expect("sup"), ledger.genesis_supply);
}

#[test]
fn test_4_accountable_safety_slashing_and_replay_block() {
    let (v_keys, mut ledger, _, _, wb) = make_world();
    let uid = [0xAA; 32];
    let t1 = [0x11; 32];
    let t2 = [0x22; 32];
    let m1 = vote_message(&uid, &t1).expect("m1");
    let m2 = vote_message(&uid, &t2).expect("m2");
    let proof = EquivocationProof {
        validator_pk: v_keys[0].1,
        utxo_id: uid,
        tx1_hash: t1,
        sig1: sign(&v_keys[0].0, &m1),
        tx2_hash: t2,
        sig2: sign(&v_keys[0].0, &m2),
    };
    let (burned, reward) = ledger.bft.slash_equivocation(&proof, wb.1).expect("slash");
    assert_eq!((burned, reward), (9_000, 1_000));
    assert!(ledger.bft.slash_equivocation(&proof, wb.1).is_err());
    assert_eq!(ledger.total_supply_check().expect("sup"), ledger.genesis_supply);
}

#[test]
fn test_5_quadratic_inactivity_leak_and_quorum_recovery() {
    let (v_keys, mut ledger, _, _, _) = make_world();
    let online = [v_keys[0].1, v_keys[1].1];
    let mut recovered = false;
    for _ in 0..25 {
        if ledger.bft.advance_round(&online).expect("round") {
            recovered = true;
            break;
        }
    }
    assert!(recovered);
    assert!(ledger.bft.burned_supply > 0);
    assert_eq!(ledger.bft.validators[&v_keys[0].1].bond, 10_000);
    assert!(ledger.bft.validators[&v_keys[2].1].bond < 10_000);
    for _ in 0..10 {
        ledger.bft.advance_round(&[]).expect("stall");
    }
    assert!(ledger.bft.validators.values().all(|v| !v.active));
    assert_eq!(ledger.total_supply_check().expect("sup"), ledger.genesis_supply);
}

#[test]
fn test_6_domain_framing_vdf_binding_and_coop_replay_block() {
    let (v_keys, mut ledger, payer, payee, _) = make_world();
    assert_ne!(
        domain_hash(DOM_TX_HASH, &[b"ab", b"c"]).expect("h1"),
        domain_hash(DOM_TX_HASH, &[b"a", b"bc"]).expect("h2")
    );
    let (_, new_pk) = kp(99);
    let (_, thief_pk) = kp(100);
    let stolen = vdf_maturation_proof(&new_pk, &[0xBB; 32], 0, 8).expect("vdf");
    assert!(ledger
        .bft
        .register_validator(thief_pk, [0xBB; 32], 10_000, 0, 8, stolen)
        .is_err());

    let (u1, _) = open(&mut ledger, &payer, payee.1, 10, 16, 5, 2, [1; 32]).expect("u1");
    let (u2, _) = open(&mut ledger, &payer, payee.1, 10, 16, 5, 2, [2; 32]).expect("u2");
    let msg1 = Ledger::sign_msg(
        b"SETTLE_COOP",
        &[&u1, &100u64.to_be_bytes(), &60u64.to_be_bytes(), &payee.1, &payer.1],
    )
    .expect("msg");
    let sp = sign(&payer.0, &msg1);
    let sq = sign(&payee.0, &msg1);
    ledger.settle_coop(&u1, 100, 60, &sp, &sq).expect("coop1");
    assert!(ledger.settle_coop(&u2, 100, 60, &sp, &sq).is_err());

    // F7 exact conservation for non-multiple-of-10 bond
    if let Some(v) = ledger.bft.validators.get_mut(&v_keys[0].1) {
        v.bond = 10_007;
    }
    ledger.genesis_supply += 7;
    let uid = [0xCC; 32];
    let t1 = [0x33; 32];
    let t2 = [0x44; 32];
    let proof = EquivocationProof {
        validator_pk: v_keys[0].1,
        utxo_id: uid,
        tx1_hash: t1,
        sig1: sign(&v_keys[0].0, &vote_message(&uid, &t1).expect("m1")),
        tx2_hash: t2,
        sig2: sign(&v_keys[0].0, &vote_message(&uid, &t2).expect("m2")),
    };
    let (burned, reward) = ledger.bft.slash_equivocation(&proof, payee.1).expect("slash");
    assert_eq!(burned + reward, 10_007);
    assert_eq!(ledger.total_supply_check().expect("sup"), ledger.genesis_supply);
}

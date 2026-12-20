//! Economic viability tests (v0.2): QC Fee Split, O(1) ROLLOVER_COOP, and Multi-Asset (`SATD`).

use std::collections::BTreeMap;

use onion_core::{
    build_onion_chain, vote_message, ChronoBondBFT, Ledger, QuorumCertificate, RolloverNewStream,
    Validator, NATIVE_ASSET_ID, SATD_ASSET_ID,
};
use onion_crypto::{derive_keypair, sign, PubKey32, SigningKey};

fn kp(tag: u8) -> (SigningKey, PubKey32) {
    let mut seed = [0u8; 32];
    seed[0] = tag;
    seed[20] = 0xEC;
    seed[31] = 0x02;
    derive_keypair(&seed).expect("seed")
}

type KeyPair = (SigningKey, PubKey32);
type TestWorld = (Vec<KeyPair>, Ledger, KeyPair, KeyPair);

fn setup_world() -> TestWorld {
    let v_keys: Vec<_> = (1u8..=4).map(kp).collect();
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
    let payer = kp(10);
    let payee = kp(11);
    let mut balances = BTreeMap::new();
    balances.insert(payer.1, 100_000);
    balances.insert(payee.1, 0);
    let mut ledger = Ledger::new(ChronoBondBFT::new(vals), balances).expect("ledger");

    // Register 500_000 units of pegged SATD for payer (e.g. $500.00 in millicents).
    let mut satd_holders = BTreeMap::new();
    satd_holders.insert(payer.1, 500_000);
    ledger
        .register_pegged_asset(SATD_ASSET_ID, satd_holders)
        .expect("register SATD");
    (v_keys, ledger, payer, payee)
}

fn make_qc(
    bft: &ChronoBondBFT,
    signers: &[(SigningKey, PubKey32)],
    utxo_id: [u8; 32],
    tx_hash: [u8; 32],
) -> QuorumCertificate {
    let msg = vote_message(&utxo_id, &tx_hash).expect("vote msg");
    let mut sigs = BTreeMap::new();
    let mut weight = 0u64;
    for (sk, pk) in signers {
        sigs.insert(*pk, sign(sk, &msg));
        weight += bft.validators[pk].effective_weight(bft.required_bond);
    }
    QuorumCertificate {
        utxo_id,
        tx_hash,
        epoch: bft.current_epoch,
        certified_weight: weight,
        quorum_weight: bft.quorum_weight().expect("quorum"),
        signatures: sigs,
    }
}

#[test]
fn qc_fee_split_pays_validators_without_compounding_or_inflation() {
    let (v_keys, mut ledger, payer, payee) = setup_world();

    // Transfer 5_000 ONION with fee = 100 ONION signed by 3 of 4 validators.
    // share = 100 / 3 = 33 each; remainder = 100 % 3 = 1 permanently burned!
    let msg = Ledger::sign_msg(
        b"SIMPLE_TRANSFER_V2",
        &[
            &payer.1,
            &payee.1,
            &5_000u64.to_be_bytes(),
            &100u64.to_be_bytes(),
            &1u64.to_be_bytes(),
        ],
    )
    .expect("msg");
    let tx_hash = ledger
        .simple_transfer_with_fee(payer.1, payee.1, 5_000, 100, 1, &sign(&payer.0, &msg))
        .expect("tx");
    assert_eq!(ledger.bft.pending_fee_pool, 100);
    assert_eq!(ledger.total_supply_check().expect("supply"), ledger.genesis_supply);

    let qc = make_qc(&ledger.bft, &v_keys[..3], [0x01; 32], tx_hash);
    let (share, rem_burned) = ledger.bft.distribute_qc_fee(&qc, 100).expect("distribute");
    assert_eq!((share, rem_burned), (33, 1));
    assert_eq!(ledger.bft.burned_supply, 1);
    assert_eq!(ledger.bft.pending_fee_pool, 0);

    // Anti-plutocracy invariant: validator bond and voting weight MUST NOT increase!
    for (_, pk) in &v_keys[..3] {
        assert_eq!(ledger.bft.validators[pk].bond, 10_000);
        assert_eq!(
            ledger.bft.validators[pk].effective_weight(ledger.bft.required_bond),
            10_000
        );
        assert_eq!(ledger.bft.validator_fee_rewards[pk], 33);
    }
    assert_eq!(
        ledger.bft.validator_fee_rewards.get(&v_keys[3].1).copied().unwrap_or(0),
        0
    );

    // Claiming fees moves 33 ONION into liquid balance while keeping supply exact.
    assert_eq!(ledger.claim_validator_fees(v_keys[0].1).expect("claim"), 33);
    assert_eq!(ledger.asset_balance(&NATIVE_ASSET_ID, &v_keys[0].1), 33);
    assert_eq!(ledger.total_supply_check().expect("supply"), ledger.genesis_supply);
}

#[test]
fn multi_asset_satd_stream_and_zero_hash_rollover_coop() {
    let (v_keys, mut ledger, payer, payee) = setup_world();

    // Open a SATD-denominated AI token stream:
    // 4096 steps * 512 LLM tokens/step = 2,097,152 LLM tokens capacity!
    // step_value = 50 SATD units => total_locked = 204_800 SATD; consensus fee = 30 native ONION.
    let salt1 = [0x10; 32];
    let chain1 = build_onion_chain([0xAA; 32], &salt1, &payer.1, &payee.1, 4096).expect("chain1");
    let tip1 = chain1[4096];
    let open_msg = Ledger::sign_msg(
        b"OPEN_STREAM_V2",
        &[
            &payer.1,
            &payee.1,
            &SATD_ASSET_ID,
            &salt1,
            &tip1,
            &50u64.to_be_bytes(),
            &4096u64.to_be_bytes(),
            &512u64.to_be_bytes(),
            &3u64.to_be_bytes(),
            &2u64.to_be_bytes(),
            &30u64.to_be_bytes(),
        ],
    )
    .expect("open msg");
    let s1_id = ledger
        .open_stream_v2(
            payer.1,
            payee.1,
            SATD_ASSET_ID,
            salt1,
            tip1,
            50,
            4096,
            512,
            3,
            2,
            30,
            &sign(&payer.0, &open_msg),
        )
        .expect("open_stream_v2");
    assert_eq!(
        ledger.streams[&s1_id].max_token_capacity().expect("cap"),
        2_097_152
    );
    assert_eq!(ledger.asset_balance(&SATD_ASSET_ID, &payer.1), 500_000 - 204_800);
    assert_eq!(ledger.asset_balance(&NATIVE_ASSET_ID, &payer.1), 100_000 - 30);

    // Distribute the 30 ONION fee across 3 QC validators (10 each, 0 burned).
    let qc1 = make_qc(&ledger.bft, &v_keys[..3], s1_id, [0x71; 32]);
    assert_eq!(ledger.bft.distribute_qc_fee(&qc1, 30).expect("fee1"), (10, 0));

    // Rollover cooperatively into stream #2 with 0 onion hashes:
    // Payee earned 100_000 SATD; carry_over = 104_800 SATD; new stream locks 150_000 SATD (needs +45_200 top-up)
    // plus 12 native ONION rollover fee.
    let salt2 = [0x20; 32];
    let chain2 = build_onion_chain([0xBB; 32], &salt2, &payer.1, &payee.1, 3000).expect("chain2");
    let tip2 = chain2[3000];
    let next = RolloverNewStream {
        salt: salt2,
        tip_hash: tip2,
        step_value: 50,
        max_steps: 3000,
        tokens_per_step: 512,
        expiry_epoch: 5,
        grace_window: 2,
    };
    let roll_msg = Ledger::sign_msg(
        b"ROLLOVER_COOP_V2",
        &[
            &s1_id,
            &SATD_ASSET_ID,
            &100_000u64.to_be_bytes(),
            &104_800u64.to_be_bytes(),
            &next.salt,
            &next.tip_hash,
            &next.step_value.to_be_bytes(),
            &next.max_steps.to_be_bytes(),
            &next.tokens_per_step.to_be_bytes(),
            &next.expiry_epoch.to_be_bytes(),
            &next.grace_window.to_be_bytes(),
            &12u64.to_be_bytes(),
            &payee.1,
            &payer.1,
        ],
    )
    .expect("roll msg");

    let hashes_before = ledger.onion_hashes_executed;
    let s2_id = ledger
        .rollover_coop(
            &s1_id,
            100_000,
            104_800,
            next,
            12,
            &sign(&payer.0, &roll_msg),
            &sign(&payee.0, &roll_msg),
        )
        .expect("rollover_coop");
    assert_eq!(ledger.onion_hashes_executed - hashes_before, 0);
    assert!(ledger.streams[&s1_id].spent);
    assert!(!ledger.streams[&s2_id].spent);
    assert_eq!(ledger.asset_balance(&SATD_ASSET_ID, &payee.1), 100_000);
    assert_eq!(ledger.asset_balance(&SATD_ASSET_ID, &payer.1), 250_000); // 500k - 100k paid - 150k locked
    assert_eq!(ledger.asset_balance(&NATIVE_ASSET_ID, &payer.1), 100_000 - 42);

    let qc2 = make_qc(&ledger.bft, &v_keys[..4], s2_id, [0x72; 32]);
    assert_eq!(ledger.bft.distribute_qc_fee(&qc2, 12).expect("fee2"), (3, 0));

    // Exact supply conservation holds for BOTH native ONION and pegged SATD!
    assert_eq!(ledger.total_supply_check().expect("onion"), ledger.genesis_supply);
    ledger.verify_all_asset_supplies().expect("satd conservation");
}

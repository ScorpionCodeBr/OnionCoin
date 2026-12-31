//! Property-based bridge tests connecting `formal/OnionCoinInvariants.lean`
//! directly to the compiled Rust production implementation (`onion-core`).
//!
//! Zero external RNG dependencies: uses a deterministic 64-bit SplitMix64 PRNG
//! with fixed seeds so every run executes 10,000+ reproducible cases with zero
//! floating-point arithmetic and zero `unsafe` code (per `AGENTS.md`).

use std::collections::BTreeMap;

use onion_core::{
    build_onion_chain, vote_message, ChronoBondBFT, EquivocationProof, Ledger, Validator,
};
use onion_crypto::{derive_keypair, sign, PubKey32, SigningKey};

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        debug_assert!(lo <= hi_inclusive);
        let span = hi_inclusive - lo + 1;
        lo + (self.next_u64() % span)
    }
}

fn keypair_from_id(id: u64) -> (SigningKey, PubKey32) {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&id.to_be_bytes());
    seed[16] = 0x42;
    seed[31] = 0x19;
    derive_keypair(&seed).expect("valid deterministic seed")
}

/// Bridges Lean 4 theorems `bft_quorum_intersection` and `bft_overlap_positive`
/// directly against `ChronoBondBFT::quorum_weight()`.
#[test]
fn prop_lean_bft_quorum_intersection_10000_cases() {
    let mut rng = SplitMix64::new(0x0101_BF71_2026_0001);
    for case in 0..10_000u64 {
        let n_validators = rng.range(1, 20);
        let required_bond = rng.range(100, 100_000);
        let mut vals = BTreeMap::new();
        for i in 0..n_validators {
            let mut pk = [0u8; 32];
            pk[..8].copy_from_slice(&(i + 1).to_be_bytes());
            // Mix full bonds and partial bonds (effective_weight caps at required_bond).
            let bond = rng.range(required_bond / 2 + 1, required_bond * 2);
            vals.insert(
                pk,
                Validator {
                    pk,
                    bond,
                    active: true,
                    unbonding: false,
                    slashed: false,
                },
            );
        }

        let mut bft = ChronoBondBFT::new(vals);
        bft.required_bond = required_bond;

        let total = bft.total_active_weight().expect("total weight");
        let q = bft.quorum_weight().expect("quorum weight");

        // Lean 4 `bft_quorum_intersection`: any two quorums w1, w2 >= q overlap > total/3.
        let w1 = rng.range(q, total);
        let w2 = rng.range(q, total);
        let overlap = (w1 + w2).saturating_sub(total);
        assert!(
            3 * overlap > total,
            "case {case}: quorum intersection violated (total={total}, q={q}, w1={w1}, w2={w2}, overlap={overlap})"
        );
        // Lean 4 `bft_overlap_positive`: overlap >= 1 whenever total >= 1.
        assert!(overlap >= 1, "case {case}: overlap must be strictly positive");
    }
}

/// Bridges Lean 4 theorem `stream_settle_conservation` against real
/// `Ledger::open_stream` and `Ledger::settle_coop` (exact supply conservation + 0 onion hashes).
#[test]
fn prop_lean_stream_coop_conservation_250_cases() {
    let mut rng = SplitMix64::new(0x0101_57EA_2026_0002);
    let (v_sk, v_pk) = keypair_from_id(1);
    let (payer_sk, payer_pk) = keypair_from_id(100);
    let (payee_sk, payee_pk) = keypair_from_id(200);
    let _ = v_sk;

    for case in 0..250u64 {
        let mut vals = BTreeMap::new();
        vals.insert(
            v_pk,
            Validator {
                pk: v_pk,
                bond: 10_000,
                active: true,
                unbonding: false,
                slashed: false,
            },
        );
        let step_value = rng.range(1, 500);
        let max_steps = rng.range(1, 32);
        let total_locked = step_value * max_steps;
        let extra = rng.range(0, 50_000);

        let mut balances = BTreeMap::new();
        balances.insert(payer_pk, total_locked + extra);
        balances.insert(payee_pk, 0);

        let mut ledger = Ledger::new(ChronoBondBFT::new(vals), balances).expect("ledger");
        let genesis = ledger.genesis_supply;

        let mut salt = [0u8; 32];
        salt[..8].copy_from_slice(&case.to_be_bytes());
        let mut secret = [0u8; 32];
        secret[..8].copy_from_slice(&(case + 999).to_be_bytes());
        let chain =
            build_onion_chain(secret, &salt, &payer_pk, &payee_pk, max_steps).expect("chain");
        let tip = chain[max_steps as usize];

        let open_msg = Ledger::sign_msg(
            b"OPEN_STREAM",
            &[
                &payer_pk,
                &payee_pk,
                &salt,
                &tip,
                &step_value.to_be_bytes(),
                &max_steps.to_be_bytes(),
                &5u64.to_be_bytes(),
                &2u64.to_be_bytes(),
            ],
        )
        .expect("open msg");
        let utxo_id = ledger
            .open_stream(
                payer_pk,
                payee_pk,
                salt,
                tip,
                step_value,
                max_steps,
                5,
                2,
                &sign(&payer_sk, &open_msg),
            )
            .expect("open stream");

        assert_eq!(ledger.total_supply_check().expect("supply"), genesis);

        // Random cooperative payout in [0, total_locked] with exact conservation.
        let payout = rng.range(0, total_locked);
        let change = total_locked - payout;
        let coop_msg = Ledger::sign_msg(
            b"SETTLE_COOP",
            &[
                &utxo_id,
                &payout.to_be_bytes(),
                &change.to_be_bytes(),
                &payee_pk,
                &payer_pk,
            ],
        )
        .expect("coop msg");
        let hashes_before = ledger.onion_hashes_executed;
        ledger
            .settle_coop(
                &utxo_id,
                payout,
                change,
                &sign(&payer_sk, &coop_msg),
                &sign(&payee_sk, &coop_msg),
            )
            .expect("settle coop");

        assert_eq!(
            ledger.onion_hashes_executed, hashes_before,
            "case {case}: SETTLE_COOP must perform 0 onion hashes on-chain"
        );
        assert_eq!(
            ledger.total_supply_check().expect("supply after coop"),
            genesis,
            "case {case}: exact supply conservation violated"
        );
        assert_eq!(ledger.balances[&payee_pk], payout);
        assert_eq!(ledger.balances[&payer_pk], extra + change);
    }
}

fn slash_one(
    evil_sk: &SigningKey,
    evil_pk: PubKey32,
    whistle_pk: PubKey32,
    case: u64,
    bond: u64,
) -> (u64, u64) {
    let mut vals = BTreeMap::new();
    vals.insert(
        evil_pk,
        Validator {
            pk: evil_pk,
            bond,
            active: true,
            unbonding: false,
            slashed: false,
        },
    );
    let mut bft = ChronoBondBFT::new(vals);

    let mut utxo_id = [0u8; 32];
    utxo_id[..8].copy_from_slice(&case.to_be_bytes());
    let mut tx1 = [0x11u8; 32];
    tx1[..8].copy_from_slice(&case.to_be_bytes());
    let mut tx2 = [0x22u8; 32];
    tx2[..8].copy_from_slice(&case.to_be_bytes());

    let m1 = vote_message(&utxo_id, &tx1).expect("m1");
    let m2 = vote_message(&utxo_id, &tx2).expect("m2");
    let proof = EquivocationProof {
        validator_pk: evil_pk,
        utxo_id,
        tx1_hash: tx1,
        sig1: sign(evil_sk, &m1),
        tx2_hash: tx2,
        sig2: sign(evil_sk, &m2),
    };

    let (burned, reward) = bft.slash_equivocation(&proof, whistle_pk).expect("slash");
    assert_eq!(bft.burned_supply, burned);
    assert_eq!(bft.validators[&evil_pk].bond, 0);
    assert!(bft.validators[&evil_pk].slashed);
    assert!(!bft.validators[&evil_pk].active);
    (burned, reward)
}

/// Bridges Lean 4 theorem `slashing_burn_reward_conservation` against real
/// `ChronoBondBFT::slash_equivocation` across 100 randomized bonds.
///
/// F7 canonical split (docs/SPEC.md §2/§5.3, normative): the whistleblower
/// reward is `bond / 10` (floor) and the burn is the exact complement
/// `bond - reward`. These assertions pin the EXACT values — not only the
/// conservation sum — so a mutation of the split on either side of the
/// Lean/Rust bridge (e.g. the former Lean definition
/// `burn = (9 * bond) / 10`, `reward = bond - burn`, which diverges for
/// bonds not divisible by 10) fails this test.
#[test]
fn prop_lean_slashing_90_10_conservation_100_cases() {
    let mut rng = SplitMix64::new(0x0101_51A5_2026_0003);
    let (evil_sk, evil_pk) = keypair_from_id(301);
    let (_, whistle_pk) = keypair_from_id(302);

    // Deterministic edge bonds first: non-multiples of 10 are exactly where
    // the two historical formulas diverged (bond=19 -> SPEC/Rust 18 burned /
    // 1 reward vs old Lean 17 burned / 2 reward; bond=1 -> 1 / 0 vs 0 / 1).
    for (case, bond) in [1u64, 9, 10, 11, 19, 99, 101].iter().enumerate() {
        let (burned, reward) = slash_one(&evil_sk, evil_pk, whistle_pk, case as u64, *bond);
        assert_eq!(
            reward,
            bond / 10,
            "edge case {case}: reward must be exactly bond/10 (bond={bond}, reward={reward})"
        );
        assert_eq!(
            burned,
            bond - bond / 10,
            "edge case {case}: burned must be exactly bond - bond/10 (bond={bond}, burned={burned})"
        );
    }

    for case in 0..100u64 {
        let bond = rng.range(10, 10_000_000);
        let (burned, reward) = slash_one(&evil_sk, evil_pk, whistle_pk, case, bond);
        assert_eq!(
            burned + reward,
            bond,
            "case {case}: burned ({burned}) + reward ({reward}) must equal bond ({bond})"
        );
        // Exact F7 values (SPEC-canonical), not just the sum: a split
        // mutation on either side of the bridge must fail here.
        assert_eq!(
            reward,
            bond / 10,
            "case {case}: reward must be exactly bond/10 (bond={bond}, reward={reward})"
        );
        assert_eq!(
            burned,
            bond - bond / 10,
            "case {case}: burned must be exactly bond - bond/10 (bond={bond}, burned={burned})"
        );
    }
}

/// Bridges Lean 4 theorems `inactivity_leak_monotone` and `inactivity_leak_strict_pos`
/// against real `ChronoBondBFT::advance_round`.
#[test]
fn prop_lean_quadratic_inactivity_leak_monotone_500_cases() {
    let mut rng = SplitMix64::new(0x0101_1EAC_2026_0004);
    let (_, pk_online) = keypair_from_id(401);
    let (_, pk_offline) = keypair_from_id(402);

    for case in 0..500u64 {
        let bond = rng.range(50_000, 5_000_000);
        let base_penalty = rng.range(1, 50);
        let trigger = rng.range(1, 5);

        let mut vals = BTreeMap::new();
        vals.insert(
            pk_online,
            Validator {
                pk: pk_online,
                bond,
                active: true,
                unbonding: false,
                slashed: false,
            },
        );
        vals.insert(
            pk_offline,
            Validator {
                pk: pk_offline,
                bond,
                active: true,
                unbonding: false,
                slashed: false,
            },
        );
        let mut bft = ChronoBondBFT::new(vals);
        bft.required_bond = bond;
        bft.leak_base_penalty = base_penalty;
        bft.leak_trigger_rounds = trigger;

        // Only 1 of 2 validators online => 50% < quorum (66.7%) => stalled rounds.
        let mut prev_deduction = 0u64;
        for round in 1..=(trigger + 4) {
            let before_offline = bft.validators[&pk_offline].bond;
            let before_online = bft.validators[&pk_online].bond;
            let before_burned = bft.burned_supply;

            let advanced = bft.advance_round(&[pk_online]).expect("advance round");
            assert!(!advanced, "case {case}: epoch must not advance without quorum");

            // Online validator NEVER suffers inactivity leak deduction.
            assert_eq!(bft.validators[&pk_online].bond, before_online);

            let after_offline = bft.validators[&pk_offline].bond;
            let deduction = before_offline - after_offline;
            assert_eq!(bft.burned_supply - before_burned, deduction);

            if round <= trigger {
                assert_eq!(deduction, 0, "case {case}: no leak before trigger");
            } else if before_offline > 0 && after_offline > 0 {
                // Strictly positive and monotonically non-decreasing quadratic leak.
                assert!(deduction > 0, "case {case}: leak must be strictly positive");
                assert!(
                    deduction >= prev_deduction,
                    "case {case}: leak must be monotonic (round={round}, ded={deduction}, prev={prev_deduction})"
                );
                let age = round - trigger;
                assert_eq!(deduction, base_penalty * age * age);
            }
            prev_deduction = deduction;
        }
    }
}

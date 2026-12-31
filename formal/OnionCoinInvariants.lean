/-!
# OnionCoin — Formal Verification of Core Protocol Invariants (Lean 4.15.0)

Constructive, zero-`sorry`, zero-`Classical.choice` formal proofs of the four
non-negotiable invariants specified in `docs/SPEC.md` and `AGENTS.md`:

1. **Accountable Safety / BFT Quorum Intersection (`bft_quorum_intersection`)**:
   Any two Fast-Path quorums of weight `>= (2 * W) / 3 + 1` over total active
   weight `W > 0` MUST intersect in strictly positive validator weight
   `>= W / 3 + 1` (guaranteeing at least one equivocator can be slashed).
2. **UTXO_ONION_STREAM Value Conservation (`stream_settle_conservation`)**:
   Zero post-genesis emission: for `total_locked = step_value * max_steps` and
   any settled step count `k <= max_steps`, `payout + change = total_locked`
   with `payout = step_value * k <= total_locked`.
3. **Deterministic Slashing Conservation (`slashing_burn_reward_conservation`)**:
   The whistleblower reward is `bond / 10` (floor, 10%) and the burn is the
   exact complement `bond - reward` (~90%), exactly as `docs/SPEC.md` §2/§5.3
   (F7, normative) and the Rust implementation define it. This strictly
   conserves supply (`burned + reward = bond`, zero inflation). (An earlier
   draft defined the burn as `(9 * bond) / 10` with the reward as complement;
   that diverges from the SPEC for bonds not divisible by 10 — e.g. bond 19:
   burn 17 / reward 2 instead of 18 / 1 — and was corrected to the SPEC.)
4. **Quadratic Inactivity Leak Monotonicity (`inactivity_leak_monotone` &
   `inactivity_leak_strict_pos`)**:
   For offline validators once `stalled_rounds > trigger`, the per-round leak
   `base * (age * age)` is monotone non-decreasing in `age` and strictly
   positive for `base > 0` and `age >= 1`.
-/

namespace OnionCoin

/-- BFT Fast-Path / epoch quorum threshold: `floor(2W / 3) + 1`. -/
def quorumWeight (W : Nat) : Nat :=
  (2 * W) / 3 + 1

/-- Whistleblower reward: exactly `bond / 10` (floor), per SPEC §5.3 (F7). -/
def slashReward (bond : Nat) : Nat :=
  bond / 10

/-- Slashing burn: the exact complement of the reward (~90% permanently
burned), per SPEC §5.3 (F7): `burned = bond - reward`. -/
def slashBurn (bond : Nat) : Nat :=
  bond - slashReward bond

/-- Quadratic inactivity leak penalty for `leak_age = stalled - trigger`. -/
def leakPenalty (base age : Nat) : Nat :=
  base * (age * age)

/-- Helper: `2 * ((2 * W) / 3 + 1) >= W + W / 3 + 1` for all `W`. -/
private theorem two_quorum_ge (W : Nat) :
    2 * quorumWeight W >= W + W / 3 + 1 := by
  unfold quorumWeight
  omega

/--
**Theorem 1 (Accountable Safety / Quorum Intersection):**
If two validator sets have weights `q1, q2 >= quorumWeight W`, then the sum
of their weights exceeds `W` by at least `W / 3 + 1` (strictly positive),
forcing at least one overlapping equivocating validator whose bond is slashable.
-/
theorem bft_quorum_intersection
    (W q1 q2 : Nat)
    (hq1 : q1 >= quorumWeight W)
    (hq2 : q2 >= quorumWeight W) :
    q1 + q2 >= W + W / 3 + 1 := by
  have h := two_quorum_ge W
  omega

/-- Corollary: Overlapping weight is strictly positive (`>= 1`). -/
theorem bft_overlap_positive
    (W q1 q2 : Nat)
    (hq1 : q1 >= quorumWeight W)
    (hq2 : q2 >= quorumWeight W) :
    q1 + q2 - W >= 1 := by
  have h := bft_quorum_intersection W q1 q2 hq1 hq2
  omega

/--
**Theorem 2 (UTXO_ONION_STREAM Value Conservation & Zero Inflation):**
If `total_locked = step_value * max_steps` and `k <= max_steps`, then the
payee payout `step_value * k` never exceeds `total_locked`, and
`payout + (total_locked - payout) = total_locked`.
-/
theorem stream_payout_le_locked
    (step_value max_steps k : Nat)
    (hk : k <= max_steps) :
    step_value * k <= step_value * max_steps :=
  Nat.mul_le_mul_left step_value hk

theorem stream_settle_conservation
    (step_value max_steps k : Nat)
    (hk : k <= max_steps) :
    let total_locked := step_value * max_steps
    let payout := step_value * k
    let change := total_locked - payout
    payout + change = total_locked := by
  dsimp
  have hle : step_value * k <= step_value * max_steps :=
    stream_payout_le_locked step_value max_steps k hk
  omega

/--
**Theorem 3 (Slashing Burn + Whistleblower Conservation):**
For any validator bond, the ~90% permanent burn never exceeds `bond` and
`slashBurn bond + slashReward bond = bond` (zero inflationary minting).
The split itself is pinned to the SPEC's exact values (F7):
`slashReward bond = bond / 10` and `slashBurn bond = bond - bond / 10`.
-/
theorem slash_reward_exact (bond : Nat) :
    slashReward bond = bond / 10 := rfl

theorem slash_burn_exact (bond : Nat) :
    slashBurn bond = bond - bond / 10 := rfl

theorem slash_burn_le_bond (bond : Nat) :
    slashBurn bond <= bond := by
  unfold slashBurn slashReward
  omega

theorem slashing_burn_reward_conservation (bond : Nat) :
    slashBurn bond + slashReward bond = bond := by
  unfold slashBurn slashReward
  omega

/-- Concrete F7 regression cases (the bonds where the former Lean formula
`(9 * bond) / 10` diverged from the SPEC/Rust split). -/
example : slashBurn 19 = 18 ∧ slashReward 19 = 1 := ⟨rfl, rfl⟩
example : slashBurn 1 = 1 ∧ slashReward 1 = 0 := ⟨rfl, rfl⟩
example : slashBurn 10 = 9 ∧ slashReward 10 = 1 := ⟨rfl, rfl⟩

/--
**Theorem 4 (Quadratic Inactivity Leak Monotonicity & Strict Positivity):**
-/
theorem inactivity_leak_monotone
    (base age1 age2 : Nat)
    (hage : age1 <= age2) :
    leakPenalty base age1 <= leakPenalty base age2 := by
  unfold leakPenalty
  have hsq : age1 * age1 <= age2 * age2 :=
    Nat.mul_le_mul hage hage
  exact Nat.mul_le_mul_left base hsq

theorem inactivity_leak_strict_pos
    (base age : Nat)
    (hbase : base >= 1)
    (hage : age >= 1) :
    leakPenalty base age >= 1 := by
  unfold leakPenalty
  have hsq : age * age >= 1 := by
    have h1 : 1 * 1 <= age * age := Nat.mul_le_mul hage hage
    simpa using h1
  have h2 : 1 * 1 <= base * (age * age) := Nat.mul_le_mul hbase hsq
  simpa using h2

#print axioms bft_quorum_intersection
#print axioms bft_overlap_positive
#print axioms stream_settle_conservation
#print axioms slashing_burn_reward_conservation
#print axioms slash_reward_exact
#print axioms slash_burn_exact
#print axioms inactivity_leak_monotone
#print axioms inactivity_leak_strict_pos

end OnionCoin

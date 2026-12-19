#!/usr/bin/env python3
"""OnionCoin executable behavioral oracle (UTXO_ONION_STREAM + Chrono-Bond BFT).

Reconstructed from AGENTS.md invariants with audit fixes F1-F9 applied:
- Zero external dependencies (Python 3.9+, real Ed25519 via ``_ed25519``).
- Zero wall-clock usage in consensus, expiry, quarantine, or refunds.
- Zero floating-point arithmetic in consensus, balances, weights, or leaks.
- Domain-separated, length-prefixed framing (``u32_be(len) || bytes``).
- 6 mandatory adversarial tests (test_1..test_6) + F1-F9 regression checks
  + explicit audit proving 0 onion hashes on ``SETTLE_COOP`` + benchmark.
"""

from __future__ import annotations

import hashlib
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import _ed25519  # noqa: E402

CHAIN_ID = b"onioncoin-devnet-v1"
MAX_STEPS_LIMIT = 4096
MIN_GRACE_WINDOW = 2

DOM_ONION_STEP = b"ONION_STEP_V1"
DOM_TX_SIGN = b"TX_SIGN_V1"
DOM_TX_HASH = b"TX_HASH_V1"
DOM_BFT_VOTE = b"BFT_FASTPATH_VOTE_V1"
DOM_VDF = b"VDF_MATURATION_V1"


class ProtocolError(ValueError):
    """Raised whenever a consensus or UTXO invariant is violated."""


# ---------------------------------------------------------------------------
# Canonical framing & crypto helpers (fix F9)
# ---------------------------------------------------------------------------

def _lp(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def domain_frame(domain: bytes, fields: List[bytes]) -> bytes:
    """Length-prefixed domain-separated encoding preventing framing collisions."""
    out = bytearray(_lp(domain))
    for item in fields:
        out.extend(_lp(item))
    return bytes(out)


def domain_hash(domain: bytes, fields: List[bytes]) -> bytes:
    return hashlib.sha256(domain_frame(domain, fields)).digest()


def _u64(val: int) -> bytes:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ProtocolError(f"inteiro sem sinal inválido: {val!r}")
    return struct.pack(">Q", val)


def _keypair(seed_byte: int) -> Tuple[bytes, bytes]:
    seed = hashlib.sha256(bytes([seed_byte]) + b"onioncoin-key").digest()
    return seed, _ed25519.public_key(seed)


def _sign(seed: bytes, msg: bytes) -> bytes:
    return _ed25519.sign(seed, msg)


def _verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    return len(pk) == 32 and len(sig) == 64 and _ed25519.verify(pk, msg, sig)


# ---------------------------------------------------------------------------
# Onion chain (fix F2: explicit H_0 -> H_N direction)
# ---------------------------------------------------------------------------

def onion_step(salt: bytes, payer_pk: bytes, payee_pk: bytes, step_index: int, prev_hash: bytes) -> bytes:
    return domain_hash(
        DOM_ONION_STEP,
        [salt, payer_pk, payee_pk, _u64(step_index), prev_hash],
    )


def build_onion_chain(secret: bytes, salt: bytes, payer_pk: bytes, payee_pk: bytes, max_steps: int) -> List[bytes]:
    if not (1 <= max_steps <= MAX_STEPS_LIMIT):
        raise ProtocolError(f"max_steps fora de [1, {MAX_STEPS_LIMIT}]")
    chain = [secret]
    cur = secret
    for k in range(1, max_steps + 1):
        cur = onion_step(salt, payer_pk, payee_pk, k, cur)
        chain.append(cur)
    return chain  # index 0 = secret, index max_steps = tip_hash


def verify_onion_claim(
    *,
    salt: bytes,
    payer_pk: bytes,
    payee_pk: bytes,
    max_steps: int,
    claimed_steps: int,
    preimage: bytes,
    tip_hash: bytes,
    hash_counter: List[int],
) -> bool:
    if not (0 <= claimed_steps <= max_steps):
        return False
    cur = preimage
    start = max_steps - claimed_steps + 1
    for k in range(start, max_steps + 1):
        cur = onion_step(salt, payer_pk, payee_pk, k, cur)
        hash_counter[0] += 1
    return cur == tip_hash


# ---------------------------------------------------------------------------
# Chrono-Bond BFT (fixes F5, F6, F7, F8)
# ---------------------------------------------------------------------------

def vdf_maturation_proof(validator_pk: bytes, bond_utxo_id: bytes, join_epoch: int, iterations: int) -> bytes:
    """Deterministic sequential VDF placeholder bound to (pk, utxo, epoch, iters)."""
    cur = domain_hash(DOM_VDF, [CHAIN_ID, validator_pk, bond_utxo_id, _u64(join_epoch), _u64(iterations)])
    for i in range(iterations):
        cur = domain_hash(DOM_VDF, [cur, _u64(i)])
    return cur


@dataclass
class Validator:
    pk: bytes
    bond: int
    active: bool = True
    unbonding: bool = False
    slashed: bool = False

    def effective_weight(self, required_bond: int) -> int:
        if not self.active or self.slashed:
            return 0
        # Fix F5: cap at required_bond (no plutocracy) and scale down with leak
        return min(self.bond, required_bond)


@dataclass
class EquivocationProof:
    validator_pk: bytes
    utxo_id: bytes
    tx1_hash: bytes
    sig1: bytes
    tx2_hash: bytes
    sig2: bytes


def vote_message(utxo_id: bytes, tx_hash: bytes) -> bytes:
    return domain_frame(DOM_BFT_VOTE, [CHAIN_ID, utxo_id, tx_hash])


@dataclass
class ChronoBondBFT:
    validators: Dict[bytes, Validator]
    required_bond: int = 10_000
    leak_trigger_rounds: int = 2
    leak_base_penalty: int = 500
    min_vdf_iterations: int = 8
    current_epoch: int = 0
    stalled_rounds: int = 0
    burned_supply: int = 0
    whistleblower_rewards: Dict[bytes, int] = field(default_factory=dict)
    slashed_events: int = 0

    def total_active_weight(self) -> int:
        return sum(v.effective_weight(self.required_bond) for v in self.validators.values())

    def quorum_weight(self) -> int:
        return (2 * self.total_active_weight()) // 3 + 1

    def register_validator(
        self,
        validator_pk: bytes,
        bond_utxo_id: bytes,
        bond: int,
        join_epoch: int,
        iterations: int,
        proof: bytes,
    ) -> None:
        if bond < self.required_bond:
            raise ProtocolError("fiança abaixo do mínimo required_bond")
        if iterations < self.min_vdf_iterations:
            raise ProtocolError("iterações VDF abaixo do mínimo")
        expected = vdf_maturation_proof(validator_pk, bond_utxo_id, join_epoch, iterations)
        if proof != expected:
            raise ProtocolError("prova VDF inválida ou de outro validador (proof stealing bloqueado)")
        if validator_pk in self.validators:
            raise ProtocolError("validador já registrado")
        self.validators[validator_pk] = Validator(pk=validator_pk, bond=bond, active=True)

    def advance_round(self, online_pks: List[bytes]) -> bool:
        """Advance logical epoch iff online_weight >= quorum_weight (no wall-clock)."""
        online_set = set(online_pks)
        online_weight = sum(
            self.validators[pk].effective_weight(self.required_bond)
            for pk in online_set
            if pk in self.validators
        )
        if online_weight >= self.quorum_weight() and self.total_active_weight() > 0:
            self.current_epoch += 1
            self.stalled_rounds = 0
            return True

        self.stalled_rounds += 1
        if self.stalled_rounds > self.leak_trigger_rounds:
            leak_age = self.stalled_rounds - self.leak_trigger_rounds
            raw_penalty = self.leak_base_penalty * (leak_age * leak_age)
            min_active_bond = self.required_bond // 10
            for pk, val in self.validators.items():
                if not val.active or val.slashed or pk in online_set:
                    continue
                # Fix F6: saturate at val.bond (prevents overflow / negative bond)
                penalty = val.bond if raw_penalty >= val.bond else raw_penalty
                val.bond -= penalty
                self.burned_supply += penalty
                if val.bond < min_active_bond:
                    val.active = False
        return False

    def slash_equivocation(self, proof: EquivocationProof, whistleblower_pk: bytes) -> Tuple[int, int]:
        val = self.validators.get(proof.validator_pk)
        if val is None or val.slashed:
            raise ProtocolError("validador inexistente ou já punido (replay bloqueado)")
        if not (val.active or val.unbonding):
            raise ProtocolError("validador fora do conjunto ativo/unbonding")
        if proof.tx1_hash == proof.tx2_hash:
            raise ProtocolError("equivocação exige tx1_hash != tx2_hash")
        m1 = vote_message(proof.utxo_id, proof.tx1_hash)
        m2 = vote_message(proof.utxo_id, proof.tx2_hash)
        if not (_verify(proof.validator_pk, m1, proof.sig1) and _verify(proof.validator_pk, m2, proof.sig2)):
            raise ProtocolError("assinatura de equivocação inválida")

        # Fix F7: exact integer conservation reward + burned == bond
        bond = val.bond
        reward = bond // 10
        burned = bond - reward
        val.bond = 0
        val.active = False
        val.unbonding = False
        val.slashed = True
        self.burned_supply += burned
        self.whistleblower_rewards[whistleblower_pk] = (
            self.whistleblower_rewards.get(whistleblower_pk, 0) + reward
        )
        self.slashed_events += 1
        return burned, reward


# ---------------------------------------------------------------------------
# UTXO_ONION_STREAM Ledger (fixes F1, F3, F4)
# ---------------------------------------------------------------------------

@dataclass
class OnionStream:
    utxo_id: bytes
    payer_pk: bytes
    payee_pk: bytes
    salt: bytes
    tip_hash: bytes
    step_value: int
    max_steps: int
    expiry_epoch: int
    grace_window: int
    spent: bool = False

    @property
    def total_locked(self) -> int:
        return self.step_value * self.max_steps


@dataclass
class Ledger:
    bft: ChronoBondBFT
    balances: Dict[bytes, int]
    genesis_supply: int
    streams: Dict[bytes, OnionStream] = field(default_factory=dict)
    onion_hashes_executed: int = 0
    _next_id: int = 1

    def total_supply_check(self) -> int:
        bal_sum = sum(self.balances.values())
        locked = sum(s.total_locked for s in self.streams.values() if not s.spent)
        bonds = sum(v.bond for v in self.bft.validators.values())
        rewards = sum(self.bft.whistleblower_rewards.values())
        return bal_sum + locked + bonds + rewards + self.bft.burned_supply

    def _sign_msg(self, tx_type: bytes, fields: List[bytes]) -> bytes:
        return domain_frame(DOM_TX_SIGN, [CHAIN_ID, tx_type] + fields)

    def simple_transfer(self, sender_pk: bytes, receiver_pk: bytes, amount: int, sig: bytes) -> bytes:
        if amount <= 0 or self.balances.get(sender_pk, 0) < amount:
            raise ProtocolError("saldo insuficiente ou valor inválido")
        msg = self._sign_msg(b"SIMPLE_TRANSFER", [sender_pk, receiver_pk, _u64(amount)])
        if not _verify(sender_pk, msg, sig):
            raise ProtocolError("assinatura inválida em SIMPLE_TRANSFER")
        self.balances[sender_pk] -= amount
        self.balances[receiver_pk] = self.balances.get(receiver_pk, 0) + amount
        return domain_hash(DOM_TX_HASH, [msg])

    def open_stream(
        self,
        payer_pk: bytes,
        payee_pk: bytes,
        salt: bytes,
        tip_hash: bytes,
        step_value: int,
        max_steps: int,
        expiry_epoch: int,
        grace_window: int,
        payer_sig: bytes,
    ) -> bytes:
        if step_value <= 0:
            raise ProtocolError("step_value deve ser positivo")
        if not (1 <= max_steps <= MAX_STEPS_LIMIT):
            raise ProtocolError("trava Anti-Hash-Bomb: max_steps > 4096")
        if grace_window < MIN_GRACE_WINDOW:
            raise ProtocolError("grace_window deve ser >= 2 épocas lógicas")
        if expiry_epoch <= self.bft.current_epoch:
            raise ProtocolError("expiry_epoch deve ser futuro")
        total = step_value * max_steps
        if self.balances.get(payer_pk, 0) < total:
            raise ProtocolError("saldo insuficiente para abrir stream")
        msg = self._sign_msg(
            b"OPEN_STREAM",
            [payer_pk, payee_pk, salt, tip_hash, _u64(step_value), _u64(max_steps), _u64(expiry_epoch), _u64(grace_window)],
        )
        if not _verify(payer_pk, msg, payer_sig):
            raise ProtocolError("assinatura inválida em OPEN_STREAM")
        utxo_id = domain_hash(DOM_TX_HASH, [msg, _u64(self._next_id)])
        self._next_id += 1
        self.balances[payer_pk] -= total
        self.streams[utxo_id] = OnionStream(
            utxo_id=utxo_id,
            payer_pk=payer_pk,
            payee_pk=payee_pk,
            salt=salt,
            tip_hash=tip_hash,
            step_value=step_value,
            max_steps=max_steps,
            expiry_epoch=expiry_epoch,
            grace_window=grace_window,
        )
        return utxo_id

    def settle_payee(
        self,
        utxo_id: bytes,
        claimed_steps: int,
        preimage: bytes,
        payee_sig: bytes,
        recipient_override: Optional[bytes] = None,
    ) -> Tuple[int, int]:
        stream = self.streams.get(utxo_id)
        if stream is None or stream.spent:
            raise ProtocolError("stream inexistente ou já gasto")
        if recipient_override is not None and recipient_override != stream.payee_pk:
            raise ProtocolError("SETTLE_PAYEE proíbe redirecionamento de destinatário")
        if not (0 <= claimed_steps <= stream.max_steps):
            raise ProtocolError("claimed_steps fora dos limites")
        payout = claimed_steps * stream.step_value
        change = stream.total_locked - payout
        msg = self._sign_msg(
            b"SETTLE_PAYEE",
            [utxo_id, _u64(claimed_steps), _u64(payout), _u64(change), stream.payee_pk, stream.payer_pk],
        )
        if not _verify(stream.payee_pk, msg, payee_sig):
            raise ProtocolError("SETTLE_PAYEE exige assinatura válida de payee_pk")
        counter = [0]
        ok = verify_onion_claim(
            salt=stream.salt,
            payer_pk=stream.payer_pk,
            payee_pk=stream.payee_pk,
            max_steps=stream.max_steps,
            claimed_steps=claimed_steps,
            preimage=preimage,
            tip_hash=stream.tip_hash,
            hash_counter=counter,
        )
        self.onion_hashes_executed += counter[0]
        if not ok:
            raise ProtocolError("prova de pré-imagem da cebola inválida")
        stream.spent = True
        self.balances[stream.payee_pk] = self.balances.get(stream.payee_pk, 0) + payout
        self.balances[stream.payer_pk] = self.balances.get(stream.payer_pk, 0) + change
        return payout, change

    def settle_coop(
        self,
        utxo_id: bytes,
        payout: int,
        change: int,
        payer_sig: bytes,
        payee_sig: bytes,
    ) -> Tuple[int, int]:
        stream = self.streams.get(utxo_id)
        if stream is None or stream.spent:
            raise ProtocolError("stream inexistente ou já gasto")
        if payout < 0 or change < 0 or payout + change != stream.total_locked:
            raise ProtocolError("SETTLE_COOP viola conservação exata de valor")
        msg = self._sign_msg(
            b"SETTLE_COOP",
            [utxo_id, _u64(payout), _u64(change), stream.payee_pk, stream.payer_pk],
        )
        if not (_verify(stream.payer_pk, msg, payer_sig) and _verify(stream.payee_pk, msg, payee_sig)):
            raise ProtocolError("SETTLE_COOP exige assinaturas válidas de payer_pk e payee_pk")
        # Strictly O(1): 0 onion hashes executed!
        stream.spent = True
        self.balances[stream.payee_pk] = self.balances.get(stream.payee_pk, 0) + payout
        self.balances[stream.payer_pk] = self.balances.get(stream.payer_pk, 0) + change
        return payout, change

    def refund_payer(self, utxo_id: bytes, payer_sig: bytes) -> int:
        stream = self.streams.get(utxo_id)
        if stream is None or stream.spent:
            raise ProtocolError("stream inexistente ou já gasto")
        if self.bft.current_epoch < stream.expiry_epoch + stream.grace_window:
            raise ProtocolError("REFUND_PAYER bloqueado antes de expiry_epoch + grace_window")
        msg = self._sign_msg(b"REFUND_PAYER", [utxo_id, stream.payer_pk, _u64(stream.total_locked)])
        if not _verify(stream.payer_pk, msg, payer_sig):
            raise ProtocolError("assinatura inválida em REFUND_PAYER")
        stream.spent = True
        self.balances[stream.payer_pk] = self.balances.get(stream.payer_pk, 0) + stream.total_locked
        return stream.total_locked


# ---------------------------------------------------------------------------
# Test harness: 6 mandatory adversarial tests + F1-F9 checks + benchmark
# ---------------------------------------------------------------------------

def _make_world():
    v_keys = [_keypair(i) for i in range(1, 5)]
    vals = {pk: Validator(pk=pk, bond=10_000) for _, pk in v_keys}
    bft = ChronoBondBFT(validators=vals)
    payer_sk, payer_pk = _keypair(10)
    payee_sk, payee_pk = _keypair(11)
    wb_sk, wb_pk = _keypair(12)
    balances = {payer_pk: 100_000, payee_pk: 0, wb_pk: 0}
    genesis = sum(balances.values()) + sum(v.bond for v in vals.values())
    ledger = Ledger(bft=bft, balances=balances, genesis_supply=genesis)
    return v_keys, bft, ledger, (payer_sk, payer_pk), (payee_sk, payee_pk), (wb_sk, wb_pk)


def _open(ledger, payer_sk, payer_pk, payee_pk, step_value=10, max_steps=16, expiry=5, grace=2, salt=b"s" * 32):
    secret = hashlib.sha256(b"onion-secret" + salt).digest()
    chain = build_onion_chain(secret, salt, payer_pk, payee_pk, max_steps)
    tip = chain[-1]
    msg = ledger._sign_msg(
        b"OPEN_STREAM",
        [payer_pk, payee_pk, salt, tip, _u64(step_value), _u64(max_steps), _u64(expiry), _u64(grace)],
    )
    uid = ledger.open_stream(payer_pk, payee_pk, salt, tip, step_value, max_steps, expiry, grace, _sign(payer_sk, msg))
    return uid, chain


def _must_fail(fn, label: str) -> None:
    try:
        fn()
    except ProtocolError:
        return
    raise AssertionError(f"esperava ProtocolError em: {label}")


def test_1_anti_hash_bomb_and_coop_zero_hashes():
    _, _, ledger, (psk, ppk), (qsk, qpk), _ = _make_world()
    _must_fail(
        lambda: _open(ledger, psk, ppk, qpk, max_steps=4097),
        "max_steps > 4096",
    )
    uid, _ = _open(ledger, psk, ppk, qpk, step_value=5, max_steps=100)
    before = ledger.onion_hashes_executed
    msg = ledger._sign_msg(b"SETTLE_COOP", [uid, _u64(300), _u64(200), qpk, ppk])
    ledger.settle_coop(uid, 300, 200, _sign(psk, msg), _sign(qsk, msg))
    assert ledger.onion_hashes_executed - before == 0, "SETTLE_COOP deve executar EXATAMENTE 0 hashes"
    assert ledger.total_supply_check() == ledger.genesis_supply


def test_2_front_running_and_redirect_blocked():
    _, _, ledger, (psk, ppk), (qsk, qpk), (_, wbpk) = _make_world()
    uid, chain = _open(ledger, psk, ppk, qpk, max_steps=10, step_value=10)
    claimed = 6
    msg = ledger._sign_msg(b"SETTLE_PAYEE", [uid, _u64(claimed), _u64(60), _u64(40), qpk, ppk])
    # Payer trying to close with payer_sig must fail
    _must_fail(
        lambda: ledger.settle_payee(uid, claimed, chain[10 - claimed], _sign(psk, msg)),
        "pagador fechando stream",
    )
    # Redirecting payout must fail
    _must_fail(
        lambda: ledger.settle_payee(uid, claimed, chain[10 - claimed], _sign(qsk, msg), recipient_override=wbpk),
        "redirecionamento de destinatário",
    )
    payout, change = ledger.settle_payee(uid, claimed, chain[10 - claimed], _sign(qsk, msg))
    assert (payout, change) == (60, 40)
    assert ledger.total_supply_check() == ledger.genesis_supply


def test_3_refund_logical_clock_and_grace_window():
    _, bft, ledger, (psk, ppk), (_, qpk), _ = _make_world()
    v_pks = list(bft.validators.keys())
    uid, _ = _open(ledger, psk, ppk, qpk, expiry=3, grace=2)
    msg = ledger._sign_msg(b"REFUND_PAYER", [uid, ppk, _u64(160)])
    # Advance to epoch 4 (< 3 + 2 = 5)
    for _ in range(4):
        assert bft.advance_round(v_pks)
    _must_fail(lambda: ledger.refund_payer(uid, _sign(psk, msg)), "reembolso antes da graça")
    assert bft.advance_round(v_pks)  # epoch 5
    assert ledger.refund_payer(uid, _sign(psk, msg)) == 160
    assert ledger.total_supply_check() == ledger.genesis_supply


def test_4_accountable_safety_slashing_and_replay_block():
    v_keys, bft, ledger, _, _, (_, wbpk) = _make_world()
    v0_sk, v0_pk = v_keys[0]
    uid = b"u" * 32
    t1, t2 = b"1" * 32, b"2" * 32
    proof = EquivocationProof(
        v0_pk, uid, t1, _sign(v0_sk, vote_message(uid, t1)), t2, _sign(v0_sk, vote_message(uid, t2))
    )
    burned, reward = bft.slash_equivocation(proof, wbpk)
    assert (burned, reward) == (9_000, 1_000)
    assert bft.validators[v0_pk].slashed and not bft.validators[v0_pk].active
    assert bft.validators[v0_pk].bond == 0
    _must_fail(lambda: bft.slash_equivocation(proof, wbpk), "replay de slashing")
    assert ledger.total_supply_check() == ledger.genesis_supply


def test_5_quadratic_inactivity_leak_and_quorum_recovery():
    v_keys, bft, ledger, _, _, _ = _make_world()
    online = [pk for _, pk in v_keys[:2]]  # only 50% online (< 2/3)
    epoch0 = bft.current_epoch
    recovered = False
    for _ in range(25):
        if bft.advance_round(online):
            recovered = True
            break
    assert recovered and bft.current_epoch == epoch0 + 1
    assert bft.burned_supply > 0
    for _, pk in v_keys[:2]:
        assert bft.validators[pk].bond == 10_000  # online nodes never penalized
    for _, pk in v_keys[2:]:
        assert bft.validators[pk].bond < 10_000  # offline nodes penalized by quadratic leak
    # Continue stalling with 0 online nodes to verify ejection below required_bond // 10
    for _ in range(10):
        bft.advance_round([])
    assert all(not v.active for v in bft.validators.values())
    assert ledger.total_supply_check() == ledger.genesis_supply


def test_6_domain_framing_vdf_binding_and_coop_replay_block():
    v_keys, bft, ledger, (psk, ppk), (qsk, qpk), _ = _make_world()
    # F9: framing collision prevented
    assert domain_hash(DOM_TX_HASH, [b"ab", b"c"]) != domain_hash(DOM_TX_HASH, [b"a", b"bc"])
    # F8: VDF proof stealing blocked
    _, new_pk = _keypair(99)
    _, thief_pk = _keypair(100)
    stolen = vdf_maturation_proof(new_pk, b"b" * 32, 0, 8)
    _must_fail(
        lambda: bft.register_validator(thief_pk, b"b" * 32, 10_000, 0, 8, stolen),
        "VDF proof stealing",
    )
    # F3: SETTLE_COOP replay across two streams blocked
    uid1, _ = _open(ledger, psk, ppk, qpk, salt=b"1" * 32)
    uid2, _ = _open(ledger, psk, ppk, qpk, salt=b"2" * 32)
    msg1 = ledger._sign_msg(b"SETTLE_COOP", [uid1, _u64(100), _u64(60), qpk, ppk])
    s1_p, s1_q = _sign(psk, msg1), _sign(qsk, msg1)
    ledger.settle_coop(uid1, 100, 60, s1_p, s1_q)
    _must_fail(lambda: ledger.settle_coop(uid2, 100, 60, s1_p, s1_q), "replay SETTLE_COOP")
    # F7: exact conservation for non-multiple-of-10 bond
    v0_sk, v0_pk = v_keys[0]
    bft.validators[v0_pk].bond = 10_007
    ledger.genesis_supply += 7
    p = EquivocationProof(
        v0_pk, b"z" * 32, b"a" * 32, _sign(v0_sk, vote_message(b"z" * 32, b"a" * 32)),
        b"b" * 32, _sign(v0_sk, vote_message(b"z" * 32, b"b" * 32)),
    )
    burned, reward = bft.slash_equivocation(p, qpk)
    assert burned + reward == 10_007
    assert ledger.total_supply_check() == ledger.genesis_supply


def run_benchmark(iterations: int = 200) -> dict:
    secret = hashlib.sha256(b"bench").digest()
    salt = b"b" * 32
    _, ppk = _keypair(20)
    _, qpk = _keypair(21)
    t0 = time.perf_counter()
    chain = build_onion_chain(secret, salt, ppk, qpk, iterations)
    t_gen = time.perf_counter() - t0
    counter = [0]
    t1 = time.perf_counter()
    assert verify_onion_claim(
        salt=salt, payer_pk=ppk, payee_pk=qpk, max_steps=iterations,
        claimed_steps=iterations, preimage=chain[0], tip_hash=chain[-1], hash_counter=counter,
    )
    t_ver = time.perf_counter() - t1
    return {
        "steps": iterations,
        "gen_ms": round(t_gen * 1000, 3),
        "verify_ms": round(t_ver * 1000, 3),
        "onion_steps_per_s": int(iterations / max(t_ver, 1e-9)),
    }


def main() -> int:
    tests = [
        ("test_1_anti_hash_bomb_and_coop_zero_hashes", test_1_anti_hash_bomb_and_coop_zero_hashes),
        ("test_2_front_running_and_redirect_blocked", test_2_front_running_and_redirect_blocked),
        ("test_3_refund_logical_clock_and_grace_window", test_3_refund_logical_clock_and_grace_window),
        ("test_4_accountable_safety_slashing_and_replay_block", test_4_accountable_safety_slashing_and_replay_block),
        ("test_5_quadratic_inactivity_leak_and_quorum_recovery", test_5_quadratic_inactivity_leak_and_quorum_recovery),
        ("test_6_domain_framing_vdf_binding_and_coop_replay_block", test_6_domain_framing_vdf_binding_and_coop_replay_block),
    ]
    for name, fn in tests:
        fn()
        print(f"[OK] {name}")
    bench = run_benchmark()
    print(f"[BENCH] steps={bench['steps']} gen={bench['gen_ms']}ms verify={bench['verify_ms']}ms "
          f"throughput={bench['onion_steps_per_s']} onion_steps/s")
    print(f"[OK] {len(tests)}/{len(tests)} testes adversariais passaram.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

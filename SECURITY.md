# Security Policy / Política de Segurança

## Scope & Honest Status / Escopo e Estado Real

**OnionCoin** (`UTXO_ONION_STREAM` + `Chrono-Bond BFT`) is an experimental
protocol implementation and devnet node. Although it uses real cryptographic
primitives (`blake3`, BIP-340 Schnorr via `k256` in Rust, and Ed25519 in the
Python behavioral oracle) and checked integer arithmetic (`checked_*`), it has
**not** undergone an independent external security audit and must **not** be
used with real funds in production.

O **OnionCoin** (`UTXO_ONION_STREAM` + `Chrono-Bond BFT`) é uma implementação
experimental e nó de devnet. Embora utilize primitivas criptográficas reais
(`blake3`, Schnorr/BIP-340 via `k256` em Rust e Ed25519 no oráculo Python) e
aritmética inteira checada (`checked_*`), **não** passou por auditoria externa
independente e **não** deve custodiar fundos reais em produção.

## Protocol Invariants / Invariantes Críticas

Any change that violates [AGENTS.md](AGENTS.md) — including post-genesis
inflation, compounding bond weight, wall-clock timestamps in consensus,
floating-point arithmetic in state transitions, or missing domain-separated
length-prefixed framing — is treated as a critical security vulnerability.

## Reporting a Vulnerability / Como Reportar Falhas

- Do **not** publish active exploits in public issues.
- Use GitHub **Private Vulnerability Reporting** ("Report a vulnerability" in
  the **Security** tab of this repository) with a deterministic reproduction
  test case (`crates/onion-core/tests/` or `reference/onion_bft_prototype_v2.py`).

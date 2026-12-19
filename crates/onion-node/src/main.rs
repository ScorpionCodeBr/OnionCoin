//! Executable CLI (`onioncoin`) demonstrating a real end-to-end devnet session
//! and emitting a canonical self-hashed JSON receipt (`onioncoin-session-v1`)
//! verifiable offline by `cypherverify` and `onioncoin verify-receipt`.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use onion_core::{
    build_onion_chain, vdf_maturation_proof, vote_message, ChronoBondBFT, Ledger, OnionError,
    QuorumCertificate, Validator,
};
use onion_crypto::{derive_keypair, domain_hash, sign, PubKey32, SigningKey, DOM_TX_HASH};
use onion_node::{FastPathVote, VoteOutcome, VoteRouter};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const SESSION_SCHEMA: &str = "onioncoin-session-v1";

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Canonical JSON encoder matching Python `json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))`.
/// `serde_json::Map` without `preserve_order` is backed by `BTreeMap`, so keys are sorted lexicographically.
fn canonical_json_bytes(val: &Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(val).map_err(|e| format!("falha ao serializar JSON canônico: {e}"))
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

fn attach_self_sha256(mut obj: Map<String, Value>) -> Result<Value, String> {
    obj.remove("sha256");
    let canonical = canonical_json_bytes(&Value::Object(obj.clone()))?;
    let digest = sha256_hex(&canonical);
    obj.insert("sha256".to_string(), Value::String(digest));
    Ok(Value::Object(obj))
}

fn verify_self_sha256(path: &PathBuf) -> Result<(String, String), String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("erro lendo {}: {e}", path.display()))?;
    let parsed: Value =
        serde_json::from_str(&raw).map_err(|e| format!("JSON inválido em {}: {e}", path.display()))?;
    let Value::Object(mut obj) = parsed else {
        return Err("raiz JSON deve ser um objeto".to_string());
    };
    let Some(Value::String(declared)) = obj.remove("sha256") else {
        return Err("campo sha256 ausente".to_string());
    };
    let schema = obj
        .get("schema")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let actual = sha256_hex(&canonical_json_bytes(&Value::Object(obj))?);
    if actual != declared.to_lowercase() {
        return Err(format!("sha256 DIVERGENTE: esperado {declared}, calculado {actual}"));
    }
    Ok((schema, actual))
}

fn kp(tag: u8) -> Result<(SigningKey, PubKey32), String> {
    let mut seed = [0u8; 32];
    seed[0] = tag;
    seed[15] = 0xC0;
    seed[31] = 0x5A;
    derive_keypair(&seed).map_err(|e| e.to_string())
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
    // 1. Bootstrap 3 genesis validators + register a 4th via real VDF maturation proof.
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

    // Accounts: AI Agent Alpha (payer), AI Provider Beta (payee), Whistleblower Gamma.
    let payer = kp(10)?;
    let payee = kp(11)?;
    let whistleblower = kp(12)?;

    let mut balances = BTreeMap::new();
    balances.insert(payer.1, 100_000);
    balances.insert(payee.1, 0);
    balances.insert(whistleblower.1, 0);

    let mut ledger = Ledger::new(bft, balances).map_err(|e| e.to_string())?;
    let router = VoteRouter::new();

    // 2. Simple P2P transfer + 1-RTT Fast-Path Quorum Certificate.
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

    // 3. Stream #1: AI token inference micropayment settled unilaterally via SETTLE_PAYEE.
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

    // 4. Stream #2: Cooperative close SETTLE_COOP with strictly 0 onion hashes on-chain.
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

    // 5. Validator #4 equivocates on Fast-Path -> Router catches it -> Slow-Path slashes (90% burned, 10% reward).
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

    // 6. Advance logical epoch with the 3 honest validators (30_000 >= quorum 20_001).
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

    let Value::Object(root) = json!({
        "schema": SESSION_SCHEMA,
        "chain_id": "onioncoin-devnet-v1",
        "logical_epoch": ledger.bft.current_epoch,
        "supply": {
            "genesis_supply": ledger.genesis_supply,
            "accounted_supply": supply_check,
            "burned_supply": ledger.bft.burned_supply,
            "conservation_ok": supply_check == ledger.genesis_supply,
        },
        "balances": {
            "payer_alpha": ledger.balances.get(&payer.1).copied().unwrap_or(0),
            "payee_beta": ledger.balances.get(&payee.1).copied().unwrap_or(0),
            "whistleblower_gamma_reward": whistleblower_reward,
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

    attach_self_sha256(root)
}

fn print_usage() {
    eprintln!(
        "Uso:\n  onioncoin simulate [--steps N] [--claimed M] [--out ARQUIVO.json]\n  onioncoin verify-receipt ARQUIVO.json"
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
            match run_devnet_simulation(steps, claimed).await {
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
                        println!(
                            "[OK] Sessão devnet OnionCoin gravada em {} | sha256={sha}",
                            p.display()
                        );
                    } else {
                        print!("{pretty}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Erro na simulação: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "verify-receipt" if args.len() == 2 => {
            let path = PathBuf::from(&args[1]);
            match verify_self_sha256(&path) {
                Ok((schema, digest)) => {
                    println!("[OK] ({schema}) recibo SHA-256 íntegro: {digest}");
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

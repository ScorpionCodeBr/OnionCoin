//! Atomic, self-hashed disk persistence for [`Ledger`] (`onioncoin-state-v1`).
//!
//! Snapshots follow the exact same canonical JSON + `sha256` contract as the
//! rest of the ScorpionCodeBr ecosystem (`cypherverify` verifies any snapshot
//! file out-of-the-box). Writes use a temporary sibling file + `fs::rename`
//! so crashes never leave half-written state, and loading refuses any file
//! whose `sha256` or native/multi-asset supply conservation fails.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use onion_core::{ChronoBondBFT, Ledger, OnionError, OnionStream, Validator, NATIVE_ASSET_ID};
use onion_crypto::{Hash32, PubKey32};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const STATE_SCHEMA: &str = "onioncoin-state-v1";

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("erro de I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON inválido: {0}")]
    Json(#[from] serde_json::Error),
    #[error("hex inválido em {0}")]
    InvalidHex(&'static str),
    #[error("schema inválido: esperado {STATE_SCHEMA}, recebido {0}")]
    InvalidSchema(String),
    #[error("campo sha256 ausente no snapshot")]
    MissingHash,
    #[error("sha256 DIVERGENTE no snapshot (esperado {expected}, calculado {actual})")]
    HashMismatch { expected: String, actual: String },
    #[error("invariante de protocolo violada ao restaurar estado: {0}")]
    Protocol(#[from] OnionError),
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn hex_decode_fixed<const N: usize>(s: &str, field: &'static str) -> Result<[u8; N], StoreError> {
    let clean = s.trim();
    if clean.len() != N * 2 {
        return Err(StoreError::InvalidHex(field));
    }
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| StoreError::InvalidHex(field))?;
    }
    Ok(out)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&Sha256::digest(data))
}

/// Attach a canonical `sha256` field (computed over the object without `sha256`,
/// keys sorted lexicographically via `serde_json::Map`'s `BTreeMap`).
pub fn attach_canonical_sha256(mut obj: Map<String, Value>) -> Result<Value, StoreError> {
    obj.remove("sha256");
    let canonical = serde_json::to_vec(&Value::Object(obj.clone()))?;
    let digest = sha256_hex(&canonical);
    obj.insert("sha256".to_string(), Value::String(digest));
    Ok(Value::Object(obj))
}

/// Verify and strip the top-level `sha256` from a JSON object.
pub fn verify_canonical_sha256(raw_text: &str) -> Result<(Map<String, Value>, String), StoreError> {
    let parsed: Value = serde_json::from_str(raw_text)?;
    let Value::Object(mut obj) = parsed else {
        return Err(StoreError::InvalidSchema("non-object".to_string()));
    };
    let Some(Value::String(declared)) = obj.remove("sha256") else {
        return Err(StoreError::MissingHash);
    };
    let actual = sha256_hex(&serde_json::to_vec(&Value::Object(obj.clone()))?);
    if actual != declared.to_lowercase() {
        return Err(StoreError::HashMismatch {
            expected: declared,
            actual,
        });
    }
    Ok((obj, actual))
}

fn default_native_asset_hex() -> String {
    hex_encode(&NATIVE_ASSET_ID)
}

fn default_tokens_per_step() -> u64 {
    1
}

#[derive(Debug, Serialize, Deserialize)]
struct ValidatorDto {
    pk: String,
    bond: u64,
    active: bool,
    unbonding: bool,
    slashed: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct StreamDto {
    utxo_id: String,
    payer_pk: String,
    payee_pk: String,
    #[serde(default = "default_native_asset_hex")]
    asset_id: String,
    salt: String,
    tip_hash: String,
    step_value: u64,
    max_steps: u64,
    #[serde(default = "default_tokens_per_step")]
    tokens_per_step: u64,
    expiry_epoch: u64,
    grace_window: u64,
    spent: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct AssetBalanceDto {
    asset_id: String,
    owner_pk: String,
    amount: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct SnapshotCoreDto {
    schema: String,
    genesis_supply: u64,
    onion_hashes_executed: u64,
    next_id: u64,
    bft: BftDto,
    balances: BTreeMap<String, u64>,
    #[serde(default)]
    asset_supplies: BTreeMap<String, u64>,
    #[serde(default)]
    asset_balances: Vec<AssetBalanceDto>,
    streams: Vec<StreamDto>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BftDto {
    required_bond: u64,
    leak_trigger_rounds: u64,
    leak_base_penalty: u64,
    min_vdf_iterations: u64,
    current_epoch: u64,
    stalled_rounds: u64,
    burned_supply: u64,
    #[serde(default)]
    pending_fee_pool: u64,
    slashed_events: u64,
    validators: Vec<ValidatorDto>,
    whistleblower_rewards: BTreeMap<String, u64>,
    #[serde(default)]
    validator_fee_rewards: BTreeMap<String, u64>,
}

/// Atomically persist `ledger` to `path` as a self-hashed `onioncoin-state-v1` JSON document.
pub fn save_ledger_atomic(path: &Path, ledger: &Ledger) -> Result<String, StoreError> {
    let validators = ledger
        .bft
        .validators
        .values()
        .map(|v| ValidatorDto {
            pk: hex_encode(&v.pk),
            bond: v.bond,
            active: v.active,
            unbonding: v.unbonding,
            slashed: v.slashed,
        })
        .collect();
    let rewards = ledger
        .bft
        .whistleblower_rewards
        .iter()
        .map(|(k, v)| (hex_encode(k), *v))
        .collect();
    let fee_rewards = ledger
        .bft
        .validator_fee_rewards
        .iter()
        .map(|(k, v)| (hex_encode(k), *v))
        .collect();
    let balances = ledger
        .balances
        .iter()
        .map(|(k, v)| (hex_encode(k), *v))
        .collect();
    let asset_supplies = ledger
        .asset_supplies
        .iter()
        .map(|(k, v)| (hex_encode(k), *v))
        .collect();
    let asset_balances = ledger
        .asset_balances
        .iter()
        .map(|((aid, pk), amount)| AssetBalanceDto {
            asset_id: hex_encode(aid),
            owner_pk: hex_encode(pk),
            amount: *amount,
        })
        .collect();
    let streams = ledger
        .streams
        .values()
        .map(|s| StreamDto {
            utxo_id: hex_encode(&s.utxo_id),
            payer_pk: hex_encode(&s.payer_pk),
            payee_pk: hex_encode(&s.payee_pk),
            asset_id: hex_encode(&s.asset_id),
            salt: hex_encode(&s.salt),
            tip_hash: hex_encode(&s.tip_hash),
            step_value: s.step_value,
            max_steps: s.max_steps,
            tokens_per_step: s.tokens_per_step,
            expiry_epoch: s.expiry_epoch,
            grace_window: s.grace_window,
            spent: s.spent,
        })
        .collect();

    let dto = SnapshotCoreDto {
        schema: STATE_SCHEMA.to_string(),
        genesis_supply: ledger.genesis_supply,
        onion_hashes_executed: ledger.onion_hashes_executed,
        next_id: ledger.next_id(),
        bft: BftDto {
            required_bond: ledger.bft.required_bond,
            leak_trigger_rounds: ledger.bft.leak_trigger_rounds,
            leak_base_penalty: ledger.bft.leak_base_penalty,
            min_vdf_iterations: ledger.bft.min_vdf_iterations,
            current_epoch: ledger.bft.current_epoch,
            stalled_rounds: ledger.bft.stalled_rounds,
            burned_supply: ledger.bft.burned_supply,
            pending_fee_pool: ledger.bft.pending_fee_pool,
            slashed_events: ledger.bft.slashed_events,
            validators,
            whistleblower_rewards: rewards,
            validator_fee_rewards: fee_rewards,
        },
        balances,
        asset_supplies,
        asset_balances,
        streams,
    };

    let Value::Object(map) = serde_json::to_value(&dto)? else {
        unreachable!("SnapshotCoreDto serializes as a JSON object");
    };
    let signed_doc = attach_canonical_sha256(map)?;
    let sha = signed_doc
        .get("sha256")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("json.tmp");
    let pretty = format!("{}\n", serde_json::to_string_pretty(&signed_doc)?);
    fs::write(&tmp, pretty)?;
    fs::rename(&tmp, path)?;
    Ok(sha)
}

/// Load a persisted `onioncoin-state-v1` file, verifying `sha256` and exact conservation of ALL assets.
pub fn load_ledger_verified(path: &Path) -> Result<(Ledger, String), StoreError> {
    let raw = fs::read_to_string(path)?;
    let (obj, sha) = verify_canonical_sha256(&raw)?;
    let dto: SnapshotCoreDto = serde_json::from_value(Value::Object(obj))?;
    if dto.schema != STATE_SCHEMA {
        return Err(StoreError::InvalidSchema(dto.schema));
    }

    let mut validators = BTreeMap::new();
    for v in dto.bft.validators {
        let pk: PubKey32 = hex_decode_fixed(&v.pk, "validator.pk")?;
        validators.insert(
            pk,
            Validator {
                pk,
                bond: v.bond,
                active: v.active,
                unbonding: v.unbonding,
                slashed: v.slashed,
            },
        );
    }
    let mut rewards = BTreeMap::new();
    for (k, val) in dto.bft.whistleblower_rewards {
        rewards.insert(hex_decode_fixed(&k, "whistleblower.pk")?, val);
    }
    let mut fee_rewards = BTreeMap::new();
    for (k, val) in dto.bft.validator_fee_rewards {
        fee_rewards.insert(hex_decode_fixed(&k, "validator_fee.pk")?, val);
    }
    let bft = ChronoBondBFT {
        validators,
        required_bond: dto.bft.required_bond,
        leak_trigger_rounds: dto.bft.leak_trigger_rounds,
        leak_base_penalty: dto.bft.leak_base_penalty,
        min_vdf_iterations: dto.bft.min_vdf_iterations,
        current_epoch: dto.bft.current_epoch,
        stalled_rounds: dto.bft.stalled_rounds,
        burned_supply: dto.bft.burned_supply,
        whistleblower_rewards: rewards,
        validator_fee_rewards: fee_rewards,
        pending_fee_pool: dto.bft.pending_fee_pool,
        slashed_events: dto.bft.slashed_events,
    };

    let mut balances = BTreeMap::new();
    for (k, val) in dto.balances {
        balances.insert(hex_decode_fixed(&k, "balance.pk")?, val);
    }
    let mut asset_supplies = BTreeMap::new();
    for (k, val) in dto.asset_supplies {
        asset_supplies.insert(hex_decode_fixed(&k, "asset_supply.id")?, val);
    }
    let mut asset_balances = BTreeMap::new();
    for item in dto.asset_balances {
        let aid: Hash32 = hex_decode_fixed(&item.asset_id, "asset_balance.asset_id")?;
        let pk: PubKey32 = hex_decode_fixed(&item.owner_pk, "asset_balance.owner_pk")?;
        asset_balances.insert((aid, pk), item.amount);
    }
    let mut streams = BTreeMap::new();
    for s in dto.streams {
        let utxo_id: Hash32 = hex_decode_fixed(&s.utxo_id, "stream.utxo_id")?;
        streams.insert(
            utxo_id,
            OnionStream {
                utxo_id,
                payer_pk: hex_decode_fixed(&s.payer_pk, "stream.payer_pk")?,
                payee_pk: hex_decode_fixed(&s.payee_pk, "stream.payee_pk")?,
                asset_id: hex_decode_fixed(&s.asset_id, "stream.asset_id")?,
                salt: hex_decode_fixed(&s.salt, "stream.salt")?,
                tip_hash: hex_decode_fixed(&s.tip_hash, "stream.tip_hash")?,
                step_value: s.step_value,
                max_steps: s.max_steps,
                tokens_per_step: s.tokens_per_step,
                expiry_epoch: s.expiry_epoch,
                grace_window: s.grace_window,
                spent: s.spent,
            },
        );
    }

    let ledger = Ledger::restore_multi_asset(
        bft,
        balances,
        dto.genesis_supply,
        asset_balances,
        asset_supplies,
        streams,
        dto.onion_hashes_executed,
        dto.next_id,
    )?;
    Ok((ledger, sha))
}

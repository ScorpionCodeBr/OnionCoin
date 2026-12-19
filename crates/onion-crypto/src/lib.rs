//! Domain-separated length-prefixed BLAKE3 hashing and BIP-340 Schnorr signatures.
//!
//! No `unsafe`, no floating-point arithmetic, and no panics (`unwrap`/`expect`)
//! on verification paths.

use k256::schnorr::signature::{Signer, Verifier};
pub use k256::schnorr::SigningKey;
use k256::schnorr::{Signature, VerifyingKey};
use thiserror::Error;

pub const DOM_ONION_STEP: &[u8] = b"ONION_STEP_V1";
pub const DOM_TX_SIGN: &[u8] = b"TX_SIGN_V1";
pub const DOM_TX_HASH: &[u8] = b"TX_HASH_V1";
pub const DOM_BFT_VOTE: &[u8] = b"BFT_FASTPATH_VOTE_V1";
pub const DOM_VDF: &[u8] = b"VDF_MATURATION_V1";

pub type Hash32 = [u8; 32];
pub type PubKey32 = [u8; 32];
pub type Sig64 = [u8; 64];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("chave secreta inválida")]
    InvalidSecretKey,
    #[error("chave pública BIP-340 inválida")]
    InvalidPublicKey,
    #[error("assinatura BIP-340 inválida")]
    InvalidSignature,
    #[error("campo excede u32::MAX no framing canônico")]
    FieldTooLarge,
}

/// Encode a domain tag and variable-length fields using `u32_be(len) || bytes`.
///
/// Prevents framing collisions such as `("ab", "c") == ("a", "bc")` (audit fix F9).
pub fn domain_frame(domain: &[u8], fields: &[&[u8]]) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(
        4usize
            .saturating_add(domain.len())
            .saturating_add(fields.iter().map(|f| 4usize.saturating_add(f.len())).sum::<usize>()),
    );
    push_lp(&mut out, domain)?;
    for f in fields {
        push_lp(&mut out, f)?;
    }
    Ok(out)
}

fn push_lp(out: &mut Vec<u8>, data: &[u8]) -> Result<(), CryptoError> {
    let len = u32::try_from(data.len()).map_err(|_| CryptoError::FieldTooLarge)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// Compute a 32-byte BLAKE3 digest over [`domain_frame`].
pub fn domain_hash(domain: &[u8], fields: &[&[u8]]) -> Result<Hash32, CryptoError> {
    let framed = domain_frame(domain, fields)?;
    Ok(*blake3::hash(&framed).as_bytes())
}

/// Deterministic keypair derivation for tests, benchmarks, and simulations.
pub fn derive_keypair(seed_bytes: &[u8; 32]) -> Result<(SigningKey, PubKey32), CryptoError> {
    let sk = SigningKey::from_bytes(seed_bytes).map_err(|_| CryptoError::InvalidSecretKey)?;
    let pk_bytes: [u8; 32] = sk.verifying_key().to_bytes().into();
    Ok((sk, pk_bytes))
}

/// Sign `msg` using BIP-340 Schnorr over secp256k1.
pub fn sign(sk: &SigningKey, msg: &[u8]) -> Sig64 {
    let sig: Signature = sk.sign(msg);
    sig.to_bytes()
}

/// Verify a BIP-340 Schnorr signature. Returns `false` on malformed keys/sigs.
pub fn verify(pk: &PubKey32, msg: &[u8], sig_bytes: &Sig64) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pk) else {
        return false;
    };
    let Ok(sig) = Signature::try_from(sig_bytes.as_slice()) else {
        return false;
    };
    vk.verify(msg, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_prevents_collision() {
        let a = domain_hash(DOM_TX_HASH, &[b"ab", b"c"]);
        let b = domain_hash(DOM_TX_HASH, &[b"a", b"bc"]);
        assert_ne!(a, b);
    }

    #[test]
    fn schnorr_sign_verify_roundtrip() {
        let seed = *blake3::hash(b"onioncoin-test-seed").as_bytes();
        let (sk, pk) = derive_keypair(&seed).expect("valid seed");
        let msg = domain_frame(DOM_TX_SIGN, &[b"hello"]).expect("frame");
        let sig = sign(&sk, &msg);
        assert!(verify(&pk, &msg, &sig));
        assert!(!verify(&pk, b"tampered", &sig));
    }
}

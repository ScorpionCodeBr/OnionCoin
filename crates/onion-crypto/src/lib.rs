//! Domain-separated length-prefixed BLAKE3 hashing and BIP-340 Schnorr signatures
//! backed by audited constant-time `libsecp256k1` (`secp256k1` crate).
//!
//! No `unsafe`, no floating-point arithmetic, and no panics (`unwrap`/`expect`)
//! on verification paths.

use secp256k1::{schnorr::Signature, Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use thiserror::Error;

pub const DOM_ONION_STEP: &[u8] = b"ONION_STEP_V1";
pub const DOM_TX_SIGN: &[u8] = b"TX_SIGN_V1";
pub const DOM_TX_HASH: &[u8] = b"TX_HASH_V1";
pub const DOM_BFT_VOTE: &[u8] = b"BFT_FASTPATH_VOTE_V1";
pub const DOM_VDF: &[u8] = b"VDF_MATURATION_V1";

pub type Hash32 = [u8; 32];
pub type PubKey32 = [u8; 32];
pub type Sig64 = [u8; 64];

/// Opaque BIP-340 Schnorr signing key backed by `secp256k1::Keypair`.
#[derive(Clone)]
pub struct SigningKey(Keypair);

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningKey([REDACTED])")
    }
}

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
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(seed_bytes).map_err(|_| CryptoError::InvalidSecretKey)?;
    let kp = Keypair::from_secret_key(&secp, &sk);
    let (xonly, _parity) = kp.x_only_public_key();
    Ok((SigningKey(kp), xonly.serialize()))
}

/// Sign `msg` using deterministic BIP-340 Schnorr over `libsecp256k1`.
pub fn sign(sk: &SigningKey, msg: &[u8]) -> Sig64 {
    let secp = Secp256k1::signing_only();
    let sig = secp.sign_schnorr_no_aux_rand(msg, &sk.0);
    sig.to_byte_array()
}

/// Verify a BIP-340 Schnorr signature. Returns `false` on malformed keys/sigs.
pub fn verify(pk: &PubKey32, msg: &[u8], sig_bytes: &Sig64) -> bool {
    let Ok(xonly) = XOnlyPublicKey::from_slice(pk) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(sig_bytes) else {
        return false;
    };
    let secp = Secp256k1::verification_only();
    secp.verify_schnorr(&sig, msg, &xonly).is_ok()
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

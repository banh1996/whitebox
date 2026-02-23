//! Session authentication: derive ECDSA key pair from keyin, client signs session_material, server verifies.
//! Keyin at compile: keyin.txt or WHITEBOX_KEYIN env. See build.rs.

use ecdsa::signature::{Signer, Verifier};
use hkdf::Hkdf;
use p256::ecdsa::{Signature, SigningKey};
use sha2::Sha256;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum AuthError {
    #[error("HKDF expand failed")]
    Expand,
    #[error("could not derive valid auth key from keyin")]
    InvalidKey,
}

/// Derive deterministic ECDSA signing key from keyin (for client auth).
pub fn derive_auth_signing_key(keyin: &str) -> Result<SigningKey, AuthError> {
    let h = Hkdf::<Sha256>::new(None, keyin.as_bytes());
    let mut secret = [0u8; 32];
    let mut n = 0u32;
    let mut buf = [0u8; 32];
    loop {
        let info: &[u8] = if n == 0 {
            b"whitebox-auth-signing-key-v1"
        } else {
            buf[..28].copy_from_slice(b"whitebox-auth-signing-key-retry");
            buf[28..].copy_from_slice(&n.to_be_bytes());
            &buf
        };
        h.expand(info, &mut secret).map_err(|_| AuthError::Expand)?;
        if let Ok(sk) = SigningKey::from_slice(&secret) {
            return Ok(sk);
        }
        n += 1;
        if n > 100 {
            return Err(AuthError::InvalidKey);
        }
    }
}

/// Derive verifying key from keyin (for server auth verification).
pub fn derive_auth_verifying_key(keyin: &str) -> Result<p256::ecdsa::VerifyingKey, AuthError> {
    Ok(derive_auth_signing_key(keyin)?.verifying_key().clone())
}

/// Server: verify client auth signature. Uses keyin from compile (env!("WHITEBOX_KEYIN")).
pub fn verify_auth_signature(session_material: &[u8], signature: &[u8]) -> bool {
    let keyin = env!("WHITEBOX_KEYIN");
    let verifying_key = match derive_auth_verifying_key(keyin) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let sig = match Signature::from_slice(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    verifying_key.verify(session_material, &sig).is_ok()
}

/// Client: sign session_material with key derived from keyin. Returns ECDSA signature.
pub fn sign_auth_for_session(keyin: &str, session_material: &[u8]) -> Result<Vec<u8>, AuthError> {
    let signing_key = derive_auth_signing_key(keyin)?;
    let sig: Signature = signing_key.sign(session_material);
    Ok(sig.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auth_key_pair_deterministic() {
        let sk1 = derive_auth_signing_key("keyin1").unwrap();
        let sk2 = derive_auth_signing_key("keyin1").unwrap();
        assert_eq!(sk1.to_bytes().as_slice(), sk2.to_bytes().as_slice());
    }
    #[test]
    fn auth_sign_verify_roundtrip() {
        let keyin = "test-keyin";
        let material = b"session material";
        let sig = sign_auth_for_session(keyin, material).unwrap();
        let vk = derive_auth_verifying_key(keyin).unwrap();
        let s = Signature::from_slice(&sig).unwrap();
        assert!(vk.verify(material, &s).is_ok());
    }
}

//! Root key derivation: mix deviceid, userid, hardcode, version -> unique key that encrypts all keys in whitebox.

use hkdf::Hkdf;
use sha2::Sha256;
use std::env;
use thiserror::Error;

/// Hardcoded salt mixed into root key derivation (change per deployment if desired).
const ROOT_KEY_SALT: &[u8] = b"qualgo-whitebox-root-v1";

#[derive(Error, Debug)]
#[error("root key derivation failed")]
pub struct RootKeyError;

/// Derives a 32-byte root key from device id, user id, hardcoded constant, and version.
/// This key is used to encrypt all keys stored inside the whitebox (keys never in plaintext).
pub fn derive_root_key(
    device_id: &str,
    user_id: &str,
    version: &str,
) -> Result<[u8; 32], RootKeyError> {
    let hardcode: u64 = 0x8b3c_7a1f_9e2d_4c6b; // fixed number mixed in
    let mut ikm = Vec::with_capacity(256);
    ikm.extend_from_slice(device_id.as_bytes());
    ikm.push(0);
    ikm.extend_from_slice(user_id.as_bytes());
    ikm.push(0);
    ikm.extend_from_slice(&hardcode.to_be_bytes());
    ikm.push(0);
    ikm.extend_from_slice(version.as_bytes());

    let h = Hkdf::<Sha256>::new(Some(ROOT_KEY_SALT), &ikm);
    let mut out = [0u8; 32];
    h.expand(b"whitebox-root-key", &mut out).map_err(|_| RootKeyError)?;
    Ok(out)
}

/// Device identifier: from env or default.
pub fn device_id() -> String {
    env::var("WHITEBOX_DEVICE_ID").unwrap_or_else(|_| "default-device".into())
}

/// User identifier: env or system user.
pub fn user_id() -> String {
    env::var("WHITEBOX_USER_ID")
        .or_else(|_| env::var("USER"))
        .or_else(|_| env::var("USERNAME"))
        .unwrap_or_else(|_| "default".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn root_key_deterministic() {
        let a = derive_root_key("d1", "u1", "1.0").unwrap();
        let b = derive_root_key("d1", "u1", "1.0").unwrap();
        assert_eq!(a, b);
    }
    #[test]
    fn root_key_different_inputs() {
        let a = derive_root_key("d1", "u1", "1.0").unwrap();
        let b = derive_root_key("d2", "u1", "1.0").unwrap();
        assert_ne!(a, b);
    }
}

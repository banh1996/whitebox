//! Session: ECDH P-256 key agreement, then authenticated channel.

use super::auth;
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm,
};
use hkdf::Hkdf;
use p256::{ecdh::EphemeralSecret, EncodedPoint, PublicKey};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::RwLock;
use uuid::Uuid;

pub struct SessionManager {
    pending: RwLock<HashMap<String, [u8; 32]>>, // session_id -> shared_secret
    authenticated: RwLock<HashMap<String, [u8; 32]>>,
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            pending: RwLock::new(HashMap::new()),
            authenticated: RwLock::new(HashMap::new()),
        }
    }

    /// Create session: server generates ephemeral ECDH key, returns session_id + server public + shared secret (session_material for auth token).
    pub fn create_session(&self, client_public_key_bytes: &[u8]) -> Result<(String, Vec<u8>, Vec<u8>), String> {
        let client_public = PublicKey::from_sec1_bytes(client_public_key_bytes)
            .map_err(|e| format!("invalid P-256 public key: {}", e))?;
        let server_secret = EphemeralSecret::random(&mut rand_core::OsRng);
        let server_public = EncodedPoint::from(server_secret.public_key());
        let shared = server_secret.diffie_hellman(&client_public);
        let shared_bytes: [u8; 32] = shared.raw_secret_bytes().as_slice().try_into().map_err(|_| "ecdh shared secret length")?;
        let session_id = Uuid::new_v4().to_string();
        self.pending
            .write()
            .unwrap()
            .insert(session_id.clone(), shared_bytes);
        Ok((
            session_id.clone(),
            server_public.as_ref().to_vec(),
            shared_bytes.to_vec(),
        ))
    }

    pub fn authenticate(&self, session_id: &str, auth_token: &[u8]) -> Result<(), String> {
        let shared = self
            .pending
            .write()
            .unwrap()
            .remove(session_id)
            .ok_or("session not found or expired")?;
        if !auth::verify_auth_signature(&shared, auth_token) {
            return Err("invalid auth signature".into());
        }
        let h = Hkdf::<Sha256>::new(None, &shared);
        let mut channel_key = [0u8; 32];
        h.expand(b"whitebox-channel-key", &mut channel_key)
            .map_err(|e| format!("{:?}", e))?;
        self.authenticated
            .write()
            .unwrap()
            .insert(session_id.to_string(), channel_key);
        Ok(())
    }

    pub fn is_authenticated(&self, session_id: &str) -> bool {
        self.authenticated.read().unwrap().contains_key(session_id)
    }

    pub fn end_session(&self, session_id: &str) -> bool {
        self.pending.write().unwrap().remove(session_id).is_some()
            || self.authenticated.write().unwrap().remove(session_id).is_some()
    }

    pub fn encrypt(&self, session_id: &str, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let keys = self.authenticated.read().unwrap();
        let key = keys.get(session_id).ok_or("session not found")?;
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("{:?}", e))?;
        let mut nonce = [0u8; 12];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
        let ct = cipher
            .encrypt((&nonce).into(), plaintext)
            .map_err(|e| format!("{:?}", e))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt(&self, session_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        if ciphertext.len() < 12 {
            return Err("ciphertext too short".into());
        }
        let keys = self.authenticated.read().unwrap();
        let key = keys.get(session_id).ok_or("session not found")?;
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("{:?}", e))?;
        let (nonce, ct) = ciphertext.split_at(12);
        let nonce_arr: [u8; 12] = nonce.try_into().map_err(|_| "bad nonce")?;
        cipher
            .decrypt((&nonce_arr).into(), ct)
            .map_err(|e| format!("decrypt failed: {:?}", e))
    }
}

/// Decode client public key from hex or base64.
pub fn decode_public_key(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    let s_hex = s.trim_start_matches("0x");
    if s_hex.len() % 2 == 0 && s_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        if let Ok(b) = hex::decode(s_hex) {
            return Ok(b);
        }
    }
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::whitebox::auth;

    #[test]
    fn session_create_and_auth() {
        let keyin = env!("WHITEBOX_KEYIN");
        let client_secret = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        let client_public = EncodedPoint::from(client_secret.public_key());
        let client_pk_bytes = client_public.as_ref().to_vec();

        let sessions = SessionManager::new();
        let (session_id, _server_pk, shared_secret) =
            sessions.create_session(&client_pk_bytes).unwrap();
        let sig = auth::sign_auth_for_session(keyin, &shared_secret).unwrap();
        sessions.authenticate(&session_id, &sig).unwrap();
        assert!(sessions.is_authenticated(&session_id));
        assert!(sessions.end_session(&session_id));
        assert!(!sessions.is_authenticated(&session_id));
    }
}

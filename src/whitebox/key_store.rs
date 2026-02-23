//! Key store: keys encrypted by root key. Create/delete by ID only; no API to read raw key material.
//! Optional persistent storage: pass a keys-dir path to load/save encrypted key files.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm,
};
use ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::RwLock;
use thiserror::Error;
use uuid::Uuid;

const KEY_TYPE_AES256: u8 = 0;
const KEY_TYPE_ECDSA_P256: u8 = 1;

#[derive(Error, Debug)]
pub enum KeyStoreError {
    #[error("key not found: {0}")]
    NotFound(String),
    #[error("invalid key type: {0}")]
    InvalidKeyType(String),
    #[error("decrypt failed")]
    DecryptFailed,
    #[error("serialization error")]
    Serialization,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Serialize, Deserialize)]
enum StoredKey {
    Aes256 { ciphertext: Vec<u8>, nonce: Vec<u8> },
    EcdsaP256 { ciphertext: Vec<u8>, nonce: Vec<u8> },
}

impl StoredKey {
    fn type_byte(&self) -> u8 {
        match self {
            StoredKey::Aes256 { .. } => KEY_TYPE_AES256,
            StoredKey::EcdsaP256 { .. } => KEY_TYPE_ECDSA_P256,
        }
    }
    fn nonce(&self) -> &[u8] {
        match self {
            StoredKey::Aes256 { nonce, .. } | StoredKey::EcdsaP256 { nonce, .. } => nonce,
        }
    }
    fn ciphertext(&self) -> &[u8] {
        match self {
            StoredKey::Aes256 { ciphertext, .. } | StoredKey::EcdsaP256 { ciphertext, .. } => ciphertext,
        }
    }
}

fn encrypt_key(root_key: &[u8; 32], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), KeyStoreError> {
    let cipher = Aes256Gcm::new_from_slice(root_key).map_err(|_| KeyStoreError::DecryptFailed)?;
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(&nonce.into(), plaintext)
        .map_err(|_| KeyStoreError::DecryptFailed)?;
    Ok((ciphertext, nonce.to_vec()))
}

fn decrypt_key(
    root_key: &[u8; 32],
    ciphertext: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, KeyStoreError> {
    let cipher = Aes256Gcm::new_from_slice(root_key).map_err(|_| KeyStoreError::DecryptFailed)?;
    let nonce_arr: [u8; 12] = nonce
        .try_into()
        .map_err(|_| KeyStoreError::DecryptFailed)?;
    cipher
        .decrypt((&nonce_arr).into(), ciphertext)
        .map_err(|_| KeyStoreError::DecryptFailed)
}

pub struct KeyStore {
    root_key: [u8; 32],
    keys: RwLock<HashMap<String, StoredKey>>,
    keys_dir: Option<std::path::PathBuf>,
}

impl KeyStore {
    pub fn new(root_key: [u8; 32]) -> Self {
        Self {
            root_key,
            keys: RwLock::new(HashMap::new()),
            keys_dir: None,
        }
    }

    /// Create key store with optional persistent directory. If `keys_dir` is set, keys are
    /// loaded from that folder on startup and saved/deleted on create/delete.
    pub fn new_with_persistence(
        root_key: [u8; 32],
        keys_dir: Option<impl AsRef<Path>>,
    ) -> Result<Self, KeyStoreError> {
        let keys_dir = keys_dir.map(|p| p.as_ref().to_path_buf());
        let mut keys = HashMap::new();
        if let Some(ref dir) = keys_dir {
            std::fs::create_dir_all(dir)?;
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.extension().map_or(false, |e| e == "key") {
                    let key_id = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    let data = std::fs::read(&path)?;
                    if data.len() < 1 + 12 {
                        continue;
                    }
                    let key_type = data[0];
                    let nonce = &data[1..13];
                    let ciphertext = data[13..].to_vec();
                    let stored = match key_type {
                        KEY_TYPE_AES256 => StoredKey::Aes256 {
                            ciphertext,
                            nonce: nonce.to_vec(),
                        },
                        KEY_TYPE_ECDSA_P256 => StoredKey::EcdsaP256 {
                            ciphertext,
                            nonce: nonce.to_vec(),
                        },
                        _ => continue,
                    };
                    if decrypt_key(&root_key, stored.ciphertext(), stored.nonce()).is_ok() {
                        keys.insert(key_id, stored);
                    }
                }
            }
        }
        Ok(Self {
            root_key,
            keys: RwLock::new(keys),
            keys_dir,
        })
    }

    /// Create a new key. Returns key_id (never returns key material).
    pub fn create_key(
        &self,
        key_id: Option<String>,
        key_type: &str,
    ) -> Result<String, KeyStoreError> {
        let id = key_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        let stored = match key_type {
            "aes256" => {
                let mut key = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut key);
                let (ciphertext, nonce) = encrypt_key(&self.root_key, &key)?;
                StoredKey::Aes256 { ciphertext, nonce }
            }
            "ecdsa_p256" => {
                let signing_key = SigningKey::random(&mut rand::thread_rng());
                let der = signing_key.to_bytes();
                let (ciphertext, nonce) = encrypt_key(&self.root_key, der.as_slice())?;
                StoredKey::EcdsaP256 { ciphertext, nonce }
            }
            _ => return Err(KeyStoreError::InvalidKeyType(key_type.to_string())),
        };
        self.keys.write().unwrap().insert(id.clone(), stored.clone());
        if let Some(ref dir) = self.keys_dir {
            let path = dir.join(format!("{}.key", id));
            let mut blob = vec![stored.type_byte()];
            blob.extend_from_slice(stored.nonce());
            blob.extend_from_slice(stored.ciphertext());
            std::fs::write(&path, blob)?;
        }
        Ok(id)
    }

    pub fn delete_key(&self, key_id: &str) -> Result<bool, KeyStoreError> {
        let removed = self.keys.write().unwrap().remove(key_id).is_some();
        if removed {
            if let Some(ref dir) = self.keys_dir {
                let path = dir.join(format!("{}.key", key_id));
                let _ = std::fs::remove_file(&path);
            }
        }
        Ok(removed)
    }

    /// Decrypt and use AES key (internal only; never exposed).
    fn get_aes_key(&self, key_id: &str) -> Result<[u8; 32], KeyStoreError> {
        let (ciphertext, nonce) = {
            let keys = self.keys.read().unwrap();
            let stored = keys.get(key_id).ok_or_else(|| KeyStoreError::NotFound(key_id.to_string()))?;
            let (c, n) = match stored {
                StoredKey::Aes256 { ciphertext, nonce } => (ciphertext.clone(), nonce.clone()),
                _ => return Err(KeyStoreError::InvalidKeyType("expected aes256".into())),
            };
            (c, n)
        };
        let raw = decrypt_key(&self.root_key, &ciphertext, &nonce)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(raw.get(..32).ok_or(KeyStoreError::DecryptFailed)?);
        Ok(out)
    }

    /// Decrypt and use ECDSA signing key (internal only).
    fn get_ecdsa_key(&self, key_id: &str) -> Result<SigningKey, KeyStoreError> {
        let (ciphertext, nonce) = {
            let keys = self.keys.read().unwrap();
            let stored = keys.get(key_id).ok_or_else(|| KeyStoreError::NotFound(key_id.to_string()))?;
            let (c, n) = match stored {
                StoredKey::EcdsaP256 { ciphertext, nonce } => (ciphertext.clone(), nonce.clone()),
                _ => return Err(KeyStoreError::InvalidKeyType("expected ecdsa_p256".into())),
            };
            (c, n)
        };
        let raw = decrypt_key(&self.root_key, &ciphertext, &nonce)?;
        let signing_key = SigningKey::from_slice(&raw).map_err(|_| KeyStoreError::DecryptFailed)?;
        Ok(signing_key)
    }

    pub fn encrypt(&self, key_id: &str, plaintext: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        let key = self.get_aes_key(key_id)?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| KeyStoreError::DecryptFailed)?;
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ciphertext = cipher
            .encrypt((&nonce).into(), plaintext)
            .map_err(|_| KeyStoreError::DecryptFailed)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn decrypt(&self, key_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        if ciphertext.len() < 12 {
            return Err(KeyStoreError::DecryptFailed);
        }
        let (nonce, ct) = ciphertext.split_at(12);
        let key = self.get_aes_key(key_id)?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| KeyStoreError::DecryptFailed)?;
        let nonce_arr: [u8; 12] = nonce.try_into().map_err(|_| KeyStoreError::DecryptFailed)?;
        cipher
            .decrypt((&nonce_arr).into(), ct)
            .map_err(|_| KeyStoreError::DecryptFailed)
    }

    pub fn sign(&self, key_id: &str, data: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        let signing_key = self.get_ecdsa_key(key_id)?;
        let signature: Signature = signing_key.sign(data);
        Ok(signature.to_vec())
    }

    /// Verify with key_id: derive public from private when needed.
    pub fn verify(&self, key_id: &str, data: &[u8], signature: &[u8]) -> Result<bool, KeyStoreError> {
        let signing_key = self.get_ecdsa_key(key_id)?;
        let verifying_key = signing_key.verifying_key();
        let sig = Signature::from_slice(signature).map_err(|_| KeyStoreError::DecryptFailed)?;
        Ok(verifying_key.verify(data, &sig).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn test_root_key() -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = 1;
        k
    }
    #[test]
    fn create_and_delete_aes_key() {
        let store = KeyStore::new(test_root_key());
        let id = store.create_key(None, "aes256").unwrap();
        assert!(!id.is_empty());
        let ok = store.delete_key(&id).unwrap();
        assert!(ok);
        assert!(store.delete_key(&id).unwrap() == false);
    }
    #[test]
    fn create_and_delete_ecdsa_key() {
        let store = KeyStore::new(test_root_key());
        let id = store.create_key(None, "ecdsa_p256").unwrap();
        assert!(!id.is_empty());
        store.delete_key(&id).unwrap();
    }
    #[test]
    fn encrypt_decrypt_roundtrip() {
        let store = KeyStore::new(test_root_key());
        let id = store.create_key(None, "aes256").unwrap();
        let pt = b"hello whitebox";
        let ct = store.encrypt(&id, pt).unwrap();
        let pt2 = store.decrypt(&id, &ct).unwrap();
        assert_eq!(pt, pt2.as_slice());
    }
    #[test]
    fn sign_verify_roundtrip() {
        let store = KeyStore::new(test_root_key());
        let id = store.create_key(None, "ecdsa_p256").unwrap();
        let data = b"sign me";
        let sig = store.sign(&id, data).unwrap();
        let valid = store.verify(&id, data, &sig).unwrap();
        assert!(valid);
    }
    #[test]
    fn invalid_key_type() {
        let store = KeyStore::new(test_root_key());
        assert!(store.create_key(None, "invalid").is_err());
    }

    #[test]
    fn persistence_roundtrip() {
        let root = test_root_key();
        let dir = std::env::temp_dir().join("whitebox_test_keys");
        let _ = std::fs::remove_dir_all(&dir);
        let id_created;
        {
            let store = KeyStore::new_with_persistence(root, Some(&dir)).unwrap();
            id_created = store.create_key(None, "aes256").unwrap();
            let pt = b"persist me";
            let ct = store.encrypt(&id_created, pt).unwrap();
            let pt2 = store.decrypt(&id_created, &ct).unwrap();
            assert_eq!(pt.as_slice(), pt2.as_slice());
        }
        {
            let store = KeyStore::new_with_persistence(root, Some(&dir)).unwrap();
            let pt = b"persist me";
            let ct = store.encrypt(&id_created, pt).unwrap();
            let pt2 = store.decrypt(&id_created, &ct).unwrap();
            assert_eq!(pt.as_slice(), pt2.as_slice());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

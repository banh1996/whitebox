//! Synchronous wrapper for WhiteboxClient (for C bindings / blocking callers).

use std::sync::Mutex;

use super::client::WhiteboxClient;
use tokio::runtime::Runtime;

/// Blocking whitebox client: runs async client on a dedicated runtime.
pub struct WhiteboxClientSync {
    rt: Runtime,
    client: Mutex<Option<WhiteboxClient>>,
}

impl WhiteboxClientSync {
    pub fn connect(addr: &str, keyin: &str) -> Result<Self, String> {
        let rt = Runtime::new().map_err(|e| e.to_string())?;
        let client = rt.block_on(WhiteboxClient::connect(addr, keyin))?;
        Ok(Self {
            rt,
            client: Mutex::new(Some(client)),
        })
    }

    pub fn create_key(&self, key_type: &str, key_id: Option<String>) -> Result<String, String> {
        let mut guard = self.client.lock().unwrap();
        let client = guard.as_mut().ok_or("client closed")?;
        self.rt.block_on(client.create_key(key_type, key_id))
    }

    pub fn delete_key(&self, key_id: &str) -> Result<bool, String> {
        let mut guard = self.client.lock().unwrap();
        let client = guard.as_mut().ok_or("client closed")?;
        self.rt.block_on(client.delete_key(key_id))
    }

    pub fn encrypt(&self, key_id: &str, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let mut guard = self.client.lock().unwrap();
        let client = guard.as_mut().ok_or("client closed")?;
        self.rt.block_on(client.encrypt(key_id, plaintext))
    }

    pub fn decrypt(&self, key_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let mut guard = self.client.lock().unwrap();
        let client = guard.as_mut().ok_or("client closed")?;
        self.rt.block_on(client.decrypt(key_id, ciphertext))
    }

    pub fn sign(&self, key_id: &str, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut guard = self.client.lock().unwrap();
        let client = guard.as_mut().ok_or("client closed")?;
        self.rt.block_on(client.sign(key_id, data))
    }

    pub fn verify(&self, key_id: &str, data: &[u8], signature: &[u8]) -> Result<bool, String> {
        let mut guard = self.client.lock().unwrap();
        let client = guard.as_mut().ok_or("client closed")?;
        self.rt.block_on(client.verify(key_id, data, signature))
    }

    pub fn end_session(&self) -> Result<bool, String> {
        let mut guard = self.client.lock().unwrap();
        if let Some(mut client) = guard.take() {
            self.rt.block_on(client.end_session())
        } else {
            Ok(false)
        }
    }
}

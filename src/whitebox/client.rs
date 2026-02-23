//! Whitebox client: connect to whitebox server, establish session, call key/crypto APIs.

use base64::Engine;
use p256::{ecdh::EphemeralSecret, EncodedPoint, PublicKey};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::auth;
use super::protocol::frame;
use super::protocol::*;

/// Client connected to a whitebox server with an authenticated session.
pub struct WhiteboxClient {
    stream: TcpStream,
    session_id: String,
}

impl WhiteboxClient {
    /// Connect to server at `addr`, perform ECDH and authenticate with `keyin` (must match server build).
    pub async fn connect(addr: &str, keyin: &str) -> Result<Self, String> {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect failed: {}", e))?;

        let client_secret = EphemeralSecret::random(&mut rand_core::OsRng);
        let client_public = EncodedPoint::from(client_secret.public_key());
        let client_public_hex = hex::encode(client_public.as_ref());

        let req = Request::CreateSession(CreateSessionRequest {
            client_public_key: client_public_hex,
        });
        let resp = send_request(&mut stream, &req).await?;
        let CreateSessionResponse {
            session_id,
            server_public_key,
            session_material: _,
        } = match resp {
            Response::CreateSession(r) => r,
            Response::Error(e) => return Err(format!("create_session: {} - {}", e.code, e.message)),
            _ => return Err("unexpected response".into()),
        };

        let server_pk_bytes = hex::decode(server_public_key.trim_start_matches("0x"))
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&server_public_key))
            .map_err(|e| format!("invalid server public key: {}", e))?;
        let server_public =
            PublicKey::from_sec1_bytes(&server_pk_bytes).map_err(|e| format!("invalid P-256: {}", e))?;
        let shared = client_secret.diffie_hellman(&server_public);
        let shared_bytes: &[u8] = shared.raw_secret_bytes().as_ref();
        let auth_signature = auth::sign_auth_for_session(keyin, shared_bytes)
            .map_err(|e| format!("auth sign: {}", e))?;

        let auth_req = Request::AuthSession(AuthSessionRequest {
            session_id: session_id.clone(),
            auth_token: hex::encode(&auth_signature),
        });
        let auth_resp = send_request(&mut stream, &auth_req).await?;
        match auth_resp {
            Response::AuthSession(AuthSessionResponse { ok: true, .. }) => {}
            Response::AuthSession(AuthSessionResponse {
                ok: false,
                message: Some(m),
                ..
            }) => return Err(format!("auth failed: {}", m)),
            Response::AuthSession(_) => return Err("auth failed".into()),
            Response::Error(e) => return Err(format!("auth: {} - {}", e.code, e.message)),
            _ => return Err("unexpected auth response".into()),
        }

        Ok(Self { stream, session_id })
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Create a key. Returns key_id (never the key material).
    pub async fn create_key(&mut self, key_type: &str, key_id: Option<String>) -> Result<String, String> {
        let req = Request::CreateKey(CreateKeyRequest {
            session_id: self.session_id.clone(),
            key_id,
            key_type: key_type.to_string(),
        });
        let resp = send_request(&mut self.stream, &req).await?;
        match resp {
            Response::CreateKey(CreateKeyResponse { key_id }) => Ok(key_id),
            Response::Error(e) => Err(format!("{} - {}", e.code, e.message)),
            _ => Err("unexpected response".into()),
        }
    }

    pub async fn delete_key(&mut self, key_id: &str) -> Result<bool, String> {
        let req = Request::DeleteKey(DeleteKeyRequest {
            session_id: self.session_id.clone(),
            key_id: key_id.to_string(),
        });
        let resp = send_request(&mut self.stream, &req).await?;
        match resp {
            Response::DeleteKey(DeleteKeyResponse { ok }) => Ok(ok),
            Response::Error(e) => Err(format!("{} - {}", e.code, e.message)),
            _ => Err("unexpected response".into()),
        }
    }

    pub async fn encrypt(&mut self, key_id: &str, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let req = Request::Encrypt(EncryptRequest {
            session_id: self.session_id.clone(),
            key_id: key_id.to_string(),
            plaintext: base64::engine::general_purpose::STANDARD.encode(plaintext),
        });
        let resp = send_request(&mut self.stream, &req).await?;
        match resp {
            Response::Encrypt(EncryptResponse { ciphertext }) => {
                base64::engine::general_purpose::STANDARD
                    .decode(&ciphertext)
                    .map_err(|e| e.to_string())
            }
            Response::Error(e) => Err(format!("{} - {}", e.code, e.message)),
            _ => Err("unexpected response".into()),
        }
    }

    pub async fn decrypt(&mut self, key_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let req = Request::Decrypt(DecryptRequest {
            session_id: self.session_id.clone(),
            key_id: key_id.to_string(),
            ciphertext: base64::engine::general_purpose::STANDARD.encode(ciphertext),
        });
        let resp = send_request(&mut self.stream, &req).await?;
        match resp {
            Response::Decrypt(DecryptResponse { plaintext }) => {
                base64::engine::general_purpose::STANDARD
                    .decode(&plaintext)
                    .map_err(|e| e.to_string())
            }
            Response::Error(e) => Err(format!("{} - {}", e.code, e.message)),
            _ => Err("unexpected response".into()),
        }
    }

    pub async fn sign(&mut self, key_id: &str, data: &[u8]) -> Result<Vec<u8>, String> {
        let req = Request::Sign(SignRequest {
            session_id: self.session_id.clone(),
            key_id: key_id.to_string(),
            data: base64::engine::general_purpose::STANDARD.encode(data),
        });
        let resp = send_request(&mut self.stream, &req).await?;
        match resp {
            Response::Sign(SignResponse { signature }) => {
                base64::engine::general_purpose::STANDARD
                    .decode(&signature)
                    .map_err(|e| e.to_string())
            }
            Response::Error(e) => Err(format!("{} - {}", e.code, e.message)),
            _ => Err("unexpected response".into()),
        }
    }

    pub async fn verify(&mut self, key_id: &str, data: &[u8], signature: &[u8]) -> Result<bool, String> {
        let req = Request::Verify(VerifyRequest {
            session_id: self.session_id.clone(),
            key_id: key_id.to_string(),
            data: base64::engine::general_purpose::STANDARD.encode(data),
            signature: base64::engine::general_purpose::STANDARD.encode(signature),
        });
        let resp = send_request(&mut self.stream, &req).await?;
        match resp {
            Response::Verify(VerifyResponse { valid }) => Ok(valid),
            Response::Error(e) => Err(format!("{} - {}", e.code, e.message)),
            _ => Err("unexpected response".into()),
        }
    }

    pub async fn end_session(&mut self) -> Result<bool, String> {
        let req = Request::EndSession(EndSessionRequest {
            session_id: self.session_id.clone(),
        });
        let resp = send_request(&mut self.stream, &req).await?;
        match resp {
            Response::EndSession(EndSessionResponse { ok }) => Ok(ok),
            Response::Error(e) => Err(format!("{} - {}", e.code, e.message)),
            _ => Err("unexpected response".into()),
        }
    }
}

async fn send_request(stream: &mut TcpStream, req: &Request) -> Result<Response, String> {
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let mut buf = bytes::BytesMut::new();
    frame::encode(&body, &mut buf);
    stream
        .write_all(&buf)
        .await
        .map_err(|e| format!("write: {}", e))?;
    let resp_body = frame::decode(stream).await.map_err(|e| format!("read: {}", e))?;
    let resp: Response = serde_json::from_slice(&resp_body).map_err(|e| format!("parse: {}", e))?;
    Ok(resp)
}

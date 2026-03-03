//! Wire protocol: request/response types and framing.

use serde::{Deserialize, Serialize};

/// Length-prefixed framing: 4 bytes big-endian length, then JSON body.
pub mod frame {
    use bytes::{BufMut, BytesMut};
    use std::io;
    use tokio::io::AsyncReadExt;

    const MAX_FRAME: usize = 1024 * 1024; // 1 MiB

    pub fn encode(msg: &[u8], buf: &mut BytesMut) {
        buf.put_u32(msg.len() as u32);
        buf.extend_from_slice(msg);
    }

    pub async fn decode<R: AsyncReadExt + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
        let n = r.read_u32().await? as usize;
        if n > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame too large",
            ));
        }
        let mut buf = vec![0u8; n];
        r.read_exact(&mut buf).await?;
        Ok(buf)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionRequest {
    /// Client's ECDH public key ( uncompressed P-256, 65 bytes as hex or raw base64 )
    pub client_public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionResponse {
    pub session_id: String,
    /// Server's ECDH public key
    pub server_public_key: String,
    /// Session material (e.g. shared point) for client to compute auth token
    pub session_material: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSessionRequest {
    pub session_id: String,
    /// ECDSA signature over session_material, signed with key derived from keyin
    pub auth_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSessionResponse {
    pub ok: bool,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    CreateSession(CreateSessionRequest),
    AuthSession(AuthSessionRequest),
    CreateKey(CreateKeyRequest),
    DeleteKey(DeleteKeyRequest),
    Encrypt(EncryptRequest),
    Decrypt(DecryptRequest),
    Sign(SignRequest),
    Verify(VerifyRequest),
    EndSession(EndSessionRequest),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateKeyRequest {
    pub session_id: String,
    pub key_id: Option<String>, // if None, server generates
    pub key_type: String,       // "aes256" | "ecdsa_p256"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteKeyRequest {
    pub session_id: String,
    pub key_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptRequest {
    pub session_id: String,
    pub key_id: String,
    pub plaintext: String, // base64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecryptRequest {
    pub session_id: String,
    pub key_id: String,
    pub ciphertext: String, // base64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignRequest {
    pub session_id: String,
    pub key_id: String,
    pub data: String, // base64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyRequest {
    pub session_id: String,
    pub key_id: String,
    pub data: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndSessionRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Response {
    CreateSession(CreateSessionResponse),
    AuthSession(AuthSessionResponse),
    CreateKey(CreateKeyResponse),
    DeleteKey(DeleteKeyResponse),
    Encrypt(EncryptResponse),
    Decrypt(DecryptResponse),
    Sign(SignResponse),
    Verify(VerifyResponse),
    EndSession(EndSessionResponse),
    Error(ErrorResponse),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateKeyResponse {
    pub key_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteKeyResponse {
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptResponse {
    pub ciphertext: String, // base64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecryptResponse {
    pub plaintext: String, // base64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignResponse {
    pub signature: String, // base64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyResponse {
    pub valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndSessionResponse {
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub code: String,
    pub message: String,
}

impl Response {
    pub fn err(code: impl Into<String>, message: impl Into<String>) -> Self {
        Response::Error(ErrorResponse {
            code: code.into(),
            message: message.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_roundtrip() {
        let r = Request::CreateSession(CreateSessionRequest {
            client_public_key: "04ab".to_string(),
        });
        let j = serde_json::to_vec(&r).unwrap();
        let r2: Request = serde_json::from_slice(&j).unwrap();
        match (&r, &r2) {
            (Request::CreateSession(a), Request::CreateSession(b)) => {
                assert_eq!(a.client_public_key, b.client_public_key);
            }
            _ => panic!(),
        }
    }
    #[test]
    fn response_error_roundtrip() {
        let e = Response::err("code", "msg");
        let j = serde_json::to_vec(&e).unwrap();
        let e2: Response = serde_json::from_slice(&j).unwrap();
        match e2 {
            Response::Error(ErrorResponse { code, message }) => {
                assert_eq!(code, "code");
                assert_eq!(message, "msg");
            }
            _ => panic!(),
        }
    }
}

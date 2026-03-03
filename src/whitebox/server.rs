//! TCP server: accept connections, handle protocol frames, dispatch to session + key store.

use base64::Engine;
use std::path::Path;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

use super::key_store::KeyStore;
use super::protocol::frame;
use super::protocol::*;
use super::session;
use super::session::SessionManager;

pub async fn run(
    bind_addr: &str,
    root_key: [u8; 32],
    keys_dir: Option<&Path>,
    keyin: &str,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    let key_store = Arc::new(KeyStore::new_with_persistence(root_key, keys_dir)?);
    let sessions = Arc::new(SessionManager::new(keyin));

    loop {
        let (stream, _) = listener.accept().await?;
        let key_store = Arc::clone(&key_store);
        let sessions = Arc::clone(&sessions);
        tokio::spawn(async move {
            if let Err(e) = handle_connection_inner(stream, key_store, sessions).await {
                log::error!("connection error: {}", e);
            }
        });
    }
}

/// Handle a single connection (for testing). Public for integration tests.
pub async fn handle_connection_inner(
    mut stream: tokio::net::TcpStream,
    key_store: Arc<KeyStore>,
    sessions: Arc<SessionManager>,
) -> anyhow::Result<()> {
    loop {
        let body = match frame::decode(&mut stream).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        };
        let request: Request = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                send_response(&mut stream, Response::err("invalid_request", e.to_string())).await?;
                continue;
            }
        };
        let response = dispatch(&key_store, &sessions, request).await;
        send_response(&mut stream, response).await?;
    }
    Ok(())
}

async fn dispatch(
    key_store: &KeyStore,
    sessions: &SessionManager,
    request: Request,
) -> Response {
    match request {
        Request::CreateSession(r) => {
            let client_pk = match session::decode_public_key(&r.client_public_key) {
                Ok(b) => b,
                Err(e) => return Response::err("invalid_key", e),
            };
            match sessions.create_session(&client_pk) {
                Ok((session_id, server_pk, material)) => Response::CreateSession(CreateSessionResponse {
                    session_id,
                    server_public_key: hex::encode(server_pk),
                    session_material: hex::encode(material),
                }),
                Err(e) => Response::err("create_session", e),
            }
        }
        Request::AuthSession(r) => {
            let token = match hex::decode(r.auth_token.trim_start_matches("0x"))
                .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&r.auth_token))
            {
                Ok(t) => t,
                Err(e) => return Response::err("invalid_token", e.to_string()),
            };
            match sessions.authenticate(&r.session_id, &token) {
                Ok(()) => Response::AuthSession(AuthSessionResponse {
                    ok: true,
                    message: None,
                }),
                Err(e) => Response::AuthSession(AuthSessionResponse {
                    ok: false,
                    message: Some(e),
                }),
            }
        }
        Request::CreateKey(r) => {
            if !sessions.is_authenticated(&r.session_id) {
                return Response::err("unauthorized", "session not authenticated");
            }
            match key_store.create_key(r.key_id, &r.key_type) {
                Ok(key_id) => Response::CreateKey(CreateKeyResponse { key_id }),
                Err(e) => Response::err("create_key", e.to_string()),
            }
        }
        Request::DeleteKey(r) => {
            if !sessions.is_authenticated(&r.session_id) {
                return Response::err("unauthorized", "session not authenticated");
            }
            match key_store.delete_key(&r.key_id) {
                Ok(ok) => Response::DeleteKey(DeleteKeyResponse { ok }),
                Err(e) => Response::err("delete_key", e.to_string()),
            }
        }
        Request::Encrypt(r) => {
            if !sessions.is_authenticated(&r.session_id) {
                return Response::err("unauthorized", "session not authenticated");
            }
            let plaintext = match base64::engine::general_purpose::STANDARD.decode(&r.plaintext) {
                Ok(p) => p,
                Err(e) => return Response::err("invalid_plaintext", e.to_string()),
            };
            match key_store.encrypt(&r.key_id, &plaintext) {
                Ok(ct) => Response::Encrypt(EncryptResponse {
                    ciphertext: base64::engine::general_purpose::STANDARD.encode(&ct),
                }),
                Err(e) => Response::err("encrypt", e.to_string()),
            }
        }
        Request::Decrypt(r) => {
            if !sessions.is_authenticated(&r.session_id) {
                return Response::err("unauthorized", "session not authenticated");
            }
            let ct = match base64::engine::general_purpose::STANDARD.decode(&r.ciphertext) {
                Ok(c) => c,
                Err(e) => return Response::err("invalid_ciphertext", e.to_string()),
            };
            match key_store.decrypt(&r.key_id, &ct) {
                Ok(pt) => Response::Decrypt(DecryptResponse {
                    plaintext: base64::engine::general_purpose::STANDARD.encode(&pt),
                }),
                Err(e) => Response::err("decrypt", e.to_string()),
            }
        }
        Request::Sign(r) => {
            if !sessions.is_authenticated(&r.session_id) {
                return Response::err("unauthorized", "session not authenticated");
            }
            let data = match base64::engine::general_purpose::STANDARD.decode(&r.data) {
                Ok(d) => d,
                Err(e) => return Response::err("invalid_data", e.to_string()),
            };
            match key_store.sign(&r.key_id, &data) {
                Ok(sig) => Response::Sign(SignResponse {
                    signature: base64::engine::general_purpose::STANDARD.encode(&sig),
                }),
                Err(e) => Response::err("sign", e.to_string()),
            }
        }
        Request::Verify(r) => {
            if !sessions.is_authenticated(&r.session_id) {
                return Response::err("unauthorized", "session not authenticated");
            }
            let data = match base64::engine::general_purpose::STANDARD.decode(&r.data) {
                Ok(d) => d,
                Err(e) => return Response::err("invalid_data", e.to_string()),
            };
            let sig = match base64::engine::general_purpose::STANDARD.decode(&r.signature) {
                Ok(s) => s,
                Err(e) => return Response::err("invalid_signature", e.to_string()),
            };
            match key_store.verify(&r.key_id, &data, &sig) {
                Ok(valid) => Response::Verify(VerifyResponse { valid }),
                Err(e) => Response::err("verify", e.to_string()),
            }
        }
        Request::EndSession(r) => {
            let ok = sessions.end_session(&r.session_id);
            Response::EndSession(EndSessionResponse { ok })
        }
    }
}

async fn send_response(
    stream: &mut tokio::net::TcpStream,
    response: Response,
) -> anyhow::Result<()> {
    let body = serde_json::to_vec(&response)?;
    let mut buf = bytes::BytesMut::new();
    frame::encode(&body, &mut buf);
    stream.write_all(&buf).await?;
    Ok(())
}

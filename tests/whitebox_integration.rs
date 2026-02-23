//! Integration test: start whitebox server, connect with client, run full flow.
//! Requires server built with same WHITEBOX_KEYIN (default is "whitebox-default-keyin").

use e2esdk::whitebox::client::WhiteboxClient;
use e2esdk::whitebox::root_key::{derive_root_key, device_id, user_id};
use e2esdk::whitebox::server;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};

/// Use same keyin as server (from keyin.txt or WHITEBOX_KEYIN at build).
const TEST_KEYIN: &str = env!("WHITEBOX_KEYIN");

/// Integration test: spawns server and runs full client flow.
/// Run with: cargo test --ignored server_client_full_flow
#[tokio::test]
#[ignore = "run with: cargo test --ignored server_client_full_flow"]
async fn server_client_full_flow() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let root_key = derive_root_key(&device_id(), &user_id(), env!("CARGO_PKG_VERSION")).unwrap();

    let server_key = root_key;
    let server_handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let key_store = std::sync::Arc::new(e2esdk::whitebox::key_store::KeyStore::new(server_key));
        let sessions = std::sync::Arc::new(e2esdk::whitebox::session::SessionManager::new());
        let _ = server::handle_connection_inner(stream, key_store, sessions).await;
    });

    sleep(Duration::from_millis(100)).await;

    let mut client = timeout(
        Duration::from_secs(5),
        WhiteboxClient::connect(&addr, TEST_KEYIN),
    )
    .await
    .expect("connect timeout")
    .unwrap();
    let key_id = client.create_key("aes256", None).await.unwrap();
    assert!(!key_id.is_empty());

    let pt = b"integration test payload";
    let ct = client.encrypt(&key_id, pt).await.unwrap();
    let pt2 = client.decrypt(&key_id, &ct).await.unwrap();
    assert_eq!(pt.as_slice(), pt2.as_slice());

    let sig_key = client.create_key("ecdsa_p256", None).await.unwrap();
    let sig = client.sign(&sig_key, pt).await.unwrap();
    let valid = client.verify(&sig_key, pt, &sig).await.unwrap();
    assert!(valid);

    client.delete_key(&key_id).await.unwrap();
    client.delete_key(&sig_key).await.unwrap();
    client.end_session().await.unwrap();

    let _ = server_handle.await;
}

/// Multi-client test: server accepts multiple connections; 3 clients run concurrently.
/// Run with: cargo test --ignored multi_client_concurrent
#[tokio::test]
#[ignore = "run with: cargo test --ignored multi_client_concurrent"]
async fn multi_client_concurrent() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let root_key = derive_root_key(&device_id(), &user_id(), env!("CARGO_PKG_VERSION")).unwrap();
    let key_store = std::sync::Arc::new(
        e2esdk::whitebox::key_store::KeyStore::new_with_persistence(root_key, None::<&str>)
            .unwrap(),
    );
    let sessions = std::sync::Arc::new(e2esdk::whitebox::session::SessionManager::new());

    let server_handle = tokio::spawn(async move {
        for _ in 0..3 {
            let (stream, _) = listener.accept().await.unwrap();
            let key_store = std::sync::Arc::clone(&key_store);
            let sessions = std::sync::Arc::clone(&sessions);
            tokio::spawn(async move {
                let _ = server::handle_connection_inner(stream, key_store, sessions).await;
            });
        }
    });

    sleep(Duration::from_millis(100)).await;

    async fn client_flow(addr: &str, id: u8) -> Result<(), String> {
        let mut client = WhiteboxClient::connect(addr, TEST_KEYIN).await?;
        let key_id = client.create_key("aes256", None).await?;
        let pt = format!("client-{} payload", id);
        let ct = client.encrypt(&key_id, pt.as_bytes()).await?;
        let pt2 = client.decrypt(&key_id, &ct).await?;
        assert_eq!(pt.as_bytes(), pt2.as_slice());
        client.delete_key(&key_id).await?;
        client.end_session().await?;
        Ok(())
    }

    let (r1, r2, r3) = tokio::join!(
        client_flow(&addr, 1),
        client_flow(&addr, 2),
        client_flow(&addr, 3),
    );
    r1.unwrap();
    r2.unwrap();
    r3.unwrap();

    let _ = server_handle.await;
}

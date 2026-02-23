//! Whitebox client CLI. Example: whitebox-client --host 127.0.0.1:14443 --keyin 123123 create-key aes256

use base64::Engine;
use clap::{Parser, Subcommand};
use e2esdk::whitebox::client::WhiteboxClient;

#[derive(Parser)]
#[command(name = "whitebox-client")]
struct Cli {
    #[arg(long, short, default_value = "127.0.0.1:14443")]
    host: String,
    #[arg(long, short, default_value = "whitebox-default-keyin")]
    keyin: String,
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a key (aes256 or ecdsa_p256), returns key_id
    CreateKey {
        #[arg(value_parser = ["aes256", "ecdsa_p256"])]
        key_type: String,
    },
    /// Delete key by id
    DeleteKey { key_id: String },
    /// Encrypt plaintext (base64) with key_id
    Encrypt {
        key_id: String,
        #[arg(short, long)]
        plaintext: String,
    },
    /// Decrypt ciphertext (base64) with key_id
    Decrypt {
        key_id: String,
        #[arg(short, long)]
        ciphertext: String,
    },
    /// Sign data (base64) with key_id
    Sign {
        key_id: String,
        #[arg(short, long)]
        data: String,
    },
    /// Verify signature (base64) with key_id
    Verify {
        key_id: String,
        #[arg(short, long)]
        data: String,
        #[arg(short, long)]
        signature: String,
    },
    /// Run a quick test: create key, encrypt/decrypt, sign/verify, delete key
    Test,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let addr = &cli.host;
    let keyin = &cli.keyin;

    let mut client = WhiteboxClient::connect(addr, keyin).await?;
    println!("Connected, session_id={}", client.session_id());

    match &cli.cmd {
        Commands::CreateKey { key_type } => {
            let key_id = client.create_key(key_type, None).await?;
            println!("key_id={}", key_id);
        }
        Commands::DeleteKey { key_id } => {
            let ok = client.delete_key(key_id).await?;
            println!("deleted={}", ok);
        }
        Commands::Encrypt { key_id, plaintext } => {
            let pt = base64::engine::general_purpose::STANDARD
                .decode(plaintext)
                .unwrap_or_else(|_| plaintext.as_bytes().to_vec());
            let ct = client.encrypt(key_id, &pt).await?;
            println!("ciphertext={}", base64::engine::general_purpose::STANDARD.encode(&ct));
        }
        Commands::Decrypt { key_id, ciphertext } => {
            let ct = base64::engine::general_purpose::STANDARD
                .decode(ciphertext)
                .map_err(|e| e.to_string())?;
            let pt = client.decrypt(key_id, &ct).await?;
            println!("plaintext={}", base64::engine::general_purpose::STANDARD.encode(&pt));
        }
        Commands::Sign { key_id, data } => {
            let d = base64::engine::general_purpose::STANDARD
                .decode(data)
                .unwrap_or_else(|_| data.as_bytes().to_vec());
            let sig = client.sign(key_id, &d).await?;
            println!("signature={}", base64::engine::general_purpose::STANDARD.encode(&sig));
        }
        Commands::Verify {
            key_id,
            data,
            signature,
        } => {
            let d = base64::engine::general_purpose::STANDARD
                .decode(data)
                .unwrap_or_else(|_| data.as_bytes().to_vec());
            let sig = base64::engine::general_purpose::STANDARD.decode(signature)?;
            let valid = client.verify(key_id, &d, &sig).await?;
            println!("valid={}", valid);
        }
        Commands::Test => {
            let key_id = client.create_key("aes256", None).await?;
            println!("created key {}", key_id);
            let pt = b"hello whitebox";
            let ct = client.encrypt(&key_id, pt).await?;
            let pt2 = client.decrypt(&key_id, &ct).await?;
            assert_eq!(pt.as_slice(), pt2.as_slice());
            println!("encrypt/decrypt ok");
            let sig_key = client.create_key("ecdsa_p256", None).await?;
            let sig = client.sign(&sig_key, pt).await?;
            let valid = client.verify(&sig_key, pt, &sig).await?;
            assert!(valid);
            println!("sign/verify ok");
            client.delete_key(&key_id).await?;
            client.delete_key(&sig_key).await?;
            println!("test passed");
        }
    }

    client.end_session().await?;
    Ok(())
}

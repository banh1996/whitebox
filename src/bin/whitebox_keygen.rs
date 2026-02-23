//! Export auth key pair derived from keyin. Use for client auth or to verify server uses same keyin.
//! Run: whitebox-keygen --keyin 123123 -o auth
//! Creates auth.key (private) and auth.pub (public).

use clap::Parser;
use e2esdk::whitebox::auth::{derive_auth_signing_key, derive_auth_verifying_key};
use p256::pkcs8::EncodePrivateKey;
use p256::pkcs8::EncodePublicKey;
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "whitebox-keygen")]
struct Args {
    #[arg(long, short)]
    keyin: String,
    #[arg(long, short, default_value = "auth")]
    output: PathBuf,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let sk = derive_auth_signing_key(&args.keyin);
    let vk = derive_auth_verifying_key(&args.keyin);

    let priv_pem = sk.to_pkcs8_pem(Default::default())?;
    let pub_pem = vk.to_public_key_pem(Default::default())?;

    let key_path = args.output.with_extension("key");
    let pub_path = args.output.with_extension("pub");
    fs::write(&key_path, priv_pem.as_bytes())?;
    fs::write(&pub_path, pub_pem.as_bytes())?;
    println!("Wrote {} and {}", key_path.display(), pub_path.display());
    Ok(())
}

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

fn init_log() -> Result<(), Box<dyn std::error::Error>> {
    if std::path::Path::new("log_config.yaml").exists() {
        log4rs::init_file("log_config.yaml", Default::default())?;
    } else {
        let stdout = log4rs::append::console::ConsoleAppender::builder()
            .encoder(Box::new(log4rs::encode::pattern::PatternEncoder::new(
                "{d(%Y-%m-%d %H:%M:%S)} {l} {t} - {m}{n}",
            )))
            .build();
        let config = log4rs::config::Config::builder()
            .appender(log4rs::config::Appender::builder().build("stdout", Box::new(stdout)))
            .build(
                log4rs::config::Root::builder()
                    .appender("stdout")
                    .build(log::LevelFilter::Info),
            )?;
        log4rs::init_config(config)?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_log()?;
    let args = Args::parse();
    let sk = derive_auth_signing_key(&args.keyin)?;
    let vk = derive_auth_verifying_key(&args.keyin)?;

    let priv_pem = sk.to_pkcs8_pem(Default::default())?;
    let pub_pem = vk.to_public_key_pem(Default::default())?;

    let key_path = args.output.with_extension("key");
    let pub_path = args.output.with_extension("pub");
    fs::write(&key_path, priv_pem.as_bytes())?;
    fs::write(&pub_path, pub_pem.as_bytes())?;
    log::info!("Wrote {} and {}", key_path.display(), pub_path.display());
    Ok(())
}

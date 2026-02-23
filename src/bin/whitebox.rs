//! Whitebox server binary. Run: ./whitebox --host 127.0.0.1:14443 [--keys-dir /path]
//! Build with auth key: WHITEBOX_KEYIN=123123 cargo build --release

use clap::Parser;
use e2esdk::whitebox::root_key::{derive_root_key, device_id, user_id};
use e2esdk::whitebox::server;
use log::LevelFilter;
use log4rs::append::console::ConsoleAppender;
use log4rs::config::{Appender, Config, Root};
use log4rs::encode::pattern::PatternEncoder;

#[derive(Parser, Debug)]
#[command(name = "whitebox")]
#[command(about = "Software whitebox HSM: TCP server, ECC session auth, encrypted key store")]
struct Args {
    /// Bind address (e.g. 127.0.0.1:14443)
    #[arg(long, short, default_value = "127.0.0.1:14443")]
    host: String,
    /// Folder path to store keys in encrypted form; keys persist across restarts
    #[arg(long)]
    keys_dir: Option<std::path::PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let version = env!("CARGO_PKG_VERSION");
    let root_key = derive_root_key(&device_id(), &user_id(), version)
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    if let Some(ref d) = args.keys_dir {
        log::info!("whitebox listening on {}, keys-dir={}", args.host, d.display());
    } else {
        log::info!("whitebox listening on {} (keys in memory only)", args.host);
    }
    server::run(&args.host, root_key, args.keys_dir.as_deref()).await
}

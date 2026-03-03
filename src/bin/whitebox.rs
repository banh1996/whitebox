//! Whitebox server binary. Run: ./whitebox --host 127.0.0.1:14443 --keyin <secret> [--keys-dir /path]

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
    /// Auth keyin (shared secret for session authentication)
    #[arg(long, short)]
    keyin: String,
    /// Folder path to store keys in encrypted form; keys persist across restarts
    #[arg(long)]
    keys_dir: Option<std::path::PathBuf>,
}

fn init_log() -> anyhow::Result<()> {
    if std::path::Path::new("log_config.yaml").exists() {
        log4rs::init_file("log_config.yaml", Default::default())
            .map_err(|e| anyhow::anyhow!("log init: {}", e))?;
    } else {
        let stdout = ConsoleAppender::builder()
            .encoder(Box::new(PatternEncoder::new("{d(%Y-%m-%d %H:%M:%S)} {l} {t} - {m}{n}")))
            .build();
        let config = Config::builder()
            .appender(Appender::builder().build("stdout", Box::new(stdout)))
            .build(Root::builder().appender("stdout").build(LevelFilter::Info))
            .map_err(|e| anyhow::anyhow!("log config: {}", e))?;
        log4rs::init_config(config).map_err(|e| anyhow::anyhow!("log init: {}", e))?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_log()?;
    let args = Args::parse();
    let version = env!("CARGO_PKG_VERSION");
    let root_key = derive_root_key(&device_id(), &user_id(), version)
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    if let Some(ref d) = args.keys_dir {
        log::info!("whitebox listening on {}, keys-dir={}", args.host, d.display());
    } else {
        log::info!("whitebox listening on {} (keys in memory only)", args.host);
    }
    server::run(&args.host, root_key, args.keys_dir.as_deref(), &args.keyin).await
}

use clap::{Parser, Subcommand};
use std::{fs::File, io::Read, path::PathBuf};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "svlt", version, about = "SecureVault command-line interface")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show application and format versions.
    Version,
    /// Show build and supported-feature information.
    Info,
    /// Parse the public container header only; does not authenticate or decrypt.
    Inspect { file: PathBuf },
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")))
        .with_target(false)
        .init();

    if let Err(err) = run(Cli::parse()) {
        eprintln!("error: {err}");
        std::process::exit(2);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Version => {
            let info = svlt_core::build_info();
            println!("{} {}", info.name, info.version);
            println!("container format: {}", info.format_version);
        }
        Command::Info => {
            let info = svlt_core::build_info();
            println!("{} {}", info.name, info.version);
            println!("OS: {}", std::env::consts::OS);
            println!("Architecture: {}", std::env::consts::ARCH);
            println!("Format: .svlt v{}", info.format_version);
            println!("Encryption/decryption: NOT IMPLEMENTED (v0.1 scaffold)");
            println!("Virtual drive: NOT IMPLEMENTED (v0.1 scaffold)");
            println!("Cascade4: experimental and disabled");
        }
        Command::Inspect { file } => {
            let mut f = File::open(&file)?;
            let mut header = [0u8; svlt_format::HEADER_LEN];
            f.read_exact(&mut header)?;
            let parsed = svlt_core::inspect_header(&header)?;
            println!("File: {}", file.display());
            println!("Container ID: {}", hex(&parsed.container_id));
            println!("Flags: {:#010x}", parsed.flags);
            println!("Cipher suite: {:?}", parsed.cipher_suite);
            println!("KDF: {:?}", parsed.kdf);
            println!("WARNING: header parsing only; no authentication or integrity verification.");
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

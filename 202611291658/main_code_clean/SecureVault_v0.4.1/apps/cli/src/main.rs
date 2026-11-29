use clap::{Parser, Subcommand};
use std::{
    fs::File,
    io::Read,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(name = "svlt", version, about = "SecureVault command-line interface")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show application and container format versions.
    Version,
    /// Show implemented and planned feature information.
    Info,
    /// Parse the public container header only; does not authenticate or decrypt.
    Inspect { file: PathBuf },
    /// Encrypt a file into a new .svlt container.
    Encrypt { input: PathBuf, output: PathBuf },
    /// Decrypt a .svlt container into a new file.
    Decrypt { input: PathBuf, output: PathBuf },
    /// Authenticate every record without writing plaintext to disk.
    Verify { file: PathBuf },
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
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
            println!("Encryption: AES-256-GCM");
            println!("Password KDF: Argon2id");
            println!("Key derivation: HKDF-SHA-256");
            println!("Authenticated chunk streaming: implemented");
            println!("Full-container verification without plaintext output: implemented");
            println!("Archive / virtual drive / GUI: not implemented");
            println!("Serpent / Twofish / Camellia / cipher cascade: disabled");
        }
        Command::Inspect { file } => {
            let mut f = File::open(&file)?;
            let mut header = [0u8; svlt_format::HEADER_LEN];
            f.read_exact(&mut header)?;
            let parsed = svlt_core::inspect_header(&header)?;
            let metadata = std::fs::metadata(&file)?;
            println!("File: {}", file.display());
            println!("File size: {} bytes", metadata.len());
            println!("Container ID: {}", hex(&parsed.container_id));
            println!("Format version: {}", svlt_format::FORMAT_VERSION);
            println!("Cipher suite: {:?}", parsed.cipher_suite);
            println!("KDF: {:?}", parsed.kdf);
            println!(
                "Argon2id: memory={} KiB, iterations={}, parallelism={}",
                parsed.argon2_memory_kib, parsed.argon2_iterations, parsed.argon2_parallelism
            );
            println!("Chunk size: {} bytes", parsed.chunk_size);
            println!("Structural status: fixed header parsed successfully");
            println!("WARNING: header parsing only; records, authentication tags, and file integrity are not verified.");
        }
        Command::Encrypt { input, output } => {
            let password = Zeroizing::new(rpassword::prompt_password("Encryption password: ")?);
            let confirmation = Zeroizing::new(rpassword::prompt_password("Confirm password: ")?);
            if password.as_str() != confirmation.as_str() {
                return Err("passwords do not match".into());
            }
            svlt_core::encrypt_file(&input, &output, password.as_bytes())?;
            println!("Encrypted successfully: {}", output.display());
        }
        Command::Decrypt { input, output } => {
            // ctrlc's handler only flips an atomic flag. All filesystem cleanup
            // remains in normal Rust control flow, never inside the handler.
            let cancelled = Arc::new(AtomicBool::new(false));
            let signal_flag = Arc::clone(&cancelled);
            ctrlc::set_handler(move || {
                signal_flag.store(true, Ordering::SeqCst);
            })?;

            let password = Zeroizing::new(rpassword::prompt_password("Decryption password: ")?);
            svlt_core::decrypt_file_with_cancel(
                &input,
                &output,
                password.as_bytes(),
                || cancelled.load(Ordering::SeqCst),
            )?;
            println!("Decrypted successfully: {}", output.display());
        }
        Command::Verify { file } => {
            let password = Zeroizing::new(rpassword::prompt_password("Verification password: ")?);
            svlt_core::verify_file(&file, password.as_bytes())?;
            println!("Verification successful: all records and authentication tags are valid.");
            println!("No plaintext file was created.");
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

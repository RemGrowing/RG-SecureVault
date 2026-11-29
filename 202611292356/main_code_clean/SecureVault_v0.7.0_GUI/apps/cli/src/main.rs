use clap::{Parser, Subcommand};
use std::{
    fs::File,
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
    /// Encrypt a single file into a new Format-v3 .svlt container.
    Encrypt {
        input: PathBuf,
        output: PathBuf,
        #[arg(long, value_parser = ["aes-gcm", "cascade4"], default_value = "aes-gcm")]
        suite: String,
        #[arg(long, value_parser = ["standard", "high", "maximum"], default_value = "standard")]
        kdf_profile: String,
    },
    /// Decrypt a single-file .svlt container into a new file.
    Decrypt { input: PathBuf, output: PathBuf },
    /// Authenticate every record without writing plaintext to disk.
    Verify { file: PathBuf },
    /// Encrypted archive operations.
    Archive {
        #[command(subcommand)]
        command: ArchiveCommand,
    },
    /// Encrypted Vault object-store operations.
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
    /// Operations that apply to encrypted containers.
    Container {
        #[command(subcommand)]
        command: ContainerCommand,
    },
}

#[derive(Debug, Subcommand)]
enum VaultCommand {
    /// Create an encrypted Vault container.
    Create {
        container: PathBuf,
        #[arg(long, value_parser = ["fixed", "dynamic"])]
        mode: String,
        #[arg(long)]
        capacity: Option<u64>,
        #[arg(long)]
        maximum: Option<u64>,
    },
    /// Detect and stream a legacy v0.5 Vault snapshot into a new container.
    MigrateV05 {
        source: PathBuf,
        destination: PathBuf,
    },
    /// Display Vault usage and capacity.
    Status { container: PathBuf },
    /// Authenticate the encrypted Vault manifest and every file object.
    Check { container: PathBuf },
    /// Increase the logical capacity of a fixed-capacity Vault.
    Resize { container: PathBuf, capacity: u64 },
    /// List entries in the Vault root or a directory.
    List {
        container: PathBuf,
        path: Option<PathBuf>,
    },
    /// Create an empty file inside the Vault.
    CreateFile { container: PathBuf, path: PathBuf },
    /// Create a directory inside the Vault.
    Mkdir { container: PathBuf, path: PathBuf },
    /// Stream a host file into the encrypted Vault object store.
    Put {
        container: PathBuf,
        source: PathBuf,
        destination: PathBuf,
    },
    /// Copy a file from the Vault to a new host file.
    Get {
        container: PathBuf,
        source: PathBuf,
        destination: PathBuf,
    },
    /// Delete a file inside the Vault.
    RemoveFile { container: PathBuf, path: PathBuf },
    /// Delete an empty directory inside the Vault.
    RemoveDir { container: PathBuf, path: PathBuf },
    /// Rename or move a Vault entry.
    Rename {
        container: PathBuf,
        from: PathBuf,
        to: PathBuf,
    },
    /// Remove unreferenced encrypted objects after syncing the manifest.
    Optimize { container: PathBuf },
    /// Re-encrypt the Vault object generation and commit a new encrypted manifest under the new password.
    ChangePassword { container: PathBuf },
    /// Change the maximum size of a dynamic Vault.
    SetMaximum {
        container: PathBuf,
        #[arg(long, conflicts_with = "unlimited")]
        maximum: Option<u64>,
        #[arg(long)]
        unlimited: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ContainerCommand {
    /// Change all password Key Slots, preserving Format-v3 encrypted payload bytes.
    ChangePassword { input: PathBuf, output: PathBuf },
    /// Add another password Key Slot (maximum four slots).
    AddPassword {
        input: PathBuf,
        output: PathBuf,
        #[arg(long)]
        slot_id: u16,
    },
    /// Remove a Key Slot while preserving at least one remaining slot.
    RemovePassword {
        input: PathBuf,
        output: PathBuf,
        #[arg(long)]
        slot_id: u16,
    },
    /// Display non-secret Key Slot identifiers and KDF profiles.
    Slots { input: PathBuf },
}

#[derive(Debug, Subcommand)]
enum ArchiveCommand {
    /// Create one encrypted archive from one or more files/directories.
    Create {
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = 3)]
        compression_level: i32,
        #[arg(long, value_parser = ["aes-gcm", "cascade4"], default_value = "aes-gcm")]
        suite: String,
        #[arg(long, value_parser = ["standard", "high", "maximum"], default_value = "standard")]
        kdf_profile: String,
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
    },
    /// List files and directories in an encrypted archive.
    List { archive: PathBuf },
    /// Verify container authentication and the complete archive payload.
    Verify { archive: PathBuf },
    /// Extract one file by its encrypted archive-relative path.
    ExtractFile {
        archive: PathBuf,
        entry_path: String,
        destination: PathBuf,
    },
    /// Extract an archive into a new directory; existing destinations are rejected.
    Extract {
        archive: PathBuf,
        destination: PathBuf,
    },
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
            println!("Encryption: AES-256-GCM (supported), Cascade4 (disabled pending independent review)");
            println!("Password KDF: Argon2id; DEK Key Slots (up to four)");
            println!("Key derivation: HKDF-SHA-256");
            println!("Format v2 read compatibility: enabled");
            println!("Format v3: random DEK + password Key Slots");
            println!("Encrypted archive create/list/verify/extract: implemented");
            println!("Vault: encrypted manifest and per-file authenticated blob store");
            println!("GUI: Tauri development UI; not production-complete");
            println!(
                "OS virtual drive mounting: WinFsp/FUSE adapters are not included in this build"
            );
        }
        Command::Inspect { file } => {
            let parsed = svlt_core::read_parsed_header_from_file(&file)?;
            let metadata = std::fs::metadata(&file)?;
            println!("File: {}", file.display());
            println!("File size: {} bytes", metadata.len());
            match parsed {
                svlt_format::ParsedHeader::V2(header) => {
                    println!("Container ID: {}", hex(&header.container_id));
                    println!("Format version: 2 (legacy)");
                    println!("Cipher suite: {:?}", header.cipher_suite);
                    println!("KDF: {:?}", header.kdf);
                    println!(
                        "Argon2id: memory={} KiB, iterations={}, parallelism={}",
                        header.argon2_memory_kib,
                        header.argon2_iterations,
                        header.argon2_parallelism
                    );
                    println!("Chunk size: {} bytes", header.chunk_size);
                }
                svlt_format::ParsedHeader::V3(header) => {
                    println!("Container ID: {}", hex(&header.container_id));
                    println!("Format version: 3");
                    println!("Cipher suite: {:?}", header.cipher_suite);
                    println!("Chunk size: {} bytes", header.chunk_size);
                    println!("Key Slots: {}", header.key_slots.len());
                    for slot in header.key_slots {
                        println!(
                            "  Slot {}: Argon2id memory={} KiB, iterations={}, parallelism={}",
                            slot.id,
                            slot.profile.memory_kib,
                            slot.profile.iterations,
                            slot.profile.parallelism
                        );
                    }
                }
            }
            println!("Structural status: header parsed successfully");
            println!("WARNING: header parsing only; record authentication and file integrity are not verified.");
        }
        Command::Encrypt {
            input,
            output,
            suite,
            kdf_profile,
        } => {
            let password = prompt_new_password("Encryption password: ")?;
            svlt_core::encrypt_file_with_options(
                &input,
                &output,
                password.as_bytes(),
                svlt_format::DEFAULT_CHUNK_SIZE,
                parse_suite(&suite)?,
                parse_kdf_profile(&kdf_profile)?,
            )?;
            println!("Encrypted successfully: {}", output.display());
        }
        Command::Decrypt { input, output } => {
            let cancelled = Arc::new(AtomicBool::new(false));
            let signal_flag = Arc::clone(&cancelled);
            ctrlc::set_handler(move || {
                signal_flag.store(true, Ordering::SeqCst);
            })?;
            let password = Zeroizing::new(rpassword::prompt_password("Decryption password: ")?);
            svlt_core::decrypt_file_with_cancel(&input, &output, password.as_bytes(), || {
                cancelled.load(Ordering::SeqCst)
            })?;
            println!("Decrypted successfully: {}", output.display());
        }
        Command::Verify { file } => {
            let password = Zeroizing::new(rpassword::prompt_password("Verification password: ")?);
            svlt_core::verify_file(&file, password.as_bytes())?;
            println!("Verification successful: all records and authentication tags are valid.");
            println!("No plaintext file was created.");
        }
        Command::Archive { command } => run_archive(command)?,
        Command::Vault { command } => run_vault(command)?,
        Command::Container { command } => run_container(command)?,
    }
    Ok(())
}

fn run_archive(command: ArchiveCommand) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        ArchiveCommand::Create {
            output,
            compression_level,
            suite,
            kdf_profile,
            inputs,
        } => {
            let password = prompt_new_password("Archive password: ")?;
            let service = svlt_archive::ArchiveService::with_options(
                compression_level,
                parse_suite(&suite)?,
                parse_kdf_profile(&kdf_profile)?,
            )?;
            let report = service.create(&inputs, &output, password.as_bytes())?;
            println!("Encrypted archive created: {}", output.display());
            print_report(&report);
        }
        ArchiveCommand::List { archive } => {
            let password = Zeroizing::new(rpassword::prompt_password("Archive password: ")?);
            let entries =
                svlt_archive::ArchiveService::new().list(&archive, password.as_bytes())?;
            for entry in &entries {
                let marker = match entry.kind {
                    svlt_archive::ArchiveEntryKind::Directory => "DIR ",
                    svlt_archive::ArchiveEntryKind::File => "FILE",
                };
                println!("{marker} {:>12}  {}", entry.size, entry.path);
            }
            println!("{} entries", entries.len());
        }
        ArchiveCommand::Verify { archive } => {
            let password = Zeroizing::new(rpassword::prompt_password("Archive password: ")?);
            let report =
                svlt_archive::ArchiveService::new().verify(&archive, password.as_bytes())?;
            println!("Archive verification successful.");
            print_report(&report);
            println!("No plaintext destination was created.");
        }
        ArchiveCommand::ExtractFile {
            archive,
            entry_path,
            destination,
        } => {
            let password = Zeroizing::new(rpassword::prompt_password("Archive password: ")?);
            let report = svlt_archive::ArchiveService::new().extract_file(
                &archive,
                &entry_path,
                &destination,
                password.as_bytes(),
            )?;
            println!(
                "Archive file extracted: {} -> {}",
                entry_path,
                destination.display()
            );
            print_report(&report);
        }
        ArchiveCommand::Extract {
            archive,
            destination,
        } => {
            let password = Zeroizing::new(rpassword::prompt_password("Archive password: ")?);
            let report = svlt_archive::ArchiveService::new().extract(
                &archive,
                &destination,
                password.as_bytes(),
            )?;
            println!("Archive extracted: {}", destination.display());
            print_report(&report);
        }
    }
    Ok(())
}

fn run_vault(command: VaultCommand) -> Result<(), Box<dyn std::error::Error>> {
    use svlt_vault::{CapacityMode, VaultService};

    match command {
        VaultCommand::Create {
            container,
            mode,
            capacity,
            maximum,
        } => {
            let password = prompt_new_password("Vault password: ")?;
            let capacity_mode = match mode.as_str() {
                "fixed" => {
                    if maximum.is_some() {
                        return Err("--maximum is only valid with --mode dynamic".into());
                    }
                    CapacityMode::Fixed(capacity.ok_or("--capacity is required for fixed mode")?)
                }
                "dynamic" => {
                    if capacity.is_some() {
                        return Err("--capacity is only valid with --mode fixed".into());
                    }
                    CapacityMode::Dynamic { maximum }
                }
                _ => return Err("invalid capacity mode".into()),
            };
            let vault = VaultService::create(&container, capacity_mode, password.as_bytes())?;
            vault.unmount()?;
            println!("Encrypted Vault created: {}", container.display());
        }
        VaultCommand::MigrateV05 {
            source,
            destination,
        } => {
            let old_password =
                Zeroizing::new(rpassword::prompt_password("Legacy Vault password: ")?);
            let new_password = prompt_new_password("New Vault password: ")?;
            let report = VaultService::migrate_v05_snapshot(
                &source,
                &destination,
                old_password.as_bytes(),
                new_password.as_bytes(),
            )?;
            println!(
                "Migrated {} files, {} directories, {} bytes to {}.",
                report.files,
                report.directories,
                report.bytes,
                destination.display()
            );
            println!(
                "The legacy source was retained. Destination verification: {}",
                report.verified
            );
        }
        VaultCommand::Status { container } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let vault = VaultService::open(&container, password.as_bytes())?;
            print_vault_status(&vault.status()?);
        }
        VaultCommand::Check { container } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let vault = VaultService::open(&container, password.as_bytes())?;
            vault.verify_all()?;
            let status = vault.status()?;
            println!("Vault manifest and every encrypted file object authenticated successfully.");
            print_vault_status(&status);
        }
        VaultCommand::Resize {
            container,
            capacity,
        } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let mut vault = VaultService::open(&container, password.as_bytes())?;
            vault.resize(capacity)?;
            vault.unmount()?;
            println!("Vault capacity updated to {capacity} bytes.");
        }
        VaultCommand::List { container, path } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let vault = VaultService::open(&container, password.as_bytes())?;
            let path = path.unwrap_or_default();
            for entry in vault.list(&path)? {
                let marker = if entry.is_directory { "DIR " } else { "FILE" };
                println!("{marker} {:>12}  {}", entry.size, entry.path);
            }
        }
        VaultCommand::CreateFile { container, path } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let mut vault = VaultService::open(&container, password.as_bytes())?;
            vault.create_file(&path)?;
            vault.unmount()?;
            println!("Created Vault file: {}", path.display());
        }
        VaultCommand::Mkdir { container, path } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let mut vault = VaultService::open(&container, password.as_bytes())?;
            vault.create_dir(&path)?;
            vault.unmount()?;
            println!("Created Vault directory: {}", path.display());
        }
        VaultCommand::Put {
            container,
            source,
            destination,
        } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let source_file = File::open(&source)?;
            let mut vault = VaultService::open(&container, password.as_bytes())?;
            vault.write_file_from(&destination, source_file)?;
            vault.unmount()?;
            println!("Copied into Vault: {}", destination.display());
        }
        VaultCommand::Get {
            container,
            source,
            destination,
        } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let vault = VaultService::open(&container, password.as_bytes())?;
            let parent = destination
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new("."));
            let mut staged = tempfile::NamedTempFile::new_in(parent)?;
            vault.read_file_to(&source, staged.as_file_mut())?;
            staged.as_file().sync_all()?;
            staged
                .persist_noclobber(&destination)
                .map_err(|error| error.error)?;
            println!("Copied from Vault: {}", destination.display());
        }
        VaultCommand::RemoveFile { container, path } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let mut vault = VaultService::open(&container, password.as_bytes())?;
            vault.remove_file(&path)?;
            vault.unmount()?;
            println!("Removed Vault file: {}", path.display());
        }
        VaultCommand::RemoveDir { container, path } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let mut vault = VaultService::open(&container, password.as_bytes())?;
            vault.remove_dir(&path)?;
            vault.unmount()?;
            println!("Removed Vault directory: {}", path.display());
        }
        VaultCommand::Rename {
            container,
            from,
            to,
        } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let mut vault = VaultService::open(&container, password.as_bytes())?;
            vault.rename(&from, &to)?;
            vault.unmount()?;
            println!(
                "Renamed Vault entry: {} -> {}",
                from.display(),
                to.display()
            );
        }
        VaultCommand::Optimize { container } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let mut vault = VaultService::open(&container, password.as_bytes())?;
            vault.optimize()?;
            println!("Vault encrypted object store optimized.");
        }
        VaultCommand::ChangePassword { container } => {
            let password = Zeroizing::new(rpassword::prompt_password("Current Vault password: ")?);
            let new_password = prompt_new_password("New Vault password: ")?;
            let mut vault = VaultService::open(&container, password.as_bytes())?;
            vault.change_password(new_password.as_bytes())?;
            println!("Vault password changed. The old password no longer opens this container.");
        }
        VaultCommand::SetMaximum {
            container,
            maximum,
            unlimited,
        } => {
            let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
            let mut vault = VaultService::open(&container, password.as_bytes())?;
            if !unlimited && maximum.is_none() {
                return Err("specify --maximum <BYTES> or --unlimited".into());
            }
            vault.set_dynamic_maximum(if unlimited { None } else { maximum })?;
            vault.unmount()?;
            println!("Dynamic Vault maximum updated.");
        }
    }
    Ok(())
}

fn run_container(command: ContainerCommand) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        ContainerCommand::ChangePassword { input, output } => {
            let old_password = Zeroizing::new(rpassword::prompt_password("Current password: ")?);
            let new_password = prompt_new_password("New password: ")?;
            svlt_core::change_password_file(
                &input,
                &output,
                old_password.as_bytes(),
                new_password.as_bytes(),
            )?;
            println!(
                "Container with replaced Key Slot created: {}",
                output.display()
            );
            println!("The original container was retained.");
        }
        ContainerCommand::AddPassword {
            input,
            output,
            slot_id,
        } => {
            let current = Zeroizing::new(rpassword::prompt_password("Existing slot password: ")?);
            let added = prompt_new_password("New slot password: ")?;
            svlt_core::add_password_slot_file(
                &input,
                &output,
                current.as_bytes(),
                slot_id,
                added.as_bytes(),
                parse_kdf_profile("standard")?,
            )?;
            println!("Key Slot {slot_id} added: {}", output.display());
        }
        ContainerCommand::RemovePassword {
            input,
            output,
            slot_id,
        } => {
            let current = Zeroizing::new(rpassword::prompt_password("Remaining slot password: ")?);
            svlt_core::remove_password_slot_file(&input, &output, current.as_bytes(), slot_id)?;
            println!("Key Slot {slot_id} removed: {}", output.display());
        }
        ContainerCommand::Slots { input } => {
            match svlt_core::read_parsed_header_from_file(&input)? {
                svlt_format::ParsedHeader::V2(_) => {
                    println!("Format v2 has no independent DEK Key Slots.")
                }
                svlt_format::ParsedHeader::V3(header) => {
                    println!(
                        "Key Slots: {} / {}",
                        header.key_slots.len(),
                        svlt_format::V3_MAX_KEY_SLOTS
                    );
                    for slot in header.key_slots {
                        println!(
                            "Slot {}: Argon2id memory={} KiB, iterations={}, parallelism={}",
                            slot.id,
                            slot.profile.memory_kib,
                            slot.profile.iterations,
                            slot.profile.parallelism
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn print_vault_status(status: &svlt_vault::VaultStatus) {
    println!("Mode: {:?}", status.mode);
    println!("Used bytes: {}", status.used_bytes);
    match status.capacity_limit {
        Some(limit) => println!("Capacity limit: {limit}"),
        None => println!("Capacity limit: unlimited (subject to host/storage limits)"),
    }
    println!("Uncommitted changes: {}", status.dirty);
}

fn prompt_new_password(prompt: &str) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let password = Zeroizing::new(rpassword::prompt_password(prompt)?);
    let confirmation = Zeroizing::new(rpassword::prompt_password("Confirm password: ")?);
    if password.is_empty() {
        return Err("password must not be empty".into());
    }
    if password.as_str() != confirmation.as_str() {
        return Err("passwords do not match".into());
    }
    Ok(password)
}

fn parse_suite(value: &str) -> Result<svlt_format::CipherSuiteId, Box<dyn std::error::Error>> {
    match value {
        "aes-gcm" => Ok(svlt_format::CipherSuiteId::Aes256Gcm),
        "cascade4" => Ok(svlt_format::CipherSuiteId::Cascade4Experimental1),
        _ => Err(format!("unsupported cipher suite: {value}").into()),
    }
}

fn parse_kdf_profile(
    value: &str,
) -> Result<svlt_format::Argon2Profile, Box<dyn std::error::Error>> {
    match value {
        "standard" => Ok(svlt_format::Argon2Profile::STANDARD),
        "high" => Ok(svlt_format::Argon2Profile::HIGH),
        "maximum" => Ok(svlt_format::Argon2Profile::MAXIMUM),
        _ => Err(format!("unsupported KDF profile: {value}").into()),
    }
}

fn print_report(report: &svlt_archive::ArchiveReport) {
    println!("Entries: {}", report.entries);
    println!("Uncompressed bytes: {}", report.uncompressed_bytes);
    println!("Encrypted bytes: {}", report.encrypted_bytes);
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

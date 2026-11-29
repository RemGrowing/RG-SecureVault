use std::{fs::File, path::PathBuf};
use zeroize::Zeroizing;

#[tauri::command]
async fn archive_create(
    inputs: Vec<String>,
    output: String,
    password: String,
    compression_level: i32,
) -> Result<svlt_archive::ArchiveReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let inputs = inputs.into_iter().map(PathBuf::from).collect::<Vec<_>>();
        svlt_archive::ArchiveService::with_compression_level(compression_level)?
            .create(&inputs, &PathBuf::from(output), password.as_bytes())
    })
    .await
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())
}

#[tauri::command]
async fn archive_list(
    archive: String,
    password: String,
) -> Result<Vec<svlt_archive::ArchiveEntryInfo>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        svlt_archive::ArchiveService::new().list(&PathBuf::from(archive), password.as_bytes())
    })
    .await
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())
}

#[tauri::command]
async fn archive_verify(
    archive: String,
    password: String,
) -> Result<svlt_archive::ArchiveReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        svlt_archive::ArchiveService::new().verify(&PathBuf::from(archive), password.as_bytes())
    })
    .await
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())
}

#[tauri::command]
async fn archive_extract(
    archive: String,
    destination: String,
    password: String,
) -> Result<svlt_archive::ArchiveReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        svlt_archive::ArchiveService::new().extract(
            &PathBuf::from(archive),
            &PathBuf::from(destination),
            password.as_bytes(),
        )
    })
    .await
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())
}


#[tauri::command]
async fn archive_extract_file(
    archive: String,
    entry_path: String,
    destination: String,
    password: String,
) -> Result<svlt_archive::ArchiveReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        svlt_archive::ArchiveService::new().extract_file(
            &PathBuf::from(archive),
            &entry_path,
            &PathBuf::from(destination),
            password.as_bytes(),
        )
    })
    .await
    .map_err(|error| error.to_string())?
    .map_err(|error| error.to_string())
}


#[tauri::command]
async fn container_change_password(
    input: String,
    output: String,
    old_password: String,
    new_password: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let old_password = Zeroizing::new(old_password);
        let new_password = Zeroizing::new(new_password);
        svlt_core::change_password_file(
            &PathBuf::from(input),
            &PathBuf::from(output),
            old_password.as_bytes(),
            new_password.as_bytes(),
        ).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}


#[derive(serde::Serialize)]
struct KeySlotInfo {
    format_version: u16,
    slots: Vec<KeySlotDetail>,
}

#[derive(serde::Serialize)]
struct KeySlotDetail {
    id: u16,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

#[tauri::command]
async fn container_slots(input: String) -> Result<KeySlotInfo, String> {
    tauri::async_runtime::spawn_blocking(move || {
        match svlt_core::read_parsed_header_from_file(&PathBuf::from(input))
            .map_err(|error| error.to_string())? {
            svlt_format::ParsedHeader::V2(_) => Ok(KeySlotInfo { format_version: 2, slots: Vec::new() }),
            svlt_format::ParsedHeader::V3(header) => Ok(KeySlotInfo {
                format_version: 3,
                slots: header.key_slots.into_iter().map(|slot| KeySlotDetail {
                    id: slot.id,
                    memory_kib: slot.profile.memory_kib,
                    iterations: slot.profile.iterations,
                    parallelism: slot.profile.parallelism,
                }).collect(),
            }),
        }
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn container_add_password_slot(
    input: String, output: String, current_password: String, new_password: String, slot_id: u16,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let current_password = Zeroizing::new(current_password);
        let new_password = Zeroizing::new(new_password);
        svlt_core::add_password_slot_file(
            &PathBuf::from(input), &PathBuf::from(output), current_password.as_bytes(),
            slot_id, new_password.as_bytes(), svlt_format::Argon2Profile::STANDARD,
        ).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn container_remove_password_slot(
    input: String, output: String, remaining_password: String, slot_id: u16,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let remaining_password = Zeroizing::new(remaining_password);
        svlt_core::remove_password_slot_file(
            &PathBuf::from(input), &PathBuf::from(output), remaining_password.as_bytes(), slot_id,
        ).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_create(
    container: String,
    mode: String,
    capacity: Option<u64>,
    maximum: Option<u64>,
    password: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let mode = match mode.as_str() {
            "fixed" => svlt_vault::CapacityMode::Fixed(
                capacity.ok_or_else(|| "capacity is required for fixed mode".to_string())?,
            ),
            "dynamic" => svlt_vault::CapacityMode::Dynamic { maximum },
            _ => return Err("invalid Vault capacity mode".to_string()),
        };
        let vault = svlt_vault::VaultService::create(
            &PathBuf::from(container),
            mode,
            password.as_bytes(),
        )
        .map_err(|error| error.to_string())?;
        vault.unmount().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}


#[tauri::command]
async fn vault_migrate_v05(
    source: String,
    destination: String,
    old_password: String,
    new_password: String,
) -> Result<svlt_vault::MigrationReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let old_password = Zeroizing::new(old_password);
        let new_password = Zeroizing::new(new_password);
        svlt_vault::VaultService::migrate_v05_snapshot(
            std::path::Path::new(&source),
            std::path::Path::new(&destination),
            old_password.as_bytes(),
            new_password.as_bytes(),
        )
        .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_status(
    container: String,
    password: String,
) -> Result<svlt_vault::VaultStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let vault = svlt_vault::VaultService::open(
            &PathBuf::from(container),
            password.as_bytes(),
        )
        .map_err(|error| error.to_string())?;
        vault.status().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_check(
    container: String,
    password: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let vault = svlt_vault::VaultService::open(
            &PathBuf::from(container), password.as_bytes(),
        ).map_err(|error| error.to_string())?;
        vault.verify_all().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_list(
    container: String,
    password: String,
    path: Option<String>,
) -> Result<Vec<svlt_vault::VaultEntry>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let vault = svlt_vault::VaultService::open(
            &PathBuf::from(container),
            password.as_bytes(),
        )
        .map_err(|error| error.to_string())?;
        let relative = path.unwrap_or_default();
        vault.list(std::path::Path::new(&relative))
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}


#[tauri::command]
async fn vault_change_password(
    container: String,
    current_password: String,
    new_password: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let current_password = Zeroizing::new(current_password);
        let new_password = Zeroizing::new(new_password);
        let mut vault = svlt_vault::VaultService::open(
            &PathBuf::from(container),
            current_password.as_bytes(),
        ).map_err(|error| error.to_string())?;
        vault.change_password(new_password.as_bytes())
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_set_maximum(
    container: String,
    password: String,
    maximum: Option<u64>,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let mut vault = svlt_vault::VaultService::open(
            &PathBuf::from(container), password.as_bytes(),
        ).map_err(|error| error.to_string())?;
        vault.set_dynamic_maximum(maximum).map_err(|error| error.to_string())?;
        vault.unmount().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_put(
    container: String,
    source: String,
    destination: String,
    password: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let mut source = File::open(source).map_err(|error| error.to_string())?;
        let mut vault = svlt_vault::VaultService::open(
            &PathBuf::from(container),
            password.as_bytes(),
        )
        .map_err(|error| error.to_string())?;
        vault.write_file_from(&PathBuf::from(destination), &mut source)
            .map_err(|error| error.to_string())?;
        vault.unmount().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_get(
    container: String,
    source: String,
    destination: String,
    password: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let vault = svlt_vault::VaultService::open(
            &PathBuf::from(container),
            password.as_bytes(),
        )
        .map_err(|error| error.to_string())?;
        let destination = PathBuf::from(destination);
        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let mut staged = tempfile::NamedTempFile::new_in(parent)
            .map_err(|error| error.to_string())?;
        vault.read_file_to(&PathBuf::from(source), staged.as_file_mut())
            .map_err(|error| error.to_string())?;
        staged.as_file().sync_all().map_err(|error| error.to_string())?;
        staged.persist_noclobber(&destination).map_err(|error| error.error.to_string())?;
        Ok(())
    })
    .await
    .map_err(|error| error.to_string())?
}


#[tauri::command]
async fn vault_create_file(
    container: String,
    path: String,
    password: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let mut vault = svlt_vault::VaultService::open(&PathBuf::from(container), password.as_bytes())
            .map_err(|error| error.to_string())?;
        vault.create_file(&PathBuf::from(path)).map_err(|error| error.to_string())?;
        vault.unmount().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_mkdir(
    container: String,
    path: String,
    password: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let mut vault = svlt_vault::VaultService::open(&PathBuf::from(container), password.as_bytes())
            .map_err(|error| error.to_string())?;
        vault.create_dir(&PathBuf::from(path)).map_err(|error| error.to_string())?;
        vault.unmount().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_remove_file(
    container: String,
    path: String,
    password: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let mut vault = svlt_vault::VaultService::open(&PathBuf::from(container), password.as_bytes())
            .map_err(|error| error.to_string())?;
        vault.remove_file(&PathBuf::from(path)).map_err(|error| error.to_string())?;
        vault.unmount().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_remove_dir(
    container: String,
    path: String,
    password: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let mut vault = svlt_vault::VaultService::open(&PathBuf::from(container), password.as_bytes())
            .map_err(|error| error.to_string())?;
        vault.remove_dir(&PathBuf::from(path)).map_err(|error| error.to_string())?;
        vault.unmount().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_rename(
    container: String,
    from: String,
    to: String,
    password: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let mut vault = svlt_vault::VaultService::open(&PathBuf::from(container), password.as_bytes())
            .map_err(|error| error.to_string())?;
        vault.rename(&PathBuf::from(from), &PathBuf::from(to)).map_err(|error| error.to_string())?;
        vault.unmount().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_resize(
    container: String,
    capacity: u64,
    password: String,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let mut vault = svlt_vault::VaultService::open(&PathBuf::from(container), password.as_bytes())
            .map_err(|error| error.to_string())?;
        vault.resize(capacity).map_err(|error| error.to_string())?;
        vault.unmount().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn vault_optimize(container: String, password: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(password);
        let mut vault = svlt_vault::VaultService::open(&PathBuf::from(container), password.as_bytes())
            .map_err(|error| error.to_string())?;
        vault.optimize().map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())?
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            archive_create,
            archive_list,
            archive_verify,
            archive_extract,
            archive_extract_file,
            container_change_password,
            container_slots,
            container_add_password_slot,
            container_remove_password_slot,
            vault_create,
            vault_migrate_v05,
            vault_status,
            vault_check,
            vault_list,
            vault_create_file,
            vault_mkdir,
            vault_remove_file,
            vault_remove_dir,
            vault_rename,
            vault_resize,
            vault_optimize,
            vault_change_password,
            vault_set_maximum,
            vault_put,
            vault_get
        ])
        .run(tauri::generate_context!())
        .expect("failed to run SecureVault GUI");
}

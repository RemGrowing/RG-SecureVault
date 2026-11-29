import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";

type ArchiveEntry = { path: string; kind: "file" | "directory"; size: number };
type ArchiveReport = { entries: number; uncompressed_bytes: number; encrypted_bytes: number };
type VaultStatus = {
  mode: { fixed?: number; dynamic?: { maximum: number | null } };
  used_bytes: number;
  capacity_limit: number | null;
  dirty: boolean;
};
type VaultEntry = { path: string; is_directory: boolean; size: number };
type KeySlotInfo = { format_version: number; slots: { id: number; memory_kib: number; iterations: number; parallelism: number }[] };

type Tab = "archive" | "vault";

export default function App() {
  const [tab, setTab] = useState<Tab>("archive");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("Ready");
  const [archivePath, setArchivePath] = useState("");
  const [archiveInputs, setArchiveInputs] = useState("");
  const [archiveDestination, setArchiveDestination] = useState("");
  const [archiveEntryPath, setArchiveEntryPath] = useState("");
  const [archiveFileDestination, setArchiveFileDestination] = useState("");
  const [archivePassword, setArchivePassword] = useState("");
  const [archiveConfirm, setArchiveConfirm] = useState("");
  const [rekeyInput, setRekeyInput] = useState("");
  const [rekeyOutput, setRekeyOutput] = useState("");
  const [rekeyOldPassword, setRekeyOldPassword] = useState("");
  const [rekeyNewPassword, setRekeyNewPassword] = useState("");
  const [rekeyConfirmPassword, setRekeyConfirmPassword] = useState("");
  const [slotInput, setSlotInput] = useState("");
  const [slotOutput, setSlotOutput] = useState("");
  const [slotCurrentPassword, setSlotCurrentPassword] = useState("");
  const [slotNewPassword, setSlotNewPassword] = useState("");
  const [slotId, setSlotId] = useState("2");
  const [slotInfo, setSlotInfo] = useState<KeySlotInfo | null>(null);
  const [entries, setEntries] = useState<ArchiveEntry[]>([]);
  const [archiveReport, setArchiveReport] = useState<ArchiveReport | null>(null);
  const [vaultPath, setVaultPath] = useState("");
  const [vaultPassword, setVaultPassword] = useState("");
  const [vaultNewPassword, setVaultNewPassword] = useState("");
  const [vaultMode, setVaultMode] = useState<"fixed" | "dynamic">("fixed");
  const [vaultCapacity, setVaultCapacity] = useState("10737418240");
  const [vaultStatus, setVaultStatus] = useState<VaultStatus | null>(null);
  const [vaultEntries, setVaultEntries] = useState<VaultEntry[]>([]);
  const [vaultItem, setVaultItem] = useState("");
  const [vaultListPath, setVaultListPath] = useState("");
  const [hostPath, setHostPath] = useState("");
  const [hostOutputPath, setHostOutputPath] = useState("");
  const [vaultTarget, setVaultTarget] = useState("");

  async function runTask<T>(label: string, task: () => Promise<T>, onSuccess?: (value: T) => void) {
    setBusy(true);
    setMessage(`${label}…`);
    try {
      const value = await task();
      onSuccess?.(value);
      setMessage(`${label}: completed`);
    } catch (error) {
      setMessage(`${label}: ${String(error)}`);
    } finally {
      setBusy(false);
    }
  }

  function checkArchivePassword(): boolean {
    if (!archivePassword || archivePassword !== archiveConfirm) {
      setMessage("Archive password is empty or confirmation does not match.");
      return false;
    }
    return true;
  }

  async function chooseArchiveInputs(directory: boolean) {
    const selected = await open({ directory, multiple: true });
    if (!selected) return;
    const paths = Array.isArray(selected) ? selected : [selected];
    setArchiveInputs((current) => [...current.split(/\r?\n/).map((value) => value.trim()).filter(Boolean), ...paths].join("\n"));
  }

  async function chooseContainerPath(existing: boolean) {
    if (existing) {
      const selected = await open({ multiple: false, filters: [{ name: "SecureVault container", extensions: ["svlt"] }] });
      if (typeof selected === "string") setArchivePath(selected);
    } else {
      const selected = await save({ filters: [{ name: "SecureVault container", extensions: ["svlt"] }] });
      if (selected) setArchivePath(selected);
    }
  }

  async function chooseExtractDirectory() {
    const selected = await open({ directory: true, multiple: false });
    if (typeof selected === "string") setArchiveDestination(selected);
  }

  async function chooseExtractFileOutput() {
    const selected = await save();
    if (selected) setArchiveFileDestination(selected);
  }

  async function chooseVaultContainer(existing: boolean) {
    if (existing) {
      const selected = await open({ multiple: false, filters: [{ name: "SecureVault container", extensions: ["svlt"] }] });
      if (typeof selected === "string") setVaultPath(selected);
    } else {
      const selected = await save({ filters: [{ name: "SecureVault container", extensions: ["svlt"] }] });
      if (selected) setVaultPath(selected);
    }
  }


  async function chooseSlotInput() {
    const selected = await open({ multiple: false, filters: [{ name: "SecureVault container", extensions: ["svlt"] }] });
    if (typeof selected === "string") setSlotInput(selected);
  }

  async function chooseSlotOutput() {
    const selected = await save({ filters: [{ name: "SecureVault container", extensions: ["svlt"] }] });
    if (selected) setSlotOutput(selected);
  }

  async function chooseHostFile() {
    const selected = await open({ multiple: false });
    if (typeof selected === "string") setHostPath(selected);
  }

  async function chooseHostOutput() {
    const selected = await save();
    if (selected) setHostOutputPath(selected);
  }

  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <div className="eyebrow">LOCAL ENCRYPTED STORAGE</div>
          <h1>SecureVault</h1>
          <p className="subtitle">Version 0.7.0 · Development preview</p>
        </div>
        <div className="status-pill">{busy ? "Processing" : "Ready"}</div>
      </header>

      <nav className="tabs" aria-label="Main navigation">
        <button className={tab === "archive" ? "active" : ""} onClick={() => setTab("archive")}>Encrypted Archive</button>
        <button className={tab === "vault" ? "active" : ""} onClick={() => setTab("vault")}>Vault Core</button>
      </nav>

      {tab === "archive" ? (
        <section className="panel-grid">
          <section className="panel">
            <h2>Create archive</h2>
            <label>Input paths <span>One path per line</span></label>
            <textarea value={archiveInputs} onChange={(e) => setArchiveInputs(e.target.value)} placeholder="C:\\Users\\You\\Documents&#10;C:\\Users\\You\\notes.txt" />
            <div className="button-row">
              <button className="secondary" disabled={busy} onClick={() => void chooseArchiveInputs(false)}>Add files…</button>
              <button className="secondary" disabled={busy} onClick={() => void chooseArchiveInputs(true)}>Add folders…</button>
            </div>
            <label>Output .svlt path</label>
            <input value={archivePath} onChange={(e) => setArchivePath(e.target.value)} placeholder="D:\\Secure\\Documents.svlt" />
            <button className="secondary" disabled={busy} onClick={() => void chooseContainerPath(false)}>Choose archive destination…</button>
            <label>Password</label>
            <input type="password" value={archivePassword} onChange={(e) => setArchivePassword(e.target.value)} autoComplete="new-password" />
            <label>Confirm password</label>
            <input type="password" value={archiveConfirm} onChange={(e) => setArchiveConfirm(e.target.value)} autoComplete="new-password" />
            <button disabled={busy} onClick={() => {
              if (!checkArchivePassword()) return;
              const inputs = archiveInputs.split(/\r?\n/).map((v) => v.trim()).filter(Boolean);
              void runTask("Create archive", () => invoke<ArchiveReport>("archive_create", {
                inputs, output: archivePath, password: archivePassword, compressionLevel: 3,
              }), (result) => setArchiveReport(result));
            }}>Create encrypted archive</button>
          </section>

          <section className="panel">
            <h2>Inspect and extract</h2>
            <label>Archive path</label>
            <input value={archivePath} onChange={(e) => setArchivePath(e.target.value)} placeholder="D:\\Secure\\Documents.svlt" />
            <button className="secondary" disabled={busy} onClick={() => void chooseContainerPath(true)}>Choose existing archive…</button>
            <label>Password</label>
            <input type="password" value={archivePassword} onChange={(e) => setArchivePassword(e.target.value)} autoComplete="current-password" />
            <div className="button-row">
              <button className="secondary" disabled={busy} onClick={() => void runTask("List archive", () => invoke<ArchiveEntry[]>("archive_list", { archive: archivePath, password: archivePassword }), setEntries)}>List</button>
              <button className="secondary" disabled={busy} onClick={() => void runTask("Verify archive", () => invoke<ArchiveReport>("archive_verify", { archive: archivePath, password: archivePassword }), setArchiveReport)}>Verify</button>
            </div>
            <label>New extraction directory</label>
            <input value={archiveDestination} onChange={(e) => setArchiveDestination(e.target.value)} placeholder="D:\\Restored" />
            <button className="secondary" disabled={busy} onClick={() => void chooseExtractDirectory()}>Choose extraction directory…</button>
            <button disabled={busy} onClick={() => void runTask("Extract archive", () => invoke<ArchiveReport>("archive_extract", {
              archive: archivePath, destination: archiveDestination, password: archivePassword,
            }), setArchiveReport)}>Extract to new directory</button>
            <label>Archive-relative file path</label>
            <input value={archiveEntryPath} onChange={(e) => setArchiveEntryPath(e.target.value)} placeholder="Documents/report.txt" />
            <label>New output file path</label>
            <input value={archiveFileDestination} onChange={(e) => setArchiveFileDestination(e.target.value)} placeholder="D:\Restored\report.txt" />
            <button className="secondary" disabled={busy} onClick={() => void chooseExtractFileOutput()}>Choose output file…</button>
            <button className="secondary" disabled={busy} onClick={() => void runTask("Extract selected file", () => invoke<ArchiveReport>("archive_extract_file", {
              archive: archivePath, entryPath: archiveEntryPath, destination: archiveFileDestination, password: archivePassword,
            }), setArchiveReport)}>Extract selected file</button>
            {archiveReport && <div className="metric-row"><span>{archiveReport.entries} entries</span><span>{archiveReport.uncompressed_bytes.toLocaleString()} bytes</span><span>{archiveReport.encrypted_bytes.toLocaleString()} encrypted bytes</span></div>}
            {entries.length > 0 && <div className="entry-list">{entries.map((entry) => <div className="entry" key={entry.path}><span>{entry.kind === "directory" ? "DIR" : "FILE"}</span><code>{entry.path}</code><small>{entry.size.toLocaleString()} B</small></div>)}</div>}
          </section>
          <section className="panel">
            <h2>Change container password</h2>
            <p className="warning">Creates a separately encrypted replacement container. The source file is retained; verify the replacement before deleting the original.</p>
            <label>Source .svlt path</label>
            <input value={rekeyInput} onChange={(e) => setRekeyInput(e.target.value)} />
            <label>New output .svlt path</label>
            <input value={rekeyOutput} onChange={(e) => setRekeyOutput(e.target.value)} />
            <label>Current password</label>
            <input type="password" value={rekeyOldPassword} onChange={(e) => setRekeyOldPassword(e.target.value)} autoComplete="current-password" />
            <label>New password</label>
            <input type="password" value={rekeyNewPassword} onChange={(e) => setRekeyNewPassword(e.target.value)} autoComplete="new-password" />
            <label>Confirm new password</label>
            <input type="password" value={rekeyConfirmPassword} onChange={(e) => setRekeyConfirmPassword(e.target.value)} autoComplete="new-password" />
            <button disabled={busy || !rekeyOldPassword || !rekeyNewPassword || rekeyNewPassword !== rekeyConfirmPassword} onClick={() => void runTask("Change container password", () => invoke("container_change_password", {
              input: rekeyInput, output: rekeyOutput, oldPassword: rekeyOldPassword, newPassword: rekeyNewPassword,
            }), () => { setRekeyOldPassword(""); setRekeyNewPassword(""); setRekeyConfirmPassword(""); })}>Create re-encrypted container</button>
          </section>

          <section className="panel">
            <h2>Format-v3 password slots</h2>
            <p className="muted">A v3 container can have up to four independent password slots. Each operation writes a new output container; the source remains untouched.</p>
            <label>Source .svlt path</label>
            <input value={slotInput} onChange={(e) => setSlotInput(e.target.value)} placeholder="Select a Format-v3 container" />
            <button className="secondary" disabled={busy} onClick={() => void chooseSlotInput()}>Choose source container…</button>
            <label>New output .svlt path</label>
            <input value={slotOutput} onChange={(e) => setSlotOutput(e.target.value)} />
            <button className="secondary" disabled={busy} onClick={() => void chooseSlotOutput()}>Choose new output…</button>
            <label>Current / remaining slot password</label>
            <input type="password" value={slotCurrentPassword} onChange={(e) => setSlotCurrentPassword(e.target.value)} autoComplete="current-password" />
            <label>Slot ID</label>
            <input type="number" min="0" max="65535" value={slotId} onChange={(e) => setSlotId(e.target.value)} />
            <button className="secondary" disabled={busy || !slotInput} onClick={() => void runTask("Read Key Slots", () => invoke<KeySlotInfo>("container_slots", { input: slotInput }), setSlotInfo)}>Show slots</button>
            {slotInfo && <div className="entry-list"><div className="entry"><span>FORMAT</span><code>v{slotInfo.format_version}</code><small>{slotInfo.slots.length} slots</small></div>{slotInfo.slots.map((slot) => <div className="entry" key={slot.id}><span>SLOT {slot.id}</span><code>Argon2id {slot.memory_kib} KiB / {slot.iterations} / {slot.parallelism}</code></div>)}</div>}
            <label>New slot password (for adding)</label>
            <input type="password" value={slotNewPassword} onChange={(e) => setSlotNewPassword(e.target.value)} autoComplete="new-password" />
            <div className="button-row">
              <button className="secondary" disabled={busy || !slotInput || !slotOutput || !slotCurrentPassword || !slotNewPassword || !/^\d+$/.test(slotId)} onClick={() => void runTask("Add password slot", () => invoke("container_add_password_slot", { input: slotInput, output: slotOutput, currentPassword: slotCurrentPassword, newPassword: slotNewPassword, slotId: Number(slotId) }), () => { setSlotNewPassword(""); setSlotCurrentPassword(""); setSlotInfo(null); })}>Add slot</button>
              <button className="secondary" disabled={busy || !slotInput || !slotOutput || !slotCurrentPassword || !/^\d+$/.test(slotId)} onClick={() => void runTask("Remove password slot", () => invoke("container_remove_password_slot", { input: slotInput, output: slotOutput, remainingPassword: slotCurrentPassword, slotId: Number(slotId) }), () => { setSlotCurrentPassword(""); setSlotInfo(null); })}>Remove slot</button>
            </div>
            <p className="warning">Slot add/remove is available for Format v3. Removing a slot requires a password that opens a slot which will remain in the output. Format v2 has no Key Slots.</p>
          </section>
        </section>
      ) : (
        <section className="panel-grid">
          <section className="panel">
            <h2>Vault container</h2>
            <label>Container path</label>
            <input value={vaultPath} onChange={(e) => setVaultPath(e.target.value)} placeholder="D:\\Secure\\Private.svlt" />
            <div className="button-row">
              <button className="secondary" disabled={busy} onClick={() => void chooseVaultContainer(false)}>New Vault path…</button>
              <button className="secondary" disabled={busy} onClick={() => void chooseVaultContainer(true)}>Open Vault…</button>
            </div>
            <label>Password</label>
            <input type="password" value={vaultPassword} onChange={(e) => setVaultPassword(e.target.value)} autoComplete="current-password" />
            <label>Capacity mode</label>
            <select value={vaultMode} onChange={(e) => setVaultMode(e.target.value as "fixed" | "dynamic")}>
              <option value="fixed">Fixed capacity</option>
              <option value="dynamic">Dynamic capacity</option>
            </select>
            <label>Capacity / maximum bytes</label>
            <input value={vaultCapacity} onChange={(e) => setVaultCapacity(e.target.value)} inputMode="numeric" />
            <button disabled={busy} onClick={() => void runTask("Create Vault", () => invoke("vault_create", {
              container: vaultPath, mode: vaultMode,
              capacity: vaultMode === "fixed" ? Number(vaultCapacity) : null,
              maximum: vaultMode === "dynamic" && vaultCapacity ? Number(vaultCapacity) : null,
              password: vaultPassword,
            }))}>Create encrypted Vault</button>
            <button className="secondary" disabled={busy} onClick={() => void runTask("Vault status", () => invoke<VaultStatus>("vault_status", {
              container: vaultPath, password: vaultPassword,
            }), setVaultStatus)}>Open / refresh status</button>
            <button className="secondary" disabled={busy} onClick={() => void runTask("Verify every Vault object", () => invoke("vault_check", {
              container: vaultPath, password: vaultPassword,
            }))}>Verify all Vault objects</button>
            <label>New Vault password</label>
            <input type="password" value={vaultNewPassword} onChange={(e) => setVaultNewPassword(e.target.value)} autoComplete="new-password" />
            <button className="secondary" disabled={busy || !vaultNewPassword} onClick={() => void runTask("Change Vault password", () => invoke("vault_change_password", {
              container: vaultPath, currentPassword: vaultPassword, newPassword: vaultNewPassword,
            }), () => { setVaultPassword(vaultNewPassword); setVaultNewPassword(""); })}>Change Vault password</button>
            {vaultStatus && <div className="metric-row"><span>Used {vaultStatus.used_bytes.toLocaleString()} B</span><span>Limit {vaultStatus.capacity_limit?.toLocaleString() ?? "Host limit"} B</span></div>}
          </section>
          <section className="panel">
            <h2>Vault files</h2>
            <label>Directory to list (blank = root)</label>
            <input value={vaultListPath} onChange={(e) => setVaultListPath(e.target.value)} placeholder="Reports" />
            <button className="secondary" disabled={busy} onClick={() => void runTask("List Vault", () => invoke<VaultEntry[]>("vault_list", {
              container: vaultPath, password: vaultPassword, path: vaultListPath || null,
            }), setVaultEntries)}>List directory</button>
            <div className="entry-list">{vaultEntries.map((entry) => <div className="entry" key={entry.path}><span>{entry.is_directory ? "DIR" : "FILE"}</span><code>{entry.path}</code><small>{entry.size.toLocaleString()} B</small></div>)}</div>
            <label>Vault relative path</label>
            <input value={vaultItem} onChange={(e) => setVaultItem(e.target.value)} placeholder="Reports\\2026.txt" />
            <label>Host file path (for Put / Get)</label>
            <input value={hostPath} onChange={(e) => setHostPath(e.target.value)} placeholder="C:\\Users\\You\\report.txt" />
            <div className="button-row">
              <button className="secondary" disabled={busy} onClick={() => void chooseHostFile()}>Choose host input…</button>
              <button className="secondary" disabled={busy} onClick={() => void chooseHostOutput()}>Choose host output…</button>
            </div>
            <label>Host output path (for Get)</label>
            <input value={hostOutputPath} onChange={(e) => setHostOutputPath(e.target.value)} placeholder="C:\\Users\\You\\restored.txt" />
            <label>Vault destination path (for Put)</label>
            <input value={vaultTarget} onChange={(e) => setVaultTarget(e.target.value)} placeholder="Reports\\report.txt" />
            <div className="button-row">
              <button className="secondary" disabled={busy} onClick={() => void runTask("Put file", () => invoke("vault_put", {
                container: vaultPath, source: hostPath, destination: vaultTarget, password: vaultPassword,
              }))}>Put into Vault</button>
              <button className="secondary" disabled={busy} onClick={() => void runTask("Get file", () => invoke("vault_get", {
                container: vaultPath, source: vaultItem, destination: hostOutputPath, password: vaultPassword,
              }))}>Get from Vault</button>
            </div>
            <div className="button-row">
              <button className="secondary" disabled={busy} onClick={() => void runTask("Create file", () => invoke("vault_create_file", {
                container: vaultPath, path: vaultItem, password: vaultPassword,
              }))}>Create file</button>
              <button className="secondary" disabled={busy} onClick={() => void runTask("Create folder", () => invoke("vault_mkdir", {
                container: vaultPath, path: vaultItem, password: vaultPassword,
              }))}>Create folder</button>
            </div>
            <div className="button-row">
              <button className="secondary" disabled={busy} onClick={() => void runTask("Delete file", () => invoke("vault_remove_file", {
                container: vaultPath, path: vaultItem, password: vaultPassword,
              }))}>Delete file</button>
              <button className="secondary" disabled={busy} onClick={() => void runTask("Delete empty folder", () => invoke("vault_remove_dir", {
                container: vaultPath, path: vaultItem, password: vaultPassword,
              }))}>Delete empty folder</button>
            </div>
            <button className="secondary" disabled={busy} onClick={() => void runTask("Rename entry", () => invoke("vault_rename", {
              container: vaultPath, from: vaultItem, to: vaultTarget, password: vaultPassword,
            }))}>Rename / move entry to destination path</button>
            <div className="button-row">
              <button className="secondary" disabled={busy} onClick={() => void runTask("Optimize Vault", () => invoke("vault_optimize", {
                container: vaultPath, password: vaultPassword,
              }))}>Optimize encrypted object store</button>
              <button className="secondary" disabled={busy} onClick={() => void runTask("Resize Vault", () => invoke("vault_resize", {
                container: vaultPath, capacity: Number(vaultCapacity), password: vaultPassword,
              }))}>Increase fixed capacity</button>
            </div>
            <p className="warning">Vault Core stores an encrypted manifest and authenticated encrypted file blobs. This GUI does not mount a native OS drive; platform mount adapters are not included.</p>
          </section>
        </section>
      )}

      <footer className="footer"><strong>{message}</strong><span>Passwords remain in the app process until cleared or the view is closed.</span></footer>
      <div className="notice">Development only · No independent security audit · Archive operations use plaintext temporary staging and native OS mounting is not included.</div>
    </main>
  );
}

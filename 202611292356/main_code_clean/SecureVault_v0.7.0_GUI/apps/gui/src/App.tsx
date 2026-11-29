import { useRef, useState } from "react";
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
type KeySlotInfo = {
  format_version: number;
  slots: { id: number; memory_kib: number; iterations: number; parallelism: number }[];
};
type MigrationReport = { files: number; directories: number; bytes: number; verified: boolean };
type Page = "home" | "archive" | "vault" | "migration" | "security" | "settings";
type OperationStatus = "queued" | "running" | "cancelling" | "succeeded" | "failed" | "cancelled";
type Operation = {
  id: string;
  label: string;
  target: string;
  status: OperationStatus;
  startedAt: string;
  finishedAt?: string;
  summary: string;
};

type VerificationRecord = { label: string; result: "passed" | "failed"; at: string };

const navigation: { id: Page; label: string; icon: string; group: string }[] = [
  { id: "home", label: "概要", icon: "⌂", group: "ワークスペース" },
  { id: "archive", label: "暗号化 Archive", icon: "▤", group: "ワークスペース" },
  { id: "vault", label: "Vault Core", icon: "▣", group: "ワークスペース" },
  { id: "migration", label: "旧Vaultの移行", icon: "⇄", group: "ワークスペース" },
  { id: "security", label: "セキュリティ", icon: "◈", group: "管理" },
  { id: "settings", label: "設定", icon: "⚙", group: "管理" },
];

function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "—";
  if (value < 1024) return `${value.toLocaleString()} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let amount = value;
  let unit = -1;
  while (amount >= 1024 && unit < units.length - 1) {
    amount /= 1024;
    unit += 1;
  }
  return `${amount.toFixed(amount >= 100 ? 0 : amount >= 10 ? 1 : 2)} ${units[unit]}`;
}

function formatDate(value?: string): string {
  if (!value) return "—";
  return new Intl.DateTimeFormat("ja-JP", { dateStyle: "medium", timeStyle: "medium" }).format(new Date(value));
}

function createOperationId(): string {
  const random = Math.random().toString(36).slice(2, 7).toUpperCase();
  return `SV-${Date.now().toString(36).toUpperCase()}-${random}`;
}

function StatusTag({ status }: { status: OperationStatus | "ready" }) {
  const labels: Record<OperationStatus | "ready", string> = {
    ready: "待機中",
    queued: "待機",
    running: "実行中",
    cancelling: "停止処理中",
    succeeded: "完了",
    failed: "失敗",
    cancelled: "キャンセル済み",
  };
  return <span className={`status-tag status-${status}`}>{labels[status]}</span>;
}

function App() {
  const [page, setPage] = useState<Page>("home");
  const [operation, setOperation] = useState<Operation | null>(null);
  const [history, setHistory] = useState<Operation[]>([]);
  const [feedback, setFeedback] = useState("準備完了。操作を選択してください。");
  const [verification, setVerification] = useState<VerificationRecord | null>(null);
  const operationLock = useRef(false);

  // Archive state
  const [archivePath, setArchivePath] = useState("");
  const [archiveInputs, setArchiveInputs] = useState("");
  const [archiveDestination, setArchiveDestination] = useState("");
  const [archiveEntryPath, setArchiveEntryPath] = useState("");
  const [archiveFileDestination, setArchiveFileDestination] = useState("");
  const [archivePassword, setArchivePassword] = useState("");
  const [archiveConfirm, setArchiveConfirm] = useState("");
  const [archiveEntries, setArchiveEntries] = useState<ArchiveEntry[]>([]);
  const [archiveReport, setArchiveReport] = useState<ArchiveReport | null>(null);
  const [compressionLevel, setCompressionLevel] = useState(3);

  // Container re-key and Format-v3 Key Slot state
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

  // Vault state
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

  // v0.5 migration state
  const [migrationSource, setMigrationSource] = useState("");
  const [migrationDestination, setMigrationDestination] = useState("");
  const [migrationOldPassword, setMigrationOldPassword] = useState("");
  const [migrationNewPassword, setMigrationNewPassword] = useState("");
  const [migrationConfirmPassword, setMigrationConfirmPassword] = useState("");
  const [migrationReport, setMigrationReport] = useState<MigrationReport | null>(null);

  const busy = operation?.status === "queued" || operation?.status === "running" || operation?.status === "cancelling";

  async function runTask<T>(
    label: string,
    target: string,
    task: () => Promise<T>,
    onSuccess?: (value: T) => string | void,
  ): Promise<void> {
    if (operationLock.current) return;
    operationLock.current = true;
    const startedAt = new Date().toISOString();
    const pending: Operation = {
      id: createOperationId(),
      label,
      target,
      status: "queued",
      startedAt,
      summary: "バックエンド処理の開始を待っています。",
    };
    setOperation(pending);
    setHistory((items) => [pending, ...items].slice(0, 8));
    setFeedback(`${label}を開始しています。`);
    await new Promise<void>((resolve) => window.setTimeout(resolve, 0));
    const running: Operation = { ...pending, status: "running", summary: "処理中です。正確な進捗値は取得できません。" };
    setOperation(running);
    setHistory((items) => items.map((item) => item.id === running.id ? running : item));
    try {
      const result = await task();
      const summary = onSuccess?.(result) || "処理が正常に完了しました。";
      const completed: Operation = {
        ...pending,
        status: "succeeded",
        finishedAt: new Date().toISOString(),
        summary,
      };
      setOperation(completed);
      setHistory((items) => [completed, ...items.filter((item) => item.id !== completed.id)].slice(0, 8));
      setFeedback(`${label}が完了しました。`);
    } catch (error) {
      const failed: Operation = {
        ...pending,
        status: "failed",
        finishedAt: new Date().toISOString(),
        summary: String(error),
      };
      setOperation(failed);
      setHistory((items) => [failed, ...items.filter((item) => item.id !== failed.id)].slice(0, 8));
      if (label.includes("検証")) recordVerification(label, false);
      setFeedback(`${label}に失敗しました。詳細を操作状況で確認してください。`);
    } finally {
      operationLock.current = false;
    }
  }

  function recordVerification(label: string, passed: boolean) {
    setVerification({ label, result: passed ? "passed" : "failed", at: new Date().toISOString() });
  }

  function updateArchivePath(value: string) {
    setArchivePath(value);
    setArchiveEntries([]);
    setArchiveReport(null);
  }

  function updateVaultPath(value: string) {
    setVaultPath(value);
    setVaultPassword("");
    setVaultStatus(null);
    setVaultEntries([]);
  }

  async function chooseArchiveInputs(directory: boolean) {
    const selected = await open({ directory, multiple: true });
    if (!selected) return;
    const paths = Array.isArray(selected) ? selected : [selected];
    setArchiveInputs((current) => [...current.split(/\r?\n/).map((value) => value.trim()).filter(Boolean), ...paths].join("\n"));
  }

  async function chooseArchivePath(existing: boolean) {
    if (existing) {
      const selected = await open({ multiple: false, filters: [{ name: "SecureVault container", extensions: ["svlt"] }] });
      if (typeof selected === "string") updateArchivePath(selected);
    } else {
      const selected = await save({ filters: [{ name: "SecureVault container", extensions: ["svlt"] }] });
      if (selected) updateArchivePath(selected);
    }
  }

  async function chooseDirectory(setter: (value: string) => void) {
    const selected = await open({ directory: true, multiple: false });
    if (typeof selected === "string") setter(selected);
  }

  async function chooseSavePath(setter: (value: string) => void, filters?: { name: string; extensions: string[] }[]) {
    const selected = await save(filters ? { filters } : undefined);
    if (selected) setter(selected);
  }

  async function chooseVaultPath(existing: boolean) {
    if (existing) {
      const selected = await open({ multiple: false, filters: [{ name: "SecureVault container", extensions: ["svlt"] }] });
      if (typeof selected === "string") updateVaultPath(selected);
    } else {
      await chooseSavePath(updateVaultPath, [{ name: "SecureVault container", extensions: ["svlt"] }]);
    }
  }

  async function chooseHostInput() {
    const selected = await open({ multiple: false });
    if (typeof selected === "string") setHostPath(selected);
  }

  async function chooseSlotSource() {
    const selected = await open({ multiple: false, filters: [{ name: "SecureVault container", extensions: ["svlt"] }] });
    if (typeof selected === "string") { setSlotInput(selected); setSlotInfo(null); }
  }

  function validateArchiveRead(): boolean {
    if (!archivePath.trim() || !archivePassword) {
      setFeedback("Archiveファイルとパスワードを入力してください。");
      return false;
    }
    return true;
  }

  function validateVaultCredentials(): boolean {
    if (!vaultPath.trim() || !vaultPassword) {
      setFeedback("Vaultコンテナのパスとパスワードを入力してください。");
      return false;
    }
    return true;
  }

  function renderOperationPanel() {
    return (
      <section className="operation-card" aria-live="polite">
        <div className="operation-heading">
          <div>
            <div className="section-kicker">OPERATION CENTER</div>
            <h3>操作状況</h3>
          </div>
          <StatusTag status={operation?.status ?? "ready"} />
        </div>
        {operation ? (
          <>
            <div className="operation-main">
              <div className="operation-title-row">
                <strong>{operation.label}</strong>
                <span className="operation-id">{operation.id}</span>
              </div>
              <p className="operation-target">対象: {operation.target}</p>
              {operation.status === "running" && <div className="indeterminate-track"><span /></div>}
              <p className={`operation-summary ${operation.status === "failed" ? "text-danger" : ""}`}>{operation.summary}</p>
              <div className="operation-meta">
                <span>開始 {formatDate(operation.startedAt)}</span>
                <span>{operation.finishedAt ? `終了 ${formatDate(operation.finishedAt)}` : "進捗率: 未取得"}</span>
              </div>
            </div>
            {operation.status === "running" && (
              <div className="inline-notice warning-notice">
                この処理には協調キャンセルAPIが接続されていません。ウィンドウを強制終了せず、完了またはエラーを待ってください。
              </div>
            )}
          </>
        ) : (
          <p className="empty-state">実行中または直近の操作はありません。</p>
        )}
        {history.length > 0 && (
          <div className="history-list">
            <div className="history-title">最近の操作</div>
            {history.slice(0, 4).map((item) => (
              <div className="history-row" key={item.id}>
                <span className={`history-dot dot-${item.status}`} />
                <span className="history-label">{item.label}</span>
                <span className="history-time">{formatDate(item.finishedAt || item.startedAt)}</span>
                <StatusTag status={item.status} />
              </div>
            ))}
          </div>
        )}
      </section>
    );
  }

  function renderHome() {
    return (
      <>
        <section className="welcome-card">
          <div className="welcome-copy">
            <div className="section-kicker">PRIVATE DATA WORKSPACE</div>
            <h2>データを、確かな手順で守る。</h2>
            <p>暗号化 Archive と Vault Core を、このデスクトップアプリから管理します。</p>
            <button className="primary-button welcome-button" disabled={busy} onClick={() => setPage("archive")}>Archiveを開く <span>→</span></button>
          </div>
          <div className="welcome-mark" aria-hidden="true"><div className="mark-ring"><span>SV</span></div><i /><i /><i /></div>
        </section>

        <div className="section-heading">
          <div><div className="section-kicker">WORKSPACE</div><h2>ワークスペース</h2></div>
          <span className="subtle-label">アプリケーション v0.7.0 · 開発プレビュー</span>
        </div>
        <section className="dashboard-grid">
          <button className="dashboard-card" disabled={busy} onClick={() => setPage("archive")}>
            <span className="dashboard-icon archive-icon">▤</span>
            <span className="dashboard-title">暗号化 Archive</span>
            <span className="dashboard-description">ファイルとフォルダーを暗号化コンテナへ保存。内容の確認・検証・展開にも対応します。</span>
            <span className="dashboard-action">Archiveを管理 <b>→</b></span>
          </button>
          <button className="dashboard-card" disabled={busy} onClick={() => setPage("vault")}>
            <span className="dashboard-icon vault-icon">▣</span>
            <span className="dashboard-title">Vault Core</span>
            <span className="dashboard-description">暗号化オブジェクトストア内のファイルを追加・取得・整理します。</span>
            <span className="dashboard-action">Vaultを管理 <b>→</b></span>
          </button>
          <button className="dashboard-card" disabled={busy} onClick={() => setPage("migration")}>
            <span className="dashboard-icon migration-icon">⇄</span>
            <span className="dashboard-title">v0.5 Vault 移行</span>
            <span className="dashboard-description">旧Vaultを読み取り、新しいコンテナを別パスに構築・検証します。</span>
            <span className="dashboard-action">移行を開始 <b>→</b></span>
          </button>
        </section>

        <div className="section-heading compact-heading">
          <div><div className="section-kicker">SYSTEM STATUS</div><h2>実装状態</h2></div>
          <button className="text-button" onClick={() => setPage("security")}>セキュリティ詳細 →</button>
        </div>
        <section className="status-grid">
          <div className="status-card"><span className="status-card-label">暗号化形式</span><strong>Format v2 / v3</strong><small>v2 読み取り · v3 読み書き</small></div>
          <div className="status-card"><span className="status-card-label">既定暗号スイート</span><strong>AES-256-GCM</strong><small>Format v3 の標準設定</small></div>
          <div className="status-card"><span className="status-card-label">OSマウント</span><strong className="status-value-warning">未実装</strong><small>WinFsp / FUSE3 / macFUSE 未接続</small></div>
          <div className="status-card"><span className="status-card-label">独立セキュリティ監査</span><strong className="status-value-warning">未実施</strong><small>正式リリース承認前</small></div>
        </section>
        {renderOperationPanel()}
      </>
    );
  }

  function renderArchive() {
    return (
      <>
        <div className="page-intro"><div><div className="section-kicker">ENCRYPTED ARCHIVE</div><h2>暗号化 Archive</h2><p>ファイルを暗号化コンテナにまとめ、認証付きで一覧・検証・抽出します。</p></div><span className="format-chip">Format v2 読取互換 · v3 新規作成</span></div>
        <section className="content-grid">
          <div className="surface-card">
            <div className="card-heading"><div><span className="card-index">01 / CREATE</span><h3>Archiveを作成</h3></div><span className="card-symbol">＋</span></div>
            <label className="field-label" htmlFor="archive-inputs">入力ファイル・フォルダー</label>
            <textarea id="archive-inputs" value={archiveInputs} onChange={(event) => setArchiveInputs(event.target.value)} placeholder="1行に1つのパスを入力" rows={5} />
            <div className="button-row">
              <button className="secondary-button" disabled={busy} onClick={() => void chooseArchiveInputs(false)}>ファイルを追加</button>
              <button className="secondary-button" disabled={busy} onClick={() => void chooseArchiveInputs(true)}>フォルダーを追加</button>
            </div>
            <label className="field-label" htmlFor="archive-output">出力先 .svlt</label>
            <div className="input-with-action"><input id="archive-output" value={archivePath} onChange={(event) => updateArchivePath(event.target.value)} placeholder="保存先を指定" /><button className="browse-button" disabled={busy} onClick={() => void chooseArchivePath(false)}>参照</button></div>
            <label className="field-label" htmlFor="archive-password">パスワード</label>
            <input id="archive-password" type="password" value={archivePassword} onChange={(event) => setArchivePassword(event.target.value)} autoComplete="new-password" placeholder="十分に長く一意なパスワード" />
            <label className="field-label" htmlFor="archive-confirm">パスワード（確認）</label>
            <input id="archive-confirm" type="password" value={archiveConfirm} onChange={(event) => setArchiveConfirm(event.target.value)} autoComplete="new-password" placeholder="同じパスワードを入力" />
            <div className="inline-setting"><span>圧縮レベル</span><select value={compressionLevel} onChange={(event) => setCompressionLevel(Number(event.target.value))}><option value={1}>1 · 高速</option><option value={3}>3 · 標準</option><option value={6}>6 · 高圧縮</option><option value={9}>9 · 強圧縮</option><option value={15}>15 · 最大寄り</option><option value={19}>19 · 最大</option></select></div>
            <button className="primary-button full-button" disabled={busy || !archiveInputs.trim() || !archivePath.trim() || !archivePassword || archivePassword !== archiveConfirm} onClick={() => {
              const inputs = archiveInputs.split(/\r?\n/).map((value) => value.trim()).filter(Boolean);
              if (!inputs.length || !archivePath.trim() || !archivePassword || archivePassword !== archiveConfirm) return;
              void runTask("Archive作成", "新しい暗号化コンテナ", () => invoke<ArchiveReport>("archive_create", { inputs, output: archivePath, password: archivePassword, compressionLevel }), (report) => {
                setArchiveReport(report);
                setArchiveConfirm("");
                setArchivePassword("");
                return `${report.entries.toLocaleString()} 件 / 平文 ${formatBytes(report.uncompressed_bytes)} / 暗号化後 ${formatBytes(report.encrypted_bytes)}`;
              });
            }}>暗号化 Archive を作成</button>
            <p className="field-help">パスワードは引数やログへ出力せず、ローカルのRustバックエンドへ渡されます。</p>
          </div>

          <div className="surface-card">
            <div className="card-heading"><div><span className="card-index">02 / INSPECT</span><h3>開く・検証・展開</h3></div><span className="card-symbol">⌕</span></div>
            <label className="field-label" htmlFor="archive-existing">既存コンテナ</label>
            <div className="input-with-action"><input id="archive-existing" value={archivePath} onChange={(event) => updateArchivePath(event.target.value)} placeholder=".svlt コンテナのパス" /><button className="browse-button" disabled={busy} onClick={() => void chooseArchivePath(true)}>参照</button></div>
            <label className="field-label" htmlFor="archive-open-password">パスワード</label>
            <input id="archive-open-password" type="password" value={archivePassword} onChange={(event) => setArchivePassword(event.target.value)} autoComplete="current-password" placeholder="コンテナのパスワード" />
            <div className="button-row action-pair">
              <button className="secondary-button" disabled={busy || !archivePath.trim() || !archivePassword} onClick={() => {
                if (!validateArchiveRead()) return;
                void runTask("Archive一覧", "コンテナ内エントリー", () => invoke<ArchiveEntry[]>("archive_list", { archive: archivePath, password: archivePassword }), (items) => { setArchiveEntries(items); return `${items.length.toLocaleString()} 件のエントリーを取得しました。`; });
              }}>内容を一覧</button>
              <button className="secondary-button" disabled={busy || !archivePath.trim() || !archivePassword} onClick={() => {
                if (!validateArchiveRead()) return;
                void runTask("Archive検証", "認証タグ・全エントリー", () => invoke<ArchiveReport>("archive_verify", { archive: archivePath, password: archivePassword }), (report) => {
                  setArchiveReport(report);
                  recordVerification("Archive全体検証", true);
                  return `認証検証済み · ${report.entries.toLocaleString()} 件`;
                });
              }}>全体を検証</button>
            </div>
            <div className="soft-divider" />
            <label className="field-label" htmlFor="archive-destination">展開先フォルダー</label>
            <div className="input-with-action"><input id="archive-destination" value={archiveDestination} onChange={(event) => setArchiveDestination(event.target.value)} placeholder="空のフォルダーまたは新規パス" /><button className="browse-button" disabled={busy} onClick={() => void chooseDirectory(setArchiveDestination)}>参照</button></div>
            <button className="primary-button full-button" disabled={busy || !archiveDestination.trim() || !archivePath.trim() || !archivePassword} onClick={() => {
              if (!validateArchiveRead()) return;
              if (!window.confirm("指定先へArchiveを展開します。既存データを上書きしない仕様ですが、続行しますか？")) return;
              void runTask("Archive展開", "指定した展開先フォルダー", () => invoke<ArchiveReport>("archive_extract", { archive: archivePath, destination: archiveDestination, password: archivePassword }), (report) => { setArchiveReport(report); return `${report.entries} 件を展開しました。`; });
            }}>フォルダーへ展開</button>
            <div className="soft-divider" />
            <label className="field-label" htmlFor="archive-entry">個別に抽出するパス</label>
            <input id="archive-entry" value={archiveEntryPath} onChange={(event) => setArchiveEntryPath(event.target.value)} placeholder="Archive内の相対パス" />
            <label className="field-label" htmlFor="archive-file-out">抽出ファイルの保存先</label>
            <div className="input-with-action"><input id="archive-file-out" value={archiveFileDestination} onChange={(event) => setArchiveFileDestination(event.target.value)} placeholder="新しい出力ファイルパス" /><button className="browse-button" disabled={busy} onClick={() => void chooseSavePath(setArchiveFileDestination)}>参照</button></div>
            <button className="secondary-button full-button" disabled={busy || !archivePath.trim() || !archivePassword || !archiveEntryPath.trim() || !archiveFileDestination.trim()} onClick={() => {
              if (!validateArchiveRead()) return;
              void runTask("Archive個別抽出", "指定した単一エントリー", () => invoke<ArchiveReport>("archive_extract_file", { archive: archivePath, entryPath: archiveEntryPath, destination: archiveFileDestination, password: archivePassword }), () => "指定したファイルを抽出しました。");
            }}>選択ファイルを抽出</button>
          </div>
        </section>
        {(archiveReport || archiveEntries.length > 0) && (
          <section className="surface-card result-card">
            <div className="section-heading inline-heading"><div><span className="section-kicker">ARCHIVE CONTENTS</span><h3>結果</h3></div><span className="result-count">{archiveEntries.length} entries</span></div>
            {archiveReport && <div className="metric-grid"><div><small>エントリー</small><strong>{archiveReport.entries.toLocaleString()}</strong></div><div><small>展開前サイズ</small><strong>{formatBytes(archiveReport.uncompressed_bytes)}</strong></div><div><small>暗号化後サイズ</small><strong>{formatBytes(archiveReport.encrypted_bytes)}</strong></div></div>}
            {archiveEntries.length > 0 && <div className="entry-table"><div className="entry-table-head"><span>種類</span><span>パス</span><span>サイズ</span></div>{archiveEntries.map((entry) => <div className="entry-table-row" key={entry.path}><span className="entry-kind">{entry.kind === "directory" ? "DIR" : "FILE"}</span><code>{entry.path}</code><span>{formatBytes(entry.size)}</span></div>)}</div>}
          </section>
        )}
        {renderOperationPanel()}
      </>
    );
  }

  function renderVault() {
    return (
      <>
        <div className="page-intro"><div><div className="section-kicker">ENCRYPTED OBJECT STORE</div><h2>Vault Core</h2><p>暗号化コンテナ内のファイル・フォルダーを管理します。OSのドライブとしてはマウントされません。</p></div><span className="state-chip state-blocked">OSマウント未実装</span></div>
        <section className="content-grid">
          <div className="surface-card">
            <div className="card-heading"><div><span className="card-index">01 / CONTAINER</span><h3>Vaultコンテナ</h3></div><span className="card-symbol">▣</span></div>
            <label className="field-label" htmlFor="vault-path">コンテナパス</label>
            <div className="input-with-action"><input id="vault-path" value={vaultPath} onChange={(event) => updateVaultPath(event.target.value)} placeholder=".svlt コンテナパス" /><button className="browse-button" disabled={busy} onClick={() => void chooseVaultPath(true)}>開く</button></div>
            <button className="secondary-button full-button" disabled={busy} onClick={() => void chooseVaultPath(false)}>新しい保存先を選択</button>
            <label className="field-label" htmlFor="vault-password">Vaultパスワード</label>
            <input id="vault-password" type="password" value={vaultPassword} onChange={(event) => setVaultPassword(event.target.value)} autoComplete="current-password" placeholder="Vaultのパスワード" />
            <div className="form-section-label">新規Vaultの容量設定</div>
            <div className="segmented-control"><button className={vaultMode === "fixed" ? "selected" : ""} disabled={busy} onClick={() => setVaultMode("fixed")}>固定容量</button><button className={vaultMode === "dynamic" ? "selected" : ""} disabled={busy} onClick={() => setVaultMode("dynamic")}>動的容量</button></div>
            <label className="field-label" htmlFor="vault-capacity">{vaultMode === "fixed" ? "初期容量（bytes）" : "最大容量（bytes・空欄で上限なし）"}</label>
            <input id="vault-capacity" type="number" min="1" step="1" value={vaultCapacity} onChange={(event) => setVaultCapacity(event.target.value)} />
            <button className="primary-button full-button" disabled={busy || !vaultPath.trim() || !vaultPassword || (vaultMode === "fixed" && (!Number.isSafeInteger(Number(vaultCapacity)) || Number(vaultCapacity) < 1))} onClick={() => {
              const capacity = vaultCapacity.trim() ? Number(vaultCapacity) : null;
              if (vaultMode === "fixed" && (capacity === null || !Number.isSafeInteger(capacity) || capacity < 1)) { setFeedback("固定容量には正の整数を指定してください。"); return; }
              if (!window.confirm("指定先に新しいVaultを作成します。既存ファイルは上書きしません。続行しますか？")) return;
              void runTask("Vault作成", "新しい暗号化Vault", () => invoke("vault_create", { container: vaultPath, mode: vaultMode, capacity: vaultMode === "fixed" ? capacity : null, maximum: vaultMode === "dynamic" ? capacity : null, password: vaultPassword }), () => { setVaultStatus(null); return "新しいVaultを作成しました。"; });
            }}>暗号化Vaultを作成</button>
            <div className="button-row action-pair">
              <button className="secondary-button" disabled={busy || !vaultPath.trim() || !vaultPassword} onClick={() => {
                if (!validateVaultCredentials()) return;
                void runTask("Vault状態取得", "Vaultメタデータ", () => invoke<VaultStatus>("vault_status", { container: vaultPath, password: vaultPassword }), (status) => { setVaultStatus(status); return "Vaultの状態を取得しました。"; });
              }}>状態を更新</button>
              <button className="secondary-button" disabled={busy || !vaultPath.trim() || !vaultPassword} onClick={() => {
                if (!validateVaultCredentials()) return;
                void runTask("Vault全体検証", "全暗号化オブジェクト", () => invoke("vault_check", { container: vaultPath, password: vaultPassword }), () => { recordVerification("Vault全オブジェクト検証", true); return "全オブジェクトの検証に成功しました。"; });
              }}>全体を検証</button>
            </div>
            {vaultStatus && (
              <div className="vault-overview">
                <div className="vault-overview-top"><span>使用容量</span><strong>{formatBytes(vaultStatus.used_bytes)}</strong></div>
                <div className="capacity-track"><span style={{ width: `${vaultStatus.capacity_limit ? Math.min(100, (vaultStatus.used_bytes / vaultStatus.capacity_limit) * 100) : 0}%` }} /></div>
                <div className="capacity-meta"><span>上限 {formatBytes(vaultStatus.capacity_limit)}</span><span>{vaultStatus.dirty ? "未同期変更あり" : "同期済み"}</span></div>
                {vaultStatus.mode.fixed !== undefined ? <span className="mode-note">固定容量</span> : <span className="mode-note">動的容量</span>}
              </div>
            )}
            <div className="soft-divider" />
            <div className="form-section-label">Vaultパスワード変更</div>
            <label className="field-label" htmlFor="vault-new-password">新しいパスワード</label>
            <input id="vault-new-password" type="password" value={vaultNewPassword} onChange={(event) => setVaultNewPassword(event.target.value)} autoComplete="new-password" placeholder="新しいパスワード" />
            <button className="secondary-button full-button" disabled={busy || !vaultPath.trim() || !vaultPassword || !vaultNewPassword} onClick={() => {
              if (!validateVaultCredentials()) return;
              if (!window.confirm("Vaultのパスワードを変更します。新しいパスワードを安全に保管してください。")) return;
              void runTask("Vaultパスワード変更", "既存Vaultの認証情報", () => invoke("vault_change_password", { container: vaultPath, currentPassword: vaultPassword, newPassword: vaultNewPassword }), () => { setVaultPassword(vaultNewPassword); setVaultNewPassword(""); return "パスワードを変更しました。"; });
            }}>パスワードを変更</button>
          </div>

          <div className="surface-card">
            <div className="card-heading"><div><span className="card-index">02 / FILE MANAGER</span><h3>Vault内ファイル</h3></div><span className="card-symbol">▧</span></div>
            <label className="field-label" htmlFor="vault-list-path">一覧を表示するディレクトリー</label>
            <input id="vault-list-path" value={vaultListPath} onChange={(event) => setVaultListPath(event.target.value)} placeholder="空欄 = ルート" />
            <button className="secondary-button full-button" disabled={busy || !vaultPath.trim() || !vaultPassword} onClick={() => {
              if (!validateVaultCredentials()) return;
              void runTask("Vault一覧", "指定したディレクトリー", () => invoke<VaultEntry[]>("vault_list", { container: vaultPath, password: vaultPassword, path: vaultListPath || null }), (items) => { setVaultEntries(items); return `${items.length} 件のエントリーを取得しました。`; });
            }}>ディレクトリーを一覧</button>
            {vaultEntries.length > 0 && <div className="entry-table compact-table"><div className="entry-table-head"><span>種類</span><span>パス</span><span>サイズ</span></div>{vaultEntries.map((entry) => <div className="entry-table-row" key={entry.path}><span className="entry-kind">{entry.is_directory ? "DIR" : "FILE"}</span><code>{entry.path}</code><span>{formatBytes(entry.size)}</span></div>)}</div>}
            <div className="soft-divider" />
            <label className="field-label" htmlFor="vault-relative">Vault内相対パス</label>
            <input id="vault-relative" value={vaultItem} onChange={(event) => setVaultItem(event.target.value)} placeholder="Documents/report.txt" />
            <label className="field-label" htmlFor="vault-put-destination">Put先（Vault内）</label>
            <input id="vault-put-destination" value={vaultTarget} onChange={(event) => setVaultTarget(event.target.value)} placeholder="保存先の相対パス" />
            <label className="field-label" htmlFor="host-input">ホスト側の入力ファイル</label>
            <div className="input-with-action"><input id="host-input" value={hostPath} onChange={(event) => setHostPath(event.target.value)} placeholder="Vaultへ追加するファイル" /><button className="browse-button" disabled={busy} onClick={() => void chooseHostInput()}>参照</button></div>
            <button className="primary-button full-button" disabled={busy || !vaultPath.trim() || !vaultPassword || !hostPath.trim() || !vaultTarget.trim()} onClick={() => {
              if (!validateVaultCredentials()) return;
              if (!window.confirm(`Vault内の「${vaultTarget}」に同名ファイルが存在する場合、その内容を置き換えます。続行しますか？`)) return;
              void runTask("Vaultへファイル追加", "ホストファイル → Vault", () => invoke("vault_put", { container: vaultPath, source: hostPath, destination: vaultTarget, password: vaultPassword }), () => "ファイルをVaultへ追加しました。");
            }}>Vaultへ追加（Put）</button>
            <label className="field-label" htmlFor="host-output">ホスト側の出力先（Get）</label>
            <div className="input-with-action"><input id="host-output" value={hostOutputPath} onChange={(event) => setHostOutputPath(event.target.value)} placeholder="新しい出力ファイルパス" /><button className="browse-button" disabled={busy} onClick={() => void chooseSavePath(setHostOutputPath)}>参照</button></div>
            <button className="secondary-button full-button" disabled={busy || !vaultPath.trim() || !vaultPassword || !vaultItem.trim() || !hostOutputPath.trim()} onClick={() => {
              if (!validateVaultCredentials()) return;
              void runTask("Vaultからファイル取得", "Vault → ホストファイル", () => invoke("vault_get", { container: vaultPath, source: vaultItem, destination: hostOutputPath, password: vaultPassword }), () => "ファイルをホスト側へ書き出しました。既存ファイルは上書きしません。");
            }}>ホストへ取得（Get）</button>
            <div className="soft-divider" />
            <div className="form-section-label">ファイル・ディレクトリー操作</div>
            <div className="button-grid">
              <button className="secondary-button" disabled={busy || !vaultPath.trim() || !vaultPassword || !vaultItem.trim()} onClick={() => void runTask("Vaultファイル作成", vaultItem, () => invoke("vault_create_file", { container: vaultPath, path: vaultItem, password: vaultPassword }), () => "空のファイルを作成しました。")}>ファイル作成</button>
              <button className="secondary-button" disabled={busy || !vaultPath.trim() || !vaultPassword || !vaultItem.trim()} onClick={() => void runTask("Vaultフォルダー作成", vaultItem, () => invoke("vault_mkdir", { container: vaultPath, path: vaultItem, password: vaultPassword }), () => "フォルダーを作成しました。")}>フォルダー作成</button>
              <button className="secondary-button danger-button" disabled={busy || !vaultPath.trim() || !vaultPassword || !vaultItem.trim()} onClick={() => {
                if (!validateVaultCredentials() || !window.confirm(`Vault内のファイル「${vaultItem}」を削除します。続行しますか？`)) return;
                void runTask("Vaultファイル削除", vaultItem, () => invoke("vault_remove_file", { container: vaultPath, path: vaultItem, password: vaultPassword }), () => "ファイルを削除しました。");
              }}>ファイル削除</button>
              <button className="secondary-button danger-button" disabled={busy || !vaultPath.trim() || !vaultPassword || !vaultItem.trim()} onClick={() => {
                if (!validateVaultCredentials() || !window.confirm(`Vault内の空フォルダー「${vaultItem}」を削除します。続行しますか？`)) return;
                void runTask("Vaultフォルダー削除", vaultItem, () => invoke("vault_remove_dir", { container: vaultPath, path: vaultItem, password: vaultPassword }), () => "空フォルダーを削除しました。");
              }}>空フォルダー削除</button>
            </div>
            <label className="field-label" htmlFor="vault-rename-to">名前変更・移動先</label>
            <input id="vault-rename-to" value={vaultTarget} onChange={(event) => setVaultTarget(event.target.value)} placeholder="新しいVault内相対パス" />
            <button className="secondary-button full-button" disabled={busy || !vaultPath.trim() || !vaultPassword || !vaultItem.trim() || !vaultTarget.trim()} onClick={() => {
              if (!validateVaultCredentials()) return;
              void runTask("Vault名前変更・移動", "Vault内パスの変更", () => invoke("vault_rename", { container: vaultPath, from: vaultItem, to: vaultTarget, password: vaultPassword }), () => "名前を変更しました。");
            }}>名前変更・移動</button>
            <div className="button-row action-pair">
              <button className="secondary-button" disabled={busy || !vaultPath.trim() || !vaultPassword} onClick={() => {
                if (!validateVaultCredentials() || !window.confirm("Vaultの暗号化オブジェクトストアを最適化します。続行しますか？")) return;
                void runTask("Vault最適化", "Journal / object store", () => invoke("vault_optimize", { container: vaultPath, password: vaultPassword }), () => "最適化が完了しました。");
              }}>最適化</button>
              {vaultStatus?.mode.fixed !== undefined ? (
                <button className="secondary-button" disabled={busy || !vaultPath.trim() || !vaultPassword || !vaultCapacity.trim() || !Number.isSafeInteger(Number(vaultCapacity)) || Number(vaultCapacity) < 1} onClick={() => {
                  if (!validateVaultCredentials()) return;
                  if (!window.confirm(`Vault容量を ${formatBytes(Number(vaultCapacity))} に変更します。縮小ではなく拡張が必要です。続行しますか？`)) return;
                  void runTask("Vault容量拡張", "固定容量", () => invoke("vault_resize", { container: vaultPath, capacity: Number(vaultCapacity), password: vaultPassword }), () => "容量を変更しました。");
                }}>固定容量を拡張</button>
              ) : (
                <button className="secondary-button" disabled={busy || vaultStatus?.mode.dynamic === undefined || !vaultPath.trim() || !vaultPassword || (vaultCapacity.trim() !== "" && (!Number.isSafeInteger(Number(vaultCapacity)) || Number(vaultCapacity) < 1))} onClick={() => {
                  if (!validateVaultCredentials()) return;
                  const maximum = vaultCapacity.trim() ? Number(vaultCapacity) : null;
                  if (!window.confirm(`動的Vaultの最大容量を ${maximum === null ? "上限なし" : formatBytes(maximum)} に変更します。続行しますか？`)) return;
                  void runTask("Vault動的上限変更", "動的容量の上限", () => invoke("vault_set_maximum", { container: vaultPath, password: vaultPassword, maximum }), () => "動的容量の上限を変更しました。");
                }}>動的上限を変更</button>
              )}
            </div>
            <p className="field-help">Vaultの暗号化オブジェクトはこの画面から操作できます。エクスプローラー／Finder上のドライブとして開く機能ではありません。</p>
          </div>
        </section>
        {renderOperationPanel()}
      </>
    );
  }

  function renderMigration() {
    return (
      <>
        <div className="page-intro"><div><div className="section-kicker">LEGACY VAULT MIGRATION</div><h2>v0.5 Vault の移行</h2><p>旧Vaultを読み取り専用で解析し、新しいVaultを別の保存先に作成します。</p></div><span className="state-chip state-ready">元Vaultを保持</span></div>
        <section className="content-grid migration-grid">
          <div className="surface-card">
            <div className="card-heading"><div><span className="card-index">01 / SOURCE</span><h3>移行元を指定</h3></div><span className="card-symbol">↙</span></div>
            <label className="field-label" htmlFor="migration-source">旧 v0.5 Vaultコンテナ</label>
            <div className="input-with-action"><input id="migration-source" value={migrationSource} onChange={(event) => setMigrationSource(event.target.value)} placeholder="旧形式の .svlt ファイル" /><button className="browse-button" disabled={busy} onClick={async () => { const selected = await open({ multiple: false, filters: [{ name: "SecureVault container", extensions: ["svlt"] }] }); if (typeof selected === "string") setMigrationSource(selected); }}>参照</button></div>
            <label className="field-label" htmlFor="migration-old-password">旧Vaultのパスワード</label>
            <input id="migration-old-password" type="password" value={migrationOldPassword} onChange={(event) => setMigrationOldPassword(event.target.value)} autoComplete="current-password" />
            <div className="soft-divider" />
            <div className="card-heading small-card-heading"><div><span className="card-index">02 / DESTINATION</span><h3>移行先を指定</h3></div></div>
            <label className="field-label" htmlFor="migration-destination">新しいVaultの保存先</label>
            <div className="input-with-action"><input id="migration-destination" value={migrationDestination} onChange={(event) => setMigrationDestination(event.target.value)} placeholder="新しい .svlt ファイルパス" /><button className="browse-button" disabled={busy} onClick={() => void chooseSavePath(setMigrationDestination, [{ name: "SecureVault container", extensions: ["svlt"] }])}>参照</button></div>
            <label className="field-label" htmlFor="migration-new-password">新しいVaultのパスワード</label>
            <input id="migration-new-password" type="password" value={migrationNewPassword} onChange={(event) => setMigrationNewPassword(event.target.value)} autoComplete="new-password" />
            <label className="field-label" htmlFor="migration-confirm">新しいパスワード（確認）</label>
            <input id="migration-confirm" type="password" value={migrationConfirmPassword} onChange={(event) => setMigrationConfirmPassword(event.target.value)} autoComplete="new-password" />
            <button className="primary-button full-button" disabled={busy || !migrationSource.trim() || !migrationDestination.trim() || !migrationOldPassword || !migrationNewPassword || migrationNewPassword !== migrationConfirmPassword} onClick={() => {
              if (migrationSource.trim() === migrationDestination.trim()) { setFeedback("移行元と移行先には異なるパスを指定してください。"); return; }
              if (migrationNewPassword !== migrationConfirmPassword || !migrationOldPassword || !migrationNewPassword) { setFeedback("パスワードを確認してください。"); return; }
              if (!window.confirm("移行を開始します。移行先は新規作成されます。元のVaultは変更・削除されません。続行しますか？")) return;
              setMigrationReport(null);
              void runTask("v0.5 Vault移行", "旧Vaultから新Vaultへの移行", () => invoke<MigrationReport>("vault_migrate_v05", { source: migrationSource, destination: migrationDestination, oldPassword: migrationOldPassword, newPassword: migrationNewPassword }), (report) => {
                setMigrationReport(report);
                setMigrationOldPassword("");
                setMigrationNewPassword("");
                setMigrationConfirmPassword("");
                return `${report.files} ファイル / ${report.directories} フォルダー / ${formatBytes(report.bytes)} · 再検証 ${report.verified ? "成功" : "未確認"}`;
              });
            }}>新しいVaultへ移行</button>
            <p className="field-help">移行先が既に存在する場合は失敗します。元Vaultを上書きしません。途中失敗時は不完全な出力が残っていないか確認してください。</p>
          </div>
          <div className="surface-card guidance-card">
            <div className="card-heading"><div><span className="card-index">MIGRATION SAFETY</span><h3>移行時の保護</h3></div><span className="card-symbol">✓</span></div>
            <div className="safety-step"><span>01</span><div><strong>形式と資格情報を検査</strong><p>旧Vaultの暗号化Archiveを読み取り、旧パスワードとメタデータを検証します。</p></div></div>
            <div className="safety-step"><span>02</span><div><strong>別ファイルに新形式を作成</strong><p>旧Vaultは読み取り専用です。移行先には新しいVaultを作成し、既存パスを上書きしません。</p></div></div>
            <div className="safety-step"><span>03</span><div><strong>全オブジェクトを再検証</strong><p>新Vaultへデータを書き込み、同期後にオブジェクトを検証します。</p></div></div>
            <div className="inline-notice warning-notice">移行処理の正確な進捗と協調キャンセルは未実装です。処理中はアプリを強制終了しないでください。</div>
            {migrationReport && <div className="migration-result"><div className="result-success-mark">✓</div><strong>移行が完了しました</strong><p>{migrationReport.files} ファイル · {migrationReport.directories} フォルダー</p><p>移行データ: {formatBytes(migrationReport.bytes)}</p><p>新Vaultの再検証: {migrationReport.verified ? "成功" : "未確認"}</p><p className="field-help">元のv0.5 Vaultは保持されています。内容を確認後、保管・削除を判断してください。</p></div>}
          </div>
        </section>
        {renderOperationPanel()}
      </>
    );
  }

  function renderSecurity() {
    return (
      <>
        <div className="page-intro"><div><div className="section-kicker">SECURITY & CRYPTOGRAPHY</div><h2>セキュリティ</h2><p>暗号形式、鍵スロット、検証履歴と未完了のセキュリティ項目を確認します。</p></div><span className="state-chip state-blocked">監査前ビルド</span></div>
        <section className="status-grid security-status-grid">
          <div className="status-card"><span className="status-card-label">Format v2</span><strong>読み取り互換</strong><small>既存コンテナの復号に対応</small></div>
          <div className="status-card"><span className="status-card-label">Format v3</span><strong>読み書き対応</strong><small>DEK / Key Slot</small></div>
          <div className="status-card"><span className="status-card-label">既定の暗号スイート</span><strong>AES-256-GCM</strong><small>標準・推奨</small></div>
          <div className="status-card"><span className="status-card-label">Cascade4</span><strong className="status-value-warning">無効</strong><small>実験的・独立レビュー待ち</small></div>
        </section>
        <section className="content-grid">
          <div className="surface-card">
            <div className="card-heading"><div><span className="card-index">KEY MANAGEMENT</span><h3>パスワード・Key Slot</h3></div><span className="card-symbol">⌑</span></div>
            <p className="card-description">Format v3 は複数のパスワードスロットを持てます。スロットの追加・削除は元コンテナを変更せず、新しい出力コンテナを作成します。</p>
            <label className="field-label" htmlFor="slot-source">対象コンテナ</label>
            <div className="input-with-action"><input id="slot-source" value={slotInput} onChange={(event) => { setSlotInput(event.target.value); setSlotInfo(null); }} placeholder="Format v3 コンテナ" /><button className="browse-button" disabled={busy} onClick={() => void chooseSlotSource()}>参照</button></div>
            <button className="secondary-button full-button" disabled={busy || !slotInput.trim()} onClick={() => void runTask("Key Slot情報取得", "コンテナヘッダー", () => invoke<KeySlotInfo>("container_slots", { input: slotInput }), (info) => { setSlotInfo(info); return `Format v${info.format_version} · ${info.slots.length} slots`; })}>Key Slot情報を読み込む</button>
            {slotInfo && <div className="slot-list"><div className="slot-list-head"><span>Format v{slotInfo.format_version}</span><span>{slotInfo.slots.length} / 最大4 slots</span></div>{slotInfo.slots.length === 0 ? <p className="empty-state">Format v2にはKey Slotがありません。</p> : slotInfo.slots.map((slot) => <div className="slot-row" key={slot.id}><strong>Slot {slot.id}</strong><span>Argon2id</span><code>{formatBytes(slot.memory_kib * 1024)} / {slot.iterations} / {slot.parallelism}</code></div>)}</div>}
            <label className="field-label" htmlFor="slot-output">新しい出力コンテナ</label>
            <div className="input-with-action"><input id="slot-output" value={slotOutput} onChange={(event) => setSlotOutput(event.target.value)} placeholder="新しい .svlt パス" /><button className="browse-button" disabled={busy} onClick={() => void chooseSavePath(setSlotOutput, [{ name: "SecureVault container", extensions: ["svlt"] }])}>参照</button></div>
            <label className="field-label" htmlFor="slot-current-password">現在のパスワード</label>
            <input id="slot-current-password" type="password" value={slotCurrentPassword} onChange={(event) => setSlotCurrentPassword(event.target.value)} autoComplete="current-password" />
            <div className="inline-setting"><span>Slot ID（0–65535）</span><input type="number" min="0" max="65535" value={slotId} onChange={(event) => setSlotId(event.target.value)} /></div>
            <label className="field-label" htmlFor="slot-new-password">追加するSlotのパスワード</label>
            <input id="slot-new-password" type="password" value={slotNewPassword} onChange={(event) => setSlotNewPassword(event.target.value)} autoComplete="new-password" />
            <div className="button-row action-pair">
              <button className="secondary-button" disabled={busy || !slotInput.trim() || !slotOutput.trim() || !slotCurrentPassword || !slotNewPassword || !/^\d+$/.test(slotId) || Number(slotId) > 65535} onClick={() => {
                if (slotInput.trim() === slotOutput.trim()) { setFeedback("出力先には元コンテナと異なるパスを指定してください。"); return; }
                void runTask("Key Slot追加", "新しいFormat v3コンテナ", () => invoke("container_add_password_slot", { input: slotInput, output: slotOutput, currentPassword: slotCurrentPassword, newPassword: slotNewPassword, slotId: Number(slotId) }), () => { setSlotCurrentPassword(""); setSlotNewPassword(""); setSlotInfo(null); return "新しいコンテナへパスワードスロットを追加しました。"; });
              }}>Slotを追加</button>
              <button className="secondary-button danger-button" disabled={busy || !slotInput.trim() || !slotOutput.trim() || !slotCurrentPassword || !/^\d+$/.test(slotId) || Number(slotId) > 65535} onClick={() => {
                if (slotInput.trim() === slotOutput.trim()) { setFeedback("出力先には元コンテナと異なるパスを指定してください。"); return; }
                if (!window.confirm(`Slot ${slotId} を新しい出力コンテナから削除します。少なくとも1つの認証可能なSlotを残す必要があります。続行しますか？`)) return;
                void runTask("Key Slot削除", "新しいFormat v3コンテナ", () => invoke("container_remove_password_slot", { input: slotInput, output: slotOutput, remainingPassword: slotCurrentPassword, slotId: Number(slotId) }), () => { setSlotCurrentPassword(""); setSlotInfo(null); return "新しいコンテナから指定Slotを削除しました。"; });
              }}>Slotを削除</button>
            </div>
            <div className="soft-divider" />
            <div className="card-heading small-card-heading"><div><span className="card-index">CONTAINER RE-KEY</span><h3>コンテナのパスワード変更</h3></div></div>
            <p className="card-description">別パスに新しいコンテナを作成します。Format v2の入力はFormat v3へ移行されます。元のコンテナは保持されます。</p>
            <label className="field-label" htmlFor="rekey-source">元コンテナ</label>
            <input id="rekey-source" value={rekeyInput} onChange={(event) => setRekeyInput(event.target.value)} placeholder="既存 .svlt" />
            <label className="field-label" htmlFor="rekey-output">新しい出力コンテナ</label>
            <div className="input-with-action"><input id="rekey-output" value={rekeyOutput} onChange={(event) => setRekeyOutput(event.target.value)} placeholder="別の .svlt ファイル" /><button className="browse-button" disabled={busy} onClick={() => void chooseSavePath(setRekeyOutput, [{ name: "SecureVault container", extensions: ["svlt"] }])}>参照</button></div>
            <label className="field-label" htmlFor="rekey-old">現在のパスワード</label>
            <input id="rekey-old" type="password" value={rekeyOldPassword} onChange={(event) => setRekeyOldPassword(event.target.value)} autoComplete="current-password" />
            <label className="field-label" htmlFor="rekey-new">新しいパスワード</label>
            <input id="rekey-new" type="password" value={rekeyNewPassword} onChange={(event) => setRekeyNewPassword(event.target.value)} autoComplete="new-password" />
            <label className="field-label" htmlFor="rekey-confirm">新しいパスワード（確認）</label>
            <input id="rekey-confirm" type="password" value={rekeyConfirmPassword} onChange={(event) => setRekeyConfirmPassword(event.target.value)} autoComplete="new-password" />
            <button className="primary-button full-button" disabled={busy || !rekeyInput.trim() || !rekeyOutput.trim() || !rekeyOldPassword || !rekeyNewPassword || rekeyNewPassword !== rekeyConfirmPassword} onClick={() => {
              if (rekeyInput.trim() === rekeyOutput.trim()) { setFeedback("出力先には元コンテナと異なるパスを指定してください。"); return; }
              if (!window.confirm("別の暗号化コンテナを作成します。元コンテナは保持されます。続行しますか？")) return;
              void runTask("コンテナパスワード変更", "別の暗号化コンテナ", () => invoke("container_change_password", { input: rekeyInput, output: rekeyOutput, oldPassword: rekeyOldPassword, newPassword: rekeyNewPassword }), () => { setRekeyOldPassword(""); setRekeyNewPassword(""); setRekeyConfirmPassword(""); return "新しい暗号化コンテナを作成しました。元コンテナは保持されています。"; });
            }}>再暗号化して新規作成</button>
          </div>

          <div className="surface-card">
            <div className="card-heading"><div><span className="card-index">CRYPTO POLICY</span><h3>暗号ポリシー</h3></div><span className="card-symbol">◇</span></div>
            <div className="policy-row"><span>既定 Cipher Suite</span><strong>AES-256-GCM</strong><small>新規 Format v3 コンテナの標準暗号</small></div>
            <div className="policy-row"><span>鍵導出</span><strong>Argon2id · Standard</strong><small>メモリ 64 MiB / 反復 3 / 並列度 1</small></div>
            <div className="policy-row"><span>鍵階層</span><strong>DEK / Key Slot</strong><small>Format v3 の鍵スロット</small></div>
            <div className="policy-row"><span>Cascade4</span><strong className="status-value-warning">Experimental · 無効</strong><small>独立レビュー未実施。新規書き込み不可。</small></div>
            <div className="soft-divider" />
            <div className="card-heading small-card-heading"><div><span className="card-index">VERIFICATION</span><h3>最終検証結果</h3></div></div>
            {verification ? <div className={`verification-box verification-${verification.result}`}><strong>{verification.result === "passed" ? "検証成功" : "検証失敗"}</strong><span>{verification.label}</span><small>{formatDate(verification.at)}</small></div> : <div className="verification-box verification-empty"><strong>未実行</strong><span>Archive または Vault の全体検証を実行すると、ここに結果を表示します。</span></div>}
            <div className="soft-divider" />
            <div className="audit-list">
              <div><span>Fuzzing campaign</span><b className="status-value-warning">未完了</b></div>
              <div><span>独立セキュリティ監査</span><b className="status-value-warning">未実施</b></div>
              <div><span>署名付き正式配布</span><b className="status-value-warning">未準備</b></div>
            </div>
            <div className="inline-notice warning-notice">この開発プレビューは独立監査済み製品ではありません。暗号化機能の実装状態と正式リリース承認は別です。</div>
          </div>
        </section>
        {renderOperationPanel()}
      </>
    );
  }

  function renderSettings() {
    return (
      <>
        <div className="page-intro"><div><div className="section-kicker">APPLICATION PREFERENCES</div><h2>設定</h2><p>操作時の既定値と、このビルドで変更できる項目を管理します。</p></div><span className="state-chip state-ready">このセッションの設定</span></div>
        <section className="settings-layout">
          <div className="surface-card settings-card">
            <div className="card-heading"><div><span className="card-index">ARCHIVE</span><h3>Archive作成</h3></div><span className="card-symbol">▤</span></div>
            <label className="field-label" htmlFor="settings-compression">既定の圧縮レベル</label>
            <select id="settings-compression" value={compressionLevel} onChange={(event) => setCompressionLevel(Number(event.target.value))}><option value={1}>1 · 高速</option><option value={3}>3 · 標準</option><option value={6}>6 · 高圧縮</option><option value={9}>9 · 強圧縮</option><option value={15}>15 · 最大寄り</option><option value={19}>19 · 最大</option></select>
            <p className="field-help">この設定はArchive作成画面に反映されます。設定はアプリ終了後に保持されません。</p>
          </div>
          <div className="surface-card settings-card">
            <div className="card-heading"><div><span className="card-index">VAULT</span><h3>新規Vaultの既定値</h3></div><span className="card-symbol">▣</span></div>
            <label className="field-label" htmlFor="settings-vault-mode">容量モード</label>
            <select id="settings-vault-mode" value={vaultMode} onChange={(event) => setVaultMode(event.target.value as "fixed" | "dynamic")}><option value="fixed">固定容量</option><option value="dynamic">動的容量</option></select>
            <label className="field-label" htmlFor="settings-vault-capacity">容量・最大容量（bytes）</label>
            <input id="settings-vault-capacity" type="number" min="1" step="1" value={vaultCapacity} onChange={(event) => setVaultCapacity(event.target.value)} />
            <p className="field-help">この設定はVault画面の新規作成・容量変更に反映されます。</p>
          </div>
          <div className="surface-card settings-card">
            <div className="card-heading"><div><span className="card-index">SECURITY DEFAULTS</span><h3>暗号・鍵導出</h3></div><span className="card-symbol">◈</span></div>
            <div className="setting-readonly"><span>既定暗号スイート</span><strong>AES-256-GCM</strong><small>現在の実装では固定。設定変更APIはありません。</small></div>
            <div className="setting-readonly"><span>KDFプロファイル</span><strong>Argon2id Standard</strong><small>64 MiB / 3 iterations / parallelism 1</small></div>
            <div className="setting-readonly"><span>秘密情報の保存</span><strong>永続化しない</strong><small>パスワードをフロントエンドの永続ストレージへ保存しません。</small></div>
          </div>
          <div className="surface-card settings-card">
            <div className="card-heading"><div><span className="card-index">MOUNT & I/O</span><h3>マウント・同期挙動</h3></div><span className="card-symbol">⌁</span></div>
            <div className="setting-readonly"><span>読み取り専用マウント</span><strong className="status-value-warning">未対応</strong><small>OSマウントアダプターが未実装のため選択できません。</small></div>
            <div className="setting-readonly"><span>マウント先・解除挙動</span><strong className="status-value-warning">未対応</strong><small>WinFsp / FUSE3 / macFUSE の lifecycle がありません。</small></div>
            <div className="setting-readonly"><span>Cache / flush 方針</span><strong>コア側の既定動作</strong><small>GUIから変更する設定項目・検証済みプロファイルはありません。</small></div>
          </div>
          <div className="surface-card settings-card settings-wide">
            <div className="card-heading"><div><span className="card-index">DIAGNOSTICS & PRIVACY</span><h3>診断とプライバシー</h3></div><span className="card-symbol">⌗</span></div>
            <div className="setting-readonly"><span>操作履歴</span><strong>アプリ実行中のみ保持</strong><small>直近の処理名・状態・時刻をメモリ内に表示。パスワードは履歴へ含めません。</small></div>
            <div className="setting-readonly"><span>診断ログファイル</span><strong className="status-value-warning">未実装</strong><small>ログ出力・個人情報マスキングの設定はまだ提供されていません。</small></div>
            <div className="setting-readonly"><span>操作完了通知</span><strong className="status-value-warning">未実装</strong><small>デスクトップ通知の許可・通知内容を制御する機能はありません。</small></div>
            <div className="setting-readonly"><span>パスワードのメモリ</span><strong>画面状態として一時保持</strong><small>入力済みパスワードは画面を閉じる／入力欄をクリアするまでフロントエンドプロセスのメモリに存在します。</small></div>
          </div>
        </section>
        {renderOperationPanel()}
      </>
    );
  }

  const pageTitles: Record<Page, string> = {
    home: "概要",
    archive: "暗号化 Archive",
    vault: "Vault Core",
    migration: "旧Vaultの移行",
    security: "セキュリティ",
    settings: "設定",
  };

  return (
    <main className="app-shell">
      <aside className="sidebar">
        <div className="brand-lockup">
          <div className="brand-icon"><span>SV</span><i /></div>
          <div><strong>SecureVault</strong><small>PRIVATE STORAGE</small></div>
        </div>
        <div className="nav-caption">MENU</div>
        <nav className="side-nav" aria-label="メインメニュー">
          {navigation.map((item, index) => (
            <div key={item.id}>
              {(index === 0 || navigation[index - 1].group !== item.group) && <div className="nav-group-label">{item.group}</div>}
              <button className={`nav-item ${page === item.id ? "nav-active" : ""}`} disabled={busy} onClick={() => setPage(item.id)} aria-current={page === item.id ? "page" : undefined}>
                <span className="nav-icon">{item.icon}</span><span>{item.label}</span>{page === item.id && <i className="nav-indicator" />}
              </button>
            </div>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="sidebar-security"><span className="security-dot" /><div><strong>ローカル処理</strong><small>パスワードは外部送信しません</small></div></div>
          <div className="sidebar-version">v0.7.0 <span>DEVELOPMENT PREVIEW</span></div>
        </div>
      </aside>

      <section className="main-area">
        <header className="topbar">
          <div className="breadcrumbs"><span>SecureVault</span><b>/</b><strong>{pageTitles[page]}</strong></div>
          <div className="topbar-right">
            <button className="secret-clear-button" disabled={busy} onClick={() => {
              setArchivePassword(""); setArchiveConfirm("");
              setRekeyOldPassword(""); setRekeyNewPassword(""); setRekeyConfirmPassword("");
              setSlotCurrentPassword(""); setSlotNewPassword("");
              setVaultPassword(""); setVaultNewPassword("");
              setMigrationOldPassword(""); setMigrationNewPassword(""); setMigrationConfirmPassword("");
              setFeedback("画面上のパスワード入力欄をクリアしました。メモリの完全消去を保証するものではありません。");
            }}>秘密情報をクリア</button>
            <span className="local-indicator"><i />ローカル環境</span>
            <StatusTag status={operation?.status === "running" || operation?.status === "queued" ? operation.status : "ready"} />
          </div>
        </header>
        <div className="page-content">
          {page === "home" && renderHome()}
          {page === "archive" && renderArchive()}
          {page === "vault" && renderVault()}
          {page === "migration" && renderMigration()}
          {page === "security" && renderSecurity()}
          {page === "settings" && renderSettings()}
        </div>
        <footer className="app-footer">
          <div className="feedback-line"><span className="feedback-dot" />{feedback}</div>
          <div className="footer-note">開発プレビュー · 独立監査前 · 正式リリース未承認</div>
        </footer>
      </section>
    </main>
  );
}

export default App;

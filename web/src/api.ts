export type Definitions = { additional_hashes: number; updating: boolean; last_check: string | number | null };
export type Overview = {
  version: string; hashes: number; bundledRules: number; importedHashes: number | null; localRules: number | null; vault: number; admin: boolean;
  adminPrompt: boolean; contextMenu: boolean; vtKey: boolean; pendingScan: string | null; automatic: Definitions;
};
export type Detection = { path: string; bytes: number; sha256: string; labels: string[]; confidence: string };
export type Counts = { scanned: number; skipped: number; errors: number; limited: number };
export type ScanResult = { mode: string; detections: Detection[]; counts: Counts; elapsed_seconds: number; cancelled: boolean; rules_warning: string | null };
export type ScanStatus = { counts: Counts | null; elapsed: number; finished: { ok: true; result: ScanResult } | { ok: false; error: string } | null };
export type FileInfo = { name: string; path: string; bytes: number; sha256: string; signed: boolean };
export type VtReport = { found: boolean; malicious: number; suspicious: number; engines: number; label: string | null; last_analysis: number | null };
export type Finding = { level: string; reference: string; time: string | number | null; signals: string[] };
export type Source = { name: string; status: string | null; complete: boolean; findings: Finding[] };
export type OfflineReport = { report: { mode: string; root: string; scanned: number; skipped: number; coverage: string[]; findings: { detection: Detection; references: string[]; detail: string }[] }; approvals: (string | null)[] };
export type Repairs = { choices: { id: string; title: string; detail: string }[]; backups: { id: string; title: string; status: string; can_undo: boolean }[] };
export type Snapshot = { id: string; taken: string; admin: boolean; automatic: boolean; items: number };
export type Change = { kind: "added" | "changed" | "removed"; name: string; before: string | null; after: string | null; signals: string[] };
export type Comparison = { from: string; to: string; compared: number; groups: { name: string; changes: Change[]; note: string | null }[] };
export type VaultRow = { entry: { id: string; recorded: string | number; detection: Detection }; originalExists: boolean };
export type Update = { update_available: boolean; current_version: string; latest_version: string; download_url: string | null; notes: string | null };

export const canIsolate = (d: Detection) => ["known", "imported", "archive"].includes(d.confidence);
export const baseName = (path: string) => path.split("\\").pop() ?? path;

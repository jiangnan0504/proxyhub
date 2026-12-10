/** 备份与恢复接口。
 *
 * 备份归档中可能包含明文的节点凭据（生成的 mihomo.yaml），
 * 因此下载与恢复都需要管理员认证，并且界面必须显式提示敏感性。
 */

import { apiDelete, apiDownload, apiGet, apiPost, buildQuery, describeError } from "@/api/client";

export interface BackupInfo {
  name: string;
  size_bytes: number;
  created_at: string;
  manifest_present: boolean;
  file_count: number;
  total_bytes: number;
  database_revision: string | null;
  has_config: boolean;
  contains_plaintext_credentials: boolean;
  format_version: number;
  key_fingerprint: string | null;
  sensitivity: string;
}

export interface BackupList {
  items: BackupInfo[];
  backup_dir: string;
  retention_count: number;
  include_config: boolean;
  pre_restore_backup: boolean;
  sensitivity_note: string;
}

export interface BackupCreateResult {
  name: string;
  format_version: number;
  created_at: string;
  size_bytes: number;
  file_count: number;
  total_bytes: number;
  database_revision: string | null;
  node_count: number;
  subscription_count: number;
  encrypted_field_count: number;
  contains_plaintext_credentials: boolean;
  pruned: string[];
  sensitivity: string;
}

export interface BackupVerification {
  name: string;
  valid: boolean;
  format_version: number;
  database_revision: string | null;
  file_count: number;
  total_bytes: number;
  has_config: boolean;
  contains_plaintext_credentials: boolean;
  encrypted_field_count: number;
  encryption_verified: boolean;
  key_fingerprint: string | null;
  current_key_fingerprint: string | null;
  warnings: string[];
}

export interface RestorePayload {
  confirm: boolean;
  pre_restore_backup?: boolean;
  reason?: string;
}

export interface RestoreResult {
  name: string;
  status: string;
  restored_database: boolean;
  restored_config: boolean;
  database_revision: string | null;
  schema_upgraded: boolean;
  node_count: number;
  subscription_count: number;
  encrypted_field_count: number;
  pre_restore_backup: string | null;
  duration_ms: number;
  message: string;
  warnings: string[];
}

export interface BackupOperation {
  timestamp: string | null;
  operation: string;
  status: string;
  trigger: string;
  backup_name: string | null;
  duration_ms: number | null;
  message: string | null;
  error: string | null;
  details: Record<string, unknown> | null;
}

export interface BackupOperationList {
  items: BackupOperation[];
  log_name: string;
  limit: number;
}

export interface BackupPruneResult {
  removed: string[];
  kept: string[];
  retention_count: number;
}

export interface BackupDeleteResult {
  name: string;
  removed_files: string[];
}

export const OPERATION_LABELS: Record<string, string> = {
  backup: "创建备份",
  verify: "校验备份",
  restore: "恢复备份",
  delete: "删除备份",
  prune: "清理旧备份",
};

export const TRIGGER_LABELS: Record<string, string> = {
  manual: "手动",
  cli: "维护命令",
  restore: "恢复流程",
};

export function listBackups(): Promise<BackupList> {
  return apiGet<BackupList>("/backups");
}

export function createBackup(): Promise<BackupCreateResult> {
  return apiPost<BackupCreateResult>("/backups");
}

export function verifyBackup(name: string): Promise<BackupVerification> {
  return apiPost<BackupVerification>(`/backups/${encodeURIComponent(name)}/verify`);
}

export function restoreBackup(name: string, payload: RestorePayload): Promise<RestoreResult> {
  return apiPost<RestoreResult>(`/backups/${encodeURIComponent(name)}/restore`, payload);
}

export function deleteBackup(name: string): Promise<BackupDeleteResult> {
  return apiDelete<BackupDeleteResult>(`/backups/${encodeURIComponent(name)}`);
}

export function pruneBackups(): Promise<BackupPruneResult> {
  return apiPost<BackupPruneResult>("/backups/prune");
}

export function listOperations(limit = 50): Promise<BackupOperationList> {
  return apiGet<BackupOperationList>(`/backups/operations${buildQuery({ limit })}`);
}

/** 下载备份归档（敏感数据）；返回 Blob，由调用方触发浏览器下载。 */
export async function downloadBackupBlob(name: string): Promise<Blob> {
  try {
    return await apiDownload(`/backups/${encodeURIComponent(name)}/download`, "application/gzip");
  } catch (error) {
    throw new Error(describeError(error));
  }
}

/** 人类可读的文件大小。 */
export function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return "—";
  }
  if (value < 1024) {
    return `${value} B`;
  }
  const units = ["KiB", "MiB", "GiB"];
  let size = value / 1024;
  let index = 0;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  return `${size.toFixed(1)} ${units[index]}`;
}

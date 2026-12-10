/** VPS 管理接口客户端。 */

import { ApiError, apiDelete, apiGet, apiPatch, apiPost, apiUrl, buildQuery, type Page } from "@/api/client";
import { clearSession, getToken } from "@/auth/session";

export type VpsServerStatus = "unknown" | "online" | "offline";
export type VpsPanelStatus = "pending" | "installed" | "failed";
export type VpsOperationStatus = "running" | "succeeded" | "failed";
export type PanelKind = "3x-ui" | "s-ui";
export type VpsProxyType = "socks5" | "http";

export interface VpsServer {
  id: number;
  name: string;
  host: string;
  node_host: string | null;
  ssh_port: number;
  ssh_user: string;
  auth_method: "password" | "key";
  password_configured: boolean;
  private_key_configured: boolean;
  proxy_enabled: boolean;
  proxy_type: VpsProxyType;
  proxy_host: string | null;
  proxy_port: number | null;
  proxy_username: string | null;
  proxy_password_configured: boolean;
  host_key_fingerprint: string | null;
  host_key_algorithm: string | null;
  status: VpsServerStatus;
  last_checked_at: string | null;
  last_latency_ms: number | null;
  last_error: string | null;
  remark: string | null;
  panel_count: number;
  created_at: string | null;
  updated_at: string | null;
}

export interface VpsMetrics {
  hostname: string | null;
  os: string | null;
  kernel: string | null;
  arch: string | null;
  cpu_cores: number | null;
  load1: number | null;
  memory_total_mb: number | null;
  memory_used_mb: number | null;
  disk_total_mb: number | null;
  disk_used_mb: number | null;
  uptime_seconds: number | null;
}

export interface VpsCheckResult {
  status: VpsServerStatus;
  latency_ms: number | null;
  host_key_fingerprint: string | null;
  host_key_algorithm: string | null;
  host_key_changed: boolean;
  metrics: VpsMetrics | null;
  error: string | null;
}

export interface VpsCommandPayload {
  command: string;
  cwd?: string | null;
  timeout_seconds?: number;
  use_pty?: boolean;
  login_shell?: boolean;
}

export interface VpsCommandResult {
  operation_id: number;
  exit_code: number;
  stdout: string;
  stderr: string;
  duration_ms: number;
  truncated: boolean;
}

export interface VpsUploadOptions {
  remotePath: string;
  filename?: string | null;
  mode?: string;
  overwrite?: boolean;
  createParents?: boolean;
  backupExisting?: boolean;
  verify?: boolean;
}

export interface VpsUploadResult {
  operation_id: number;
  remote_path: string;
  size: number;
  sha256: string;
  mode: string;
  backup_path: string | null;
  duration_ms: number;
}

export interface VpsUploadTask {
  promise: Promise<VpsUploadResult>;
  abort: () => void;
}

export interface VpsFileEntry {
  name: string;
  path: string;
  kind: "directory" | "file" | "symlink" | "other";
  size: number;
  mode: string | null;
  modified_at: string | null;
  is_symlink: boolean;
}

export interface VpsFileList {
  path: string;
  parent: string | null;
  home: string | null;
  entries: VpsFileEntry[];
  truncated: boolean;
}

export interface PreflightCheck {
  key: string;
  label: string;
  ok: boolean;
  detail: string | null;
  fatal: boolean;
}

export interface PreflightResult {
  ready: boolean;
  platform: string | null;
  checks: PreflightCheck[];
  error: string | null;
}

export interface VpsPanel {
  id: number;
  server_id: number;
  kind: PanelKind;
  version: string | null;
  scheme: string;
  port: number;
  web_base_path: string;
  access_mode: "public" | "tunnel";
  domain: string | null;
  username: string;
  password_configured: boolean;
  status: VpsPanelStatus;
  last_login_at: string | null;
  last_login_ok: boolean | null;
  last_error: string | null;
}

export interface Inbound {
  id: number;
  remark: string;
  protocol: string;
  port: number;
  listen: string;
  enabled: boolean;
  total: number;
  up: number;
  down: number;
  client_count: number;
  expiry_time: number;
  tag: string | null;
  settings: Record<string, unknown>;
  stream_settings: Record<string, unknown>;
  sniffing: Record<string, unknown>;
}

export interface VpsCertificate {
  id: number;
  server_id: number;
  panel_id: number | null;
  domain: string;
  purpose: string;
  mode: string;
  provider: string;
  cert_path: string;
  key_path: string;
  issuer: string | null;
  not_before: string | null;
  not_after: string | null;
  fingerprint: string | null;
  status: string;
  auto_renew: boolean;
  last_renewed_at: string | null;
  last_checked_at: string | null;
  last_error: string | null;
  days_remaining: number | null;
}

export interface VpsOperationStep {
  key: string;
  label: string;
  status: "running" | "succeeded" | "failed";
  detail: string | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface VpsOperation {
  id: number;
  server_id: number | null;
  panel_id: number | null;
  action: string;
  status: VpsOperationStatus;
  params: Record<string, unknown>;
  steps: VpsOperationStep[];
  result: Record<string, unknown>;
  error: string | null;
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number | null;
  created_at: string | null;
}

export interface VpsSummary {
  servers_total: number;
  servers_online: number;
  panels_total: number;
  certificates_total: number;
  certificates_expiring: number;
}

export interface VpsServerPayload {
  name: string;
  host: string;
  node_host?: string | null;
  ssh_port: number;
  ssh_user: string;
  auth_method: "password" | "key";
  password?: string | null;
  private_key?: string | null;
  proxy_enabled?: boolean;
  proxy_type?: VpsProxyType;
  proxy_host?: string | null;
  proxy_port?: number | null;
  proxy_username?: string | null;
  proxy_password?: string | null;
  remark?: string | null;
}

export interface InstallPayload {
  panel_kind: PanelKind;
  domain?: string | null;
  email?: string | null;
  panel_port: number;
  panel_username: string;
  panel_password: string;
  issue_certificate: boolean;
  access_mode: "public" | "tunnel";
}

export interface AdoptPayload {
  kind: PanelKind;
  port: number;
  web_base_path: string;
  scheme: "https" | "http";
  domain?: string | null;
  username: string;
  password: string;
  access_mode: "public" | "tunnel";
}

export interface InboundPayload {
  protocol: string;
  port: number;
  remark: string;
  listen: string;
  settings: Record<string, unknown>;
  stream_settings: Record<string, unknown>;
  sniffing: Record<string, unknown>;
  enable: boolean;
}

export interface InboundImportResult {
  inbound_id: number;
  total: number;
  added: number;
  updated: number;
  duplicate: number;
  missing: number;
  failed: number;
  errors: string[];
}

export interface PanelNodeSyncResult {
  panel_id: number;
  inbounds: number;
  total: number;
  added: number;
  updated: number;
  duplicate: number;
  missing: number;
  failed: number;
  errors: string[];
}

export interface PanelNodeCleanupResult {
  panel_id: number;
  deleted: number;
}

export interface PanelUpdatePayload {
  scheme?: "https" | "http";
  domain?: string | null;
  access_mode?: "public" | "tunnel";
}

export interface NodeGeneratorPreset {
  id: string;
  label: string;
  protocol: string;
  transport: string;
  security: string;
  description: string;
  available: boolean;
  reason: string | null;
}

export interface NodeGeneratorOptions {
  presets: NodeGeneratorPreset[];
  ai_configured: boolean;
  ai_model: string;
}

export interface InboundGeneratePayload {
  preset: string;
  prompt?: string | null;
  remark?: string | null;
  port?: number | null;
  sni?: string | null;
  import_to_nodes: boolean;
}

export interface GeneratedInboundResult {
  inbound_id: number;
  preset: string;
  protocol: string;
  port: number;
  remark: string;
  source: "local" | "deepseek";
  share_links: string[];
  import_result: InboundImportResult | null;
  notes: string[];
}

export function fetchSummary(): Promise<VpsSummary> {
  return apiGet<VpsSummary>("/vps/summary");
}

export function listServers(page = 1, pageSize = 20): Promise<Page<VpsServer>> {
  return apiGet<Page<VpsServer>>(`/vps/servers${buildQuery({ page, page_size: pageSize })}`);
}

export function getServer(id: number): Promise<VpsServer> {
  return apiGet<VpsServer>(`/vps/servers/${id}`);
}

export function createServer(payload: VpsServerPayload): Promise<VpsServer> {
  return apiPost<VpsServer>("/vps/servers", payload);
}

export function updateServer(id: number, payload: Partial<VpsServerPayload> & { confirm_host_key?: boolean }): Promise<VpsServer> {
  return apiPatch<VpsServer>(`/vps/servers/${id}`, payload);
}

export function deleteServer(id: number): Promise<void> {
  return apiDelete<void>(`/vps/servers/${id}`);
}

export function checkServer(id: number): Promise<VpsCheckResult> {
  return apiPost<VpsCheckResult>(`/vps/servers/${id}/check`);
}

export function execCommand(id: number, payload: VpsCommandPayload): Promise<VpsCommandResult> {
  return apiPost<VpsCommandResult>(`/vps/servers/${id}/exec`, payload);
}

export function listServerFiles(id: number, path = "", showHidden = true): Promise<VpsFileList> {
  return apiGet<VpsFileList>(
    `/vps/servers/${id}/files${buildQuery({ path, show_hidden: showHidden })}`,
  );
}

export function uploadServerFile(
  id: number,
  file: File,
  options: VpsUploadOptions,
  onProgress?: (loaded: number, total: number) => void,
): VpsUploadTask {
  let xhr: XMLHttpRequest | null = null;
  const promise = new Promise<VpsUploadResult>((resolve, reject) => {
    const request = new XMLHttpRequest();
    xhr = request;
    const query = buildQuery({
      remote_path: options.remotePath,
      filename: options.filename ?? undefined,
      mode: options.mode ?? "0644",
      overwrite: options.overwrite ?? true,
      create_parents: options.createParents ?? true,
      backup_existing: options.backupExisting ?? false,
      verify: options.verify ?? true,
    });

    request.open("PUT", apiUrl(`/vps/servers/${id}/upload${query}`));
    const token = getToken();
    if (token) {
      request.setRequestHeader("Authorization", `Bearer ${token}`);
    }
    request.setRequestHeader("Content-Type", "application/octet-stream");
    request.setRequestHeader("Accept", "application/json");
    request.upload.onprogress = (event) => {
      if (event.lengthComputable && onProgress) {
        onProgress(event.loaded, event.total);
      }
    };
    request.onload = () => {
      const text = request.responseText ?? "";
      if (request.status >= 200 && request.status < 300) {
        try {
          resolve(JSON.parse(text) as VpsUploadResult);
        } catch {
          reject(new ApiError("上传响应解析失败", request.status));
        }
        return;
      }
      if (request.status === 401) {
        clearSession();
      }
      let message = `上传失败（HTTP ${request.status}）`;
      try {
        const payload = JSON.parse(text) as { detail?: unknown };
        if (typeof payload.detail === "string") {
          message = payload.detail;
        }
      } catch {
        // 非 JSON 错误体使用通用提示
      }
      reject(new ApiError(message, request.status));
    };
    request.onerror = () => reject(new ApiError("无法连接后端服务", 0, "network"));
    request.onabort = () => reject(new ApiError("上传已取消", 0, "aborted"));
    request.send(file);
  });

  return {
    promise,
    abort: () => xhr?.abort(),
  };
}

export function runPreflight(
  id: number,
  domain: string | null,
  panelPort: number,
  panelKind: PanelKind = "3x-ui",
): Promise<PreflightResult> {
  return apiPost<PreflightResult>(
    `/vps/servers/${id}/preflight${buildQuery({
      domain: domain ?? undefined,
      panel_port: panelPort,
      panel_kind: panelKind,
    })}`,
  );
}

export function startInstall(id: number, payload: InstallPayload): Promise<{ operation_id: number; status: string }> {
  return apiPost<{ operation_id: number; status: string }>(`/vps/servers/${id}/install`, payload);
}

export function adoptPanel(id: number, payload: AdoptPayload): Promise<VpsPanel> {
  return apiPost<VpsPanel>(`/vps/servers/${id}/panels/adopt`, payload);
}

export function listPanels(serverId: number): Promise<VpsPanel[]> {
  return apiGet<VpsPanel[]>(`/vps/servers/${serverId}/panels`);
}

export function deletePanel(id: number): Promise<void> {
  return apiDelete<void>(`/vps/panels/${id}`);
}

export function updatePanel(id: number, payload: PanelUpdatePayload): Promise<VpsPanel> {
  return apiPatch<VpsPanel>(`/vps/panels/${id}`, payload);
}

export function testPanelLogin(id: number): Promise<{ ok: boolean; detail: string | null }> {
  return apiPost<{ ok: boolean; detail: string | null }>(`/vps/panels/${id}/login-test`);
}

export function listInbounds(panelId: number): Promise<Inbound[]> {
  return apiGet<Inbound[]>(`/vps/panels/${panelId}/inbounds`);
}

export function createInbound(panelId: number, payload: InboundPayload): Promise<{ ok: boolean }> {
  return apiPost<{ ok: boolean }>(`/vps/panels/${panelId}/inbounds`, payload);
}

export function updateInbound(panelId: number, inboundId: number, payload: Partial<InboundPayload>): Promise<{ ok: boolean }> {
  return apiPatch<{ ok: boolean }>(`/vps/panels/${panelId}/inbounds/${inboundId}`, payload);
}

export function deleteInbound(panelId: number, inboundId: number, confirmRemark: string): Promise<{ ok: boolean }> {
  return apiPost<{ ok: boolean }>(`/vps/panels/${panelId}/inbounds/${inboundId}/delete`, {
    confirm_remark: confirmRemark,
  });
}

export function toggleInbound(panelId: number, inboundId: number, enable: boolean): Promise<{ ok: boolean }> {
  return apiPost<{ ok: boolean }>(
    `/vps/panels/${panelId}/inbounds/${inboundId}/toggle${buildQuery({ enable })}`,
  );
}

export function importInboundNodes(panelId: number, inboundId: number): Promise<InboundImportResult> {
  return apiPost<InboundImportResult>(
    `/vps/panels/${panelId}/inbounds/${inboundId}/import-nodes`,
  );
}

export function syncPanelNodes(panelId: number): Promise<PanelNodeSyncResult> {
  return apiPost<PanelNodeSyncResult>(`/vps/panels/${panelId}/nodes/sync`);
}

export function cleanupPanelNodes(panelId: number): Promise<PanelNodeCleanupResult> {
  return apiPost<PanelNodeCleanupResult>(`/vps/panels/${panelId}/nodes/cleanup`);
}

export function fetchNodeGeneratorOptions(panelId: number): Promise<NodeGeneratorOptions> {
  return apiGet<NodeGeneratorOptions>(`/vps/panels/${panelId}/node-generator`);
}

export function generateInboundNode(
  panelId: number,
  payload: InboundGeneratePayload,
): Promise<GeneratedInboundResult> {
  return apiPost<GeneratedInboundResult>(`/vps/panels/${panelId}/node-generator`, payload);
}

export function listOperations(serverId: number, limit = 20): Promise<VpsOperation[]> {
  return apiGet<VpsOperation[]>(`/vps/servers/${serverId}/operations${buildQuery({ limit })}`);
}

export function getOperation(id: number): Promise<VpsOperation> {
  return apiGet<VpsOperation>(`/vps/operations/${id}`);
}

export function listCertificates(serverId?: number): Promise<VpsCertificate[]> {
  return apiGet<VpsCertificate[]>(`/vps/certificates${buildQuery({ server_id: serverId })}`);
}

export function scanPanelCertificate(panelId: number): Promise<VpsCertificate> {
  return apiPost<VpsCertificate>(`/vps/panels/${panelId}/certificates/scan`);
}

export function renewCertificate(id: number): Promise<{ operation_id: number; status: string }> {
  return apiPost<{ operation_id: number; status: string }>(`/vps/certificates/${id}/renew`);
}

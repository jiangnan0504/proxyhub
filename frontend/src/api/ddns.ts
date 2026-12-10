/** DDNS 接口（第四阶段 D）。
 *
 * 当前后端只注册了本地 mock provider：不会访问真实 DNS 服务。
 * 探测地址与 provider 配置均为敏感字段，接口只返回脱敏值或键名。
 */

import { apiDelete, apiGet, apiPatch, apiPost, buildQuery, type Page, type QueryValue } from "@/api/client";

export type DdnsIpSource = "manual" | "probe";
export type DdnsSyncStatus = "never" | "success" | "unchanged" | "failed";

export interface DdnsProvider {
  slug: string;
  display_name: string;
  summary: string;
  requires_credentials: boolean;
  real_network: boolean;
  record_types: string[];
}

export interface DdnsProviderList {
  items: DdnsProvider[];
  note: string;
}

export interface DdnsRecord {
  id: number;
  name: string;
  provider: string;
  provider_display_name: string;
  domain: string;
  record_type: string;
  ttl: number;
  enabled: boolean;
  ip_source: DdnsIpSource;
  manual_ip: string | null;
  probe_url_masked: string | null;
  provider_config_keys: string[];
  auto_sync_enabled: boolean;
  sync_interval_minutes: number | null;
  next_sync_at: string | null;
  last_ip: string | null;
  last_synced_at: string | null;
  last_status: DdnsSyncStatus;
  last_error: string | null;
  last_duration_ms: number | null;
  created_at: string;
  updated_at: string;
}

export interface DdnsRecordPayload {
  name: string;
  provider: string;
  domain: string;
  record_type: string;
  ttl: number;
  enabled: boolean;
  ip_source: DdnsIpSource;
  manual_ip?: string | null;
  probe_url?: string | null;
  provider_config?: Record<string, unknown>;
  auto_sync_enabled: boolean;
  sync_interval_minutes?: number | null;
}

export type DdnsRecordUpdatePayload = Partial<DdnsRecordPayload>;

export interface DdnsSchedulePayload {
  auto_sync_enabled: boolean;
  sync_interval_minutes?: number;
}

export interface DdnsSyncResult {
  status: "success" | "unchanged" | "failed";
  ip: string | null;
  previous_ip: string | null;
  updated: boolean;
  provider: string;
  message: string;
  error: string | null;
  duration_ms: number;
}

export interface DdnsDeleteResult {
  record_id: number;
  name: string;
}

export const DDNS_STATUS_LABELS: Record<DdnsSyncStatus, string> = {
  never: "尚未同步",
  success: "同步成功",
  unchanged: "地址未变化",
  failed: "同步失败",
};

export const DDNS_SOURCE_LABELS: Record<DdnsIpSource, string> = {
  manual: "手工填写",
  probe: "HTTP 探测",
};

export function listDdnsProviders(): Promise<DdnsProviderList> {
  return apiGet<DdnsProviderList>("/ddns/providers");
}

export function listDdnsRecords(page = 1, pageSize = 20, enabled?: boolean): Promise<Page<DdnsRecord>> {
  const params: Record<string, QueryValue> = { page, page_size: pageSize, enabled };
  return apiGet<Page<DdnsRecord>>(`/ddns${buildQuery(params)}`);
}

export function createDdnsRecord(payload: DdnsRecordPayload): Promise<DdnsRecord> {
  return apiPost<DdnsRecord>("/ddns", payload);
}

export function updateDdnsRecord(recordId: number, payload: DdnsRecordUpdatePayload): Promise<DdnsRecord> {
  return apiPatch<DdnsRecord>(`/ddns/${recordId}`, payload);
}

export function updateDdnsSchedule(recordId: number, payload: DdnsSchedulePayload): Promise<DdnsRecord> {
  return apiPatch<DdnsRecord>(`/ddns/${recordId}/schedule`, payload);
}

export function syncDdnsRecord(recordId: number, force = false): Promise<DdnsSyncResult> {
  return apiPost<DdnsSyncResult>(`/ddns/${recordId}/sync`, { force });
}

export function deleteDdnsRecord(recordId: number): Promise<DdnsDeleteResult> {
  return apiDelete<DdnsDeleteResult>(`/ddns/${recordId}`);
}
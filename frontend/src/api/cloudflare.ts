/** Cloudflare A 记录管理接口封装。Token 只写入，不会从后端读取。 */

import { apiDelete, apiGet, apiPost, apiPut, buildQuery, type Page } from "@/api/client";

export interface CloudflareConnection {
  zone_name: string;
  zone_id: string | null;
  token_configured: boolean;
  verified_at: string | null;
  last_error: string | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface CloudflareVerifyResult {
  connection: CloudflareConnection;
  message: string;
}

export interface CloudflareRecord {
  id: string;
  name: string;
  type: string;
  content: string;
  proxied: boolean;
  ttl: number;
  comment: string | null;
  created_on: string | null;
  modified_on: string | null;
}

export interface CloudflareRecordChanges {
  content?: string;
  ttl?: number;
  proxied?: boolean;
  comment?: string;
}

export interface CloudflareRecordCreatePayload {
  name: string;
  content: string;
  ttl?: number;
  proxied: boolean;
  comment?: string;
}

export interface CloudflareDeletePreview {
  preview_token: string;
  zone_name: string;
  record: CloudflareRecord;
}

export interface CloudflareDeleteResult {
  operation_id: number;
  status: string;
  message: string;
  record_id: string;
  record_name: string;
}

export interface CloudflarePreviewItem {
  id: string;
  name: string;
  changes: string[];
  content_before: string;
  content_after: string;
  ttl_before: number;
  ttl_after: number;
  proxied_before: boolean;
  proxied_after: boolean;
  comment_before: string | null;
  comment_after: string | null;
}

export interface CloudflarePreview {
  preview_token: string;
  zone_name: string;
  total_selected: number;
  changed_count: number;
  unchanged_count: number;
  items: CloudflarePreviewItem[];
}

export interface CloudflareApplyResult {
  operation_id: number;
  status: string;
  message: string;
  applied_count: number;
  failed_count: number;
  items: Array<{ id: string; name: string; status: string; error: string | null }>;
}

export interface CloudflareOperation {
  id: number;
  action: string;
  status: string;
  zone_name: string;
  record_count: number;
  success_count: number;
  failed_count: number;
  details: Array<{
    id?: string | null;
    name?: string;
    status?: string;
    error?: string | null;
    before?: Partial<CloudflareRecord> | null;
    after?: Partial<CloudflareRecord> | null;
  }>;
  error: string | null;
  created_at: string;
}

export interface CloudflareRecordQuery {
  page: number;
  pageSize: number;
  name?: string;
  content?: string;
  proxied?: boolean;
}

export function getCloudflareConnection(): Promise<CloudflareConnection> {
  return apiGet<CloudflareConnection>("/cloudflare/connection");
}

export function saveCloudflareToken(
  apiToken: string,
  zoneName: string,
): Promise<CloudflareConnection> {
  return apiPut<CloudflareConnection>("/cloudflare/connection", {
    api_token: apiToken,
    zone_name: zoneName,
  });
}

export function verifyCloudflareConnection(): Promise<CloudflareVerifyResult> {
  return apiPost<CloudflareVerifyResult>("/cloudflare/connection/verify");
}

export function deleteCloudflareConnection(): Promise<{ deleted: boolean; message: string }> {
  return apiDelete("/cloudflare/connection");
}

export function listCloudflareRecords(query: CloudflareRecordQuery): Promise<Page<CloudflareRecord>> {
  const search = buildQuery({
    page: query.page,
    page_size: query.pageSize,
    name: query.name,
    content: query.content,
    proxied: query.proxied,
  });
  return apiGet<Page<CloudflareRecord>>(`/cloudflare/records${search}`);
}

export function createCloudflareRecord(
  payload: CloudflareRecordCreatePayload,
): Promise<CloudflareRecord> {
  return apiPost<CloudflareRecord>("/cloudflare/records", payload);
}

export function previewCloudflareDelete(recordId: string): Promise<CloudflareDeletePreview> {
  return apiPost<CloudflareDeletePreview>("/cloudflare/records/delete-preview", {
    record_id: recordId,
  });
}

export function deleteCloudflareRecord(
  recordId: string,
  previewToken: string,
): Promise<CloudflareDeleteResult> {
  return apiPost<CloudflareDeleteResult>("/cloudflare/records/delete", {
    record_id: recordId,
    preview_token: previewToken,
    confirm: true,
  });
}

export function previewCloudflareChanges(
  recordIds: string[],
  changes: CloudflareRecordChanges,
): Promise<CloudflarePreview> {
  return apiPost<CloudflarePreview>("/cloudflare/records/preview", {
    record_ids: recordIds,
    changes,
  });
}

export function applyCloudflareChanges(
  recordIds: string[],
  changes: CloudflareRecordChanges,
  previewToken: string,
): Promise<CloudflareApplyResult> {
  return apiPost<CloudflareApplyResult>("/cloudflare/records/apply", {
    record_ids: recordIds,
    changes,
    preview_token: previewToken,
    confirm: true,
  });
}

export function listCloudflareOperations(limit = 8): Promise<{ items: CloudflareOperation[] }> {
  return apiGet<{ items: CloudflareOperation[] }>(
    `/cloudflare/operations${buildQuery({ limit })}`,
  );
}

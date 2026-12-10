/** 机场订阅接口。 */

import { apiDelete, apiGet, apiPatch, apiPost, buildQuery, type Page, type QueryValue } from "@/api/client";

export type RefreshStatus = "never" | "success" | "partial" | "empty" | "failed";

export const REFRESH_STATUS_LABELS: Record<RefreshStatus, string> = {
  never: "尚未刷新",
  success: "刷新成功",
  partial: "部分成功",
  empty: "订阅有效但暂无节点",
  failed: "刷新失败",
};

export interface Subscription {
  id: number;
  name: string;
  url_masked: string;
  enabled: boolean;
  last_refresh_at: string | null;
  last_refresh_status: RefreshStatus;
  last_error: string | null;
  node_count: number;
  last_added: number;
  last_updated: number;
  last_removed: number;
  last_duplicate: number;
  last_failed: number;
  /** 是否启用自动刷新（由后端调度器按时触发） */
  auto_refresh_enabled: boolean;
  /** 自动刷新周期（分钟） */
  auto_refresh_interval_minutes: number | null;
  /** 下一次计划刷新时间 */
  next_refresh_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface SubscriptionPayload {
  name: string;
  url?: string;
  enabled?: boolean;
}

export interface SchedulePayload {
  auto_refresh_enabled: boolean;
  auto_refresh_interval_minutes?: number;
}

export interface RefreshResult {
  status: RefreshStatus;
  added: number;
  updated: number;
  removed: number;
  duplicate: number;
  failed: number;
  node_count: number;
  parsed_total: number;
  duration_ms: number;
  error: string | null;
  message: string;
}

export interface DeleteResult {
  removed_nodes: number;
  kept_nodes: number;
}

export function listSubscriptions(page = 1, pageSize = 20): Promise<Page<Subscription>> {
  const params: Record<string, QueryValue> = { page, page_size: pageSize };
  return apiGet<Page<Subscription>>(`/subscriptions${buildQuery(params)}`);
}

export function createSubscription(payload: SubscriptionPayload): Promise<Subscription> {
  return apiPost<Subscription>("/subscriptions", payload);
}

export function updateSubscription(subscriptionId: number, payload: SubscriptionPayload): Promise<Subscription> {
  return apiPatch<Subscription>(`/subscriptions/${subscriptionId}`, payload);
}

export function updateSubscriptionSchedule(
  subscriptionId: number,
  payload: SchedulePayload,
): Promise<Subscription> {
  return apiPatch<Subscription>(`/subscriptions/${subscriptionId}/schedule`, payload);
}

export function deleteSubscription(subscriptionId: number, deleteNodes = true): Promise<DeleteResult> {
  const query = buildQuery({ delete_nodes: deleteNodes });
  return apiDelete<DeleteResult>(`/subscriptions/${subscriptionId}${query}`);
}

export function refreshSubscription(subscriptionId: number): Promise<RefreshResult> {
  return apiPost<RefreshResult>(`/subscriptions/${subscriptionId}/refresh`);
}

export function revealSubscriptionUrl(subscriptionId: number): Promise<{ url: string }> {
  return apiGet<{ url: string }>(`/subscriptions/${subscriptionId}/url`);
}
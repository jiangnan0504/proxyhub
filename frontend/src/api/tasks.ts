/** 后台任务与任务日志接口。 */

import { apiGet, apiPost, buildQuery, type Page, type QueryValue } from "@/api/client";

export type TaskStatus = "running" | "success" | "partial" | "empty" | "skipped" | "failed";
export type TaskTrigger = "manual" | "scheduled";
export type TaskType = "subscription_refresh" | "ddns_sync";

export const TASK_STATUS_LABELS: Record<TaskStatus, string> = {
  running: "执行中",
  success: "成功",
  partial: "部分成功",
  empty: "订阅有效但暂无节点",
  skipped: "已跳过",
  failed: "失败",
};

export const TASK_TRIGGER_LABELS: Record<TaskTrigger, string> = {
  manual: "手动",
  scheduled: "自动",
};

export const TASK_TYPE_LABELS: Record<TaskType, string> = {
  subscription_refresh: "订阅刷新",
  ddns_sync: "DDNS 同步",
};

/** 一条任务执行记录（后端只返回脱敏后的摘要）。 */
export interface TaskRun {
  id: number;
  task_type: string;
  subscription_id: number | null;
  subscription_name: string | null;
  ddns_record_id: number | null;
  ddns_record_name: string | null;
  trigger: string;
  status: string;
  planned_at: string | null;
  started_at: string;
  finished_at: string | null;
  duration_ms: number | null;
  added: number;
  updated: number;
  removed: number;
  duplicate: number;
  failed: number;
  node_count: number;
  message: string | null;
  error: string | null;
}

export interface TaskSummary {
  total: number;
  running: number;
  by_status: Record<string, number>;
  last_run: TaskRun | null;
  failed_last_24h: number;
  retention_days: number;
  max_rows: number;
}

export interface SchedulerStatus {
  enabled: boolean;
  running: boolean;
  mode: string;
  poll_seconds: number;
  pid: number | null;
  started_at: string | null;
  last_tick_at: string | null;
  note: string;
}

export interface TaskCleanupResult {
  removed: number;
  retention_days: number;
  max_rows: number;
  keep: number;
}

export interface TaskQuery {
  page?: number;
  page_size?: number;
  status?: string;
  subscription_id?: number;
  task_type?: string;
}

export function listTasks(query: TaskQuery = {}): Promise<Page<TaskRun>> {
  const params: Record<string, QueryValue> = {
    page: query.page,
    page_size: query.page_size,
    status: query.status,
    subscription_id: query.subscription_id,
    task_type: query.task_type,
  };
  return apiGet<Page<TaskRun>>(`/tasks${buildQuery(params)}`);
}

export function getTask(taskId: number): Promise<TaskRun> {
  return apiGet<TaskRun>(`/tasks/${taskId}`);
}

export function getTaskSummary(): Promise<TaskSummary> {
  return apiGet<TaskSummary>("/tasks/summary");
}

export function getSchedulerStatus(): Promise<SchedulerStatus> {
  return apiGet<SchedulerStatus>("/tasks/scheduler");
}

export function cleanupTasks(): Promise<TaskCleanupResult> {
  return apiPost<TaskCleanupResult>("/tasks/cleanup");
}
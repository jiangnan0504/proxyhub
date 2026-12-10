/** 健康检查接口。 */

import { apiGet } from "@/api/client";

export type HealthStatus = "ok" | "degraded" | "error";

export interface DatabaseHealth {
  status: HealthStatus;
  driver: string;
  url: string;
  revision: string | null;
  detail: string | null;
}

export interface HealthResponse {
  status: HealthStatus;
  app: string;
  version: string;
  environment: string;
  uptime_seconds: number;
  database: DatabaseHealth;
}

export function fetchHealth(): Promise<HealthResponse> {
  return apiGet<HealthResponse>("/health");
}
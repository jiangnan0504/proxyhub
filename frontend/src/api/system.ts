/** 系统设置与诊断接口（均需管理员认证）。 */

import { apiDelete, apiGet, apiPost, apiPut } from "@/api/client";

export interface DnsResolverStatus {
  enabled: boolean;
  mode: "doh" | "system";
  url: string | null;
  fallback_system_dns: boolean;
  timeout: number;
  max_bytes: number;
  source: "runtime" | "environment";
  updated_at: string | null;
  note: string | null;
}

export interface DnsSettingsUpdate {
  enabled: boolean;
  url: string;
  fallback_system_dns: boolean;
}

export interface DnsLookupResult {
  host: string;
  mode: "doh" | "system";
  ips: string[];
  all_public: boolean;
  detail: string | null;
}

export interface DeepSeekSettings {
  api_key_configured: boolean;
  api_key_source: "runtime" | "environment" | "none";
  source: "runtime" | "environment";
  base_url: string;
  model: string;
  timeout: number;
  verified_at: string | null;
  last_error: string | null;
  updated_at: string | null;
  note: string | null;
}

export interface DeepSeekSettingsUpdate {
  api_key?: string | null;
  clear_api_key?: boolean;
  base_url: string;
  model: string;
  timeout: number;
}

export interface DeepSeekVerifyResult {
  settings: DeepSeekSettings;
  message: string;
}

export interface DeepSeekDeleteResult {
  deleted: boolean;
  message: string;
}

/** 当前订阅抓取使用的域名解析方式。 */
export function fetchDnsStatus(): Promise<DnsResolverStatus> {
  return apiGet<DnsResolverStatus>("/system/dns");
}

export function updateDnsSettings(payload: DnsSettingsUpdate): Promise<DnsResolverStatus> {
  return apiPut<DnsResolverStatus>("/system/dns", payload);
}

/** 用当前解析方式解析一个域名，用于确认 DNS 是否被 fake-IP 等机制污染。 */
export function lookupDns(host: string): Promise<DnsLookupResult> {
  return apiPost<DnsLookupResult>("/system/dns/lookup", { host });
}

export function fetchDeepSeekSettings(): Promise<DeepSeekSettings> {
  return apiGet<DeepSeekSettings>("/system/deepseek");
}

export function updateDeepSeekSettings(
  payload: DeepSeekSettingsUpdate,
): Promise<DeepSeekSettings> {
  return apiPut<DeepSeekSettings>("/system/deepseek", payload);
}

export function verifyDeepSeekSettings(): Promise<DeepSeekVerifyResult> {
  return apiPost<DeepSeekVerifyResult>("/system/deepseek/verify");
}

export function deleteDeepSeekSettings(): Promise<DeepSeekDeleteResult> {
  return apiDelete<DeepSeekDeleteResult>("/system/deepseek");
}

/** Mihomo 配置生成接口。 */

import { apiDownload, apiGet, apiPost, apiPut, describeError } from "@/api/client";

export type ConfigGroupType = "select" | "url-test" | "fallback";
export type ConfigCandidates = "all" | "filtered" | "none";
export type ConfigTunStack = "system" | "gvisor" | "mixed";

export interface NodeSelector {
  protocol: string | null;
  subscription: string | null;
  name_contains: string | null;
}

export interface ProxyGroupSettings {
  name: string;
  type: ConfigGroupType;
  candidates: ConfigCandidates;
  node_filter: NodeSelector;
  include_groups: string[];
  include_direct: boolean;
  url: string;
  interval: number;
  tolerance: number;
}

export type DirectRuleType =
  | "DOMAIN"
  | "DOMAIN-SUFFIX"
  | "DOMAIN-KEYWORD"
  | "IP-CIDR"
  | "IP-CIDR6"
  | "PROCESS-NAME"
  | "GEOIP";

export interface DirectRuleSettings {
  type: DirectRuleType;
  value: string;
  no_resolve: boolean;
}

export interface ConfigProfile {
  mixed_port: number;
  allow_lan: boolean;
  auto_regenerate_on_refresh: boolean;
  mode: "rule" | "global" | "direct";
  log_level: "silent" | "error" | "warning" | "info" | "debug";
  ipv6: boolean;
  dns_enable: boolean;
  enhanced_mode: "fake-ip" | "redir-host";
  dns_nameservers: string[];
  dns_fallback: string[];
  dns_split_enabled: boolean;
  dns_cn_nameservers: string[];
  dns_foreign_nameservers: string[];
  dns_foreign_proxy_group: string;
  dns_default_nameservers: string[];
  dns_proxy_server_nameservers: string[];
  tun_enabled: boolean;
  tun_stack: ConfigTunStack;
  groups: ProxyGroupSettings[];
  direct_rules: DirectRuleSettings[];
  rules: string[];
}

export interface ConfigProfilePreset {
  key: string;
  name: string;
  description: string;
  profile: ConfigProfile;
}

export interface ConfigProfileOptions {
  profile: ConfigProfile;
  defaults: ConfigProfile;
  presets: ConfigProfilePreset[];
  subscriptions: string[];
  protocols: string[];
  total_nodes: number;
  enabled_nodes: number;
}

export interface ConfigPreview {
  yaml_text: string;
  node_count: number;
  checksum: string;
  proxy_names: string[];
  warnings: string[];
}

export interface ConfigGenerated extends ConfigPreview {
  generated_at: string;
  size_bytes: number;
  subscription_path: string;
}

export interface ConfigCurrent {
  exists: boolean;
  generated_at: string | null;
  node_count: number;
  size_bytes: number;
  checksum: string | null;
  yaml_text: string | null;
  subscription_path: string;
}

export interface ConfigValidation {
  valid: boolean;
  errors: string[];
  node_count: number;
}

export type ConfigReviewStatus = "pass" | "warning" | "fail";

export interface ConfigReviewCheck {
  id: string;
  label: string;
  status: ConfigReviewStatus;
  detail: string;
}

export interface ConfigReviewCompatibility {
  openclash: ConfigReviewStatus;
  clash_verge: ConfigReviewStatus;
}

export interface ConfigReviewResult {
  passed: boolean;
  message: string;
  engine: string;
  compatibility: ConfigReviewCompatibility;
  checks: ConfigReviewCheck[];
  warnings: string[];
  reviewed_at: string;
  generated_at: string | null;
  node_count: number;
  checksum: string | null;
}

export interface ConfigOutputToken {
  token: string;
  subscription_path: string;
}

export function fetchConfigProfile(): Promise<ConfigProfileOptions> {
  return apiGet<ConfigProfileOptions>("/config/profile");
}

export function saveConfigProfile(profile: ConfigProfile): Promise<ConfigProfileOptions> {
  return apiPut<ConfigProfileOptions>("/config/profile", profile);
}

export function resetConfigProfile(): Promise<ConfigProfileOptions> {
  return apiPost<ConfigProfileOptions>("/config/profile/reset");
}

export function previewConfig(profile?: ConfigProfile): Promise<ConfigPreview> {
  return apiPost<ConfigPreview>("/config/preview", profile ? { profile } : undefined);
}

export function generateConfig(profile?: ConfigProfile): Promise<ConfigGenerated> {
  return apiPost<ConfigGenerated>("/config/generate", profile ? { profile } : undefined);
}

export function fetchCurrentConfig(): Promise<ConfigCurrent> {
  return apiGet<ConfigCurrent>("/config/current");
}

export function validateCurrentConfig(): Promise<ConfigValidation> {
  return apiPost<ConfigValidation>("/config/validate");
}

export function reviewCurrentConfig(): Promise<ConfigReviewResult> {
  return apiPost<ConfigReviewResult>("/config/review");
}

export function fetchOutputToken(): Promise<ConfigOutputToken> {
  return apiGet<ConfigOutputToken>("/config/output-token");
}

export function rotateOutputToken(): Promise<ConfigOutputToken> {
  return apiPost<ConfigOutputToken>("/config/output-token/rotate");
}

/** 下载当前配置；返回 Blob，由调用方触发浏览器下载。 */
export async function downloadConfigBlob(): Promise<Blob> {
  try {
    return await apiDownload("/config/download");
  } catch (error) {
    throw new Error(describeError(error));
  }
}

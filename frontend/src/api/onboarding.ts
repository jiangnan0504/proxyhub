/** 首次部署七步引导接口。 */

import { apiGet, apiPost } from "@/api/client";

export interface OnboardingBootstrap {
  registration_required: boolean;
  registration_requires_bootstrap_password: boolean;
  completed: boolean;
  https_enabled: boolean;
  https_url: string | null;
  access_url: string;
}

export interface OnboardingStep {
  id: number;
  key: string;
  title: string;
  description: string;
  state: "complete" | "current" | "pending" | "failed";
  detail: string | null;
}

export interface OnboardingStatus {
  completed: boolean;
  next_step: number;
  zone_name: string | null;
  hub_domain: string | null;
  public_ip: string | null;
  access_url: string;
  https_url: string | null;
  steps: OnboardingStep[];
  server_id: number | null;
  panel_id: number | null;
  certificate_id: number | null;
  node_id: number | null;
  install_operation_id: number | null;
  certificate_operation_id: number | null;
  subscription_url: string | null;
  clash_url: string | null;
}

export interface OnboardingDomainsResult {
  zone_name: string;
  hub_domain: string;
  status: OnboardingStatus;
}

export interface OnboardingCloudflareResult {
  zone_name: string;
  records: string[];
  status: OnboardingStatus;
}

export interface OnboardingServerResult {
  server_id: number;
  status: string;
  detail: string;
  onboarding: OnboardingStatus;
}

export interface OnboardingOperationResult {
  operation_id: number;
  action: string;
  status: string;
  error: string | null;
  result: Record<string, unknown>;
  steps: Array<{ label?: string; status?: string; detail?: string | null }>;
  onboarding: OnboardingStatus;
}

export interface OnboardingNodeResult {
  inbound_id: number;
  protocol: string;
  port: number;
  share_links: string[];
  notes: string[];
  onboarding: OnboardingStatus;
}

export interface OnboardingFinishResult {
  node_count: number;
  https_url: string;
  subscription_url: string;
  clash_url: string;
  onboarding: OnboardingStatus;
}

export function fetchOnboardingBootstrap(): Promise<OnboardingBootstrap> {
  return apiGet<OnboardingBootstrap>("/onboarding/bootstrap");
}

export function fetchOnboardingStatus(): Promise<OnboardingStatus> {
  return apiGet<OnboardingStatus>("/onboarding/status");
}

export function saveOnboardingDomains(
  zoneName: string,
  hubPrefix: string,
): Promise<OnboardingDomainsResult> {
  return apiPost<OnboardingDomainsResult>("/onboarding/domains", {
    zone_name: zoneName,
    hub_prefix: hubPrefix,
  });
}

export function connectOnboardingCloudflare(
  apiToken: string,
): Promise<OnboardingCloudflareResult> {
  return apiPost<OnboardingCloudflareResult>("/onboarding/cloudflare", {
    api_token: apiToken,
  });
}

export function registerOnboardingServer(payload: {
  username: string;
  password: string;
  port: number;
  host?: string;
}): Promise<OnboardingServerResult> {
  return apiPost<OnboardingServerResult>("/onboarding/server/local", payload);
}

export function installOnboardingPanel(): Promise<OnboardingOperationResult> {
  return apiPost<OnboardingOperationResult>("/onboarding/panel/install");
}

export function issueOnboardingCertificate(): Promise<OnboardingOperationResult> {
  return apiPost<OnboardingOperationResult>("/onboarding/certificate/issue");
}

export function generateOnboardingNode(): Promise<OnboardingNodeResult> {
  return apiPost<OnboardingNodeResult>("/onboarding/node/generate");
}

export function finishOnboarding(): Promise<OnboardingFinishResult> {
  return apiPost<OnboardingFinishResult>("/onboarding/finish");
}

export function fetchOnboardingOperation(
  operationId: number,
): Promise<OnboardingOperationResult> {
  return apiGet<OnboardingOperationResult>(`/onboarding/operations/${operationId}`);
}

/** 证书管理接口客户端。 */

import { apiGet, apiPatch, apiPost } from "@/api/client";

export interface OperationAccepted {
  operation_id: number;
  status: string;
}

export type CertificateStatus = "pending" | "active" | "expiring" | "expired" | "failed";

export interface Certificate {
  id: number;
  server_id: number;
  server_name: string | null;
  server_host: string | null;
  panel_id: number | null;
  panel_domain: string | null;
  panel_port: number | null;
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
  status: CertificateStatus;
  auto_renew: boolean;
  last_renewed_at: string | null;
  last_checked_at: string | null;
  last_error: string | null;
  days_remaining: number | null;
}

export interface CertificateSummary {
  total: number;
  active: number;
  expiring: number;
  expired: number;
  failed: number;
  managed: number;
  external: number;
}

export interface PanelBinding {
  exists: boolean;
  bound: boolean;
  domain?: string | null;
  scheme?: string;
  port?: number;
  access_mode?: string;
  detail?: string | null;
  reason?: string;
}

export interface InboundBinding {
  inbound_id: number;
  remark: string;
  protocol: string;
  port: number;
  listen: string;
  cert_path?: string | null;
  synced: boolean;
}

export interface NodeBinding {
  node_id: number;
  name: string;
  port: number;
  synced: boolean;
}

export interface CamouflageBinding {
  id: number;
  domain: string;
  status: string;
  local_port: number;
  reality_bound: boolean;
  last_verified_at: string | null;
  last_error: string | null;
}

export interface CertificateBinding {
  panel: PanelBinding;
  inbounds: InboundBinding[];
  nodes: NodeBinding[];
  camouflage_sites: CamouflageBinding[];
  warnings: string[];
}

export interface CertificateDetail {
  certificate: Certificate;
  bindings: CertificateBinding | null;
}

export interface CertificateCheck {
  certificate_id: number;
  changed: boolean;
  needs_renewal: boolean;
  days_remaining: number | null;
  not_after: string | null;
  error: string | null;
}

export interface IssueCertificatePayload {
  server_id: number;
  domain: string;
  email?: string | null;
  staging: boolean;
  bind: boolean;
}

export function listCertificates(): Promise<Certificate[]> {
  return apiGet<Certificate[]>("/certificates");
}

export function fetchCertificateSummary(): Promise<CertificateSummary> {
  return apiGet<CertificateSummary>("/certificates/summary");
}

export function getCertificate(id: number): Promise<CertificateDetail> {
  return apiGet<CertificateDetail>(`/certificates/${id}`);
}

export function issueCertificate(payload: IssueCertificatePayload): Promise<OperationAccepted> {
  return apiPost<OperationAccepted>("/certificates/issue", payload);
}

export function checkCertificate(id: number): Promise<CertificateCheck> {
  return apiPost<CertificateCheck>(`/certificates/${id}/check`);
}

export function renewCertificate(id: number): Promise<OperationAccepted> {
  return apiPost<OperationAccepted>(`/certificates/${id}/renew`);
}

export function syncCertificate(id: number): Promise<OperationAccepted> {
  return apiPost<OperationAccepted>(`/certificates/${id}/sync`);
}

export function updateCertificate(id: number, autoRenew: boolean): Promise<Certificate> {
  return apiPatch<Certificate>(`/certificates/${id}`, { auto_renew: autoRenew });
}

export function getCertificateBindings(id: number): Promise<CertificateBinding> {
  return apiGet<CertificateBinding>(`/certificates/${id}/bindings`);
}



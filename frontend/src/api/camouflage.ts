/** Reality 混淆网页接口客户端。 */

import { apiDelete, apiGet, apiPost } from "@/api/client";

export type CamouflageSiteStatus = "pending" | "active" | "failed";

export interface CamouflageSite {
  id: number;
  server_id: number;
  server_name: string;
  server_host: string;
  certificate_id: number;
  domain: string;
  panel_id: number | null;
  reality_inbound_id: number | null;
  local_port: number;
  root_dir: string;
  config_path: string;
  site_title: string;
  site_description: string;
  status: CamouflageSiteStatus;
  reality_bound: boolean;
  certificate_status: string;
  certificate_not_after: string | null;
  certificate_auto_renew: boolean;
  certificate_fingerprint: string | null;
  response_status: number | null;
  response_sha256: string | null;
  public_ip: string | null;
  resolved_ips: string[];
  verification: CamouflageVerification | Record<string, never>;
  last_verified_at: string | null;
  last_error: string | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface CamouflageSiteLaunch {
  server_id: number;
  certificate_id: number;
  panel_id?: number | null;
  reality_inbound_id?: number | null;
  local_port: number;
  site_title: string;
  site_description: string;
  bind_reality: boolean;
}

export interface CamouflageSiteUpdate {
  local_port?: number;
  site_title?: string;
  site_description?: string;
  panel_id?: number | null;
  reality_inbound_id?: number | null;
  bind_reality?: boolean;
}

export interface CamouflageCheck {
  key: string;
  label: string;
  ok: boolean;
  detail: string | null;
  fatal: boolean;
}

export interface CamouflageVerification {
  site_id: number;
  domain: string;
  checked_at: string;
  ok: boolean;
  checks: CamouflageCheck[];
  local_https_status: number | null;
  public_https_status: number | null;
  public_ip: string | null;
  resolved_ips: string[];
  certificate_fingerprint: string | null;
  served_fingerprint: string | null;
  reality: Record<string, unknown>;
}

export interface CamouflageOperation {
  operation_id: number;
  status: string;
}

export function listCamouflageSites(serverId?: number): Promise<CamouflageSite[]> {
  const query = serverId ? `?server_id=${encodeURIComponent(String(serverId))}` : "";
  return apiGet<CamouflageSite[]>(`/camouflage/sites${query}`);
}

export function getCamouflageSite(siteId: number): Promise<CamouflageSite> {
  return apiGet<CamouflageSite>(`/camouflage/sites/${siteId}`);
}

export function deployCamouflageSite(
  payload: CamouflageSiteLaunch,
): Promise<CamouflageOperation> {
  return apiPost<CamouflageOperation>("/camouflage/sites", payload);
}

export function redeployCamouflageSite(
  siteId: number,
  payload?: CamouflageSiteUpdate,
): Promise<CamouflageOperation> {
  return apiPost<CamouflageOperation>(
    `/camouflage/sites/${siteId}/redeploy`,
    payload ?? {},
  );
}

export function verifyCamouflageSite(siteId: number): Promise<CamouflageVerification> {
  return apiPost<CamouflageVerification>(`/camouflage/sites/${siteId}/verify`);
}

export function removeCamouflageSite(siteId: number): Promise<CamouflageOperation> {
  return apiDelete<CamouflageOperation>(`/camouflage/sites/${siteId}`);
}

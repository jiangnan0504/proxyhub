/** 节点管理接口。 */

import { apiDelete, apiGet, apiPatch, apiPost, buildQuery, type Page, type QueryValue } from "@/api/client";

export type NodeProtocol = "vless" | "vmess" | "trojan" | "shadowsocks" | "anytls" | "hysteria2" | "tuic";
export type NodeOrigin = "manual" | "subscription" | "panel";

export const PROTOCOL_LABELS: Record<NodeProtocol, string> = {
  vless: "VLESS",
  vmess: "VMess",
  trojan: "Trojan",
  shadowsocks: "Shadowsocks",
  anytls: "AnyTLS",
  hysteria2: "Hysteria2",
  tuic: "TUIC",
};

export interface ProxyNode {
  id: number;
  name: string;
  protocol: NodeProtocol;
  server: string;
  port: number;
  params: Record<string, unknown>;
  remark: string | null;
  enabled: boolean;
  origin: NodeOrigin;
  manual_override: boolean;
  panel_id: number | null;
  inbound_id: number | null;
  client_email: string | null;
  sync_state: "manual" | "linked" | "missing" | "orphaned";
  last_synced_at: string | null;
  subscription_names: string[];
  created_at: string;
  updated_at: string;
}

export interface NodeListFilter {
  page?: number;
  page_size?: number;
  q?: string;
  protocol?: NodeProtocol | "";
  enabled?: boolean | "";
  origin?: NodeOrigin | "";
  subscription_id?: number;
}

export interface NodePayload {
  name: string;
  protocol: NodeProtocol;
  server: string;
  port: number;
  params: Record<string, unknown>;
  remark?: string | null;
  enabled?: boolean;
}

export interface NodeImportResult {
  total: number;
  added: number;
  duplicate: number;
  failed: number;
  errors: string[];
}

export interface NodeShareLink {
  node_id: number;
  name: string;
  protocol: NodeProtocol;
  link: string;
}

export type NodeConnectivityStatus =
  | "available"
  | "timeout"
  | "refused"
  | "unreachable"
  | "dns_error"
  | "unknown"
  | "error";

export interface NodeConnectivityResult {
  node_id: number;
  available: boolean | null;
  status: NodeConnectivityStatus;
  latency_ms: number | null;
  method: "tcp" | "udp_quic" | "clash";
  source: "server" | "clash";
  detail: string | null;
  checked_at: string;
}

export interface NodeConnectivityReport {
  results: NodeConnectivityResult[];
  checked_at: string;
  note: string;
}

export function listNodes(filter: NodeListFilter = {}): Promise<Page<ProxyNode>> {
  const query = buildQuery(filter as Record<string, QueryValue>);
  return apiGet<Page<ProxyNode>>(`/nodes${query}`);
}

export function createNode(payload: NodePayload): Promise<ProxyNode> {
  return apiPost<ProxyNode>("/nodes", payload);
}

export function updateNode(nodeId: number, payload: Partial<NodePayload>): Promise<ProxyNode> {
  return apiPatch<ProxyNode>(`/nodes/${nodeId}`, payload);
}

export function setNodeEnabled(nodeId: number, enabled: boolean): Promise<ProxyNode> {
  return apiPatch<ProxyNode>(`/nodes/${nodeId}/enabled`, { enabled });
}

export function deleteNode(nodeId: number): Promise<void> {
  return apiDelete<void>(`/nodes/${nodeId}`);
}

export function importNodes(content: string): Promise<NodeImportResult> {
  return apiPost<NodeImportResult>("/nodes/import", { content });
}

export function testNodeConnectivity(nodeIds: number[]): Promise<NodeConnectivityReport> {
  return apiPost<NodeConnectivityReport>("/nodes/connectivity", { node_ids: nodeIds });
}

export function getLatestNodeConnectivity(): Promise<NodeConnectivityReport> {
  return apiGet<NodeConnectivityReport>("/nodes/connectivity/latest");
}

export function getNodeShareLink(nodeId: number): Promise<NodeShareLink> {
  return apiGet<NodeShareLink>(`/nodes/${nodeId}/share-link`);
}

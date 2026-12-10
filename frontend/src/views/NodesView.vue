<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from "vue";

import { describeError } from "@/api/client";
import {
  PROTOCOL_LABELS,
  createNode,
  deleteNode,
  getLatestNodeConnectivity,
  getNodeShareLink,
  importNodes,
  listNodes,
  setNodeEnabled,
  testNodeConnectivity,
  updateNode,
  type NodeConnectivityResult,
  type NodeImportResult,
  type NodePayload,
  type NodeProtocol,
  type NodeOrigin,
  type ProxyNode,
} from "@/api/nodes";
import AppModal from "@/components/AppModal.vue";
import PaginationBar from "@/components/PaginationBar.vue";
import { copyText, describeCopyError } from "@/utils/clipboard";

interface FieldSpec {
  key: string;
  label: string;
  type: "text" | "password" | "number" | "select" | "checkbox";
  options?: string[];
  placeholder?: string;
}

const PROTOCOLS: NodeProtocol[] = ["vless", "vmess", "trojan", "shadowsocks", "anytls", "hysteria2", "tuic"];
// 原始 V2Ray / Xray 内核直接支持的协议；其余协议需要 sing-box / Mihomo 等内核。
const V2RAY_PROTOCOLS = new Set<NodeProtocol>(["vless", "vmess", "trojan", "shadowsocks"]);
// 列表里默认以掩码显示的字段：凭据以及可能内嵌令牌的传输参数
const SECRET_KEYS = new Set(["uuid", "password", "plugin_opts", "ws_path", "obfs_password", "token"]);

const PROTOCOL_FIELDS: Record<NodeProtocol, FieldSpec[]> = {
  vless: [
    { key: "uuid", label: "UUID", type: "password", placeholder: "必填" },
    { key: "encryption", label: "加密方式", type: "text", placeholder: "none" },
    { key: "security", label: "安全类型", type: "select", options: ["", "none", "tls", "reality", "xtls"] },
    { key: "network", label: "传输方式", type: "select", options: ["", "tcp", "ws", "grpc", "httpupgrade", "xhttp", "kcp"] },
    { key: "ws_host", label: "WS Host", type: "text" },
    { key: "ws_path", label: "WS Path", type: "text" },
    { key: "grpc_service", label: "gRPC ServiceName", type: "text" },
    { key: "sni", label: "SNI", type: "text" },
    { key: "flow", label: "Flow", type: "text" },
    { key: "fingerprint", label: "指纹 (fp)", type: "text" },
    { key: "alpn", label: "ALPN", type: "text" },
    { key: "reality_public_key", label: "Reality PublicKey", type: "text" },
    { key: "reality_short_id", label: "Reality ShortId", type: "text" },
    { key: "support_x25519_mlkem768", label: "Reality X25519MLKEM768（新版 3x-ui 必开）", type: "checkbox" },
    { key: "allow_insecure", label: "跳过证书校验", type: "checkbox" },
  ],
  vmess: [
    { key: "uuid", label: "UUID", type: "password", placeholder: "必填" },
    { key: "alter_id", label: "AlterId", type: "number" },
    { key: "cipher", label: "加密方式", type: "text", placeholder: "auto" },
    { key: "network", label: "传输方式", type: "select", options: ["", "tcp", "ws", "grpc", "httpupgrade", "kcp"] },
    { key: "tls", label: "TLS", type: "select", options: ["", "tls", "xtls", "reality"] },
    { key: "ws_host", label: "WS Host", type: "text" },
    { key: "ws_path", label: "WS Path", type: "text" },
    { key: "grpc_service", label: "gRPC ServiceName", type: "text" },
    { key: "sni", label: "SNI", type: "text" },
    { key: "alpn", label: "ALPN", type: "text" },
    { key: "fingerprint", label: "指纹 (fp)", type: "text" },
    { key: "allow_insecure", label: "跳过证书校验", type: "checkbox" },
  ],
  trojan: [
    { key: "password", label: "密码", type: "password", placeholder: "必填" },
    { key: "security", label: "安全类型", type: "select", options: ["", "tls", "none", "xtls"] },
    { key: "network", label: "传输方式", type: "select", options: ["", "tcp", "ws", "grpc"] },
    { key: "ws_host", label: "WS Host", type: "text" },
    { key: "ws_path", label: "WS Path", type: "text" },
    { key: "grpc_service", label: "gRPC ServiceName", type: "text" },
    { key: "sni", label: "SNI", type: "text" },
    { key: "alpn", label: "ALPN", type: "text" },
    { key: "fingerprint", label: "指纹 (fp)", type: "text" },
    { key: "allow_insecure", label: "跳过证书校验", type: "checkbox" },
  ],
  shadowsocks: [
    { key: "cipher", label: "加密方式", type: "text", placeholder: "例如 aes-256-gcm" },
    { key: "password", label: "密码", type: "password", placeholder: "必填" },
    { key: "plugin", label: "插件", type: "text", placeholder: "obfs-local / v2ray-plugin" },
    { key: "plugin_opts", label: "插件参数", type: "text" },
  ],
  anytls: [
    { key: "password", label: "密码", type: "password", placeholder: "必填" },
    { key: "sni", label: "SNI", type: "text" },
    { key: "alpn", label: "ALPN", type: "text" },
    { key: "fingerprint", label: "指纹 (fp)", type: "text" },
    { key: "allow_insecure", label: "跳过证书校验", type: "checkbox" },
  ],
  tuic: [
    { key: "uuid", label: "UUID", type: "password", placeholder: "必填" },
    { key: "password", label: "密码", type: "password", placeholder: "必填" },
    { key: "token", label: "Token", type: "password" },
    { key: "sni", label: "SNI", type: "text" },
    { key: "alpn", label: "ALPN", type: "text", placeholder: "h3" },
    { key: "congestion_control", label: "拥塞控制", type: "select", options: ["", "bbr", "cubic", "new_reno"] },
    { key: "udp_relay_mode", label: "UDP 中继模式", type: "select", options: ["", "native", "quic"] },
    { key: "disable_sni", label: "禁用 SNI", type: "checkbox" },
    { key: "reduce_rtt", label: "减少 RTT", type: "checkbox" },
    { key: "heartbeat_interval", label: "心跳间隔 (ms)", type: "number" },
    { key: "request_timeout", label: "请求超时 (ms)", type: "number" },
    { key: "allow_insecure", label: "跳过证书校验", type: "checkbox" },
  ],
  hysteria2: [
    { key: "password", label: "密码", type: "password", placeholder: "必填" },
    { key: "sni", label: "SNI", type: "text" },
    { key: "alpn", label: "ALPN", type: "text" },
    { key: "obfs", label: "混淆方式", type: "select", options: ["", "salamander"] },
    { key: "obfs_password", label: "混淆密码", type: "password" },
    { key: "pin_sha256", label: "证书 SHA256 指纹", type: "text" },
    { key: "ports", label: "端口跳跃范围", type: "text", placeholder: "例如 20000-30000" },
    { key: "up", label: "上行带宽", type: "text", placeholder: "例如 50" },
    { key: "down", label: "下行带宽", type: "text", placeholder: "例如 100" },
    { key: "allow_insecure", label: "跳过证书校验", type: "checkbox" },
  ],
};

const nodes = ref<ProxyNode[]>([]);
const loading = ref(false);
const listError = ref("");
const meta = reactive({ page: 1, page_size: 20, total: 0, total_pages: 1 });
const filters = reactive({
  q: "",
  protocol: "" as NodeProtocol | "",
  enabled: "" as "" | "true" | "false",
  origin: "" as "" | NodeOrigin,
});

const formOpen = ref(false);
const formMode = ref<"create" | "edit">("create");
const formError = ref("");
const saving = ref(false);
const editingId = ref<number | null>(null);
const form = reactive({
  name: "",
  protocol: "vless" as NodeProtocol,
  server: "",
  port: 443,
  remark: "",
  enabled: true,
  params: {} as Record<string, unknown>,
});

const importOpen = ref(false);
const importText = ref("");
const importError = ref("");
const importing = ref(false);
const importResult = ref<NodeImportResult | null>(null);

const pendingDelete = ref<ProxyNode | null>(null);
const deleteError = ref("");
const deleting = ref(false);

const togglingId = ref<number | null>(null);

const connectivityResults = reactive<Record<number, NodeConnectivityResult>>({});
const connectivityErrors = reactive<Record<number, string>>({});
const connectivityTesting = reactive(new Set<number>());
const connectivityNote = ref("");
const connectivityError = ref("");
const testingAll = ref(false);
const copyingLink = ref(false);
const copyNote = ref("");
const copyError = ref("");
const shareLinkCache = reactive<Record<number, string>>({});

const activeFields = computed(() => PROTOCOL_FIELDS[form.protocol]);

function protocolLabel(protocol: NodeProtocol): string {
  return PROTOCOL_LABELS[protocol] ?? protocol;
}

function summarize(node: ProxyNode): string {
  const parts = Object.entries(node.params ?? {}).map(([key, value]) => {
    if (SECRET_KEYS.has(key)) {
      return `${key}：••••••`;
    }
    if (value === true) {
      return key;
    }
    if (value === false) {
      return "";
    }
    return `${key}=${String(value)}`;
  });
  const visible = parts.filter((part) => part !== "");
  return visible.length ? visible.join(" · ") : "—";
}

function originLabel(node: ProxyNode): string {
  if (node.origin === "manual") {
    return "手动添加";
  }
  if (node.origin === "panel") {
    if (node.sync_state === "missing") return "VPS 面板（节点已失联）";
    if (node.sync_state === "orphaned") return "VPS 面板（面板已移除）";
    return node.client_email ? `VPS 面板 · ${node.client_email}` : "VPS 面板";
  }
  return node.subscription_names.length ? `订阅：${node.subscription_names.join("、")}` : "订阅（来源已移除）";
}

function formatTime(value: string | null): string {
  if (!value) {
    return "—";
  }
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString("zh-CN");
}

function connectivityLabel(result: NodeConnectivityResult): string {
  if (result.available === true) {
    return "可用";
  }
  if (result.available === null) {
    return "无法确认";
  }
  switch (result.status) {
    case "timeout":
      return "超时";
    case "refused":
      return "拒绝连接";
    case "unreachable":
      return "网络不可达";
    case "dns_error":
      return "解析失败";
    default:
      return "不可用";
  }
}

function connectivityBadge(result: NodeConnectivityResult): string {
  if (result.available === true) {
    return "badge--ok";
  }
  return result.available === null ? "badge--muted" : "badge--error";
}

function connectivityTitle(result: NodeConnectivityResult): string {
  const method = result.source === "clash" ? "本机 Clash 实测" : result.method === "udp_quic" ? "VPS QUIC UDP 探测" : "VPS TCP 探测";
  return [result.detail, `测试路径：${method}`, `检测时间：${formatTime(result.checked_at)}`]
    .filter(Boolean)
    .join("\n");
}

async function runConnectivity(nodeIds: number[]): Promise<void> {
  const ids = [...new Set(nodeIds)];
  if (!ids.length) {
    return;
  }
  connectivityError.value = "";
  for (const id of ids) {
    connectivityTesting.add(id);
    delete connectivityErrors[id];
  }
  try {
    const report = await testNodeConnectivity(ids);
    connectivityNote.value = report.note;
    for (const result of report.results) {
      connectivityResults[result.node_id] = result;
      if (result.latency_ms !== null) {
        latencyHistory[result.node_id] = [
          ...(latencyHistory[result.node_id] ?? []),
          result.latency_ms,
        ].slice(-6);
      }
    }
  } catch (error) {
    const message = describeError(error);
    connectivityError.value = message;
    for (const id of ids) {
      connectivityErrors[id] = "请求失败";
    }
  } finally {
    for (const id of ids) {
      connectivityTesting.delete(id);
    }
    testingAll.value = false;
  }
}

async function loadLatestConnectivity(): Promise<void> {
  try {
    const report = await getLatestNodeConnectivity();
    connectivityNote.value = report.note;
    for (const result of report.results) {
      connectivityResults[result.node_id] = result;
      if (result.latency_ms !== null) {
        latencyHistory[result.node_id] = [result.latency_ms];
      }
    }
  } catch {
    // 上报结果只是增强信息；读取失败时保留端口探测的原有行为。
  }
}

function testOne(node: ProxyNode): void {
  if (testingAll.value || connectivityTesting.has(node.id)) {
    return;
  }
  void runConnectivity([node.id]);
}

function testPage(): void {
  if (!nodes.value.length || testingAll.value || connectivityTesting.size > 0 || loading.value) {
    return;
  }
  testingAll.value = true;
  void runConnectivity(nodes.value.map((node) => node.id));
}

async function loadNodes(): Promise<void> {
  loading.value = true;
  listError.value = "";
  try {
    const page = await listNodes({
      page: meta.page,
      page_size: meta.page_size,
      q: filters.q.trim() || undefined,
      protocol: filters.protocol || undefined,
      enabled: filters.enabled === "" ? undefined : filters.enabled === "true",
      origin: filters.origin || undefined,
    });
    for (const key of Object.keys(shareLinkCache)) {
      delete shareLinkCache[Number(key)];
    }
    nodes.value = page.items;
    meta.total = page.meta.total;
    meta.total_pages = page.meta.total_pages;
    if (!nodes.value.some((node) => node.id === selectedNodeId.value)) {
      selectedNodeId.value = nodes.value[0]?.id ?? null;
    }
  } catch (error) {
    listError.value = describeError(error);
    nodes.value = [];
  } finally {
    loading.value = false;
  }
}

function applyFilters(): void {
  meta.page = 1;
  void loadNodes();
}

function resetFilters(): void {
  filters.q = "";
  filters.protocol = "";
  filters.enabled = "";
  filters.origin = "";
  applyFilters();
}

function changePage(page: number): void {
  meta.page = page;
  void loadNodes();
}

function resetForm(): void {
  form.name = "";
  form.protocol = "vless";
  form.server = "";
  form.port = 443;
  form.remark = "";
  form.enabled = true;
  form.params = {};
}

function openCreate(): void {
  resetForm();
  formMode.value = "create";
  editingId.value = null;
  formError.value = "";
  formOpen.value = true;
}

function openEdit(node: ProxyNode): void {
  resetForm();
  formMode.value = "edit";
  editingId.value = node.id;
  formError.value = "";
  form.name = node.name;
  form.protocol = node.protocol;
  form.server = node.server;
  form.port = node.port;
  form.remark = node.remark ?? "";
  form.enabled = node.enabled;

  const params: Record<string, unknown> = {};
  for (const field of PROTOCOL_FIELDS[node.protocol]) {
    const value = node.params?.[field.key];
    if (value !== undefined && value !== null) {
      params[field.key] = value;
    }
  }
  form.params = params;
  formOpen.value = true;
}

function onProtocolChange(): void {
  form.params = {};
}

function buildPayload(): NodePayload {
  const params: Record<string, unknown> = {};
  for (const field of activeFields.value) {
    const raw = form.params[field.key];
    if (field.type === "checkbox") {
      if (raw === true) {
        params[field.key] = true;
      }
      continue;
    }
    if (raw === undefined || raw === null || String(raw).trim() === "") {
      continue;
    }
    params[field.key] = field.type === "number" ? Number(raw) : String(raw).trim();
  }

  return {
    name: form.name.trim(),
    protocol: form.protocol,
    server: form.server.trim(),
    port: Number(form.port),
    params,
    remark: form.remark.trim() ? form.remark.trim() : null,
    enabled: form.enabled,
  };
}

async function submitForm(): Promise<void> {
  formError.value = "";
  saving.value = true;
  try {
    const payload = buildPayload();
    if (!payload.name || !payload.server) {
      formError.value = "请填写节点名称与服务器地址";
      return;
    }
    if (formMode.value === "create") {
      await createNode(payload);
    } else if (editingId.value !== null) {
      const nodeId = editingId.value;
      await updateNode(nodeId, payload);
      delete connectivityResults[nodeId];
      delete connectivityErrors[nodeId];
    }
    formOpen.value = false;
    await loadNodes();
  } catch (error) {
    formError.value = describeError(error);
  } finally {
    saving.value = false;
  }
}

async function toggleEnabled(node: ProxyNode): Promise<void> {
  togglingId.value = node.id;
  listError.value = "";
  try {
    await setNodeEnabled(node.id, !node.enabled);
    await loadNodes();
  } catch (error) {
    listError.value = describeError(error);
  } finally {
    togglingId.value = null;
  }
}

async function confirmDelete(): Promise<void> {
  if (!pendingDelete.value) {
    return;
  }
  const nodeId = pendingDelete.value.id;
  deleting.value = true;
  deleteError.value = "";
  try {
    await deleteNode(nodeId);
    delete connectivityResults[nodeId];
    delete connectivityErrors[nodeId];
    connectivityTesting.delete(nodeId);
    pendingDelete.value = null;
    await loadNodes();
  } catch (error) {
    deleteError.value = describeError(error);
  } finally {
    deleting.value = false;
  }
}

function openImport(): void {
  importText.value = "";
  importResult.value = null;
  importError.value = "";
  importOpen.value = true;
}

async function runImport(): Promise<void> {
  importError.value = "";
  importResult.value = null;
  if (!importText.value.trim()) {
    importError.value = "请粘贴分享链接";
    return;
  }
  importing.value = true;
  try {
    importResult.value = await importNodes(importText.value);
    await loadNodes();
  } catch (error) {
    importError.value = describeError(error);
  } finally {
    importing.value = false;
  }
}

const STATUS_TABS = [
  { value: "", label: "全部" },
  { value: "true", label: "启用" },
  { value: "false", label: "停用" },
] as const;

const TRANSPORT_KEYS = new Set([
  "network",
  "ws_host",
  "ws_path",
  "grpc_service",
  "flow",
  "ports",
  "plugin",
  "plugin_opts",
  "congestion_control",
  "udp_relay_mode",
  "up",
  "down",
  "heartbeat_interval",
  "alter_id",
]);

const selectedNodeId = ref<number | null>(null);
const revealedNodeId = ref<number | null>(null);
const latencyHistory = reactive<Record<number, number[]>>({});

interface ParamItem {
  key: string;
  label: string;
  value: string;
  secret: boolean;
}

interface Sparkline {
  points: string;
  area: string;
  min: number;
  max: number;
  avg: number;
}

const selectedNode = computed<ProxyNode | null>(() => {
  if (!nodes.value.length) {
    return null;
  }
  return nodes.value.find((node) => node.id === selectedNodeId.value) ?? nodes.value[0];
});

const hasFilters = computed(
  () => Boolean(filters.q.trim() || filters.protocol || filters.enabled || filters.origin),
);

function paramLabel(protocol: NodeProtocol, key: string): string {
  return PROTOCOL_FIELDS[protocol].find((field) => field.key === key)?.label ?? key;
}

function paramsFor(node: ProxyNode, group: "transport" | "security" | "credential"): ParamItem[] {
  return Object.entries(node.params ?? {})
    .filter(([key, value]) => {
      if (value === undefined || value === null || value === "" || value === false) {
        return false;
      }
      const secret = SECRET_KEYS.has(key);
      if (group === "credential") {
        return secret;
      }
      if (secret) {
        return false;
      }
      return group === "transport" ? TRANSPORT_KEYS.has(key) : !TRANSPORT_KEYS.has(key);
    })
    .map(([key, value]) => ({
      key,
      label: paramLabel(node.protocol, key),
      value: value === true ? "是" : String(value),
      secret: SECRET_KEYS.has(key),
    }));
}

const selectedParams = computed(() => {
  const node = selectedNode.value;
  if (!node) {
    return { transport: [] as ParamItem[], security: [] as ParamItem[], credentials: [] as ParamItem[] };
  }
  return {
    transport: paramsFor(node, "transport"),
    security: paramsFor(node, "security"),
    credentials: paramsFor(node, "credential"),
  };
});

const sparkline = computed<Sparkline | null>(() => {
  const node = selectedNode.value;
  if (!node) {
    return null;
  }
  const positive = (latencyHistory[node.id] ?? []).filter((value) => value > 0);
  if (positive.length < 2) {
    return null;
  }
  const min = Math.min(...positive);
  const max = Math.max(...positive);
  const span = Math.max(1, max - min);
  const points = positive
    .map((value, index) => {
      const x = 8 + index * (284 / (positive.length - 1));
      const y = 48 - ((value - min) / span) * 34;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  return {
    points,
    area: `8,52 ${points} 292,52`,
    min,
    max,
    avg: Math.round(positive.reduce((sum, value) => sum + value, 0) / positive.length),
  };
});

function selectNode(node: ProxyNode): void {
  selectedNodeId.value = node.id;
  revealedNodeId.value = null;
  copyNote.value = "";
  copyError.value = "";
}

function toggleReveal(node: ProxyNode): void {
  revealedNodeId.value = revealedNodeId.value === node.id ? null : node.id;
}

function setEnabledFilter(value: "" | "true" | "false"): void {
  filters.enabled = value;
  applyFilters();
}

function connectivityOf(node: ProxyNode): NodeConnectivityResult | null {
  return connectivityResults[node.id] ?? null;
}

function latencyTone(node: ProxyNode): "ok" | "warn" | "bad" | "muted" {
  const result = connectivityOf(node);
  if (!result || result.latency_ms === null) {
    return "muted";
  }
  if (result.available === false) {
    return "bad";
  }
  return result.latency_ms <= 100 ? "ok" : result.latency_ms <= 180 ? "warn" : "bad";
}

function latencyText(node: ProxyNode): string {
  if (connectivityTesting.has(node.id)) {
    return "测试中…";
  }
  const result = connectivityOf(node);
  if (!result) {
    return "未测试";
  }
  if (result.latency_ms === null) {
    return connectivityLabel(result);
  }
  return `${result.latency_ms} ms`;
}

function availabilityTone(node: ProxyNode): "ok" | "bad" | "muted" {
  const result = connectivityOf(node);
  if (!result) {
    return "muted";
  }
  return result.available === true ? "ok" : result.available === null ? "muted" : "bad";
}

function availabilityText(node: ProxyNode): string {
  const result = connectivityOf(node);
  return result ? connectivityLabel(result) : "未测试";
}

function probeMethod(node: ProxyNode): string {
  const result = connectivityOf(node);
  if (!result) {
    return "—";
  }
  if (result.source === "clash") {
    return "真实协议握手";
  }
  return result.method === "udp_quic" ? "QUIC UDP 端口" : "TCP 端口";
}

function probeSource(node: ProxyNode): string {
  const result = connectivityOf(node);
  if (!result) {
    return "—";
  }
  return result.source === "clash" ? "本机 Clash（国内）" : "VPS 端口（美国）";
}

function probeSourceShort(node: ProxyNode): string {
  return connectivityOf(node)?.source === "clash" ? "国内实测" : "";
}

function checkedAtText(node: ProxyNode): string {
  const result = connectivityOf(node);
  return result ? formatTime(result.checked_at) : "—";
}

function maskValue(value: string): string {
  return "•".repeat(Math.min(18, Math.max(8, value.length)));
}

async function copyShareLink(node: ProxyNode): Promise<void> {
  if (copyingLink.value) return;
  copyingLink.value = true;
  copyNote.value = "";
  copyError.value = "";
  try {
    let link = shareLinkCache[node.id];
    if (!link) {
      try {
        link = (await getNodeShareLink(node.id)).link;
        shareLinkCache[node.id] = link;
      } catch (error) {
        copyError.value = describeError(error);
        return;
      }
    }
    try {
      await copyText(link);
      copyNote.value = V2RAY_PROTOCOLS.has(node.protocol)
        ? "已复制分享链接，可直接粘贴到 v2rayN / v2rayNG 或 Clash 系客户端导入。"
        : "已复制分享链接，请使用 sing-box / Mihomo（或使用 sing-box 内核的 v2rayN）导入。";
    } catch (error) {
      copyError.value = describeCopyError(error);
    }
  } finally {
    copyingLink.value = false;
  }
}

async function prefetchShareLink(node: ProxyNode | null): Promise<void> {
  if (!node || shareLinkCache[node.id]) return;
  try {
    shareLinkCache[node.id] = (await getNodeShareLink(node.id)).link;
  } catch {
    // 预取失败不打扰用户，点击按钮时会再次请求
  }
}

watch(
  () => selectedNode.value,
  (node) => {
    void prefetchShareLink(node);
  },
  { immediate: true },
);

onMounted(async () => {
  await loadNodes();
  await loadLatestConnectivity();
});
</script>

<template>
  <div class="page">
    <section class="card node-card">
      <div class="card-header">
        <div>
          <h2 class="card-title">节点列表</h2>
          <p class="card-text">
            左侧切换节点，右侧查看连通性、参数与凭据；优先展示国内 Clash 的真实协议实测，过期后才回退到 VPS 端口探测。
          </p>
        </div>
        <div class="card-actions">
          <button
            class="button button--ghost"
            type="button"
            :disabled="!nodes.length || loading || testingAll || connectivityTesting.size > 0"
            @click="testPage"
          >
            {{ testingAll ? "测试中…" : "测试本页" }}
          </button>
          <button class="button button--ghost" type="button" @click="openImport">分享链接导入</button>
          <button class="button" type="button" @click="openCreate">新增节点</button>
        </div>
      </div>


      <p v-if="listError" class="alert alert--error">{{ listError }}</p>
      <p v-if="connectivityError" class="alert alert--error">{{ connectivityError }}</p>

      <p v-if="loading" class="hint">加载中…</p>
      <p v-else-if="!nodes.length" class="hint">暂无节点。可以点击「新增节点」或使用「分享链接导入」。</p>

      <div v-else class="node-split">
        <aside class="node-master">
          <form class="node-filters" @submit.prevent="applyFilters">
            <div class="node-search">
              <input v-model="filters.q" class="input" type="search" placeholder="搜索名称或地址" />
              <button class="button button--small" type="submit">搜索</button>
            </div>
            <div class="node-status-tabs" role="tablist" aria-label="节点状态">
              <button
                v-for="tab in STATUS_TABS"
                :key="tab.value"
                class="node-status-tab"
                :class="{ 'is-active': filters.enabled === tab.value }"
                type="button"
                role="tab"
                :aria-selected="filters.enabled === tab.value"
                @click="setEnabledFilter(tab.value)"
              >
                {{ tab.label }}
              </button>
            </div>
            <div class="node-filter-row">
              <select v-model="filters.protocol" class="input" aria-label="协议筛选" @change="applyFilters">
                <option value="">全部协议</option>
                <option v-for="protocol in PROTOCOLS" :key="protocol" :value="protocol">
                  {{ protocolLabel(protocol) }}
                </option>
              </select>
              <select v-model="filters.origin" class="input" aria-label="来源筛选" @change="applyFilters">
                <option value="">全部来源</option>
                <option value="manual">手动添加</option>
                <option value="subscription">机场订阅</option>
                <option value="panel">VPS 面板</option>
              </select>
            </div>
            <button v-if="hasFilters" class="node-reset" type="button" @click="resetFilters">清除筛选</button>
          </form>

          <div class="node-list" role="list">
            <button
              v-for="node in nodes"
              :key="node.id"
              class="node-list-item"
              :class="{ 'is-selected': selectedNode?.id === node.id }"
              type="button"
              role="listitem"
              @click="selectNode(node)"
            >
              <span class="node-dot" :class="`node-dot--${node.protocol}`"></span>
              <span class="node-list-main">
                <span class="node-list-name">{{ node.name }}</span>
                <span class="node-list-address">{{ node.server }}:{{ node.port }}</span>
              </span>
              <span class="node-list-side">
                <span class="node-latency" :class="`node-latency--${latencyTone(node)}`">
                  {{ latencyText(node) }}
                </span>
                <span class="node-list-proto">
                  {{ protocolLabel(node.protocol) }}<template v-if="probeSourceShort(node)"> · {{ probeSourceShort(node) }}</template>
                </span>
              </span>
            </button>
          </div>

          <PaginationBar
            :page="meta.page"
            :page-size="meta.page_size"
            :total="meta.total"
            :total-pages="meta.total_pages"
            @update:page="changePage"
          />
        </aside>

        <section class="node-detail">
          <header class="node-detail-head">
            <div>
              <h3>
                <span class="node-dot" :class="`node-dot--${selectedNode.protocol}`"></span>
                {{ selectedNode.name }}
                <span class="badge badge--muted">{{ protocolLabel(selectedNode.protocol) }}</span>
              </h3>
              <p class="node-detail-address">
                {{ selectedNode.server }}:{{ selectedNode.port }} · {{ originLabel(selectedNode) }}
              </p>
            </div>
            <button
              class="node-switch"
              :class="{ 'is-on': selectedNode.enabled }"
              type="button"
              role="switch"
              :aria-checked="selectedNode.enabled"
              :aria-label="selectedNode.enabled ? '停用节点' : '启用节点'"
              :disabled="togglingId === selectedNode.id"
              @click="toggleEnabled(selectedNode)"
            >
              <span class="node-switch-knob"></span>
            </button>
          </header>

          <div class="node-metrics">
            <div class="node-metric">
              <span class="node-metric-label">当前延迟</span>
              <strong :class="`is-${latencyTone(selectedNode)}`">{{ latencyText(selectedNode) }}</strong>
            </div>
            <div class="node-metric">
              <span class="node-metric-label">可用性</span>
              <strong :class="`is-${availabilityTone(selectedNode)}`">{{ availabilityText(selectedNode) }}</strong>
            </div>
            <div class="node-metric">
              <span class="node-metric-label">测试路径</span>
              <strong>{{ probeSource(selectedNode) }}</strong>
              <span v-if="connectivityOf(selectedNode)" class="node-metric-note">{{ probeMethod(selectedNode) }}</span>
            </div>
            <div class="node-metric">
              <span class="node-metric-label">上次检测</span>
              <strong class="node-metric-time">{{ checkedAtText(selectedNode) }}</strong>
            </div>
          </div>

          <div class="node-spark">
            <div class="node-spark-head">
              <span>本次会话延迟</span>
              <span v-if="sparkline">
                最低 {{ sparkline.min }} · 平均 {{ sparkline.avg }} · 最高 {{ sparkline.max }} ms
              </span>
            </div>
            <svg v-if="sparkline" viewBox="0 0 300 58" preserveAspectRatio="none" aria-hidden="true">
              <defs>
                <linearGradient id="node-spark-fill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stop-color="#2f6fed" stop-opacity="0.22" />
                  <stop offset="100%" stop-color="#2f6fed" stop-opacity="0" />
                </linearGradient>
              </defs>
              <polygon :points="sparkline.area" fill="url(#node-spark-fill)" />
              <polyline :points="sparkline.points" fill="none" stroke="#2f6fed" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />
            </svg>
            <p v-else class="node-spark-empty">
              测试两次以上后，这里会显示延迟趋势。本次会话已记录
              {{ (latencyHistory[selectedNode.id] ?? []).length }} 次。
            </p>
          </div>

          <h4 class="node-section-title">传输参数</h4>
          <div class="node-param-grid">
            <div v-for="item in selectedParams.transport" :key="item.key" class="node-param">
              <span class="node-param-label">{{ item.label }}</span>
              <span class="node-param-value">{{ item.value }}</span>
            </div>
            <p v-if="!selectedParams.transport.length" class="node-param-empty">—</p>
          </div>

          <h4 class="node-section-title">安全参数</h4>
          <div class="node-param-grid">
            <div v-for="item in selectedParams.security" :key="item.key" class="node-param">
              <span class="node-param-label">{{ item.label }}</span>
              <span class="node-param-value">{{ item.value }}</span>
            </div>
            <p v-if="!selectedParams.security.length" class="node-param-empty">—</p>
          </div>

          <div class="node-section-head">
            <h4 class="node-section-title">凭据</h4>
            <button
              v-if="selectedParams.credentials.length"
              class="button button--small button--ghost"
              type="button"
              @click="toggleReveal(selectedNode)"
            >
              {{ revealedNodeId === selectedNode.id ? "隐藏" : "显示" }}
            </button>
          </div>
          <div class="node-param-grid">
            <div v-for="item in selectedParams.credentials" :key="item.key" class="node-param">
              <span class="node-param-label">{{ item.label }}</span>
              <span class="node-param-value node-param-value--mono">
                {{ revealedNodeId === selectedNode.id ? item.value : maskValue(item.value) }}
              </span>
            </div>
            <p v-if="!selectedParams.credentials.length" class="node-param-empty">—</p>
          </div>

          <p v-if="selectedNode.remark" class="node-remark">{{ selectedNode.remark }}</p>
          <p v-if="selectedNode.manual_override" class="node-remark node-remark--muted">
            该节点已手动编辑，订阅刷新不会覆盖它的内容。
          </p>

          <footer class="node-detail-actions">
            <button
              class="button"
              type="button"
              :disabled="testingAll || connectivityTesting.has(selectedNode.id)"
              @click="testOne(selectedNode)"
            >
              {{ connectivityTesting.has(selectedNode.id) ? "测试中…" : "立即测试" }}
            </button>
            <button class="button button--ghost" type="button" @click="openEdit(selectedNode)">编辑</button>
            <button
              class="button button--ghost"
              type="button"
              :disabled="copyingLink"
              @click="copyShareLink(selectedNode)"
            >
              {{ copyingLink ? "生成中…" : "复制分享链接" }}
            </button>
            <button class="button button--danger" type="button" @click="pendingDelete = selectedNode; deleteError = ''">
              删除
            </button>
            <span class="node-detail-hint">国内 Clash 实测包含协议握手；无有效上报时才回退 VPS 端口探测</span>
          </footer>
          <p v-if="copyNote" class="node-copy-note">{{ copyNote }}</p>
          <p v-if="copyError" class="node-copy-error">{{ copyError }}</p>
        </section>
      </div>

      <p v-if="nodes.length" class="card-footnote">
        最近更新：{{ formatTime(nodes[0]?.updated_at ?? null) }}
      </p>
      <p v-if="connectivityNote" class="card-footnote">{{ connectivityNote }}</p>


    </section>

    <AppModal
      :open="formOpen"
      :title="formMode === 'create' ? '新增节点' : '编辑节点'"
      max-width="720px"
      @close="formOpen = false"
    >
      <p v-if="formError" class="alert alert--error">{{ formError }}</p>

      <div class="form-grid">
        <label class="field">
          <span class="field-label">节点名称</span>
          <input v-model="form.name" class="input" type="text" placeholder="例如 香港 01" />
        </label>
        <label class="field">
          <span class="field-label">协议</span>
          <select v-model="form.protocol" class="input" :disabled="formMode === 'edit'" @change="onProtocolChange">
            <option v-for="protocol in PROTOCOLS" :key="protocol" :value="protocol">
              {{ protocolLabel(protocol) }}
            </option>
          </select>
        </label>
        <label class="field">
          <span class="field-label">服务器地址</span>
          <input v-model="form.server" class="input" type="text" placeholder="example.com 或 IP" />
        </label>
        <label class="field">
          <span class="field-label">端口</span>
          <input v-model.number="form.port" class="input" type="number" min="1" max="65535" />
        </label>
        <label class="field field--wide">
          <span class="field-label">备注</span>
          <input v-model="form.remark" class="input" type="text" placeholder="可选" />
        </label>
        <label class="field field--checkbox">
          <input v-model="form.enabled" type="checkbox" />
          <span>启用该节点</span>
        </label>
      </div>

      <h4 class="form-section-title">{{ protocolLabel(form.protocol) }} 协议参数</h4>
      <p class="form-section-hint">只显示该协议支持的字段；凭据类字段以密码形式输入，不会明文展示。保存后该节点标记为「已手动编辑」，订阅刷新不会再覆盖它的内容。</p>
      <div class="form-grid">
        <template v-for="field in activeFields" :key="field.key">
          <label v-if="field.type === 'checkbox'" class="field field--checkbox field--wide">
            <input v-model="form.params[field.key]" type="checkbox" />
            <span>{{ field.label }}</span>
          </label>
          <label v-else-if="field.type === 'select'" class="field">
            <span class="field-label">{{ field.label }}</span>
            <select v-model="form.params[field.key]" class="input">
              <option v-for="option in field.options ?? []" :key="option" :value="option">
                {{ option === "" ? "未设置" : option }}
              </option>
            </select>
          </label>
          <label v-else class="field">
            <span class="field-label">{{ field.label }}</span>
            <input
              v-model="form.params[field.key]"
              class="input"
              :type="field.type"
              :placeholder="field.placeholder ?? ''"
            />
          </label>
        </template>
      </div>

      <template #footer>
        <button class="button button--ghost" type="button" @click="formOpen = false">取消</button>
        <button class="button" type="button" :disabled="saving" @click="submitForm">
          {{ saving ? "保存中…" : "保存" }}
        </button>
      </template>
    </AppModal>

    <AppModal :open="importOpen" title="分享链接批量导入" max-width="720px" @close="importOpen = false">
      <p class="form-section-hint">
每行一条分享链接（支持 vless / vmess / trojan / ss / anytls / hysteria2 / tuic），也支持整段 Base64 订阅内容。逐行解析，个别失败不影响其它链接。
      </p>
      <textarea v-model="importText" class="input textarea" rows="10" placeholder="vless://...&#10;trojan://..."></textarea>

      <p v-if="importError" class="alert alert--error">{{ importError }}</p>

      <div v-if="importResult" class="import-summary">
        <div class="stat">
          <div class="stat-label">参与解析</div>
          <div class="stat-value">{{ importResult.total }}</div>
        </div>
        <div class="stat">
          <div class="stat-label">新增</div>
          <div class="stat-value">{{ importResult.added }}</div>
        </div>
        <div class="stat">
          <div class="stat-label">重复</div>
          <div class="stat-value">{{ importResult.duplicate }}</div>
        </div>
        <div class="stat">
          <div class="stat-label">失败</div>
          <div class="stat-value">{{ importResult.failed }}</div>
        </div>
      </div>

      <ul v-if="importResult?.errors.length" class="list list--compact">
        <li v-for="message in importResult.errors" :key="message">{{ message }}</li>
      </ul>

      <template #footer>
        <button class="button button--ghost" type="button" @click="importOpen = false">关闭</button>
        <button class="button" type="button" :disabled="importing" @click="runImport">
          {{ importing ? "导入中…" : "开始导入" }}
        </button>
      </template>
    </AppModal>

    <AppModal :open="pendingDelete !== null" title="删除节点" @close="pendingDelete = null">
      <p>
        确定要删除节点「<strong>{{ pendingDelete?.name }}</strong>」吗？删除后无法恢复。
      </p>
      <p v-if="pendingDelete?.subscription_names.length" class="alert alert--warning">
        该节点同时由订阅「{{ pendingDelete?.subscription_names.join("、") }}」提供，删除后订阅再次刷新时会重新创建。
      </p>
      <p v-if="deleteError" class="alert alert--error">{{ deleteError }}</p>

      <template #footer>
        <button class="button button--ghost" type="button" @click="pendingDelete = null">取消</button>
        <button class="button button--danger" type="button" :disabled="deleting" @click="confirmDelete">
          {{ deleting ? "删除中…" : "确认删除" }}
        </button>
      </template>
    </AppModal>
  </div>
</template>

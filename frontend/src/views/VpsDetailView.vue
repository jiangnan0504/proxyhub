<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";

import { ApiError, describeError } from "@/api/client";
import {
  adoptPanel,
  checkServer,
  cleanupPanelNodes,
  createInbound,
  deleteInbound,
  deletePanel,
  fetchNodeGeneratorOptions,
  generateInboundNode,
  getOperation,
  getServer,
  importInboundNodes,
  listCertificates,
  listInbounds,
  listOperations,
  listPanels,
  renewCertificate,
  runPreflight,
  scanPanelCertificate,
  startInstall,
  syncPanelNodes,
  testPanelLogin,
  toggleInbound,
  updateInbound,
  updatePanel,
  updateServer,
  type AdoptPayload,
  type Inbound,
  type InstallPayload,
  type GeneratedInboundResult,
  type NodeGeneratorOptions,
  type PanelKind,
  type PreflightCheck,
  type VpsCertificate,
  type VpsMetrics,
  type VpsOperation,
  type VpsPanel,
  type VpsProxyType,
  type VpsServer,
  type VpsServerPayload,
} from "@/api/vps";
import AppModal from "@/components/AppModal.vue";
import VpsConsole from "@/components/VpsConsole.vue";

const route = useRoute();
const router = useRouter();
const serverId = computed(() => Number(route.params.id));
const IMPORTABLE_INBOUND_PROTOCOLS = new Set([
  "vless",
  "vmess",
  "trojan",
  "shadowsocks",
  "hysteria",
]);
const SUI_IMPORTABLE_INBOUND_PROTOCOLS = new Set([
  ...IMPORTABLE_INBOUND_PROTOCOLS,
  "hysteria2",
  "tuic",
  "anytls",
]);

const server = ref<VpsServer | null>(null);
const metrics = ref<VpsMetrics | null>(null);
const panels = ref<VpsPanel[]>([]);
const selectedPanelId = ref<number | null>(null);
const panel = computed<VpsPanel | null>(() => {
  return panels.value.find((item) => item.id === selectedPanelId.value) ?? panels.value[0] ?? null;
});
const inbounds = ref<Inbound[]>([]);
const certificates = ref<VpsCertificate[]>([]);
const operations = ref<VpsOperation[]>([]);

const loading = ref(false);
const busy = ref(false);
const scanningCertificate = ref(false);
const errorMessage = ref("");
const notice = ref("");
const hostKeyMismatch = ref(false);
const showInstallWizard = ref(false);
const showAdoptPanel = ref(false);
const syncingNodes = ref(false);
const cleaningNodes = ref(false);

type WorkspaceSection = "overview" | "ssh" | "panels" | "operations";

const WORKSPACE_SECTIONS: WorkspaceSection[] = ["overview", "ssh", "panels", "operations"];
const section = ref<WorkspaceSection>("overview");
const tab = ref<"overview" | "inbounds" | "certificates">("overview");

function sectionFromRoute(): WorkspaceSection {
  const requested = String(route.query.section ?? "");
  if (WORKSPACE_SECTIONS.includes(requested as WorkspaceSection)) {
    return requested as WorkspaceSection;
  }
  return route.query.focus === "ssh" ? "ssh" : "overview";
}

async function setSection(next: WorkspaceSection): Promise<void> {
  section.value = next;
  const query = { ...route.query };
  delete query.focus;
  if (next === "overview") {
    delete query.section;
  } else {
    query.section = next;
  }
  await router.replace({ name: "vps-detail", params: { id: serverId.value }, query });
  window.scrollTo({ top: 0, behavior: "smooth" });
}

watch(
  () => [route.query.section, route.query.focus],
  () => {
    section.value = sectionFromRoute();
  },
  { immediate: true },
);

// ---- 安装向导 ----
const install = reactive({
  panel_kind: "3x-ui" as PanelKind,
  access_mode: "public" as "public" | "tunnel",
  domain: "",
  email: "",
  panel_port: 2053,
  panel_username: "admin",
  panel_password: "",
  issue_certificate: true,
});
const preflight = ref<{ ready: boolean; platform: string | null; checks: PreflightCheck[] } | null>(null);
const preflightLoading = ref(false);
const operation = ref<VpsOperation | null>(null);
const installing = ref(false);
let pollTimer: number | null = null;

// ---- 接管面板 ----
const adopt = reactive<AdoptPayload>({
  kind: "3x-ui",
  port: 2053,
  web_base_path: "/",
  scheme: "http",
  domain: "",
  username: "admin",
  password: "",
  access_mode: "tunnel",
});
const adopting = ref(false);

// ---- 编辑服务器连接 ----
const showEditServer = ref(false);
const editServerSaving = ref(false);
const editServer = reactive({
  name: "",
  host: "",
  node_host: "",
  ssh_port: 22,
  ssh_user: "root",
  auth_method: "password" as "password" | "key",
  password: "",
  private_key: "",
  proxy_enabled: false,
  proxy_type: "socks5" as VpsProxyType,
  proxy_host: "127.0.0.1",
  proxy_port: 7890 as number | null,
  proxy_username: "",
  proxy_password: "",
  remark: "",
});

// ---- 编辑面板入口 ----
const showEditPanel = ref(false);
const editPanelSaving = ref(false);
const editPanel = reactive({
  scheme: "https" as "https" | "http",
  domain: "",
  access_mode: "public" as "public" | "tunnel",
});

// ---- 入站 ----
const showInbound = ref(false);
const editingInboundId = ref<number | null>(null);
const inboundSaving = ref(false);
const inboundForm = reactive({
  protocol: "vless",
  port: 443,
  remark: "",
  listen: "",
  enable: true,
  settingsText: "",
  streamText: "",
  sniffingText: "",
});
const deleteTarget = ref<Inbound | null>(null);
const deleteConfirm = ref("");
const deleting = ref(false);
const importingInboundId = ref<number | null>(null);

// ---- 一键生成节点 ----
const showNodeGenerator = ref(false);
const generatorOptions = ref<NodeGeneratorOptions | null>(null);
const generatorLoading = ref(false);
const generatorSaving = ref(false);
const generatorError = ref("");
const generatedResult = ref<GeneratedInboundResult | null>(null);
const generatorForm = reactive({
  preset: "auto",
  prompt: "",
  remark: "",
  port: null as number | null,
  sni: "",
  importToNodes: true,
});

const selectedGeneratorPreset = computed(() => {
  if (generatorForm.preset === "auto") {
    return {
      id: "auto",
      label: "智能选择",
      description:
        panel.value?.kind === "s-ui"
          ? "优先使用本地规则；无法识别需求时才调用 DeepSeek。留空默认生成 AnyTLS（无证书时改为 Shadowsocks）。"
          : "优先使用本地规则；无法识别需求时才调用 DeepSeek。留空默认生成 VLESS Reality。",
      available: true,
      reason: null,
    };
  }
  if (generatorForm.preset === "ai") {
    return {
      id: "ai",
      label: "DeepSeek 自定义",
      description: "跳过本地匹配，由 DeepSeek 选择受控模板；后端仍会严格校验。",
      available: generatorOptions.value?.ai_configured ?? false,
      reason: generatorOptions.value?.ai_configured ? null : "未配置 DeepSeek API Key",
    };
  }
  return generatorOptions.value?.presets.find((item) => item.id === generatorForm.preset) ?? null;
});

function statusClass(status: string): string {
  if (["online", "installed", "active", "succeeded"].includes(status)) return "badge--ok";
  if (["offline", "failed", "expired"].includes(status)) return "badge--error";
  if (["expiring", "pending", "running"].includes(status)) return "badge--warning";
  return "badge--muted";
}

function statusText(status: string): string {
  const map: Record<string, string> = {
    online: "在线",
    offline: "离线",
    unknown: "未检测",
    installed: "已安装",
    pending: "待处理",
    failed: "失败",
    active: "有效",
    expiring: "即将到期",
    expired: "已过期",
    running: "执行中",
    succeeded: "成功",
  };
  return map[status] ?? status;
}

function formatBytes(up: number, down: number): string {
  const total = (up ?? 0) + (down ?? 0);
  if (total < 1024) return `${total} B`;
  if (total < 1024 ** 2) return `${(total / 1024).toFixed(1)} KB`;
  if (total < 1024 ** 3) return `${(total / 1024 ** 2).toFixed(1)} MB`;
  return `${(total / 1024 ** 3).toFixed(2)} GB`;
}

function canImportInbound(inbound: Inbound): boolean {
  const supported =
    panel.value?.kind === "s-ui"
      ? SUI_IMPORTABLE_INBOUND_PROTOCOLS
      : IMPORTABLE_INBOUND_PROTOCOLS;
  return supported.has(inbound.protocol.toLowerCase());
}

async function loadServer(): Promise<void> {
  loading.value = true;
  errorMessage.value = "";
  try {
    server.value = await getServer(serverId.value);
    panels.value = await listPanels(serverId.value);
    if (!panels.value.some((item) => item.id === selectedPanelId.value)) {
      selectedPanelId.value = panels.value[0]?.id ?? null;
    }
    certificates.value = await listCertificates(serverId.value);
    operations.value = await listOperations(serverId.value, 10);
    if (panel.value) {
      await loadInbounds();
    }
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    loading.value = false;
  }
}

async function refreshAfterConsole(): Promise<void> {
  try {
    server.value = await getServer(serverId.value);
    operations.value = await listOperations(serverId.value, 10);
  } catch (error) {
    errorMessage.value = describeError(error);
  }
}

async function loadInbounds(): Promise<void> {
  if (!panel.value) return;
  try {
    inbounds.value = await listInbounds(panel.value.id);
  } catch (error) {
    errorMessage.value = describeError(error);
  }
}

async function refreshPanel(): Promise<void> {
  panels.value = await listPanels(serverId.value);
}

async function runCheck(): Promise<void> {
  busy.value = true;
  errorMessage.value = "";
  hostKeyMismatch.value = false;
  try {
    const result = await checkServer(serverId.value);
    metrics.value = result.metrics;
    if (result.error) {
      errorMessage.value = `探活失败：${result.error}`;
    } else {
      notice.value = `探活成功，延迟 ${result.latency_ms ?? "-"} ms。`;
    }
    server.value = await getServer(serverId.value);
  } catch (error) {
    if (
      error instanceof ApiError &&
      (error.code === "vps_host_key_changed" || error.message.includes("主机指纹已变化"))
    ) {
      hostKeyMismatch.value = true;
      errorMessage.value = `${describeError(error)} 请确认服务器确实重装或更换了 SSH 主机密钥后再继续。`;
    } else {
      errorMessage.value = describeError(error);
    }
  } finally {
    busy.value = false;
  }
}

function openEditServer(): void {
  if (!server.value) return;
  Object.assign(editServer, {
    name: server.value.name,
    host: server.value.host,
    node_host: server.value.node_host ?? "",
    ssh_port: server.value.ssh_port,
    ssh_user: server.value.ssh_user,
    auth_method: server.value.auth_method,
    password: "",
    private_key: "",
    proxy_enabled: server.value.proxy_enabled,
    proxy_type: server.value.proxy_type,
    proxy_host: server.value.proxy_host ?? "127.0.0.1",
    proxy_port: server.value.proxy_port ?? 7890,
    proxy_username: server.value.proxy_username ?? "",
    proxy_password: "",
    remark: server.value.remark ?? "",
  });
  showEditServer.value = true;
}

async function submitEditServer(): Promise<void> {
  editServerSaving.value = true;
  errorMessage.value = "";
  try {
    const payload: Partial<VpsServerPayload> = {
      name: editServer.name.trim(),
      host: editServer.host.trim(),
      node_host: editServer.node_host.trim() || null,
      ssh_port: Number(editServer.ssh_port),
      ssh_user: editServer.ssh_user.trim(),
      auth_method: editServer.auth_method,
      proxy_enabled: editServer.proxy_enabled,
      proxy_type: editServer.proxy_type,
      proxy_host: editServer.proxy_host.trim() || null,
      proxy_port: editServer.proxy_port ? Number(editServer.proxy_port) : null,
      proxy_username: editServer.proxy_username.trim() || null,
      remark: editServer.remark.trim() || null,
    };
    if (editServer.auth_method === "password" && editServer.password) {
      payload.password = editServer.password;
    }
    if (editServer.auth_method === "key" && editServer.private_key) {
      payload.private_key = editServer.private_key;
    }
    if (editServer.proxy_password) {
      payload.proxy_password = editServer.proxy_password;
    }
    await updateServer(serverId.value, payload);
    showEditServer.value = false;
    editServer.password = "";
    editServer.private_key = "";
    editServer.proxy_password = "";
    notice.value = "服务器连接信息已更新。"
      + (editServer.host.trim() !== server.value?.host ? " 主机地址已变化，请重新探活以记录新指纹。" : "");
    await loadServer();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    editServerSaving.value = false;
  }
}

async function confirmNewHostKey(): Promise<void> {
  if (!window.confirm("确认这是服务器重装或主动更换主机密钥的结果？确认后会记录本次连接的新指纹。")) {
    return;
  }
  busy.value = true;
  errorMessage.value = "";
  try {
    server.value = await updateServer(serverId.value, { confirm_host_key: true });
    hostKeyMismatch.value = false;
    notice.value = "已记录新的 SSH 主机指纹。";
    await runCheck();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busy.value = false;
  }
}

async function doPreflight(): Promise<void> {
  preflightLoading.value = true;
  errorMessage.value = "";
  try {
    const domain =
      install.panel_kind === "3x-ui" && install.access_mode === "public"
        ? install.domain.trim()
        : null;
    preflight.value = await runPreflight(
      serverId.value,
      domain,
      Number(install.panel_port),
      install.panel_kind,
    );
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    preflightLoading.value = false;
  }
}

async function submitInstall(): Promise<void> {
  installing.value = true;
  errorMessage.value = "";
  notice.value = "";
  try {
    const payload: InstallPayload = {
      panel_kind: install.panel_kind,
      panel_port: Number(install.panel_port),
      panel_username: install.panel_username.trim(),
      panel_password: install.panel_password,
      access_mode: install.panel_kind === "s-ui" ? "tunnel" : install.access_mode,
      issue_certificate:
        install.panel_kind === "3x-ui" &&
        install.access_mode === "public" &&
        install.issue_certificate,
      domain:
        install.panel_kind === "3x-ui" && install.access_mode === "public"
          ? install.domain.trim()
          : null,
      email: install.panel_kind === "3x-ui" ? install.email.trim() || null : null,
    };
    const accepted = await startInstall(serverId.value, payload);
    await pollOperation(accepted.operation_id);
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    installing.value = false;
  }
}

async function pollOperation(operationId: number): Promise<void> {
  for (let attempt = 0; attempt < 480; attempt += 1) {
    operation.value = await getOperation(operationId);
    if (operation.value.status !== "running") {
      break;
    }
    await new Promise((resolve) => {
      pollTimer = window.setTimeout(resolve, 2500);
    });
  }
  if (operation.value?.status === "succeeded") {
    notice.value = "安装完成，面板已登记。";
    install.panel_password = "";
    await loadServer();
  } else if (operation.value?.status === "failed") {
    errorMessage.value = operation.value.error ?? "安装失败";
  } else {
    errorMessage.value = "安装任务仍在后台执行，请稍后刷新操作记录查看结果。";
  }
}

async function submitAdopt(): Promise<void> {
  adopting.value = true;
  errorMessage.value = "";
  try {
    const created = await adoptPanel(serverId.value, {
      ...adopt,
      domain: adopt.domain?.trim() || null,
      password: adopt.password,
    });
    notice.value = "面板已接管。";
    selectedPanelId.value = created.id;
    adopt.password = "";
    await loadServer();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    adopting.value = false;
  }
}

async function loginTest(): Promise<void> {
  if (!panel.value) return;
  busy.value = true;
  try {
    const result = await testPanelLogin(panel.value.id);
    notice.value = result.detail ?? "面板登录成功。";
    await refreshPanel();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busy.value = false;
  }
}

async function removePanel(): Promise<void> {
  if (!panel.value) return;
  if (!window.confirm(`删除面板登记不会卸载服务器上的 ${panel.value.kind}，确定继续？`)) return;
  try {
    await deletePanel(panel.value.id);
    notice.value = "面板登记已删除。";
    selectedPanelId.value = null;
    await loadServer();
  } catch (error) {
    errorMessage.value = describeError(error);
  }
}

function openEditPanel(): void {
  if (!panel.value) return;
  Object.assign(editPanel, {
    scheme: panel.value.scheme === "http" ? "http" : "https",
    domain: panel.value.domain ?? "",
    access_mode: panel.value.access_mode,
  });
  showEditPanel.value = true;
}

async function submitEditPanel(): Promise<void> {
  if (!panel.value) return;
  editPanelSaving.value = true;
  errorMessage.value = "";
  try {
    await updatePanel(panel.value.id, {
      scheme: editPanel.scheme,
      domain: editPanel.domain.trim() || null,
      access_mode: editPanel.access_mode,
    });
    showEditPanel.value = false;
    notice.value = "面板入口已更新；如需让已有节点改用新域名，请执行“同步全部节点”。";
    await refreshPanel();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    editPanelSaving.value = false;
  }
}

// ---- 入站 ----
function makeUuid(): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof crypto !== "undefined" && "getRandomValues" in crypto) {
    crypto.getRandomValues(bytes);
  } else {
    for (let index = 0; index < bytes.length; index += 1) {
      bytes[index] = Math.floor(Math.random() * 256);
    }
  }
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function defaultSettings(protocol: string): { settings: unknown; stream: unknown; sniffing: unknown } {
  const uuid = makeUuid();
  const sniffing = { enabled: true, destOverride: ["http", "tls", "quic"] };
  const stream = { network: "tcp", security: "none", tcpSettings: { header: { type: "none" } } };
  if (protocol === "vless") {
    return { settings: { clients: [{ id: uuid, flow: "", email: "user1" }], decryption: "none", fallbacks: [] }, stream, sniffing };
  }
  if (protocol === "vmess") {
    return { settings: { clients: [{ id: uuid, alterId: 0, email: "user1" }] }, stream, sniffing };
  }
  if (protocol === "trojan") {
    return { settings: { clients: [{ password: uuid.replace(/-/g, ""), email: "user1" }] }, stream, sniffing };
  }
  return { settings: { method: "aes-256-gcm", password: uuid.replace(/-/g, ""), network: "tcp,udp" }, stream, sniffing };
}

function fillTemplate(): void {
  const template = defaultSettings(inboundForm.protocol);
  inboundForm.settingsText = JSON.stringify(template.settings, null, 2);
  inboundForm.streamText = JSON.stringify(template.stream, null, 2);
  inboundForm.sniffingText = JSON.stringify(template.sniffing, null, 2);
}

function openInbound(): void {
  editingInboundId.value = null;
  Object.assign(inboundForm, {
    protocol: "vless",
    port: 443,
    remark: "",
    listen: "",
    enable: true,
    settingsText: "",
    streamText: "",
    sniffingText: "",
  });
  fillTemplate();
  showInbound.value = true;
}

function openEditInbound(inbound: Inbound): void {
  editingInboundId.value = inbound.id;
  Object.assign(inboundForm, {
    protocol: inbound.protocol,
    port: inbound.port,
    remark: inbound.remark,
    listen: inbound.listen,
    enable: inbound.enabled,
    settingsText: JSON.stringify(inbound.settings ?? {}, null, 2),
    streamText: JSON.stringify(inbound.stream_settings ?? {}, null, 2),
    sniffingText: JSON.stringify(inbound.sniffing ?? {}, null, 2),
  });
  showInbound.value = true;
}

function parseJson(text: string, label: string): Record<string, unknown> {
  if (!text.trim()) return {};
  try {
    const value = JSON.parse(text) as unknown;
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new Error("必须是 JSON 对象");
    }
    return value as Record<string, unknown>;
  } catch (error) {
    throw new Error(`${label} 不是合法 JSON：${(error as Error).message}`);
  }
}

async function submitInbound(): Promise<void> {
  if (!panel.value) return;
  inboundSaving.value = true;
  errorMessage.value = "";
  try {
    const payload = {
      protocol: inboundForm.protocol,
      port: Number(inboundForm.port),
      remark: inboundForm.remark.trim(),
      listen: inboundForm.listen.trim(),
      enable: inboundForm.enable,
      settings: parseJson(inboundForm.settingsText, "settings"),
      stream_settings: parseJson(inboundForm.streamText, "streamSettings"),
      sniffing: parseJson(inboundForm.sniffingText, "sniffing"),
    };
    if (editingInboundId.value !== null) {
      await updateInbound(panel.value.id, editingInboundId.value, payload);
      notice.value = "入站已更新。";
    } else {
      await createInbound(panel.value.id, payload);
      notice.value = "入站已创建。";
    }
    showInbound.value = false;
    editingInboundId.value = null;
    await loadInbounds();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    inboundSaving.value = false;
  }
}

async function toggle(inbound: Inbound): Promise<void> {
  if (!panel.value) return;
  try {
    await toggleInbound(panel.value.id, inbound.id, !inbound.enabled);
    await loadInbounds();
  } catch (error) {
    errorMessage.value = describeError(error);
  }
}

async function importToNodeManager(inbound: Inbound): Promise<void> {
  if (!panel.value || importingInboundId.value !== null) return;
  importingInboundId.value = inbound.id;
  errorMessage.value = "";
  try {
    const result = await importInboundNodes(panel.value.id, inbound.id);
    notice.value =
      `已处理 ${result.total} 个客户端：新增 ${result.added} 个节点，` +
      `更新 ${result.updated} 个，跳过 ${result.duplicate} 个，失联 ${result.missing} 个，失败 ${result.failed} 个。`;
    if (result.errors.length) {
      errorMessage.value = result.errors.slice(0, 3).join("；");
    }
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    importingInboundId.value = null;
  }
}

async function syncAllNodes(): Promise<void> {
  if (!panel.value || syncingNodes.value) return;
  syncingNodes.value = true;
  errorMessage.value = "";
  notice.value = "";
  try {
    const result = await syncPanelNodes(panel.value.id);
    notice.value =
      `同步完成：扫描 ${result.inbounds} 个入站，新增 ${result.added}，更新 ${result.updated}，` +
      `跳过 ${result.duplicate}，标记失联 ${result.missing}${result.failed ? `，失败 ${result.failed}` : ""}。`;
    if (result.errors.length) {
      errorMessage.value = result.errors.slice(0, 3).join("；");
    }
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    syncingNodes.value = false;
  }
}

async function cleanupMissingNodes(): Promise<void> {
  if (!panel.value || cleaningNodes.value) return;
  if (!window.confirm("只删除节点管理中标记为“已失联”的面板节点，确定继续？")) return;
  cleaningNodes.value = true;
  errorMessage.value = "";
  try {
    const result = await cleanupPanelNodes(panel.value.id);
    notice.value = `已清理 ${result.deleted} 个失联节点。`;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    cleaningNodes.value = false;
  }
}

async function openNodeGenerator(): Promise<void> {
  if (!panel.value) return;
  showNodeGenerator.value = true;
  generatedResult.value = null;
  generatorError.value = "";
  Object.assign(generatorForm, {
    preset: "auto",
    prompt: "",
    remark: "",
    port: null,
    sni: "",
    importToNodes: true,
  });
  generatorLoading.value = true;
  try {
    generatorOptions.value = await fetchNodeGeneratorOptions(panel.value.id);
  } catch (error) {
    generatorError.value = describeError(error);
  } finally {
    generatorLoading.value = false;
  }
}

async function submitNodeGenerator(): Promise<void> {
  if (!panel.value || generatorSaving.value) return;
  if (generatorForm.preset === "ai" && !generatorForm.prompt.trim()) {
    generatorError.value = "DeepSeek 自定义模式需要填写生成要求。";
    return;
  }
  if (generatorForm.preset === "ai" && !generatorOptions.value?.ai_configured) {
    generatorError.value = "尚未配置 DeepSeek API Key。";
    return;
  }
  generatorSaving.value = true;
  generatorError.value = "";
  try {
    const result = await generateInboundNode(panel.value.id, {
      preset: generatorForm.preset,
      prompt: generatorForm.prompt.trim() || null,
      remark: generatorForm.remark.trim() || null,
      port: generatorForm.port ? Number(generatorForm.port) : null,
      sni: generatorForm.sni.trim() || null,
      import_to_nodes: generatorForm.importToNodes,
    });
    generatedResult.value = result;
    showNodeGenerator.value = false;
    const imported = result.import_result;
    notice.value = imported
      ? `节点 ${result.remark} 已生成并导入：新增 ${imported.added} 个，重复 ${imported.duplicate} 个。`
      : `节点 ${result.remark} 已生成。`;
    await loadInbounds();
  } catch (error) {
    generatorError.value = describeError(error);
  } finally {
    generatorSaving.value = false;
  }
}

async function copyGeneratedLink(): Promise<void> {
  const link = generatedResult.value?.share_links[0];
  if (!link) return;
  try {
    await navigator.clipboard.writeText(link);
    notice.value = "分享链接已复制。";
  } catch {
    generatorError.value = "复制失败，请手动选择链接复制。";
  }
}

function openDelete(inbound: Inbound): void {
  deleteTarget.value = inbound;
  deleteConfirm.value = "";
}

async function confirmDelete(): Promise<void> {
  if (!panel.value || !deleteTarget.value) return;
  deleting.value = true;
  try {
    await deleteInbound(panel.value.id, deleteTarget.value.id, deleteConfirm.value.trim());
    notice.value = "入站已删除。";
    deleteTarget.value = null;
    await loadInbounds();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    deleting.value = false;
  }
}

async function renew(cert: VpsCertificate): Promise<void> {
  try {
    const accepted = await renewCertificate(cert.id);
    notice.value = `续期任务已提交（#${accepted.operation_id}），完成后刷新查看。`;
    await loadServer();
  } catch (error) {
    errorMessage.value = describeError(error);
  }
}

function providerText(cert: VpsCertificate): string {
  if (cert.provider === "external") return "外部证书";
  if (cert.provider === "cloudflare") return "Cloudflare DNS-01";
  return cert.provider;
}

async function scanExistingCertificate(): Promise<void> {
  if (!panel.value) return;
  scanningCertificate.value = true;
  errorMessage.value = "";
  notice.value = "";
  try {
    const cert = await scanPanelCertificate(panel.value.id);
    notice.value = `已登记${cert.domain}的现有证书（外部维护）。`;
    tab.value = "certificates";
    await loadServer();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    scanningCertificate.value = false;
  }
}

watch(
  () => install.access_mode,
  (mode) => {
    install.issue_certificate = mode === "public";
    preflight.value = null;
  },
);

watch(
  () => install.panel_kind,
  (kind) => {
    preflight.value = null;
    if (kind === "s-ui") {
      install.access_mode = "tunnel";
      install.panel_port = 2095;
      install.issue_certificate = false;
      install.domain = "";
      install.email = "";
    } else {
      install.access_mode = "public";
      install.panel_port = 2053;
      install.issue_certificate = true;
    }
  },
);

watch(
  () => adopt.kind,
  (kind) => {
    if (kind === "s-ui") {
      adopt.port = 2095;
      adopt.web_base_path = "/app";
      adopt.scheme = "http";
      adopt.access_mode = "tunnel";
      adopt.domain = "";
    } else {
      adopt.port = 2053;
      adopt.web_base_path = "/";
      adopt.scheme = "http";
      adopt.access_mode = "tunnel";
    }
  },
);

onMounted(async () => {
  await loadServer();
});
onUnmounted(() => {
  if (pollTimer !== null) {
    window.clearTimeout(pollTimer);
    pollTimer = null;
  }
});
</script>

<template>
  <div class="page">
    <div class="card-actions" style="margin-bottom: 12px">
      <button class="button button--ghost button--small" type="button" @click="router.push({ name: 'vps' })">
        ← 返回列表
      </button>
    </div>

    <div v-if="server" class="vps-workspace">
      <aside class="vps-subnav">
        <div class="vps-subnav__profile">
          <span class="vps-subnav__eyebrow">当前服务器</span>
          <strong class="vps-subnav__name">{{ server.name }}</strong>
          <span class="badge" :class="statusClass(server.status)">{{ statusText(server.status) }}</span>
          <span class="vps-subnav__addr cell-mono">{{ server.ssh_user }}@{{ server.host }}:{{ server.ssh_port }}</span>
        </div>

        <nav class="vps-subnav__menu" aria-label="VPS 管理分类">
          <button
            class="vps-subnav__item"
            :class="{ 'is-active': section === 'overview' }"
            type="button"
            @click="setSection('overview')"
          >
            <span class="vps-subnav__icon" aria-hidden="true">◫</span>
            <span class="vps-subnav__label">概览</span>
          </button>
          <button
            class="vps-subnav__item"
            :class="{ 'is-active': section === 'ssh' }"
            type="button"
            @click="setSection('ssh')"
          >
            <span class="vps-subnav__icon" aria-hidden="true">⌨</span>
            <span class="vps-subnav__label">SSH 终端与文件</span>
          </button>
          <button
            class="vps-subnav__item"
            :class="{ 'is-active': section === 'panels' }"
            type="button"
            @click="setSection('panels')"
          >
            <span class="vps-subnav__icon" aria-hidden="true">▤</span>
            <span class="vps-subnav__label">面板管理</span>
            <span class="vps-subnav__count">{{ panels.length }}</span>
          </button>
          <button
            class="vps-subnav__item"
            :class="{ 'is-active': section === 'operations' }"
            type="button"
            @click="setSection('operations')"
          >
            <span class="vps-subnav__icon" aria-hidden="true">◷</span>
            <span class="vps-subnav__label">操作记录</span>
            <span class="vps-subnav__count">{{ operations.length }}</span>
          </button>
        </nav>

        <div class="vps-subnav__actions">
          <button class="button button--small button--ghost" type="button" @click="openEditServer">编辑连接</button>
          <button class="button button--small" type="button" :disabled="busy" @click="runCheck">
            {{ busy ? "检测中…" : "SSH 探活" }}
          </button>
        </div>
      </aside>

      <div class="vps-workspace__main">
        <p v-if="errorMessage" class="alert alert--error">{{ errorMessage }}</p>
        <p v-if="notice" class="alert">{{ notice }}</p>

        <template v-if="section === 'overview'">
    <section v-if="server" class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">
            {{ server.name }}
            <span class="badge" :class="statusClass(server.status)">{{ statusText(server.status) }}</span>
            <span v-if="server.password_configured || server.private_key_configured" class="badge badge--ok">凭据已保存</span>
          </h2>
          <p class="card-text cell-mono">
            {{ server.ssh_user }}@{{ server.host }}:{{ server.ssh_port }} ·
            {{ server.auth_method === "password" ? "密码认证" : "私钥认证" }}
            <span v-if="server.proxy_enabled">
              · 经 {{ server.proxy_type === "socks5" ? "SOCKS5" : "HTTP CONNECT" }} 代理
              {{ server.proxy_host }}:{{ server.proxy_port }}
            </span>
          </p>
        </div>
        <div class="card-actions">
          <button class="button button--small button--ghost" type="button" @click="setSection('ssh')">终端/文件</button>
          <button class="button button--small button--ghost" type="button" @click="openEditServer">编辑连接</button>
          <button class="button button--small" type="button" :disabled="busy" @click="runCheck">
            {{ busy ? "检测中…" : "SSH 探活" }}
          </button>
        </div>
      </div>

      <dl class="stats">
        <div class="stat">
          <dt>延迟</dt>
          <dd>{{ server.last_latency_ms != null ? `${server.last_latency_ms} ms` : "-" }}</dd>
        </div>
        <div class="stat">
          <dt>主机指纹</dt>
          <dd class="cell-mono" style="font-size: 12px">{{ server.host_key_fingerprint ?? "尚未记录" }}</dd>
        </div>
        <div class="stat">
          <dt>节点地址</dt>
          <dd class="cell-mono">{{ server.node_host || "自动：面板域名 / SSH 主机" }}</dd>
        </div>
        <div class="stat">
          <dt>面板</dt>
          <dd>{{ panels.length }} 个</dd>
        </div>
        <div class="stat">
          <dt>证书</dt>
          <dd>{{ certificates.length }} 张</dd>
        </div>
      </dl>

      <div v-if="metrics" class="form-grid" style="margin-top: 16px">
        <div class="field"><span class="field-label">系统</span><span>{{ metrics.os ?? "-" }}</span></div>
        <div class="field"><span class="field-label">内核 / 架构</span><span>{{ metrics.kernel ?? "-" }} / {{ metrics.arch ?? "-" }}</span></div>
        <div class="field"><span class="field-label">CPU / 负载</span><span>{{ metrics.cpu_cores ?? "-" }} 核 / {{ metrics.load1 ?? "-" }}</span></div>
        <div class="field">
          <span class="field-label">内存</span>
          <span>{{ metrics.memory_used_mb ?? "-" }} / {{ metrics.memory_total_mb ?? "-" }} MB</span>
        </div>
        <div class="field">
          <span class="field-label">磁盘</span>
          <span>{{ metrics.disk_used_mb ?? "-" }} / {{ metrics.disk_total_mb ?? "-" }} MB</span>
        </div>
      </div>
      <p v-if="server.last_error" class="hint">{{ server.last_error }}</p>
      <div v-if="hostKeyMismatch" class="alert alert--warning">
        SSH 主机指纹与首次记录不一致。只有在你确认服务器重装或主动更换了主机密钥时，
        才应记录新指纹。
        <button class="button button--small" type="button" :disabled="busy" @click="confirmNewHostKey">
          确认并记录新指纹
        </button>
      </div>
    </section>
        </template>

        <template v-else-if="section === 'ssh'">
    <VpsConsole v-if="server" :server="server" @changed="refreshAfterConsole" />
        </template>

        <template v-else-if="section === 'panels'">
    <section v-if="server" class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">面板管理</h2>
          <p class="card-text">同一台服务器可登记多个面板（3x-ui / S-UI）；节点地址优先使用服务器节点地址，其次使用面板域名。</p>
        </div>
        <div class="card-actions">
          <button class="button button--small button--ghost" type="button" @click="showInstallWizard = !showInstallWizard">
            {{ showInstallWizard ? "收起安装" : "安装新面板" }}
          </button>
          <button class="button button--small button--ghost" type="button" @click="showAdoptPanel = !showAdoptPanel">
            {{ showAdoptPanel ? "收起接管" : "接管已有面板" }}
          </button>
        </div>
      </div>
    </section>

    <section v-if="showInstallWizard" class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">安装面板</h2>
          <p class="card-text">
            {{ install.panel_kind === "s-ui"
              ? "固定版本下载并校验官方 SHA256SUMS；默认使用 2095 端口与 /app 路径，仅通过 SSH 隧道访问。"
              : "固定版本下载并校验 sha256；有域名时用 Let's Encrypt DNS-01 自动签发证书并安装续期定时器。" }}
          </p>
        </div>
      </div>

      <div class="form-grid">
        <label class="field field--wide">
          <span class="field-label">面板类型</span>
          <select v-model="install.panel_kind" class="input">
            <option value="3x-ui">3x-ui</option>
            <option value="s-ui">S-UI</option>
          </select>
        </label>
        <label v-if="install.panel_kind === '3x-ui'" class="field field--wide">
          <span class="field-label">访问方式</span>
          <select v-model="install.access_mode" class="input">
            <option value="public">域名 + HTTPS（公网访问）</option>
            <option value="tunnel">仅 127.0.0.1（通过 SSH 隧道访问）</option>
          </select>
        </label>
        <p v-else class="field field--wide hint">
          S-UI 当前仅支持隧道访问：面板只监听 127.0.0.1，通过 ProxyHub 的 SSH 隧道打开。
        </p>
        <label v-if="install.panel_kind === '3x-ui' && install.access_mode === 'public'" class="field">
          <span class="field-label">面板域名</span>
          <input v-model="install.domain" class="input" placeholder="panel.example.com" />
        </label>
        <label v-if="install.panel_kind === '3x-ui' && install.access_mode === 'public'" class="field">
          <span class="field-label">证书邮箱</span>
          <input v-model="install.email" class="input" placeholder="admin@example.com" />
        </label>
        <label class="field">
          <span class="field-label">面板端口</span>
          <input v-model.number="install.panel_port" class="input" type="number" min="1" max="65535" />
        </label>
        <label class="field">
          <span class="field-label">面板用户名</span>
          <input v-model="install.panel_username" class="input" />
        </label>
        <label class="field field--wide">
          <span class="field-label">面板密码（至少 12 位）</span>
          <input v-model="install.panel_password" class="input" type="password" autocomplete="new-password" />
        </label>
      </div>

      <p v-if="install.panel_kind === '3x-ui' && install.access_mode === 'public'" class="hint">
        域名必须解析到本机且 Cloudflare 为 DNS-only（灰云）；证书 Token 取「Cloudflare DNS」页已配置的 API Token。
      </p>

      <div class="card-actions" style="margin-top: 12px">
        <button class="button button--ghost" type="button" :disabled="preflightLoading" @click="doPreflight">
          {{ preflightLoading ? "预检中…" : "执行预检" }}
        </button>
        <button class="button" type="button" :disabled="installing" @click="submitInstall">
          {{ installing ? "安装中…" : "开始安装" }}
        </button>
      </div>

      <ul v-if="preflight" class="list list--compact" style="margin-top: 12px">
        <li v-for="check in preflight.checks" :key="check.key" class="list-item">
          <span class="badge" :class="check.ok ? 'badge--ok' : check.fatal ? 'badge--error' : 'badge--warning'">
            {{ check.ok ? "通过" : check.fatal ? "阻止" : "提示" }}
          </span>
          {{ check.label }}<span v-if="check.detail" class="hint"> · {{ check.detail }}</span>
        </li>
      </ul>

      <div v-if="operation" class="node-detail" style="margin-top: 16px">
        <div class="node-section-head">
          <span class="node-section-title">安装进度</span>
          <span class="badge" :class="statusClass(operation.status)">{{ statusText(operation.status) }}</span>
        </div>
        <ul class="list list--compact">
          <li v-for="step in operation.steps" :key="step.key" class="list-item">
            <span class="badge" :class="statusClass(step.status)">{{ statusText(step.status) }}</span>
            {{ step.label }}<span v-if="step.detail" class="hint"> · {{ step.detail }}</span>
          </li>
        </ul>
        <p v-if="operation.error" class="alert alert--error">{{ operation.error }}</p>
      </div>
    </section>

    <section v-if="showAdoptPanel" class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">接管已有面板</h2>
          <p class="card-text">服务器上已经装好 3x-ui 或 S-UI 时，登记端口与凭据即可管理节点，不会重装。</p>
        </div>
      </div>
      <div class="form-grid">
        <label class="field field--wide">
          <span class="field-label">面板类型</span>
          <select v-model="adopt.kind" class="input">
            <option value="3x-ui">3x-ui</option>
            <option value="s-ui">S-UI</option>
          </select>
        </label>
        <label class="field">
          <span class="field-label">面板端口</span>
          <input v-model.number="adopt.port" class="input" type="number" min="1" max="65535" />
        </label>
        <label class="field">
          <span class="field-label">Web Base Path</span>
          <input v-model="adopt.web_base_path" class="input" placeholder="/" />
        </label>
        <label class="field">
          <span class="field-label">用户名</span>
          <input v-model="adopt.username" class="input" />
        </label>
        <label class="field">
          <span class="field-label">密码</span>
          <input v-model="adopt.password" class="input" type="password" autocomplete="current-password" />
        </label>
        <label class="field">
          <span class="field-label">面板协议</span>
          <select v-model="adopt.scheme" class="input">
            <option value="http">HTTP（面板默认）</option>
            <option value="https">HTTPS（已配置证书）</option>
          </select>
        </label>
        <label class="field field--wide">
          <span class="field-label">访问方式</span>
          <select v-model="adopt.access_mode" class="input">
            <option value="tunnel">仅 127.0.0.1（SSH 隧道）</option>
            <option value="public">域名 + HTTPS</option>
          </select>
        </label>
        <label class="field field--wide">
          <span class="field-label">面板域名（可选，用于面板 Web Domain 校验）</span>
          <input v-model="adopt.domain" class="input" placeholder="panel.example.com" />
        </label>
      </div>
      <p v-if="adopt.kind === 's-ui'" class="hint">
        S-UI 默认端口 2095、Web Path /app、HTTP；接管后可通过 SSH 隧道访问。S-UI 当前支持查看入站、导入节点和一键生成节点，入站编辑与证书扫描暂不支持。
      </p>
      <p v-else class="hint">3x-ui 默认面板是 HTTP；只有面板自身或反代已启用 HTTPS 时才选择 HTTPS。</p>
      <div class="card-actions" style="margin-top: 12px">
        <button class="button" type="button" :disabled="adopting" @click="submitAdopt">
          {{ adopting ? "验证中…" : "验证并接管" }}
        </button>
      </div>
    </section>

    <section v-if="panel" class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">面板</h2>
          <p class="card-text">
            {{ panel.kind }} {{ panel.version ?? "" }} ·
            {{ panel.scheme }}://{{ panel.domain ?? "127.0.0.1" }}:{{ panel.port }}{{ panel.web_base_path }}
          </p>
          <p class="card-text">
            节点对外地址：<span class="cell-mono">{{ server?.node_host || panel.domain || server?.host }}</span>
          </p>
        </div>
        <div class="card-actions">
          <button class="button button--small button--ghost" type="button" @click="openEditPanel">编辑入口</button>
          <button class="button button--small" type="button" :disabled="busy" @click="loginTest">登录测试</button>
          <button class="button button--small button--danger" type="button" @click="removePanel">删除登记</button>
        </div>
      </div>

      <label v-if="panels.length > 1" class="field" style="max-width: 520px; margin-top: 12px">
        <span class="field-label">当前面板</span>
        <select v-model.number="selectedPanelId" class="input" @change="loadInbounds">
          <option v-for="item in panels" :key="item.id" :value="item.id">
            {{ item.kind }} · {{ item.domain ?? item.server_id }}:{{ item.port }} · {{ statusText(item.status) }}
          </option>
        </select>
      </label>

      <div class="node-status-tabs" style="margin-top: 8px">
        <button class="node-status-tab" :class="{ 'is-active': tab === 'overview' }" type="button" @click="tab = 'overview'">概览</button>
        <button class="node-status-tab" :class="{ 'is-active': tab === 'inbounds' }" type="button" @click="tab = 'inbounds'">节点（{{ inbounds.length }}）</button>
        <button class="node-status-tab" :class="{ 'is-active': tab === 'certificates' }" type="button" @click="tab = 'certificates'">证书（{{ certificates.length }}）</button>
      </div>

      <div v-if="tab === 'overview'" style="margin-top: 16px">
        <p class="hint">
          最近登录：{{ panel.last_login_at ? new Date(panel.last_login_at).toLocaleString("zh-CN") : "从未" }} ·
          {{ panel.last_login_ok === true ? "成功" : panel.last_login_ok === false ? "失败" : "未知" }}
        </p>
        <p v-if="panel.last_error" class="alert alert--error">{{ panel.last_error }}</p>
      </div>

      <div v-if="tab === 'inbounds'" style="margin-top: 16px">
        <div class="card-actions" style="margin-bottom: 8px">
          <button class="button button--small" type="button" @click="openNodeGenerator">一键生成节点</button>
          <button v-if="panel.kind === '3x-ui'" class="button button--small button--ghost" type="button" @click="openInbound">高级新增</button>
          <button class="button button--small button--ghost" type="button" :disabled="syncingNodes" @click="syncAllNodes">
            {{ syncingNodes ? "同步中…" : "同步全部节点" }}
          </button>
          <button class="button button--small button--ghost" type="button" :disabled="cleaningNodes" @click="cleanupMissingNodes">
            {{ cleaningNodes ? "清理中…" : "清理失联节点" }}
          </button>
          <button class="button button--small button--ghost" type="button" @click="loadInbounds">刷新</button>
        </div>
        <p v-if="panel.kind === 's-ui'" class="hint">
        S-UI 支持一键生成 AnyTLS、Hysteria2、TUIC、VLESS Reality、VLESS WebSocket TLS、VLESS WS + Cloudflare CDN 和 Shadowsocks；“高级新增”和入站编辑/启停暂不支持，删除已支持。
        </p>
        <p v-if="!inbounds.length" class="hint">面板中还没有入站节点。</p>
        <table v-else class="table">
          <thead>
            <tr><th>备注</th><th>协议</th><th>端口</th><th>客户端</th><th>流量</th><th>状态</th><th></th></tr>
          </thead>
          <tbody>
            <tr v-for="inbound in inbounds" :key="inbound.id">
              <td>{{ inbound.remark }}</td>
              <td>{{ inbound.protocol }}</td>
              <td>{{ inbound.port }}</td>
              <td>{{ inbound.client_count }}</td>
              <td>{{ formatBytes(inbound.up, inbound.down) }}</td>
              <td><span class="badge" :class="inbound.enabled ? 'badge--ok' : 'badge--muted'">{{ inbound.enabled ? "启用" : "停用" }}</span></td>
              <td class="row-actions">
                <button v-if="panel.kind === '3x-ui'" class="button button--small button--ghost" type="button" @click="openEditInbound(inbound)">编辑</button>
                <button v-if="panel.kind === '3x-ui'" class="button button--small button--ghost" type="button" @click="toggle(inbound)">
                  {{ inbound.enabled ? "停用" : "启用" }}
                </button>
                <button
                  class="button button--small button--ghost"
                  type="button"
                  :disabled="importingInboundId !== null || !canImportInbound(inbound)"
                  :title="canImportInbound(inbound) ? '导入到节点管理' : '该协议暂不支持导入节点管理'"
                  @click="importToNodeManager(inbound)"
                >
                  {{ importingInboundId === inbound.id ? "导入中…" : "导入到节点管理" }}
                </button>
                <button class="button button--small button--danger" type="button" @click="openDelete(inbound)">删除</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="tab === 'certificates'" style="margin-top: 16px">
        <div class="card-actions" style="margin-bottom: 8px">
          <button
            class="button button--small"
            type="button"
            :disabled="scanningCertificate"
            @click="scanExistingCertificate"
          >
            {{ scanningCertificate ? "扫描中…" : "扫描现有证书" }}
          </button>
          <button class="button button--small button--ghost" type="button" @click="loadServer">刷新</button>
        </div>
        <p v-if="panel.kind === 's-ui'" class="hint">
          会扫描服务器上已有的证书（ProxyHub 证书目录、acme.sh、Certbot）。发现多张证书时，请先在面板编辑中填写域名，或在生成节点时指定 SNI。
        </p>
        <p v-if="!certificates.length" class="hint">还没有证书记录。</p>
        <table v-else class="table">
          <thead><tr><th>域名</th><th>来源</th><th>状态</th><th>到期时间</th><th>剩余</th><th>续期</th><th></th></tr></thead>
          <tbody>
            <tr v-for="cert in certificates" :key="cert.id">
              <td>
                <span class="cell-mono">{{ cert.domain }}</span>
                <div class="cell-sub cell-mono">{{ cert.cert_path }}</div>
              </td>
              <td>{{ providerText(cert) }}</td>
              <td><span class="badge" :class="statusClass(cert.status)">{{ statusText(cert.status) }}</span></td>
              <td>{{ cert.not_after ? new Date(cert.not_after).toLocaleString("zh-CN") : "-" }}</td>
              <td>{{ cert.days_remaining != null ? `${cert.days_remaining} 天` : "-" }}</td>
              <td>
                <span class="badge" :class="cert.auto_renew ? 'badge--ok' : 'badge--muted'">
                  {{ cert.auto_renew ? "ProxyHub 自动" : "外部维护" }}
                </span>
              </td>
              <td class="row-actions">
                <button v-if="cert.auto_renew" class="button button--small" type="button" @click="renew(cert)">
                  立即续期
                </button>
                <span v-else class="hint">不代续期</span>
              </td>
            </tr>
          </tbody>
        </table>
        <p class="hint">
          扫描只读取现有证书路径和公开信息，不复制私钥。外部证书由原工具续期，
          ProxyHub 只负责展示和到期提醒。
        </p>
      </div>

    </section>
        </template>

        <template v-else-if="section === 'operations'">
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">操作记录</h2>
          <p class="card-text">SSH 命令、文件上传、面板安装与证书任务的执行结果统一记录在这里。</p>
        </div>
        <button class="button button--small button--ghost" type="button" @click="loadServer">刷新</button>
      </div>
      <p v-if="!operations.length" class="hint" style="margin-top: 16px">暂无操作记录。</p>
      <ul v-else class="list list--compact" style="margin-top: 16px">
        <li v-for="item in operations" :key="item.id" class="list-item">
          <span class="badge" :class="statusClass(item.status)">{{ statusText(item.status) }}</span>
          #{{ item.id }} {{ item.action }}
          <span class="hint">
            · {{ item.created_at ? new Date(item.created_at).toLocaleString("zh-CN") : "" }}
            <span v-if="item.duration_ms != null"> · {{ (item.duration_ms / 1000).toFixed(1) }}s</span>
          </span>
          <div v-if="item.error" class="cell-sub--error">{{ item.error }}</div>
        </li>
      </ul>
    </section>
        </template>
      </div>
    </div>

    <AppModal :open="showEditServer" title="编辑服务器连接" @close="showEditServer = false">
      <div class="form-grid">
        <label class="field">
          <span class="field-label">名称</span>
          <input v-model="editServer.name" class="input" />
        </label>
        <label class="field">
          <span class="field-label">主机地址</span>
          <input v-model="editServer.host" class="input" />
        </label>
        <label class="field">
          <span class="field-label">节点对外地址（可选）</span>
          <input v-model="editServer.node_host" class="input" placeholder="留空则使用面板域名或主机地址" />
        </label>
        <label class="field">
          <span class="field-label">SSH 端口</span>
          <input v-model.number="editServer.ssh_port" class="input" type="number" min="1" max="65535" />
        </label>
        <label class="field">
          <span class="field-label">SSH 用户</span>
          <input v-model="editServer.ssh_user" class="input" />
        </label>
        <label class="field field--wide">
          <span class="field-label">认证方式</span>
          <select v-model="editServer.auth_method" class="input">
            <option value="password">密码</option>
            <option value="key">私钥</option>
          </select>
        </label>
        <label v-if="editServer.auth_method === 'password'" class="field field--wide">
          <span class="field-label">新 SSH 密码（留空表示不修改）</span>
          <input v-model="editServer.password" class="input" type="password" autocomplete="new-password" />
        </label>
        <label v-else class="field field--wide">
          <span class="field-label">新 SSH 私钥（留空表示不修改）</span>
          <textarea v-model="editServer.private_key" class="textarea" rows="6" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
        </label>
        <label class="field field--checkbox field--wide">
          <input v-model="editServer.proxy_enabled" type="checkbox" />
          通过本地 SOCKS5 / HTTP 代理连接 SSH
        </label>
        <template v-if="editServer.proxy_enabled">
          <label class="field">
            <span class="field-label">代理类型</span>
            <select v-model="editServer.proxy_type" class="input">
              <option value="socks5">SOCKS5</option>
              <option value="http">HTTP CONNECT</option>
            </select>
          </label>
          <label class="field">
            <span class="field-label">代理端口</span>
            <input v-model.number="editServer.proxy_port" class="input" type="number" min="1" max="65535" placeholder="7890" />
          </label>
          <label class="field field--wide">
            <span class="field-label">代理地址</span>
            <input v-model="editServer.proxy_host" class="input" placeholder="127.0.0.1 或 host.docker.internal" />
          </label>
          <label class="field">
            <span class="field-label">代理用户名（可选）</span>
            <input v-model="editServer.proxy_username" class="input" autocomplete="off" />
          </label>
          <label class="field">
            <span class="field-label">代理密码（{{ server?.proxy_password_configured ? "已保存，留空不修改" : "可选" }}）</span>
            <input v-model="editServer.proxy_password" class="input" type="password" autocomplete="new-password" />
          </label>
        </template>
        <label class="field field--wide">
          <span class="field-label">备注</span>
          <input v-model="editServer.remark" class="input" placeholder="可选" />
        </label>
      </div>
      <p class="hint">
        用户名和密码会加密保存在服务器端，终端与上传会自动复用；修改主机地址会清除旧主机指纹，需要重新探活。
        节点对外地址只用于分享链接，不会影响 SSH 连接。
      </p>
      <p v-if="editServer.proxy_enabled" class="hint">
        代理只用于 SSH、面板隧道和文件传输。ProxyHub 运行在 Docker 时，127.0.0.1 指容器自身：
        代理需允许局域网连接；Docker Desktop 可填 host.docker.internal，Linux 请填宿主机网关或可访问的局域网地址。
      </p>

      <template #footer>
        <button class="button button--ghost" type="button" @click="showEditServer = false">取消</button>
        <button class="button" type="button" :disabled="editServerSaving" @click="submitEditServer">
          {{ editServerSaving ? "保存中…" : "保存" }}
        </button>
      </template>
    </AppModal>

    <AppModal :open="showEditPanel" title="编辑面板入口" @close="showEditPanel = false">
      <div class="form-grid">
        <label class="field">
          <span class="field-label">面板协议</span>
          <select v-model="editPanel.scheme" class="input">
            <option value="https">HTTPS</option>
            <option value="http">HTTP</option>
          </select>
        </label>
        <label class="field">
          <span class="field-label">访问方式</span>
          <select v-model="editPanel.access_mode" class="input">
            <option value="public">域名 + HTTPS（公网）</option>
            <option value="tunnel">仅 127.0.0.1（SSH 隧道）</option>
          </select>
        </label>
        <label class="field field--wide">
          <span class="field-label">面板域名</span>
          <input v-model="editPanel.domain" class="input" placeholder="panel.example.com" />
        </label>
      </div>
      <p class="hint">
        面板域名同时作为节点默认对外地址。修改后点击“同步全部节点”，可把已关联节点的地址统一更新到新域名。
      </p>
      <template #footer>
        <button class="button button--ghost" type="button" @click="showEditPanel = false">取消</button>
        <button class="button" type="button" :disabled="editPanelSaving" @click="submitEditPanel">
          {{ editPanelSaving ? "保存中…" : "保存" }}
        </button>
      </template>
    </AppModal>

    <AppModal :open="showNodeGenerator" title="一键生成节点" max-width="760px" @close="showNodeGenerator = false">
      <p v-if="generatorLoading" class="hint">正在读取可用模板…</p>
      <div v-else class="form-grid">
        <label class="field field--wide">
          <span class="field-label">生成模板</span>
          <select v-model="generatorForm.preset" class="input">
            <option value="auto">智能选择（本地规则优先，必要时调用 DeepSeek）</option>
            <option value="ai" :disabled="!generatorOptions?.ai_configured">
              DeepSeek 自定义{{ generatorOptions?.ai_configured ? "" : "（未配置 API Key）" }}
            </option>
            <option
              v-for="item in generatorOptions?.presets ?? []"
              :key="item.id"
              :value="item.id"
              :disabled="!item.available"
            >
              {{ item.label }}{{ item.available ? "" : "（当前面板不支持）" }}
            </option>
          </select>
        </label>
        <p v-if="selectedGeneratorPreset" class="hint field--wide">
          {{ selectedGeneratorPreset.description }}
          <span v-if="selectedGeneratorPreset.reason"> {{ selectedGeneratorPreset.reason }}</span>
        </p>
        <label v-if="generatorForm.preset === 'auto' || generatorForm.preset === 'ai'" class="field field--wide">
          <span class="field-label">补充要求（可选）</span>
          <textarea
            v-model="generatorForm.prompt"
            class="textarea"
            rows="3"
            placeholder="例如：生成一个 VLESS Reality 节点，伪装 apple.com，端口自动分配"
          ></textarea>
        </label>
        <label class="field">
          <span class="field-label">备注（留空自动生成）</span>
          <input v-model="generatorForm.remark" class="input" placeholder="例如 hk-vless-auto" />
        </label>
        <label class="field">
          <span class="field-label">端口（留空自动分配）</span>
          <input v-model.number="generatorForm.port" class="input" type="number" min="1" max="65535" placeholder="自动" />
        </label>
        <label
          v-if="generatorForm.preset === 'auto' || generatorForm.preset === 'ai' || generatorForm.preset === 'vless-reality'"
          class="field field--wide"
        >
          <span class="field-label">Reality 伪装域名（可选）</span>
          <input
            v-model="generatorForm.sni"
            class="input"
            placeholder="留空时优先使用已绑定的混淆网页域名"
          />
          <span class="form-section-hint">
            已部署混淆网页时留空即可使用项目域名；不要继续填写与服务器出口不一致的大厂域名。
          </span>
        </label>
        <label class="field field--checkbox field--wide">
          <input v-model="generatorForm.importToNodes" type="checkbox" />
          <span>生成后自动导入节点管理</span>
        </label>
        <p v-if="generatorForm.preset === 'ai' && !generatorOptions?.ai_configured" class="alert alert--error field--wide">
          未配置 DeepSeek API Key；本地模板仍可正常使用。请前往
          <RouterLink to="/settings">系统设置</RouterLink>
          配置 API Key，或由部署环境提供 PROXYHUB_DEEPSEEK_API_KEY。
        </p>
        <p v-if="generatorError" class="alert alert--error field--wide">{{ generatorError }}</p>
        <p v-if="panel.kind === 's-ui'" class="hint field--wide">
          AnyTLS、Hysteria2、TUIC 和 VLESS TLS 会复用 S-UI 现有 TLS；没有时自动使用 ProxyHub 的共享证书创建。Hysteria2/TUIC 使用 UDP，请放行对应端口。Cloudflare CDN 模板会自动生成 WebSocket 路径，客户端连接 CDN 域名，源站默认监听 8443（也可用 2053/2083/2087/2096），需在 Cloudflare 开启代理并使用 Full (strict) SSL。AI 仅选择受控模板，不接触 SSH 或面板凭据。
        </p>
        <p v-else class="hint field--wide">
          AnyTLS/TUIC 需要 S-UI 或 sing-box 核心，当前 3x-ui 不会伪造生成。AI 仅选择受控模板，不接触 SSH 或面板凭据。
        </p>
      </div>

      <template #footer>
        <button class="button button--ghost" type="button" @click="showNodeGenerator = false">取消</button>
        <button class="button" type="button" :disabled="generatorLoading || generatorSaving" @click="submitNodeGenerator">
          {{ generatorSaving ? "生成中…" : "生成并创建" }}
        </button>
      </template>
    </AppModal>

    <AppModal :open="generatedResult !== null" title="节点已生成" max-width="760px" @close="generatedResult = null">
      <div v-if="generatedResult" class="form-grid">
        <p class="field--wide">
          <strong>{{ generatedResult.remark }}</strong> · {{ generatedResult.protocol }} / {{ generatedResult.port }} ·
          {{ generatedResult.source === "deepseek" ? "DeepSeek 规划" : "本地规则" }}
        </p>
        <label v-if="generatedResult.share_links.length" class="field field--wide">
          <span class="field-label">分享链接（包含客户端凭据，请妥善保管）</span>
          <textarea class="textarea" rows="4" readonly :value="generatedResult.share_links[0]"></textarea>
        </label>
        <div v-if="generatedResult.share_links.length" class="card-actions field--wide">
          <button class="button button--small button--ghost" type="button" @click="copyGeneratedLink">复制链接</button>
        </div>
        <p v-if="generatedResult.import_result" class="hint field--wide">
          节点导入：新增 {{ generatedResult.import_result.added }} 个，重复
          {{ generatedResult.import_result.duplicate }} 个，失败 {{ generatedResult.import_result.failed }} 个。
        </p>
        <ul v-if="generatedResult.notes.length" class="list field--wide">
          <li v-for="note in generatedResult.notes" :key="note">{{ note }}</li>
        </ul>
        <p v-if="generatorError" class="alert alert--error field--wide">{{ generatorError }}</p>
      </div>

      <template #footer>
        <button class="button" type="button" @click="generatedResult = null">完成</button>
      </template>
    </AppModal>

    <AppModal :open="showInbound" :title="editingInboundId === null ? '新增入站节点' : '编辑入站节点'" max-width="760px" @close="showInbound = false">
      <div class="form-grid">
        <label class="field">
          <span class="field-label">协议</span>
          <select v-model="inboundForm.protocol" class="input" @change="fillTemplate">
            <option value="vless">VLESS</option>
            <option value="vmess">VMess</option>
            <option value="trojan">Trojan</option>
            <option value="shadowsocks">Shadowsocks</option>
          </select>
        </label>
        <label class="field">
          <span class="field-label">端口</span>
          <input v-model.number="inboundForm.port" class="input" type="number" min="1" max="65535" />
        </label>
        <label class="field">
          <span class="field-label">备注（唯一，删除时需输入）</span>
          <input v-model="inboundForm.remark" class="input" placeholder="例如 hk-vless-443" />
        </label>
        <label class="field">
          <span class="field-label">监听地址</span>
          <input v-model="inboundForm.listen" class="input" placeholder="留空表示全部" />
        </label>
        <label class="field field--wide">
          <span class="field-label">settings（JSON）</span>
          <textarea v-model="inboundForm.settingsText" class="textarea" rows="7" spellcheck="false"></textarea>
        </label>
        <label class="field field--wide">
          <span class="field-label">streamSettings（JSON）</span>
          <textarea v-model="inboundForm.streamText" class="textarea" rows="6" spellcheck="false"></textarea>
        </label>
        <label class="field field--wide">
          <span class="field-label">sniffing（JSON）</span>
          <textarea v-model="inboundForm.sniffingText" class="textarea" rows="4" spellcheck="false"></textarea>
        </label>
        <label class="field field--checkbox field--wide">
          <input v-model="inboundForm.enable" type="checkbox" />
          <span>创建后立即启用</span>
        </label>
      </div>
      <p class="hint">默认模板已生成随机 UUID/密码，可按需修改；Reality 等高级参数直接编辑 JSON。</p>

      <template #footer>
        <button class="button button--ghost" type="button" @click="showInbound = false">取消</button>
        <button class="button" type="button" :disabled="inboundSaving" @click="submitInbound">
          {{ inboundSaving ? "提交中…" : editingInboundId === null ? "创建" : "保存" }}
        </button>
      </template>
    </AppModal>

    <AppModal :open="deleteTarget !== null" title="删除入站节点" @close="deleteTarget = null">
      <p>
        即将删除 <strong>{{ deleteTarget?.remark }}</strong>（{{ deleteTarget?.protocol }} / {{ deleteTarget?.port }}）。
        请先确认没有客户端正在使用。
      </p>
      <label class="field field--wide">
        <span class="field-label">输入节点备注以确认</span>
        <input v-model="deleteConfirm" class="input" :placeholder="deleteTarget?.remark" />
      </label>

      <template #footer>
        <button class="button button--ghost" type="button" @click="deleteTarget = null">取消</button>
        <button
          class="button button--danger"
          type="button"
          :disabled="deleting || deleteConfirm.trim() !== deleteTarget?.remark"
          @click="confirmDelete"
        >
          {{ deleting ? "删除中…" : "确认删除" }}
        </button>
      </template>
    </AppModal>
  </div>
</template>

<style scoped>
.vps-workspace {
  align-items: start;
  display: grid;
  gap: 18px;
  grid-template-columns: 232px minmax(0, 1fr);
}

.vps-workspace__main {
  display: flex;
  flex-direction: column;
  gap: 18px;
  min-width: 0;
}

.vps-subnav {
  background: var(--color-surface);
  border: 1px solid var(--color-border);
  border-radius: var(--radius);
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 14px;
  position: sticky;
  top: 18px;
}

.vps-subnav__profile {
  align-items: flex-start;
  border-bottom: 1px solid var(--color-border);
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding-bottom: 12px;
}

.vps-subnav__eyebrow {
  color: var(--color-text-muted);
  font-size: 11px;
  letter-spacing: 0.08em;
}

.vps-subnav__name {
  font-size: 15px;
  line-height: 1.3;
}

.vps-subnav__addr {
  color: var(--color-text-muted);
  font-size: 11px;
  overflow-wrap: anywhere;
}

.vps-subnav__menu {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.vps-subnav__item {
  align-items: center;
  background: transparent;
  border: 1px solid transparent;
  border-radius: 8px;
  color: var(--color-text-muted);
  cursor: pointer;
  display: flex;
  font-size: 13px;
  gap: 9px;
  padding: 9px 10px;
  text-align: left;
  width: 100%;
}

.vps-subnav__item:hover {
  background: #f4f6fa;
  color: var(--color-text);
}

.vps-subnav__item.is-active {
  background: #eaf1ff;
  border-color: #cddcfb;
  color: var(--color-primary);
  font-weight: 600;
}

.vps-subnav__icon {
  font-size: 15px;
  text-align: center;
  width: 18px;
}

.vps-subnav__label {
  flex: 1;
}

.vps-subnav__count {
  background: rgba(47, 111, 237, 0.08);
  border-radius: 999px;
  color: inherit;
  font-size: 11px;
  line-height: 1;
  padding: 3px 7px;
}

.vps-subnav__actions {
  border-top: 1px solid var(--color-border);
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding-top: 12px;
}

.vps-subnav__actions .button {
  justify-content: center;
}

@media (max-width: 1100px) {
  .vps-workspace {
    grid-template-columns: 1fr;
  }

  .vps-subnav {
    position: static;
  }

  .vps-subnav__menu {
    display: grid;
    gap: 4px;
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .vps-subnav__actions {
    flex-direction: row;
  }
}

@media (max-width: 640px) {
  .vps-subnav__menu {
    grid-template-columns: 1fr;
  }
}
</style>

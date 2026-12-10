<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from "vue";

import {
  deployCamouflageSite,
  listCamouflageSites,
  redeployCamouflageSite,
  removeCamouflageSite,
  verifyCamouflageSite,
  type CamouflageSite,
  type CamouflageSiteLaunch,
  type CamouflageSiteUpdate,
  type CamouflageVerification,
} from "@/api/camouflage";
import { describeError } from "@/api/client";
import {
  getOperation,
  listCertificates,
  listInbounds,
  listPanels,
  listServers,
  type Inbound,
  type VpsCertificate,
  type VpsOperation,
  type VpsPanel,
  type VpsServer,
} from "@/api/vps";
import AppModal from "@/components/AppModal.vue";

interface RealityOption {
  key: string;
  panelId: number;
  panelLabel: string;
  inbound: Inbound;
}

const servers = ref<VpsServer[]>([]);
const sites = ref<CamouflageSite[]>([]);
const loading = ref(false);
const errorMessage = ref("");
const notice = ref("");

const showDeploy = ref(false);
const editingSite = ref<CamouflageSite | null>(null);
const submitting = ref(false);
const serverContextLoading = ref(false);
const realityLoading = ref(false);
const serverCertificates = ref<VpsCertificate[]>([]);
const serverPanels = ref<VpsPanel[]>([]);
const inboundsByPanel = ref<Record<number, Inbound[]>>({});
let metadataRequestId = 0;
let realityRequestId = 0;

const verifyTarget = ref<CamouflageSite | null>(null);
const verifyingId = ref<number | null>(null);
const removingId = ref<number | null>(null);

const form = reactive({
  server_id: 0,
  certificate_id: 0,
  local_port: 8443,
  site_title: "山间来信",
  site_description: "记录阅读、行走与日常观察。",
  bind_reality: true,
  reality_key: "",
});

const eligibleCertificates = computed(() =>
  serverCertificates.value.filter(
    (certificate) =>
      certificate.provider !== "external" &&
      certificate.auto_renew &&
      certificate.status !== "expired",
  ),
);

const selectedCertificate = computed(
  () =>
    eligibleCertificates.value.find(
      (certificate) => certificate.id === form.certificate_id,
    ) ?? null,
);

const realityOptions = computed<RealityOption[]>(() => {
  const options: RealityOption[] = [];
  for (const panel of serverPanels.value) {
    if (panel.kind !== "3x-ui") continue;
    for (const inbound of inboundsByPanel.value[panel.id] ?? []) {
      const security = String(inbound.stream_settings.security ?? "").toLowerCase();
      if (inbound.protocol !== "vless" || security !== "reality") continue;
      options.push({
        key: `${panel.id}:${inbound.id}`,
        panelId: panel.id,
        panelLabel: panel.domain || `面板 ${panel.id}`,
        inbound,
      });
    }
  }
  return options;
});

const selectedReality = computed(
  () => realityOptions.value.find((item) => item.key === form.reality_key) ?? null,
);

const activeCount = computed(
  () => sites.value.filter((site) => site.status === "active").length,
);
const boundCount = computed(
  () => sites.value.filter((site) => site.reality_bound).length,
);
const healthyCount = computed(
  () =>
    sites.value.filter((site) => {
      const verification = siteVerification(site);
      return site.status === "active" && verification?.ok === true;
    }).length,
);

const canSubmit = computed(
  () =>
    form.server_id > 0 &&
    selectedCertificate.value !== null &&
    form.site_title.trim().length > 0 &&
    form.site_description.trim().length > 0 &&
    (!form.bind_reality || selectedReality.value !== null),
);

function siteVerification(site: CamouflageSite): CamouflageVerification | null {
  const value = site.verification as Partial<CamouflageVerification>;
  return Array.isArray(value.checks) ? (value as CamouflageVerification) : null;
}

function statusText(status: string): string {
  if (status === "active") return "运行中";
  if (status === "pending") return "处理中";
  if (status === "failed") return "异常";
  return status;
}

function statusClass(status: string): string {
  if (status === "active") return "badge--ok";
  if (status === "pending") return "badge--warning";
  if (status === "failed") return "badge--error";
  return "badge--muted";
}

function certificateStatusText(status: string): string {
  if (status === "active") return "有效";
  if (status === "expiring") return "临期";
  if (status === "expired") return "已过期";
  if (status === "pending") return "待检查";
  if (status === "failed") return "异常";
  return status;
}

function formatTime(value: string | null): string {
  if (!value) return "尚未实测";
  return new Date(value).toLocaleString("zh-CN");
}

function operationStepText(operation: VpsOperation): string {
  const running = [...operation.steps]
    .reverse()
    .find((step) => step.status === "running");
  return running?.label ?? "正在执行";
}

async function load(): Promise<void> {
  loading.value = true;
  errorMessage.value = "";
  try {
    const [serverPage, siteRows] = await Promise.all([
      listServers(1, 100),
      listCamouflageSites(),
    ]);
    servers.value = serverPage.items;
    sites.value = siteRows;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    loading.value = false;
  }
}

async function loadServerMetadata(serverId: number): Promise<void> {
  const requestId = ++metadataRequestId;
  realityRequestId += 1;
  realityLoading.value = false;
  serverContextLoading.value = true;
  serverCertificates.value = [];
  serverPanels.value = [];
  inboundsByPanel.value = {};
  try {
    const [certificates, panels] = await Promise.all([
      listCertificates(serverId),
      listPanels(serverId),
    ]);
    if (requestId === metadataRequestId) {
      serverCertificates.value = certificates;
      serverPanels.value = panels;
    }
  } catch (error) {
    if (requestId === metadataRequestId) {
      errorMessage.value = describeError(error);
    }
  } finally {
    if (requestId === metadataRequestId) {
      serverContextLoading.value = false;
    }
  }
}

async function loadRealityInbounds(): Promise<void> {
  const requestId = ++realityRequestId;
  const panels = [...serverPanels.value];
  realityLoading.value = true;
  try {
    const entries = await Promise.all(
      panels
        .filter((panel) => panel.kind === "3x-ui")
        .map(async (panel) => {
          try {
            return [panel.id, await listInbounds(panel.id)] as const;
          } catch {
            return [panel.id, [] as Inbound[]] as const;
          }
        }),
    );
    if (requestId !== realityRequestId) return;
    inboundsByPanel.value = Object.fromEntries(entries);
    if (!realityOptions.value.length) {
      if (!editingSite.value?.reality_bound) {
        form.bind_reality = false;
      }
      form.reality_key = "";
    } else if (form.bind_reality && !form.reality_key) {
      form.reality_key = realityOptions.value[0]?.key ?? "";
    }
  } finally {
    if (requestId === realityRequestId) {
      realityLoading.value = false;
    }
  }
}

async function openDeploy(site: CamouflageSite | null = null): Promise<void> {
  editingSite.value = site;
  errorMessage.value = "";
  notice.value = "";
  const preferredServerId = site?.server_id ?? form.server_id;
  const serverId = preferredServerId || servers.value[0]?.id || 0;
  Object.assign(form, {
    server_id: serverId,
    certificate_id: site?.certificate_id ?? 0,
    local_port: site?.local_port ?? 8443,
    site_title: site?.site_title ?? "山间来信",
    site_description: site?.site_description ?? "记录阅读、行走与日常观察。",
    bind_reality: site ? site.reality_inbound_id !== null : true,
    reality_key: "",
  });
  showDeploy.value = true;
  if (!serverId) return;
  await loadServerMetadata(serverId);
  if (site) {
    form.certificate_id = site.certificate_id;
    if (site.panel_id && site.reality_inbound_id) {
      form.reality_key = `${site.panel_id}:${site.reality_inbound_id}`;
    }
  } else if (!form.certificate_id) {
    form.certificate_id = eligibleCertificates.value[0]?.id ?? 0;
  }
  void loadRealityInbounds();
}

async function changeServer(): Promise<void> {
  form.certificate_id = 0;
  form.reality_key = "";
  form.bind_reality = true;
  await loadServerMetadata(form.server_id);
  form.certificate_id = eligibleCertificates.value[0]?.id ?? 0;
  void loadRealityInbounds();
}

watch(
  () => form.bind_reality,
  (enabled) => {
    if (enabled && !form.reality_key) {
      form.reality_key = realityOptions.value[0]?.key ?? "";
    }
  },
);

async function waitForOperation(operationId: number): Promise<VpsOperation> {
  for (let attempt = 0; attempt < 360; attempt += 1) {
    const current = await getOperation(operationId);
    if (current.status !== "running") return current;
    if (attempt === 0) notice.value = operationStepText(current);
    await new Promise((resolve) => window.setTimeout(resolve, 2000));
  }
  throw new Error("任务仍在后台执行，请稍后刷新");
}

async function submitDeploy(): Promise<void> {
  if (!canSubmit.value) return;
  submitting.value = true;
  errorMessage.value = "";
  notice.value = "正在创建部署任务";
  try {
    const reality = selectedReality.value;
    const common = {
      local_port: Number(form.local_port),
      site_title: form.site_title.trim(),
      site_description: form.site_description.trim(),
      panel_id: form.bind_reality ? reality?.panelId ?? null : null,
      reality_inbound_id: form.bind_reality ? reality?.inbound.id ?? null : null,
      bind_reality: form.bind_reality,
    };
    const accepted = editingSite.value
      ? await redeployCamouflageSite(
          editingSite.value.id,
          common as CamouflageSiteUpdate,
        )
      : await deployCamouflageSite({
          server_id: form.server_id,
          certificate_id: form.certificate_id,
          ...common,
        } as CamouflageSiteLaunch);
    notice.value = "任务已提交，正在部署";
    const operation = await waitForOperation(accepted.operation_id);
    if (operation.status === "failed") {
      errorMessage.value = operation.error ?? "混淆网页部署失败";
    } else {
      showDeploy.value = false;
      notice.value = form.bind_reality
        ? "混淆网页已部署，Reality 回落与节点 SNI 已同步。"
        : "混淆网页已部署；尚未绑定 Reality。";
    }
    await load();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    submitting.value = false;
  }
}

async function verifySite(site: CamouflageSite): Promise<void> {
  verifyingId.value = site.id;
  errorMessage.value = "";
  notice.value = "正在从本机与公网实测";
  try {
    const result = await verifyCamouflageSite(site.id);
    verifyTarget.value = {
      ...site,
      verification: result,
      response_status: result.local_https_status,
      public_ip: result.public_ip,
      resolved_ips: result.resolved_ips,
      last_verified_at: result.checked_at,
    };
    notice.value = result.ok
      ? "实测通过：本机证书、网页和 Reality 回落一致。"
      : "实测完成，部分检查未通过。";
    await load();
    const refreshed = sites.value.find((item) => item.id === site.id);
    if (refreshed) verifyTarget.value = refreshed;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    verifyingId.value = null;
  }
}

function showChecks(site: CamouflageSite): void {
  verifyTarget.value = site;
}

async function removeSite(site: CamouflageSite): Promise<void> {
  if (
    !window.confirm(
      `确定移除 ${site.domain} 的混淆网页配置？Reality 入站不会被删除，也不会自动恢复原目标或 SNI。`,
    )
  ) {
    return;
  }
  removingId.value = site.id;
  errorMessage.value = "";
  try {
    const accepted = await removeCamouflageSite(site.id);
    const operation = await waitForOperation(accepted.operation_id);
    if (operation.status === "failed") {
      throw new Error(operation.error ?? "移除失败");
    }
    notice.value = "混淆网页配置已移除。";
    await load();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    removingId.value = null;
  }
}

onMounted(load);
</script>

<template>
  <div class="page">
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">混淆网页</h2>
          <p class="card-text">
            站点直接引用项目统一证书，由现有续期任务更新；Reality 回落只连接本机 Nginx。
          </p>
        </div>
        <div class="card-actions">
          <button class="button button--ghost" type="button" :disabled="loading" @click="load">
            {{ loading ? "刷新中…" : "刷新" }}
          </button>
          <button class="button" type="button" @click="openDeploy()">部署站点</button>
        </div>
      </div>

      <p v-if="errorMessage" class="alert alert--error">{{ errorMessage }}</p>
      <p v-if="notice" class="alert alert--info">{{ notice }}</p>

      <dl class="stats">
        <div class="stat">
          <dt>站点总数</dt>
          <dd>{{ sites.length }}</dd>
        </div>
        <div class="stat">
          <dt>运行中</dt>
          <dd>{{ activeCount }}</dd>
        </div>
        <div class="stat">
          <dt>已绑定 Reality</dt>
          <dd>{{ boundCount }}</dd>
        </div>
        <div class="stat">
          <dt>最近实测通过</dt>
          <dd>{{ healthyCount }}</dd>
        </div>
      </dl>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">站点状态</h2>
          <p class="card-text">响应码、证书指纹、DNS 地址和 Reality 目标均来自最近一次实测。</p>
        </div>
      </div>

      <p v-if="!loading && !sites.length" class="hint">
        尚未部署混淆网页。先准备项目托管证书，再部署本机站点。
      </p>

      <div v-else class="table-wrap">
        <table class="table camouflage-table">
          <thead>
            <tr>
              <th scope="col">域名 / 服务器</th>
              <th scope="col">项目证书</th>
              <th scope="col">本机目标</th>
              <th scope="col">Reality</th>
              <th scope="col">最近实测</th>
              <th scope="col">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="site in sites" :key="site.id">
              <td>
                <div class="cell-title">{{ site.domain }}</div>
                <div class="cell-sub">{{ site.server_name }} · {{ site.server_host }}</div>
                <span class="badge" :class="statusClass(site.status)">
                  {{ statusText(site.status) }}
                </span>
              </td>
              <td>
                <div>
                  <span class="badge" :class="site.certificate_auto_renew ? 'badge--ok' : 'badge--error'">
                    {{ certificateStatusText(site.certificate_status) }}
                  </span>
                </div>
                <div class="cell-sub">
                  {{ site.certificate_auto_renew ? "自动续期" : "未启用续期" }}
                </div>
              </td>
              <td>
                <div class="cell-mono">127.0.0.1:{{ site.local_port }}</div>
                <div class="cell-sub">{{ site.root_dir }}</div>
              </td>
              <td>
                <span class="badge" :class="site.reality_bound ? 'badge--ok' : 'badge--muted'">
                  {{ site.reality_bound ? "已绑定" : "未绑定" }}
                </span>
                <div v-if="site.reality_inbound_id" class="cell-sub">
                  入站 #{{ site.reality_inbound_id }}
                </div>
              </td>
              <td>
                <div class="camouflage-response">
                  <span class="badge" :class="statusClass(site.status)">
                    {{ statusText(site.status) }}
                  </span>
                  <span v-if="site.response_status">HTTP {{ site.response_status }}</span>
                  <span v-else>尚无响应</span>
                </div>
                <div class="cell-sub">{{ formatTime(site.last_verified_at) }}</div>
                <div v-if="site.last_error" class="cell-sub cell-sub--error">
                  {{ site.last_error }}
                </div>
              </td>
              <td>
                <div class="row-actions">
                  <button
                    class="button button--small button--ghost"
                    type="button"
                    :disabled="verifyingId === site.id"
                    @click="verifySite(site)"
                  >
                    {{ verifyingId === site.id ? "实测中…" : "实测" }}
                  </button>
                  <button
                    v-if="siteVerification(site)"
                    class="button button--small button--ghost"
                    type="button"
                    @click="showChecks(site)"
                  >
                    检查结果
                  </button>
                  <button class="button button--small button--ghost" type="button" @click="openDeploy(site)">
                    编辑
                  </button>
                  <button
                    class="button button--small button--danger"
                    type="button"
                    :disabled="removingId === site.id"
                    @click="removeSite(site)"
                  >
                    {{ removingId === site.id ? "移除中…" : "移除" }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <AppModal
      :open="showDeploy"
      :title="editingSite ? `编辑 ${editingSite.domain}` : '部署混淆网页'"
      max-width="760px"
      @close="showDeploy = false"
    >
      <div class="form-grid">
        <label class="field">
          <span class="field-label">服务器</span>
          <select
            v-model.number="form.server_id"
            class="input"
            :disabled="editingSite !== null"
            @change="changeServer"
          >
            <option :value="0" disabled>请选择服务器</option>
            <option v-for="server in servers" :key="server.id" :value="server.id">
              {{ server.name }} · {{ server.host }}
            </option>
          </select>
        </label>

        <label class="field">
          <span class="field-label">项目统一证书</span>
          <select
            v-model.number="form.certificate_id"
            class="input"
            :disabled="editingSite !== null || serverContextLoading"
          >
            <option :value="0" disabled>请选择自动续期证书</option>
            <option v-for="certificate in eligibleCertificates" :key="certificate.id" :value="certificate.id">
              {{ certificate.domain }} · {{ certificateStatusText(certificate.status) }}
            </option>
          </select>
        </label>

        <div class="field">
          <span class="field-label">站点域名</span>
          <div class="mono-block">{{ selectedCertificate?.domain ?? "选择证书后确定" }}</div>
        </div>

        <label class="field">
          <span class="field-label">本机 HTTPS 端口</span>
          <input
            v-model.number="form.local_port"
            class="input"
            type="number"
            min="1024"
            max="65535"
            :disabled="editingSite?.status === 'active'"
          />
        </label>

        <label class="field field--wide">
          <span class="field-label">网页标题</span>
          <input v-model="form.site_title" class="input" maxlength="120" />
        </label>

        <label class="field field--wide">
          <span class="field-label">网页简介</span>
          <textarea v-model="form.site_description" class="textarea" rows="4" maxlength="500"></textarea>
        </label>
      </div>

      <p v-if="!eligibleCertificates.length && !serverContextLoading" class="alert alert--warning">
        该服务器没有可复用的自动续期证书。请先
        <RouterLink class="link" to="/certificates">前往证书管理</RouterLink>
        签发证书。
      </p>

      <div class="camouflage-reality-box">
        <label class="field field--checkbox">
          <input
            v-model="form.bind_reality"
            type="checkbox"
            :disabled="editingSite?.reality_bound || realityLoading || !realityOptions.length"
          />
          <span>绑定 3x-ui Reality 入站</span>
        </label>
        <p class="card-text">
          绑定后会把入站 SNI 改为站点域名，回落目标改为 127.0.0.1:{{ form.local_port }}，并同步面板节点。
        </p>
        <label v-if="form.bind_reality && realityOptions.length" class="field">
          <span class="field-label">Reality 入站</span>
          <select v-model="form.reality_key" class="input">
            <option value="" disabled>请选择 Reality 入站</option>
            <option v-for="item in realityOptions" :key="item.key" :value="item.key">
              {{ item.panelLabel }} · {{ item.inbound.remark || item.inbound.protocol }} · :{{ item.inbound.port }}
            </option>
          </select>
        </label>
        <p v-if="realityLoading" class="hint">正在读取面板 Reality 入站…</p>
        <p v-else-if="editingSite?.reality_bound" class="hint">
          已绑定站点不能在页面内解绑或更换入站；如需调整，请先在 3x-ui 人工处理。
        </p>
        <p v-else-if="!realityOptions.length" class="hint">
          未找到 3x-ui Reality 入站。仍可只部署本机 HTTPS 站点；需要回落绑定时请先
          <RouterLink
            class="link"
            :to="{ name: 'vps-detail', params: { id: form.server_id }, query: { section: 'panels' } }"
          >
            创建 Reality 入站
          </RouterLink>
          。
        </p>
      </div>

      <p v-if="notice" class="alert alert--info">{{ notice }}</p>
      <p v-if="errorMessage" class="alert alert--error">{{ errorMessage }}</p>

      <template #footer>
        <button class="button button--ghost" type="button" @click="showDeploy = false">取消</button>
        <button class="button" type="button" :disabled="submitting || !canSubmit" @click="submitDeploy">
          {{ submitting ? "部署中…" : editingSite ? "保存并重新部署" : "开始部署" }}
        </button>
      </template>
    </AppModal>

    <AppModal
      :open="verifyTarget !== null"
      title="实测结果"
      max-width="760px"
      @close="verifyTarget = null"
    >
      <template v-if="verifyTarget">
        <div class="camouflage-verify-head">
          <div>
            <strong>{{ verifyTarget.domain }}</strong>
            <p class="card-text">{{ formatTime(verifyTarget.last_verified_at) }}</p>
          </div>
          <span
            class="badge"
            :class="siteVerification(verifyTarget)?.ok ? 'badge--ok' : 'badge--error'"
          >
            {{ siteVerification(verifyTarget)?.ok ? "全部关键检查通过" : "存在未通过检查" }}
          </span>
        </div>

        <dl v-if="siteVerification(verifyTarget)" class="camouflage-fingerprints">
          <div>
            <dt>证书指纹</dt>
            <dd class="cell-mono">{{ siteVerification(verifyTarget)?.certificate_fingerprint ?? "—" }}</dd>
          </div>
          <div>
            <dt>服务器出口</dt>
            <dd>{{ siteVerification(verifyTarget)?.public_ip ?? "—" }}</dd>
          </div>
          <div>
            <dt>DNS 解析</dt>
            <dd>{{ siteVerification(verifyTarget)?.resolved_ips.join(", ") || "—" }}</dd>
          </div>
          <div>
            <dt>公网响应</dt>
            <dd>
              {{ siteVerification(verifyTarget)?.public_https_status
                ? `HTTP ${siteVerification(verifyTarget)?.public_https_status}`
                : "未测试" }}
            </dd>
          </div>
        </dl>

        <ul v-if="siteVerification(verifyTarget)" class="camouflage-checks">
          <li
            v-for="check in siteVerification(verifyTarget)?.checks"
            :key="check.key"
            :class="{ 'is-failed': !check.ok }"
          >
            <span class="badge" :class="check.ok ? 'badge--ok' : 'badge--error'">
              {{ check.ok ? "通过" : "失败" }}
            </span>
            <div>
              <strong>{{ check.label }}</strong>
              <p>{{ check.detail || "无详细说明" }}</p>
            </div>
          </li>
        </ul>
        <p v-else class="hint">尚未执行实测。</p>
      </template>

      <template #footer>
        <button class="button button--ghost" type="button" @click="verifyTarget = null">关闭</button>
        <button
          v-if="verifyTarget"
          class="button"
          type="button"
          :disabled="verifyingId === verifyTarget.id"
          @click="verifySite(verifyTarget)"
        >
          {{ verifyingId === verifyTarget.id ? "实测中…" : "重新实测" }}
        </button>
      </template>
    </AppModal>
  </div>
</template>

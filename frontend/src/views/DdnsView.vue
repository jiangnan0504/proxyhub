<script setup lang="ts">
import { computed, onMounted, reactive, ref } from "vue";

import { describeError } from "@/api/client";
import {
  DDNS_SOURCE_LABELS,
  DDNS_STATUS_LABELS,
  createDdnsRecord,
  deleteDdnsRecord,
  listDdnsProviders,
  listDdnsRecords,
  syncDdnsRecord,
  updateDdnsRecord,
  type DdnsIpSource,
  type DdnsRecord,
  type DdnsRecordPayload,
  type DdnsSyncResult,
} from "@/api/ddns";
import AppModal from "@/components/AppModal.vue";
import PaginationBar from "@/components/PaginationBar.vue";

const providers = ref<Awaited<ReturnType<typeof listDdnsProviders>>["items"]>([]);
const providerNote = ref("");
const records = ref<DdnsRecord[]>([]);
const loading = ref(false);
const listError = ref("");
const filterEnabled = ref<"" | "true" | "false">("");
const meta = reactive({ page: 1, page_size: 20, total: 0, total_pages: 1 });

const syncingId = ref<number | null>(null);
const lastResults = reactive<Record<number, DdnsSyncResult>>({});

const formOpen = ref(false);
const formMode = ref<"create" | "edit">("create");
const editingRecord = ref<DdnsRecord | null>(null);
const formError = ref("");
const saving = ref(false);
const showProbeUrl = ref(false);
const clearProviderConfig = ref(false);
const form = reactive({
  name: "",
  provider: "mock",
  domain: "",
  ttl: "600",
  enabled: true,
  ipSource: "manual" as DdnsIpSource,
  manualIp: "",
  probeUrl: "",
  providerConfig: "",
  autoSyncEnabled: false,
  autoSyncInterval: "60",
});

const pendingDelete = ref<DdnsRecord | null>(null);
const deleteError = ref("");
const deleting = ref(false);

const mockOnly = computed(() => providers.value.length === 1 && providers.value[0]?.slug === "mock");
const existingConfigKeys = computed(() => editingRecord.value?.provider_config_keys ?? []);

function providerLabel(slug: string): string {
  return providers.value.find((item) => item.slug === slug)?.display_name ?? slug;
}

function statusLabel(status: string): string {
  return DDNS_STATUS_LABELS[status as keyof typeof DDNS_STATUS_LABELS] ?? status;
}

function statusClass(status: string): string {
  switch (status) {
    case "success":
      return "badge--ok";
    case "unchanged":
      return "badge--warning";
    case "failed":
      return "badge--error";
    default:
      return "badge--muted";
  }
}

function sourceLabel(source: string): string {
  return DDNS_SOURCE_LABELS[source as DdnsIpSource] ?? source;
}

function formatTime(value: string | null): string {
  if (!value) {
    return "—";
  }
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString("zh-CN");
}

function formatDuration(value: number | null): string {
  if (value === null || value === undefined) {
    return "—";
  }
  return value < 1000 ? `${value} ms` : `${(value / 1000).toFixed(1)} s`;
}

function resultSummary(record: DdnsRecord): string {
  const live = lastResults[record.id];
  if (live) {
    return live.error ? `${live.message}：${live.error}` : live.message;
  }
  switch (record.last_status) {
    case "success":
      return record.last_ip ? `已提交 A 记录 ${record.last_ip}` : "已提交更新";
    case "unchanged":
      return "地址未变化，未调用 provider";
    case "failed":
      return "最近一次同步失败";
    default:
      return "尚未同步";
  }
}

function autoSummary(record: DdnsRecord): string {
  if (!record.auto_sync_enabled) {
    return "未启用";
  }
  return record.sync_interval_minutes ? `每 ${record.sync_interval_minutes} 分钟` : "已启用";
}

function isIPv4(value: string): boolean {
  const parts = value.trim().split(".");
  if (parts.length !== 4) {
    return false;
  }
  return parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
}

async function loadProviders(): Promise<void> {
  try {
    const result = await listDdnsProviders();
    providers.value = result.items;
    providerNote.value = result.note;
  } catch (error) {
    providers.value = [];
    providerNote.value = "";
    listError.value = describeError(error);
  }
}

async function loadRecords(): Promise<void> {
  loading.value = true;
  listError.value = "";
  try {
    const enabled = filterEnabled.value === "" ? undefined : filterEnabled.value === "true";
    const page = await listDdnsRecords(meta.page, meta.page_size, enabled);
    records.value = page.items;
    meta.total = page.meta.total;
    meta.total_pages = page.meta.total_pages;
  } catch (error) {
    records.value = [];
    listError.value = describeError(error);
  } finally {
    loading.value = false;
  }
}

function refreshAll(): void {
  meta.page = 1;
  void Promise.all([loadProviders(), loadRecords()]);
}

function changeFilter(): void {
  meta.page = 1;
  void loadRecords();
}

function changePage(page: number): void {
  meta.page = page;
  void loadRecords();
}

function openCreate(): void {
  formMode.value = "create";
  editingRecord.value = null;
  form.name = "";
  form.provider = providers.value[0]?.slug ?? "mock";
  form.domain = "";
  form.ttl = "600";
  form.enabled = true;
  form.ipSource = "manual";
  form.manualIp = "";
  form.probeUrl = "";
  form.providerConfig = "";
  form.autoSyncEnabled = false;
  form.autoSyncInterval = "60";
  formError.value = "";
  showProbeUrl.value = false;
  clearProviderConfig.value = false;
  formOpen.value = true;
}

function openEdit(record: DdnsRecord): void {
  formMode.value = "edit";
  editingRecord.value = record;
  form.name = record.name;
  form.provider = record.provider;
  form.domain = record.domain;
  form.ttl = String(record.ttl);
  form.enabled = record.enabled;
  form.ipSource = record.ip_source;
  form.manualIp = record.manual_ip ?? "";
  form.probeUrl = "";
  form.providerConfig = "";
  form.autoSyncEnabled = record.auto_sync_enabled;
  form.autoSyncInterval = String(record.sync_interval_minutes ?? 60);
  formError.value = "";
  showProbeUrl.value = false;
  clearProviderConfig.value = false;
  formOpen.value = true;
}

function buildProviderConfig(): Record<string, unknown> | undefined {
  const text = form.providerConfig.trim();
  if (text) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error("provider 配置不是合法的 JSON");
    }
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("provider 配置必须是 JSON 对象，例如 {\"simulate_failure\": true}");
    }
    const config = parsed as Record<string, unknown>;
    if (Object.keys(config).some((key) => !key.trim())) {
      throw new Error("provider 配置的键不能为空");
    }
    return config;
  }
  if (formMode.value === "create" || clearProviderConfig.value) {
    return {};
  }
  return undefined;
}

async function submitForm(): Promise<void> {
  formError.value = "";
  const name = form.name.trim();
  const domain = form.domain.trim().toLowerCase();
  if (!name) {
    formError.value = "请填写记录名称";
    return;
  }
  if (!domain || !domain.includes(".") || !/^[a-z0-9.-]+$/.test(domain)) {
    formError.value = "请填写有效域名（只包含主机名，不要带协议、路径或端口）";
    return;
  }
  if (domain.includes("..") || domain.startsWith(".") || domain.endsWith(".")) {
    formError.value = "域名格式不正确";
    return;
  }

  const ttl = Number(form.ttl);
  if (!Number.isInteger(ttl) || ttl < 60 || ttl > 86400) {
    formError.value = "TTL 必须是 60 到 86400 之间的整数";
    return;
  }

  if (form.autoSyncEnabled) {
    const interval = Number(form.autoSyncInterval);
    if (!Number.isInteger(interval) || interval < 5 || interval > 10080) {
      formError.value = "自动同步周期必须是 5 到 10080 分钟之间的整数";
      return;
    }
  }

  if (form.ipSource === "manual" && !isIPv4(form.manualIp)) {
    formError.value = "请填写有效的 IPv4 地址（本阶段只支持 A 记录）";
    return;
  }
  const probeUrl = form.probeUrl.trim();
  const keepsExistingProbe = formMode.value === "edit"
    && editingRecord.value?.ip_source === "probe"
    && Boolean(editingRecord.value?.probe_url_masked)
    && !probeUrl;
  if (form.ipSource === "probe" && !probeUrl && !keepsExistingProbe) {
    formError.value = "探测模式需要填写 HTTP / HTTPS 探测地址";
    return;
  }

  let providerConfig: Record<string, unknown> | undefined;
  try {
    providerConfig = buildProviderConfig();
  } catch (error) {
    formError.value = describeError(error);
    return;
  }

  const payload: DdnsRecordPayload = {
    name,
    provider: form.provider,
    domain,
    record_type: "A",
    ttl,
    enabled: form.enabled,
    ip_source: form.ipSource,
    manual_ip: form.ipSource === "manual" ? form.manualIp.trim() : null,
    provider_config: providerConfig,
    auto_sync_enabled: form.autoSyncEnabled,
    sync_interval_minutes: form.autoSyncEnabled ? Number(form.autoSyncInterval) : undefined,
  };
  if (form.ipSource === "probe") {
    payload.probe_url = probeUrl || undefined;
  } else {
    payload.probe_url = null;
  }

  saving.value = true;
  try {
    if (formMode.value === "create") {
      await createDdnsRecord(payload);
    } else if (editingRecord.value) {
      await updateDdnsRecord(editingRecord.value.id, payload);
    }
    formOpen.value = false;
    await loadRecords();
  } catch (error) {
    formError.value = describeError(error);
  } finally {
    saving.value = false;
  }
}

async function runSync(record: DdnsRecord, force = false): Promise<void> {
  syncingId.value = record.id;
  listError.value = "";
  try {
    lastResults[record.id] = await syncDdnsRecord(record.id, force);
    await loadRecords();
  } catch (error) {
    listError.value = describeError(error);
  } finally {
    syncingId.value = null;
  }
}

async function confirmDelete(): Promise<void> {
  if (!pendingDelete.value) {
    return;
  }
  deleting.value = true;
  deleteError.value = "";
  try {
    await deleteDdnsRecord(pendingDelete.value.id);
    pendingDelete.value = null;
    await loadRecords();
  } catch (error) {
    deleteError.value = describeError(error);
  } finally {
    deleting.value = false;
  }
}

onMounted(() => {
  void Promise.all([loadProviders(), loadRecords()]);
});
</script>

<template>
  <div class="page">
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">DDNS 动态域名解析</h2>
          <p class="card-text">
            维护 A 记录，支持手工填写公网 IPv4 或通过受控 HTTP 地址探测。同步失败会保留上一次成功地址。
          </p>
        </div>
        <div class="card-actions">
          <button class="button button--ghost" type="button" @click="refreshAll">刷新列表</button>
          <button class="button" type="button" :disabled="providers.length === 0" @click="openCreate">
            新增记录
          </button>
        </div>
      </div>

      <p v-if="listError" class="alert alert--error">{{ listError }}</p>
      <p v-if="mockOnly" class="alert alert--warning">
        当前仅内置本地 Mock provider：同步会写入任务日志并记录调用参数，但<strong>不会连接任何真实 DNS 服务，也不会修改真实域名解析</strong>。
        真实适配器将在后续阶段接入。
      </p>
      <p v-else-if="providerNote" class="form-section-hint">{{ providerNote }}</p>

      <div class="filter-bar">
        <label class="field field--inline">
          <span class="field-label">启用状态</span>
          <select v-model="filterEnabled" class="input" @change="changeFilter">
            <option value="">全部记录</option>
            <option value="true">仅启用</option>
            <option value="false">仅停用</option>
          </select>
        </label>
        <div class="filter-actions">
          <button class="button button--small button--ghost" type="button" @click="refreshAll">重新加载</button>
        </div>
      </div>

      <p v-if="loading" class="hint">加载中…</p>
      <p v-else-if="!records.length" class="hint">
        暂无 DDNS 记录。点击「新增记录」创建第一条 A 记录配置。
      </p>

      <table v-else class="table">
        <thead>
          <tr>
            <th scope="col">名称 / 域名</th>
            <th scope="col">Provider</th>
            <th scope="col">地址来源</th>
            <th scope="col">最近结果</th>
            <th scope="col">最近同步</th>
            <th scope="col">自动同步</th>
            <th scope="col">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="record in records" :key="record.id">
            <td>
              <div class="cell-title">{{ record.name }}</div>
              <div class="cell-mono">{{ record.domain }}</div>
              <div v-if="!record.enabled" class="cell-sub">已停用</div>
            </td>
            <td>
              <div>{{ providerLabel(record.provider) }}</div>
              <div class="cell-sub">A 记录 · TTL {{ record.ttl }}</div>
            </td>
            <td>
              <div>{{ sourceLabel(record.ip_source) }}</div>
              <div v-if="record.ip_source === 'manual'" class="cell-mono">{{ record.manual_ip || "—" }}</div>
              <div v-else class="cell-mono cell-masked">{{ record.probe_url_masked || "未配置探测地址" }}</div>
            </td>
            <td>
              <span class="badge" :class="statusClass(record.last_status)">
                {{ statusLabel(record.last_status) }}
              </span>
              <div class="cell-sub">{{ resultSummary(record) }}</div>
              <div v-if="record.last_error" class="cell-sub cell-sub--error">{{ record.last_error }}</div>
            </td>
            <td>
              <div>{{ formatTime(record.last_synced_at) }}</div>
              <div class="cell-sub">耗时 {{ formatDuration(record.last_duration_ms) }}</div>
              <div v-if="record.last_ip" class="cell-sub">当前 {{ record.last_ip }}</div>
            </td>
            <td>
              <div>{{ autoSummary(record) }}</div>
              <div v-if="record.next_sync_at" class="cell-sub">下次 {{ formatTime(record.next_sync_at) }}</div>
            </td>
            <td>
              <div class="row-actions">
                <button
                  class="button button--small"
                  type="button"
                  :disabled="syncingId === record.id || !record.enabled"
                  @click="runSync(record)"
                >
                  {{ syncingId === record.id ? "同步中…" : "立即同步" }}
                </button>
                <button
                  class="button button--small button--ghost"
                  type="button"
                  title="即使地址未变化也调用 provider"
                  :disabled="syncingId === record.id || !record.enabled"
                  @click="runSync(record, true)"
                >
                  强制同步
                </button>
                <button class="button button--small button--ghost" type="button" @click="openEdit(record)">
                  编辑
                </button>
                <button
                  class="button button--small button--danger"
                  type="button"
                  @click="pendingDelete = record; deleteError = ''"
                >
                  删除
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>

      <PaginationBar
        :page="meta.page"
        :page-size="meta.page_size"
        :total="meta.total"
        :total-pages="meta.total_pages"
        @update:page="changePage"
      />
    </section>

    <AppModal
      :open="formOpen"
      :title="formMode === 'create' ? '新增 DDNS 记录' : '编辑 DDNS 记录'"
      max-width="760px"
      @close="formOpen = false"
    >
      <p v-if="formError" class="alert alert--error">{{ formError }}</p>

      <div class="form-grid">
        <label class="field">
          <span class="field-label">记录名称</span>
          <input v-model="form.name" class="input" type="text" placeholder="例如 家庭宽带" />
        </label>

        <label class="field">
          <span class="field-label">Provider</span>
          <select v-model="form.provider" class="input">
            <option v-for="provider in providers" :key="provider.slug" :value="provider.slug">
              {{ provider.display_name }}
            </option>
          </select>
        </label>

        <label class="field">
          <span class="field-label">域名（只填写主机名）</span>
          <input v-model="form.domain" class="input" type="text" placeholder="home.example.com" />
        </label>

        <label class="field">
          <span class="field-label">TTL（秒，60 ~ 86400）</span>
          <input v-model="form.ttl" class="input" type="number" min="60" max="86400" />
        </label>
      </div>

      <label class="field field--checkbox">
        <input v-model="form.enabled" type="checkbox" />
        <span>启用该记录</span>
      </label>

      <h4 class="form-section-title">公网 IPv4 来源</h4>
      <div class="form-grid">
        <label class="field">
          <span class="field-label">地址来源</span>
          <select v-model="form.ipSource" class="input">
            <option value="manual">手工填写</option>
            <option value="probe">HTTP 探测</option>
          </select>
        </label>

        <label v-if="form.ipSource === 'manual'" class="field">
          <span class="field-label">IPv4 地址</span>
          <input v-model="form.manualIp" class="input" type="text" placeholder="203.0.113.10" />
        </label>
      </div>

      <template v-if="form.ipSource === 'probe'">
        <label class="field">
          <span class="field-label">探测地址（只允许 http / https）</span>
          <input
            v-model="form.probeUrl"
            class="input"
            :type="showProbeUrl ? 'text' : 'password'"
            autocomplete="off"
            :placeholder="formMode === 'edit' ? '留空保持现有探测地址' : 'https://ip.example.com/ip'"
          />
        </label>
        <label class="field field--checkbox">
          <input v-model="showProbeUrl" type="checkbox" />
          <span>显示探测地址明文（可能包含访问令牌）</span>
        </label>
        <p v-if="editingRecord?.probe_url_masked" class="form-section-hint">
          当前探测地址：<code>{{ editingRecord.probe_url_masked }}</code>。留空表示不修改。
        </p>
      </template>

      <h4 class="form-section-title">Provider 配置</h4>
      <p v-if="existingConfigKeys.length" class="form-section-hint">
        当前已配置的键：<code>{{ existingConfigKeys.join(", ") }}</code>。出于安全考虑不会回显任何值。
      </p>
      <label class="field">
        <span class="field-label">配置 JSON（可选；值会加密存储）</span>
        <textarea
          v-model="form.providerConfig"
          class="input textarea"
          rows="3"
          :placeholder="formMode === 'edit' ? '留空保持现有配置' : '{ &quot;simulate_failure&quot;: true }'"
        ></textarea>
      </label>
      <label v-if="formMode === 'edit' && existingConfigKeys.length" class="field field--checkbox">
        <input v-model="clearProviderConfig" type="checkbox" />
        <span>清空当前 provider 配置</span>
      </label>
      <p class="form-section-hint">
        mock provider 不需要凭据；可填写 <code>{"simulate_failure": true}</code> 验证失败保护。
        真实 DNS 适配器尚未接入，本页面不会调用任何真实 DNS API。
      </p>

      <h4 class="form-section-title">自动同步</h4>
      <label class="field field--checkbox">
        <input v-model="form.autoSyncEnabled" type="checkbox" />
        <span>按周期自动同步该 A 记录（由后端单进程调度器触发）</span>
      </label>
      <label class="field">
        <span class="field-label">同步周期（分钟，5 ~ 10080）</span>
        <input
          v-model="form.autoSyncInterval"
          class="input"
          type="number"
          min="5"
          max="10080"
          :disabled="!form.autoSyncEnabled"
        />
      </label>
      <p class="form-section-hint">
        计划时间从「上次成功同步时间 + 周期」起算；保存设置不会立即触发同步。
        自动同步与「立即同步」共用同一把单进程互斥锁。
      </p>

      <template #footer>
        <button class="button button--ghost" type="button" @click="formOpen = false">取消</button>
        <button class="button" type="button" :disabled="saving" @click="submitForm">
          {{ saving ? "保存中…" : "保存" }}
        </button>
      </template>
    </AppModal>

    <AppModal :open="pendingDelete !== null" title="删除 DDNS 记录" @close="pendingDelete = null">
      <p>确定要删除 DDNS 记录「<strong>{{ pendingDelete?.name }}</strong>」吗？</p>
      <p class="form-section-hint">
        删除后不会再执行自动同步；历史任务日志会保留记录名称快照。该操作不会修改任何真实 DNS 解析。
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
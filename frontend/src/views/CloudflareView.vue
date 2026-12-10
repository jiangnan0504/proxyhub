<script setup lang="ts">
import { computed, onMounted, reactive, ref } from "vue";

import {
  applyCloudflareChanges,
  createCloudflareRecord,
  deleteCloudflareConnection,
  deleteCloudflareRecord,
  getCloudflareConnection,
  listCloudflareOperations,
  listCloudflareRecords,
  previewCloudflareDelete,
  previewCloudflareChanges,
  saveCloudflareToken,
  verifyCloudflareConnection,
  type CloudflareApplyResult,
  type CloudflareConnection,
  type CloudflareDeletePreview,
  type CloudflareOperation,
  type CloudflarePreview,
  type CloudflareRecord,
  type CloudflareRecordCreatePayload,
  type CloudflareRecordChanges,
} from "@/api/cloudflare";
import { describeError } from "@/api/client";
import AppModal from "@/components/AppModal.vue";
import PaginationBar from "@/components/PaginationBar.vue";

const connection = ref<CloudflareConnection | null>(null);
const connectionLoading = ref(false);
const tokenInput = ref("");
const zoneInput = ref("");
const showToken = ref(false);
const saving = ref(false);
const verifying = ref(false);
const deleting = ref(false);
const connectionDeleteOpen = ref(false);
const connectionMessage = ref<{ type: "ok" | "error"; text: string } | null>(null);

const records = ref<CloudflareRecord[]>([]);
const selected = ref<string[]>([]);
const recordsLoading = ref(false);
const listError = ref("");
const recordMessage = ref<{ type: "ok" | "error"; text: string } | null>(null);
const meta = reactive({ page: 1, page_size: 20, total: 0, total_pages: 1 });
const filters = reactive({ name: "", content: "", proxied: "" as "" | "true" | "false" });

const createOpen = ref(false);
const createStage = ref<"form" | "confirm">("form");
const createError = ref("");
const creating = ref(false);
const pendingCreate = ref<CloudflareRecordCreatePayload | null>(null);
const createForm = reactive({
  name: "",
  content: "",
  ttl: "600",
  proxied: false,
  comment: "",
});

const deleteOpen = ref(false);
const deleteLoading = ref(false);
const deleteDeleting = ref(false);
const deleteError = ref("");
const deletePreview = ref<CloudflareDeletePreview | null>(null);
const deleteTypedName = ref("");

const batch = reactive({
  content: "",
  ttl: "",
  proxied: "" as "" | "true" | "false",
  comment: "",
  clearComment: false,
});
const batchError = ref("");
const previewing = ref(false);
const preview = ref<CloudflarePreview | null>(null);
const previewOpen = ref(false);
const previewError = ref("");
const applying = ref(false);
const pendingIds = ref<string[]>([]);
const pendingChanges = ref<CloudflareRecordChanges | null>(null);
const applyResult = ref<CloudflareApplyResult | null>(null);

const operations = ref<CloudflareOperation[]>([]);
const operationsError = ref("");

const tokenConfigured = computed(() => connection.value?.token_configured === true);
const selectedCount = computed(() => selected.value.length);
const allSelected = computed(
  () => records.value.length > 0 && records.value.every((item) => selected.value.includes(item.id)),
);
const deleteNameMatches = computed(() => {
  const expected = deletePreview.value?.record.name.trim().toLowerCase() ?? "";
  return expected.length > 0 && deleteTypedName.value.trim().toLowerCase() === expected;
});
const pendingCreateName = computed(() => {
  if (!pendingCreate.value) {
    return "";
  }
  const zone = connection.value?.zone_name || "example.com";
  const name = pendingCreate.value.name.trim().toLowerCase();
  if (name === "@" || name === zone) {
    return zone;
  }
  if (name === "*") {
    return `*.${zone}`;
  }
  return name.includes(".") ? name : `${name}.${zone}`;
});

function formatTime(value: string | null): string {
  if (!value) {
    return "—";
  }
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString("zh-CN");
}

function formatTtl(value: number): string {
  return value === 1 ? "Auto (1)" : String(value);
}

function statusClass(status: string): string {
  if (status === "success") {
    return "badge--ok";
  }
  if (status === "partial") {
    return "badge--warning";
  }
  return "badge--error";
}

function statusLabel(status: string): string {
  if (status === "success") {
    return "成功";
  }
  if (status === "partial") {
    return "部分成功";
  }
  return "失败";
}

function changeLabel(field: string): string {
  const labels: Record<string, string> = {
    content: "IP",
    ttl: "TTL",
    proxied: "橙云",
    comment: "备注",
  };
  return labels[field] ?? field;
}

function operationActionLabel(action: string): string {
  const labels: Record<string, string> = {
    create: "新增",
    apply: "批量修改",
    delete: "删除",
  };
  return labels[action] ?? action;
}

function operationTargets(operation: CloudflareOperation): string {
  const names = operation.details
    .map((item) => item.name)
    .filter((name): name is string => Boolean(name));
  return names.length ? names.join("、") : "—";
}

function openCreate(): void {
  createForm.name = "";
  createForm.content = "";
  createForm.ttl = "600";
  createForm.proxied = false;
  createForm.comment = "";
  createError.value = "";
  pendingCreate.value = null;
  createStage.value = "form";
  createOpen.value = true;
}

function onCreateProxiedChange(): void {
  if (createForm.proxied) {
    createForm.ttl = "1";
  } else if (createForm.ttl === "1") {
    createForm.ttl = "600";
  }
}

function prepareCreate(): void {
  createError.value = "";
  const name = createForm.name.trim();
  const content = createForm.content.trim();
  if (!name) {
    createError.value = "请填写记录名称";
    return;
  }
  if (!content) {
    createError.value = "请填写 IPv4 地址";
    return;
  }
  pendingCreate.value = {
    name,
    content,
    ttl: createForm.proxied ? 1 : Number(createForm.ttl),
    proxied: createForm.proxied,
    comment: createForm.comment.trim() || undefined,
  };
  createStage.value = "confirm";
}

async function submitCreate(): Promise<void> {
  if (!pendingCreate.value) {
    return;
  }
  createError.value = "";
  creating.value = true;
  try {
    const record = await createCloudflareRecord(pendingCreate.value);
    createOpen.value = false;
    recordMessage.value = { type: "ok", text: `A 记录 ${record.name} 已新增` };
    await Promise.all([loadRecords(), loadOperations()]);
  } catch (error) {
    createError.value = describeError(error);
  } finally {
    creating.value = false;
  }
}

async function openDelete(record: CloudflareRecord): Promise<void> {
  deleteOpen.value = true;
  deleteLoading.value = true;
  deleteDeleting.value = false;
  deleteError.value = "";
  deletePreview.value = null;
  deleteTypedName.value = "";
  try {
    deletePreview.value = await previewCloudflareDelete(record.id);
  } catch (error) {
    deleteError.value = describeError(error);
  } finally {
    deleteLoading.value = false;
  }
}

async function confirmDelete(): Promise<void> {
  if (!deletePreview.value || !deleteNameMatches.value) {
    return;
  }
  deleteError.value = "";
  deleteDeleting.value = true;
  try {
    const result = await deleteCloudflareRecord(
      deletePreview.value.record.id,
      deletePreview.value.preview_token,
    );
    connectionDeleteOpen.value = false;
    recordMessage.value = { type: "ok", text: `A 记录 ${result.record_name} 已删除` };
    await Promise.all([loadRecords(), loadOperations()]);
  } catch (error) {
    deleteError.value = describeError(error);
  } finally {
    deleteDeleting.value = false;
  }
}

async function loadConnection(): Promise<void> {
  connectionLoading.value = true;
  try {
    connection.value = await getCloudflareConnection();
    if (!zoneInput.value) {
      zoneInput.value = connection.value.zone_name;
    }
  } catch (error) {
    connectionMessage.value = { type: "error", text: describeError(error) };
  } finally {
    connectionLoading.value = false;
  }
}

async function loadRecords(): Promise<void> {
  if (!tokenConfigured.value) {
    records.value = [];
    selected.value = [];
    return;
  }
  recordsLoading.value = true;
  listError.value = "";
  try {
    const proxied = filters.proxied === "" ? undefined : filters.proxied === "true";
    const page = await listCloudflareRecords({
      page: meta.page,
      pageSize: meta.page_size,
      name: filters.name.trim() || undefined,
      content: filters.content.trim() || undefined,
      proxied,
    });
    records.value = page.items;
    meta.total = page.meta.total;
    meta.total_pages = page.meta.total_pages;
    const visible = new Set(page.items.map((item) => item.id));
    selected.value = selected.value.filter((id) => visible.has(id));
  } catch (error) {
    records.value = [];
    listError.value = describeError(error);
  } finally {
    recordsLoading.value = false;
  }
}

async function loadOperations(): Promise<void> {
  operationsError.value = "";
  try {
    operations.value = (await listCloudflareOperations()).items;
  } catch (error) {
    operationsError.value = describeError(error);
  }
}

function refreshRecords(): void {
  meta.page = 1;
  void loadRecords();
}

function searchRecords(): void {
  meta.page = 1;
  void loadRecords();
}

function changePage(page: number): void {
  meta.page = page;
  void loadRecords();
}

function toggleAll(): void {
  if (allSelected.value) {
    const visible = new Set(records.value.map((item) => item.id));
    selected.value = selected.value.filter((id) => !visible.has(id));
    return;
  }
  const merged = new Set(selected.value);
  records.value.forEach((item) => merged.add(item.id));
  selected.value = [...merged];
}

function toggleRecord(id: string): void {
  if (selected.value.includes(id)) {
    selected.value = selected.value.filter((item) => item !== id);
  } else {
    selected.value = [...selected.value, id];
  }
}

async function saveToken(): Promise<void> {
  connectionMessage.value = null;
  const token = tokenInput.value.trim();
  const zone = zoneInput.value.trim().toLowerCase().replace(/\.$/, "");
  if (token.length < 20) {
    connectionMessage.value = { type: "error", text: "请输入有效的 Cloudflare API Token" };
    return;
  }
  if (!zone.includes(".")) {
    connectionMessage.value = { type: "error", text: "请输入有效的 Zone 名称，例如 example.com" };
    return;
  }
  saving.value = true;
  let saved = false;
  try {
    connection.value = await saveCloudflareToken(token, zone);
    saved = true;
    tokenInput.value = "";
    zoneInput.value = connection.value.zone_name;
    connection.value = (await verifyCloudflareConnection()).connection;
    connectionMessage.value = { type: "ok", text: "Token 已加密保存，Zone 校验通过" };
    await Promise.all([loadRecords(), loadOperations()]);
  } catch (error) {
    await loadConnection();
    connectionMessage.value = {
      type: "error",
      text: saved
        ? `Token 已保存，但 Zone 校验失败：${describeError(error)}`
        : describeError(error),
    };
  } finally {
    saving.value = false;
  }
}

async function reverify(): Promise<void> {
  connectionMessage.value = null;
  verifying.value = true;
  try {
    const result = await verifyCloudflareConnection();
    connection.value = result.connection;
    connectionMessage.value = { type: "ok", text: result.message };
    await loadRecords();
  } catch (error) {
    await loadConnection();
    connectionMessage.value = { type: "error", text: describeError(error) };
  } finally {
    verifying.value = false;
  }
}

async function removeConnection(): Promise<void> {
  deleting.value = true;
  try {
    await deleteCloudflareConnection();
    connection.value = await getCloudflareConnection();
    records.value = [];
    selected.value = [];
    meta.total = 0;
    meta.total_pages = 1;
    deleteOpen.value = false;
    connectionMessage.value = { type: "ok", text: "Cloudflare 配置已删除" };
  } catch (error) {
    connectionMessage.value = { type: "error", text: describeError(error) };
  } finally {
    deleting.value = false;
  }
}

function buildChanges(): CloudflareRecordChanges {
  const changes: CloudflareRecordChanges = {};
  const content = batch.content.trim();
  const comment = batch.comment.trim();
  if (content) {
    changes.content = content;
  }
  if (batch.ttl !== "") {
    changes.ttl = Number(batch.ttl);
  }
  if (batch.proxied !== "") {
    changes.proxied = batch.proxied === "true";
  }
  if (batch.clearComment) {
    changes.comment = "";
  } else if (comment) {
    changes.comment = comment;
  }
  if (Object.keys(changes).length === 0) {
    throw new Error("至少填写一个要修改的字段");
  }
  if (changes.proxied === true && changes.ttl !== undefined && changes.ttl !== 1) {
    throw new Error("开启橙云代理时 TTL 必须选择 Auto (1)");
  }
  return changes;
}

async function openPreview(): Promise<void> {
  batchError.value = "";
  applyResult.value = null;
  if (!selected.value.length) {
    batchError.value = "请先在下方列表勾选要修改的 A 记录";
    return;
  }
  let changes: CloudflareRecordChanges;
  try {
    changes = buildChanges();
  } catch (error) {
    batchError.value = describeError(error);
    return;
  }
  previewing.value = true;
  try {
    const result = await previewCloudflareChanges(selected.value, changes);
    preview.value = result;
    pendingIds.value = [...selected.value];
    pendingChanges.value = changes;
    previewError.value = "";
    previewOpen.value = true;
  } catch (error) {
    batchError.value = describeError(error);
  } finally {
    previewing.value = false;
  }
}

async function confirmApply(): Promise<void> {
  if (!preview.value || !pendingChanges.value) {
    return;
  }
  previewError.value = "";
  applying.value = true;
  try {
    applyResult.value = await applyCloudflareChanges(
      pendingIds.value,
      pendingChanges.value,
      preview.value.preview_token,
    );
    previewOpen.value = false;
    selected.value = [];
    preview.value = null;
    pendingChanges.value = null;
    await Promise.all([loadRecords(), loadOperations()]);
  } catch (error) {
    previewError.value = describeError(error);
  } finally {
    applying.value = false;
  }
}

onMounted(async () => {
  await loadConnection();
  if (tokenConfigured.value) {
    await Promise.all([loadRecords(), loadOperations()]);
  }
});
</script>

<template>
  <div class="page">
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Cloudflare DNS</h2>
          <p class="card-text">
            管理 <strong>{{ connection?.zone_name || "尚未配置 Zone" }}</strong> 的 A 记录。
            Token 加密保存在项目数据库，接口不会回显明文；当前仅支持 A 记录，新增与删除都会写入审计记录。
          </p>
        </div>
        <div class="card-actions">
          <span class="badge" :class="tokenConfigured ? 'badge--ok' : 'badge--muted'">
            {{ tokenConfigured ? "Token 已配置" : "未配置 Token" }}
          </span>
        </div>
      </div>

      <p v-if="connectionMessage" class="alert" :class="connectionMessage.type === 'ok' ? 'alert--warning' : 'alert--error'">
        {{ connectionMessage.text }}
      </p>
      <p v-if="connection?.last_error" class="alert alert--error">{{ connection.last_error }}</p>
      <p v-if="connectionLoading" class="hint">正在读取连接状态…</p>

      <div class="form-grid">
        <label class="field">
          <span class="field-label">API Token（只写入，不会回显）</span>
          <input
            v-model="tokenInput"
            class="input"
            :type="showToken ? 'text' : 'password'"
            autocomplete="new-password"
            placeholder="粘贴 Cloudflare API Token（Zone:Read、DNS:Read、DNS:Edit）"
          />
        </label>
        <label class="field">
          <span class="field-label">Zone 名称（单个域名）</span>
          <input
            v-model="zoneInput"
            class="input"
            type="text"
            autocomplete="off"
            placeholder="例如 example.com"
          />
        </label>
      </div>

      <label class="field field--checkbox">
        <input v-model="showToken" type="checkbox" />
        <span>显示输入框中的 Token（仅本机浏览器）</span>
      </label>

      <div class="filter-actions">
        <button class="button" type="button" :disabled="saving" @click="saveToken">
          {{ saving ? "保存并校验中…" : "保存并校验" }}
        </button>
        <button
          class="button button--ghost"
          type="button"
          :disabled="verifying || !tokenConfigured"
          @click="reverify"
        >
          {{ verifying ? "校验中…" : "重新校验" }}
        </button>
        <button
          class="button button--danger"
          type="button"
          :disabled="!tokenConfigured"
          @click="connectionDeleteOpen = true"
        >
          删除配置
        </button>
      </div>

      <p class="form-section-hint">
        Zone 名称会与 Token 一起保存到项目数据库。Token 建议只授权该 Zone 的
        <code>Zone:Read</code>、<code>DNS:Read</code>、<code>DNS:Edit</code>。
        Zone ID：<code>{{ connection?.zone_id || "尚未解析" }}</code>。
        最近校验：{{ formatTime(connection?.verified_at ?? null) }}。
      </p>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">A 记录</h2>
          <p class="card-text">只显示 A 记录；可新增单条记录、批量修改，删除前必须输入记录名称确认。</p>
        </div>
        <div class="card-actions">
          <button class="button" type="button" :disabled="!tokenConfigured" @click="openCreate">
            新增 A 记录
          </button>
          <button class="button button--ghost" type="button" :disabled="!tokenConfigured" @click="refreshRecords">
            刷新列表
          </button>
        </div>
      </div>

      <p v-if="!tokenConfigured" class="hint">配置并校验 Token 后即可读取 A 记录。</p>
      <p v-if="recordMessage" class="alert" :class="recordMessage.type === 'ok' ? 'alert--warning' : 'alert--error'">
        {{ recordMessage.text }}
      </p>
      <p v-if="listError" class="alert alert--error">{{ listError }}</p>

      <div class="filter-bar">
        <label class="field field--inline">
          <span class="field-label">名称包含</span>
          <input v-model="filters.name" class="input" type="text" placeholder="例如 home" @keyup.enter="searchRecords" />
        </label>
        <label class="field field--inline">
          <span class="field-label">IP 包含</span>
          <input v-model="filters.content" class="input" type="text" placeholder="例如 203.0.113." @keyup.enter="searchRecords" />
        </label>
        <label class="field field--inline">
          <span class="field-label">橙云</span>
          <select v-model="filters.proxied" class="input" @change="searchRecords">
            <option value="">全部</option>
            <option value="true">已代理</option>
            <option value="false">仅 DNS</option>
          </select>
        </label>
        <div class="filter-actions">
          <button class="button button--small" type="button" @click="searchRecords">查询</button>
        </div>
      </div>

      <p v-if="recordsLoading" class="hint">加载中…</p>
      <p v-else-if="tokenConfigured && !records.length" class="hint">没有匹配的 A 记录。</p>

      <table v-else-if="records.length" class="table">
        <thead>
          <tr>
            <th scope="col">
              <input type="checkbox" :checked="allSelected" aria-label="全选本页" @change="toggleAll" />
            </th>
            <th scope="col">名称</th>
            <th scope="col">IPv4</th>
            <th scope="col">橙云</th>
            <th scope="col">TTL</th>
            <th scope="col">备注</th>
            <th scope="col">修改时间</th>
            <th scope="col">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="record in records" :key="record.id">
            <td>
              <input
                type="checkbox"
                :checked="selected.includes(record.id)"
                :aria-label="`选择 ${record.name}`"
                @change="toggleRecord(record.id)"
              />
            </td>
            <td>
              <div class="cell-title">{{ record.name }}</div>
              <div class="cell-sub cell-mono">{{ record.id }}</div>
            </td>
            <td class="cell-mono">{{ record.content }}</td>
            <td>
              <span class="badge" :class="record.proxied ? 'badge--ok' : 'badge--muted'">
                {{ record.proxied ? "已代理" : "仅 DNS" }}
              </span>
            </td>
            <td>{{ formatTtl(record.ttl) }}</td>
            <td>{{ record.comment || "—" }}</td>
            <td>{{ formatTime(record.modified_on) }}</td>
            <td>
              <button class="button button--small button--danger" type="button" @click="openDelete(record)">
                删除
              </button>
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

    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">批量修改</h2>
          <p class="card-text">
            已选择 <strong>{{ selectedCount }}</strong> 条 A 记录。先预览差异，再确认执行；留空的字段保持不变。
          </p>
        </div>
      </div>

      <p v-if="batchError" class="alert alert--error">{{ batchError }}</p>
      <p v-if="applyResult" class="alert" :class="applyResult.status === 'success' ? 'alert--warning' : 'alert--error'">
        {{ applyResult.message }}：成功 {{ applyResult.applied_count }} 条，失败 {{ applyResult.failed_count }} 条。
      </p>

      <div class="form-grid">
        <label class="field">
          <span class="field-label">新的 IPv4（留空不修改）</span>
          <input v-model="batch.content" class="input" type="text" placeholder="例如 203.0.113.10" />
        </label>
        <label class="field">
          <span class="field-label">TTL（留空不修改）</span>
          <select v-model="batch.ttl" class="input">
            <option value="">保持原值</option>
            <option value="1">Auto (1)</option>
            <option value="60">60 秒</option>
            <option value="120">120 秒</option>
            <option value="300">300 秒</option>
            <option value="600">600 秒</option>
            <option value="3600">1 小时</option>
            <option value="86400">1 天</option>
          </select>
        </label>
        <label class="field">
          <span class="field-label">橙云代理（留空不修改）</span>
          <select v-model="batch.proxied" class="input">
            <option value="">保持原值</option>
            <option value="true">开启（TTL 必须为 Auto）</option>
            <option value="false">关闭（仅 DNS）</option>
          </select>
        </label>
        <label class="field">
          <span class="field-label">备注（留空不修改）</span>
          <input v-model="batch.comment" class="input" type="text" maxlength="100" placeholder="最多 100 个字符" />
        </label>
      </div>

      <label class="field field--checkbox">
        <input v-model="batch.clearComment" type="checkbox" />
        <span>清空所选记录的备注</span>
      </label>

      <div class="filter-actions">
        <button class="button" type="button" :disabled="previewing || selectedCount === 0" @click="openPreview">
          {{ previewing ? "生成预览中…" : "预览修改" }}
        </button>
        <button class="button button--ghost" type="button" :disabled="!selectedCount" @click="selected = []">
          清空选择
        </button>
      </div>
      <p class="form-section-hint">
        服务端会在执行前重新读取记录并核对预览令牌；若记录已被其他途径修改，会拒绝执行并要求重新预览。
        删除操作在单独的确认弹窗中执行，并写入审计记录。
      </p>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">最近操作</h2>
          <p class="card-text">记录新增、批量修改与删除结果，不包含 Token。</p>
        </div>
        <div class="card-actions">
          <button class="button button--small button--ghost" type="button" @click="loadOperations">刷新</button>
        </div>
      </div>
      <p v-if="operationsError" class="alert alert--error">{{ operationsError }}</p>
      <p v-else-if="!operations.length" class="hint">暂无 Cloudflare 操作记录。</p>
      <table v-else class="table">
        <thead>
          <tr>
            <th scope="col">时间</th>
            <th scope="col">操作</th>
            <th scope="col">状态</th>
            <th scope="col">对象</th>
            <th scope="col">选择</th>
            <th scope="col">成功</th>
            <th scope="col">失败</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="operation in operations" :key="operation.id">
            <td>{{ formatTime(operation.created_at) }}</td>
            <td>{{ operationActionLabel(operation.action) }}</td>
            <td>
              <span class="badge" :class="statusClass(operation.status)">{{ statusLabel(operation.status) }}</span>
            </td>
            <td>{{ operationTargets(operation) }}</td>
            <td>{{ operation.record_count }}</td>
            <td>{{ operation.success_count }}</td>
            <td>{{ operation.failed_count }}</td>
          </tr>
        </tbody>
      </table>
    </section>

    <AppModal :open="previewOpen" title="确认批量修改" max-width="900px" @close="previewOpen = false">
      <p v-if="previewError" class="alert alert--error">{{ previewError }}</p>
      <p v-if="preview" class="form-section-hint">
        共选择 {{ preview.total_selected }} 条，其中 {{ preview.changed_count }} 条会发生变化，
        {{ preview.unchanged_count }} 条无需修改。以下为即将写入 Cloudflare 的差异：
      </p>

      <table v-if="preview" class="table">
        <thead>
          <tr>
            <th scope="col">名称</th>
            <th scope="col">字段</th>
            <th scope="col">修改前</th>
            <th scope="col">修改后</th>
          </tr>
        </thead>
        <tbody>
          <template v-for="item in preview.items" :key="item.id">
            <tr v-for="field in item.changes" :key="`${item.id}-${field}`">
              <td>{{ item.name }}</td>
              <td>{{ changeLabel(field) }}</td>
              <td class="cell-mono">
                <template v-if="field === 'content'">{{ item.content_before }}</template>
                <template v-else-if="field === 'ttl'">{{ formatTtl(item.ttl_before) }}</template>
                <template v-else-if="field === 'proxied'">{{ item.proxied_before ? "已代理" : "仅 DNS" }}</template>
                <template v-else>{{ item.comment_before || "（空）" }}</template>
              </td>
              <td class="cell-mono">
                <template v-if="field === 'content'">{{ item.content_after }}</template>
                <template v-else-if="field === 'ttl'">{{ formatTtl(item.ttl_after) }}</template>
                <template v-else-if="field === 'proxied'">{{ item.proxied_after ? "已代理" : "仅 DNS" }}</template>
                <template v-else>{{ item.comment_after || "（空）" }}</template>
              </td>
            </tr>
          </template>
        </tbody>
      </table>

      <template #footer>
        <button class="button button--ghost" type="button" @click="previewOpen = false">取消</button>
        <button class="button" type="button" :disabled="applying" @click="confirmApply">
          {{ applying ? "执行中…" : "确认并写入 Cloudflare" }}
        </button>
      </template>
    </AppModal>

    <AppModal :open="connectionDeleteOpen" title="删除 Cloudflare 配置" @close="connectionDeleteOpen = false">
      <p>确定删除已保存的 Cloudflare API Token 与 Zone 配置吗？</p>
      <p class="form-section-hint">该操作不会修改 Cloudflare 上的任何 DNS 记录，只清除本项目的连接配置。</p>
      <template #footer>
        <button class="button button--ghost" type="button" @click="connectionDeleteOpen = false">取消</button>
        <button class="button button--danger" type="button" :disabled="deleting" @click="removeConnection">
          {{ deleting ? "删除中…" : "确认删除" }}
        </button>
      </template>
    </AppModal>

    <AppModal :open="createOpen" title="新增 A 记录" max-width="760px" @close="createOpen = false">
      <p v-if="createError" class="alert alert--error">{{ createError }}</p>

      <template v-if="createStage === 'form'">
        <div class="form-grid">
          <label class="field">
            <span class="field-label">记录名称</span>
            <input
              v-model="createForm.name"
              class="input"
              type="text"
              placeholder="例如 blog、home.example.com 或 @"
            />
          </label>
          <label class="field">
            <span class="field-label">IPv4 地址</span>
            <input v-model="createForm.content" class="input" type="text" placeholder="例如 203.0.113.10" />
          </label>
          <label class="field">
            <span class="field-label">TTL</span>
            <select v-model="createForm.ttl" class="input" :disabled="createForm.proxied">
              <option value="1">Auto (1)</option>
              <option value="60">60 秒</option>
              <option value="120">120 秒</option>
              <option value="300">300 秒</option>
              <option value="600">600 秒</option>
              <option value="3600">1 小时</option>
              <option value="86400">1 天</option>
            </select>
          </label>
          <label class="field">
            <span class="field-label">备注（可选）</span>
            <input v-model="createForm.comment" class="input" type="text" maxlength="100" placeholder="最多 100 个字符" />
          </label>
        </div>
        <label class="field field--checkbox">
          <input v-model="createForm.proxied" type="checkbox" @change="onCreateProxiedChange" />
          <span>开启橙云代理（TTL 自动设为 1）</span>
        </label>
        <p class="form-section-hint">
          可只填主机名（如 <code>blog</code>），系统会补全为 <code>blog.{{ connection?.zone_name || "example.com" }}</code>；
          填 <code>@</code> 表示 Zone 根域，填 <code>*</code> 表示通配符记录。
        </p>
      </template>

      <template v-else>
        <p>即将在 <strong>{{ connection?.zone_name }}</strong> 新增以下 A 记录：</p>
        <table class="table">
          <tbody>
            <tr>
              <th scope="row">名称</th>
              <td class="cell-mono">{{ pendingCreateName }}</td>
            </tr>
            <tr>
              <th scope="row">IPv4</th>
              <td class="cell-mono">{{ pendingCreate?.content }}</td>
            </tr>
            <tr>
              <th scope="row">橙云 / TTL</th>
              <td>
                {{ pendingCreate?.proxied ? "已代理" : "仅 DNS" }} /
                {{ formatTtl(pendingCreate?.ttl ?? 1) }}
              </td>
            </tr>
            <tr>
              <th scope="row">备注</th>
              <td>{{ pendingCreate?.comment || "—" }}</td>
            </tr>
          </tbody>
        </table>
        <p class="form-section-hint">确认后会立即调用 Cloudflare API，并写入一条新增审计记录。</p>
      </template>

      <template #footer>
        <template v-if="createStage === 'form'">
          <button class="button button--ghost" type="button" @click="createOpen = false">取消</button>
          <button class="button" type="button" @click="prepareCreate">下一步</button>
        </template>
        <template v-else>
          <button class="button button--ghost" type="button" :disabled="creating" @click="createStage = 'form'">
            返回修改
          </button>
          <button class="button" type="button" :disabled="creating" @click="submitCreate">
            {{ creating ? "新增中…" : "确认新增" }}
          </button>
        </template>
      </template>
    </AppModal>

    <AppModal :open="deleteOpen" title="删除 A 记录" max-width="720px" @close="deleteOpen = false">
      <p v-if="deleteLoading" class="hint">正在读取记录快照…</p>
      <p v-if="deleteError" class="alert alert--error">{{ deleteError }}</p>
      <template v-if="deletePreview">
        <p class="alert alert--warning">
          删除后无法恢复。请核对记录内容，并在下方输入完整记录名称以确认。
        </p>
        <table class="table">
          <tbody>
            <tr>
              <th scope="row">名称</th>
              <td class="cell-mono">{{ deletePreview.record.name }}</td>
            </tr>
            <tr>
              <th scope="row">IPv4</th>
              <td class="cell-mono">{{ deletePreview.record.content }}</td>
            </tr>
            <tr>
              <th scope="row">橙云 / TTL</th>
              <td>
                {{ deletePreview.record.proxied ? "已代理" : "仅 DNS" }} /
                {{ formatTtl(deletePreview.record.ttl) }}
              </td>
            </tr>
            <tr>
              <th scope="row">备注</th>
              <td>{{ deletePreview.record.comment || "—" }}</td>
            </tr>
          </tbody>
        </table>
        <label class="field">
          <span class="field-label">输入完整记录名称确认删除</span>
          <input
            v-model="deleteTypedName"
            class="input"
            type="text"
            autocomplete="off"
            :placeholder="deletePreview.record.name"
          />
        </label>
        <p class="form-section-hint">
          服务端会再次读取记录并核对快照令牌；若记录在确认前发生变化，删除会被拒绝。
        </p>
      </template>

      <template #footer>
        <button class="button button--ghost" type="button" @click="deleteOpen = false">取消</button>
        <button
          class="button button--danger"
          type="button"
          :disabled="deleteDeleting || deleteLoading || !deleteNameMatches"
          @click="confirmDelete"
        >
          {{ deleteDeleting ? "删除中…" : "确认删除" }}
        </button>
      </template>
    </AppModal>
  </div>
</template>

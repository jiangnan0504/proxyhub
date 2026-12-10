<script setup lang="ts">
import { onMounted, reactive, ref } from "vue";

import { describeError } from "@/api/client";
import {
  REFRESH_STATUS_LABELS,
  createSubscription,
  deleteSubscription,
  listSubscriptions,
  refreshSubscription,
  revealSubscriptionUrl,
  updateSubscription,
  updateSubscriptionSchedule,
  type RefreshResult,
  type RefreshStatus,
  type Subscription,
} from "@/api/subscriptions";
import AppModal from "@/components/AppModal.vue";
import PaginationBar from "@/components/PaginationBar.vue";

const subscriptions = ref<Subscription[]>([]);
const loading = ref(false);
const listError = ref("");
const meta = reactive({ page: 1, page_size: 20, total: 0, total_pages: 1 });

const refreshingId = ref<number | null>(null);
const lastResults = reactive<Record<number, RefreshResult>>({});

const formOpen = ref(false);
const formMode = ref<"create" | "edit">("create");
const editingId = ref<number | null>(null);
const formError = ref("");
const saving = ref(false);
const showUrlInForm = ref(false);
const form = reactive({
  name: "",
  url: "",
  enabled: true,
  autoRefreshEnabled: false,
  autoRefreshInterval: "60",
});

const pendingDelete = ref<Subscription | null>(null);
const deleteNodes = ref(true);
const deleteError = ref("");
const deleting = ref(false);

const revealTarget = ref<Subscription | null>(null);
const revealedUrl = ref("");
const revealError = ref("");
const revealing = ref(false);

function statusLabel(status: RefreshStatus): string {
  return REFRESH_STATUS_LABELS[status] ?? status;
}

function statusClass(status: RefreshStatus): string {
  switch (status) {
    case "success":
      return "badge--ok";
    case "partial":
      return "badge--warning";
    case "failed":
      return "badge--error";
    default:
      return "badge--muted";
  }
}

function formatTime(value: string | null): string {
  if (!value) {
    return "—";
  }
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString("zh-CN");
}

function resultSummary(subscription: Subscription): string {
  const live = lastResults[subscription.id];
  if (live) {
    return live.message;
  }
  if (subscription.last_refresh_status === "never") {
    return "尚未刷新";
  }
  if (subscription.last_refresh_status === "empty") {
    return "订阅内容格式有效，但未包含任何节点（已保留原有节点）";
  }
  return `新增 ${subscription.last_added} · 更新 ${subscription.last_updated} · 移除 ${subscription.last_removed} · 重复 ${subscription.last_duplicate} · 解析失败 ${subscription.last_failed}`;
}

async function loadSubscriptions(): Promise<void> {
  loading.value = true;
  listError.value = "";
  try {
    const page = await listSubscriptions(meta.page, meta.page_size);
    subscriptions.value = page.items;
    meta.total = page.meta.total;
    meta.total_pages = page.meta.total_pages;
  } catch (error) {
    listError.value = describeError(error);
    subscriptions.value = [];
  } finally {
    loading.value = false;
  }
}

function changePage(page: number): void {
  meta.page = page;
  void loadSubscriptions();
}

function openCreate(): void {
  formMode.value = "create";
  editingId.value = null;
  form.name = "";
  form.url = "";
  form.enabled = true;
  form.autoRefreshEnabled = false;
  form.autoRefreshInterval = "60";
  formError.value = "";
  showUrlInForm.value = false;
  formOpen.value = true;
}

function openEdit(subscription: Subscription): void {
  formMode.value = "edit";
  editingId.value = subscription.id;
  form.name = subscription.name;
  form.url = "";
  form.enabled = subscription.enabled;
  form.autoRefreshEnabled = subscription.auto_refresh_enabled;
  form.autoRefreshInterval = String(subscription.auto_refresh_interval_minutes ?? 60);
  formError.value = "";
  showUrlInForm.value = false;
  formOpen.value = true;
}

async function submitForm(): Promise<void> {
  formError.value = "";
  if (!form.name.trim()) {
    formError.value = "请填写订阅名称";
    return;
  }
  if (formMode.value === "create" && !form.url.trim()) {
    formError.value = "请填写订阅地址";
    return;
  }

  const interval = Number(form.autoRefreshInterval);
  if (form.autoRefreshEnabled && (!Number.isInteger(interval) || interval < 1)) {
    formError.value = "自动刷新周期必须是大于 0 的整数（分钟）";
    return;
  }

  saving.value = true;
  try {
    let targetId: number | null = editingId.value;
    if (formMode.value === "create") {
      const created = await createSubscription({
        name: form.name.trim(),
        url: form.url.trim(),
        enabled: form.enabled,
      });
      targetId = created.id;
    } else if (editingId.value !== null) {
      const payload: { name: string; enabled: boolean; url?: string } = {
        name: form.name.trim(),
        enabled: form.enabled,
      };
      if (form.url.trim()) {
        payload.url = form.url.trim();
      }
      await updateSubscription(editingId.value, payload);
    }

    if (targetId !== null) {
      await updateSubscriptionSchedule(targetId, {
        auto_refresh_enabled: form.autoRefreshEnabled,
        auto_refresh_interval_minutes: form.autoRefreshEnabled ? interval : undefined,
      });
    }

    formOpen.value = false;
    await loadSubscriptions();
  } catch (error) {
    formError.value = describeError(error);
  } finally {
    saving.value = false;
  }
}

async function runRefresh(subscription: Subscription): Promise<void> {
  refreshingId.value = subscription.id;
  listError.value = "";
  try {
    const result = await refreshSubscription(subscription.id);
    lastResults[subscription.id] = result;
    await loadSubscriptions();
  } catch (error) {
    listError.value = describeError(error);
  } finally {
    refreshingId.value = null;
  }
}

async function confirmDelete(): Promise<void> {
  if (!pendingDelete.value) {
    return;
  }
  deleting.value = true;
  deleteError.value = "";
  try {
    await deleteSubscription(pendingDelete.value.id, deleteNodes.value);
    pendingDelete.value = null;
    await loadSubscriptions();
  } catch (error) {
    deleteError.value = describeError(error);
  } finally {
    deleting.value = false;
  }
}

async function revealUrl(subscription: Subscription): Promise<void> {
  revealTarget.value = subscription;
  revealedUrl.value = "";
  revealError.value = "";
  revealing.value = true;
  try {
    const result = await revealSubscriptionUrl(subscription.id);
    revealedUrl.value = result.url;
  } catch (error) {
    revealError.value = describeError(error);
  } finally {
    revealing.value = false;
  }
}

onMounted(loadSubscriptions);
</script>

<template>
  <div class="page">
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">机场订阅</h2>
          <p class="card-text">
            手动刷新会先完整获取并解析订阅内容，确认有效后才更新节点；失败时保留原有节点。
          </p>
        </div>
        <div class="card-actions">
          <button class="button button--ghost" type="button" @click="loadSubscriptions">刷新列表</button>
          <button class="button" type="button" @click="openCreate">新增订阅</button>
        </div>
      </div>

      <p v-if="listError" class="alert alert--error">{{ listError }}</p>

      <p v-if="loading" class="hint">加载中…</p>
      <p v-else-if="!subscriptions.length" class="hint">还没有订阅。点击「新增订阅」添加第一个机场订阅地址。</p>

      <table v-else class="table">
        <thead>
          <tr>
            <th scope="col">名称</th>
            <th scope="col">订阅地址（脱敏）</th>
            <th scope="col">状态</th>
            <th scope="col">最近刷新</th>
            <th scope="col">刷新结果</th>
            <th scope="col">节点数</th>
            <th scope="col">自动刷新</th>
            <th scope="col">操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="subscription in subscriptions" :key="subscription.id">
            <td>
              <div class="cell-title">{{ subscription.name }}</div>
              <div v-if="!subscription.enabled" class="cell-sub">已停用</div>
            </td>
            <td class="cell-mono cell-masked">{{ subscription.url_masked }}</td>
            <td>
              <span class="badge" :class="statusClass(subscription.last_refresh_status)">
                {{ statusLabel(subscription.last_refresh_status) }}
              </span>
            </td>
            <td>{{ formatTime(subscription.last_refresh_at) }}</td>
            <td>
              <div>{{ resultSummary(subscription) }}</div>
              <div v-if="subscription.last_error" class="cell-sub cell-sub--error">
                {{ subscription.last_error }}
              </div>
            </td>
            <td>{{ subscription.node_count }}</td>
            <td>
              <div v-if="subscription.auto_refresh_enabled" class="cell-title">每 {{ subscription.auto_refresh_interval_minutes }} 分钟</div>
              <div v-else class="cell-sub">未启用</div>
              <div v-if="subscription.next_refresh_at" class="cell-sub">
                下次 {{ formatTime(subscription.next_refresh_at) }}
              </div>
            </td>
            <td>
              <div class="row-actions">
                <button
                  class="button button--small"
                  type="button"
                  :disabled="refreshingId === subscription.id"
                  @click="runRefresh(subscription)"
                >
                  {{ refreshingId === subscription.id ? "刷新中…" : "刷新" }}
                </button>
                <button class="button button--small button--ghost" type="button" @click="openEdit(subscription)">
                  编辑
                </button>
                <button class="button button--small button--ghost" type="button" @click="revealUrl(subscription)">
                  显示地址
                </button>
                <button
                  class="button button--small button--danger"
                  type="button"
                  @click="pendingDelete = subscription; deleteNodes = true; deleteError = ''"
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
      :title="formMode === 'create' ? '新增订阅' : '编辑订阅'"
      @close="formOpen = false"
    >
      <p v-if="formError" class="alert alert--error">{{ formError }}</p>

      <label class="field">
        <span class="field-label">订阅名称</span>
        <input v-model="form.name" class="input" type="text" placeholder="例如 主机场" />
      </label>

      <label class="field">
        <span class="field-label">订阅地址</span>
        <input
          v-model="form.url"
          class="input"
          :type="showUrlInForm ? 'text' : 'password'"
          autocomplete="off"
          :placeholder="formMode === 'edit' ? '留空表示不修改现有地址' : 'https://example.com/api/v1/client/subscribe?token=...'"
        />
      </label>
      <label class="field field--checkbox">
        <input v-model="showUrlInForm" type="checkbox" />
        <span>显示地址明文（含令牌，请勿在公共环境展示）</span>
      </label>

      <label class="field field--checkbox">
        <input v-model="form.enabled" type="checkbox" />
        <span>启用该订阅</span>
      </label>

      <h4 class="form-section-title">自动刷新</h4>
      <label class="field field--checkbox">
        <input v-model="form.autoRefreshEnabled" type="checkbox" />
        <span>按周期自动刷新该订阅（由后端调度器触发）</span>
      </label>
      <label class="field">
        <span class="field-label">刷新周期（分钟，1 ~ 10080）</span>
        <input
          v-model="form.autoRefreshInterval"
          class="input"
          type="number"
          min="1"
          max="10080"
          :disabled="!form.autoRefreshEnabled"
        />
      </label>
      <p class="form-section-hint">
        下一次刷新时间从「上次刷新时间 + 周期」起算，保存设置不会立刻触发抓取。
        调度器由后端单进程运行，手动刷新与自动刷新共用同一套逻辑与互斥锁。
      </p>

      <p class="form-section-hint">
        订阅地址只支持 http / https，且不允许指向本机、私有网络或云元数据地址。地址默认脱敏展示。
      </p>

      <template #footer>
        <button class="button button--ghost" type="button" @click="formOpen = false">取消</button>
        <button class="button" type="button" :disabled="saving" @click="submitForm">
          {{ saving ? "保存中…" : "保存" }}
        </button>
      </template>
    </AppModal>

    <AppModal :open="pendingDelete !== null" title="删除订阅" @close="pendingDelete = null">
      <p>确定要删除订阅「<strong>{{ pendingDelete?.name }}</strong>」吗？</p>
      <label class="field field--checkbox">
        <input v-model="deleteNodes" type="checkbox" />
        <span>同时删除仅由该订阅提供、且未被手动编辑的节点</span>
      </label>
      <p class="form-section-hint">
        手动添加或编辑过的节点、以及仍被其他订阅提供的节点始终会保留。
      </p>
      <p v-if="deleteError" class="alert alert--error">{{ deleteError }}</p>

      <template #footer>
        <button class="button button--ghost" type="button" @click="pendingDelete = null">取消</button>
        <button class="button button--danger" type="button" :disabled="deleting" @click="confirmDelete">
          {{ deleting ? "删除中…" : "确认删除" }}
        </button>
      </template>
    </AppModal>

    <AppModal :open="revealTarget !== null" title="完整订阅地址" @close="revealTarget = null">
      <p class="alert alert--warning">
        该地址可能包含访问令牌，属于敏感信息，请勿截图或分享。
      </p>
      <p v-if="revealError" class="alert alert--error">{{ revealError }}</p>
      <p v-else-if="revealing" class="hint">读取中…</p>
      <p v-else class="mono-block">{{ revealedUrl }}</p>

      <template #footer>
        <button class="button button--ghost" type="button" @click="revealTarget = null">关闭</button>
      </template>
    </AppModal>
  </div>
</template>
<script setup lang="ts">
import { computed, onMounted, reactive, ref } from "vue";

import { describeError } from "@/api/client";
import { listSubscriptions, type Subscription } from "@/api/subscriptions";
import {
  TASK_STATUS_LABELS,
  TASK_TRIGGER_LABELS,
  TASK_TYPE_LABELS,
  cleanupTasks,
  getSchedulerStatus,
  getTaskSummary,
  listTasks,
  type SchedulerStatus,
  type TaskRun,
  type TaskSummary,
} from "@/api/tasks";
import AppModal from "@/components/AppModal.vue";
import PaginationBar from "@/components/PaginationBar.vue";

const STATUS_OPTIONS = Object.entries(TASK_STATUS_LABELS).map(([value, label]) => ({ value, label }));

const tasks = ref<TaskRun[]>([]);
const subscriptions = ref<Subscription[]>([]);
const summary = ref<TaskSummary | null>(null);
const scheduler = ref<SchedulerStatus | null>(null);

const loading = ref(false);
const listError = ref("");
const meta = reactive({ page: 1, page_size: 20, total: 0, total_pages: 1 });
const filters = reactive<{ status: string; subscriptionId: string }>({ status: "", subscriptionId: "" });

const detail = ref<TaskRun | null>(null);

const cleanupOpen = ref(false);
const cleaning = ref(false);
const cleanupError = ref("");
const cleanupMessage = ref("");

/** 调度器没有在运行时给出明确提示：自动刷新不会执行，手动刷新仍然可用。 */
const schedulerWarning = computed(() => {
  if (!scheduler.value) {
    return "";
  }
  if (!scheduler.value.enabled) {
    return "自动刷新调度器已关闭（PROXYHUB_SCHEDULER_ENABLED=false）：订阅不会自动刷新，手动刷新不受影响。";
  }
  if (!scheduler.value.running) {
    return "自动刷新调度器当前没有在运行：请检查后端进程状态与日志。";
  }
  return "";
});

function statusLabel(status: string): string {
  return TASK_STATUS_LABELS[status as keyof typeof TASK_STATUS_LABELS] ?? status;
}

function statusClass(status: string): string {
  switch (status) {
    case "success":
      return "badge--ok";
    case "partial":
    case "running":
    case "empty":
      return "badge--warning";
    case "failed":
      return "badge--error";
    default:
      return "badge--muted";
  }
}

function triggerLabel(trigger: string): string {
  return TASK_TRIGGER_LABELS[trigger as keyof typeof TASK_TRIGGER_LABELS] ?? trigger;
}

function typeLabel(taskType: string): string {
  return TASK_TYPE_LABELS[taskType as keyof typeof TASK_TYPE_LABELS] ?? taskType;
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
  if (value < 1000) {
    return `${value} ms`;
  }
  return `${(value / 1000).toFixed(1)} s`;
}

function nodeChange(task: TaskRun): string {
  if (task.task_type === "ddns_sync" || task.status === "skipped") {
    return "—";
  }
  return `+${task.added} / ~${task.updated} / -${task.removed}`;
}

function targetLabel(task: TaskRun): string {
  if (task.task_type === "ddns_sync") {
    if (task.ddns_record_name) {
      return `DDNS：${task.ddns_record_name}`;
    }
    return task.ddns_record_id === null ? "DDNS 记录已删除" : `DDNS：#${task.ddns_record_id}`;
  }
  if (task.subscription_name) {
    return task.subscription_name;
  }
  return task.subscription_id === null ? "订阅已删除" : `#${task.subscription_id}`;
}

async function loadTasks(): Promise<void> {
  loading.value = true;
  listError.value = "";
  try {
    const page = await listTasks({
      page: meta.page,
      page_size: meta.page_size,
      status: filters.status || undefined,
      subscription_id: filters.subscriptionId ? Number(filters.subscriptionId) : undefined,
    });
    tasks.value = page.items;
    meta.total = page.meta.total;
    meta.total_pages = page.meta.total_pages;
  } catch (error) {
    listError.value = describeError(error);
    tasks.value = [];
  } finally {
    loading.value = false;
  }
}

async function loadSummary(): Promise<void> {
  try {
    summary.value = await getTaskSummary();
  } catch {
    summary.value = null;
  }
}

async function loadScheduler(): Promise<void> {
  try {
    scheduler.value = await getSchedulerStatus();
  } catch {
    scheduler.value = null;
  }
}

async function loadSubscriptions(): Promise<void> {
  try {
    const page = await listSubscriptions(1, 100);
    subscriptions.value = page.items;
  } catch {
    subscriptions.value = [];
  }
}

async function refreshAll(): Promise<void> {
  meta.page = 1;
  await Promise.all([loadTasks(), loadSummary(), loadScheduler()]);
}

function applyFilters(): void {
  meta.page = 1;
  void loadTasks();
}

function resetFilters(): void {
  filters.status = "";
  filters.subscriptionId = "";
  applyFilters();
}

function changePage(page: number): void {
  meta.page = page;
  void loadTasks();
}

function openCleanup(): void {
  cleanupError.value = "";
  cleanupMessage.value = "";
  cleanupOpen.value = true;
}

async function confirmCleanup(): Promise<void> {
  cleaning.value = true;
  cleanupError.value = "";
  try {
    const result = await cleanupTasks();
    cleanupMessage.value = `已删除 ${result.removed} 条历史记录，当前保留 ${result.keep} 条（保留策略：${result.retention_days} 天 / 最多 ${result.max_rows} 条）。`;
    await refreshAll();
  } catch (error) {
    cleanupError.value = describeError(error);
  } finally {
    cleaning.value = false;
  }
}

onMounted(() => {
  void refreshAll();
  void loadSubscriptions();
});
</script>

<template>
  <div class="page">
    <p v-if="listError" class="alert alert--error">{{ listError }}</p>
    <p v-if="schedulerWarning" class="alert alert--warning">{{ schedulerWarning }}</p>

    <section class="stats">
      <div class="stat">
        <span class="stat-label">任务记录总数</span>
        <span class="stat-value">{{ summary ? summary.total : "—" }}</span>
      </div>
      <div class="stat">
        <span class="stat-label">正在执行</span>
        <span class="stat-value">{{ summary ? summary.running : "—" }}</span>
      </div>
      <div class="stat">
        <span class="stat-label">最近 24 小时失败</span>
        <span class="stat-value">{{ summary ? summary.failed_last_24h : "—" }}</span>
      </div>
      <div class="stat">
        <span class="stat-label">保留策略</span>
        <span class="stat-value">
          {{ summary ? `${summary.retention_days} 天 / ${summary.max_rows} 条` : "—" }}
        </span>
      </div>
    </section>

    <section class="card">
      <header class="card-header">
        <h2 class="card-title">调度器状态</h2>
        <div class="card-actions">
          <button class="button button--small button--ghost" type="button" @click="refreshAll">刷新</button>
          <button class="button button--small button--ghost" type="button" @click="openCleanup">
            清理历史记录
          </button>
        </div>
      </header>

      <p v-if="!scheduler" class="hint">无法读取调度器状态。</p>
      <template v-else>
        <dl class="meta-row">
          <div>
            <dt>运行模式</dt>
            <dd>{{ scheduler.mode === "single-process" ? "单进程（single-process）" : scheduler.mode }}</dd>
          </div>
          <div>
            <dt>是否启用</dt>
            <dd>
              <span class="badge" :class="scheduler.enabled ? 'badge--ok' : 'badge--muted'">
                {{ scheduler.enabled ? "已启用" : "已关闭" }}
              </span>
            </dd>
          </div>
          <div>
            <dt>调度线程</dt>
            <dd>
              <span class="badge" :class="scheduler.running ? 'badge--ok' : 'badge--warning'">
                {{ scheduler.running ? "运行中" : "未运行" }}
              </span>
            </dd>
          </div>
          <div>
            <dt>轮询间隔</dt>
            <dd>{{ scheduler.poll_seconds }} 秒</dd>
          </div>
          <div>
            <dt>最近一次轮询</dt>
            <dd>{{ formatTime(scheduler.last_tick_at) }}</dd>
          </div>
        </dl>
        <p class="card-footnote">{{ scheduler.note }}</p>
      </template>
    </section>

    <section class="card">
      <header class="card-header">
        <h2 class="card-title">任务日志</h2>
        <div class="card-actions">
          <span class="hint">订阅刷新在「机场订阅」触发，DDNS 同步在「DDNS」页面触发。</span>
        </div>
      </header>

      <div class="filter-bar">
        <label class="field field--inline">
          <span class="field-label">状态</span>
          <select v-model="filters.status" class="input" @change="applyFilters">
            <option value="">全部状态</option>
            <option v-for="option in STATUS_OPTIONS" :key="option.value" :value="option.value">
              {{ option.label }}
            </option>
          </select>
        </label>

        <label class="field field--inline">
          <span class="field-label">订阅</span>
          <select v-model="filters.subscriptionId" class="input" @change="applyFilters">
            <option value="">全部订阅</option>
            <option v-for="item in subscriptions" :key="item.id" :value="String(item.id)">
              {{ item.name }}
            </option>
          </select>
        </label>

        <div class="filter-actions">
          <button class="button button--small button--ghost" type="button" @click="resetFilters">
            重置
          </button>
        </div>
      </div>

      <p v-if="loading" class="hint">加载中…</p>
      <p v-else-if="tasks.length === 0" class="hint">
        暂无任务记录。订阅刷新或 DDNS 同步完成后会在这里留下执行记录。
      </p>

      <table v-else class="table">
        <thead>
          <tr>
            <th>开始时间</th>
            <th>任务</th>
            <th>触发</th>
            <th>关联对象</th>
            <th>状态</th>
            <th>耗时</th>
            <th>节点变化</th>
            <th>摘要</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="task in tasks" :key="task.id">
            <td>{{ formatTime(task.started_at) }}</td>
            <td>{{ typeLabel(task.task_type) }}</td>
            <td>{{ triggerLabel(task.trigger) }}</td>
            <td>{{ targetLabel(task) }}</td>
            <td>
              <span class="badge" :class="statusClass(task.status)">{{ statusLabel(task.status) }}</span>
            </td>
            <td>{{ formatDuration(task.duration_ms) }}</td>
            <td class="cell-mono">{{ nodeChange(task) }}</td>
            <td>
              <div>{{ task.message || "—" }}</div>
              <div v-if="task.error" class="cell-sub cell-sub--error">{{ task.error }}</div>
            </td>
            <td>
              <button class="button button--small button--ghost" type="button" @click="detail = task">
                详情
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

    <AppModal :open="detail !== null" title="任务详情" @close="detail = null">
      <template v-if="detail">
        <dl class="meta-row">
          <div>
            <dt>任务 id</dt>
            <dd>{{ detail.id }}</dd>
          </div>
          <div>
            <dt>任务类型</dt>
            <dd>{{ typeLabel(detail.task_type) }}</dd>
          </div>
          <div>
            <dt>触发来源</dt>
            <dd>{{ triggerLabel(detail.trigger) }}</dd>
          </div>
          <div>
            <dt>状态</dt>
            <dd>
              <span class="badge" :class="statusClass(detail.status)">{{ statusLabel(detail.status) }}</span>
            </dd>
          </div>
          <div>
            <dt>关联对象</dt>
            <dd>{{ targetLabel(detail) }}</dd>
          </div>
          <div>
            <dt>计划时间</dt>
            <dd>{{ formatTime(detail.planned_at) }}</dd>
          </div>
          <div>
            <dt>开始时间</dt>
            <dd>{{ formatTime(detail.started_at) }}</dd>
          </div>
          <div>
            <dt>结束时间</dt>
            <dd>{{ formatTime(detail.finished_at) }}</dd>
          </div>
          <div>
            <dt>耗时</dt>
            <dd>{{ formatDuration(detail.duration_ms) }}</dd>
          </div>
          <div>
            <dt>新增 / 更新 / 移除</dt>
            <dd>{{ detail.added }} / {{ detail.updated }} / {{ detail.removed }}</dd>
          </div>
          <div>
            <dt>重复 / 解析失败</dt>
            <dd>{{ detail.duplicate }} / {{ detail.failed }}</dd>
          </div>
          <div>
            <dt>刷新后来源节点数</dt>
            <dd>{{ detail.node_count }}</dd>
          </div>
        </dl>

        <p v-if="detail.message" class="card-text">{{ detail.message }}</p>
        <p v-if="detail.error" class="alert alert--error">{{ detail.error }}</p>
        <p v-else-if="detail.status === 'failed'" class="hint">该任务没有提供错误摘要。</p>
        <p class="form-section-hint">
          任务日志只保存订阅名称与脱敏摘要，不包含订阅地址、UUID、密码或密钥。
        </p>
      </template>

      <template #footer>
        <button class="button button--ghost" type="button" @click="detail = null">关闭</button>
      </template>
    </AppModal>

    <AppModal :open="cleanupOpen" title="清理历史任务日志" @close="cleanupOpen = false">
      <p>
        将按保留策略删除过期记录（最多保留
        {{ summary ? summary.retention_days : "—" }} 天、{{ summary ? summary.max_rows : "—" }} 条）。
        正在执行中的记录不会被删除。
      </p>
      <p v-if="cleanupMessage" class="alert alert--warning">{{ cleanupMessage }}</p>
      <p v-if="cleanupError" class="alert alert--error">{{ cleanupError }}</p>

      <template #footer>
        <button class="button button--ghost" type="button" @click="cleanupOpen = false">关闭</button>
        <button class="button button--danger" type="button" :disabled="cleaning" @click="confirmCleanup">
          {{ cleaning ? "清理中…" : "执行清理" }}
        </button>
      </template>
    </AppModal>
  </div>
</template>
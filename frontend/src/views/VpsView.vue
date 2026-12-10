<script setup lang="ts">
import { computed, onMounted, reactive, ref } from "vue";
import { useRouter } from "vue-router";

import { describeError } from "@/api/client";
import {
  checkServer,
  createServer,
  deleteServer,
  fetchSummary,
  listServers,
  type VpsServer,
  type VpsServerPayload,
  type VpsSummary,
} from "@/api/vps";
import AppModal from "@/components/AppModal.vue";

const router = useRouter();

const servers = ref<VpsServer[]>([]);
const summary = ref<VpsSummary | null>(null);
const loading = ref(false);
const errorMessage = ref("");
const notice = ref("");

const showCreate = ref(false);
const saving = ref(false);
const form = reactive({
  name: "",
  host: "",
  node_host: "",
  ssh_port: 22,
  ssh_user: "root",
  auth_method: "password" as "password" | "key",
  password: "",
  private_key: "",
  remark: "",
});

const checkingId = ref<number | null>(null);

const statusLabel = computed(() => (value: string) => {
  if (value === "online") return "在线";
  if (value === "offline") return "离线";
  return "未检测";
});

function statusClass(status: string): string {
  if (status === "online") return "badge--ok";
  if (status === "offline") return "badge--error";
  return "badge--muted";
}

async function load(): Promise<void> {
  loading.value = true;
  errorMessage.value = "";
  try {
    const [page, summaryResult] = await Promise.all([listServers(1, 100), fetchSummary()]);
    servers.value = page.items;
    summary.value = summaryResult;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    loading.value = false;
  }
}

function openCreate(): void {
  Object.assign(form, {
    name: "",
    host: "",
    node_host: "",
    ssh_port: 22,
    ssh_user: "root",
    auth_method: "password",
    password: "",
    private_key: "",
    remark: "",
  });
  showCreate.value = true;
}

async function submitCreate(): Promise<void> {
  saving.value = true;
  errorMessage.value = "";
  try {
    const payload: VpsServerPayload = {
      name: form.name.trim(),
      host: form.host.trim(),
      node_host: form.node_host.trim() || null,
      ssh_port: Number(form.ssh_port),
      ssh_user: form.ssh_user.trim(),
      auth_method: form.auth_method,
      remark: form.remark.trim() || null,
    };
    if (form.auth_method === "password") {
      payload.password = form.password;
    } else {
      payload.private_key = form.private_key;
    }
    await createServer(payload);
    showCreate.value = false;
    notice.value = "服务器已登记，请先执行一次「探活」以记录主机指纹。";
    await load();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    saving.value = false;
  }
}

async function runCheck(server: VpsServer): Promise<void> {
  checkingId.value = server.id;
  errorMessage.value = "";
  try {
    const result = await checkServer(server.id);
    if (result.error) {
      errorMessage.value = `探活失败：${result.error}`;
    } else {
      notice.value = `探活成功，延迟 ${result.latency_ms ?? "-"} ms。`;
    }
    await load();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    checkingId.value = null;
  }
}

async function removeServer(server: VpsServer): Promise<void> {
  if (!window.confirm(`确定删除服务器「${server.name}」？其面板、证书与操作记录会一并删除。`)) {
    return;
  }
  try {
    await deleteServer(server.id);
    notice.value = "服务器已删除。";
    await load();
  } catch (error) {
    errorMessage.value = describeError(error);
  }
}

function openDetail(server: VpsServer): void {
  void router.push({ name: "vps-detail", params: { id: server.id } });
}

function openConsole(server: VpsServer): void {
  void router.push({ name: "vps-detail", params: { id: server.id }, query: { section: "ssh" } });
}

onMounted(load);
</script>

<template>
  <div class="page">
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">VPS 管理</h2>
          <p class="card-text">
            登记服务器后可通过 SSH 探活、安装 3x-ui / S-UI 面板并管理证书。密码与私钥加密保存，接口不会回显。
          </p>
        </div>
        <div class="card-actions">
          <button class="button button--ghost" type="button" :disabled="loading" @click="load">
            {{ loading ? "刷新中…" : "刷新" }}
          </button>
          <button class="button" type="button" @click="openCreate">添加服务器</button>
        </div>
      </div>

      <dl v-if="summary" class="stats">
        <div class="stat">
          <dt>服务器</dt>
          <dd>{{ summary.servers_total }} 台</dd>
        </div>
        <div class="stat">
          <dt>在线</dt>
          <dd>{{ summary.servers_online }} 台</dd>
        </div>
        <div class="stat">
          <dt>面板</dt>
          <dd>{{ summary.panels_total }} 个</dd>
        </div>
        <div class="stat">
          <dt>证书临期</dt>
          <dd>{{ summary.certificates_expiring }} / {{ summary.certificates_total }}</dd>
        </div>
      </dl>

      <p v-if="errorMessage" class="alert alert--error">{{ errorMessage }}</p>
      <p v-if="notice" class="alert">{{ notice }}</p>
    </section>

    <section class="card">
      <div class="card-header">
        <h2 class="card-title">服务器列表</h2>
      </div>

      <p v-if="!servers.length && !loading" class="hint">
        还没有登记服务器。点击右上角「添加服务器」开始。
      </p>

      <div v-else class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th>名称</th>
              <th>地址</th>
              <th>状态</th>
              <th>延迟</th>
              <th>面板</th>
              <th>最近检测</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="server in servers" :key="server.id">
              <td>
                <button class="link" type="button" @click="openDetail(server)">{{ server.name }}</button>
                <div v-if="server.remark" class="cell-sub">{{ server.remark }}</div>
              </td>
              <td class="cell-mono">
                {{ server.ssh_user }}@{{ server.host }}:{{ server.ssh_port }}
                <div v-if="server.node_host" class="cell-sub">节点：{{ server.node_host }}</div>
              </td>
              <td><span class="badge" :class="statusClass(server.status)">{{ statusLabel(server.status) }}</span></td>
              <td>{{ server.last_latency_ms != null ? `${server.last_latency_ms} ms` : "-" }}</td>
              <td>{{ server.panel_count }}</td>
              <td class="cell-sub">
                {{ server.last_checked_at ? new Date(server.last_checked_at).toLocaleString("zh-CN") : "从未" }}
                <div v-if="server.last_error" class="cell-sub--error">{{ server.last_error }}</div>
              </td>
              <td class="row-actions">
                <button class="button button--small" type="button" :disabled="checkingId === server.id" @click="runCheck(server)">
                  {{ checkingId === server.id ? "检测中…" : "探活" }}
                </button>
                <button class="button button--small button--ghost" type="button" @click="openConsole(server)">终端/文件</button>
                <button class="button button--small button--ghost" type="button" @click="openDetail(server)">管理</button>
                <button class="button button--small button--danger" type="button" @click="removeServer(server)">删除</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <AppModal :open="showCreate" title="添加服务器" @close="showCreate = false">
      <div class="form-grid">
        <label class="field">
          <span class="field-label">名称</span>
          <input v-model="form.name" class="input" placeholder="例如 hk-01" />
        </label>
        <label class="field">
          <span class="field-label">主机地址</span>
          <input v-model="form.host" class="input" placeholder="IP 或域名" />
        </label>
        <label class="field">
          <span class="field-label">节点对外地址（可选）</span>
          <input v-model="form.node_host" class="input" placeholder="留空则使用面板域名或主机地址" />
        </label>
        <label class="field">
          <span class="field-label">SSH 端口</span>
          <input v-model.number="form.ssh_port" class="input" type="number" min="1" max="65535" />
        </label>
        <label class="field">
          <span class="field-label">SSH 用户</span>
          <input v-model="form.ssh_user" class="input" placeholder="root" />
        </label>
        <label class="field field--wide">
          <span class="field-label">认证方式</span>
          <select v-model="form.auth_method" class="input">
            <option value="password">密码</option>
            <option value="key">私钥</option>
          </select>
        </label>
        <label v-if="form.auth_method === 'password'" class="field field--wide">
          <span class="field-label">SSH 密码</span>
          <input v-model="form.password" class="input" type="password" autocomplete="new-password" />
        </label>
        <label v-else class="field field--wide">
          <span class="field-label">SSH 私钥</span>
          <textarea v-model="form.private_key" class="textarea" rows="6" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
        </label>
        <label class="field field--wide">
          <span class="field-label">备注</span>
          <input v-model="form.remark" class="input" placeholder="可选" />
        </label>
      </div>
      <p class="hint">
        用户名与密码会加密保存，保存一次后终端和文件上传会自动复用。首次连接会记录主机指纹；
        之后指纹变化会被阻断并要求确认。
      </p>

      <template #footer>
        <button class="button button--ghost" type="button" @click="showCreate = false">取消</button>
        <button class="button" type="button" :disabled="saving" @click="submitCreate">
          {{ saving ? "保存中…" : "保存" }}
        </button>
      </template>
    </AppModal>
  </div>
</template>

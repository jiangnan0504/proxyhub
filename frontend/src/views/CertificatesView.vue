<script setup lang="ts">
import { computed, onMounted, reactive, ref } from "vue";

import {
  checkCertificate,
  fetchCertificateSummary,
  getCertificate,
  issueCertificate,
  listCertificates,
  renewCertificate,
  syncCertificate,
  updateCertificate,
  type Certificate,
  type CertificateDetail,
  type CertificateStatus,
  type CertificateSummary,
  type IssueCertificatePayload,
} from "@/api/certificates";
import { getOperation, listServers, type VpsServer } from "@/api/vps";

const certificates = ref<Certificate[]>([]);
const summary = ref<CertificateSummary | null>(null);
const servers = ref<VpsServer[]>([]);
const detail = ref<CertificateDetail | null>(null);
const loading = ref(false);
const busyId = ref<number | null>(null);
const errorMessage = ref("");
const notice = ref("");
const showIssue = ref(false);
const operationText = ref("");

const form = reactive<IssueCertificatePayload>({
  server_id: 0,
  domain: "",
  email: "",
  staging: false,
  bind: true,
});

const sortedCertificates = computed(() =>
  [...certificates.value].sort((left, right) => {
    const leftTime = left.not_after ? new Date(left.not_after).getTime() : Number.MAX_SAFE_INTEGER;
    const rightTime = right.not_after ? new Date(right.not_after).getTime() : Number.MAX_SAFE_INTEGER;
    return leftTime - rightTime;
  }),
);

async function load(): Promise<void> {
  loading.value = true;
  errorMessage.value = "";
  try {
    const [rows, stats, serverPage] = await Promise.all([
      listCertificates(),
      fetchCertificateSummary(),
      listServers(1, 100),
    ]);
    certificates.value = rows;
    summary.value = stats;
    servers.value = serverPage.items;
    if (!form.server_id && serverPage.items.length > 0) {
      form.server_id = serverPage.items[0].id;
    }
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : "加载证书列表失败";
  } finally {
    loading.value = false;
  }
}

function statusText(status: CertificateStatus): string {
  const mapping: Record<CertificateStatus, string> = {
    active: "有效",
    expiring: "临期",
    expired: "已过期",
    failed: "续期失败",
    pending: "待处理",
  };
  return mapping[status] ?? status;
}

function statusClass(status: CertificateStatus): string {
  if (status === "active") return "badge--ok";
  if (status === "expiring") return "badge--warning";
  if (status === "expired" || status === "failed") return "badge--error";
  return "badge--muted";
}

function providerText(certificate: Certificate): string {
  return certificate.provider === "external" ? "外部证书" : "ProxyHub 管理";
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString("zh-CN") : "-";
}

function daysText(certificate: Certificate): string {
  if (certificate.days_remaining == null) return "-";
  if (certificate.days_remaining < 0) return `已过期 ${Math.abs(certificate.days_remaining)} 天`;
  return `${certificate.days_remaining} 天`;
}

function openIssue(): void {
  showIssue.value = true;
  errorMessage.value = "";
  notice.value = "";
}

async function watchOperation(operationId: number, label: string): Promise<void> {
  operationText.value = `${label}已提交（任务 #${operationId}）`;
  for (let attempt = 0; attempt < 90; attempt += 1) {
    await new Promise((resolve) => window.setTimeout(resolve, 4000));
    try {
      const operation = await getOperation(operationId);
      if (operation.status === "running") {
        operationText.value = `${label}执行中…（任务 #${operationId}）`;
        continue;
      }
      if (operation.status === "succeeded") {
        operationText.value = `${label}完成（任务 #${operationId}）`;
        notice.value = `${label}完成。`;
      } else {
        operationText.value = `${label}失败（任务 #${operationId}）`;
        errorMessage.value = operation.error ?? `${label}失败`;
      }
      await load();
      if (detail.value) {
        detail.value = await getCertificate(detail.value.certificate.id);
      }
      return;
    } catch (error) {
      operationText.value = `${label}状态查询失败，请到「任务日志」查看（任务 #${operationId}）`;
      errorMessage.value = error instanceof Error ? error.message : "任务状态查询失败";
      return;
    }
  }
  operationText.value = `${label}仍在执行，请稍后刷新或到「任务日志」查看（任务 #${operationId}）`;
}

async function submitIssue(): Promise<void> {
  errorMessage.value = "";
  notice.value = "";
  if (!form.server_id) {
    errorMessage.value = "请选择服务器";
    return;
  }
  if (!form.domain.trim()) {
    errorMessage.value = "请输入域名";
    return;
  }
  if (!form.staging) {
    const server = servers.value.find((item) => item.id === form.server_id);
    const confirmed = window.confirm(
      `将为 ${form.domain.trim()} 签发正式证书并同步到 ${server?.name ?? "所选服务器"} 的面板与所有 TLS 入站，是否继续？`,
    );
    if (!confirmed) return;
  }
  try {
    const operation = await issueCertificate({
      server_id: form.server_id,
      domain: form.domain.trim(),
      email: form.email?.trim() || null,
      staging: form.staging,
      bind: form.bind,
    });
    showIssue.value = false;
    await watchOperation(operation.operation_id, form.staging ? "Staging 测试签发" : "证书签发");
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : "提交签发任务失败";
  }
}

async function runCheck(certificate: Certificate): Promise<void> {
  busyId.value = certificate.id;
  errorMessage.value = "";
  notice.value = "";
  try {
    const result = await checkCertificate(certificate.id);
    if (result.error) {
      errorMessage.value = `检查失败：${result.error}`;
    } else if (result.changed) {
      notice.value =
        certificate.provider === "external"
          ? "检测到外部证书指纹变化；该证书由外部工具维护，ProxyHub 不会自动改写。"
          : "检测到证书指纹变化，建议立即执行「一键同步」。";
    } else {
      notice.value = `检查完成，剩余 ${result.days_remaining ?? "-"} 天。`;
    }
    await load();
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : "检查证书失败";
  } finally {
    busyId.value = null;
  }
}

async function runSync(certificate: Certificate): Promise<void> {
  const confirmed = window.confirm(
    `将把 ${certificate.domain} 同步到面板和该面板所有 TLS 入站，并重启 3x-ui。这会把本面板的 TLS 节点统一到这张证书，是否继续？`,
  );
  if (!confirmed) return;
  busyId.value = certificate.id;
  try {
    const operation = await syncCertificate(certificate.id);
    await watchOperation(operation.operation_id, "证书同步");
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : "提交同步任务失败";
  } finally {
    busyId.value = null;
  }
}

async function runRenew(certificate: Certificate): Promise<void> {
  const confirmed = window.confirm(
    `将立即强制续期 ${certificate.domain}，续期后自动同步所有消费方。是否继续？`,
  );
  if (!confirmed) return;
  busyId.value = certificate.id;
  try {
    const operation = await renewCertificate(certificate.id);
    await watchOperation(operation.operation_id, "证书续期");
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : "提交续期任务失败";
  } finally {
    busyId.value = null;
  }
}

async function toggleAutoRenew(certificate: Certificate): Promise<void> {
  busyId.value = certificate.id;
  try {
    await updateCertificate(certificate.id, !certificate.auto_renew);
    await load();
    if (detail.value?.certificate.id === certificate.id) {
      detail.value = await getCertificate(certificate.id);
    }
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : "修改自动续期设置失败";
  } finally {
    busyId.value = null;
  }
}

async function openDetail(certificate: Certificate): Promise<void> {
  busyId.value = certificate.id;
  errorMessage.value = "";
  try {
    detail.value = await getCertificate(certificate.id);
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : "读取证书详情失败";
  } finally {
    busyId.value = null;
  }
}

onMounted(() => {
  void load();
});
</script>

<template>
  <section class="stack">
    <div class="section-head">
      <div>
        <h2 class="section-title">证书管理</h2>
        <p class="section-description">
          同一域名统一使用一张证书；续期后自动更新面板、TLS 入站、Hysteria2 pin、混淆网页与 Mihomo 配置。
        </p>
      </div>
      <div class="card-actions">
        <button class="button button--ghost" type="button" :disabled="loading" @click="load">
          {{ loading ? "刷新中…" : "刷新" }}
        </button>
        <button class="button" type="button" @click="openIssue">签发 / 接管证书</button>
      </div>
    </div>

    <dl v-if="summary" class="stats">
      <div class="stat"><dt>证书总数</dt><dd>{{ summary.total }}</dd></div>
      <div class="stat"><dt>有效</dt><dd>{{ summary.active }}</dd></div>
      <div class="stat"><dt>30 天内到期</dt><dd>{{ summary.expiring }}</dd></div>
      <div class="stat"><dt>已过期</dt><dd>{{ summary.expired }}</dd></div>
      <div class="stat"><dt>ProxyHub 管理</dt><dd>{{ summary.managed }}</dd></div>
    </dl>

    <p v-if="errorMessage" class="alert alert--error">{{ errorMessage }}</p>
    <p v-if="notice" class="alert">{{ notice }}</p>
    <p v-if="operationText" class="hint">{{ operationText }}</p>

    <div v-if="showIssue" class="card">
      <div class="card-header">
        <h3 class="card-title">签发 / 接管证书</h3>
        <button class="button button--small button--ghost" type="button" @click="showIssue = false">取消</button>
      </div>
      <div class="form-grid">
        <label class="field">
          <span class="field-label">服务器</span>
          <select v-model.number="form.server_id">
            <option v-for="server in servers" :key="server.id" :value="server.id">
              {{ server.name }}（{{ server.host }}）
            </option>
          </select>
        </label>
        <label class="field">
          <span class="field-label">域名</span>
          <input v-model="form.domain" type="text" placeholder="panel.example.com" autocomplete="off" />
        </label>
        <label class="field">
          <span class="field-label">ACME 邮箱（可选）</span>
          <input v-model="form.email" type="email" placeholder="admin@example.com" autocomplete="off" />
        </label>
        <label class="field field--checkbox">
          <input v-model="form.staging" type="checkbox" />
          <span>仅做 staging 测试（不写入数据库、不替换现有证书）</span>
        </label>
        <label class="field field--checkbox">
          <input v-model="form.bind" type="checkbox" />
          <span>签发后立即同步面板与所有 TLS 入站</span>
        </label>
      </div>
      <p class="hint">
        正式签发会覆盖服务器上的 <span class="cell-mono">/etc/proxyhub/certs/&lt;domain&gt;/</span>，
        并把该面板所有 TLS 入站统一到这张证书。建议先执行一次 staging 测试。
      </p>
      <div class="card-actions">
        <button class="button" type="button" @click="submitIssue">
          {{ form.staging ? "开始测试签发" : "开始正式签发" }}
        </button>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <h3 class="card-title">证书列表</h3>
      </div>
      <p v-if="!sortedCertificates.length && !loading" class="hint">还没有证书记录。</p>
      <div v-else class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th>域名 / 服务器</th>
              <th>状态</th>
              <th>到期时间</th>
              <th>剩余</th>
              <th>自动续期</th>
              <th>来源</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="certificate in sortedCertificates" :key="certificate.id">
              <td>
                <button class="link" type="button" @click="openDetail(certificate)">{{ certificate.domain }}</button>
                <div class="cell-sub">{{ certificate.server_name }} · {{ certificate.server_host }}</div>
                <div class="cell-sub cell-mono">{{ certificate.cert_path }}</div>
              </td>
              <td>
                <span class="badge" :class="statusClass(certificate.status)">{{ statusText(certificate.status) }}</span>
                <div v-if="certificate.last_error" class="cell-sub cell-sub--error">{{ certificate.last_error }}</div>
              </td>
              <td>{{ formatDate(certificate.not_after) }}</td>
              <td>{{ daysText(certificate) }}</td>
              <td>
                <button
                  class="button button--small button--ghost"
                  type="button"
                  :disabled="busyId === certificate.id || certificate.provider === 'external'"
                  @click="toggleAutoRenew(certificate)"
                >
                  {{ certificate.auto_renew ? "已开启" : "已关闭" }}
                </button>
              </td>
              <td>{{ providerText(certificate) }}</td>
              <td class="row-actions">
                <button class="button button--small" type="button" :disabled="busyId === certificate.id" @click="runCheck(certificate)">
                  检查
                </button>
                <button class="button button--small button--ghost" type="button" :disabled="busyId === certificate.id || certificate.provider === 'external'" @click="runSync(certificate)">
                  一键同步
                </button>
                <button
                  class="button button--small button--ghost"
                  type="button"
                  :disabled="busyId === certificate.id || certificate.provider === 'external'"
                  @click="runRenew(certificate)"
                >
                  立即续期
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div v-if="detail" class="card">
      <div class="card-header">
        <h3 class="card-title">{{ detail.certificate.domain }} · 绑定状态</h3>
        <button class="button button--small button--ghost" type="button" @click="detail = null">关闭</button>
      </div>
      <dl class="stats">
        <div class="stat"><dt>面板</dt><dd>{{ detail.bindings?.panel.bound ? "已绑定" : "未绑定" }}</dd></div>
        <div class="stat"><dt>TLS 入站</dt><dd>{{ detail.bindings?.inbounds.length ?? 0 }} 个</dd></div>
        <div class="stat"><dt>Hysteria2 节点</dt><dd>{{ detail.bindings?.nodes.length ?? 0 }} 个</dd></div>
        <div class="stat"><dt>混淆网页</dt><dd>{{ detail.bindings?.camouflage_sites.length ?? 0 }} 个</dd></div>
        <div class="stat"><dt>指纹</dt><dd class="cell-mono">{{ detail.certificate.fingerprint?.slice(0, 16) ?? "-" }}…</dd></div>
      </dl>
      <p v-if="detail.bindings?.panel.reason" class="hint">{{ detail.bindings.panel.reason }}</p>

      <h4 class="card-title" style="margin-top: 12px">TLS 入站</h4>
      <p v-if="!detail.bindings?.inbounds.length" class="hint">当前面板没有 TLS 入站。</p>
      <div v-else class="table-wrap">
        <table class="table">
          <thead><tr><th>备注</th><th>协议</th><th>端口</th><th>证书路径</th><th>状态</th></tr></thead>
          <tbody>
            <tr v-for="inbound in detail.bindings.inbounds" :key="inbound.inbound_id">
              <td>{{ inbound.remark || `#${inbound.inbound_id}` }}</td>
              <td>{{ inbound.protocol }}</td>
              <td>{{ inbound.port }}</td>
              <td class="cell-mono">{{ inbound.cert_path || "-" }}</td>
              <td><span class="badge" :class="inbound.synced ? 'badge--ok' : 'badge--warning'">{{ inbound.synced ? "已同步" : "待同步" }}</span></td>
            </tr>
          </tbody>
        </table>
      </div>

      <h4 class="card-title" style="margin-top: 12px">Hysteria2 节点 pin</h4>
      <p v-if="!detail.bindings?.nodes.length" class="hint">没有关联的 Hysteria2 节点。</p>
      <div v-else class="table-wrap">
        <table class="table">
          <thead><tr><th>节点</th><th>端口</th><th>pin 状态</th></tr></thead>
          <tbody>
            <tr v-for="node in detail.bindings.nodes" :key="node.node_id">
              <td>{{ node.name }}</td>
              <td>{{ node.port }}</td>
              <td><span class="badge" :class="node.synced ? 'badge--ok' : 'badge--warning'">{{ node.synced ? "已同步" : "待同步" }}</span></td>
            </tr>
          </tbody>
        </table>
      </div>

      <h4 class="card-title" style="margin-top: 12px">混淆网页</h4>
      <p v-if="!detail.bindings?.camouflage_sites.length" class="hint">该证书未用于混淆网页。</p>
      <div v-else class="table-wrap">
        <table class="table">
          <thead><tr><th>域名</th><th>本机端口</th><th>Reality</th><th>最近实测</th><th>状态</th></tr></thead>
          <tbody>
            <tr v-for="site in detail.bindings.camouflage_sites" :key="site.id">
              <td>{{ site.domain }}</td>
              <td class="cell-mono">127.0.0.1:{{ site.local_port }}</td>
              <td>{{ site.reality_bound ? "已绑定" : "未绑定" }}</td>
              <td>{{ formatDate(site.last_verified_at) }}</td>
              <td>
                <span class="badge" :class="site.status === 'active' ? 'badge--ok' : site.status === 'failed' ? 'badge--error' : 'badge--warning'">
                  {{ site.status === "active" ? "运行中" : site.status === "failed" ? "异常" : "处理中" }}
                </span>
                <div v-if="site.last_error" class="cell-sub cell-sub--error">{{ site.last_error }}</div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-for="warning in detail.bindings?.warnings ?? []" :key="warning" class="hint">{{ warning }}</p>
    </div>
  </section>
</template>

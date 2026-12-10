<script setup lang="ts">
import { computed, onMounted, ref } from "vue";

import { ApiError } from "@/api/client";
import { fetchHealth, type HealthResponse } from "@/api/health";
import { listNodes } from "@/api/nodes";
import { listSubscriptions } from "@/api/subscriptions";
import { fetchSummary, type VpsSummary } from "@/api/vps";
import StatusBadge from "@/components/StatusBadge.vue";
import { navItems } from "@/navigation";

interface Overview {
  nodesTotal: number;
  nodesEnabled: number;
  nodesManual: number;
  subscriptionsTotal: number;
  subscriptionNodes: number;
}

const health = ref<HealthResponse | null>(null);
const overview = ref<Overview | null>(null);
const vpsSummary = ref<VpsSummary | null>(null);
const errorMessage = ref("");
const loading = ref(false);
const lastCheckedAt = ref<Date | null>(null);

const overallStatus = computed(() => health.value?.status ?? (errorMessage.value ? "error" : "unknown"));

const moduleRows = computed(() => navItems.map((item) => ({ ...item })));

async function loadHealth(): Promise<void> {
  loading.value = true;
  errorMessage.value = "";
  try {
    const [healthResult, nodes, enabledNodes, manualNodes, subscriptions] = await Promise.all([
      fetchHealth(),
      listNodes({ page: 1, page_size: 1 }),
      listNodes({ page: 1, page_size: 1, enabled: true }),
      listNodes({ page: 1, page_size: 1, origin: "manual" }),
      listSubscriptions(1, 1),
    ]);
    health.value = healthResult;
    overview.value = {
      nodesTotal: nodes.meta.total,
      nodesEnabled: enabledNodes.meta.total,
      nodesManual: manualNodes.meta.total,
      subscriptionsTotal: subscriptions.meta.total,
      subscriptionNodes: nodes.meta.total - manualNodes.meta.total,
    };
    try {
      vpsSummary.value = await fetchSummary();
    } catch {
      // VPS 模块依赖迁移 0008；旧库或未启用时不阻塞首页其他数据
      vpsSummary.value = null;
    }
  } catch (error) {
    health.value = null;
    overview.value = null;
    errorMessage.value = error instanceof ApiError ? error.message : String(error);
  } finally {
    lastCheckedAt.value = new Date();
    loading.value = false;
  }
}

function formatUptime(seconds: number): string {
  const total = Math.max(Math.floor(seconds), 0);
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const remainingSeconds = total % 60;
  if (hours > 0) return `${hours} 小时 ${minutes} 分 ${remainingSeconds} 秒`;
  if (minutes > 0) return `${minutes} 分 ${remainingSeconds} 秒`;
  return `${remainingSeconds} 秒`;
}

onMounted(loadHealth);
</script>

<template>
  <div class="page">
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">运行状态</h2>
          <p class="card-text">
            以下数据来自后端接口 <code>GET /api/health</code>，为本机实时的真实状态。
          </p>
        </div>
        <div class="card-actions">
          <StatusBadge :status="overallStatus" />
          <button class="button" type="button" :disabled="loading" @click="loadHealth">
            {{ loading ? "检查中…" : "重新检查" }}
          </button>
        </div>
      </div>

      <p v-if="errorMessage" class="alert alert--error">无法获取运行状态：{{ errorMessage }}</p>

      <dl class="stats">
        <div class="stat">
          <dt>应用版本</dt>
          <dd>{{ health?.version ?? "—" }}</dd>
        </div>
        <div class="stat">
          <dt>运行环境</dt>
          <dd>{{ health?.environment ?? "—" }}</dd>
        </div>
        <div class="stat">
          <dt>已运行</dt>
          <dd>{{ health ? formatUptime(health.uptime_seconds) : "—" }}</dd>
        </div>
        <div class="stat">
          <dt>数据库</dt>
          <dd>
            <span>{{ health?.database.driver ?? "—" }}</span>
            <StatusBadge v-if="health" :status="health.database.status" />
          </dd>
        </div>
        <div class="stat">
          <dt>迁移版本</dt>
          <dd>{{ health?.database.revision ?? "—" }}</dd>
        </div>
        <div class="stat">
          <dt>数据库地址</dt>
          <dd class="stat-address">{{ health?.database.url ?? "—" }}</dd>
        </div>
      </dl>

      <p v-if="health?.database.detail" class="alert alert--warning">{{ health.database.detail }}</p>
      <p v-if="lastCheckedAt" class="card-footnote">
        最近检查时间：{{ lastCheckedAt.toLocaleString("zh-CN") }}
      </p>
    </section>

    <section class="card">
      <h2 class="card-title">数据概览</h2>
      <p class="card-text">数量直接从数据库统计，未做任何缓存或模拟。</p>
      <dl class="stats">
        <div class="stat">
          <dt>节点总数</dt>
          <dd>{{ overview?.nodesTotal ?? "—" }}</dd>
        </div>
        <div class="stat">
          <dt>启用中的节点</dt>
          <dd>{{ overview?.nodesEnabled ?? "—" }}</dd>
        </div>
        <div class="stat">
          <dt>手动节点</dt>
          <dd>{{ overview?.nodesManual ?? "—" }}</dd>
        </div>
        <div class="stat">
          <dt>订阅节点</dt>
          <dd>{{ overview?.subscriptionNodes ?? "—" }}</dd>
        </div>
        <div class="stat">
          <dt>机场订阅</dt>
          <dd>{{ overview?.subscriptionsTotal ?? "—" }}</dd>
        </div>
      </dl>
    </section>

    <section v-if="vpsSummary" class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">VPS 概览</h2>
          <p class="card-text">数据来自 <code>GET /api/vps/summary</code>，与 VPS 管理页一致。</p>
        </div>
        <div class="card-actions">
          <RouterLink class="button button--ghost button--small" to="/vps">进入 VPS 管理</RouterLink>
        </div>
      </div>
      <dl class="stats">
        <div class="stat">
          <dt>服务器</dt>
          <dd>{{ vpsSummary.servers_total }} 台</dd>
        </div>
        <div class="stat">
          <dt>在线</dt>
          <dd>{{ vpsSummary.servers_online }} 台</dd>
        </div>
        <div class="stat">
          <dt>3x-ui 面板</dt>
          <dd>{{ vpsSummary.panels_total }} 个</dd>
        </div>
        <div class="stat">
          <dt>证书</dt>
          <dd>{{ vpsSummary.certificates_total }} 张</dd>
        </div>
        <div class="stat">
          <dt>证书临期 / 异常</dt>
          <dd>{{ vpsSummary.certificates_expiring }}</dd>
        </div>
      </dl>
    </section>

    <section class="card">
      <h2 class="card-title">模块进度</h2>
      <p class="card-text">
        已实现节点管理、机场订阅、Mihomo 配置生成、DDNS / Cloudflare DNS、任务日志、备份恢复、系统设置与 VPS 管理；界面中不会出现模拟数据。
      </p>
      <table class="table">
        <thead>
          <tr>
            <th scope="col">模块</th>
            <th scope="col">说明</th>
            <th scope="col">所属阶段</th>
            <th scope="col">当前状态</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="row in moduleRows" :key="row.path">
            <td>
              <RouterLink :to="row.path" class="link">{{ row.title }}</RouterLink>
            </td>
            <td>{{ row.description }}</td>
            <td>阶段 {{ row.stage }}</td>
            <td>
              <span class="badge" :class="row.implemented ? 'badge--ok' : 'badge--pending'">
                {{ row.implemented ? "可用" : "尚未实现" }}
              </span>
            </td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="card">
      <h2 class="card-title">已实现与未实现范围</h2>
      <ul class="list">
        <li>已实现：健康检查、管理员登录认证、节点管理（增删改查、启停、筛选、分享链接批量导入）、机场订阅（增删改查、手动刷新、并发互斥、失败保护、来源关系）。</li>
        <li>已实现：vless / vmess / trojan / shadowsocks / anytls / hysteria2 / tuic 分享链接解析，Base64 与明文订阅内容解析，以及 Mihomo 配置生成、校验、预览与下载。</li>
        <li>已实现：DDNS、Cloudflare DNS、定时刷新与任务日志、备份恢复、注册式管理员与系统设置，以及 VPS 管理（SSH 探活、3x-ui 安装/接管、节点管理、证书自动签发与续期、Reality 混淆网页）。</li>
        <li>尚未实现：多用户与角色权限。</li>
        <li>安全约束：管理接口必须登录（未配置口令时整体拒绝）；订阅抓取禁止访问本机、私有网络、链路本地与云元数据地址；日志与错误响应不输出订阅地址、令牌、UUID 或密码。</li>
      </ul>
    </section>
  </div>
</template>

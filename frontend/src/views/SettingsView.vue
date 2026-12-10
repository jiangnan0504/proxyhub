<script setup lang="ts">
import { onMounted, reactive, ref } from "vue";

import {
  fetchProfile,
  updateProfile,
  type AdminProfile,
} from "@/api/auth";
import { describeError } from "@/api/client";
import {
  fetchCurrentConfig,
  reviewCurrentConfig,
  type ConfigCurrent,
  type ConfigReviewResult,
  type ConfigReviewStatus,
} from "@/api/config";
import {
  deleteDeepSeekSettings,
  fetchDeepSeekSettings,
  fetchDnsStatus,
  lookupDns,
  updateDeepSeekSettings,
  updateDnsSettings,
  verifyDeepSeekSettings,
  type DeepSeekSettings,
  type DnsLookupResult,
  type DnsResolverStatus,
} from "@/api/system";
import { setSession } from "@/auth/session";

const current = ref<ConfigCurrent | null>(null);
const review = ref<ConfigReviewResult | null>(null);
const loading = ref(false);
const reviewing = ref(false);
const errorMessage = ref("");

const dnsStatus = ref<DnsResolverStatus | null>(null);
const dnsHost = ref("");
const dnsResult = ref<DnsLookupResult | null>(null);
const dnsTesting = ref(false);
const dnsError = ref("");
const dnsSaving = ref(false);
const dnsMessage = ref<{ type: "ok" | "error"; text: string } | null>(null);
const dnsForm = reactive({
  enabled: false,
  url: "",
  fallback: true,
});

const deepseekStatus = ref<DeepSeekSettings | null>(null);
const deepseekLoading = ref(false);
const deepseekSaving = ref(false);
const deepseekTesting = ref(false);
const deepseekDeleting = ref(false);
const deepseekMessage = ref<{ type: "ok" | "error"; text: string } | null>(null);
const deepseekForm = reactive({
  apiKey: "",
  clearApiKey: false,
  baseUrl: "https://api.deepseek.com",
  model: "deepseek-chat",
  timeout: 30,
});

const profile = ref<AdminProfile | null>(null);
const profileLoading = ref(false);
const accountSaving = ref(false);
const accountMessage = ref<{ type: "ok" | "error"; text: string } | null>(null);
const accountForm = reactive({
  username: "",
  currentPassword: "",
  newPassword: "",
  confirmPassword: "",
});

async function loadDnsStatus(): Promise<void> {
  dnsError.value = "";
  try {
    dnsStatus.value = await fetchDnsStatus();
    dnsForm.enabled = dnsStatus.value.enabled;
    dnsForm.url = dnsStatus.value.url ?? "";
    dnsForm.fallback = dnsStatus.value.fallback_system_dns;
  } catch (error) {
    dnsError.value = describeError(error);
  }
}

async function saveDnsSettings(): Promise<void> {
  dnsMessage.value = null;
  dnsSaving.value = true;
  try {
    const status = await updateDnsSettings({
      enabled: dnsForm.enabled,
      url: dnsForm.url.trim(),
      fallback_system_dns: dnsForm.fallback,
    });
    dnsStatus.value = status;
    dnsForm.url = status.url ?? "";
    dnsMessage.value = { type: "ok", text: "DoH 设置已保存并立即生效" };
  } catch (error) {
    dnsMessage.value = { type: "error", text: describeError(error) };
  } finally {
    dnsSaving.value = false;
  }
}

function applyDeepSeekStatus(status: DeepSeekSettings): void {
  deepseekStatus.value = status;
  deepseekForm.baseUrl = status.base_url;
  deepseekForm.model = status.model;
  deepseekForm.timeout = status.timeout;
  deepseekForm.apiKey = "";
  deepseekForm.clearApiKey = false;
}

async function loadDeepSeekSettings(): Promise<void> {
  deepseekLoading.value = true;
  deepseekMessage.value = null;
  try {
    applyDeepSeekStatus(await fetchDeepSeekSettings());
  } catch (error) {
    deepseekMessage.value = { type: "error", text: describeError(error) };
  } finally {
    deepseekLoading.value = false;
  }
}

async function persistDeepSeekSettings(successText: string | null): Promise<boolean> {
  deepseekMessage.value = null;
  if (deepseekForm.apiKey.trim() && deepseekForm.clearApiKey) {
    deepseekMessage.value = { type: "error", text: "不能同时填写新 API Key 和清除现有 Key" };
    return false;
  }
  if (!Number.isFinite(deepseekForm.timeout) || deepseekForm.timeout < 1 || deepseekForm.timeout > 120) {
    deepseekMessage.value = { type: "error", text: "超时必须在 1 到 120 秒之间" };
    return false;
  }
  deepseekSaving.value = true;
  try {
    const status = await updateDeepSeekSettings({
      api_key: deepseekForm.apiKey.trim() || undefined,
      clear_api_key: deepseekForm.clearApiKey,
      base_url: deepseekForm.baseUrl.trim(),
      model: deepseekForm.model.trim(),
      timeout: deepseekForm.timeout,
    });
    applyDeepSeekStatus(status);
    if (successText) {
      deepseekMessage.value = { type: "ok", text: successText };
    }
    return true;
  } catch (error) {
    deepseekMessage.value = { type: "error", text: describeError(error) };
    return false;
  } finally {
    deepseekSaving.value = false;
  }
}

async function saveDeepSeekSettings(): Promise<void> {
  await persistDeepSeekSettings("DeepSeek 配置已保存，节点生成器会立即使用该配置");
}

async function testDeepSeekSettings(): Promise<void> {
  if (!(await persistDeepSeekSettings(null))) {
    return;
  }
  deepseekTesting.value = true;
  deepseekMessage.value = null;
  try {
    const result = await verifyDeepSeekSettings();
    applyDeepSeekStatus(result.settings);
    deepseekMessage.value = { type: "ok", text: result.message };
  } catch (error) {
    const message = describeError(error);
    await loadDeepSeekSettings();
    deepseekMessage.value = { type: "error", text: message };
  } finally {
    deepseekTesting.value = false;
  }
}

async function deleteDeepSeekConfig(): Promise<void> {
  if (!window.confirm("删除数据库中的 DeepSeek 配置？如果环境变量已配置 API Key，会自动回退使用环境变量。")) {
    return;
  }
  deepseekDeleting.value = true;
  deepseekMessage.value = null;
  try {
    const result = await deleteDeepSeekSettings();
    await loadDeepSeekSettings();
    deepseekMessage.value = { type: "ok", text: result.message };
  } catch (error) {
    deepseekMessage.value = { type: "error", text: describeError(error) };
  } finally {
    deepseekDeleting.value = false;
  }
}

function deepseekSourceLabel(status: DeepSeekSettings | null): string {
  if (!status?.api_key_configured) return "未配置";
  if (status.api_key_source === "runtime") return "数据库（加密保存）";
  return "环境变量";
}

async function loadProfile(): Promise<void> {
  profileLoading.value = true;
  try {
    profile.value = await fetchProfile();
    accountForm.username = profile.value.username;
  } catch (error) {
    accountMessage.value = { type: "error", text: describeError(error) };
  } finally {
    profileLoading.value = false;
  }
}

async function saveAccount(): Promise<void> {
  accountMessage.value = null;
  if (!accountForm.currentPassword) {
    accountMessage.value = { type: "error", text: "请输入当前密码" };
    return;
  }
  if (accountForm.newPassword && accountForm.newPassword.length < 8) {
    accountMessage.value = { type: "error", text: "新密码至少需要 8 个字符" };
    return;
  }
  if (accountForm.newPassword !== accountForm.confirmPassword) {
    accountMessage.value = { type: "error", text: "两次输入的新密码不一致" };
    return;
  }
  accountSaving.value = true;
  try {
    const result = await updateProfile({
      current_password: accountForm.currentPassword,
      new_username:
        accountForm.username.trim() !== profile.value?.username
          ? accountForm.username.trim()
          : undefined,
      new_password: accountForm.newPassword || undefined,
    });
    profile.value = result.profile;
    accountForm.username = result.profile.username;
    accountForm.currentPassword = "";
    accountForm.newPassword = "";
    accountForm.confirmPassword = "";
    setSession(result.token, result.expires_at);
    accountMessage.value = { type: "ok", text: result.message };
  } catch (error) {
    accountMessage.value = { type: "error", text: describeError(error) };
  } finally {
    accountSaving.value = false;
  }
}

async function runDnsLookup(): Promise<void> {
  const host = dnsHost.value.trim();
  if (!host) {
    return;
  }
  dnsTesting.value = true;
  dnsError.value = "";
  try {
    dnsResult.value = await lookupDns(host);
  } catch (error) {
    dnsError.value = describeError(error);
  } finally {
    dnsTesting.value = false;
  }
}

async function loadCurrent(): Promise<void> {
  loading.value = true;
  errorMessage.value = "";
  try {
    current.value = await fetchCurrentConfig();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    loading.value = false;
  }
}

async function handleReview(): Promise<void> {
  reviewing.value = true;
  errorMessage.value = "";
  try {
    review.value = await reviewCurrentConfig();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    reviewing.value = false;
  }
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString("zh-CN") : "—";
}

function statusLabel(status: ConfigReviewStatus): string {
  if (status === "pass") return "通过";
  if (status === "warning") return "提示";
  return "不通过";
}

function statusClass(status: ConfigReviewStatus): string {
  if (status === "pass") return "badge--ok";
  if (status === "warning") return "badge--warning";
  return "badge--error";
}

onMounted(() => {
  void loadCurrent();
  void loadDnsStatus();
  void loadDeepSeekSettings();
  void loadProfile();
});
</script>

<template>
  <div class="page">
    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">管理员账户</h2>
          <p class="card-text">
            修改登录用户名或密码。密码使用 scrypt 哈希保存；修改成功后旧登录令牌会立即失效，
            当前页面会自动切换到新令牌。
          </p>
        </div>
        <div class="card-actions">
          <span v-if="profile" class="badge badge--ok">{{ profile.username }}</span>
        </div>
      </div>

      <p v-if="accountMessage" class="alert" :class="accountMessage.type === 'ok' ? 'alert--warning' : 'alert--error'">
        {{ accountMessage.text }}
      </p>
      <p v-if="profileLoading" class="hint">正在读取账户信息…</p>

      <div class="form-grid">
        <label class="field">
          <span class="field-label">用户名</span>
          <input v-model="accountForm.username" class="input" type="text" autocomplete="username" />
        </label>
        <label class="field">
          <span class="field-label">当前密码（必填）</span>
          <input v-model="accountForm.currentPassword" class="input" type="password" autocomplete="current-password" />
        </label>
        <label class="field">
          <span class="field-label">新密码（留空不修改）</span>
          <input v-model="accountForm.newPassword" class="input" type="password" autocomplete="new-password" placeholder="至少 8 个字符" />
        </label>
        <label class="field">
          <span class="field-label">确认新密码</span>
          <input v-model="accountForm.confirmPassword" class="input" type="password" autocomplete="new-password" />
        </label>
      </div>

      <div class="card-actions">
        <button class="button" type="button" :disabled="accountSaving || profileLoading" @click="saveAccount">
          {{ accountSaving ? "保存中…" : "保存账户设置" }}
        </button>
      </div>
      <p class="form-section-hint">
        如果当前仍使用部署口令登录，系统设置页不会显示数据库管理员资料；请先在登录页完成首次注册。
      </p>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">DeepSeek API</h2>
          <p class="card-text">
            一键生成节点的 AI 规划统一使用这里的配置。请求由后端发出，API Key 使用项目加密密钥
            加密保存，读取接口不会回显明文。
          </p>
          <p class="card-footnote">
            数据库配置优先于环境变量；删除数据库配置后会回退到
            <code>PROXYHUB_DEEPSEEK_*</code>。修改后立即生效，无需重建容器。
          </p>
        </div>
        <div class="card-actions">
          <span
            class="badge"
            :class="deepseekStatus?.api_key_configured ? 'badge--ok' : 'badge--warning'"
          >
            {{ deepseekLoading ? "读取中…" : deepseekSourceLabel(deepseekStatus) }}
          </span>
        </div>
      </div>

      <p
        v-if="deepseekMessage"
        class="alert"
        :class="deepseekMessage.type === 'ok' ? 'alert--warning' : 'alert--error'"
      >
        {{ deepseekMessage.text }}
      </p>

      <dl v-if="deepseekStatus" class="stats">
        <div class="stat">
          <dt>API Key</dt>
          <dd>{{ deepseekStatus.api_key_configured ? "已配置" : "未配置" }}</dd>
        </div>
        <div class="stat">
          <dt>密钥来源</dt>
          <dd>{{ deepseekSourceLabel(deepseekStatus) }}</dd>
        </div>
        <div class="stat">
          <dt>Base URL</dt>
          <dd class="stat-address">{{ deepseekStatus.base_url }}</dd>
        </div>
        <div class="stat">
          <dt>模型</dt>
          <dd>{{ deepseekStatus.model }}</dd>
        </div>
        <div class="stat">
          <dt>请求超时</dt>
          <dd>{{ deepseekStatus.timeout }} 秒</dd>
        </div>
        <div class="stat">
          <dt>最近验证</dt>
          <dd>{{ formatDate(deepseekStatus.verified_at) }}</dd>
        </div>
      </dl>

      <p v-if="deepseekStatus?.last_error" class="alert alert--error">
        最近一次连接测试失败：{{ deepseekStatus.last_error }}
      </p>

      <div class="form-grid">
        <label class="field">
          <span class="field-label">
            API Key{{ deepseekStatus?.api_key_configured ? "（已配置，留空不修改）" : "" }}
          </span>
          <input
            v-model="deepseekForm.apiKey"
            class="input"
            type="password"
            autocomplete="new-password"
            :disabled="deepseekForm.clearApiKey"
            placeholder="sk-..."
          />
        </label>
        <label class="field">
          <span class="field-label">Base URL</span>
          <input
            v-model="deepseekForm.baseUrl"
            class="input"
            type="url"
            placeholder="https://api.deepseek.com"
          />
        </label>
        <label class="field">
          <span class="field-label">模型</span>
          <input v-model="deepseekForm.model" class="input" type="text" placeholder="deepseek-chat" />
        </label>
        <label class="field">
          <span class="field-label">请求超时（秒）</span>
          <input
            v-model.number="deepseekForm.timeout"
            class="input"
            type="number"
            min="1"
            max="120"
            step="1"
          />
        </label>
      </div>

      <label class="field field--checkbox">
        <input
          v-model="deepseekForm.clearApiKey"
          type="checkbox"
          :disabled="Boolean(deepseekForm.apiKey.trim())"
        />
        <span>清除数据库中的 API Key（如果环境变量已配置则回退使用环境变量）</span>
      </label>

      <div class="card-actions">
        <button
          class="button"
          type="button"
          :disabled="deepseekSaving || deepseekTesting || deepseekDeleting"
          @click="saveDeepSeekSettings"
        >
          {{ deepseekSaving ? "保存中…" : "保存 DeepSeek 配置" }}
        </button>
        <button
          class="button button--ghost"
          type="button"
          :disabled="
            deepseekSaving ||
            deepseekTesting ||
            deepseekDeleting ||
            (!deepseekStatus?.api_key_configured && !deepseekForm.apiKey.trim())
          "
          @click="testDeepSeekSettings"
        >
          {{ deepseekTesting ? "测试中…" : "保存并测试连接" }}
        </button>
        <button
          class="button button--danger"
          type="button"
          :disabled="deepseekSaving || deepseekTesting || deepseekDeleting || deepseekLoading"
          @click="deleteDeepSeekConfig"
        >
          {{ deepseekDeleting ? "删除中…" : "删除数据库配置" }}
        </button>
      </div>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">订阅域名解析（DoH）</h2>
          <p class="card-text">
            订阅抓取时先用该方式解析域名，解析出的每个 IP 仍会逐个做公网校验。
            当系统 DNS 被 Clash / Mihomo 的 fake-IP 劫持（返回 <code>198.18.x.x</code>）时，
            开启 DoH 可以避免刷新订阅时报"解析到非公网地址"。
          </p>
          <p class="card-footnote">
            保存后写入数据库并立即生效，无需重建容器；数据库设置优先于环境变量。
          </p>
        </div>
        <div class="card-actions">
          <span
            class="badge"
            :class="dnsStatus?.mode === 'doh' ? 'badge--ok' : 'badge--warning'"
          >
            {{ dnsStatus ? (dnsStatus.mode === "doh" ? "DoH 已启用" : "系统 DNS") : "读取中…" }}
          </span>
        </div>
      </div>

      <p v-if="dnsError" class="alert alert--error">{{ dnsError }}</p>

      <dl v-if="dnsStatus" class="stats">
        <div class="stat">
          <dt>DoH 地址</dt>
          <dd class="stat-address">{{ dnsStatus.url ?? "—" }}</dd>
        </div>
        <div class="stat">
          <dt>失败回退</dt>
          <dd>{{ dnsStatus.fallback_system_dns ? "允许回退系统 DNS" : "不回退（失败即拒绝）" }}</dd>
        </div>
        <div class="stat">
          <dt>单次超时</dt>
          <dd>{{ dnsStatus.timeout }} 秒</dd>
        </div>
        <div class="stat">
          <dt>响应上限</dt>
          <dd>{{ Math.round(dnsStatus.max_bytes / 1024) }} KiB</dd>
        </div>
        <div class="stat">
          <dt>设置来源</dt>
          <dd>{{ dnsStatus.source === "runtime" ? "数据库运行期设置" : "环境变量默认值" }}</dd>
        </div>
      </dl>

      <p v-if="dnsMessage" class="alert" :class="dnsMessage.type === 'ok' ? 'alert--warning' : 'alert--error'">
        {{ dnsMessage.text }}
      </p>

      <div class="form-grid">
        <label class="field">
          <span class="field-label">DoH 地址</span>
          <input v-model="dnsForm.url" class="input" type="text" placeholder="https://223.5.5.5/dns-query" />
        </label>
      </div>

      <label class="field field--checkbox">
        <input v-model="dnsForm.enabled" type="checkbox" />
        <span>启用 DoH 解析订阅域名</span>
      </label>
      <label class="field field--checkbox">
        <input v-model="dnsForm.fallback" type="checkbox" />
        <span>DoH 失败时允许回退系统 DNS（解析结果仍会经过公网校验）</span>
      </label>

      <div class="card-actions">
        <button class="button" type="button" :disabled="dnsSaving" @click="saveDnsSettings">
          {{ dnsSaving ? "保存中…" : "保存 DoH 设置" }}
        </button>
      </div>

      <div class="form-grid">
        <label class="field">
          <span class="field-label">解析自检：输入订阅域名</span>
          <input
            v-model="dnsHost"
            class="input"
            type="text"
            placeholder="sub.example.com"
            @keyup.enter="runDnsLookup"
          />
        </label>
      </div>

      <div class="card-actions">
        <button
          class="button"
          type="button"
          :disabled="dnsTesting || !dnsHost.trim()"
          @click="runDnsLookup"
        >
          {{ dnsTesting ? "解析中…" : "开始解析" }}
        </button>
      </div>

      <template v-if="dnsResult">
        <p class="alert" :class="dnsResult.all_public ? '' : 'alert--warning'">
          {{
            dnsResult.detail ??
            (dnsResult.all_public
              ? "解析结果全部为公网地址，订阅可以正常抓取。"
              : "解析结果包含非公网地址。")
          }}
        </p>
        <ul v-if="dnsResult.ips.length" class="list list--compact">
          <li v-for="ip in dnsResult.ips" :key="ip">{{ ip }}</li>
        </ul>
        <p v-else class="hint">没有解析到任何地址，请检查域名是否正确。</p>
      </template>
    </section>

    <section class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">AI 配置兼容性审查</h2>
          <p class="card-text">
            审查当前已生成的 <code>mihomo.yaml</code> 是否能被 <b>OpenClash</b> 与
            <b>Clash Verge</b>（Mihomo / Clash Meta 内核）正常加载，检查节点字段、传输层、
            代理组引用、规则、DNS、TUN 与基础客户端参数。
          </p>
          <p class="card-footnote">
            为避免节点 UUID、密码等凭据被上传到第三方，本功能使用本机智能规则引擎审查，
            <b>不调用外部 AI，也不上传配置内容</b>。
          </p>
        </div>
        <div class="card-actions">
          <button
            class="button"
            type="button"
            :disabled="reviewing || loading || !current?.exists"
            @click="handleReview"
          >
            {{ reviewing ? "审查中…" : "审查当前配置" }}
          </button>
        </div>
      </div>

      <p v-if="errorMessage" class="alert alert--error">{{ errorMessage }}</p>

      <p v-if="!loading && current && !current.exists" class="alert alert--warning">
        尚未生成任何配置，暂时无法审查。请先前往
        <RouterLink to="/config">配置生成</RouterLink>
        页面生成并保存配置。
      </p>

      <dl v-if="current?.exists" class="stats">
        <div class="stat">
          <dt>配置状态</dt>
          <dd><span class="badge badge--ok">已生成</span></dd>
        </div>
        <div class="stat">
          <dt>节点数量</dt>
          <dd>{{ current.node_count }}</dd>
        </div>
        <div class="stat">
          <dt>生成时间</dt>
          <dd>{{ formatDate(current.generated_at) }}</dd>
        </div>
        <div class="stat">
          <dt>校验和</dt>
          <dd class="stat-address">{{ current.checksum?.slice(0, 16) ?? "—" }}</dd>
        </div>
      </dl>

      <template v-if="review">
        <p class="alert" :class="review.passed ? '' : 'alert--error'">
          {{ review.message }}
        </p>

        <dl class="stats">
          <div class="stat">
            <dt>OpenClash</dt>
            <dd>
              <span class="badge" :class="statusClass(review.compatibility.openclash)">
                {{ statusLabel(review.compatibility.openclash) }}
              </span>
            </dd>
          </div>
          <div class="stat">
            <dt>Clash Verge</dt>
            <dd>
              <span class="badge" :class="statusClass(review.compatibility.clash_verge)">
                {{ statusLabel(review.compatibility.clash_verge) }}
              </span>
            </dd>
          </div>
          <div class="stat">
            <dt>审查节点数</dt>
            <dd>{{ review.node_count }}</dd>
          </div>
          <div class="stat">
            <dt>审查引擎</dt>
            <dd>{{ review.engine }}</dd>
          </div>
          <div class="stat">
            <dt>审查时间</dt>
            <dd>{{ formatDate(review.reviewed_at) }}</dd>
          </div>
        </dl>

        <div v-if="review.warnings.length" class="alert alert--warning">
          <p>以下提示不阻断使用，但建议确认：</p>
          <ul class="list list--compact">
            <li v-for="item in review.warnings" :key="item">{{ item }}</li>
          </ul>
        </div>

        <h4 class="form-section-title">审查明细</h4>
        <ul class="list">
          <li v-for="check in review.checks" :key="check.id">
            <span class="badge" :class="statusClass(check.status)">{{ statusLabel(check.status) }}</span>
            <b>{{ check.label }}</b>
            <span class="cell-sub"> {{ check.detail }}</span>
          </li>
        </ul>

        <p class="hint">
          审查结果表示当前配置未发现已知的 Mihomo 格式或兼容性问题，不代表客户端一定能成功启动。
          实际使用请以 OpenClash / Clash Verge 的启动日志为准。
        </p>
      </template>
    </section>
  </div>
</template>

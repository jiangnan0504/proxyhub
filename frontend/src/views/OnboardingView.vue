<script setup lang="ts">
import { computed, onMounted, reactive, ref } from "vue";
import { useRouter } from "vue-router";

import {
  connectOnboardingCloudflare,
  fetchOnboardingBootstrap,
  fetchOnboardingOperation,
  fetchOnboardingStatus,
  finishOnboarding,
  generateOnboardingNode,
  installOnboardingPanel,
  issueOnboardingCertificate,
  registerOnboardingServer,
  saveOnboardingDomains,
  type OnboardingBootstrap,
  type OnboardingStatus,
} from "@/api/onboarding";
import { login, registerAdmin } from "@/api/auth";
import { describeError } from "@/api/client";
import { authState, getToken, isAuthenticated, setSession } from "@/auth/session";
import { copyText, describeCopyError } from "@/utils/clipboard";

const router = useRouter();

const bootstrap = ref<OnboardingBootstrap | null>(null);
const status = ref<OnboardingStatus | null>(null);
const loading = ref(true);
const busy = ref("");
const errorMessage = ref("");
const notice = ref("");
const activeStep = ref(1);
const operationText = ref("");
const completed = ref(false);
const copied = ref(false);

const adminForm = reactive({
  username: "admin",
  password: "",
  confirmPassword: "",
  bootstrapPassword: "",
});
const loginForm = reactive({ username: "admin", password: "" });
const domainForm = reactive({ zoneName: "", hubPrefix: "hub" });
const serverForm = reactive({ username: "root", password: "", port: 22 });
const cloudflareToken = ref("");

const needsAdmin = computed(
  () => bootstrap.value?.registration_required === true && !isAuthenticated.value,
);
const needsLogin = computed(
  () => bootstrap.value?.registration_required === false && !isAuthenticated.value,
);
const workspaceReady = computed(() => isAuthenticated.value && status.value !== null);
const hubDomain = computed(() => {
  const zone = normalizeDomain(domainForm.zoneName);
  const prefix = domainForm.hubPrefix.trim().toLowerCase() || "hub";
  return zone ? `${prefix}.${zone}` : "";
});
const completedCount = computed(
  () => status.value?.steps.filter((step) => step.state === "complete").length ?? 0,
);
const progressPercent = computed(() =>
  status.value ? Math.round((completedCount.value / status.value.steps.length) * 100) : 0,
);
const currentStep = computed(
  () => status.value?.steps.find((step) => step.id === activeStep.value) ?? null,
);
const finalStep = computed(() => status.value?.steps.at(-1) ?? null);
const canGoToStep = (stepId: number): boolean => {
  if (!status.value) return false;
  const step = status.value.steps.find((item) => item.id === stepId);
  return Boolean(step && (step.state === "complete" || step.id === status.value.next_step));
};

function normalizeDomain(value: string): string {
  return value.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/\.$/, "");
}

function clearFeedback(): void {
  errorMessage.value = "";
  notice.value = "";
  operationText.value = "";
}

function consumeSessionFragment(): boolean {
  if (!window.location.hash) return false;
  const params = new URLSearchParams(window.location.hash.slice(1));
  const token = params.get("access_token");
  const expiresAt = Number(params.get("expires_at"));
  if (!token || !Number.isFinite(expiresAt) || expiresAt * 1000 <= Date.now()) return false;
  setSession(token, expiresAt);
  window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
  return true;
}

async function loadStatus(): Promise<void> {
  if (!isAuthenticated.value) return;
  status.value = await fetchOnboardingStatus();
  if (status.value.completed) {
    completed.value = true;
    activeStep.value = 7;
  } else if (activeStep.value < status.value.next_step) {
    activeStep.value = status.value.next_step;
  }
  domainForm.zoneName = status.value.zone_name ?? domainForm.zoneName;
  if (status.value.hub_domain?.includes(".")) {
    domainForm.hubPrefix = status.value.hub_domain.split(".", 1)[0] || "hub";
  }
}

async function initialize(): Promise<void> {
  loading.value = true;
  clearFeedback();
  try {
    const restoredSession = consumeSessionFragment();
    bootstrap.value = await fetchOnboardingBootstrap();
    if (isAuthenticated.value) {
      await loadStatus();
      if (restoredSession && status.value?.completed) {
        await router.replace({ name: "home" });
      }
    }
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    loading.value = false;
  }
}

async function registerFirstAdmin(): Promise<void> {
  clearFeedback();
  if (adminForm.password.length < 8) {
    errorMessage.value = "密码至少需要 8 位。";
    return;
  }
  if (adminForm.password !== adminForm.confirmPassword) {
    errorMessage.value = "两次输入的密码不一致。";
    return;
  }
  busy.value = "admin";
  try {
    const session = await registerAdmin(
      adminForm.username.trim(),
      adminForm.password,
      adminForm.bootstrapPassword || undefined,
    );
    setSession(session.token, session.expires_at);
    notice.value = "管理员创建成功，已自动登录。";
    await loadStatus();
    activeStep.value = status.value?.next_step ?? 2;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busy.value = "";
  }
}

async function loginExistingAdmin(): Promise<void> {
  clearFeedback();
  busy.value = "login";
  try {
    const session = await login(loginForm.username.trim(), loginForm.password);
    setSession(session.token, session.expires_at);
    await loadStatus();
    activeStep.value = status.value?.next_step ?? 1;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busy.value = "";
  }
}

async function saveDomain(): Promise<void> {
  clearFeedback();
  const zone = normalizeDomain(domainForm.zoneName);
  if (!zone.includes(".")) {
    errorMessage.value = "请填写主域名，例如 example.com。";
    return;
  }
  busy.value = "domain";
  try {
    const result = await saveOnboardingDomains(zone, domainForm.hubPrefix.trim() || "hub");
    status.value = result.status;
    domainForm.zoneName = result.zone_name;
    notice.value = `管理地址将使用 ${result.hub_domain}。`;
    activeStep.value = 3;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busy.value = "";
  }
}

async function connectCloudflare(): Promise<void> {
  clearFeedback();
  if (!cloudflareToken.value.trim()) {
    errorMessage.value = "请粘贴 Cloudflare API Token。";
    return;
  }
  busy.value = "cloudflare";
  operationText.value = "正在验证 Token、查找域名并创建 DNS 记录…";
  try {
    const result = await connectOnboardingCloudflare(cloudflareToken.value.trim());
    status.value = result.status;
    cloudflareToken.value = "";
    notice.value = `Cloudflare 已连接，DNS 已设置：${result.records.join("；")}。`;
    activeStep.value = 4;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busy.value = "";
    operationText.value = "";
  }
}

async function prepareServer(): Promise<void> {
  clearFeedback();
  if (!serverForm.username.trim()) {
    errorMessage.value = "请输入 SSH 用户名。";
    return;
  }
  if (!serverForm.password) {
    errorMessage.value = "请输入 SSH 密码。";
    return;
  }
  if (!Number.isInteger(serverForm.port) || serverForm.port < 1 || serverForm.port > 65535) {
    errorMessage.value = "SSH 端口必须在 1 到 65535 之间。";
    return;
  }
  busy.value = "server";
  operationText.value = "正在通过本机 SSH 检查服务器…";
  try {
    const result = await registerOnboardingServer({
      username: serverForm.username.trim(),
      password: serverForm.password,
      port: serverForm.port,
    });
    status.value = result.onboarding;
    if (result.status === "online") {
      serverForm.password = "";
      notice.value = "当前服务器已连接。";
      activeStep.value = 5;
    } else {
      errorMessage.value = result.detail || "当前服务器 SSH 未连通。";
    }
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busy.value = "";
    operationText.value = "";
  }
}

async function pollOperation(operationId: number, label: string): Promise<void> {
  for (let attempt = 0; attempt < 180; attempt += 1) {
    const result = await fetchOnboardingOperation(operationId);
    status.value = result.onboarding;
    const steps = Array.isArray(result.steps) ? result.steps : [];
    const runningStep = [...steps]
      .reverse()
      .find((item) => item && typeof item === "object" && (item as { status?: string }).status === "running");
    operationText.value = runningStep
      ? `${label}：${String((runningStep as { label?: string }).label ?? "处理中")}`
      : `${label}进行中，请稍候…`;
    if (result.status === "succeeded") {
      status.value = result.onboarding;
      return;
    }
    if (result.status === "failed") {
      throw new Error(result.error || `${label}失败，请重试。`);
    }
    await new Promise((resolve) => window.setTimeout(resolve, 2000));
  }
  throw new Error(`${label}等待时间过长，请刷新页面查看进度。`);
}

async function installPanel(): Promise<void> {
  clearFeedback();
  busy.value = "panel";
  try {
    const result = await installOnboardingPanel();
    status.value = result.onboarding;
    if (result.status !== "succeeded") {
      await pollOperation(result.operation_id, "正在安装 3x-ui");
    }
    await loadStatus();
    notice.value = "3x-ui 已安装完成。";
    activeStep.value = 6;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busy.value = "";
    operationText.value = "";
  }
}

async function prepareNode(): Promise<void> {
  clearFeedback();
  busy.value = "node";
  try {
    const certificate = await issueOnboardingCertificate();
    status.value = certificate.onboarding;
    if (certificate.status !== "succeeded") {
      operationText.value = "正在申请管理域名证书…";
      await pollOperation(certificate.operation_id, "正在申请管理域名证书");
    }
    operationText.value = "正在创建 VLESS Reality 节点…";
    const node = await generateOnboardingNode();
    status.value = node.onboarding;
    notice.value = `节点已创建，端口 ${node.port}。`;
    activeStep.value = 7;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busy.value = "";
    operationText.value = "";
  }
}

async function finishSetup(): Promise<void> {
  clearFeedback();
  busy.value = "finish";
  operationText.value = "正在启用 HTTPS 并生成 Mihomo 订阅…";
  try {
    const result = await finishOnboarding();
    status.value = result.onboarding;
    completed.value = true;
    notice.value = `已完成，共生成 ${result.node_count} 个节点。`;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    busy.value = "";
    operationText.value = "";
  }
}

async function copySubscription(): Promise<void> {
  if (!status.value?.subscription_url) return;
  try {
    await copyText(status.value.subscription_url);
    copied.value = true;
    window.setTimeout(() => {
      copied.value = false;
    }, 1800);
  } catch (error) {
    errorMessage.value = describeCopyError(error);
  }
}

function openDashboard(): void {
  if (status.value?.https_url) {
    const target = new URL(`${status.value.https_url}/onboarding`);
    const token = getToken();
    if (token) {
      const params = new URLSearchParams({
        access_token: token,
        expires_at: String(authState.expiresAt),
      });
      target.hash = params.toString();
    }
    window.location.assign(target.toString());
    return;
  }
  void router.push({ name: "home" });
}

onMounted(initialize);
</script>

<template>
  <div class="onboarding-page">
    <header class="onboarding-header">
      <div class="onboarding-brand">
        <span class="brand-mark">PH</span>
        <div>
          <strong>ProxyHub 首次设置</strong>
          <span>按提示完成 7 个步骤，最后直接导入 Clash Verge</span>
        </div>
      </div>
      <span v-if="workspaceReady" class="onboarding-progress-text">
        {{ completedCount }} / {{ status?.steps.length ?? 7 }} 步
      </span>
    </header>

    <main class="onboarding-main">
      <section v-if="loading" class="onboarding-loading">
        <span class="loading-dot" />
        正在检查首次设置状态…
      </section>

      <section v-else-if="needsAdmin" class="onboarding-auth">
        <div class="auth-intro">
          <span class="step-kicker">第 1 步</span>
          <h1>创建管理员账户</h1>
          <p>这个账户用于登录 ProxyHub 后台。设置完成后会自动登录，不需要再次输入。</p>
        </div>
        <form class="auth-form" @submit.prevent="registerFirstAdmin">
          <label class="field">
            <span class="field-label">用户名</span>
            <input v-model="adminForm.username" autocomplete="username" maxlength="64" />
          </label>
          <label class="field">
            <span class="field-label">密码</span>
            <input
              v-model="adminForm.password"
              type="password"
              autocomplete="new-password"
              placeholder="至少 8 位"
            />
          </label>
          <label class="field">
            <span class="field-label">确认密码</span>
            <input
              v-model="adminForm.confirmPassword"
              type="password"
              autocomplete="new-password"
            />
          </label>
          <label
            v-if="bootstrap?.registration_requires_bootstrap_password"
            class="field"
          >
            <span class="field-label">当前部署口令</span>
            <input
              v-model="adminForm.bootstrapPassword"
              type="password"
              autocomplete="off"
            />
          </label>
          <p v-if="errorMessage" class="alert alert--error">{{ errorMessage }}</p>
          <button class="button onboarding-primary" type="submit" :disabled="busy === 'admin'">
            {{ busy === "admin" ? "正在创建…" : "创建并继续" }}
          </button>
          <p class="onboarding-safe-note">密码只保存加密哈希，不会以明文写入数据库。</p>
        </form>
      </section>

      <section v-else-if="needsLogin" class="onboarding-auth">
        <div class="auth-intro">
          <span class="step-kicker">继续设置</span>
          <h1>登录后继续</h1>
          <p>这台服务器已经有管理员账户。登录后会回到上次完成的步骤。</p>
        </div>
        <form class="auth-form" @submit.prevent="loginExistingAdmin">
          <label class="field">
            <span class="field-label">用户名</span>
            <input v-model="loginForm.username" autocomplete="username" />
          </label>
          <label class="field">
            <span class="field-label">密码</span>
            <input v-model="loginForm.password" type="password" autocomplete="current-password" />
          </label>
          <p v-if="errorMessage" class="alert alert--error">{{ errorMessage }}</p>
          <button class="button onboarding-primary" type="submit" :disabled="busy === 'login'">
            {{ busy === "login" ? "正在登录…" : "登录并继续" }}
          </button>
        </form>
      </section>

      <section v-else-if="workspaceReady" class="wizard-shell">
        <aside class="wizard-rail">
          <div class="progress-track" aria-hidden="true">
            <span :style="{ width: `${progressPercent}%` }" />
          </div>
          <button
            v-for="step in status?.steps"
            :key="step.id"
            class="step-link"
            :class="{
              'step-link--active': step.id === activeStep,
              'step-link--done': step.state === 'complete',
            }"
            type="button"
            :disabled="!canGoToStep(step.id) || Boolean(busy)"
            @click="activeStep = step.id"
          >
            <span class="step-number">{{ step.state === "complete" ? "✓" : step.id }}</span>
            <span class="step-copy">
              <strong>{{ step.title }}</strong>
              <small>{{ step.detail }}</small>
            </span>
          </button>
        </aside>

        <div class="wizard-panel">
          <div class="wizard-panel-head">
            <div>
              <span class="step-kicker">第 {{ activeStep }} 步</span>
              <h1>{{ currentStep?.title }}</h1>
              <p>{{ currentStep?.description }}</p>
            </div>
            <span v-if="currentStep?.state === 'complete'" class="badge badge--ok">已完成</span>
          </div>

          <div v-if="activeStep === 1" class="wizard-form">
            <div class="ready-row ready-row--success">
              <span class="ready-icon">✓</span>
              <div>
                <strong>管理员账户已创建</strong>
                <p>当前已经登录，可以继续完成域名、服务器和节点配置。</p>
              </div>
            </div>
          </div>

          <div v-else-if="activeStep === 2" class="wizard-form">
            <label class="field">
              <span class="field-label">你在 Cloudflare 管理的主域名</span>
              <input
                v-model="domainForm.zoneName"
                placeholder="example.com"
                autocomplete="off"
                @blur="domainForm.zoneName = normalizeDomain(domainForm.zoneName)"
              />
            </label>
            <label class="field">
              <span class="field-label">后台域名前缀</span>
              <input v-model="domainForm.hubPrefix" placeholder="hub" maxlength="40" autocomplete="off" />
            </label>
            <div v-if="hubDomain" class="domain-preview">
              <span>完成证书后访问</span>
              <strong>https://{{ hubDomain }}</strong>
            </div>
            <p class="wizard-help">
              不会改你的主域名。系统只会创建上面的子域名，并自动指向当前服务器。
            </p>
          </div>

          <div v-else-if="activeStep === 3" class="wizard-form">
            <div class="token-guide">
              <strong>只需要粘贴一次 API Token</strong>
              <ol>
                <li>在 Cloudflare 创建 API Token。</li>
                <li>权限选择 Zone:Read、DNS:Read 和 DNS:Edit。</li>
                <li>作用域选择 {{ status?.zone_name }}。</li>
              </ol>
            </div>
            <label class="field">
              <span class="field-label">Cloudflare API Token</span>
              <input
                v-model="cloudflareToken"
                type="password"
                autocomplete="off"
                spellcheck="false"
                placeholder="粘贴后点击下一步"
              />
            </label>
            <p class="wizard-help">Token 会立即加密保存，不会显示在日志或后续页面中。</p>
          </div>

          <div v-else-if="activeStep === 4" class="wizard-form">
            <div class="ready-row">
              <span class="ready-icon">1</span>
              <div>
                <strong>当前服务器</strong>
                <p>输入你刚才登录 VPS 时使用的 SSH 用户名和密码，系统会加密保存并测试连接。</p>
              </div>
            </div>
            <div class="form-grid">
              <label class="field">
                <span class="field-label">SSH 用户名</span>
                <input
                  v-model="serverForm.username"
                  autocomplete="username"
                  spellcheck="false"
                  placeholder="root"
                />
              </label>
              <label class="field">
                <span class="field-label">SSH 端口</span>
                <input
                  v-model.number="serverForm.port"
                  type="number"
                  min="1"
                  max="65535"
                  placeholder="22"
                />
              </label>
              <label class="field field--wide">
                <span class="field-label">SSH 密码</span>
                <input
                  v-model="serverForm.password"
                  type="password"
                  autocomplete="off"
                  spellcheck="false"
                  placeholder="输入当前服务器 SSH 密码"
                  @keyup.enter="prepareServer"
                />
              </label>
            </div>
            <div class="info-grid">
              <div>
                <span>当前服务器 IP</span>
                <strong>{{ status?.public_ip || "自动检测" }}</strong>
              </div>
              <div>
                <span>密码保存方式</span>
                <strong>加密存储，不显示明文</strong>
              </div>
            </div>
          </div>

          <div v-else-if="activeStep === 5" class="wizard-form">
            <div class="ready-row">
              <span class="ready-icon">3X</span>
              <div>
                <strong>安装 3x-ui 面板</strong>
                <p>面板只监听本机，通过 SSH 隧道管理，不需要开放额外公网端口。</p>
              </div>
            </div>
            <ul class="auto-list">
              <li>自动生成面板管理员密码</li>
              <li>自动选择安全端口</li>
              <li>自动检查安装结果</li>
            </ul>
          </div>

          <div v-else-if="activeStep === 6" class="wizard-form">
            <div class="ready-row">
              <span class="ready-icon">TLS</span>
              <div>
                <strong>一次完成证书和节点</strong>
                <p>先签发 {{ status?.hub_domain }} 的证书，再创建默认 VLESS Reality 节点。</p>
              </div>
            </div>
            <ul class="auto-list">
              <li>自动申请并续期 HTTPS 证书</li>
              <li>自动生成 UUID、Reality 密钥和端口</li>
              <li>自动导入节点管理</li>
            </ul>
          </div>

          <div v-else-if="activeStep === 7" class="wizard-form">
            <div v-if="status?.https_url" class="ready-row ready-row--success">
              <span class="ready-icon">✓</span>
              <div>
                <strong>HTTPS 已启用</strong>
                <p>后台地址已切换为 {{ status.https_url }}，旧 IP 地址会跳转到新域名。</p>
              </div>
            </div>
            <template v-else>
              <div class="ready-row">
                <span class="ready-icon">7</span>
                <div>
                  <strong>最后一步</strong>
                  <p>启用 HTTPS，生成 Mihomo 配置和 Clash Verge 导入链接。</p>
                </div>
              </div>
            </template>
            <div v-if="completed" class="finish-box">
              <span class="badge badge--ok">设置完成</span>
              <h2>可以直接在 Clash Verge 中使用</h2>
              <p>点击一键导入，或者复制订阅链接手动添加。</p>
              <div class="finish-actions">
                <a v-if="status?.clash_url" class="button onboarding-primary" :href="status.clash_url">
                  一键导入 Clash Verge
                </a>
                <button class="button button--ghost" type="button" @click="copySubscription">
                  {{ copied ? "已复制" : "复制订阅链接" }}
                </button>
                <button class="button button--ghost" type="button" @click="openDashboard">
                  进入管理后台
                </button>
              </div>
              <code v-if="status?.subscription_url" class="subscription-code">
                {{ status.subscription_url }}
              </code>
            </div>
          </div>

          <p v-if="operationText" class="onboarding-operation">
            <span class="loading-dot" />
            {{ operationText }}
          </p>
          <p v-if="errorMessage" class="alert alert--error">{{ errorMessage }}</p>
          <p v-if="notice" class="alert alert--success">{{ notice }}</p>

          <footer v-if="!completed" class="wizard-actions">
            <button
              v-if="activeStep > 1"
              class="button button--ghost"
              type="button"
              :disabled="Boolean(busy)"
              @click="activeStep = Math.max(1, activeStep - 1)"
            >
              上一步
            </button>
            <span class="wizard-action-spacer" />
            <button
              v-if="activeStep === 1"
              class="button onboarding-primary"
              type="button"
              @click="activeStep = 2"
            >
              继续
            </button>
            <button
              v-else-if="activeStep === 2"
              class="button onboarding-primary"
              type="button"
              :disabled="Boolean(busy)"
              @click="saveDomain"
            >
              {{ busy === "domain" ? "正在保存…" : "下一步" }}
            </button>
            <button
              v-else-if="activeStep === 3"
              class="button onboarding-primary"
              type="button"
              :disabled="Boolean(busy)"
              @click="connectCloudflare"
            >
              {{ busy === "cloudflare" ? "正在连接…" : "验证并继续" }}
            </button>
            <button
              v-else-if="activeStep === 4"
              class="button onboarding-primary"
              type="button"
              :disabled="Boolean(busy)"
              @click="prepareServer"
            >
              {{ busy === "server" ? "正在连接…" : "保存并测试连接" }}
            </button>
            <button
              v-else-if="activeStep === 5"
              class="button onboarding-primary"
              type="button"
              :disabled="Boolean(busy)"
              @click="installPanel"
            >
              {{ busy === "panel" ? "正在安装…" : "安装 3x-ui" }}
            </button>
            <button
              v-else-if="activeStep === 6"
              class="button onboarding-primary"
              type="button"
              :disabled="Boolean(busy)"
              @click="prepareNode"
            >
              {{ busy === "node" ? "正在配置…" : "自动完成本步" }}
            </button>
            <button
              v-else-if="activeStep === 7"
              class="button onboarding-primary"
              type="button"
              :disabled="Boolean(busy)"
              @click="finishSetup"
            >
              {{ busy === "finish" ? "正在启用…" : "完成并生成订阅" }}
            </button>
          </footer>
        </div>
      </section>

      <section v-else class="onboarding-auth onboarding-auth--error">
        <div class="auth-intro">
          <span class="step-kicker">暂时无法继续</span>
          <h1>重新读取设置状态</h1>
          <p>{{ errorMessage || "登录状态或后端服务暂时不可用。" }}</p>
          <button class="button onboarding-primary" type="button" @click="initialize">
            重新检查
          </button>
        </div>
      </section>
    </main>
  </div>
</template>

<style scoped>
.onboarding-page {
  min-height: 100vh;
  overflow-x: hidden;
  background:
    linear-gradient(rgba(15, 23, 42, 0.035) 1px, transparent 1px),
    linear-gradient(90deg, rgba(15, 23, 42, 0.035) 1px, transparent 1px),
    #f5f7fb;
  background-size: 28px 28px;
  color: #172033;
}

.onboarding-header {
  height: 72px;
  padding: 0 32px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid #dfe5ef;
  background: rgba(255, 255, 255, 0.96);
}

.onboarding-brand {
  display: flex;
  align-items: center;
  gap: 12px;
}

.onboarding-brand > div {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.onboarding-brand strong {
  font-size: 15px;
}

.onboarding-brand span:not(.brand-mark) {
  color: #6b7280;
  font-size: 12px;
}

.onboarding-progress-text {
  color: #4f5f78;
  font-size: 13px;
  font-weight: 700;
}

.onboarding-main {
  width: min(1120px, calc(100% - 32px));
  margin: 38px auto 64px;
}

.onboarding-loading {
  min-height: 420px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  color: #52617a;
}

.onboarding-auth {
  width: min(880px, 100%);
  margin: 36px auto;
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(320px, 400px);
  gap: 48px;
  align-items: center;
  padding: 48px;
  border: 1px solid #dbe3ef;
  border-radius: 12px;
  background: #fff;
  box-shadow: 0 18px 52px rgba(38, 55, 84, 0.08);
}

.onboarding-auth--error {
  grid-template-columns: 1fr;
  max-width: 620px;
}

.auth-intro h1,
.wizard-panel-head h1 {
  margin: 8px 0 10px;
  font-size: 30px;
  line-height: 1.22;
}

.auth-intro p,
.wizard-panel-head p {
  margin: 0;
  color: #60708a;
  line-height: 1.75;
}

.step-kicker {
  color: #1b64d8;
  font-size: 12px;
  font-weight: 800;
  text-transform: uppercase;
}

.auth-form,
.wizard-form {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.field--wide {
  grid-column: 1 / -1;
}

.onboarding-primary {
  min-height: 44px;
  border-color: #185dc7;
  background: #185dc7;
  color: #fff;
  font-weight: 700;
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.onboarding-primary:hover {
  background: #124da5;
}

.onboarding-safe-note {
  color: #7b879b;
  font-size: 12px;
  line-height: 1.6;
}

.wizard-shell {
  display: grid;
  grid-template-columns: 300px minmax(0, 1fr);
  min-height: 640px;
  overflow: hidden;
  border: 1px solid #dbe3ef;
  border-radius: 12px;
  background: #fff;
  box-shadow: 0 18px 52px rgba(38, 55, 84, 0.08);
}

.wizard-rail {
  position: relative;
  padding: 26px 18px;
  border-right: 1px solid #e4e9f2;
  background: #f8fafd;
}

.progress-track {
  height: 4px;
  margin: 0 12px 18px;
  overflow: hidden;
  border-radius: 999px;
  background: #e2e8f2;
}

.progress-track span {
  display: block;
  height: 100%;
  background: #1b64d8;
  transition: width 220ms ease;
}

.step-link {
  width: 100%;
  display: grid;
  grid-template-columns: 34px minmax(0, 1fr);
  gap: 10px;
  align-items: start;
  padding: 12px;
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: #44536b;
  text-align: left;
  cursor: pointer;
}

.step-link:disabled {
  cursor: default;
  opacity: 0.68;
}

.step-link--active {
  background: #eaf1ff;
  color: #174f9f;
  opacity: 1 !important;
}

.step-link--done .step-number {
  border-color: #1b64d8;
  background: #1b64d8;
  color: #fff;
}

.step-number {
  width: 28px;
  height: 28px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border: 1px solid #b8c4d6;
  border-radius: 50%;
  background: #fff;
  font-size: 11px;
  font-weight: 800;
}

.step-copy {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.step-copy strong {
  font-size: 13px;
}

.step-copy small {
  color: #7b879b;
  font-size: 11px;
  line-height: 1.45;
  display: -webkit-box;
  overflow: hidden;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
}

.wizard-panel {
  min-width: 0;
  padding: 38px 44px 28px;
  display: flex;
  flex-direction: column;
}

.wizard-panel-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 24px;
  padding-bottom: 24px;
  border-bottom: 1px solid #e8edf5;
}

.wizard-form {
  flex: 1;
  padding: 28px 0;
}

.domain-preview,
.finish-box {
  padding: 18px;
  border: 1px solid #d6e4ff;
  border-radius: 8px;
  background: #f3f7ff;
}

.domain-preview {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.domain-preview span {
  color: #64748b;
  font-size: 12px;
}

.domain-preview strong {
  color: #174f9f;
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-size: 14px;
}

.wizard-help {
  margin: 0;
  color: #7b879b;
  font-size: 12px;
  line-height: 1.7;
}

.token-guide {
  padding: 16px 18px;
  border-left: 3px solid #1b64d8;
  background: #f6f8fc;
}

.token-guide strong {
  font-size: 14px;
}

.token-guide ol {
  margin: 10px 0 0;
  padding-left: 20px;
  color: #60708a;
  font-size: 12px;
  line-height: 1.8;
}

.ready-row {
  display: flex;
  align-items: flex-start;
  gap: 16px;
  padding: 18px;
  border: 1px solid #dce4f0;
  border-radius: 8px;
  background: #fafbfd;
}

.ready-row--success {
  border-color: #b7e1ca;
  background: #f3fbf6;
}

.ready-icon {
  width: 42px;
  height: 42px;
  flex: 0 0 42px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 8px;
  background: #e8f0ff;
  color: #174f9f;
  font-size: 12px;
  font-weight: 900;
}

.ready-row p {
  margin: 5px 0 0;
  color: #66758c;
  font-size: 13px;
  line-height: 1.65;
}

.info-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.info-grid > div {
  padding: 14px;
  border: 1px solid #e4e9f2;
  border-radius: 8px;
}

.info-grid span {
  display: block;
  margin-bottom: 4px;
  color: #7b879b;
  font-size: 11px;
}

.info-grid strong {
  font-size: 13px;
}

.auto-list {
  margin: 0;
  padding-left: 22px;
  color: #506078;
  font-size: 13px;
  line-height: 1.9;
}

.onboarding-operation {
  display: flex;
  align-items: center;
  gap: 10px;
  margin: 4px 0 14px;
  color: #44536b;
  font-size: 13px;
}

.loading-dot {
  width: 14px;
  height: 14px;
  flex: 0 0 14px;
  border: 2px solid #c7d5eb;
  border-top-color: #1b64d8;
  border-radius: 50%;
  animation: onboarding-spin 700ms linear infinite;
}

@keyframes onboarding-spin {
  to {
    transform: rotate(360deg);
  }
}

.wizard-actions {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-top: auto;
  padding-top: 22px;
  border-top: 1px solid #e8edf5;
}

.wizard-action-spacer {
  flex: 1;
}

.finish-box {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 10px;
}

.finish-box h2 {
  margin: 0;
  font-size: 20px;
}

.finish-box p {
  margin: 0;
  color: #60708a;
  font-size: 13px;
}

.finish-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 6px;
}

.subscription-code {
  width: 100%;
  margin-top: 4px;
  padding: 12px;
  overflow-wrap: anywhere;
  border: 1px solid #dbe3ef;
  border-radius: 6px;
  background: #fff;
  color: #334155;
  font-size: 11px;
}

.alert--success {
  border-color: #b7e1ca;
  background: #f3fbf6;
  color: #17623a;
}

@media (max-width: 860px) {
  .onboarding-header {
    height: auto;
    padding: 14px 18px;
    align-items: flex-start;
  }

  .onboarding-brand span:not(.brand-mark) {
    max-width: 210px;
  }

  .onboarding-main {
    width: min(calc(100% - 20px), 720px);
    margin-top: 16px;
  }

  .onboarding-auth {
    width: 100%;
    min-width: 0;
    grid-template-columns: 1fr;
    gap: 28px;
    padding: 28px 22px;
  }

  .wizard-shell {
    grid-template-columns: 1fr;
  }

  .field,
  .field input,
  .field select {
    min-width: 0;
    width: 100%;
  }

  .wizard-rail {
    display: flex;
    gap: 8px;
    padding: 14px;
    overflow-x: auto;
    border-right: 0;
    border-bottom: 1px solid #e4e9f2;
  }

  .progress-track {
    display: none;
  }

  .step-link {
    width: 160px;
    flex: 0 0 160px;
  }

  .step-copy small {
    display: none;
  }

  .wizard-panel {
    padding: 26px 20px 20px;
  }

  .wizard-panel-head {
    flex-direction: column;
    gap: 12px;
  }

  .auth-intro h1,
  .wizard-panel-head h1 {
    font-size: 24px;
  }

  .domain-preview {
    align-items: flex-start;
    flex-direction: column;
  }

  .info-grid {
    grid-template-columns: 1fr;
  }

  .form-grid {
    grid-template-columns: 1fr;
  }

  .field--wide {
    grid-column: auto;
  }
}

@media (max-width: 520px) {
  .onboarding-progress-text {
    display: none;
  }

  .onboarding-brand strong {
    font-size: 14px;
  }

  .wizard-actions {
    flex-wrap: wrap;
  }

  .wizard-actions .onboarding-primary {
    width: 100%;
  }

  .wizard-action-spacer {
    display: none;
  }
}
</style>

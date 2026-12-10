<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { useRoute, useRouter } from "vue-router";

import { fetchBootstrap, login, registerAdmin, type BootstrapStatus } from "@/api/auth";
import { describeError } from "@/api/client";
import { setSession } from "@/auth/session";

const router = useRouter();
const route = useRoute();

const bootstrap = ref<BootstrapStatus | null>(null);
const mode = ref<"login" | "register">("login");
const legacyMode = ref(false);
const username = ref("");
const password = ref("");
const confirmPassword = ref("");
const bootstrapPassword = ref("");
const loading = ref(false);
const loadingBootstrap = ref(true);
const errorMessage = ref("");

const isRegister = computed(() => mode.value === "register");
const heading = computed(() => (isRegister.value ? "首次初始化管理员" : "管理员登录"));

function redirectAfterLogin(): Promise<unknown> {
  const redirect = typeof route.query.redirect === "string" ? route.query.redirect : "/";
  return router.replace(redirect);
}

async function loadBootstrap(): Promise<void> {
  loadingBootstrap.value = true;
  try {
    bootstrap.value = await fetchBootstrap();
    mode.value = bootstrap.value.registration_required ? "register" : "login";
    legacyMode.value = false;
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    loadingBootstrap.value = false;
  }
}

function switchToLegacyLogin(): void {
  errorMessage.value = "";
  mode.value = "login";
  legacyMode.value = true;
  username.value = "";
  password.value = "";
}

function switchToRegister(): void {
  errorMessage.value = "";
  mode.value = "register";
  legacyMode.value = false;
  password.value = "";
  confirmPassword.value = "";
}

async function submit(): Promise<void> {
  errorMessage.value = "";
  if (!isRegister.value && !legacyMode.value && !username.value.trim()) {
    errorMessage.value = "请输入用户名";
    return;
  }
  if (!password.value) {
    errorMessage.value = "请输入密码";
    return;
  }
  if (isRegister.value) {
    if (username.value.trim().length < 3) {
      errorMessage.value = "用户名至少需要 3 个字符";
      return;
    }
    if (password.value.length < 8) {
      errorMessage.value = "密码至少需要 8 个字符";
      return;
    }
    if (password.value !== confirmPassword.value) {
      errorMessage.value = "两次输入的密码不一致";
      return;
    }
    if (bootstrap.value?.registration_requires_bootstrap_password && !bootstrapPassword.value) {
      errorMessage.value = "请输入当前部署口令以完成首次注册";
      return;
    }
  }

  loading.value = true;
  try {
    const result = isRegister.value
      ? await registerAdmin(
          username.value.trim(),
          password.value,
          bootstrap.value?.registration_requires_bootstrap_password
            ? bootstrapPassword.value
            : undefined,
        )
      : await login(legacyMode.value ? undefined : username.value.trim(), password.value);
    setSession(result.token, result.expires_at);
    password.value = "";
    confirmPassword.value = "";
    bootstrapPassword.value = "";
    await redirectAfterLogin();
  } catch (error) {
    errorMessage.value = describeError(error);
  } finally {
    loading.value = false;
  }
}

onMounted(loadBootstrap);
</script>

<template>
  <div class="login-shell">
    <form class="card login-card" @submit.prevent="submit">
      <div class="login-brand">
        <span class="brand-mark">PH</span>
        <div>
          <div class="brand-name">ProxyHub</div>
          <div class="brand-subtitle">代理节点与订阅管理</div>
        </div>
      </div>

      <h1 class="card-title">{{ heading }}</h1>
      <p v-if="isRegister" class="card-text">
        当前实例还没有管理员账户。创建后首次注册入口将永久关闭，之后使用这里的用户名和密码登录。
      </p>
      <p v-else-if="legacyMode" class="card-text">
        使用部署环境变量 <code>PROXYHUB_ADMIN_PASSWORD</code> 中的旧版管理员口令登录。
      </p>
      <p v-else class="card-text">
        使用数据库管理员账户登录。登录后可在系统设置中修改用户名和密码。
      </p>

      <p v-if="loadingBootstrap" class="hint">正在检查初始化状态…</p>
      <template v-else>
        <label v-if="!legacyMode" class="field">
          <span class="field-label">用户名</span>
          <input
            v-model="username"
            class="input"
            type="text"
            autocomplete="username"
            :disabled="loading"
            placeholder="管理员用户名"
          />
        </label>

        <label class="field">
          <span class="field-label">{{ isRegister ? "设置密码" : "密码" }}</span>
          <input
            v-model="password"
            class="input"
            type="password"
            :autocomplete="isRegister ? 'new-password' : 'current-password'"
            :disabled="loading"
          />
        </label>

        <label v-if="isRegister" class="field">
          <span class="field-label">确认密码</span>
          <input
            v-model="confirmPassword"
            class="input"
            type="password"
            autocomplete="new-password"
            :disabled="loading"
          />
        </label>

        <label
          v-if="isRegister && bootstrap?.registration_requires_bootstrap_password"
          class="field"
        >
          <span class="field-label">当前部署口令（PROXYHUB_ADMIN_PASSWORD）</span>
          <input
            v-model="bootstrapPassword"
            class="input"
            type="password"
            autocomplete="current-password"
            :disabled="loading"
            placeholder="用于防止公网实例被抢先注册"
          />
        </label>

        <p v-if="errorMessage" class="alert alert--error">{{ errorMessage }}</p>

        <div class="card-actions">
          <button class="button" type="submit" :disabled="loading">
            {{ loading ? (isRegister ? "创建中…" : "登录中…") : (isRegister ? "创建管理员" : "登录") }}
          </button>
          <button
            v-if="isRegister && bootstrap?.legacy_login_available"
            class="button button--ghost"
            type="button"
            :disabled="loading"
            @click="switchToLegacyLogin"
          >
            使用部署口令登录
          </button>
          <button
            v-if="!isRegister && legacyMode && bootstrap?.registration_required"
            class="button button--ghost"
            type="button"
            :disabled="loading"
            @click="switchToRegister"
          >
            返回首次注册
          </button>
        </div>
      </template>

      <p class="hint">
        登录状态只保存在当前标签页（sessionStorage）。管理员密码使用 scrypt 哈希保存，
        不会以明文写入数据库或日志。
      </p>
    </form>
  </div>
</template>

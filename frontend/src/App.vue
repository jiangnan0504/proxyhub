<script setup lang="ts">
import { computed, watch } from "vue";
import { useRoute, useRouter } from "vue-router";

import { authState, clearSession, isAuthenticated } from "@/auth/session";
import { navItems } from "@/navigation";

const route = useRoute();
const router = useRouter();

const isPublicPage = computed(() => route.meta.public === true);
const currentTitle = computed(() => (route.meta.title as string | undefined) ?? "ProxyHub");
const currentDescription = computed(() => (route.meta.description as string | undefined) ?? "");

const expiresText = computed(() => {
  if (!authState.expiresAt) {
    return "";
  }
  return new Date(authState.expiresAt * 1000).toLocaleString("zh-CN");
});

// 令牌过期或被后端拒绝（401）后立即回到登录页
watch(isAuthenticated, (value) => {
  if (!value && !isPublicPage.value) {
    void router.replace({ name: "login", query: { redirect: route.fullPath } });
  }
});

function logout(): void {
  clearSession();
}
</script>

<template>
  <RouterView v-if="isPublicPage" />

  <div v-else class="app-shell">
    <aside class="sidebar">
      <div class="brand">
        <span class="brand-mark">PH</span>
        <div>
          <div class="brand-name">ProxyHub</div>
          <div class="brand-subtitle">代理节点与订阅管理</div>
        </div>
      </div>

      <nav class="nav">
        <RouterLink
          v-for="item in navItems"
          :key="item.path"
          :to="item.path"
          class="nav-item"
          active-class="nav-item--active"
          :class="{ 'nav-item--exact': item.path === '/' }"
        >
          <span class="nav-icon" aria-hidden="true">{{ item.icon }}</span>
          <span class="nav-label">{{ item.title }}</span>
          <span class="nav-stage">{{ item.implemented ? "可用" : `阶段 ${item.stage}` }}</span>
        </RouterLink>
      </nav>

      <div class="sidebar-footer">
        <p class="sidebar-note">已实现：节点管理、机场订阅、Mihomo 配置生成、DDNS、Cloudflare DNS、定时任务、备份恢复、系统设置、VPS 管理、证书管理与混淆网页</p>
        <p class="sidebar-note sidebar-note--muted">尚未实现的功能均以明确标记展示，不含任何模拟数据。</p>
      </div>
    </aside>

    <div class="main">
      <header class="topbar">
        <div>
          <h1 class="topbar-title">{{ currentTitle }}</h1>
          <p v-if="currentDescription" class="topbar-description">{{ currentDescription }}</p>
        </div>
        <div class="topbar-actions">
          <span class="badge badge--outline">已登录</span>
          <span v-if="expiresText" class="hint">令牌有效期至 {{ expiresText }}</span>
          <button class="button button--ghost button--small" type="button" @click="logout">退出登录</button>
        </div>
      </header>

      <main class="content">
        <RouterView />
      </main>

      <footer class="footer">
        ProxyHub v0.2.0 · 已实现：节点管理、机场订阅、Mihomo 配置生成、DDNS / Cloudflare DNS、任务日志、备份恢复、系统设置、VPS 管理、证书管理与混淆网页
      </footer>
    </div>
  </div>
</template>

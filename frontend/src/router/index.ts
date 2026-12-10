import { createRouter, createWebHistory, type RouteRecordRaw } from "vue-router";

import { isAuthenticated } from "@/auth/session";
import BackupsView from "@/views/BackupsView.vue";
import CamouflageView from "@/views/CamouflageView.vue";
import CertificatesView from "@/views/CertificatesView.vue";
import CloudflareView from "@/views/CloudflareView.vue";
import ConfigView from "@/views/ConfigView.vue";
import DdnsView from "@/views/DdnsView.vue";
import HomeView from "@/views/HomeView.vue";
import LoginView from "@/views/LoginView.vue";
import NodesView from "@/views/NodesView.vue";
import NotFoundView from "@/views/NotFoundView.vue";
import OnboardingView from "@/views/OnboardingView.vue";
import SettingsView from "@/views/SettingsView.vue";
import SubscriptionsView from "@/views/SubscriptionsView.vue";
import TasksView from "@/views/TasksView.vue";
import VpsDetailView from "@/views/VpsDetailView.vue";
import VpsView from "@/views/VpsView.vue";

const routes: RouteRecordRaw[] = [
  {
    path: "/onboarding",
    name: "onboarding",
    component: OnboardingView,
    meta: { title: "首次设置", description: "七步完成 ProxyHub 配置", public: true },
  },
  {
    path: "/login",
    name: "login",
    component: LoginView,
    meta: { title: "登录", description: "管理员登录", public: true },
  },
  { path: "/", name: "home", component: HomeView, meta: { title: "首页", description: "系统概览与运行状态" } },
  {
    path: "/camouflage",
    name: "camouflage",
    component: CamouflageView,
    meta: {
      title: "混淆网页",
      description: "项目统一证书、Reality 回落与真实 HTTPS 实测",
    },
  },
  {
    path: "/vps",
    name: "vps",
    component: VpsView,
    meta: { title: "VPS 管理", description: "SSH 探活、3x-ui 安装与证书自动化" },
  },
  {
    path: "/certificates",
    name: "certificates",
    component: CertificatesView,
    meta: { title: "证书管理", description: "统一证书、到期监控与自动续期" },
  },
  {
    path: "/vps/:id",
    name: "vps-detail",
    component: VpsDetailView,
    meta: { title: "VPS 详情", description: "SSH 终端、面板与节点分类管理" },
  },
  { path: "/nodes", name: "nodes", component: NodesView, meta: { title: "节点管理", description: "维护代理节点信息" } },
  {
    path: "/subscriptions",
    name: "subscriptions",
    component: SubscriptionsView,
    meta: { title: "机场订阅", description: "管理订阅地址与解析结果" },
  },
  { path: "/config", name: "config", component: ConfigView, meta: { title: "配置生成", description: "生成 Mihomo 配置文件" } },
  { path: "/ddns", name: "ddns", component: DdnsView, meta: { title: "DDNS", description: "动态域名解析管理" } },
  {
    path: "/cloudflare",
    name: "cloudflare",
    component: CloudflareView,
    meta: { title: "Cloudflare DNS", description: "批量管理 A 记录" },
  },
  { path: "/tasks", name: "tasks", component: TasksView, meta: { title: "后台任务日志", description: "查看后台任务执行记录" } },
  {
    path: "/backups",
    name: "backups",
    component: BackupsView,
    meta: { title: "备份与恢复", description: "备份数据库与生成配置，并按维护流程恢复" },
  },
  { path: "/settings", name: "settings", component: SettingsView, meta: { title: "系统设置", description: "实例信息与安全设置" } },
  { path: "/:pathMatch(.*)*", name: "not-found", component: NotFoundView, meta: { title: "页面不存在" } },
];

const router = createRouter({
  history: createWebHistory(),
  routes,
});

/** 前端路由守卫只是体验优化；真正的权限控制在后端（未认证一律 401/503）。 */
router.beforeEach((to) => {
  if (to.meta.public === true) {
    return isAuthenticated.value && to.name === "login" ? { name: "home" } : true;
  }
  if (!isAuthenticated.value) {
    if (to.name === "home") {
      return { name: "onboarding" };
    }
    return { name: "login", query: { redirect: to.fullPath } };
  }
  return true;
});

export default router;

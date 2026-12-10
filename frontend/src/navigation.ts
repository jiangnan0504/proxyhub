/** 侧边栏导航与服务端路由共用的模块定义。 */

export interface NavItem {
  /** 前端路由路径 */
  path: string;
  /** 模块名称 */
  title: string;
  /** 一句话说明 */
  description: string;
  /** 图标（仅用于界面展示） */
  icon: string;
  /** 计划所属阶段 */
  stage: number;
  /** 当前是否已经可用 */
  implemented: boolean;
}

export const navItems: NavItem[] = [
  {
    path: "/",
    title: "首页",
    description: "系统概览与运行状态",
    icon: "🏠",
    stage: 1,
    implemented: true,
  },
  {
    path: "/camouflage",
    title: "混淆网页",
    description: "复用项目证书的 Reality 回落站点",
    icon: "▣",
    stage: 5,
    implemented: true,
  },
  {
    path: "/vps",
    title: "VPS 管理",
    description: "SSH 探活、3x-ui 安装与证书自动化",
    icon: "🖥️",
    stage: 5,
    implemented: true,
  },
  {
    path: "/certificates",
    title: "证书管理",
    description: "统一证书、到期监控与自动续期",
    icon: "🔐",
    stage: 5,
    implemented: true,
  },
  {
    path: "/nodes",
    title: "节点管理",
    description: "维护代理节点信息",
    icon: "🧩",
    stage: 2,
    implemented: true,
  },
  {
    path: "/subscriptions",
    title: "机场订阅",
    description: "管理订阅地址与解析结果",
    icon: "🗂️",
    stage: 2,
    implemented: true,
  },
  {
    path: "/config",
    title: "配置生成",
    description: "生成 Mihomo 配置文件",
    icon: "⚙️",
    stage: 3,
    implemented: true,
  },
  {
    path: "/ddns",
    title: "DDNS",
    description: "维护 A 记录、公网地址探测与自动同步",
    icon: "🌐",
    stage: 4,
    implemented: true,
  },
  {
    path: "/cloudflare",
    title: "Cloudflare DNS",
    description: "批量查看与修改 A 记录",
    icon: "☁️",
    stage: 4,
    implemented: true,
  },
  {
    path: "/tasks",
    title: "任务日志",
    description: "查看订阅刷新与 DDNS 同步任务记录",
    icon: "📜",
    stage: 4,
    implemented: true,
  },
  {
    path: "/backups",
    title: "备份与恢复",
    description: "备份数据库与生成配置，并按维护流程恢复",
    icon: "💾",
    stage: 4,
    implemented: true,
  },
  {
    path: "/settings",
    title: "系统设置",
    description: "管理员账户、DoH 与安全设置",
    icon: "🛠️",
    stage: 3,
    implemented: true,
  },
];

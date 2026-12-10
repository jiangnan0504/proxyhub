# ProxyHub 项目全量梳理

> 梳理日期：2026-11-23
>
> 范围：代码基线、功能模块、数据迁移、部署方式、版本演进、示例拓扑、安全边界、测试与后续建议
>
> 本文不包含管理员密码、Cloudflare Token、SSH 凭据、节点 UUID 或私钥

## 1. 结论先行

ProxyHub 当前已经从一个“订阅转换 + Mihomo 配置生成”工具，扩展成一套单管理员、自托管、单进程的代理基础设施管理平台，覆盖：

- 节点与订阅管理
- Mihomo 配置生成与订阅输出
- DDNS 与 Cloudflare A 记录管理
- 定时任务、任务日志、备份恢复
- VPS SSH 管理、命令执行、终端和文件传输
- 3x-ui / S-UI 安装、接管、入站与节点管理
- ProxyHub 统一证书签发、巡检、续期和消费方同步
- VPS Reality 的混淆网页、项目证书回用和标准 443 镜像

当前功能基线已冻结为正式版本 `v0.2.0`：

- 后端代码、前端包、Compose 和安装器统一为 `0.2.0`。
- 生产后端和前端镜像统一使用 `0.2.0`。
- Git 工作区在发布提交后保持干净，并以 annotated tag `v0.2.0` 标记。
- 生产数据库迁移版本为 `0013_camouflage_sites`。
- 发布说明由 tag message 记录源码 commit、镜像 ID 和验收结果。

## 2. 当前状态快照

| 项目 | 当前状态 |
| --- | --- |
| 代码分支 | `codex/release-0.2.0`，发布后快进合入 `main` |
| Git HEAD | `v0.2.0` 对应发布提交 |
| Git tag | `v0.2.0` annotated tag |
| 工作区 | 发布后干净 |
| 后端代码版本 | `0.2.0` |
| 前端包版本 | `0.2.0` |
| 生产后端镜像 | `proxyhub-backend:0.2.0` |
| 生产前端镜像 | `proxyhub-frontend:0.2.0` |
| 生产数据库 | SQLite，迁移 `0013_camouflage_sites` |
| 健康检查 | `ok`，调度器启用并运行 |
| 示例管理地址 | `http://203.0.113.10:8080/camouflage` |
| 标准站点 | `https://node.example.com/` |
| Reality 端口 | 部署时自定义 |
| 本机混淆站 | `127.0.0.1:8443` |
| 数据规模 | 按实际部署确定 |
| 后端端点 | 约 125 个路由装饰器 |
| 测试规模 | 56 个测试文件、644 个测试函数、约 1.3 万行 |

## 3. 系统架构

### 3.1 应用平面

```text
浏览器
  ├─ 80/443 → 1Panel OpenResty
  │              ├─ hub.example.com → 现有站点/反代
  │              ├─ calendar.example.com
  │              ├─ nas.example.com
  │              └─ node.example.com → 混淆网页静态镜像
  │
  └─ 8080 → proxyhub-frontend Nginx
                └─ /api → proxyhub-backend FastAPI :8000

FastAPI
  ├─ SQLite /app/data/proxyhub.db
  ├─ 单进程调度线程
  ├─ 后台 VPS 操作线程
  └─ SSH/SFTP → 各 VPS
                   ├─ 3x-ui
                   ├─ S-UI
                   └─ 远端脚本
```

### 3.2 Reality 平面

```text
Reality 客户端
  → TCP 自定义端口，SNI=node.example.com
  → Xray VLESS Reality
       ├─ 已认证客户端 → 代理出站
       └─ 未认证探测   → 127.0.0.1:8443
                           → 本机 Nginx
                           → 项目证书 + 混淆网页

普通 HTTPS 探测
  → TCP 443，SNI=node.example.com
  → OpenResty 独立 server block
  → 同一项目证书 + 同一网页静态镜像
```

### 3.3 运行时组件

| 组件 | 作用 |
| --- | --- |
| FastAPI | 管理 API、认证、调度、VPS/证书/混淆站编排 |
| SQLAlchemy + Alembic | ORM、迁移、状态持久化 |
| SQLite | 单文件数据库，适合单机单进程 |
| Vue 3 + Vite | 管理控制台 |
| 前端 Nginx | 静态资源与 `/api` 反向代理 |
| 宿主 Nginx | 混淆网页本地 HTTPS `127.0.0.1:8443` |
| 1Panel OpenResty | 标准 80/443 和已有站点 |
| Xray / 3x-ui | VLESS Reality、TLS 入站、Hysteria2 等 |
| S-UI / sing-box | AnyTLS、Hysteria2、TUIC、Reality、CDN 等模板 |
| acme.sh | Let's Encrypt DNS-01 签发与续期 |
| systemd timer | ProxyHub ACME 自动续期 |
| Docker Compose | 应用容器编排 |

## 4. 启动与运行时流程

### 4.1 容器启动

1. `docker-entrypoint.sh` 以 root 修正 bind mount 属主。
2. 按 `PUID/PGID` 降权运行。
3. 执行 `alembic upgrade head`。
4. 以单进程启动：

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-access-log
```

5. FastAPI lifespan 加载运行期系统设置。
6. 将上次进程遗留的 `running` VPS 操作标记为失败。
7. 启动进程内调度线程。

### 4.2 调度器

单进程调度器负责：

- 到期订阅刷新
- DDNS 同步
- 每小时证书巡检
- 订阅/DDNS 到期任务认领
- 过期任务记录恢复
- 历史任务日志清理

明确限制：

- 不支持 `uvicorn --workers > 1`
- 不支持多个后端副本
- 不支持 Redis 分布式锁
- SQLite + 进程内锁只适用于单机单进程

### 4.3 VPS 长任务

- 使用线程执行，不使用 Celery。
- 操作状态写入 `vps_operations`。
- 前端轮询操作步骤。
- 进程重启后，未完成操作被标记为失败，不会自动恢复执行。
- SSH 长操作可能因网络、Xray/面板重启而断开，但后台线程可继续完成。

## 5. 功能模块

| 模块 | 入口 | 主要实现 | 当前能力 |
| --- | --- | --- | --- |
| 首页 | `/` | `HomeView.vue`、健康/概览 API | 实时状态、节点/订阅/VPS/证书概览 |
| 混淆网页 | `/camouflage` | `CamouflageView.vue`、`camouflage.py` | 项目证书复用、Nginx 8443、Reality 绑定、443 镜像、实测 |
| VPS 管理 | `/vps` | `vps.py`、`service.py`、`installer.py` | 登记、探活、代理、安装/接管、面板、入站、SSH 终端/文件 |
| 证书管理 | `/certificates` | `certificate_manager.py`、`certificates.py` | 签发、扫描、巡检、续期、消费方同步 |
| 节点管理 | `/nodes` | `node_service.py`、分享链接解析/构建 | 六类协议、导入、去重、启停、连通性 |
| 机场订阅 | `/subscriptions` | `subscription_service.py`、fetcher | 抓取、解析、刷新、失败保护、定时 |
| 配置生成 | `/config` | `mihomo_generator.py`、`config_profile.py` | 策略编辑、YAML 生成、校验、审查、订阅输出 |
| DDNS | `/ddns` | `ddns_service.py`、provider 抽象 | A 记录、IP 探测、mock provider、计划同步 |
| Cloudflare DNS | `/cloudflare` | `cloudflare_service.py` | Token、A 记录、批量预览/执行/删除、审计 |
| 任务日志 | `/tasks` | `task_service.py`、scheduler | 订阅/DDNS 任务、调度器状态、清理 |
| 备份恢复 | `/backups` | `backup_service.py`、`backup_archive.py` | 归档、校验、恢复、保留策略、审计 |
| 系统设置 | `/settings` | `runtime_settings.py`、`deepseek_service.py` | 管理员、DoH、DeepSeek |

## 6. 数据模型与迁移演进

| 迁移 | 主题 | 主要变化 |
| --- | --- | --- |
| `0001_initial` | 项目骨架 | `app_meta` |
| `0002_nodes_subscriptions` | 节点/订阅 | 节点、订阅、来源关系 |
| `0003_encrypt_credentials` | 静态加密 | 历史明文迁移为密文 |
| `0004_task_scheduler` | 调度/日志 | 订阅计划字段、`task_runs` |
| `0005_ddns` | DDNS | DDNS 记录与任务关联 |
| `0006_cloudflare` | Cloudflare | 连接与操作审计 |
| `0007_admin_settings` | 管理员/设置 | 管理员账户、系统设置 |
| `0008_vps_management` | VPS | 服务器、面板、证书、操作 |
| `0009_deepseek_settings` | DeepSeek | 模型配置 |
| `0010_panel_node_sync` | 面板节点 | 节点与面板/入站/客户端稳定关联 |
| `0011_node_enabled_override` | 节点启停 | 本地启停覆盖 |
| `0012_vps_ssh_proxy` | SSH 代理 | SOCKS5/HTTP CONNECT 代理字段 |
| `0013_camouflage_sites` | 混淆网页 | 混淆站、证书绑定、Reality、验证结果 |

核心数据表：

- `nodes`、`subscriptions`、`node_subscriptions`
- `task_runs`
- `ddns_records`
- `cloudflare_connections`、`cloudflare_operations`
- `admin_users`、`system_settings`
- `vps_servers`、`vps_panels`、`vps_certificates`
- `vps_camouflage_sites`
- `vps_operations`
- `app_meta`、`deepseek_settings`

## 7. 版本与功能演进

### 7.1 Git 中已提交的阶段

| 提交 | 功能 |
| --- | --- |
| `8946c73` | 第一阶段：骨架、配置、迁移、前端框架 |
| `c88ecef` | 第二阶段：节点、订阅、SSRF 防护 |
| `ab5adb2` | 第三阶段：认证、并发控制、Mihomo 生成 |
| `54b92dc` | 凭据静态加密 |
| `d997c63` | 自动刷新与任务日志 |
| `d5606de` | 备份恢复 |
| `885f45b` | DDNS provider 接口 |
| `f1daffd` / `03c5519` | Cloudflare A 记录 |
| `99c6c8d` | 首次注册管理员、运行期 DoH |
| `49ba616` | 部署通用性、Zone 配置 |
| `ca741bb` | VPS 管理、入站节点导入 |
| `95d12f6` | DeepSeek 与节点生成 |
| `52727b0` | Debian 一键部署、离线镜像 |
| `70269e9` | 统一证书、自动续期、Reality ML-KEM |
| `48ddb42` | 面板节点同步、部署链路 |
| `824bc41` | SSH 终端、命令执行、文件传输 |

### 7.2 当前未提交的功能

工作区新增或扩展了：

- S-UI 安装、接管、TLS、客户端、入站和节点同步
- SOCKS5/HTTP SSH 代理
- VPS 文件上传、终端和命令执行增强
- 系统证书路径发现与 Hysteria2 pin 同步
- 节点分享链接构建与导入稳定性
- VLAN/Reality 混淆网页
- OpenResty 443 镜像
- 自动续期时同步 OpenResty
- 节点启用覆盖和面板节点一致性

### 7.3 发布镜像时间线

| 镜像 | 说明 |
| --- | --- |
| `0.1.3` | 升级前生产基线 |
| `0.1.4` | 首次代码叠加，引入 `0013` 与混淆站 |
| `0.1.5` | 中间验证修正，后续被替换 |
| `0.1.6` | 清理叠加后稳定版本，前端/后端功能完整 |
| `0.1.7` | 后端新增 OpenResty 443 镜像与续期同步 |
| `0.2.0` | 正式冻结版；版本、源码、镜像、tag、测试和验收统一 |

注意：

- 这些是手工镜像标签，不是 Git Release。
- `0.1.6/0.1.7` 是正式冻结前的过渡版本。
- `0.2.0` 是当前正式发布，前后端版本一致。

## 8. 示例部署拓扑

### 8.1 地址与容器

- 公网 IP：`203.0.113.10`
- 管理域：`hub.example.com`
- 混淆域名：`node.example.com`
- 安装目录：`/opt/proxyhub`
- Compose 文件：
  - `/opt/proxyhub/compose.yaml`
  - `/opt/proxyhub/docker-compose.override.yml`
- 容器：
  - `proxyhub-backend-1`：`0.2.0`
  - `proxyhub-frontend-1`：`0.2.0`
  - `OpenResty`：1Panel OpenResty

### 8.2 端口

| 端口 | 服务 |
| --- | --- |
| 80 | OpenResty，HTTP 跳转 |
| 443 | OpenResty，标准 HTTPS 站点 |
| 自定义 TCP 端口 | Xray Reality |
| 自定义 TCP 端口 | Xray Reality |
| 8080 | ProxyHub 前端容器 |
| 8443 | 宿主 Nginx，混淆站，绑定 127.0.0.1 |
| 自定义 UDP 端口 | Hysteria2 |
| 自定义 TCP 端口 | 3x-ui 面板 |

### 8.3 证书与站点

- 项目证书目录：`/etc/proxyhub/certs/node.example.com/`
- 证书：
  - Let's Encrypt
  - 有效期由实际签发结果确定
- 状态：
  - `auto_renew=true`
  - `proxyhub-acme-renew.timer` 已启用并运行
- 本机网页：
  - `/var/www/proxyhub-camouflage/node.example.com/index.html`
- OpenResty 镜像：
  - `/opt/1panel/apps/openresty/openresty/root/node.example.com/index.html`
  - `/opt/1panel/apps/openresty/openresty/www/sites/node.example.com/ssl/`
  - `/opt/1panel/apps/openresty/openresty/conf/conf.d/node.example.com.conf`

### 8.4 验收结果

- `https://node.example.com/`：HTTP 200，证书校验通过
- `http://node.example.com/`：HTTP 301
- 自定义 Reality 端口：按实际部署检查
- 三个入口网页正文 SHA-256 一致
- Reality SNI = `node.example.com`
- Reality target/dest = `127.0.0.1:8443`
- 证书、DNS、服务器出口 IP 一致
- 相关节点的 SNI 已同步更新
- Mihomo 配置已重新生成

## 9. 部署方式

### 9.1 本地开发

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```powershell
cd frontend
pnpm install
pnpm dev
```

### 9.2 Docker Compose 源码构建

```bash
docker compose up -d --build
```

适合：

- 内存足够的 Linux 主机
- 需要本地修改后直接构建

### 9.3 GHCR 预构建镜像

```bash
docker compose -f compose.prebuilt.yaml pull
docker compose -f compose.prebuilt.yaml up -d
```

### 9.4 Debian 一键安装

支持：

- `--bundle`：离线镜像包
- `--image-prefix`：GHCR/私有镜像
- `--source`：本地源码目录
- `--archive`：源码压缩包
- `--repo`：Git 仓库

安装器实际流程：

1. 检查 Debian 12/13、架构、资源和 Docker。
2. 安装 Docker/Compose、Nginx、基础工具。
3. 选择镜像包或源码构建。
4. 写入 `/opt/proxyhub/.env`。
5. 启动 Compose 并等待健康检查。
6. 配置宿主 Nginx。
7. 创建/验证管理员。
8. 生成 SSH key 并把宿主机登记为 VPS。
9. 写 `/root/proxyhub-credentials.txt`。

### 9.5 当前正式发布方式

`v0.2.0` 使用可追溯的正式流程：

1. 冻结工作区并统一版本号。
2. 运行后端全量测试、前端构建和 Shell 语法检查。
3. 提交发布 commit，并创建 annotated Git tag `v0.2.0`。
4. 从该 commit 生成源码归档。
5. 使用标准 `backend/Dockerfile` 与 `frontend/Dockerfile` 构建前后端镜像。
6. 备份生产数据库、`.env`、Compose、源码和 OpenResty 配置。
7. 同步源码到 `/opt/proxyhub`。
8. 更新 `.env` 为 `proxyhub-backend:0.2.0`、`proxyhub-frontend:0.2.0`。
9. 执行 `docker compose up -d`，由容器入口自动迁移。
10. 验证健康、迁移、标准 443、Reality、证书、Mihomo 和节点。

正式发布不再依赖 `0.1.6/0.1.7` 时期的叠加镜像。叠加构建只作为小磁盘环境的应急手段。

## 10. 自动更新闭环

### 10.1 订阅

```text
定时器/手动 → 抓取（SSRF + DoH）→ 解析 → 事务更新
→ 更新来源关系 → 可选重新生成配置 → 任务日志
```

### 10.2 证书

```text
每日 acme.sh cron / ProxyHub 巡检
→ 到期前 30 天续期
→ 写 /etc/proxyhub/certs/<domain>
→ reload.sh 重启 x-ui、重载 Nginx、同步 OpenResty
→ 更新证书指纹和状态
→ 同步面板、TLS 入站、Hysteria2 pin、Mihomo、混淆网页
```

### 10.3 混淆网页

```text
项目证书 → Nginx 127.0.0.1:8443
→ Reality serverNames/target
→ 面板节点同步
→ OpenResty 443 静态镜像
→ 本机/公网 TLS、HTTP、DNS、指纹实测
```

## 11. 安全模型

已有保护：

- 管理接口统一登录认证。
- 密码 scrypt 哈希。
- HMAC-SHA256 无状态令牌。
- 敏感字段 Fernet 加密。
- 缺少加密密钥时 fail closed。
- TOFU SSH host key。
- 订阅抓取 SSRF 防护。
- DoH 可选。
- 日志/错误脱敏。
- 证书私钥不返回前端。
- 受控脚本白名单 + SHA-256 校验。
- 参数通过 600 权限临时文件传递，不出现在 argv。
- 配置文件原子写盘。
- 备份恢复前置校验与回滚。

明确边界：

- 单管理员，无 RBAC。
- `/vps/.../exec` 允许管理员执行任意命令，安全边界是管理员认证。
- 备份归档可能包含明文生成配置，必须视为敏感数据。
- Docker/GHCR/Cloudflare/Let's Encrypt/3x-ui/S-UI 仍是外部信任面。
- 示例拓扑中的 8080 和面板端口应只允许可信来源访问，或改为隧道。

## 12. 测试与 CI

当前本地验证：

- 后端全量 pytest：通过
- 前端 `pnpm build`：通过
- `manage_camouflage.sh`、`issue_cert.sh` Bash 语法：通过
- `git diff --check`：通过
- 端到端验收：健康、证书、443、Reality、Mihomo、SSH 均通过

现有 CI：

- `.github/workflows/docker-publish.yml`
- 触发：push 到 `main/master`、`v*` tag、手动
- 构建并推送 `linux/amd64`、`linux/arm64`
- 当前没有测试工作流
- 当前没有自动部署工作流

## 13. 已知风险与技术债

### P1

1. **OpenResty 443 配置在项目外**
   - 配置、证书副本、网页副本由宿主 1Panel 文件管理
   - 虽已加入续期/重建同步钩子，但仍可能与 1Panel 更新发生漂移

2. **8080 示例入口可能直接暴露公网**
   - 建议 `PROXYHUB_FRONTEND_BIND=127.0.0.1`，由 OpenResty 反代

3. **面板端口可能直接暴露公网**
   - 建议限制来源、隧道访问或防火墙白名单

4. **单进程 + SQLite**
   - 不能直接多副本
   - 不能把数据库放在 NFS/SMB
   - 任务线程会随进程重启中断

5. **OpenResty 默认 SNI 仍是空证书**
   - 未匹配域名仍可能出现 TLS internal error
   - 应换成合法默认/wildcard 证书或更保守的默认行为

6. **CI 只发镜像，不跑测试**
   - 建议在 publish 前强制跑 backend tests、frontend build、migration、shellcheck

### P2

7. **前端构建产物约 739KB**
   - Vite 提示 chunk 过大
   - 可按路由拆包

8. **部分附属站点状态可能未知**
    - 应分别监控，不能由主站健康检查代替

9. **DDNS provider 仍只有本地 mock**
    - Cloudflare A 记录管理是独立模块
    - 尚不是多 provider 自动 DDNS

10. **S-UI 仍有能力边界**
    - 高级新增、入站编辑/启停等仍不完整

## 14. 推荐整理顺序

1. 新增 CI 测试 workflow，把全量测试和前端构建设为镜像发布门禁。
2. 将 OpenResty `spv` server block 变成可版本化模板。
3. 收紧管理入口与面板端口的网络访问。
4. 增加 443、Reality、证书和 OpenResty 镜像的自动巡检。
5. 定期执行备份恢复演练。
6. 清理旧镜像和临时构建目录，保留可回滚版本。

## 15. 运维快速命令

```bash
cd /opt/proxyhub
docker compose -p proxyhub -f compose.yaml -f docker-compose.override.yml ps
docker compose -p proxyhub logs --tail=120 backend
curl -s http://127.0.0.1:8080/api/health | jq
```

```bash
docker exec proxyhub-backend-1 \
  python -c "import sqlite3; c=sqlite3.connect('file:/app/data/proxyhub.db?mode=ro',uri=True); print(c.execute('select version_num from alembic_version').fetchone()); c.close()"
```

```bash
openssl x509 -in /etc/proxyhub/certs/node.example.com/fullchain.pem \
  -noout -subject -issuer -dates
systemctl status proxyhub-acme-renew.timer
curl -I https://node.example.com/
curl --resolve node.example.com:443:127.0.0.1 https://node.example.com/
```

## 16. 最终判断

项目功能面已经比较完整，关键业务闭环也能在真实 VPS 上运行。`v0.2.0` 已完成：

- 工作区冻结并形成 release commit
- 前后端、Compose、安装器和镜像版本统一
- annotated Git tag 和验收结果可追溯
- 标准 443、Reality、证书续期和混淆网页均已真实验证

下一阶段重点应从功能扩张转向发布工程加固：CI 测试门禁、OpenResty 配置版本化、网络暴露面收紧和持续巡检。

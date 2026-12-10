# ProxyHub

用于管理代理节点、机场订阅、生成 Mihomo 配置以及管理 DDNS 的中文 Web 应用。

> 项目全量架构、部署演进、迁移与运维梳理见
> [docs/PROJECT_FULL_OVERVIEW.md](docs/PROJECT_FULL_OVERVIEW.md)。

> **当前发布：v0.2.0**
> 本版本加入 S-UI、VPS SSH 代理与终端、统一证书自动续期、Reality 混淆网页、
> 标准 443 OpenResty 镜像和真实证书/网页/回落验收。

> **当前阶段：Mihomo 配置生成 2.0 与配置兼容性审查**
> 已实现：健康检查、管理员登录认证、节点管理、机场订阅（含分享链接解析、安全抓取、刷新失败保护）、
> Mihomo 配置生成与订阅输出、订阅地址与节点凭据的**静态加密存储**、
> 订阅的**自动刷新调度与任务日志**（手动触发、防重入与重启恢复），
> 数据库与生成配置的**本地备份与受保护的恢复流程**，
> **DDNS 记录管理（仅 A 记录）、公网 IPv4 手工填写 / 受控 HTTP 探测、本地 mock provider 与自动同步**，
> **可视化配置策略编辑**（内置模板、基础参数、DNS / TUN、代理组、节点筛选与规则），
> 以及**面向 OpenClash / Clash Verge 的本地智能兼容性审查**。
> 尚未实现：DDNS 的真实 DNS provider 适配器、AAAA / 其他记录类型、多用户与角色权限。
> 未实现的模块在界面上均以「尚未实现」明确标记，**不存在任何模拟数据或假功能**。

---

## 1. 技术栈

| 层次 | 技术 |
| --- | --- |
| 后端 | Python 3.12、FastAPI、SQLAlchemy 2、Alembic、SQLite、pytest、PyYAML、cryptography |
| 前端 | Vue 3、TypeScript、Vite、vue-router |
| 部署 | Docker、Docker Compose（Nginx 提供静态资源并反向代理 `/api`） |

刻意**不**引入 Kubernetes、Redis、消息队列、微服务、Celery 等组件，保持简单可维护。
订阅抓取使用标准库 `http.client` 实现；除渲染 YAML 用的 `PyYAML` 与凭据加密用的
`cryptography`（Fernet）外没有引入新的运行时依赖。

---

## 2. 目录结构

```
.
├── backend/                         后端服务
│   ├── app/
│   │   ├── api/
│   │   │   ├── deps.py              require_admin：管理接口强制认证依赖
│   │   │   ├── router.py            公开路由 / 管理路由分组
│   │   │   └── routes/              health.py、auth.py、nodes.py、subscriptions.py、config.py、tasks.py、ddns.py
│   │   ├── core/                    config.py、logging.py、security.py（登录令牌）、redaction.py（脱敏）、
│   │   │                            crypto.py（凭据加密：密钥解析与加解密）
│   │   ├── db/                      引擎/会话、Alembic 工具、chunking.py（批量查询分片）、
│   │   │                            types.py（透明加密列类型）、encryption_migration.py（加密迁移）
│   │   ├── models/                  node.py、subscription.py、node_subscription.py、app_meta.py、task_run.py、ddns_record.py
│   │   ├── schemas/                 common.py、health.py、auth.py、node.py、subscription.py、config.py、task.py、ddns.py
│   │   ├── services/                share_link_parser.py、url_safety.py、subscription_fetcher.py、
│   │   │                            node_service.py、subscription_service.py、refresh_lock.py、
│   │   │                            mihomo_generator.py、config_store.py、errors.py、
│   │   │                            task_service.py（任务日志与调度数据库操作）、
│   │   │                            ddns_service.py、ddns/（provider 抽象、本地 mock、注册表、公网 IP 探测）
│   │   ├── scheduler.py             进程内订阅刷新与 DDNS 同步调度器（单进程）
│   │   └── main.py                  FastAPI 入口（lifespan 中启停调度器）
│   ├── alembic/versions/
│   │   ├── 0001_initial.py          初始 schema（app_meta）
│   │   ├── 0002_nodes_subscriptions.py  节点、订阅与来源关系表
│   │   ├── 0003_encrypt_credentials.py  把历史明文订阅地址与节点参数加密
│   │   ├── 0004_task_scheduler.py  自动刷新计划字段与任务日志表
│   │   └── 0005_ddns.py              DDNS 记录表与任务关联字段
│   ├── tests/                       conftest.py 及完整 API/迁移/安全测试
│   ├── alembic.ini / requirements.in / requirements*.txt / pyproject.toml
│   ├── Dockerfile / docker-entrypoint.sh / run_as.py
├── frontend/                        前端控制台
│   ├── src/api/                     client.ts、auth.ts、health.ts、nodes.ts、subscriptions.ts、config.ts、tasks.ts、ddns.ts
│   ├── src/auth/session.ts          登录令牌状态（仅存 sessionStorage）
│   ├── src/components/              AppModal、PaginationBar、StatusBadge、PendingFeature、ModuleSoon
│   ├── src/views/                   登录、首页、节点管理、机场订阅、配置生成、DDNS、任务日志、备份与恢复、系统设置
│   ├── src/router/、src/navigation.ts、src/styles/main.css
│   ├── Dockerfile / Dockerfile.runtime / nginx.conf
├── compose.yaml / compose.prebuilt.yaml
├── .github/workflows/docker-publish.yml
├── .env.example
├── .gitignore / .dockerignore / .gitattributes
└── README.md
```

运行时目录（**不进入版本库**，由 compose 挂载持久化）：`data/`（SQLite 与生成的配置）、`logs/`、`backups/`。

---

## 3. 已实现的功能

### 3.1 管理接口认证

- 面向单用户自托管：只有一个管理员账户，不提供多用户、角色与权限矩阵。
- **首次初始化**：登录页通过 `GET /api/auth/bootstrap` 检测 `admin_users` 是否为空；为空时显示
  「首次初始化管理员」，注册用户名和密码后写入数据库，入口随即永久关闭。
- 若部署时已设置 `PROXYHUB_ADMIN_PASSWORD`，首次注册必须额外输入该部署口令，防止公网实例被
  他人抢先注册；注册完成后旧口令登录自动停用，避免出现两个登录入口。
- 密码只保存 **scrypt 哈希**，不保存明文。登录后可在「系统设置 → 管理员账户」修改用户名或密码；
  修改后 `credential_version` 递增，旧令牌立即失效，页面自动换用返回的新令牌。
- `POST /api/auth/login` 校验数据库账户并签发 **HMAC-SHA256 签名的无状态令牌**
  （格式 `ph1.<payload>.<signature>`），默认有效期 12 小时。
- 服务端不保存会话：进程重启不会让已签发的令牌失效；修改用户名、密码或
  `PROXYHUB_SECRET_KEY` 会让此前的令牌全部失效。
- 管理接口（节点、订阅、配置生成、DDNS、任务、备份）统一通过 `require_admin` 依赖强制认证，
  **权限控制在后端**；前端的路由守卫只是体验优化，隐藏页面不等于权限控制。
- 既没有数据库管理员、也没有配置部署口令 → 管理接口返回 **503**（fail closed）；
  此时仍可通过首次注册入口创建管理员，不会退化成"无认证放行"。
- 令牌缺失 / 无效 / 过期 → **401** + `WWW-Authenticate: Bearer`，消息为固定文案，不回显任何输入内容。
- 密码与令牌都不写入日志或错误响应；前端把令牌放在 `sessionStorage`（关闭标签页即失效）。
- 明确豁免登录的只有：`GET /`、`GET /api/health`、`GET /api/auth/bootstrap`、
  `POST /api/auth/register`、`POST /api/auth/login`、`GET /api/config/sub/{token}`
  （独立令牌）以及 `/docs` 接口文档。

### 3.2 节点管理

- 列表、详情、新增、编辑、删除、启用/停用。
- 列表支持分页，并可按名称、协议、启用状态、来源（手动/订阅/VPS 面板）、所属订阅筛选。
- 支持协议：**VLESS、VMess、Trojan、Shadowsocks、AnyTLS、Hysteria2**，每种协议只保存它确实支持的参数
  （例如 VLESS 有 flow/reality，Shadowsocks 有 cipher/plugin），不会强行套用同一组字段。
- 分享链接批量导入（`vless://`、`vmess://`、`trojan://`、`ss://`、`anytls://`、`hysteria2://` / `hy2://`、`tuic://`），逐行容错：
  返回新增、重复、失败数量与失败原因摘要。
- 手动创建或编辑过的节点会被标记为「已手动编辑」，订阅刷新不会覆盖其内容。
- **连通性测试**：列表可对单个节点测试，也可一键测试当前页；显示可用性、连接延迟与失败原因。
  测试结果会标明来源：**本机 Clash（国内）** 或 **VPS 端口（美国）**。
- **国内 Clash 实测（推荐）**：在国内电脑上运行 `tools/clash_probe.py`，脚本通过本机 Clash /
  Mihomo 的 `/proxies/{name}/delay` 完成真实协议握手并测量国内网络延迟，再上报给 ProxyHub。
  后端在 `PROXYHUB_EXTERNAL_PROBE_TTL_SECONDS`（默认 900 秒）内优先采用这些结果。
  `hy2-node` 这类启用 Salamander 混淆的 Hysteria2 节点，只有真实协议握手才能得到可靠延迟。
- **VPS 端口探测（兜底）**：未上报或上报已过期的节点才回退到服务器端口探测。常规协议做 TCP
  三次握手，Hysteria2 / TUIC 做 QUIC UDP 响应探测；它只验证端口是否可达，不校验凭据、
  协议握手或实际转发能力，启用混淆 / 端口跳跃的节点可能显示「无法确认」。
  探测从后端所在网络发起，因此内网节点需要后端本身能访问该网段；管理接口仅对已登录管理员开放。
- 上报接口使用独立的 `PROXYHUB_CLASH_REPORT_TOKEN` 共享令牌，不占用管理员登录令牌；
  令牌未配置时接口返回 503，配置后错误令牌返回 401。公开的探针目标接口只返回节点 ID 与名称，
  不返回地址或凭据。

本地实测上报示例（Windows Clash Verge 会自动读取命名管道控制器）：

```powershell
# .env 中设置 PROXYHUB_CLASH_REPORT_TOKEN 后执行
.\.venv\Scripts\python.exe tools\clash_probe.py --dry-run
.\.venv\Scripts\python.exe tools\clash_probe.py

# 如果本机不是 Clash Verge，或需要指定访问 ProxyHub 的代理：
.\.venv\Scripts\python.exe tools\clash_probe.py --api-proxy http://127.0.0.1:7897

# 可选：安装每 5 分钟运行一次的计划任务
powershell -ExecutionPolicy Bypass -File tools\install-clash-probe-task.ps1
```

计划任务在当前 Windows 用户登录且 Clash 运行时生效；它默认读取 Clash Verge 的命名管道控制器，
并通过其 `mixed-port` 访问 ProxyHub API。若代理端口不同，可设置
`PROXYHUB_CLASH_API_PROXY=http://127.0.0.1:端口`，或使用 `--api-proxy` 参数。

### 3.3 机场订阅

- 订阅列表、详情、新增、编辑、删除、手动刷新。
- 订阅地址按敏感信息处理：接口默认只返回脱敏地址，仅提供显式的「显示完整地址」接口。
- 刷新流程具备失败保护（见第 5 节），并记录最近刷新时间、结果状态、统计与错误摘要。
- 刷新状态：`success`（全部成功）、`partial`（部分行解析失败）、`empty`（内容格式有效但确实没有节点）、
  `failed`（无法识别 / 解析失败）；`empty` 与 `failed` 都会保留原有节点，但语义不同。
- 刷新结果统计：新增、更新、移除、重复、解析失败。
- 订阅格式支持：Base64 编码的分享链接列表、明文多行分享链接；
  自动忽略空行、注释行与 BOM。
- 抓取时的域名解析默认沿用系统 DNS；可开启 DoH 避免 fake-IP 等 DNS 劫持（见 7.1.1）。

### 3.4 节点去重与来源关系

- 节点与订阅通过 `node_subscriptions` 表建立多对多关系，一个节点可以由多个订阅提供。
- 去重依据**规范化协议参数的 SHA-256 指纹**（协议、服务器、端口与协议参数），
  不使用节点名称；指纹内部使用，不对外暴露。
- 某订阅不再提供某节点时只解除关系：节点仍被其他订阅提供或属于手动维护时不会被删除。
- 删除订阅时默认只删除「仅由该订阅提供且未被手动编辑」的节点，可在请求中关闭该行为。

### 3.5 Mihomo 配置生成

- 直接复用已校验的节点数据（`Node.protocol` / `server` / `port` / `params`），
  不另建一套节点体系，也不重新解析分享链接。
- 支持 **VLESS、VMess、Trojan、Shadowsocks、AnyTLS、Hysteria2**：协议参数、TLS / SNI / 指纹 / ALPN / Reality、
  WebSocket、gRPC、h2、http 传输、Shadowsocks 插件，以及 AnyTLS / Hysteria2 的 TLS、混淆和端口跳跃参数按需映射。
- **只输出确实存在的字段**：没有 `sni` 就不写 `servername`，`alterId` 为 0 就不写 `alterId`，
  没有插件就不写 `plugin`；不会猜测缺失参数。客户端通用开关（`udp`、`mixed-port` 等）属生成策略，另行固定。
- 无法安全映射的节点（缺少必需参数、暂不支持的传输方式如 `quic` / `kcp` / `xhttp`）
  会被**跳过并给出中文原因**，不影响其他节点；全部节点都不可用时直接报错，不写任何文件。
- 配置策略可在页面中编辑并保存到 `app_meta`（键 `mihomo_profile_v1`），**不需要新增数据库迁移**；
  策略只包含代理组、规则与基础参数，不包含任何节点凭据。
- 支持 `mixed-port`、`allow-lan`、`mode`、`log-level`、`ipv6`、DNS `enhanced-mode`
  （`fake-ip` / `redir-host`）、nameserver / fallback，以及 TUN 开关与栈类型。
  默认仍为 `mixed-port: 7890`、`allow-lan: false`、`mode: rule`、`enhanced-mode: fake-ip`。
- **可选 DNS 防泄漏分流**（默认关闭）：启用后生成 `default-nameserver`、`proxy-server-nameserver`、
  `nameserver-policy`，国内域名走阿里 / DNSPod，国外域名使用 Cloudflare / Google 的 IP 形式 DoH，
  并自动追加 `#代理组`，通过代理组查询。所选代理组不能是 `DIRECT` / `REJECT`，也不能直接或间接包含 `DIRECT`；
  国外 DNS 与引导 DNS 必须使用 IP，避免解析 DNS 服务器本身时泄漏。启用分流后不再生成旧 `fallback`。
  客户端仍需启用 DNS 劫持或 TUN，才能覆盖系统级 DNS。
- 内置「安全默认」与「精简双组」两个模板。默认模板保留三个代理组
  （`🚀 节点选择` / `♻️ 自动选择` / `🐟 漏网之鱼`）和
  `GEOIP,LAN,DIRECT,no-resolve` → `GEOIP,CN,DIRECT` → `MATCH,🐟 漏网之鱼` 规则。
- 每个代理组可配置类型（`select` / `url-test` / `fallback`）、成员来源
  （全部节点 / 按协议、订阅名称、名称包含筛选 / 不自动加入节点）、引用其他代理组与 `DIRECT`；
  `url-test` 可配置测速 URL、间隔与容差。节点名与代理组名冲突时自动加后缀。
- **自定义直连规则**：配置页可单独添加 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、
  `IP-CIDR`、`IP-CIDR6`、`PROCESS-NAME` 与 `GEOIP` 规则，目标固定为 `DIRECT`；
  生成时会排在其他规则之前，确保不被后续代理规则或 `MATCH` 覆盖。
  支持 `no-resolve`（仅 IP / GeoIP），域名与 IP 会自动规范化，重复规则会被合并；
  与普通规则合计仍受 500 条上限约束。该配置保存在现有 `mihomo_profile_v1` JSON 中，无需数据库迁移。
- 代理组支持常用图标选择（火箭、循环、鱼、地球、盾牌等）；修改图标或名称时会自动同步
  其他组中的引用和规则里的 `MATCH` 目标，新增代理组默认带 🌐 图标。
- 保存或生成前会校验：代理组重名、保留字、引用不存在、循环引用、`url-test` 非法引用、
  `filtered` 缺少筛选条件、最后一条规则必须是 `MATCH,<有效代理组>` 等。
- 预览 / 生成可以使用页面当前草稿，也可以省略草稿直接使用已保存策略；
  **草稿不会自动保存**，生成失败时上一份可用配置保持不变。
- 页面上的“保存并生成配置”会先保存策略，再立即重新生成 `mihomo.yaml`；
  若生成失败，策略仍会保留，但磁盘上的上一份可用配置不会被覆盖。
- 可选「订阅刷新成功后自动重新生成」（默认关闭，保存在同一份生成策略中）：
  只有刷新状态为 `success` / `partial` 且确实产生节点时才触发；
  刷新失败、有效空订阅或生成失败时，磁盘上的上一份可用配置保持不变。
  自动生成与手动生成共用进程内互斥锁，拿不到锁时本次自动生成跳过，
  结果会写入任务日志的摘要字段。
- 系统设置页提供“AI 配置兼容性审查”：按 OpenClash / Clash Verge（Mihomo 内核）接受的格式，
  检查节点字段、传输层参数、代理组名称与引用、规则、DNS、TUN 和基础客户端参数。
  为避免 UUID / 密码等凭据离开本机，**审查使用本地规则引擎，不调用外部 AI、不上传配置**。
  无阻断问题时显示“审查通过，可以正常使用。”，并以提示形式列出不影响加载的建议。
- 生成 → 校验 → **原子写盘**（先写临时文件再 `os.replace`）：任何一步失败都不会覆盖上一份可用配置，
  文件不存在时预览与下载会明确报错，而不是返回空内容。
- 订阅输出使用**独立、不可猜测的令牌**（32 字节随机数、常量时间比较），与管理员口令无关，
  可随时重置；重置后使用旧令牌的链接立即失效（与"配置不存在"返回同一条消息，避免探测令牌是否有效）。
- 日志只记录节点数量、文件大小与校验和，**不记录节点内容、UUID、密码或订阅令牌**。

### 3.6 定时任务与任务日志

- 每个订阅可以单独设置**自动刷新周期**（1 分钟 ~ 7 天）并随时启用 / 停用；
  计划时间（`next_refresh_at`）保存在数据库里，因此应用重启后能恢复运行。
- 到点后由**进程内调度器**（一个后台线程，按 `PROXYHUB_SCHEDULER_POLL_SECONDS` 轮询）
  调用现有的 `subscription_service` 刷新逻辑，**没有复制第二套刷新实现**。
- 手动刷新与自动刷新走同一把互斥锁：同一订阅不会同时被手动与定时刷新，
  并发触发会立即得到 409（而不是排队）。
- 防重复执行依靠**数据库条件更新认领**：`UPDATE subscriptions SET next_refresh_at = :next`
  `WHERE id = :id AND next_refresh_at = :claimed`，只有 `rowcount == 1` 才算认领成功，
  因此重复轮询、重复触发都不会重复执行。
- 每次执行都会写入一条任务日志（`task_runs`）：任务类型、关联订阅（含名称快照）、
  触发来源（`manual` / `scheduled`）、计划 / 开始 / 结束时间、耗时、
  状态（`success` / `partial` / `empty` / `skipped` / `failed`）、节点增删统计与**脱敏后**的错误摘要。
- 若启用了“订阅刷新成功后自动重新生成配置”，任务摘要还会记录本次配置是否重新生成、
  写入的节点数量，或跳过 / 失败的原因（失败时上一份配置保持不变）。
- **任务日志绝不保存**订阅地址、节点 UUID、密码、加密密钥或完整凭据；只保存订阅名称快照。
- 保留策略为双重上限：`PROXYHUB_TASK_LOG_RETENTION_DAYS`（默认 30 天）与
  `PROXYHUB_TASK_LOG_MAX_ROWS`（默认 5000 条）；正在执行中的记录不会被清理。
- 进程被强杀时来不及写完成状态的记录，会在下次启动时被标记为失败（「任务未正常结束」），
  因此**不是只靠内存状态**判断任务是否已经执行过。
- 刷新失败仍然沿用第 5 节的失败保护：不会清空原有节点或来源关系。

> **部署前提：只支持单进程运行。** 调度器与刷新 / DDNS 同步互斥锁都只作用于当前后端进程。
> Docker 镜像入口启动的 uvicorn 没有 `--workers` 参数（即单进程），
> 请勿改成多 worker 或启动多个后端副本，否则同一订阅或 DDNS 记录可能被重复调度。
> 该限制同时出现在 `/api/health` 的 `scheduler` 字段与第 12 节。

### 3.7 备份与恢复

备份与恢复只处理**本地文件**：数据库一致性快照 + 生成的配置目录。它们不做任何远程上传、
不访问机场订阅，也不调用任何 DNS 服务商 API。

- **备份内容**：`db/proxyhub.db`（SQLite 一致性快照）与 `config/…`（生成的 Mihomo 配置）。
  默认**不包含** `.env`、日志与加密密钥；把 `PROXYHUB_BACKUP_INCLUDE_CONFIG` 设为 `false`
  可以进一步把生成配置排除在归档之外。
- **一致性快照**：使用 SQLite 在线备份 API（`sqlite3.Connection.backup`）。
  即使实例正在运行、数据库处于 WAL 模式，已提交但尚未落盘的数据也会被包含在内——
  **不是**直接复制数据库文件（那样会漏掉 WAL 里的内容）。
- **归档格式**：`backups/proxyhub-<UTC 时间戳>-<随机 8 位>.tar.gz` + 同名 `.manifest.json` 清单，
  归档内部还有一份 `manifest.json`。清单覆盖归档内的**全部**文件，逐条记录相对路径、大小、
  SHA-256 与创建时间，并在顶层记录备份格式版本（当前为 1）与数据库迁移版本。
  写入采用「先写临时文件再原子替换」，失败不会留下半截归档。
- **敏感数据**：归档可能包含 `config/mihomo.yaml`，其中有**明文的节点凭据**，
  因此下载与恢复都只允许管理员操作，响应头会标记 `X-ProxyHub-Sensitive: true` 并禁止缓存，
  界面与清单中也会显式提示。请把备份文件与加密密钥**分开**保管。
- **保留策略**：默认保留最新 7 份（`PROXYHUB_BACKUP_RETENTION_COUNT`）。
  清理只会删除备份目录内、符合 ProxyHub 命名规则（`proxyhub-*.tar.gz` 及其同名清单）的文件，
  其他文件一律不动，也不接受任何来自客户端的路径。
- **恢复（受保护的维护流程）**：取跨进程维护锁 → 在临时目录解包并校验（结构、成员路径、
  逐文件 SHA-256、格式版本、清单覆盖度）→ 校验快照完整性与迁移版本，并**真实解密**归档内的
  每一个加密字段 → 创建还原前备份 → 进入维护模式（管理接口返回 503、进程内调度器暂停、
  数据库连接与 WAL/SHM 一并收尾）→ 替换数据库与配置目录 → 恢复后校验
  （必要时 `alembic upgrade head` 对齐 schema，并验证应用连接可用）→ 失败自动回滚。
  只有全部通过才会报告成功，不会静默宣称恢复完成。
- **空库是合法情况**：归档内没有任何加密字段（空库，或第三阶段之前的明文库）时，
  解密校验直接通过——零条密文不需要密钥；一旦存在密文，就必须能用**当前**密钥解开，否则拒绝恢复。
- **审计**：恢复会替换数据库文件，因此审计记录不放在数据库里，而是追加写入
  `<log_dir>/backup-operations.jsonl`（日志目录不参与恢复，所以恢复记录在恢复之后依然存在）。
  内容统一脱敏，不保存订阅地址、UUID、密码、密钥或归档内文件内容。
- **维护命令**：`python -m app.maintenance list | backup | verify | restore | prune | operations`，
  推荐在后端进程停止时执行（见 10.3）。

界面位置：侧边栏「备份与恢复」。

### 3.8 DDNS（第四阶段 D）

本阶段只实现 **provider 抽象 + 本地 mock**，不包含任何真实 DNS 服务商适配器，
也不会连接 Cloudflare、阿里云 DNS 或修改真实域名解析。

- **记录类型**：只支持 `A` 记录；同一 `provider + domain + record_type` 唯一，避免两条任务互相覆盖。
- **公网 IPv4 来源**：
  - `manual`：手工填写并校验为 IPv4；
  - `probe`：请求用户配置的 HTTP / HTTPS 地址，从纯文本或 `{"ip": ...}` / `{"address": ...}` /
    `{"query": ...}` 中解析第一个 IPv4。
- **探测安全**：复用订阅抓取器的 SSRF 防护（仅 http/https、DNS 解析结果逐项校验、每次重定向重新校验、
  拒绝环回 / 私有 / 链路本地 / 保留 / 云元数据地址），并使用更小的超时与响应体上限。
- **provider 接口**：`DdnsProvider.update_a_record(domain, ip, ttl, config)`；注册表默认拒绝未知 provider。
  当前唯一注册项是 `mock`，它只记录调用参数，不访问网络；`config={"simulate_failure": true}`
  可确定性地验证失败保护。
- **凭据保护**：探测地址使用 `EncryptedText`、provider 配置使用 `EncryptedJSON` 加密落库；
  API 只返回脱敏探测地址与配置键名，不返回值。日志和错误摘要统一脱敏。
- **同步语义**：
  - 解析出的地址与 `last_ip` 相同且未强制同步 → `unchanged`，不调用 provider；
  - provider 成功 → 更新 `last_ip` / `last_synced_at` / 状态，并推进下一次计划；
  - provider 失败 → 记录 `failed` 与脱敏错误摘要，**保留上一次成功地址**。
- **并发控制**：手动与定时同步共用按记录粒度的 `ddns_sync_lock`；手动冲突返回 409，
  定时冲突写入 `skipped` 任务日志。锁只覆盖单进程。
- **任务日志**：使用 `task_runs` 的 `ddns_sync` 类型，记录关联 DDNS 记录名称快照、触发来源
  （`manual` / `scheduled`）、计划 / 开始 / 结束时间、耗时、状态与脱敏摘要；
  不保存探测地址、provider 凭据或完整节点信息。
- **自动同步**：周期范围默认 5 ~ 10080 分钟；计划时间保存在数据库，应用重启后会补齐；
  条件更新认领到期记录，重复轮询不会重复执行。

界面位置：侧边栏「DDNS」。页面明确标注 mock provider 不会修改真实解析，
未实现的真实适配器没有用任何假数据或假成功状态代替。

### 3.9 Cloudflare A 记录管理

这是一个**独立于 DDNS mock provider** 的真实 Cloudflare DNS 管理模块，范围刻意收窄：

- **单 Zone**：Zone 名称由管理员在页面填写；`PROXYHUB_CLOUDFLARE_ZONE_NAME` 仅作为未保存配置时的可选初始值；
- **只管理 A 记录**：查询时由服务端强制附加 `type=A`，界面不显示 AAAA / CNAME / TXT 等其他记录；
- **新增单条记录**：支持新增 A 记录，名称可填主机名、完整域名、`@`（根域）或 `*`（通配符）；
- **删除需二次确认**：删除前先读取记录快照并生成预览令牌，执行时要求输入完整记录名称；
  若记录在确认前发生变化，服务端返回 409 并拒绝删除；
- **Token 加密存储**：API Token 使用 `EncryptedText` 落库，读取接口只返回 `token_configured`，
  永不回显明文；日志与错误信息统一脱敏；
- **先预览后执行**：批量修改必须先生成差异预览，执行时携带预览令牌；若记录在预览后发生变化，
  服务端返回 409 并要求重新预览，避免覆盖其他人的修改；
- **橙云约束**：开启橙云代理时 TTL 必须为 `1`（Auto），服务端会拒绝冲突配置；
- **审计**：新增、批量修改与删除都会写入 `cloudflare_operations`，保存逐条记录修改前后的值、
  成功 / 失败结果与错误摘要；删除审计保留被删除记录的完整快照。

界面位置：侧边栏「Cloudflare DNS」。Token 建议只授权目标 Zone 的
`Zone:Read`、`DNS:Read`、`DNS:Edit`。

---

### 3.10 VPS 管理与 3x-ui / S-UI 自动部署

入口：侧边栏「VPS 管理」（`/vps`），接口前缀 `/api/vps`，全部要求管理员认证。

- **服务器登记与探活**：记录 SSH 主机指纹（TOFU，指纹变化会阻断并要求人工确认），探活同时采集 CPU / 内存 / 磁盘 / 负载 / 运行时长。
- **交互式 SSH 终端**：WebSocket + Paramiko `invoke_shell()` 持久 PTY，浏览器端使用 xterm.js，支持 vim / top / Ctrl+C / Tab 补全与随窗口自适应；登录令牌经 `Sec-WebSocket-Protocol` 传递，不进入 URL 或访问日志。终端与「上传文件 / 远程目录浏览」在服务器详情页左侧分类中分别管理。
- **3x-ui 自动安装**：固定版本（默认 `3.11.0`）下载并校验 sha256；systemd 托管；隧道模式下强制只监听 `127.0.0.1` 并在安装后校验实际监听地址，不符则回滚；域名模式下发证书路径。
- **S-UI 自动安装**：固定版本（默认 `1.6.7`）下载并用官方 `SHA256SUMS` 校验；安装到 `/usr/local/s-ui`，默认端口 `2095`、Web Path `/app`；安装后通过 API 将 `webListen` 收紧为 `127.0.0.1` 并重启校验，仅通过 SSH 隧道访问。
- **3x-ui 公网访问必须签发证书**：`public` 模式拒绝“关闭证书”的安装请求，避免面板以明文 HTTP 暴露；S-UI 自动安装默认走隧道模式。
- **接管已有面板**：不重装，只登记端口、Web Base Path 与凭据，验证登录成功后才落库。
- **多面板与节点地址**：同一服务器可同时登记 3x-ui 与 S-UI 面板，并在详情页切换、编辑面板协议 / 域名 / 访问方式。节点分享链接地址优先级为「服务器 `node_host` → 面板域名 → SSH 主机地址」，新建服务器和 `install-debian13.sh --node-host` 都可设置。
- **SSH 本地代理**：服务器连接可启用 SOCKS5 或 HTTP CONNECT 代理；SSH 终端、面板隧道、文件上传和安装任务都会复用该代理。代理密码同样加密落库，接口只返回是否已配置。ProxyHub 在 Docker 中运行时，代理地址不能直接写容器内的 `127.0.0.1`，且代理需要允许局域网连接：Docker Desktop 使用 `host.docker.internal`，Linux 使用宿主机网关或局域网地址。
- **节点（Inbound）管理**：VLESS / VMess / Trojan / Shadowsocks 的增删改查与启停；删除必须输入节点备注二次确认，并写入操作记录。
- **入站导入与同步**：可把 3x-ui 入站中的客户端导入节点管理，保留 VLESS / VMess / Trojan / Shadowsocks 的传输、TLS 与 Reality 参数，并支持 Hysteria v2 转为 Hysteria2；S-UI 直接复用面板已生成的分享链接，支持查看入站与导入/同步节点。节点以 `(panel_id, inbound_id, client_email)` 稳定关联，重复导入会更新原节点而不是新增副本；整面板“同步全部节点”会标记面板中已消失的客户端为 `missing`，只有显式“清理失联节点”才会删除。
- **Reality ML-KEM 兼容**：导入 3x-ui 新版 Reality 链接时保留 `support-x25519mlkem768`，生成 Mihomo 配置时写入 `reality-opts.support-x25519mlkem768`；Clash Verge 需使用支持该扩展的新版 Mihomo 内核，否则会出现 `REALITY authentication failed`。
- **一键生成节点**：3x-ui 节点页提供 VLESS Reality、VLESS WebSocket TLS、VMess WebSocket TLS、Trojan gRPC TLS、Shadowsocks 和 Hysteria2 模板；S-UI 使用独立的 sing-box 适配器，提供 AnyTLS、Hysteria2、TUIC v5、VLESS Reality、VLESS WebSocket TLS、VLESS WS + Cloudflare CDN 与 Shadowsocks。生成时自动创建 UUID / 密码 / Reality 密钥 / 端口 / 路径，并可同时导入节点管理。S-UI 的 TLS 模板优先复用现有 TLS，缺少时使用 ProxyHub 共享证书创建新记录；数据库没有登记但服务器上已有证书时，会自动扫描 `/etc/proxyhub/certs`、acme.sh 工作目录和 Certbot 目录并登记为外部证书。3x-ui 的 TLS 模板优先复用域名共享证书，未登记时回退到当前证书。AnyTLS / TUIC 在纯 3x-ui 环境中明确拒绝，避免生成不可用节点。
- **DeepSeek 智能补充**：`preset=auto` 先走本地关键词规则，无法覆盖时才调用 DeepSeek；`preset=ai` 强制由 DeepSeek 选择模板。AI 只输出白名单模板和备注 / 端口 / SNI 等受控参数，不接触 SSH、面板凭据，也不能执行任意命令或直接写 3x-ui JSON。可在「系统设置 → DeepSeek API」保存配置（API Key 加密落库并立即生效）；数据库配置优先，`PROXYHUB_DEEPSEEK_*` 环境变量仅作为回退。项目内所有 DeepSeek 请求统一由后端服务发出。
- **证书自动化**：固定版本 acme.sh（默认 `3.1.6`，安装包做 sha256 校验）+ Let's Encrypt DNS-01（Cloudflare），签发前先做 staging 试签，再正式签发；续期由服务器上的 `proxyhub-acme-renew.timer` 每天执行；私钥只保留在 `/etc/proxyhub/certs/<域名>/privkey.pem`（600）。
- **审计与任务状态**：安装、证书续期与节点增删改/启停写入 `vps_operations`（步骤、耗时、错误），进程重启时未完成任务会被标记为失败，不会一直显示「运行中」。

安全约束：

- SSH 密码/私钥与面板密码使用与节点凭据相同的 Fernet 加密落库，接口只返回「已配置」。
- 远端脚本随代码发布并做 sha256 校验；ProxyHub 传给脚本的参数经 600 权限临时文件以 base64 传递，不出现在脚本命令行中，执行后立即删除。3x-ui 自身只提供 `-password` 命令行参数，设置面板密码的极短窗口内该参数会出现在本机进程表中；服务器需限制普通用户登录。
- 证书 Token 复用「Cloudflare DNS」页已保存的 API Token（`Zone:Read + DNS:Edit`），并落盘到服务器 `/opt/proxyhub/acme/dns.env`（600），保证 ProxyHub 离线也能续期。
- 节点/面板域名必须使用 Cloudflare **DNS-only（灰云）**，橙云会中断 TLS。

本期限制：

- S-UI 当前支持接管、查看入站、导入/同步节点、一键生成节点和证书扫描（复用服务器上已有的证书文件）；高级新增、入站编辑/启停/删除仍仅支持 3x-ui。
- 安装向导不修改防火墙，公网访问需自行放行面板端口。
- 删除面板登记不会卸载服务器上的 3x-ui 或 S-UI。
- 接管已有面板时按面板实际协议选择 HTTP/HTTPS；3x-ui 默认是 HTTP，S-UI 默认端口 `2095`、Web Path `/app`、HTTP。

### 3.11 证书管理（方案 A）

入口：侧边栏「证书管理」（`/certificates`），接口前缀 `/api/certificates`，全部要求管理员认证。

- **一张证书服务一个域名的 3x-ui 消费方**：证书统一存放在 `/etc/proxyhub/certs/<域名>/`，同一面板下的面板登录证书与所有 TLS 入站共用同一份证书文件。
- **签发/接管**：复用「Cloudflare DNS」页保存的 API Token，先做 Let's Encrypt staging 试签，再正式签发；支持为已登记服务器单独签发，不要求重新安装面板。
- **一键同步**：把证书路径写入面板与所有 TLS 入站，更新 Hysteria2 的 `pinnedPeerCertSha256`，同步节点管理中的 `pin_sha256`，重算节点指纹，并重新生成 Mihomo 配置；同步后重启 3x-ui 并验证面板登录。
- **新节点自动复用**：通过「一键生成节点」创建 TLS 入站时，优先使用同域名登记的共享证书，避免新端口继续引用旧证书。
- **到期监控与自动续期**：调度器每小时读取证书真实到期时间；到期前 30 天自动续期（不强制续签），续期完成后自动执行上述同步。检测到指纹漂移（例如服务器上的 acme.sh 定时器自行续期）时也会自动同步消费方。
- **边界**：方案 A 不管理 1Panel/OpenResty 等外部反向代理证书；`access_mode=tunnel` 的面板不会写入面板证书，只同步其 TLS 入站。

### 3.12 混淆网页（Reality 本机回落）

入口：侧边栏「混淆网页」（`/camouflage`），接口前缀 `/api/camouflage`，全部要求管理员认证。

- **复用项目统一证书**：站点只允许选择同服务器、`ProxyHub 管理 + 自动续期` 的证书，并固定从 `/etc/proxyhub/certs/<域名>/` 读取证书和私钥；不创建独立 ACME 账户、不安装 Caddy、不重复签发证书。
- **本机 Nginx HTTPS**：网站只监听 `127.0.0.1:<端口>`（默认 8443），由 Xray/Reality 在公网 443 回落。Nginx 配置、网页目录和证书路径全部写入数据库状态与操作记录。
- **Reality 回落绑定**：可选绑定已有 3x-ui Reality 入站；绑定后把 `serverNames` 和 `settings.serverName` 改为项目域名，把 `target`/`dest` 改为 `127.0.0.1:<端口>`，并同步面板节点中的 SNI。新生成的 Reality 节点在服务器已有混淆网页时也优先使用该域名，避免继续默认使用大厂域名造成 SNI 与服务器出口不一致。
- **续期联动**：证书续期或指纹变化后，证书同步流程会校验 Nginx 仍引用同一证书文件并自动重载；任何引用该证书的混淆网页都不允许关闭自动续期。
- **标准 443 共存**：宿主存在 1Panel OpenResty 时，可为该域名增加独立 server block，把项目证书和网页镜像到 OpenResty 挂载目录；证书续期与网页重部署会自动更新副本并重载 OpenResty，保留同一台机器上的其他域名站点。
- **真实实测**：页面会通过 SSH 获取本机 Nginx 状态、HTTP 状态、正文哈希、实际 TLS 指纹、服务器公网出口和域名解析，再从 ProxyHub 对绑定 Reality 入站的公网端口做一次真实 TLS/HTTPS 回落检查；未通过的检查会原样展示，不生成模拟成功数据。
- **边界**：自动绑定 Reality 当前只支持 3x-ui；站点只在本地端口提供服务，公网 443 的回落实测要求 Reality 入站和域名 DNS 已配置完成。

## 4. 接口

公开接口（无需登录）：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/` | 基本信息 |
| GET | `/api/health` | 应用、数据库与加密密钥状态 |
| GET | `/api/auth/bootstrap` | 查询是否还需要首次注册管理员 |
| POST | `/api/auth/register` | 首次注册管理员（已有账户时永久关闭） |
| POST | `/api/auth/login` | 管理员登录，返回 Bearer 令牌 |
| GET | `/api/config/sub/{token}` | 用独立令牌拉取生成的配置（供 Mihomo `proxy-providers`） |
| GET | `/docs` | OpenAPI 交互文档（仅接口说明，调用管理接口仍需令牌） |

需要管理员认证（`Authorization: Bearer <token>`）：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/auth/session` | 检查当前令牌是否仍然有效 |
| GET | `/api/auth/profile` | 读取当前管理员账户 |
| PUT | `/api/auth/profile` | 修改用户名或密码，并返回新令牌 |
| GET | `/api/nodes` | 节点列表（分页 / 筛选） |
| POST | `/api/nodes` | 新增手动节点 |
| GET | `/api/nodes/{id}` | 节点详情 |
| PATCH | `/api/nodes/{id}` | 编辑节点 |
| PATCH | `/api/nodes/{id}/enabled` | 启用 / 停用 |
| DELETE | `/api/nodes/{id}` | 删除节点 |
| POST | `/api/nodes/import` | 分享链接批量导入 |
| POST | `/api/nodes/connectivity` | 测试节点连通性（单次最多 100 个，返回延迟、可用性与失败原因） |
| GET | `/api/subscriptions` | 订阅列表（分页） |
| POST | `/api/subscriptions` | 新增订阅 |
| GET | `/api/subscriptions/{id}` | 订阅详情（脱敏） |
| PATCH | `/api/subscriptions/{id}` | 编辑订阅（`url` 留空表示不修改） |
| DELETE | `/api/subscriptions/{id}` | 删除订阅（`delete_nodes` 控制是否连带删除节点） |
| GET | `/api/subscriptions/{id}/url` | 显式查看完整订阅地址 |
| PATCH | `/api/subscriptions/{id}/schedule` | 启用 / 停用自动刷新或修改刷新周期 |
| POST | `/api/subscriptions/{id}/refresh` | 手动刷新订阅（写入一条 `manual` 任务日志） |
| GET | `/api/ddns/providers` | 可用的 DDNS provider（当前仅本地 `mock`） |
| GET | `/api/ddns` | DDNS 记录列表（分页 / 启用状态筛选） |
| POST | `/api/ddns` | 新增 DDNS A 记录 |
| GET | `/api/ddns/{id}` | DDNS 记录详情（脱敏） |
| PATCH | `/api/ddns/{id}` | 编辑 DDNS 记录（未提供字段保持原值） |
| PATCH | `/api/ddns/{id}/schedule` | 启用 / 停用自动同步或修改周期 |
| POST | `/api/ddns/{id}/sync` | 立即同步；请求体可传 `{"force": true}` |
| DELETE | `/api/ddns/{id}` | 删除 DDNS 记录（历史任务日志保留名称快照） |
| GET | `/api/cloudflare/connection` | 查看 Cloudflare 连接状态（不回显 Token） |
| PUT | `/api/cloudflare/connection` | 保存 / 轮换 Cloudflare API Token（加密落库） |
| POST | `/api/cloudflare/connection/verify` | 校验 Token 并解析已配置 Zone 的 Zone ID |
| DELETE | `/api/cloudflare/connection` | 删除已保存的 Token 与 Zone 配置（不改 DNS） |
| GET | `/api/cloudflare/records` | A 记录列表（分页 / 名称 / IP / 橙云筛选） |
| POST | `/api/cloudflare/records` | 新增单条 A 记录 |
| POST | `/api/cloudflare/records/preview` | 预览批量修改差异，返回一次性预览令牌 |
| POST | `/api/cloudflare/records/apply` | 按预览令牌执行批量修改（需二次确认） |
| POST | `/api/cloudflare/records/delete-preview` | 读取待删除记录快照，返回一次性删除令牌 |
| POST | `/api/cloudflare/records/delete` | 按快照令牌删除单条 A 记录（需二次确认） |
| GET | `/api/cloudflare/operations` | 最近批量修改审计记录（不含 Token） |
| GET | `/api/system/dns` | 查看订阅抓取使用的域名解析方式（系统 DNS / DoH） |
| PUT | `/api/system/dns` | 保存 DoH 地址、开关与失败回退策略（立即生效） |
| POST | `/api/system/dns/lookup` | 用当前解析方式解析一个域名，并判断是否为公网地址 |
| GET | `/api/system/deepseek` | 查看 DeepSeek 配置状态与密钥来源（不回显 API Key） |
| PUT | `/api/system/deepseek` | 保存 DeepSeek API Key、Base URL、模型与超时 |
| POST | `/api/system/deepseek/verify` | 保存并使用当前配置测试 DeepSeek 连接 |
| DELETE | `/api/system/deepseek` | 删除数据库配置并回退到 `PROXYHUB_DEEPSEEK_*` |
| POST | `/api/config/preview` | 生成并校验配置（不写盘） |
| POST | `/api/config/generate` | 生成并保存配置 |
| GET | `/api/config/profile` | 查看已保存策略、默认值、模板、订阅/协议与节点统计 |
| PUT | `/api/config/profile` | 保存策略（代理组、筛选、自定义直连规则、普通规则与基础参数） |
| POST | `/api/config/profile/reset` | 恢复默认策略 |
| GET | `/api/config/current` | 查看当前已保存的配置 |
| GET | `/api/config/download` | 下载当前配置（`mihomo.yaml`） |
| POST | `/api/config/validate` | 校验当前已保存的配置 |
| POST | `/api/config/review` | 审查当前配置的 OpenClash / Clash Verge 兼容性（本地执行） |
| GET | `/api/config/output-token` | 查看订阅输出令牌 |
| POST | `/api/config/output-token/rotate` | 重置订阅输出令牌 |
| GET | `/api/tasks` | 任务日志列表（按时间 / 状态 / 订阅筛选；含订阅刷新与 DDNS 同步） |
| GET | `/api/tasks/summary` | 任务日志概览（含最近一次执行与保留策略） |
| GET | `/api/tasks/scheduler` | 调度器状态（含单进程限制说明） |
| POST | `/api/tasks/cleanup` | 按保留策略清理历史任务日志 |
| GET | `/api/tasks/{id}` | 单条任务详情 |
| GET | `/api/backups` | 备份列表（含保留策略与敏感性说明） |
| POST | `/api/backups` | 立即创建一份备份 |
| POST | `/api/backups/prune` | 按保留策略清理旧备份 |
| GET | `/api/backups/operations` | 备份与恢复的独立审计记录（脱敏） |
| POST | `/api/backups/{name}/verify` | 校验备份（结构、哈希、完整性、加密字段可解密） |
| GET | `/api/backups/{name}/download` | 下载备份归档（**敏感数据**，禁止缓存） |
| POST | `/api/backups/{name}/restore` | 恢复备份（需 `{"confirm": true}`，走受保护的维护流程） |
| DELETE | `/api/backups/{name}` | 删除一份备份及其清单 |
| GET | `/api/vps/summary` | VPS 与证书概览 |
| GET | `/api/vps/servers` | 服务器列表 |
| POST | `/api/vps/servers` | 登记 SSH 服务器（密码/私钥加密） |
| GET | `/api/vps/servers/{id}` | 服务器详情（不返回凭据） |
| PATCH | `/api/vps/servers/{id}` | 修改服务器；`confirm_host_key` 用于确认新指纹 |
| DELETE | `/api/vps/servers/{id}` | 删除服务器及其面板/证书/操作记录 |
| POST | `/api/vps/servers/{id}/check` | SSH 探活并采集系统指标 |
| POST | `/api/vps/servers/{id}/exec` | 单次执行 SSH 命令（脚本调用，非交互） |
| WS | `/api/vps/servers/{id}/terminal` | 交互式 SSH 终端（子协议 `proxyhub.v1` + 登录令牌） |
| GET | `/api/vps/servers/{id}/files` | 列出远端目录（上传路径选择器） |
| PUT | `/api/vps/servers/{id}/upload` | 流式上传文件到远端（SFTP，不限制应用层大小） |
| POST | `/api/vps/servers/{id}/preflight` | 面板安装前预检（`panel_kind` 支持 3x-ui / s-ui） |
| POST | `/api/vps/servers/{id}/install` | 自动安装 3x-ui / S-UI（异步任务） |
| GET | `/api/vps/servers/{id}/panels` | 服务器面板列表 |
| POST | `/api/vps/servers/{id}/panels/adopt` | 验证并接管已有 3x-ui / S-UI 面板 |
| PATCH | `/api/vps/panels/{id}` | 修改面板协议、域名与访问方式 |
| POST | `/api/vps/panels/{id}/login-test` | 测试面板登录 |
| GET/POST | `/api/vps/panels/{id}/inbounds` | 入站列表 / 新增入站 |
| PATCH | `/api/vps/panels/{id}/inbounds/{inbound_id}` | 修改入站 |
| POST | `/api/vps/panels/{id}/inbounds/{inbound_id}/delete` | 删除入站（需输入备注二次确认） |
| POST | `/api/vps/panels/{id}/inbounds/{inbound_id}/toggle` | 启停入站 |
| POST | `/api/vps/panels/{id}/inbounds/{inbound_id}/import-nodes` | 把入站客户端导入节点管理 |
| POST | `/api/vps/panels/{id}/nodes/sync` | 重新同步整面板节点并标记失联项 |
| POST | `/api/vps/panels/{id}/nodes/cleanup` | 删除已标记为 missing 的面板节点 |
| GET | `/api/vps/panels/{id}/node-generator` | 一键生成模板与 DeepSeek 配置状态 |
| POST | `/api/vps/panels/{id}/node-generator` | 一键生成入站，可选自动导入节点管理 |
| GET | `/api/vps/operations/{id}` | 异步操作进度与结果 |
| GET | `/api/vps/servers/{id}/operations` | 服务器操作审计记录 |
| GET | `/api/vps/certificates` | 证书列表与剩余天数 |
| POST | `/api/vps/certificates/{id}/renew` | 手动触发证书续期（异步任务） |
| GET | `/api/certificates` | 证书管理列表 |
| GET | `/api/certificates/summary` | 证书状态概览 |
| POST | `/api/certificates/issue` | 签发/接管证书（异步任务） |
| POST | `/api/certificates/{id}/check` | 读取真实到期时间并刷新状态 |
| POST | `/api/certificates/{id}/renew` | 续期并自动同步消费方 |
| POST | `/api/certificates/{id}/sync` | 一键同步面板、TLS 入站、pin、混淆网页与配置 |
| GET | `/api/certificates/{id}/bindings` | 查看面板、TLS 入站、Hysteria2 与混淆网页绑定状态 |
| GET | `/api/camouflage/sites` | 混淆网页列表 |
| POST | `/api/camouflage/sites` | 部署/更新混淆网页（异步任务） |
| GET | `/api/camouflage/sites/{id}` | 混淆网页详情 |
| POST | `/api/camouflage/sites/{id}/redeploy` | 使用当前设置重新部署 |
| POST | `/api/camouflage/sites/{id}/verify` | 实测本机、证书、DNS 与公网 Reality 回落 |
| DELETE | `/api/camouflage/sites/{id}` | 移除 Nginx 混淆网页配置（保留入站） |

错误响应统一为 `{"detail": "中文说明", "code": "..."}`，不会包含订阅地址、节点凭据或密文。
认证失败固定返回 `unauthorized`（401）或 `auth_not_configured`（503）；
加密不可用（缺少密钥 / 密钥不匹配 / 密文损坏）返回 `credential_cipher_unavailable`（503）。

订阅 `last_refresh_status` 取值：`never` / `success` / `partial` / `empty` / `failed`。
`empty` 表示「订阅有效但暂无节点」（与 `failed` 明确区分），前端会单独提示并保留原有节点。

`GET /api/health` 状态语义（真实检测结果）：

- `ok`：数据库可连接、迁移版本最新、加密密钥可用 → HTTP 200
- `degraded`：数据库可连接，但迁移未执行到最新版本（`database.detail` 说明原因）、
  加密密钥不可用（`encryption.configured=false`）、或调度器已启用却没有运行 → HTTP 200
- `error`：数据库不可连接 → HTTP **503**

`encryption` 只报告 `configured` 与不可用原因，不返回密钥、密钥摘要或任何密文。
健康检查的失败详情同样经过脱敏，不会回显数据库地址中的敏感部分。

`scheduler` 报告 `enabled` / `running` / `mode`（固定 `single-process`）/ 轮询间隔 /
最近一次轮询时间，并附带单进程部署限制说明；设置 `PROXYHUB_SCHEDULER_ENABLED=false` 时
调度器不会启动，该字段会如实标记（不返回密钥、订阅地址或任何任务内容）。

---

## 5. 订阅刷新的失败保护

刷新严格按以下顺序执行：

1. 完整获取响应（网络阶段不写数据库），超时、HTTP 错误、响应超限、目标非法都会立即失败。
2. 在内存中完成解码、解析、校验与去重。
3. 只有确认存在可用节点时，才在**单个事务**中更新节点与订阅状态；异常直接回滚。
4. 获取失败、解码失败、内容为空或整体无法解析时，**保留原有节点**，只记录失败状态。
5. 部分解析成功时状态为 `partial`，同时记录失败行数与可读摘要。

区分「有效空订阅」与「无效订阅」：按解析器识别出的内容格式判断，而不是简单看节点数是否为 0。

- 内容为空、或可识别格式（`plain` / `base64`）解码后没有节点：状态记 `empty`，统计归零、
  **保留原有节点**、清空 `last_error`；前端提示「订阅有效但暂无节点」。
- 无法识别的内容、非法 Base64、或全部行都无法解析：状态记 `failed`，同样保留原有节点，
  并记录脱敏后的错误摘要。
- 部分行解析成功：状态记 `partial`，保留成功部分并统计失败行数。

无论 `empty` 还是 `failed`，都不会因为空结果删除旧节点或来源关系。

---

## 6. 并发控制与批量查询

### 6.1 同一订阅的并发刷新

- 刷新入口按订阅 id 加**进程内互斥锁**：重复触发时立即返回 409，而不是排队等待
  （刷新包含网络请求，排队会长时间占用请求线程，也会让"刷新中"的语义变得含糊）。
- 未拿到锁的请求不会读写任何数据，因此不会出现"两份快照互相覆盖统计"或重复写入。
- 刷新成功、失败或抛异常都会在 `finally` 中释放锁，不会把订阅永久锁死。
- **限制：该锁只覆盖单进程。** 使用 `uvicorn --workers > 1` 或多个后端副本时进程之间不共享锁；
  本阶段不引入未经充分验证的分布式锁。如果确实需要多进程部署，
  请在数据库层面补充互斥（例如唯一约束 + 乐观更新），并按第 12 节的说明评估。

### 6.2 SQLite 批量查询分片

- SQLite 对单条语句绑定的参数个数有上限（现代构建 32766，较老的 999）；
  `WHERE col IN (?, ?, ...)` 会把列表中的每个值展开成一个参数，大批量导入或刷新会触碰该上限。
- 所有"把列表绑定进 `IN`"的位置统一经 `app/db/chunking.py` 的 `iter_chunks` 分片，
  `DEFAULT_CHUNK_SIZE = 500`，远低于任何已知上限。
- 已覆盖：批量导入的指纹查询、节点来源查询、刷新时的已有节点查询、过期节点的其他来源统计、
  删除订阅时的节点查询。
- 分片前后结果一致：节点来源列表统一按名称排序，不会产生重复节点或误删；
  测试用较小的分片大小专门覆盖跨分片边界与超出默认分片的大批量场景。

### 6.3 定时任务的防重复执行

- **认领机制**：调度器先查出到期任务（订阅刷新与 DDNS 同步），再分别执行条件更新
  （`WHERE id = ? AND next_refresh_at / next_sync_at = 观察值`）。只有 `rowcount == 1` 的更新
  才算认领成功，因此即使轮询被重复触发，或两个进程看到同一批到期任务，
  也只会有一方推进计划时间。
- **执行互斥**：真正执行时复用按资源 id 的进程内锁（订阅刷新锁 / DDNS 同步锁），
  同类定时与手动操作不会同时进行；定时任务拿不到锁时记为 `skipped`，等待下一个周期。
- **串行执行**：一次轮询认领到的任务在调度线程内依次执行，多个任务同时到期也不会互相干扰。
- **重启恢复**：`next_refresh_at` / `next_sync_at` 落库，重启后按「上次成功时间 + 周期」对齐；
  已启用但没有计划时间的订阅或 DDNS 记录会被补充计划，已停用的会被清空计划，不产生无意义的任务。
  超过 `PROXYHUB_SCHEDULER_TICK_TIMEOUT_SECONDS` 仍未结束的 `running` 记录会被标记为失败。

---

## 7. 安全说明

### 7.1 抓取目标校验（SSRF 防护）

- 仅允许 `http` / `https`，地址中不得包含用户名密码。
- 先做 DNS 解析，再对**解析出的每个 IP** 判断是否为公网地址（只校验 URL 字符串是不够的）。
- 拒绝：环回、私有网段、链路本地、CGNAT/云元数据（含 `169.254.169.254`、`100.100.100.200`）、
  组播、保留地址、IPv6 唯一本地/链路本地，以及 IPv4 映射地址。
- 连接时使用校验通过的 IP，不在连接阶段重新解析，避免 DNS rebinding。
- 重定向手动处理（默认最多 3 跳），**每一跳都重新做完整校验**。
- 连接超时 10 秒、读取超时 15 秒、单次抓取总时长上限 30 秒、响应上限 5 MiB，均可通过环境变量调整。
- 无法判断目标是否安全时一律拒绝，而不是放行。
- NAS 上如果运行了 Clash / Mihomo 的 fake-IP、AdGuard Home 自定义 DNS 或路由器透明 DNS，
  容器可能把公网订阅域名解析成 `198.18.x.x`、`10.x` 等非公网地址，从而被 SSRF 防护拒绝。
  `compose.yaml` 默认给后端容器配置公共 DNS（`PROXYHUB_DNS_PRIMARY` / `PROXYHUB_DNS_SECONDARY`，
  默认 `223.5.5.5`、`119.29.29.29`），
  但如果 DNS 请求本身被 TUN / 透明代理劫持，固定上游也没有用；此时改用下面的 DoH 解析。
  不要为了绕过该错误而关闭 SSRF 校验。

### 7.1.1 订阅域名解析（可选 DoH）

当系统 DNS 被 fake-IP 污染时，可以把订阅抓取的域名解析切换到 DoH（RFC 8484）：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PROXYHUB_DOH_ENABLED` | `false` | 是否启用 DoH 解析 |
| `PROXYHUB_DOH_URL` | `https://223.5.5.5/dns-query` | DoH 服务地址；只允许 https（回环地址可用 http，供本地测试） |
| `PROXYHUB_DOH_TIMEOUT` | `5.0` | 单次 DoH 请求超时（秒） |
| `PROXYHUB_DOH_MAX_BYTES` | `65536` | DoH 响应大小上限（字节） |
| `PROXYHUB_DOH_FALLBACK_SYSTEM_DNS` | `true` | DoH 失败时是否回退到系统 DNS |

- 每次解析查询 `A` 与 `AAAA` 两条记录，任一成功即可；NXDOMAIN 视为「该类型没有记录」。
- **推荐使用 IP 形式的 DoH 地址**（如 `https://223.5.5.5/dns-query`）：这样连「解析 DoH 服务器自己」
  都不依赖可能被劫持的系统 DNS。`https://1.1.1.1/dns-query`、`https://dns.google/dns-query` 同理。
- 不使用 `urllib`，因此不会读取 `HTTP(S)_PROXY` 等环境变量，也不会自动跟随重定向。
- **DoH 不放宽 SSRF**：解析结果仍然逐个判断公网地址，`198.18.0.0/15`、私有网段、环回与
  云元数据地址一样会被拒绝。DoH 只解决「解析被污染」，不解决「目标不安全」。
- 回退到系统 DNS 的结果同样要过上述校验；回退只影响可用性，不影响安全性。
- 页面位置：系统设置 →「订阅域名解析（DoH）」，可查看当前模式，并用「解析自检」
  输入订阅域名确认返回的是公网 IP 还是 fake-IP。
- 配置方式：登录后在「系统设置 → 订阅域名解析（DoH）」直接修改地址、开关与失败回退策略，
  保存后写入 `system_settings` 表并立即生效，无需重启或重建容器。
- 环境变量仍作为初始默认值：数据库没有运行期设置时使用 `PROXYHUB_DOH_*`；保存过页面设置后，
  数据库值优先于环境变量。

### 7.1.2 DeepSeek API 配置

一键生成节点的 AI 规划统一使用 `backend/app/services/deepseek_service.py` 发出的请求。
页面入口：**系统设置 → DeepSeek API**。

- **API Key 加密保存**：Key 使用项目 Fernet 加密密钥写入 `deepseek_settings.api_key`，
  读取接口只返回 `api_key_configured` 与密钥来源，永远不会回显明文或密文。
- **数据库优先于环境变量**：保存页面配置后立即生效；删除数据库配置会回退到
  `PROXYHUB_DEEPSEEK_API_KEY` / `PROXYHUB_DEEPSEEK_BASE_URL` / `PROXYHUB_DEEPSEEK_MODEL` /
  `PROXYHUB_DEEPSEEK_TIMEOUT`。
- **Base URL 限制**：只接受 `https://`，不能包含账号、查询参数或 fragment；默认
  `https://api.deepseek.com`。模型名与 1–120 秒超时会在后端校验。
- **连接测试**：先保存当前表单，再调用 DeepSeek `/models`；成功记录 `verified_at`，
  失败记录脱敏后的 `last_error`，不会写入 API Key。
- **统一出口**：节点生成器只消费统一服务返回的结构化规划结果，不直接发起 DeepSeek 请求；
  AI 仍只能选择白名单模板与受控参数，不能执行命令或接触 SSH / 面板凭据。
- **留空语义**：API Key 输入框留空表示保留现有 Key；勾选“清除数据库中的 API Key”可单独清除，
  但不能与填写新 Key 同时提交。

### 7.2 敏感信息处理

- 订阅地址可能含令牌：接口默认脱敏。保留 scheme、主机、端口与查询参数名，
  **所有路径段一律替换为 `***`**（令牌可能直接出现在路径里，不能因为只有一段路径就原样保留）；
  查询参数值替换为 `***`；用户名 / 密码与 fragment 直接丢弃。
- 主机名中疑似令牌的子域标签（较长、含数字或大小写混排）替换为 `***`，
  例如 `https://<token>.sub.example.com/x` → `https://***.sub.example.com/***`；
  IP 字面量与普通子域（`sub`、`api`）保持可读，便于识别目标主机。
- 以上规则由 `redact_text` 统一复用：日志、错误摘要、订阅列表 / 详情、刷新失败摘要、
  配置生成警告与健康检查详情使用同一套脱敏逻辑。
- 节点凭据（UUID、密码等）不会写入日志；错误摘要只包含行号与原因，不回显原始链接。
- DDNS 探测地址同样按 URL 脱敏；provider 配置只返回键名，不返回值。
  调度器记录异常时只写异常类型与脱敏摘要，不打印原始异常文本。
- 生成配置的日志只记录节点数量、文件大小与校验和，不记录节点内容或订阅令牌。
- 写入数据库的刷新错误摘要会统一做一次脱敏处理。
- 前端列表中节点凭据只显示掩码，仅在选择「编辑」时才在受控表单中出现。
- `.env`、数据库、日志、备份与生成的配置都不会进入 Git。

### 7.3 敏感数据静态加密（凭据加密存储）

7.1 与 7.2 解决的是"抓取安全"与"展示 / 日志不泄露"，但都保护不了"磁盘上的数据"：
只要有人拿到 `data/proxyhub.db`，就能直接读出机场订阅令牌与节点密码。
因此第四阶段对**需要长期保存的凭据**做静态加密。

| 数据 | 处理方式 |
| --- | --- |
| `subscriptions.url`（含机场访问令牌） | **加密存储** |
| `nodes.params`（UUID、密码、插件参数、Reality 公钥等） | **加密存储** |
| `ddns_records.probe_url`（可能含探测服务令牌） | **加密存储** |
| `ddns_records.provider_config`（未来真实 DNS 适配器的 API 凭据） | **加密存储** |
| `nodes.server` / `port` / `name` / `fingerprint` | 明文（路由、索引与去重信息，不是凭据） |
| 生成的 Mihomo 配置 `data/config/mihomo.yaml` | 明文（Mihomo 需直接读取，属于本机运行数据） |
| 日志、备份、错误响应 | 不含凭据（沿用 7.2 的脱敏规则） |

- **算法与实现**：使用 `cryptography` 的 **Fernet**（AES-128-CBC + HMAC-SHA256，密文自带版本号），
  不自行设计加密结构。加解密集中在 `app/core/crypto.py`；ORM 层由 `app/db/types.py` 的
  `EncryptedText` / `EncryptedJSON` 透明完成，业务代码仍然读写普通值。
- **密文格式**：`enc:v1:<fernet token>`。带前缀但解不开的值一律抛错（安全失败），
  **不会**被当成明文继续使用；没有前缀的历史明文行在迁移前仍可正常读取。
- **密钥管理**
  - 密钥来自 `PROXYHUB_ENCRYPTION_KEY`（Fernet 密钥）或 `PROXYHUB_ENCRYPTION_KEY_FILE`（部署密钥文件）。
  - 它与登录令牌签名密钥（`PROXYHUB_SECRET_KEY` / `PROXYHUB_ADMIN_PASSWORD`）**完全独立**：
    签名密钥可以随时轮换，加密密钥一旦丢失数据将无法恢复。
  - 密钥不写入数据库、日志、备份与错误响应；启动日志只记录密钥的 12 位不可逆摘要；
    公开的 `/api/health` 只报告"是否已配置"，不返回密钥或摘要。
  - 生成方式：`python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`。
- **fail closed**：缺少密钥、密钥不匹配或密文损坏时，相关接口返回 **503**
  （`code=credential_cipher_unavailable`），既不写入明文，也不返回密文；
  `/api/health` 的 `encryption.configured` 变为 `false`，整体状态降级为 `degraded`。
- **绑定参数不外泄**：数据库连接层开启了 `hide_parameters`，
  SQLAlchemy 的异常信息与日志不会打印绑定参数值（订阅地址与节点凭据正是通过绑定参数写入的）。

### 7.4 网络暴露与访问控制

- 前端容器端口默认绑定 `127.0.0.1`；后端容器不发布端口，仅在 compose 内部网络通过服务名访问；
  SQLite 不存在对外暴露的数据库端口。
- 后端默认监听 `127.0.0.1`。
- 管理接口现在需要登录（见 3.1）。但**端口绑定、回环地址与容器内网只是纵深防御，不能替代认证**，
  也不要把"只监听本机"当作未来部署时的认证方案。
- ⚠️ 界面本身是明文 HTTP：登录令牌会以明文在网络中传输。在把端口改成 `0.0.0.0`
  或反代到局域网 / 公网之前，请先自行加上 HTTPS。
- ⚠️ 本阶段认证是**单用户、无角色、无会话吊销列表**的最小方案，适合单机自托管；
  多人共用或多用户场景需要另行设计。
- CORS 白名单默认只允许本地开发地址（`http://127.0.0.1:5173`、`http://localhost:5173`）。
- 本阶段不访问或修改任何 NAS、VPS、ZeroTier、Nginx、防火墙、公网端口或生产域名配置；
  也不部署 Mihomo 内核、不接管系统代理 / 防火墙 / 路由。

---

## 8. 快速开始

### 8.1 Docker Compose（推荐）

```bash
cp .env.example .env
# 编辑 .env：必须替换 PROXYHUB_ENCRYPTION_KEY；需要防公网抢注时再设置 PROXYHUB_ADMIN_PASSWORD
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
docker compose config                       # 校验配置；出现 version 字段过时警告可忽略
docker compose up -d --build
docker compose ps
```

- 界面：`http://127.0.0.1:8080`（未登录会跳转到登录页）
- 接口文档：`http://127.0.0.1:8080/docs`
- 健康检查：`http://127.0.0.1:8080/api/health`
- 首次打开登录页会显示「首次初始化管理员」；注册成功后该入口永久关闭，用户名和密码保存在数据库，
  之后可在「系统设置 → 管理员账户」修改。
- `PROXYHUB_ADMIN_PASSWORD` 是**可选的首次注册防抢注口令**，不是日常登录密码，也不影响已注册账户登录。
- 未设置 `PROXYHUB_ENCRYPTION_KEY` 时，界面与健康检查仍可访问，但读写订阅 / 节点的接口返回 503。
- 目录名包含中文/空格时，`.env.example` 中的 `COMPOSE_PROJECT_NAME=proxyhub` 可确保 Compose 正常生成项目名。

### 8.2 本地开发

后端：

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt
# 可选：set PROXYHUB_ADMIN_PASSWORD=dev-only-password
alembic upgrade head
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

前端：

```bash
cd frontend
pnpm install
pnpm dev                          # http://127.0.0.1:5173，/api 代理到 127.0.0.1:8000
pnpm build                        # 类型检查 + 生产构建
```

### 8.3 NAS / 低内存设备部署

`compose.yaml` 不使用 `container_name`、`depends_on.condition` 等容易与旧版 Compose 冲突的写法，
并保留了 Compose 2.4 可识别的 `version` 字段；现代 Docker Compose 只会提示该字段已过时，不影响启动。

- **最低资源**：建议至少 512 MB 可用内存；默认限制为后端 256 MB、前端 64 MB，可通过
  `PROXYHUB_BACKEND_MEM_LIMIT` / `PROXYHUB_FRONTEND_MEM_LIMIT` 调整。
- **磁盘**：两个镜像合计约 400 MB；数据库、配置和备份另计，建议预留 1 GB 以上。日志默认按
  10 MB × 3 个文件轮转。
- **UID/GID**：在群晖 SSH 中执行 `id 用户名` 查询宿主机 UID/GID，把 `PUID` / `PGID` 填入 `.env`。
  容器入口会以 root 修正挂载目录属主，然后立即降权运行迁移和 API，不需要 `chmod 777`。
- **目录**：`PROXYHUB_HOST_DATA_DIR`、`PROXYHUB_HOST_LOG_DIR`、`PROXYHUB_HOST_BACKUP_DIR`
  可填 NAS 绝对路径，例如 `/volume1/docker/proxyhub/data`。
- **SQLite 限制**：`data/` 必须是本地文件系统。不要把数据库放到 NFS/SMB 网络共享；WAL 模式与文件锁
  在网络文件系统上不可靠，可能损坏数据库。
- **局域网访问**：默认只绑定 `127.0.0.1`。需要通过 NAS IP 直接访问时设置
  `PROXYHUB_FRONTEND_BIND=0.0.0.0`，并确保端口只开放在可信局域网；公网访问仍应走 HTTPS 反向代理。
- **预构建镜像**：GitHub Actions 会为每次推送构建 `linux/amd64` 与 `linux/arm64` 镜像到 GHCR。
  NAS 内存不足以构建 Node 前端时，在 `.env` 填入镜像地址后使用：

```bash
docker compose -f compose.prebuilt.yaml pull
docker compose -f compose.prebuilt.yaml up -d
```

  首次发布后，在 GitHub 仓库的 Packages 页面把两个镜像可见性设为 public，或先执行
  `docker login ghcr.io`。公开构建镜像名示例：
  `ghcr.io/<github-owner>/proxyhub-public-backend:latest`。

### 8.4 VPS / 反向代理部署

- 建议保持 `PROXYHUB_FRONTEND_BIND=127.0.0.1`，由 1Panel、Nginx、Caddy 或 Traefik 反向代理到
  `http://127.0.0.1:8080`，不要让 8080 直接暴露公网。
- 反向代理到前端的 `/` 即可；`/api`、`/docs` 已由前端容器内部转发给后端。无需单独发布后端 8000 端口。
- 为域名启用 HTTPS；管理令牌在明文 HTTP 下会暴露在传输链路中。
- 防火墙只需开放 80/443（以及 SSH 管理端口）；不要开放 8000，也不要开放 SQLite 文件所在目录的共享服务。
- Nginx 反代示例：`proxy_pass http://127.0.0.1:8080;`，保留 `Host`、`X-Real-IP`、
  `X-Forwarded-For`、`X-Forwarded-Proto` 请求头即可。

### 8.5 推荐：一行命令安装 + 七步 Web 引导

全新 Debian 12/13 VPS 只需执行：

```bash
curl -fsSL https://raw.githubusercontent.com/jiangnan0504/proxyhub/main/deploy/install.sh | sudo bash
```

脚本不需要参数。它会：

1. 安装 Docker、Compose、Git 和 SSH；
2. 拉取 ProxyHub 镜像，失败时从当前仓库源码构建；
3. 生成数据库加密密钥、会话密钥和本机管理 SSH 密钥；
4. 启动前后端与 Caddy 网关；
5. 输出 `http://服务器IP:8080`。

打开地址后会进入七步新手引导：

1. 创建管理员并自动登录；
2. 填写 Cloudflare 主域名，自动生成管理子域名；
3. 粘贴 Cloudflare API Token，自动验证并创建 DNS-only A 记录；
4. 填写当前服务器的 SSH 用户名、端口和密码，自动测试连接；
5. 自动安装 3x-ui；
6. 自动签发管理域名证书并生成 VLESS Reality 节点；
7. 自动切换 HTTPS、生成 Mihomo 订阅并显示 Clash Verge 导入按钮。

首次访问使用 `http://IP:8080`。证书签发并验证通过后，网关会自动使用
`/etc/proxyhub/certs/<域名>/fullchain.pem` 和 `privkey.pem` 切换为
`https://hub.example.com`；之后访问 `http://IP:8080` 会跳转到 HTTPS。
证书续期后 Caddy 网关会自动重载，不需要重新执行安装脚本。

云服务商安全组需要先放行 TCP `80`、`443`、`8080` 和 SSH 端口。第六步生成的节点端口
会由脚本尝试写入 UFW/firewalld；云厂商安全组仍需按页面提示放行。

要求：Debian/Ubuntu、root 权限、公网 IPv4。使用预构建镜像建议至少 1 GB 内存；
如果 GHCR 镜像不可用而回退到源码构建，建议至少 2 GB 内存。GitHub 仓库或
GHCR 镜像不可匿名访问时，需要在 VPS 上具备对应访问凭据，或先使用下面的离线安装方式。

### 8.6 高级：离线包与传统参数化安装

正确顺序不是“先有域名和证书”，而是：

```text
Debian 13 → 安装脚本 → Docker/Compose → ProxyHub → 浏览器登录
→ 项目内配置 DDNS/Cloudflare → VPS 管理安装 3x-ui → 生成节点
→ 节点管理 → 配置生成 → Clash Verge
```

#### 为什么传统安装需要启动介质

全新 VPS 上只有 Debian：没有源码、没有 Docker、没有镜像。当前 GitHub 仓库和 GHCR 又都是私有的，不能匿名 `git clone` / `docker pull`。所以脚本必须先拿到“启动介质”，三选一：

1. 离线镜像包（推荐，私库可用）；
2. 公共/私有镜像仓库；
3. 源码构建（不推荐低于 1.5 GB 内存的机器）。

#### 方式 A：离线镜像包（推荐）

本地构建：

```powershell
powershell -ExecutionPolicy Bypass -File deploy/build-bundle.ps1 -Tag 0.2.0
```

产物为 `dist/proxyhub-bundle-amd64-0.2.0.tar.gz`（约 90–150 MB）。上传：

```bash
scp dist/proxyhub-bundle-amd64-0.2.0.tar.gz deploy/install-debian13.sh root@VPS:/root/
```

VPS 执行（脚本会先要求输入/确认公网 IP）：

```bash
ssh root@VPS
bash /root/install-debian13.sh --bundle /root/proxyhub-bundle-amd64-0.2.0.tar.gz
```

非交互写法：

```bash
bash /root/install-debian13.sh --ip 203.0.113.10 \
  --bundle /root/proxyhub-bundle-amd64-0.2.0.tar.gz
```

如果 ProxyHub 已经为该服务器签发了证书，可再次运行安装脚本启用 HTTPS：

```bash
bash /root/install-debian13.sh --ip 203.0.113.10 \
  --bundle /root/proxyhub-bundle-amd64-0.2.0.tar.gz \
  --web-domain spk.example.com
```

默认读取 `/etc/proxyhub/certs/spk.example.com/fullchain.pem` 和 `privkey.pem`；自定义路径可用
`--web-cert`、`--web-key`。启用后 Nginx 监听 443，80 自动跳转 HTTPS，证书续期钩子会同时重载
Nginx 与 3x-ui。未传入 `--web-domain` 时仍保持 HTTP-only 的默认行为。

#### 方式 B：镜像仓库

```bash
bash /root/install-debian13.sh --ip 203.0.113.10 \
  --image-prefix ghcr.io/jiangnan0504 --image-tag latest \
  --registry-user jiangnan0504 --registry-token "$GHCR_TOKEN"
```

GHCR 包必须对该 Token 可读；匿名一键安装需要把 Package 设为 public。

#### 方式 C：源码构建（仅大内存）

```bash
bash /root/install-debian13.sh --ip 203.0.113.10 \
  --archive /root/proxyhub-src.tar.gz --allow-build
```

#### 脚本实际做什么

1. 询问/确认公网 IPv4（节点地址、CORS、访问 URL 都用它）。
2. 安装 Docker CE、Compose、Nginx、curl/jq/openssl 等。
3. 加载离线镜像或拉取预构建镜像；低于 1.5 GB 内存时拒绝源码构建。
4. 写入 `/opt/proxyhub/.env`（签名密钥、Fernet 密钥、首次注册口令），启动容器。
5. 配置宿主 Nginx 80 → `127.0.0.1:8080`；传入 `--web-domain` 时额外配置 443 SSL 与 80 → HTTPS 跳转。
6. 创建管理员；生成 SSH 密钥并登记本机为 VPS（供后续管面板/节点）。
7. 输出 HTTP/HTTPS 访问地址、管理员凭据和下一步。

脚本不会自动申请证书，也不会自动安装 3x-ui 或生成节点。这些都在登录后由项目完成：

- 域名：`DDNS` 或 `Cloudflare DNS` 新建 A 记录；
- 节点：`VPS 管理` 安装 3x-ui 或 S-UI → 面板详情 → 一键生成节点；
- 证书：面板详情 → 证书页扫描/续期 3x-ui 面板证书。

证书签发完成后，用 `--web-domain` 重跑安装脚本即可绑定到 ProxyHub 前端；后续证书续期会自动重载 Nginx。

#### 登录后的最短路径

1. 打开安装脚本输出的 URL（`http://IP/` 或 `https://域名/`），用 `/root/proxyhub-credentials.txt` 的账号登录。
2. 可选：在 `DDNS` 或 `Cloudflare DNS` 新建一条 A 记录指向该 IP。
3. `VPS 管理` → `local-vps` → 安装 3x-ui 或 S-UI（tunnel 模式）。
4. 面板详情 → 一键生成节点（3x-ui 推荐 VLESS Reality；S-UI 可选 AnyTLS / Hysteria2 / TUIC 等）→ 导入节点管理。
5. `配置生成` → 创建 Mihomo 订阅 → 复制订阅 URL 或 `clash://` 深链到 Clash Verge。
6. 云防火墙放行节点 TCP 端口；面板端口保持 tunnel-only，不要暴露。

#### 公网一键安装的前提

如果希望真正 `curl | bash`，必须先把安装器和镜像放到公开可访问的位置：

- 公开 `install-debian13.sh`（公开仓库、对象存储或 Gist）；
- 将 GHCR 包设为 public，或提供可读 Token；
- 然后执行：

```bash
curl -fsSL https://example.com/install-debian13.sh | sudo bash -s -- \
  --ip 203.0.113.10 --image-prefix ghcr.io/jiangnan0504 --image-tag latest
```

私库且不公开时，离线包是唯一不泄露仓库的裸机方案。

---

## 9. 配置项

环境变量前缀 `PROXYHUB_`：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PROXYHUB_ENVIRONMENT` | `development` | `development` / `production` / `test` |
| `PROXYHUB_API_PREFIX` | `/api` | 接口前缀 |
| `PROXYHUB_ADMIN_PASSWORD` | 空 | 可选的首次注册防抢注口令；不是日常登录密码 |
| `PROXYHUB_SECRET_KEY` | 空 | 令牌签名密钥；留空则由管理员口令派生 |
| `PROXYHUB_AUTH_TOKEN_TTL` | `43200` | 登录令牌有效期（秒） |
| `PROXYHUB_ENCRYPTION_KEY` | 空 | **数据加密密钥（Fernet）；未设置时读写订阅 / 节点的接口返回 503** |
| `PROXYHUB_ENCRYPTION_KEY_FILE` | 空 | 从部署密钥文件读取加密密钥（第一行非空、非注释内容） |
| `PROXYHUB_DATA_DIR` / `PROXYHUB_LOG_DIR` / `PROXYHUB_BACKUP_DIR` | `backend/data` 等 | 数据、日志、备份目录 |
| `PROXYHUB_CONFIG_DIR` | 空 | 生成配置目录；留空用 `<data_dir>/config` |
| `PROXYHUB_DATABASE_URL` | 空 | 留空使用 SQLite `<data_dir>/proxyhub.db` |
| `PROXYHUB_HOST` / `PROXYHUB_PORT` | `127.0.0.1` / `8000` | 监听地址 |
| `PROXYHUB_LOG_LEVEL` | `INFO` | 日志级别 |
| `PROXYHUB_SUBSCRIPTION_CONNECT_TIMEOUT` | `10.0` | 订阅连接超时（秒） |
| `PROXYHUB_SUBSCRIPTION_READ_TIMEOUT` | `15.0` | 订阅读取超时（秒） |
| `PROXYHUB_SUBSCRIPTION_TOTAL_TIMEOUT` | `30.0` | 单次订阅抓取的**总时长上限**（秒，含 DNS / 连接 / 响应头 / 响应体，跨重定向共享） |
| `PROXYHUB_SUBSCRIPTION_MAX_BYTES` | `5242880` | 订阅响应大小上限（字节） |
| `PROXYHUB_SUBSCRIPTION_MAX_REDIRECTS` | `3` | 最大重定向次数 |
| `PROXYHUB_SUBSCRIPTION_USER_AGENT` | `v2rayN/6.0` | 抓取使用的 User-Agent；默认请求 Base64 分享链接，部分机场会按此值决定返回格式 |
| `PROXYHUB_DOH_ENABLED` | `false` | 订阅抓取是否改用 DoH 解析域名（见 7.1.1） |
| `PROXYHUB_DOH_URL` | `https://223.5.5.5/dns-query` | DoH 服务地址（只允许 https） |
| `PROXYHUB_DOH_TIMEOUT` | `5.0` | 单次 DoH 请求超时（秒） |
| `PROXYHUB_DOH_MAX_BYTES` | `65536` | DoH 响应大小上限（字节） |
| `PROXYHUB_DOH_FALLBACK_SYSTEM_DNS` | `true` | DoH 失败时回退系统 DNS |
| `PROXYHUB_DEEPSEEK_API_KEY` | 空 | DeepSeek API Key 回退值；推荐在系统设置页加密保存 |
| `PROXYHUB_DEEPSEEK_BASE_URL` | `https://api.deepseek.com` | DeepSeek API 地址回退值 |
| `PROXYHUB_DEEPSEEK_MODEL` | `deepseek-chat` | 节点生成器使用的模型回退值 |
| `PROXYHUB_DEEPSEEK_TIMEOUT` | `30.0` | DeepSeek 请求超时回退值（秒） |
| `PROXYHUB_SCHEDULER_ENABLED` | `true` | 是否启用进程内自动刷新调度器（单进程） |
| `PROXYHUB_SCHEDULER_POLL_SECONDS` | `15` | 调度轮询间隔（秒） |
| `PROXYHUB_SCHEDULER_TICK_TIMEOUT_SECONDS` | `300` | 单任务视为「卡死」的阈值（秒），用于重启时恢复记录 |
| `PROXYHUB_SCHEDULER_BATCH_SIZE` | `20` | 一次轮询最多认领多少个到期任务（订阅刷新或 DDNS 同步） |
| `PROXYHUB_MIN_AUTO_REFRESH_INTERVAL_MINUTES` / `PROXYHUB_MAX_AUTO_REFRESH_INTERVAL_MINUTES` | `1` / `10080` | 自动刷新周期允许范围（分钟） |
| `PROXYHUB_TASK_LOG_RETENTION_DAYS` | `30` | 任务日志保留天数 |
| `PROXYHUB_TASK_LOG_MAX_ROWS` | `5000` | 任务日志最大保留条数 |
| `PROXYHUB_DDNS_MIN_SYNC_INTERVAL_MINUTES` / `PROXYHUB_DDNS_MAX_SYNC_INTERVAL_MINUTES` | `5` / `10080` | DDNS 自动同步周期允许范围（分钟） |
| `PROXYHUB_DDNS_PROBE_TIMEOUT` | `10.0` | 公网 IPv4 探测的连接 / 读取 / 总时长上限（秒） |
| `PROXYHUB_DDNS_PROBE_MAX_BYTES` | `65536` | 公网 IPv4 探测响应体大小上限（字节） |
| `PROXYHUB_CLOUDFLARE_ZONE_NAME` | 空 | 未保存连接配置时的可选初始 Zone；通常直接在页面填写 |
| `PROXYHUB_CLOUDFLARE_API_BASE` | `https://api.cloudflare.com/client/v4` | Cloudflare API 地址（测试可注入） |
| `PROXYHUB_CLOUDFLARE_API_TIMEOUT` | `20.0` | Cloudflare API 单次请求超时（秒） |
| `PROXYHUB_BACKUP_RETENTION_COUNT` | `7` | 备份归档（含同名清单）保留份数 |
| `PROXYHUB_BACKUP_INCLUDE_CONFIG` | `true` | 备份是否包含生成的配置目录（含明文节点凭据） |
| `PROXYHUB_BACKUP_PRE_RESTORE_BACKUP` | `true` | 恢复前是否自动创建「还原前备份」 |
| `PROXYHUB_BACKUP_MAX_ARCHIVE_ENTRIES` | `2048` | 归档允许的最大成员数量（防磁盘耗尽） |
| `PROXYHUB_BACKUP_MAX_ARCHIVE_FILE_BYTES` | `536870912` | 单个归档成员解压后的大小上限（字节） |
| `PROXYHUB_BACKUP_MAX_ARCHIVE_TOTAL_BYTES` | `1073741824` | 归档解压后的总大小上限（字节） |
| `PROXYHUB_BACKUP_MAINTENANCE_LOCK_STALE_SECONDS` | `3600` | 维护锁被视为「残留」并可被接管的秒数 |
| `PROXYHUB_CORS_ORIGINS` | 本地开发地址 | 允许跨域的前端来源，逗号分隔 |
| `PROXYHUB_DEFAULT_PAGE_SIZE` / `PROXYHUB_MAX_PAGE_SIZE` | `20` / `100` | 列表分页 |
| `PROXYHUB_CONNECTIVITY_TEST_TIMEOUT` | `3.0` | 单个节点的端口探测超时（秒） |
| `PROXYHUB_CONNECTIVITY_TEST_CONCURRENCY` | `16` | 批量节点探测并发数（1–64） |
| `PROXYHUB_CLASH_REPORT_TOKEN` | 空 | 国内 Clash 实测上报的独立共享令牌；未设置时上报接口返回 503 |
| `PROXYHUB_EXTERNAL_PROBE_TTL_SECONDS` | `900` | 国内实测结果有效期（秒），过期后回退端口探测 |

### 9.1 Compose 专用变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `COMPOSE_PROJECT_NAME` | `proxyhub` | Compose 项目名；目录名含中文/空格时必须显式设置 |
| `PUID` / `PGID` | `1001` / `1001` | 容器内应用进程最终使用的 UID/GID（群晖等 NAS 常用） |
| `PROXYHUB_HOST_DATA_DIR` / `PROXYHUB_HOST_LOG_DIR` / `PROXYHUB_HOST_BACKUP_DIR` | `./data` 等 | 宿主机持久化路径，可填绝对路径 |
| `PROXYHUB_BACKEND_IMAGE` / `PROXYHUB_FRONTEND_IMAGE` | 本地 tag | 源码构建 tag 或 GHCR 预构建镜像地址 |
| `PROXYHUB_BACKEND_MEM_LIMIT` / `PROXYHUB_FRONTEND_MEM_LIMIT` | `256m` / `64m` | 容器内存上限 |
| `PROXYHUB_FRONTEND_BIND` / `PROXYHUB_FRONTEND_PORT` | `127.0.0.1` / `8080` | 前端发布地址与端口 |
| `PROXYHUB_DNS_PRIMARY` / `PROXYHUB_DNS_SECONDARY` | `223.5.5.5` / `119.29.29.29` | 后端容器上游 DNS |
| `PROXYHUB_LOG_MAX_SIZE` / `PROXYHUB_LOG_MAX_FILE` | `10m` / `3` | Docker json-file 日志轮转 |

---

## 10. 数据持久化

| 用途 | 宿主机目录 | 容器内路径 |
| --- | --- | --- |
| SQLite 数据库 | `${PROXYHUB_HOST_DATA_DIR:-./data}` | `/app/data` |
| 生成的 Mihomo 配置 | `${PROXYHUB_HOST_DATA_DIR:-./data}/config` | `/app/data/config` |
| 日志 | `${PROXYHUB_HOST_LOG_DIR:-./logs}` | `/app/logs` |
| 备份 | `${PROXYHUB_HOST_BACKUP_DIR:-./backups}` | `/app/backups` |

- 容器启动时由 `backend/docker-entrypoint.sh` 自动执行 `alembic upgrade head`。
- 入口先按 `PUID` / `PGID`（默认 `1001:1001`）修正上述目录属主，再降权执行迁移和 API；
  宿主机目录由 root 新建也不会导致容器无写权限。
- SQLite 只能放在本地文件系统；NFS/SMB/CIFS 等网络共享不支持作为数据库目录。
- `PROXYHUB_HOST_DATA_DIR` 等变量属于 Compose 宿主机路径，不要把它们改成容器内 `/app/...` 路径。

### 10.1 从第三阶段升级到第四阶段（凭据加密迁移）

第三阶段及以前的 `data/proxyhub.db` 里存的是明文订阅地址与节点参数。
升级到第四阶段时，由 Alembic 版本 `0003_encrypt_credentials` 把它们就地加密：

1. **先备份**：停掉容器，把整个 `data/` 目录（含 `proxyhub.db`、`proxyhub.db-wal`、`proxyhub.db-shm`）
   完整复制一份到别处。
2. **配置密钥**：在 `.env` 里设置新生成的 `PROXYHUB_ENCRYPTION_KEY`，
   并把这把密钥单独妥善保存——**丢失后已存数据无法恢复**。
3. **执行迁移**：启动容器（入口脚本会自动 `alembic upgrade head`），
   或在宿主机上执行 `cd backend && alembic upgrade head`（需能访问同一份数据库与同一个密钥）。
4. **验证**：`alembic_version` 应变为 `0003_encrypt_credentials`；
   打开订阅列表确认脱敏地址正常、「显示完整地址」能返回原文；再执行一次配置生成确认节点可用。
5. **确认无误后再删除备份**。

迁移是**纯数据迁移**（只做 UPDATE、不改表结构），在单个事务内完成，
每个值加密后立即解密回读校验；任何失败都会整体回滚，数据库保持原样，可以直接重跑。
若库中有数据却没有配置密钥，迁移会明确报错并退出（fail closed），
既不会把明文留在库里，也不会把密文当成明文处理。
- 生成的配置默认写在数据目录下（`<data_dir>/config/mihomo.yaml`），因此随数据卷一起持久化；
  也可以通过 `PROXYHUB_CONFIG_DIR` 指定到其他已挂载的目录。
- SQLite 以 WAL 模式运行，目录中可能同时出现 `proxyhub.db`、`-wal`、`-shm` 文件。
- 订阅输出令牌存放在 `app_meta` 表中（因此无需新增迁移），随数据库一起持久化。
- DDNS 记录存放在 `ddns_records` 表中；探测地址与 provider 配置为密文。DDNS 任务日志复用 `task_runs`。
- 备份目录 `backups/` 存放手动 / 维护命令创建的归档与清单，也受保留策略约束（见 10.3）。
- 恢复过程只会替换数据库与生成配置；日志目录（含备份审计日志）与备份目录本身不参与恢复。

### 10.2 从第四阶段 A 升级到第四阶段 B（定时任务）

1. **先备份**：停掉容器，完整复制 `data/` 目录。
2. **执行迁移**：`alembic upgrade head`（容器入口会自动执行），版本变为 `0004_task_scheduler`。
3. **验证**：`task_runs` 表已创建；订阅详情多出 `auto_refresh_enabled` /
   `auto_refresh_interval_minutes` / `next_refresh_at`，既有订阅默认全部是「未启用自动刷新」。

本阶段迁移是**纯加列 + 加表**：不需要数据回填，也不依赖加密密钥，可重复执行；
`downgrade` 只删除本阶段新增的表与列（任务日志属于可丢弃的运维数据），
既有订阅、节点与来源关系不受影响。任务日志随数据库一起持久化，并受保留策略约束。

---

### 10.3 备份与恢复（第四阶段 C）

备份目录（宿主机 `./backups`、容器内 `/app/backups`）中会出现两类文件：

```
proxyhub-20261016T101500Z-9f8e7d6c.tar.gz         归档本体（数据库快照 + 生成配置 + manifest.json）
proxyhub-20261016T101500Z-9f8e7d6c.tar.gz.manifest.json   独立清单（便于不解包就查看元信息）
```

界面操作：侧边栏「备份与恢复」→「立即备份」/「校验」/「下载」/「恢复」/「删除」，
以及「按保留策略清理」。恢复需要勾选确认。

**推荐用维护命令恢复（后端停止时最安全）**：

```bash
docker compose stop backend
docker compose run --rm --entrypoint python backend -m app.maintenance list
docker compose run --rm --entrypoint python backend -m app.maintenance verify proxyhub-20261016T101500Z-9f8e7d6c.tar.gz
docker compose run --rm --entrypoint python backend -m app.maintenance restore proxyhub-20261016T101500Z-9f8e7d6c.tar.gz --yes
docker compose start backend
```

不带 `--yes` 时 `restore` 只做校验并退出，便于先确认结论。

界面上也提供恢复入口：它在单个进程内完成同样的维护流程（停止调度器 → 释放数据库连接 →
替换文件 → 恢复后校验 → 失败回滚），期间管理接口返回 503
（`code=maintenance_in_progress`）。**由于互斥只在单进程内成立，多 worker / 多副本部署不支持这种方式**，
请改用上面的维护命令。

恢复后需要注意的两点：

1. 如果备份来自**更旧**的迁移版本，恢复后会自动执行 `alembic upgrade head` 对齐 schema
   （迁移版本无法识别的归档会被直接拒绝）。
2. 如果备份中的加密字段**无法用当前密钥解密**，恢复会在替换文件之前就被拒绝，
   现有数据保持不变——这是刻意的 fail closed。密钥丢失不会因为"恢复旧备份"而绕过。

### 10.4 从第四阶段 C 升级到第四阶段 D（DDNS）

1. **先备份**：停掉容器，完整复制 `data/` 目录；推荐同时用「备份与恢复」页面创建一份归档。
2. **执行迁移**：`alembic upgrade head`（容器入口会自动执行），版本变为 `0005_ddns`。
3. **验证**：`ddns_records` 表已创建，`task_runs` 多出 `ddns_record_id` / `ddns_record_name`
   两列与对应外键 / 索引；既有订阅、节点、来源关系和任务日志保持不变。
4. **配置**：确认 `PROXYHUB_ENCRYPTION_KEY` 可用。DDNS 记录只在用户主动创建时写入；
   迁移本身不创建任何记录，也不访问网络。

本阶段迁移是**纯加表 + 加列**：不需要数据回填，可重复执行，不依赖外部网络。
`downgrade` 会删除 DDNS 表、任务关联列与相关索引；删除前请确认不再需要这些 DDNS 配置。

---

## 11. 测试

```bash
cd backend && pytest                        # 后端全部用例
cd backend && alembic upgrade head          # 迁移
cd frontend && pnpm build                    # 类型检查 + 构建
docker compose config                        # compose 校验
```

测试覆盖：管理接口认证（未携带凭据 / 口令错误 / 签名被篡改 / 其他密钥签发 / 令牌过期 /
未配置口令时的 503 行为 / 口令不落日志）、六种协议的分享链接解析、非法链接与错误编码、
订阅内容（Base64 / 明文 / 部分失败 / 有效空订阅）、节点与订阅 CRUD、
节点连通性探测（TCP 成功 / 拒绝连接 / DNS 失败、Hysteria2 UDP 响应、混淆超时无法确认、批量接口与上限）、
刷新成功/幂等/移除/部分成功/失败保护/事务回滚、同一订阅并发刷新与锁释放、
手动节点与跨订阅共享节点保护、SQLite 批量分片（跨分片边界与超出默认分片的大批量导入）、
Mihomo 配置生成（六种协议字段、TLS/SNI/WS/gRPC、插件、无效节点跳过、名称去重、
YAML 往返、校验失败、失败时保留上一份配置、订阅输出令牌独立与重置、生成日志不泄露凭据）、
生成策略 2.0（模板载入、策略保存与恢复、默认值兼容、草稿预览不落库、
按协议 / 订阅名称 / 节点名称筛选、代理组顺序与成员、DNS 与 TUN 参数、
重名 / 无效引用 / 循环引用 / url-test 限制 / 最后 MATCH 校验、认证边界、损坏策略 fail closed）、
配置兼容性审查（有效配置通过并返回固定提示、OpenClash / Clash Verge 结论、
TUN 与 allow-lan 告警、损坏 YAML、代理组与节点同名、认证边界、审查结果不回显凭据）、
敏感信息脱敏（单段/多段路径令牌、查询参数、令牌子域、IPv4/IPv6 主机、异常文本内嵌 URL）、
SSRF（环回/私有/链路本地/元数据/IPv6/映射地址/编码混淆/DNS rebinding/重定向绕过）、
真实 HTTP 传输层集成（本地环回测试服务器：状态码/响应头/响应体、连接关闭、读超时、总时长上限、socket 释放）
敏感数据静态加密（明文不落盘、数据库文件与 WAL 内搜不到明文、正确密钥可完整还原、
错误密钥 / 密文损坏 / 密钥缺失时安全失败且不留明文、加密后订阅刷新与配置生成照常、
日志与 API 响应既无明文也无密文、健康检查如实反映加密可用性），
加密迁移（0002 → 0003 数据量与来源关系不变、幂等可重跑、缺密钥时整体回滚保持原样、
错误密钥无法解密、downgrade 还原明文、空库无需密钥即可升级），
定时任务与任务日志（手动与定时刷新共用同一业务逻辑、任务状态映射、防重入、
多个任务同时到期只执行一次、连续轮询幂等、刷新失败保留既有节点、真实后台线程调度周期、
启动恢复中断记录、计划对齐与保留策略、任务日志脱敏且不含订阅地址 / UUID / 密钥、
任务接口的认证边界、筛选与概览），
调度任务迁移（0003 → 0004 新增列与表、既有数据保留、幂等升级、downgrade 只移除本阶段 schema），
DDNS（provider 注册表只暴露本地 mock、未知 provider 拒绝、A 记录校验与唯一约束、
手工 / 探测两种地址来源、探测响应解析、失败时保留上一次成功地址、手动与定时同步共用锁、
调度计划恢复与到期认领、任务日志记录与脱敏、探测地址和 provider 配置加密落库、
DDNS 接口认证边界与响应不回显敏感值、DDNS 迁移 0004 → 0005 与既有任务日志保留），
备份与恢复（SQLite 在线备份的一致性——WAL 内已提交数据必须出现在快照里、绝不能是直接复制主库文件、
归档内容与清单逐文件 SHA-256 对应、默认不含 .env / 日志 / 加密密钥、
保留策略只删除备份目录内符合命名规则的归档与清单、删除接口拒绝路径穿越与非法文件名、
恶意归档拒绝（路径穿越 / 绝对路径 / 盘符 / 反斜杠 / 符号链接 / 硬链接 / 特殊文件 / 重复路径 /
清单未声明成员 / 清单声明缺失 / 校验和不匹配 / 大小不匹配 / 未知格式版本 / 成员数超限 /
单文件与总解压大小超限）、校验失败与密钥不匹配时 fail closed 且不改动现有数据、
空库（零加密字段）恢复属于合法情况、迁移版本无法识别时回滚、
恢复前自动备份与恢复后校验、独立审计日志不被恢复覆盖且已脱敏（含自由文本原因）、
维护锁的互斥与残留接管、维护模式下管理接口返回 503 而公开健康检查不受影响、
备份接口的认证边界与下载响应头标记敏感数据），
以及迁移 schema、索引与唯一约束和模型一致性校验。

测试全部使用模拟响应与固定数据（凭据均为测试专用的虚构值），
**不会访问任何真实订阅地址或 DNS 服务商 API**。

---

## 12. 已知限制

- 认证是单用户口令 + 无状态 HMAC 令牌：没有多用户、角色、权限矩阵，也没有可撤销的会话列表，
  令牌在有效期内无法单独作废（只能改口令或签名密钥让全部令牌失效）。
- 订阅刷新互斥锁与定时任务调度器**只覆盖单进程**（见 6.1、6.3）：后端必须以单进程运行。
- 定时任务目前只有「按固定周期刷新订阅」与「按固定周期同步 DDNS A 记录」两类，没有 cron 表达式、任务优先级与专门的重试策略。
- 调度精度取决于轮询间隔（默认 15 秒），到期任务最多延迟一个轮询周期才开始执行。
- 无法强制中断一个已经卡住的刷新线程：真正限制单次执行时长的是抓取总时长预算
  （`PROXYHUB_SUBSCRIPTION_TOTAL_TIMEOUT`）；`PROXYHUB_SCHEDULER_TICK_TIMEOUT_SECONDS`
  只用于判定「卡死」并在下次启动时把记录标记为失败。
- 停机期间错过的周期不会被逐个补跑：恢复后按「上次刷新时间 + 周期」只安排一次刷新。
- 界面为明文 HTTP，未提供内置的 HTTPS/TLS 终止；公网或局域网访问需自行加反向代理与证书。
- TLS 证书校验在正式抓取流程中未被关闭；HTTPS 抓取链路只在单元测试级别用固定响应验证，
  没有针对真实公网 HTTPS 站点的端到端测试。
- DoH 解析只覆盖「用域名访问订阅」的场景：IP 字面量不查询 DNS；DoH 不可用且关闭回退时，
  订阅刷新会直接失败。DoH 也无法发现「上游 DoH 服务返回被篡改的答案」，
  安全性仍依赖 HTTPS 证书校验与解析后的公网 IP 校验。
- **DDNS 仅内置本地 mock provider**：不会调用任何真实 DNS API，也不会修改真实解析；
  真实 provider 适配器、凭据校验与上游错误码映射尚未实现。
- DDNS 只支持 `A` 记录与 IPv4，不支持 `AAAA`、CNAME、TXT、多条记录或负载均衡。
- DDNS 探测地址必须解析到公网地址（复用订阅抓取 SSRF 策略）；无法通过本机 / 内网地址探测，
  也不对探测响应做签名或可信度验证。
- DDNS 的调度与互斥同样只覆盖单进程；多 worker / 多副本部署不支持。
- 尚未实现：真实 DNS provider 适配器、AAAA / 其他记录类型、多用户与角色权限。
- 备份与恢复只支持 **SQLite 文件型数据库**：`PROXYHUB_DATABASE_URL` 指向其他数据库时不提供文件级备份/恢复。
- 备份与恢复的互斥（维护锁）只保证"同一时间只有一次备份或恢复"，并且只覆盖**单进程**部署：
  多 worker / 多副本时无法证明"没有任何连接在写库"。生产上请在后端停止时用维护命令恢复。
- 界面上触发的恢复会在替换数据库文件前暂停调度器并释放连接池；如果仍有请求恰好持有连接，
  Windows 上会因文件被占用而失败并回滚（fail closed），类 Unix 上则会留下指向旧 inode 的连接——
  这类情形下请改用维护命令。
- 恢复需要一个"短暂不可用"的窗口：期间管理接口返回 503，公开健康检查与订阅输出可能出现一次失败。
- 备份归档本身**没有加密**（只有数据库里的订阅地址与节点凭据是密文）。
  归档中可能含明文的 `config/mihomo.yaml`，因此必须按敏感数据处理，
  或把 `PROXYHUB_BACKUP_INCLUDE_CONFIG` 设为 `false` 并依赖磁盘 / 卷加密。
- 备份目录没有做异地/远程复制，也不与云存储集成；请自行把 `backups/` 同步到可信位置。
- 配置生成只覆盖 Mihomo 的常见节点与代理组结构，不包含分流规则集（`rule-providers`）、
  脚本 / 覆写、订阅转换（多订阅合并去重为一份配置）等高级能力。
  TUN 只生成配置字段，**不会**自动接管系统代理、防火墙或路由，也不会部署 Mihomo 内核。
- 数据加密密钥**没有自动轮换能力**：本阶段只提供"读出明文后用新密钥重新加密"的手工路径，
  也不支持多把密钥并存（无法在不解密的情况下更换密钥）。密钥丢失等同数据丢失。
- 加密只覆盖订阅地址与节点参数。`nodes.server`、`nodes.port`、`nodes.name`
  以及生成的 `data/config/mihomo.yaml` 仍是明文——前者是路由与索引信息，
  后者必须能被 Mihomo 直接读取；需要保护整个数据卷时请依赖磁盘 / 卷加密。
- 加密密钥与应用进程同处一个环境（环境变量或密钥文件），
  能读到该进程环境或密钥文件的人就能解密数据；本阶段不做 HSM / 外部 KMS 集成。

---

## 13. 后续阶段

| 阶段 | 内容 | 状态 |
| --- | --- | --- |
| 第一阶段 | 项目骨架、配置、数据库与迁移、健康检查、界面框架、部署文件 | 已完成 |
| 第二阶段 | 节点管理、机场订阅（解析 / 抓取 / 刷新与失败保护）、去重与来源关系 | 已完成 |
| 第三阶段 | 管理接口认证、刷新并发控制、批量查询分片、Mihomo 配置生成 | 已完成 |
| 第四阶段 A | 敏感数据静态加密（订阅地址与节点凭据）、加密迁移与密钥管理 | 已完成 |
| 第四阶段 B | 订阅自动刷新调度、任务执行日志、防重入与重启恢复 | 已完成 |
| 第四阶段 C | 本地备份与恢复（一致性快照、归档清单、受保护的维护流程、独立审计日志） | 已完成 |
| 第四阶段 D | DDNS provider 接口、本地 mock、A 记录管理、公网 IPv4 手工 / 探测、自动同步与任务日志 | 已完成 |
| 配置生成 2.0 | 配置模板、基础参数、DNS / TUN、代理组、节点筛选、规则编辑与策略持久化 | 已完成 |
| 配置兼容性审查 | 系统设置中的本地智能审查，面向 OpenClash / Clash Verge，不上传配置 | 已完成 |
| 后续 | 真实 DNS provider 适配器、AAAA / 多记录类型、多用户与角色权限、密钥轮换、备份异地同步 | 未开始 |

---

## 14. 常见问题

**Q：页面显示「尚未实现」是出错了吗？**
A：不是。未实现的模块会如实标注，不会用假数据填充。

**Q：登录页提示「首次初始化管理员」？**
A：说明数据库里还没有管理员账户。设置用户名和至少 8 位密码即可创建；如果部署时配置了
   `PROXYHUB_ADMIN_PASSWORD`，还需要输入该部署口令。创建后入口永久关闭。

**Q：登录返回 503「认证尚未配置」？**
A：说明数据库中还没有管理员账户，并且当前请求走的是管理接口而不是首次注册/登录接口。
   请先在登录页完成「首次初始化管理员」；`PROXYHUB_ADMIN_PASSWORD` 只是可选的注册防抢注口令。

**Q：刷新后要重新登录？**
A：令牌默认 12 小时有效；后端重启不会使令牌失效，但令牌过期、被篡改或修改了口令/签名密钥都会让旧令牌立即失效。

**Q：如何修改管理员用户名或密码？**
A：登录后进入「系统设置 → 管理员账户」，输入当前密码，再填写新用户名和/或新密码并保存。
   保存成功后旧令牌立即失效，当前页面会自动更新令牌；请用新凭据完成后续登录。

**Q：订阅刷新失败，节点会丢吗？**
A：不会。获取或解析失败时只记录失败状态，已有节点保持不变。

**Q：接口返回 503「未配置数据加密密钥」？**
A：说明没有设置 `PROXYHUB_ENCRYPTION_KEY`（也没有配置 `PROXYHUB_ENCRYPTION_KEY_FILE`）。
   出于 fail closed 设计，此时不会写入明文凭据，也不会返回数据。
   请按 `.env.example` 生成并配置密钥后重启后端；已有数据的实例请先阅读 10.1 节。

**Q：忘记 / 丢失了 `PROXYHUB_ENCRYPTION_KEY` 怎么办？**
A：已保存的订阅地址与节点参数无法恢复（这是加密的正常代价）。
   只能删除数据库重新初始化并重新录入订阅，因此请像保管密码一样单独备份这把密钥。

**Q：可以直接看数据库文件确认数据吗？**
A：会看到 `enc:v1:...` 形式的密文而不是订阅地址或密码，这是预期行为。
   需要明文时请通过管理接口读取，或使用配置了同一把密钥的进程解密。

**Q：刷新报「该订阅正在刷新中」？**
A：同一订阅不能并发刷新，重复触发会立即返回 409，稍后重试即可。

**Q：生成配置时提示某些节点被跳过？**
A：说明这些节点缺少必需参数，或使用了本阶段尚未映射的传输方式（如 `quic` / `kcp` / `xhttp`）。
   跳过原因会随生成结果显示，不会静默丢弃，也不会因此覆盖上一份可用配置。

**Q：刷新报「订阅地址解析到非公网地址，已拒绝访问」？**
A：说明订阅地址解析到了内网/本机/元数据地址（NAS 上最常见的是 Clash / Mihomo fake-IP 返回
   `198.18.x.x`），出于 SSRF 防护被拒绝。这是预期行为。可先在「系统设置 → 订阅域名解析」
   做一次解析自检；确认是 DNS 被劫持后，在页面开启 DoH 并保存（立即生效），
   或在该 Clash 配置里把订阅域名加入 `fake-ip-filter`。不要关闭 SSRF 校验。

**Q：`database.status` 为 `degraded`？**
A：数据库能连上但迁移未执行到最新版本，执行 `alembic upgrade head`（或重启后端容器）即可。

**Q：设置了自动刷新但一直不执行？**
A：先看 `/api/tasks/scheduler`（或 `/api/health` 的 `scheduler` 字段）：`enabled=false` 表示调度器被
   `PROXYHUB_SCHEDULER_ENABLED=false` 关闭；`running=false` 表示调度线程没有在运行。
   另外订阅本身被停用时不会产生自动刷新任务，`next_refresh_at` 为空也说明当前没有计划。

**Q：DDNS 页面会修改我的真实域名解析吗？**
A：不会。当前只注册本地 `mock` provider，同步只记录调用参数并写任务日志，不访问任何 DNS API。
   真实 Cloudflare / 阿里云等适配器尚未接入，页面也会明确提示这一点。

**Q：DDNS 同步失败后上一次地址会丢吗？**
A：不会。失败只更新 `last_status=failed` 与脱敏错误摘要，保留 `last_ip` 和上一次成功时间；
   下一次自动同步会按计划继续尝试。手动同步失败会立即在接口和页面中显示错误。

**Q：为什么 DDNS 探测地址被拒绝？**
A：探测复用订阅抓取器的 SSRF 防护：只允许 http/https，且目标必须解析到公网地址。
   环回、私有、链路本地、保留地址与云元数据地址都会拒绝；每次重定向也会重新校验。

**Q：为什么任务日志里看不到订阅地址？**
A：这是刻意设计：任务日志只保存订阅名称快照与脱敏后的摘要，不保存订阅地址、UUID、密码或密钥。
   需要完整地址时请在机场订阅页面主动点击「显示地址」。

**Q：改了刷新周期会立刻刷新一次吗？**
A：不会。下一次刷新时间从「上次刷新时间 + 新周期」起算，避免保存设置时意外触发抓取；
   需要立即执行请点「刷新」按钮（手动刷新不会改变自动刷新计划）。

**Q：备份会包含我的订阅地址和节点密码吗？**
A：数据库里的订阅地址与节点参数是密文，归档中的数据库快照自然也是密文；
   但生成的 `config/mihomo.yaml` 是明文（Mihomo 需要直接读取），因此归档整体被标记为敏感数据。
   如果只想要"纯密文"的归档，把 `PROXYHUB_BACKUP_INCLUDE_CONFIG` 设为 `false`。

**Q：恢复会不会把现有数据弄丢？**
A：恢复前会自动创建一份"还原前备份"（`PROXYHUB_BACKUP_PRE_RESTORE_BACKUP`），
   并且在替换文件后校验失败时会自动回滚。解包、哈希校验、SQLite 完整性与加密字段解密校验
   都在**替换文件之前**完成，任何一项不通过都会直接拒绝、不动现有数据。

**Q：恢复时提示"管理接口暂时不可用（maintenance_in_progress）"？**
A：说明正在执行备份恢复的维护流程。等待几十秒后重试；如果长时间不恢复，
   说明有残留的维护锁，可在确认没有进程在备份/恢复后删除 `data/proxyhub-maintenance.lock`
   （超过 `PROXYHUB_BACKUP_MAINTENANCE_LOCK_STALE_SECONDS` 后系统也会自动接管）。

**Q：可以用旧备份恢复，从而绕过"密钥丢失"吗？**
A：不能。归档中一旦存在加密字段，恢复前必须能用**当前**密钥真实解密，否则直接拒绝。
   密钥一旦丢失，只有把旧密钥找回才能恢复那些数据。

**Q：重启后会不会把任务重复执行一遍？**
A：不会。计划时间保存在数据库里，重启只会补充缺失的计划、清空已停用订阅的计划；
   重启前已经执行完的任务不会再次执行，被强杀时留下的「运行中」记录会被标记为失败并写入任务日志。

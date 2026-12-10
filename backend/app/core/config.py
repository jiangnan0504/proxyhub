"""应用配置。

所有配置项都可以通过以 ``PROXYHUB_`` 为前缀的环境变量覆盖，
例如 ``PROXYHUB_DATA_DIR``、``PROXYHUB_DATABASE_URL``。
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# backend/ 目录，所有相对路径默认以它为基准
BACKEND_DIR = Path(__file__).resolve().parents[2]

SUPPORTED_ENVIRONMENTS = ("development", "production", "test")


class Settings(BaseSettings):
    """ProxyHub 运行时配置。"""

    model_config = SettingsConfigDict(
        env_prefix="PROXYHUB_",
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "ProxyHub"
    app_version: str = "0.2.0"

    # 运行环境：development / production / test
    environment: str = "development"
    api_prefix: str = "/api"

    # 数据、日志、备份目录（默认位于 backend/ 下，容器中通过环境变量覆盖）
    data_dir: Path = BACKEND_DIR / "data"
    log_dir: Path = BACKEND_DIR / "logs"
    backup_dir: Path = BACKEND_DIR / "backups"
    # 生成的 Mihomo 配置目录；留空时使用 <data_dir>/config
    config_dir: Path | None = None

    # 留空时自动使用 SQLite：<data_dir>/proxyhub.db
    database_url: str | None = None

    # 默认只监听本机回环地址，避免无必要地暴露到局域网/公网
    host: str = "127.0.0.1"
    port: int = 8000

    log_level: str = "INFO"
    log_file_name: str = "proxyhub.log"
    log_max_bytes: int = 5 * 1024 * 1024
    log_backup_count: int = 5

    # 允许跨域的前端来源，逗号分隔（仅在前后端分离调试时使用）
    cors_origins: str = "http://127.0.0.1:5173,http://localhost:5173"

    # 管理接口认证（首次注册 + 可选部署口令）
    # 管理员账户保存在数据库；admin_password 仅用于首次注册校验和旧部署兼容。
    # 既未注册管理员也未配置 admin_password 时，管理接口拒绝访问（fail closed）。
    admin_password: str | None = None
    # 令牌签名密钥；数据库管理员的令牌还会绑定用户名、密码哈希与凭据版本。
    secret_key: str | None = None
    # 登录令牌有效期（秒），默认 12 小时
    auth_token_ttl: int = 12 * 3600

    # 敏感数据静态加密（第四阶段）
    # 数据加密密钥（Fernet 密钥，见 README「敏感数据加密」）。
    # 它必须与上面的令牌签名密钥完全独立：签名密钥可以随时轮换，代价只是重新登录；
    # 加密密钥一旦丢失，已存的订阅地址与节点凭据将无法恢复。
    # 留空且 encryption_key_file 也为空时，任何需要读写敏感字段的操作一律失败（fail closed）。
    encryption_key: str | None = None
    # 也可以改为从部署密钥文件注入：文件内第一行非空、非注释内容即为密钥。
    # 适合 Docker secrets / K8s Secret 等以文件形式挂载密钥的部署方式。
    encryption_key_file: str | None = None

    # 订阅抓取限制（第二阶段）
    subscription_connect_timeout: float = 10.0
    subscription_read_timeout: float = 15.0
    # 单次抓取的总时长预算（连接 + TLS + 响应头 + 响应体，含全部重定向跳）
    subscription_total_timeout: float = 30.0
    subscription_max_bytes: int = 5 * 1024 * 1024
    subscription_max_redirects: int = 3
    subscription_user_agent: str = "v2rayN/6.0"

    # 订阅抓取时的域名解析（可选 DoH）
    # 背景：Clash / Mihomo 的 fake-IP 或路由器上的透明 DNS 会把公网订阅域名解析成
    # 198.18.0.0/15 之类的地址，SSRF 防护会（正确地）拒绝访问，导致订阅无法刷新。
    # 启用后先用 DoH 解析域名，再把解析结果交给同一套公网 IP 校验；不会放宽 SSRF 策略。
    doh_enabled: bool = False
    # 建议使用 IP 形式的 DoH 地址，避免"解析 DoH 服务器自己"又落到被劫持的系统 DNS 上。
    doh_url: str = "https://223.5.5.5/dns-query"
    doh_timeout: float = 5.0
    doh_max_bytes: int = 64 * 1024
    # DoH 失败时是否回退到系统 DNS（回退得到的 IP 同样要过公网校验）
    doh_fallback_system_dns: bool = True

    # 定时任务与任务日志（第四阶段 B）
    # 是否启动进程内的订阅自动刷新调度器（单进程）。
    scheduler_enabled: bool = True
    # 调度轮询间隔（秒）
    scheduler_poll_seconds: float = 15.0
    # 单次任务被视为"卡死"的阈值（秒）。超过该时长仍未结束的"运行中"记录，
    # 会在调度器启动时被标记为失败（用于进程被强杀后的恢复）。
    scheduler_tick_timeout_seconds: float = 300.0
    # 一次轮询最多认领多少个到期订阅
    scheduler_batch_size: int = 20
    # 自动刷新周期允许范围（分钟）
    min_auto_refresh_interval_minutes: int = 1
    max_auto_refresh_interval_minutes: int = 10080
    # 任务日志保留策略：超过天数或超过条数的历史记录会被清理（正在执行的不清理）
    task_log_retention_days: int = 30
    task_log_max_rows: int = 5000

    # VPS 管理与 3x-ui / S-UI 自动部署（第五阶段）
    # 安装的 3x-ui 版本固定，避免"装到一半变成另一个版本"；升级时同步更新下方校验和。
    vps_xui_version: str = "3.11.0"
    vps_xui_sha256_amd64: str = "0ddfa4702f595442e2962acd81addc768fdacaa4ff2672c971a0463dae744916"
    vps_xui_sha256_arm64: str = "f50b4c30fd919d018f2f4c3d8db53a4ca027503d581328727770afb116a79d90"
    vps_xui_sha256_armv7: str = "ff0d68d633814a062ad123fbcceec9bbd921a2d816afd286831ecf144938c546"
    # S-UI 使用官方发布包的 SHA256SUMS 运行时校验；这里只固定版本。
    vps_sui_version: str = "1.6.7"
    # acme.sh 版本与安装包校验和（留空表示不校验，不建议在生产环境这样做）
    vps_acme_version: str = "3.1.6"
    vps_acme_sha256: str = "0d3f9000ac44a6331314742a88c475f79134e24fc991997883652adc59efc486"
    # SSH 连接与长任务超时（秒）
    vps_ssh_timeout: float = 15.0
    vps_install_timeout: float = 900.0
    vps_cert_timeout: float = 300.0
    # 一键安装后的新手引导。仅这些配置存在时，本机服务器自动登记和 Web HTTPS
    # 热切换才可用；普通源码开发环境仍然可以运行其余功能。
    public_ip: str | None = None
    local_ssh_host: str = "host.docker.internal"
    local_ssh_port: int = 22
    local_ssh_key_file: str | None = None
    gateway_admin_url: str | None = None
    gateway_config_file: str | None = None
    gateway_certs_dir: str = "/certs"
    onboarding_http_port: int = 8080
    # 一键生成节点：本地模板无法覆盖时，用 DeepSeek 把自然语言解析成受控模板参数。
    # 系统设置页保存的数据库配置优先；以下环境变量作为回退默认值。
    # API Key 不返回前端、不写入日志。
    deepseek_api_key: str | None = None
    deepseek_base_url: str = "https://api.deepseek.com"
    deepseek_model: str = "deepseek-chat"
    deepseek_timeout: float = 30.0
    # 备份与恢复（第四阶段 C）
    # 备份归档（含同名清单）的保留份数；超过后按时间删除最旧的备份。
    backup_retention_count: int = 7
    # 备份是否包含生成的 Mihomo 配置目录。
    # 注意：生成的 mihomo.yaml 可能包含明文的节点凭据，属于敏感数据。
    backup_include_config: bool = True
    # 归档解包限制：成员数量、单成员大小、解压后总大小。用于防止恶意归档写爆磁盘。
    backup_max_archive_entries: int = 2048
    backup_max_archive_file_bytes: int = 512 * 1024 * 1024
    backup_max_archive_total_bytes: int = 1024 * 1024 * 1024
    # 维护锁（备份/恢复互斥的跨进程文件锁）被视为"残留"的秒数；
    # 只有超过该时长且没有进程在持有时，新操作才会接管并清理它。
    backup_maintenance_lock_stale_seconds: int = 3600
    # 恢复前是否自动创建一份"还原前备份"（强烈建议保持开启）。
    backup_pre_restore_backup: bool = True

    # DDNS（第四阶段 D）
    # 自动同步周期允许范围（分钟）
    ddns_min_sync_interval_minutes: int = 5
    ddns_max_sync_interval_minutes: int = 10080
    # 公网地址探测：整次请求的总时长预算与响应体上限。
    # 探测请求复用订阅抓取器的 SSRF 防护（公网校验、逐步重定向校验、连接超时）。
    ddns_probe_timeout: float = 10.0
    ddns_probe_max_bytes: int = 64 * 1024

    # Cloudflare DNS 管理（A 记录批量维护）
    # 当前只允许管理一个 Zone；Zone 名称由管理员在网页填写并与 Token 连接配置一起保存。
    # 这里的环境变量仅作为尚未保存连接配置时的初始默认值，留空即可。
    cloudflare_zone_name: str = ""
    cloudflare_api_base: str = "https://api.cloudflare.com/client/v4"
    cloudflare_api_timeout: float = 20.0

    # 列表接口分页
    default_page_size: int = 20
    max_page_size: int = 100

    # 节点连通性探测
    # 只做服务器端口探测，不校验代理凭据与协议握手。
    connectivity_test_timeout: float = 3.0
    connectivity_test_concurrency: int = 16

    # 本机 Clash 实测上报（可选）
    # 境外 VPS 的端口探测无法代表国内网络体验，也无法完成 Hysteria2 / TUIC 的
    # QUIC 握手。配置共享令牌后，国内电脑上的 Clash 可定时上报真实延迟，
    # 节点测试接口会优先采用仍在有效期内的上报结果。
    clash_report_token: str | None = None
    external_probe_ttl_seconds: int = 900

    @field_validator("external_probe_ttl_seconds")
    @classmethod
    def _validate_external_probe_ttl(cls, value: int) -> int:
        if value < 10:
            raise ValueError("实测结果有效期不能小于 10 秒")
        return value

    @field_validator("environment")
    @classmethod
    def _validate_environment(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in SUPPORTED_ENVIRONMENTS:
            supported = ", ".join(SUPPORTED_ENVIRONMENTS)
            raise ValueError(f"environment 必须是以下之一: {supported}")
        return normalized

    @field_validator(
        "scheduler_poll_seconds",
        "scheduler_tick_timeout_seconds",
        "doh_timeout",
        "connectivity_test_timeout",
    )
    @classmethod
    def _validate_positive_timeout(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("超时时间必须为正数")
        return float(value)

    @field_validator("doh_url")
    @classmethod
    def _validate_doh_url(cls, value: str) -> str:
        # 复用解析器的地址校验：避免出现"配置能启动、但解析器初始化就报错"的情况
        from app.services.doh_resolver import parse_doh_url

        parse_doh_url(value)
        return value.strip()

    @field_validator("doh_max_bytes")
    @classmethod
    def _validate_doh_max_bytes(cls, value: int) -> int:
        if int(value) < 1:
            raise ValueError("DoH 响应大小上限必须为正整数")
        return int(value)

    @field_validator("scheduler_batch_size", "task_log_retention_days", "task_log_max_rows")
    @classmethod
    def _validate_non_negative_int(cls, value: int) -> int:
        if value < 0:
            raise ValueError("该配置项不能为负数")
        return int(value)

    @field_validator(
        "backup_retention_count",
        "backup_max_archive_entries",
        "backup_max_archive_file_bytes",
        "backup_max_archive_total_bytes",
    )
    @classmethod
    def _validate_positive_backup_limit(cls, value: int) -> int:
        if int(value) < 1:
            raise ValueError("备份相关的数量与大小限制必须为正整数")
        return int(value)

    @field_validator("ddns_probe_timeout")
    @classmethod
    def _validate_ddns_probe_timeout(cls, value: float) -> float:
        if float(value) <= 0:
            raise ValueError("DDNS 探测超时必须为正数")
        return float(value)

    @field_validator("cloudflare_zone_name")
    @classmethod
    def _validate_cloudflare_zone_name(cls, value: str) -> str:
        zone = (value or "").strip().lower().rstrip(".")
        if zone and "." not in zone:
            raise ValueError("Cloudflare Zone 名称格式不正确")
        return zone

    @field_validator("cloudflare_api_base")
    @classmethod
    def _validate_cloudflare_api_base(cls, value: str) -> str:
        base = (value or "").strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            raise ValueError("Cloudflare API 地址必须以 http:// 或 https:// 开头")
        return base

    @field_validator("cloudflare_api_timeout")
    @classmethod
    def _validate_cloudflare_timeout(cls, value: float) -> float:
        if float(value) <= 0:
            raise ValueError("Cloudflare API 超时必须为正数")
        return float(value)

    @field_validator("connectivity_test_concurrency")
    @classmethod
    def _validate_connectivity_concurrency(cls, value: int) -> int:
        if not 1 <= int(value) <= 64:
            raise ValueError("节点探测并发数必须在 1 到 64 之间")
        return int(value)

    @field_validator(
        "ddns_min_sync_interval_minutes",
        "ddns_max_sync_interval_minutes",
        "ddns_probe_max_bytes",
    )
    @classmethod
    def _validate_positive_ddns_limit(cls, value: int) -> int:
        if int(value) < 1:
            raise ValueError("DDNS 相关的数量与大小限制必须为正整数")
        return int(value)

    @field_validator("backup_maintenance_lock_stale_seconds")
    @classmethod
    def _validate_stale_lock_seconds(cls, value: int) -> int:
        if int(value) < 60:
            raise ValueError("维护锁残留判定时间不能短于 60 秒")
        return int(value)

    @field_validator("api_prefix")
    @classmethod
    def _validate_api_prefix(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized.startswith("/"):
            raise ValueError("api_prefix 必须以 / 开头")
        return normalized.rstrip("/") or "/api"

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def sqlite_path(self) -> Path:
        return self.data_dir / "proxyhub.db"

    @property
    def resolved_database_url(self) -> str:
        """返回最终使用的数据库地址。"""
        if self.database_url:
            return self.database_url.strip()
        return f"sqlite:///{self.sqlite_path.as_posix()}"

    @property
    def database_driver(self) -> str:
        """数据库方言，例如 sqlite。"""
        return self.resolved_database_url.split(":", 1)[0]

    @property
    def is_sqlite(self) -> bool:
        return self.database_driver.startswith("sqlite")

    @property
    def database_url_display(self) -> str:
        """用于日志与健康检查的脱敏数据库地址。"""
        url = self.resolved_database_url
        scheme, separator, remainder = url.partition("://")
        if not separator:
            return url
        if "@" in remainder:
            _, _, host_part = remainder.partition("@")
            return f"{scheme}://***@{host_part}"
        return url

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def resolved_config_dir(self) -> Path:
        """生成配置的存放目录，默认位于数据目录下，确保随数据卷一起持久化。"""
        return self.config_dir or (self.data_dir / "config")

    @property
    def auth_enabled(self) -> bool:
        """是否已配置管理员口令。未配置时管理接口不可用。"""
        return bool((self.admin_password or "").strip())

    def ensure_directories(self) -> None:
        """确保数据、日志、备份与配置目录存在。"""
        for directory in (self.data_dir, self.log_dir, self.backup_dir, self.resolved_config_dir):
            directory.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    """获取进程内共享的配置对象。"""
    settings = Settings()
    settings.ensure_directories()
    return settings


def reset_settings_cache() -> None:
    """清除配置缓存（主要供测试使用）。"""
    get_settings.cache_clear()

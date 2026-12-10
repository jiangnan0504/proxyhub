"""敏感信息脱敏。

订阅地址可能包含访问令牌，节点参数包含 UUID、密码等凭据，
这些内容都不允许出现在日志、异常信息和 API 错误响应中。

脱敏原则：
* 主机名、端口、查询参数名保留，便于识别目标与排错。
* 路径段一律替换为 ``***``（令牌可能直接出现在路径里，不能凭"只有一段路径"就原样保留）。
* 主机名中"看起来像令牌"的子域标签替换为 ``***``（例如 ``<token>.sub.example.com``）。
* 用户名/密码与 fragment 一律丢弃。
* 查询参数的值一律替换为 ``***``；不依赖固定参数名白/黑名单。
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

HIDDEN = "***"
UNPARSABLE = "<无法解析的地址>"

# 长随机串（订阅令牌、vmess Base64 等）
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{32,}")
_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s\"'<>）)]+")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)

# 子域标签判定阈值：达到任一条件即视为"可能是令牌"
TOKEN_LABEL_MIN_LENGTH = 12


def _looks_like_token_label(label: str) -> bool:
    """判断单个域名标签是否像随机令牌。

    令牌通常较长，或包含数字、大小写混排；普通子域（sub、api、www）不会命中。
    这只用于主机名标签，路径段一律脱敏，因此不能靠该判定绕过脱敏。
    """
    if len(label) >= TOKEN_LABEL_MIN_LENGTH:
        return True
    if any(character.isdigit() for character in label):
        return True
    if any(character.isupper() for character in label):
        return True
    return False


def _mask_host(hostname: str) -> str:
    """主机名脱敏：保留最后一个标签（顶级域）与普通子域，隐藏疑似令牌的标签。"""
    host = hostname.strip().strip(".").lower()
    if not host:
        return host

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        # IP 字面量没有"子域"概念，按原样展示（含 IPv6 方括号）
        return f"[{host}]" if isinstance(address, ipaddress.IPv6Address) else host

    labels = [label for label in host.split(".") if label]
    if len(labels) <= 1:
        return host

    masked = list(labels)
    for index in range(len(labels) - 1):
        if _looks_like_token_label(labels[index]):
            masked[index] = HIDDEN
    return ".".join(masked)


def mask_url(url: str) -> str:
    """把地址转换为可安全展示/记录的形式。

    - 保留 scheme、主机（去除可疑标签后）、端口
    - 路径段一律替换为 ``***``，保留段数以区分不同订阅
    - 查询参数只保留参数名，值替换为 ``***``
    - 用户名/密码、fragment 一律丢弃
    """
    if not url or not url.strip():
        return UNPARSABLE

    text = url.strip()
    try:
        parts = urlsplit(text)
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        return UNPARSABLE

    if not parts.scheme or not hostname:
        return UNPARSABLE

    netloc = _mask_host(hostname)
    if parts.username or parts.password:
        netloc = f"{HIDDEN}@{netloc}"
    if port is not None:
        netloc = f"{netloc}:{port}"

    segments = [segment for segment in parts.path.split("/") if segment]
    path = "" if not segments else "/" + "/".join(HIDDEN for _ in segments)

    query = ""
    if parts.query:
        names = [pair.split("=", 1)[0] or HIDDEN for pair in parts.query.split("&")]
        query = "?" + "&".join(f"{name}={HIDDEN}" for name in names)

    return f"{parts.scheme}://{netloc}{path}{query}"


def redact_text(text: str) -> str:
    """从任意文本中移除地址、令牌与 UUID，用于日志和错误摘要。"""
    if not text:
        return ""

    def _replace_url(match: re.Match[str]) -> str:
        return mask_url(match.group(0))

    redacted = _URL_RE.sub(_replace_url, text)
    redacted = _UUID_RE.sub("<uuid>", redacted)
    redacted = _LONG_TOKEN_RE.sub("<已隐藏>", redacted)
    return redacted


def safe_error_message(exc: BaseException) -> str:
    """把异常转换为可安全输出的短消息。"""
    message = str(exc).strip() or exc.__class__.__name__
    return redact_text(message)[:500]
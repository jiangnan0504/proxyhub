"""一键生成 3x-ui 入站节点的本地模板与 DeepSeek 规划器。

安全边界：

* AI **不会**获得 SSH、面板凭据或任意命令执行能力；
* AI 只能从白名单模板中选择，并填写备注、端口、SNI 等受控参数；
* 最终写给面板的 settings/streamSettings 全部由本模块构造并校验；
* 3x-ui/Xray 不支持的 AnyTLS/TUIC 不做伪造，直接返回明确错误。
"""

from __future__ import annotations

import base64
import logging
import re
import secrets
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from app.services.deepseek_service import (
    DeepSeekConfig,
    DeepSeekProviderError,
    DeepSeekUnavailableError,
    chat_completion_json,
)
from app.services.errors import ValidationError

logger = logging.getLogger(__name__)

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)
_SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]{0,127}$")
_PORT_RE = re.compile(r"(?:端口|port)\s*[:：]?\s*(\d{2,5})", re.IGNORECASE)
_SNI_RE = re.compile(
    r"(?:sni|伪装(?:域名)?|serverName)\s*[:：]?\s*([A-Za-z0-9.-]+\.[A-Za-z]{2,63})",
    re.IGNORECASE,
)

# Reality 需要把 ClientHello 原样转发给伪装目标；部分使用 ECH / 特殊 TLS 扩展的
# 站点会导致握手失败。这里使用已在实际面板上验证通过的目标作为默认值，并拦截
# 已知不兼容的域名，避免生成“端口在监听但客户端始终 EOF”的节点。
_REALITY_DEFAULT_SNI = "www.apple.com"
_REALITY_BLOCKED_SUFFIXES = (".microsoft.com",)
_REALITY_BLOCKED_EXACT = {"microsoft.com"}


AiUnavailableError = DeepSeekUnavailableError
AiProviderError = DeepSeekProviderError


@dataclass(frozen=True)
class PresetSpec:
    id: str
    label: str
    protocol: str
    transport: str
    security: str
    description: str


PRESETS: tuple[PresetSpec, ...] = (
    PresetSpec(
        "vless-reality",
        "VLESS Reality",
        "vless",
        "tcp",
        "reality",
        "自动生成 UUID、X25519 密钥和 Short ID，无需证书，适合直连伪装。",
    ),
    PresetSpec(
        "vless-ws-tls",
        "VLESS WebSocket TLS",
        "vless",
        "ws",
        "tls",
        "使用面板现有证书，适合经过 CDN 或反向代理的 WebSocket。",
    ),
    PresetSpec(
        "vmess-ws-tls",
        "VMess WebSocket TLS",
        "vmess",
        "ws",
        "tls",
        "兼容性较好的 VMess WebSocket TLS 节点。",
    ),
    PresetSpec(
        "trojan-grpc-tls",
        "Trojan gRPC TLS",
        "trojan",
        "grpc",
        "tls",
        "使用面板现有证书和随机 gRPC Service Name。",
    ),
    PresetSpec(
        "shadowsocks",
        "Shadowsocks",
        "shadowsocks",
        "tcp",
        "none",
        "生成随机密码的 Shadowsocks AEAD 节点，支持 TCP/UDP。",
    ),
    PresetSpec(
        "hysteria2",
        "Hysteria2",
        "hysteria",
        "hysteria",
        "tls",
        "生成 Hysteria2 UDP 节点；需要面板证书与可用的 UDP 端口。",
    ),
)

_PRESET_BY_ID = {item.id: item for item in PRESETS}

UNSUPPORTED_PRESETS: tuple[dict[str, str], ...] = (
    {
        "id": "anytls",
        "label": "AnyTLS",
        "protocol": "anytls",
        "reason": "3x-ui/Xray 不提供 AnyTLS 入站；需要先接入 S-UI/sing-box 适配器。",
    },
    {
        "id": "tuic",
        "label": "TUIC v5",
        "protocol": "tuic",
        "reason": "当前 3x-ui 面板不提供 TUIC 入站；需要 3x-ui 3.11+ 或 sing-box/S-UI。",
    },
)


@dataclass(frozen=True)
class CertificateContext:
    cert_path: str
    key_path: str
    domain: str


@dataclass(frozen=True)
class GeneratorContext:
    used_ports: set[int] = field(default_factory=set)
    used_remarks: set[str] = field(default_factory=set)
    certificate: CertificateContext | None = None
    reality_default_sni: str | None = None
    reality_target: str | None = None


@dataclass(frozen=True)
class AiPlan:
    preset: str | None = None
    remark: str | None = None
    port: int | None = None
    sni: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class GeneratedInbound:
    preset: str
    protocol: str
    port: int
    remark: str
    settings: dict[str, Any]
    stream_settings: dict[str, Any]
    sniffing: dict[str, Any]
    source: Literal["local", "deepseek"]
    notes: list[str] = field(default_factory=list)


def generator_options(deepseek: DeepSeekConfig) -> dict[str, Any]:
    """返回前端可展示的模板能力，不包含任何凭据。"""

    return {
        "presets": [
            {
                "id": item.id,
                "label": item.label,
                "protocol": item.protocol,
                "transport": item.transport,
                "security": item.security,
                "description": item.description,
                "available": True,
                "reason": None,
            }
            for item in PRESETS
        ]
        + [
            {
                "id": item["id"],
                "label": item["label"],
                "protocol": item["protocol"],
                "transport": "",
                "security": "",
                "description": item["reason"],
                "available": False,
                "reason": item["reason"],
            }
            for item in UNSUPPORTED_PRESETS
        ],
        "ai_configured": deepseek.configured,
        "ai_model": deepseek.model,
    }


def _clean_sni(value: str | None, *, fallback: str | None = None) -> str:
    candidate = (value or fallback or "").strip().lower().rstrip(".")
    if not candidate or not _DOMAIN_RE.match(candidate):
        raise ValidationError("SNI/伪装域名格式不正确，例如 www.apple.com")
    return candidate


def _reality_target(value: str | None) -> str:
    """返回可用于 Reality 的伪装域名，并拒绝已知不兼容目标。"""

    candidate = _clean_sni(value, fallback=_REALITY_DEFAULT_SNI)
    if candidate in _REALITY_BLOCKED_EXACT or candidate.endswith(_REALITY_BLOCKED_SUFFIXES):
        raise ValidationError(
            "该伪装域名与当前 Xray Reality 握手不兼容，请改用 www.apple.com、"
            "www.bing.com 或 www.amd.com"
        )
    return candidate


def _require_certificate(context: GeneratorContext) -> CertificateContext:
    if context.certificate is None:
        raise ValidationError(
            "该模板需要 TLS 证书，但面板未配置可读取的证书；请先在 3x-ui 配置证书或选择 VLESS Reality。"
        )
    return context.certificate


def _common_client(email: str) -> dict[str, Any]:
    return {
        "email": email,
        "limitIp": 0,
        "totalGB": 0,
        "expiryTime": 0,
        "enable": True,
        "tgId": "",
        "subId": secrets.token_hex(8),
        "comment": "",
        "reset": 0,
    }


def _sniffing() -> dict[str, Any]:
    return {"enabled": True, "destOverride": ["http", "tls", "quic"]}


def _base_stream() -> dict[str, Any]:
    return {
        "network": "tcp",
        "security": "none",
        "tcpSettings": {"acceptProxyProtocol": False, "header": {"type": "none"}},
    }


def _x25519_pair() -> tuple[str, str]:
    key = X25519PrivateKey.generate()
    private_raw = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    public_raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    private = base64.urlsafe_b64encode(private_raw).decode("ascii").rstrip("=")
    public = base64.urlsafe_b64encode(public_raw).decode("ascii").rstrip("=")
    return private, public


def _tls_settings(cert: CertificateContext, *, hysteria: bool = False) -> dict[str, Any]:
    return {
        "serverName": cert.domain,
        "alpn": ["h3"] if hysteria else ["http/1.1"],
        "certificates": [{"certificateFile": cert.cert_path, "keyFile": cert.key_path}],
        "settings": {
            "fingerprint": "chrome",
            "echConfigList": "",
            "verifyPeerCertByName": "",
            "pinnedPeerCertSha256": [],
        },
    }


def _email(remark: str) -> str:
    timestamp = secrets.token_hex(3)
    return f"{remark[:40]}-{timestamp}".replace(" ", "-")


def _build_reality(
    *,
    port: int,
    remark: str,
    sni: str | None,
    context: GeneratorContext,
    source: Literal["local", "deepseek"],
) -> GeneratedInbound:
    uuid_value = str(uuid.uuid4())
    private_key, public_key = _x25519_pair()
    target = _reality_target(sni or context.reality_default_sni)
    target_address = context.reality_target or f"{target}:443"
    if context.reality_target:
        expected_target = _reality_target(context.reality_default_sni)
        if target != expected_target:
            raise ValidationError(
                "服务器已部署混淆网页；Reality SNI 必须使用该站点域名，"
                "不能继续指定其他大厂域名"
            )
        target_match = re.fullmatch(
            r"(?:127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})",
            context.reality_target,
        )
        if target_match is None or not 1 <= int(target_match.group(1)) <= 65535:
            raise ValidationError("Reality 本机回落目标格式不正确")
    short_id = secrets.token_hex(4)
    stream = _base_stream()
    stream.update(
        {
            "security": "reality",
            "realitySettings": {
                "show": False,
                "xver": 0,
                "target": target_address,
                "serverNames": [target],
                "privateKey": private_key,
                "minClientVer": "",
                "maxClientVer": "",
                "maxTimediff": 0,
                "shortIds": [short_id],
                "mldsa65Seed": "",
                "settings": {
                    "publicKey": public_key,
                    "fingerprint": "chrome",
                    # 3x-ui 更新 Reality 入站时会用该字段回写 serverNames；
                    # 留空可能导致修改 target 后 allowed SNI 仍是旧值。
                    "serverName": target,
                    "spiderX": "/",
                    "mldsa65Verify": "",
                },
            },
        }
    )
    client = _common_client(_email(remark))
    client.update({"id": uuid_value, "flow": "xtls-rprx-vision"})
    return GeneratedInbound(
        preset="vless-reality",
        protocol="vless",
        port=port,
        remark=remark,
        settings={"clients": [client], "decryption": "none", "fallbacks": []},
        stream_settings=stream,
        sniffing=_sniffing(),
        source=source,
        notes=[f"Reality 伪装域名：{target}；回落目标：{target_address}"],
    )


def _build_vless_ws(
    *, port: int, remark: str, context: GeneratorContext, source: Literal["local", "deepseek"]
) -> GeneratedInbound:
    cert = _require_certificate(context)
    uuid_value = str(uuid.uuid4())
    path = f"/{secrets.token_urlsafe(12)}"
    if not _SAFE_PATH_RE.match(path):
        raise ValidationError("生成的 WebSocket 路径不合法")
    stream = {
        "network": "ws",
        "security": "tls",
        "tlsSettings": _tls_settings(cert),
        "wsSettings": {"path": path, "headers": {"Host": cert.domain}},
    }
    client = _common_client(_email(remark))
    client.update({"id": uuid_value, "flow": ""})
    return GeneratedInbound(
        preset="vless-ws-tls",
        protocol="vless",
        port=port,
        remark=remark,
        settings={"clients": [client], "decryption": "none", "fallbacks": []},
        stream_settings=stream,
        sniffing=_sniffing(),
        source=source,
        notes=[f"WebSocket Path：{path}", f"TLS 域名：{cert.domain}"],
    )


def _build_vmess_ws(
    *, port: int, remark: str, context: GeneratorContext, source: Literal["local", "deepseek"]
) -> GeneratedInbound:
    cert = _require_certificate(context)
    uuid_value = str(uuid.uuid4())
    path = f"/{secrets.token_urlsafe(12)}"
    stream = {
        "network": "ws",
        "security": "tls",
        "tlsSettings": _tls_settings(cert),
        "wsSettings": {"path": path, "headers": {"Host": cert.domain}},
    }
    client = _common_client(_email(remark))
    client.update({"id": uuid_value, "alterId": 0, "security": "auto"})
    return GeneratedInbound(
        preset="vmess-ws-tls",
        protocol="vmess",
        port=port,
        remark=remark,
        settings={"clients": [client]},
        stream_settings=stream,
        sniffing=_sniffing(),
        source=source,
        notes=[f"WebSocket Path：{path}", f"TLS 域名：{cert.domain}"],
    )


def _build_trojan_grpc(
    *, port: int, remark: str, context: GeneratorContext, source: Literal["local", "deepseek"]
) -> GeneratedInbound:
    cert = _require_certificate(context)
    password = secrets.token_urlsafe(24)
    service = f"grpc-{secrets.token_hex(5)}"
    stream = {
        "network": "grpc",
        "security": "tls",
        "tlsSettings": _tls_settings(cert),
        "grpcSettings": {"serviceName": service, "authority": cert.domain, "multiMode": False},
    }
    client = _common_client(_email(remark))
    client.update({"password": password})
    return GeneratedInbound(
        preset="trojan-grpc-tls",
        protocol="trojan",
        port=port,
        remark=remark,
        settings={"clients": [client]},
        stream_settings=stream,
        sniffing=_sniffing(),
        source=source,
        notes=[f"gRPC Service：{service}", f"TLS 域名：{cert.domain}"],
    )


def _build_shadowsocks(
    *, port: int, remark: str, source: Literal["local", "deepseek"]
) -> GeneratedInbound:
    method = "aes-256-gcm"
    password = secrets.token_urlsafe(24)
    client = _common_client(_email(remark))
    client.update({"method": method, "password": password})
    return GeneratedInbound(
        preset="shadowsocks",
        protocol="shadowsocks",
        port=port,
        remark=remark,
        settings={
            "method": method,
            "password": password,
            "network": "tcp,udp",
            "clients": [client],
        },
        stream_settings={},
        sniffing=_sniffing(),
        source=source,
        notes=["Shadowsocks 使用 AEAD aes-256-gcm"],
    )


def _build_hysteria2(
    *, port: int, remark: str, context: GeneratorContext, source: Literal["local", "deepseek"]
) -> GeneratedInbound:
    cert = _require_certificate(context)
    password = secrets.token_urlsafe(24)
    client = _common_client(_email(remark))
    client.update({"auth": password})
    stream = {
        "network": "hysteria",
        "security": "tls",
        "hysteriaSettings": {"version": 2, "udpIdleTimeout": 60},
        "tlsSettings": _tls_settings(cert, hysteria=True),
    }
    return GeneratedInbound(
        preset="hysteria2",
        protocol="hysteria",
        port=port,
        remark=remark,
        settings={"version": 2, "clients": [client]},
        stream_settings=stream,
        sniffing=_sniffing(),
        source=source,
        notes=[
            "Hysteria2 需要 3x-ui 3.4+，并使用 UDP；请确认防火墙放行该端口。",
            f"TLS 域名：{cert.domain}",
        ],
    )


def _choose_port(requested: int | None, used_ports: set[int]) -> int:
    if requested is not None:
        if not 1 <= requested <= 65535:
            raise ValidationError("端口必须在 1-65535 之间")
        if requested in used_ports:
            raise ValidationError(f"端口 {requested} 已被占用，请换一个端口或留空自动分配")
        return requested
    random = secrets.SystemRandom()
    for _ in range(200):
        candidate = random.randint(20000, 60999)
        if candidate not in used_ports:
            return candidate
    raise ValidationError("无法自动分配空闲端口，请手动指定")


def _choose_remark(requested: str | None, preset: str, used: set[str]) -> str:
    base = (requested or f"{preset}-{secrets.token_hex(3)}").strip()
    if not base:
        raise ValidationError("备注不能为空")
    if len(base) > 120:
        raise ValidationError("备注不能超过 120 个字符")
    candidate = base
    for _ in range(20):
        if candidate not in used:
            return candidate
        candidate = f"{base[:110]}-{secrets.token_hex(3)}"
    raise ValidationError("无法生成唯一备注，请手动指定")


def _local_prompt_match(prompt: str) -> str | None:
    text = prompt.lower()
    if "anytls" in text or "tuic" in text:
        raise ValidationError(
            "当前 3x-ui 面板不支持 AnyTLS/TUIC；AnyTLS 需要 S-UI 或 sing-box，TUIC 需要 3x-ui 3.11+ 或 sing-box。"
        )
    if "reality" in text:
        return "vless-reality"
    if "hysteria" in text or "hy2" in text:
        return "hysteria2"
    if "trojan" in text:
        return "trojan-grpc-tls"
    if "shadowsocks" in text or re.search(r"\bss\b", text):
        return "shadowsocks"
    if "vmess" in text:
        return "vmess-ws-tls"
    if "vless" in text:
        if re.search(r"\b(?:ws|websocket)\b", text) or "cdn" in text:
            return "vless-ws-tls"
        return "vless-reality"
    return None


def _deepseek_plan(
    deepseek: DeepSeekConfig,
    prompt: str,
    *,
    reality_default_sni: str | None = None,
) -> AiPlan:
    if not deepseek.configured:
        raise AiUnavailableError(
            "未配置 DeepSeek API Key；请在系统设置中保存 API Key，本地模板仍可使用。"
        )
    system_prompt = (
        "你是代理节点模板规划器。你只能从下列 preset 中选择一个，不能输出命令、脚本、"
        "凭据、SSH 参数或任意 3x-ui JSON。只返回 JSON 对象："
        '{"preset":"模板 id 或 null","remark":"可选备注","port":可选端口或 null,'
        '"sni":"可选伪装域名或 null","reason":"无法满足时的简短原因"}。'
        "可用模板："
        + "；".join(f"{item.id}={item.description}" for item in PRESETS)
        + "。AnyTLS 和 TUIC 不在可用模板中；用户要求这些协议时 preset 返回 null，并在 reason 说明需要 S-UI/sing-box。"
        + (
            f"Reality 的 sni 优先使用项目混淆网页域名 {reality_default_sni}；"
            if reality_default_sni
            else "Reality 的 sni 必须选择与 Xray Reality 兼容的站点，"
            "优先 www.apple.com、www.bing.com、www.amd.com；"
        )
        + "不要使用 microsoft.com 域名。"
    )
    plan_payload = chat_completion_json(
        deepseek,
        system_prompt=system_prompt,
        user_prompt=prompt,
    )

    preset = str(plan_payload.get("preset") or "").strip() or None
    if preset is not None and preset not in _PRESET_BY_ID:
        raise AiProviderError("DeepSeek 选择了不受支持的模板，未执行任何变更")
    port_value = plan_payload.get("port")
    try:
        port = int(port_value) if port_value is not None and str(port_value).strip() else None
    except (TypeError, ValueError):
        port = None
    remark_value = plan_payload.get("remark")
    sni_value = plan_payload.get("sni")
    reason_value = plan_payload.get("reason")
    return AiPlan(
        preset=preset,
        remark=str(remark_value).strip()[:120] if remark_value else None,
        port=port,
        sni=str(sni_value).strip() if sni_value else None,
        reason=str(reason_value).strip()[:300] if reason_value else None,
    )


def plan_inbound(
    *,
    deepseek: DeepSeekConfig,
    preset: str,
    prompt: str | None,
    remark: str | None,
    port: int | None,
    sni: str | None,
    context: GeneratorContext,
) -> GeneratedInbound:
    """解析模板并构造入站参数；AI 只参与选择模板和少量文本参数。"""

    source: Literal["local", "deepseek"] = "local"
    selected = (preset or "auto").strip()
    prompt_text = (prompt or "").strip()
    if prompt_text and any(token in prompt_text.lower() for token in ("anytls", "tuic")):
        raise ValidationError(
            "当前 3x-ui 面板不提供 AnyTLS/TUIC 入站，不能一键生成该协议。"
        )

    if selected in _PRESET_BY_ID:
        pass
    elif selected in {"auto", "ai"}:
        if selected == "auto" and not prompt_text:
            selected = "vless-reality"
            local_match = "vless-reality"
        else:
            local_match = (
                _local_prompt_match(prompt_text) if selected == "auto" and prompt_text else None
            )
        if local_match:
            selected = local_match
            parsed_port, parsed_sni = parse_local_overrides(prompt_text)
            port = port if port is not None else parsed_port
            sni = sni or parsed_sni
        else:
            if context.reality_default_sni:
                plan = _deepseek_plan(
                    deepseek,
                    prompt_text,
                    reality_default_sni=context.reality_default_sni,
                )
            else:
                plan = _deepseek_plan(deepseek, prompt_text)
            source = "deepseek"
            if plan.preset is None:
                raise ValidationError(plan.reason or "DeepSeek 无法将需求映射到当前支持的模板")
            selected = plan.preset
            remark = remark or plan.remark
            port = port if port is not None else plan.port
            sni = sni or plan.sni
    elif selected in {item["id"] for item in UNSUPPORTED_PRESETS}:
        label = next(
            (item["label"] for item in UNSUPPORTED_PRESETS if item["id"] == selected),
            selected,
        )
        raise ValidationError(
            f"3x-ui/Xray 不支持 {label}；需要 S-UI 或 sing-box 适配器。"
        )
    else:
        raise ValidationError("未知的一键生成模板")

    spec = _PRESET_BY_ID[selected]
    resolved_port = _choose_port(port, context.used_ports)
    resolved_remark = _choose_remark(remark, selected, context.used_remarks)
    builders = {
        "vless-reality": lambda: _build_reality(
            port=resolved_port,
            remark=resolved_remark,
            sni=sni,
            context=context,
            source=source,
        ),
        "vless-ws-tls": lambda: _build_vless_ws(
            port=resolved_port, remark=resolved_remark, context=context, source=source
        ),
        "vmess-ws-tls": lambda: _build_vmess_ws(
            port=resolved_port, remark=resolved_remark, context=context, source=source
        ),
        "trojan-grpc-tls": lambda: _build_trojan_grpc(
            port=resolved_port, remark=resolved_remark, context=context, source=source
        ),
        "shadowsocks": lambda: _build_shadowsocks(
            port=resolved_port, remark=resolved_remark, source=source
        ),
        "hysteria2": lambda: _build_hysteria2(
            port=resolved_port, remark=resolved_remark, context=context, source=source
        ),
    }
    result = builders[spec.id]()
    logger.info(
        "生成节点模板：preset=%s protocol=%s port=%s source=%s",
        result.preset,
        result.protocol,
        result.port,
        result.source,
    )
    return result


def parse_local_overrides(prompt: str) -> tuple[int | None, str | None]:
    """从本地自然语言中提取端口和 SNI，未命中时返回 None。"""

    port_match = _PORT_RE.search(prompt)
    sni_match = _SNI_RE.search(prompt)
    port = int(port_match.group(1)) if port_match else None
    if port is not None and not 1 <= port <= 65535:
        port = None
    return port, sni_match.group(1).lower() if sni_match else None

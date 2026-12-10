"""S-UI / sing-box 一键生成节点模板。

与 3x-ui 生成器不同，S-UI 把客户端凭据、TLS 配置和入站分开保存：

* ``tls`` 记录保存服务端证书与客户端 TLS 参数；
* ``clients`` 保存每个客户端在各协议下的凭据；
* ``inbounds`` 通过 ``tls_id`` 引用 TLS，并通过 ``initUsers`` 绑定客户端。

本模块只负责构造受控模板和随机凭据，不直接访问 SSH 或面板。
"""

from __future__ import annotations

import base64
import logging
import re
import secrets
import uuid
from dataclasses import dataclass, field, replace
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

AiUnavailableError = DeepSeekUnavailableError
AiProviderError = DeepSeekProviderError

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)
_PORT_RE = re.compile(r"(?:端口|port)\s*[:：]?\s*(\d{2,5})", re.IGNORECASE)
_SNI_RE = re.compile(
    r"(?:sni|伪装(?:域名)?|serverName)\s*[:：]?\s*([A-Za-z0-9.-]+\.[A-Za-z]{2,63})",
    re.IGNORECASE,
)

_REALITY_DEFAULT_SNI = "www.apple.com"
_REALITY_BLOCKED_SUFFIXES = (".microsoft.com",)
_REALITY_BLOCKED_EXACT = {"microsoft.com"}

DEFAULT_ANYTLS_PADDING = [
    "stop=8",
    "0=30-30",
    "1=100-400",
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
    "3=9-9,500-1000",
    "4=500-1000",
    "5=500-1000",
    "6=500-1000",
    "7=500-1000",
]

# Cloudflare 代理支持回源的 HTTPS 端口；客户端与源站使用同一端口号。
CDN_HTTPS_PORTS: tuple[int, ...] = (8443, 2053, 2083, 2087, 2096, 443)


@dataclass(frozen=True)
class SuiPresetSpec:
    id: str
    label: str
    protocol: str
    transport: str
    security: str
    description: str
    tls_mode: Literal["tls", "reality", "none"]


PRESETS: tuple[SuiPresetSpec, ...] = (
    SuiPresetSpec(
        "anytls",
        "AnyTLS",
        "anytls",
        "tcp",
        "tls",
        "S-UI 原生 AnyTLS，自动生成客户端密码并复用现有 TLS 证书。",
        "tls",
    ),
    SuiPresetSpec(
        "hysteria2",
        "Hysteria2",
        "hysteria2",
        "quic",
        "tls",
        "生成 Hysteria2 UDP 节点，自动绑定证书并使用 h3 ALPN。",
        "tls",
    ),
    SuiPresetSpec(
        "tuic",
        "TUIC v5",
        "tuic",
        "quic",
        "tls",
        "生成 TUIC v5 UDP 节点，自动创建 UUID、密码和 TLS 绑定。",
        "tls",
    ),
    SuiPresetSpec(
        "vless-reality",
        "VLESS Reality",
        "vless",
        "tcp",
        "reality",
        "自动生成 Reality 密钥和 Short ID，无需证书文件。",
        "reality",
    ),
    SuiPresetSpec(
        "vless-ws-tls",
        "VLESS WebSocket TLS",
        "vless",
        "ws",
        "tls",
        "生成带随机 WebSocket 路径的 VLESS TLS 节点，适合 CDN 或反代。",
        "tls",
    ),
    SuiPresetSpec(
        "vless-ws-cdn",
        "VLESS WS + Cloudflare CDN",
        "vless",
        "ws",
        "tls",
        "生成可套 Cloudflare 的 VLESS WebSocket 节点：客户端连接 CDN 域名，"
        "源站监听 Cloudflare 支持的 HTTPS 端口。",
        "tls",
    ),
    SuiPresetSpec(
        "shadowsocks",
        "Shadowsocks",
        "shadowsocks",
        "tcp",
        "none",
        "生成 Shadowsocks AEAD 节点，不依赖 TLS 证书。",
        "none",
    ),
)

_PRESET_BY_ID = {item.id: item for item in PRESETS}


@dataclass(frozen=True)
class GeneratedSuiNode:
    preset: str
    protocol: str
    port: int
    remark: str
    tls_mode: Literal["tls", "reality", "none"]
    sni: str | None
    client_name: str
    client_config: dict[str, Any]
    inbound_options: dict[str, Any]
    source: Literal["local", "deepseek"]
    notes: list[str] = field(default_factory=list)
    cdn: bool = False
    reality_port: int = 443


@dataclass(frozen=True)
class AiPlan:
    preset: str | None = None
    remark: str | None = None
    port: int | None = None
    sni: str | None = None
    reason: str | None = None


def generator_options(deepseek: DeepSeekConfig) -> dict[str, Any]:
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
        ],
        "ai_configured": deepseek.configured,
        "ai_model": deepseek.model,
    }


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


def _choose_cdn_port(requested: int | None, used_ports: set[int]) -> int:
    if requested is not None:
        if requested not in CDN_HTTPS_PORTS:
            allowed = "/".join(str(item) for item in CDN_HTTPS_PORTS)
            raise ValidationError(
                f"Cloudflare CDN 模板只支持 {allowed} 这些 HTTPS 回源端口"
            )
        if requested in used_ports:
            raise ValidationError(f"端口 {requested} 已被占用，请换一个端口或留空自动分配")
        return requested
    for candidate in CDN_HTTPS_PORTS:
        if candidate not in used_ports:
            return candidate
    raise ValidationError("Cloudflare 回源端口均已被占用，请先释放 8443/2053/2083/2087/2096/443")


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


def _clean_reality_sni(value: str | None) -> str:
    candidate = (value or _REALITY_DEFAULT_SNI).strip().lower().rstrip(".")
    if not candidate or not _DOMAIN_RE.match(candidate):
        raise ValidationError("SNI/伪装域名格式不正确，例如 www.apple.com")
    if candidate in _REALITY_BLOCKED_EXACT or candidate.endswith(_REALITY_BLOCKED_SUFFIXES):
        raise ValidationError(
            "该伪装域名与 Reality 握手不兼容，请改用 www.apple.com、www.bing.com 或 www.amd.com"
        )
    return candidate


def _client_name(preset: str) -> str:
    return f"proxyhub-{preset}-{secrets.token_hex(5)}"


def _node_name(remark: str) -> str:
    return remark[:120]


def _local_match(prompt: str) -> str | None:
    text = prompt.lower()
    if "cloudflare" in text or re.search(r"\bcdn\b", text):
        return "vless-ws-cdn"
    if "anytls" in text:
        return "anytls"
    if "tuic" in text:
        return "tuic"
    if "hysteria" in text or "hy2" in text:
        return "hysteria2"
    if "reality" in text:
        return "vless-reality"
    if "shadowsocks" in text or re.search(r"\bss\b", text):
        return "shadowsocks"
    if "vless" in text:
        if re.search(r"\b(?:ws|websocket)\b", text) or "cdn" in text:
            return "vless-ws-tls"
        return "vless-reality"
    if re.search(r"\b(?:ws|websocket)\b", text):
        return "vless-ws-tls"
    return None


def _parse_local_overrides(prompt: str) -> tuple[int | None, str | None]:
    port_match = _PORT_RE.search(prompt)
    sni_match = _SNI_RE.search(prompt)
    port = int(port_match.group(1)) if port_match else None
    if port is not None and not 1 <= port <= 65535:
        port = None
    return port, sni_match.group(1).lower() if sni_match else None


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
        "你是 S-UI/sing-box 代理节点模板规划器。你只能从下列 preset 中选择一个，"
        "不能输出命令、脚本、凭据、SSH 参数或任意面板 JSON。只返回 JSON 对象："
        '{"preset":"模板 id 或 null","remark":"可选备注","port":可选端口或 null,'
        '"sni":"可选 Reality 伪装域名或 null","reason":"无法满足时的简短原因"}。'
        "可用模板："
        + "；".join(f"{item.id}={item.description}" for item in PRESETS)
        + "。"
        + (
            f"Reality 的 sni 优先使用项目混淆网页域名 {reality_default_sni}，"
            if reality_default_sni
            else "Reality 的 sni 优先使用 www.apple.com、www.bing.com、www.amd.com，"
        )
        + "不要使用 microsoft.com 域名。"
    )
    payload = chat_completion_json(
        deepseek,
        system_prompt=system_prompt,
        user_prompt=prompt,
    )
    preset = str(payload.get("preset") or "").strip() or None
    if preset is not None and preset not in _PRESET_BY_ID:
        raise AiProviderError("DeepSeek 选择了不受支持的 S-UI 模板，未执行任何变更")
    port_value = payload.get("port")
    try:
        port = int(port_value) if port_value is not None and str(port_value).strip() else None
    except (TypeError, ValueError):
        port = None
    remark = payload.get("remark")
    sni = payload.get("sni")
    reason = payload.get("reason")
    return AiPlan(
        preset=preset,
        remark=str(remark).strip()[:120] if remark else None,
        port=port,
        sni=str(sni).strip() if sni else None,
        reason=str(reason).strip()[:300] if reason else None,
    )


def plan_node(
    *,
    deepseek: DeepSeekConfig,
    preset: str,
    prompt: str | None,
    remark: str | None,
    port: int | None,
    sni: str | None,
    used_ports: set[int],
    used_remarks: set[str],
    tls_available: bool,
    reality_default_sni: str | None = None,
    reality_target_port: int = 443,
) -> GeneratedSuiNode:
    source: Literal["local", "deepseek"] = "local"
    selected = (preset or "auto").strip()
    prompt_text = (prompt or "").strip()

    if selected in _PRESET_BY_ID:
        pass
    elif selected in {"auto", "ai"}:
        if selected == "auto" and not prompt_text:
            selected = "anytls" if tls_available else "shadowsocks"
            local_match = selected
        else:
            local_match = (
                _local_match(prompt_text) if selected == "auto" and prompt_text else None
            )
        if local_match:
            selected = local_match
            parsed_port, parsed_sni = _parse_local_overrides(prompt_text)
            port = port if port is not None else parsed_port
            sni = sni or parsed_sni
        else:
            if reality_default_sni:
                plan = _deepseek_plan(
                    deepseek,
                    prompt_text,
                    reality_default_sni=reality_default_sni,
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
    else:
        raise ValidationError("未知的 S-UI 一键生成模板")

    spec = _PRESET_BY_ID[selected]
    if spec.tls_mode in {"tls", "reality"} and spec.tls_mode == "tls" and not tls_available:
        raise ValidationError(
            "该模板需要 TLS 证书，但 S-UI 中没有可用 TLS 配置，"
            "也没有可复用的共享证书；请先在 S-UI 添加 TLS，或为服务器上传证书。"
            "如果服务器上已有证书，请填写面板域名或在生成时指定 SNI。"
        )

    if spec.id == "vless-ws-cdn":
        resolved_port = _choose_cdn_port(port, used_ports)
    else:
        resolved_port = _choose_port(port, used_ports)
    resolved_remark = _choose_remark(remark, spec.id, used_remarks)
    resolved_sni = (
        _clean_reality_sni(sni or reality_default_sni)
        if spec.tls_mode == "reality"
        else None
    )
    if spec.tls_mode == "reality" and reality_default_sni and reality_target_port != 443:
        if resolved_sni != _clean_reality_sni(reality_default_sni):
            raise ValidationError(
                "服务器已部署混淆网页；Reality SNI 必须使用该站点域名，"
                "不能继续指定其他大厂域名"
            )
    client_name = _client_name(spec.id)
    note: list[str] = []

    if spec.id == "anytls":
        password = secrets.token_urlsafe(24)
        client_config = {"anytls": {"name": client_name, "password": password}}
        inbound_options = {"padding_scheme": list(DEFAULT_ANYTLS_PADDING)}
        note.append("AnyTLS 已生成随机客户端密码并复用面板 TLS。")
    elif spec.id == "hysteria2":
        password = secrets.token_urlsafe(24)
        client_config = {"hysteria2": {"name": client_name, "password": password}}
        inbound_options = {"up_mbps": 100, "down_mbps": 100}
        note.append("Hysteria2 使用 UDP；请确认防火墙已放行该端口。")
    elif spec.id == "tuic":
        password = secrets.token_urlsafe(24)
        client_config = {
            "tuic": {"name": client_name, "uuid": str(uuid.uuid4()), "password": password}
        }
        inbound_options = {"congestion_control": "bbr"}
        note.append("TUIC 使用 UDP；请确认防火墙已放行该端口。")
    elif spec.id == "vless-reality":
        client_config = {
            "vless": {
                "name": client_name,
                "uuid": str(uuid.uuid4()),
                "flow": "xtls-rprx-vision",
            }
        }
        inbound_options = {"transport": {}}
        note.append(f"Reality 伪装目标：{resolved_sni}")
    elif spec.id == "vless-ws-tls":
        path = f"/{secrets.token_urlsafe(12).replace('-', '').replace('_', '')}"
        client_config = {"vless": {"name": client_name, "uuid": str(uuid.uuid4())}}
        inbound_options = {"transport": {"type": "ws", "path": path}}
        note.append(f"WebSocket 路径：{path}")
    elif spec.id == "vless-ws-cdn":
        path = f"/{secrets.token_urlsafe(12).replace('-', '').replace('_', '')}"
        client_config = {"vless": {"name": client_name, "uuid": str(uuid.uuid4())}}
        inbound_options = {"transport": {"type": "ws", "path": path}}
        note.append(f"WebSocket 路径：{path}")
        note.append(
            f"Cloudflare CDN：源站监听 {resolved_port}，客户端连接 CDN 域名同端口；"
            "请在 Cloudflare 中开启小黄云并使用 Full (strict) SSL。"
        )
    else:
        method = "aes-256-gcm"
        password = secrets.token_urlsafe(24)
        client_config = {"shadowsocks": {"name": client_name, "password": password}}
        inbound_options = {"method": method, "managed": False}
        note.append("Shadowsocks 使用 AEAD aes-256-gcm。")

    result = GeneratedSuiNode(
        preset=spec.id,
        protocol=spec.protocol,
        port=resolved_port,
        remark=_node_name(resolved_remark),
        tls_mode=spec.tls_mode,
        sni=resolved_sni,
        client_name=client_name,
        client_config=client_config,
        inbound_options=inbound_options,
        source=source,
        notes=note,
        cdn=spec.id == "vless-ws-cdn",
        reality_port=reality_target_port,
    )
    logger.info(
        "生成 S-UI 节点模板：preset=%s protocol=%s port=%s source=%s",
        result.preset,
        result.protocol,
        result.port,
        result.source,
    )
    return result


def with_tls_domain(plan: GeneratedSuiNode, domain: str) -> GeneratedSuiNode:
    if plan.tls_mode != "tls":
        return plan
    return replace(plan, sni=domain.strip().lower().rstrip("."))


def _json_object(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    return {}


def _entry_parts(entry: Any) -> tuple[int, dict[str, Any], dict[str, Any]]:
    if isinstance(entry, dict):
        return (
            int(entry.get("id") or 0),
            _json_object(entry.get("server")),
            _json_object(entry.get("client")),
        )
    return (
        int(getattr(entry, "id", 0) or 0),
        _json_object(getattr(entry, "server", {})),
        _json_object(getattr(entry, "client", {})),
    )


def _entry_name(entry: Any) -> str:
    if isinstance(entry, dict):
        return str(entry.get("name") or "")
    return str(getattr(entry, "name", "") or "")


def find_reusable_tls(
    entries: list[Any],
    *,
    mode: Literal["tls", "reality"],
    sni: str | None = None,
    alpn: list[str] | None = None,
    reality_port: int | None = None,
) -> Any | None:
    required_alpn = {
        str(item).strip().lower() for item in (alpn or []) if str(item).strip()
    }
    for entry in entries:
        entry_id, server, _client = _entry_parts(entry)
        if entry_id <= 0:
            continue
        reality = _json_object(server.get("reality"))
        reality_enabled = bool(reality.get("enabled"))
        if mode == "reality":
            handshake = _json_object(reality.get("handshake"))
            server_matches = str(
                handshake.get("server") or ""
            ).lower().rstrip(".") == (sni or "").lower().rstrip(".")
            port_matches = reality_port is None or int(
                handshake.get("server_port") or 443
            ) == reality_port
            if reality_enabled and server_matches and port_matches:
                return entry
            continue
        if reality_enabled:
            continue
        has_cert = bool(
            (server.get("certificate_path") and server.get("key_path"))
            or (server.get("certificate") and server.get("key"))
            or server.get("certificate_provider")
        )
        if not has_cert:
            continue
        configured_alpn = {
            str(item).strip().lower()
            for item in (
                server.get("alpn") if isinstance(server.get("alpn"), list) else []
            )
            if str(item).strip()
        }
        if required_alpn:
            if not configured_alpn:
                # 空 ALPN 的记录不能保证 QUIC 的 h3 握手可用；
                # 对 TCP+TLS 则允许，客户端可以不发送 ALPN。
                if "h3" in required_alpn:
                    continue
            elif not required_alpn.issubset(configured_alpn):
                continue
        return entry
    return None


def tls_entry_domain(entry: Any) -> str:
    _entry_id, server, _client = _entry_parts(entry)
    return str(server.get("server_name") or "").strip().lower().rstrip(".")


def build_managed_tls_payload(
    *, domain: str, cert_path: str, key_path: str, alpn: list[str]
) -> dict[str, Any]:
    name = f"ProxyHub TLS {domain}"[:120]
    server = {
        "enabled": True,
        "server_name": domain,
        "alpn": list(alpn),
        "certificate_path": cert_path,
        "key_path": key_path,
    }
    client = {
        "enabled": True,
        "server_name": domain,
        "alpn": list(alpn),
    }
    return {"name": name, "server": server, "client": client}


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


def build_reality_tls_payload(*, sni: str, server_port: int = 443) -> dict[str, Any]:
    if not 1 <= server_port <= 65535:
        raise ValidationError("Reality 回落端口必须在 1-65535 之间")
    private_key, public_key = _x25519_pair()
    short_id = secrets.token_hex(4)
    name = f"ProxyHub Reality {sni}"[:120]
    server = {
        "enabled": True,
        "server_name": sni,
        "reality": {
            "enabled": True,
            "handshake": {"server": sni, "server_port": server_port},
            "private_key": private_key,
            "short_id": [short_id],
        },
    }
    client = {
        "enabled": True,
        "server_name": sni,
        "reality": {"enabled": True, "public_key": public_key, "short_id": short_id},
        "utls": {"enabled": True, "fingerprint": "chrome"},
    }
    return {"name": name, "server": server, "client": client}


def alpn_for(plan: GeneratedSuiNode) -> list[str]:
    if plan.protocol in {"hysteria2", "tuic"}:
        return ["h3"]
    return ["h2", "http/1.1"]


def build_client_payload(plan: GeneratedSuiNode) -> dict[str, Any]:
    return {
        "enable": True,
        "name": plan.client_name,
        "config": plan.client_config,
        "inbounds": [],
        "links": [],
        "volume": 0,
        "expiry": 0,
        "up": 0,
        "down": 0,
        "desc": "",
        "group": "",
        "remark": "",
        "delayStart": False,
        "autoReset": False,
        "resetDays": 0,
        "nextReset": 0,
        "totalUp": 0,
        "totalDown": 0,
    }


def build_inbound_payload(
    plan: GeneratedSuiNode,
    *,
    tls_id: int,
    server_host: str,
) -> dict[str, Any]:
    address: dict[str, Any] = {
        "server": server_host,
        "server_port": plan.port,
        "remark": "",
    }
    if plan.tls_mode in {"tls", "reality"}:
        address["tls"] = {"enabled": True, "insecure": False}
        if plan.sni:
            address["tls"]["server_name"] = plan.sni
    if plan.cdn and plan.sni:
        # CDN 节点的客户端地址必须是 Cloudflare 上的域名，而不是源站 IP。
        address["server"] = plan.sni
    payload: dict[str, Any] = {
        "type": plan.protocol,
        "tag": plan.remark,
        "listen": "::",
        "listen_port": plan.port,
        "tls_id": tls_id,
        "addrs": [address],
        "out_json": {},
    }
    payload.update(plan.inbound_options)
    return payload

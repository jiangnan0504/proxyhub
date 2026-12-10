"""读取证书公开元数据（X.509）。

这里只读取证书与私钥路径及证书公开信息，不读取或返回私钥内容。
既支持扫描 3x-ui 面板当前证书，也支持读取统一证书目录中的文件。
"""

from __future__ import annotations

import logging
import re
import shlex
from dataclasses import dataclass
from datetime import datetime, timezone

from app.services.vps.errors import PanelApiError, PanelUnavailableError
from app.services.vps.ssh import SshSession

logger = logging.getLogger(__name__)

_CERT_LINE_RE = re.compile(r"^\s*cert:\s*(\S.*?)\s*$", re.MULTILINE | re.IGNORECASE)
_KEY_LINE_RE = re.compile(r"^\s*key:\s*(\S.*?)\s*$", re.MULTILINE | re.IGNORECASE)
_CN_RE = re.compile(r"(?:^|,\s*)CN\s*=\s*([^,]+)", re.IGNORECASE)
_SAN_DNS_RE = re.compile(r"DNS:([^,\s]+)", re.IGNORECASE)
_SAN_IP_RE = re.compile(r"IP Address:([^,\s]+)", re.IGNORECASE)

# ProxyHub 统一证书目录、acme.sh 工作目录和 Certbot 目录都可能存放现成证书。
# 重新部署后数据库可能丢失证书登记，但文件仍在服务器上，因此生成节点时
# 需要能够重新发现并复用这些证书。
CERT_SEARCH_ROOTS = (
    "/etc/proxyhub/certs",
    "/opt/proxyhub/acme/home",
    "/etc/letsencrypt/live",
)

_DISCOVER_SCRIPT = r"""
for root in __ROOTS__; do
  [ -d "$root" ] || continue
  find "$root" -maxdepth 4 -type f \
    \( -name 'fullchain.pem' -o -name 'fullchain.cer' -o -name 'cert.pem' \) \
    2>/dev/null | while IFS= read -r cert; do
    dir=${cert%/*}
    stem=${cert##*/}
    stem=${stem%.*}
    key=""
    for candidate in "$dir/privkey.pem" "$dir/key.pem" "$dir/$stem.key"; do
      if [ -r "$candidate" ]; then key="$candidate"; break; fi
    done
    if [ -z "$key" ]; then
      for candidate in "$dir"/*.key; do
        if [ -r "$candidate" ]; then key="$candidate"; break; fi
      done
    fi
    if [ -n "$key" ]; then printf '%s|%s\n' "$cert" "$key"; fi
  done
done | head -n 20
""".replace("__ROOTS__", " ".join(CERT_SEARCH_ROOTS)).strip()


@dataclass(frozen=True)
class ScannedCertificate:
    cert_path: str
    key_path: str
    domain: str
    issuer: str | None
    not_before: datetime | None
    not_after: datetime
    fingerprint: str | None


def _safe_remote_path(value: str) -> str:
    path = value.strip()
    if (
        not path.startswith("/")
        or ".." in path.split("/")
        or len(path) > 512
        or any(char in path for char in ("\x00", "\r", "\n"))
    ):
        raise PanelApiError("面板返回了不安全的证书路径")
    return path


def _parse_paths(output: str) -> tuple[str, str] | None:
    cert_match = _CERT_LINE_RE.search(output)
    key_match = _KEY_LINE_RE.search(output)
    if cert_match is None or key_match is None:
        return None
    return _safe_remote_path(cert_match.group(1)), _safe_remote_path(key_match.group(1))


def _parse_openssl_date(value: str) -> datetime | None:
    normalized = " ".join(value.split())
    for fmt in ("%b %d %H:%M:%S %Y GMT", "%b %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(normalized, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _parse_fields(output: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for raw_line in output.splitlines():
        key, separator, value = raw_line.partition("=")
        if not separator:
            continue
        normalized = key.strip().lower()
        if normalized in {
            "subject",
            "issuer",
            "notbefore",
            "notafter",
            "sha256 fingerprint",
        }:
            fields[normalized] = value.strip()
    return fields


def _certificate_domain(subject: str, san_output: str) -> str | None:
    cn_match = _CN_RE.search(subject)
    if cn_match is not None:
        candidate = cn_match.group(1).strip()
        if candidate:
            return candidate.rstrip(".")

    for pattern in (_SAN_DNS_RE, _SAN_IP_RE):
        match = pattern.search(san_output)
        if match is not None:
            candidate = match.group(1).strip().rstrip(".")
            if candidate:
                return candidate
    return None


def read_certificate_file(
    session: SshSession,
    cert_path: str,
    key_path: str = "",
    *,
    domain_hint: str = "",
) -> ScannedCertificate:
    """读取指定证书文件的公开元数据；不读取私钥内容。"""

    cert_path = _safe_remote_path(cert_path)
    key_path = _safe_remote_path(key_path) if key_path else ""
    quoted_cert = shlex.quote(cert_path)
    quoted_key = shlex.quote(key_path) if key_path else ""

    if key_path:
        readable = session.run(f"test -r {quoted_cert} && test -r {quoted_key}", timeout=30)
    else:
        readable = session.run(f"test -r {quoted_cert}", timeout=30)
    if readable.exit_code != 0:
        raise PanelUnavailableError("证书或私钥文件不存在，或当前 SSH 用户无权读取")

    metadata = session.run(
        f"openssl x509 -in {quoted_cert} -noout -subject -issuer -dates "
        "-fingerprint -sha256 2>&1",
        timeout=30,
    )
    if metadata.exit_code != 0:
        detail = (metadata.stderr or metadata.stdout).strip()[:200]
        raise PanelApiError(f"无法解析证书：{detail or 'openssl 执行失败'}")

    san = session.run(
        f"openssl x509 -in {quoted_cert} -noout -ext subjectAltName 2>/dev/null || true",
        timeout=30,
    )
    fields = _parse_fields(metadata.stdout)
    domain = _certificate_domain(fields.get("subject", ""), san.stdout) or domain_hint.strip()
    if not domain or len(domain) > 255 or any(char.isspace() for char in domain):
        raise PanelApiError("无法从证书中解析有效域名")

    not_after = _parse_openssl_date(fields.get("notafter", ""))
    if not_after is None:
        raise PanelApiError("无法解析证书到期时间")

    issuer = fields.get("issuer") or None
    fingerprint = fields.get("sha256 fingerprint") or None
    return ScannedCertificate(
        cert_path=cert_path,
        key_path=key_path,
        domain=domain,
        issuer=issuer[:255] if issuer else None,
        not_before=_parse_openssl_date(fields.get("notbefore", "")),
        not_after=not_after,
        fingerprint=fingerprint[:128] if fingerprint else None,
    )


def scan_xui_certificate(session: SshSession) -> ScannedCertificate:
    """读取 3x-ui 当前证书配置并解析证书公开元数据。"""

    result = session.run("/usr/local/x-ui/x-ui setting -getCert 2>&1", timeout=30)
    paths = _parse_paths(result.stdout)
    if paths is None:
        result = session.run("x-ui setting -getCert 2>&1", timeout=30)
        paths = _parse_paths(result.stdout)
    if paths is None:
        detail = (result.stderr or result.stdout).strip()[:200]
        raise PanelUnavailableError(
            "未检测到面板证书配置"
            + (f"：{detail}" if detail else "，请确认 3x-ui 版本支持 setting -getCert")
        )

    cert_path, key_path = paths
    return read_certificate_file(session, cert_path, key_path)


def discover_certificates(session: SshSession) -> list[ScannedCertificate]:
    """扫描服务器上已有的证书，返回去重后的公开元数据。

    支持 ProxyHub 统一证书目录、acme.sh 工作目录和 Certbot 目录。
    私钥内容不会被读取或返回；同一域名只保留第一个可解析的证书，
    目录顺序保证优先使用 ProxyHub 的统一证书目录。
    """

    result = session.run(_DISCOVER_SCRIPT, timeout=60)
    if not result.stdout.strip():
        return []

    discovered: list[ScannedCertificate] = []
    seen_paths: set[tuple[str, str]] = set()
    seen_domains: set[str] = set()
    for line in result.stdout.splitlines():
        cert_path, separator, key_path = line.strip().partition("|")
        if not separator or not cert_path or not key_path:
            continue
        pair = (cert_path, key_path)
        if pair in seen_paths:
            continue
        seen_paths.add(pair)
        try:
            scanned = read_certificate_file(session, cert_path, key_path)
        except (PanelApiError, PanelUnavailableError) as exc:
            logger.info("跳过无法解析的证书 %s：%s", cert_path, exc)
            continue
        domain = scanned.domain.strip().lower().rstrip(".")
        if domain in seen_domains:
            continue
        seen_domains.add(domain)
        discovered.append(scanned)
    return discovered

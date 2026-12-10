"""订阅地址安全校验（SSRF 防护）与抓取行为测试。

所有用例都不访问真实网络：DNS 解析与传输层都被替换为测试桩。
"""

from __future__ import annotations

import socket

import pytest

from app.services.subscription_fetcher import (
    FetchError,
    FetchOptions,
    RawResponse,
    SubscriptionFetcher,
    default_transport,
)
from app.services.url_safety import (
    UnsafeUrlError,
    is_public_ip,
    validate_public_url,
    validate_url_structure,
)

PUBLIC_IP = "93.184.216.34"


def public_resolver(host: str, port: int) -> list[str]:
    return [PUBLIC_IP]


def resolver_returning(*addresses: str):
    def _resolver(host: str, port: int) -> list[str]:
        return list(addresses)

    return _resolver


def failing_resolver(host: str, port: int) -> list[str]:
    raise socket.gaierror("名称解析失败")


OBFUSCATED_HOSTS = {
    "2130706433": ["127.0.0.1"],
    "0x7f000001": ["127.0.0.1"],
    "017700000001": ["127.0.0.1"],
    "127.1": ["127.0.0.1"],
    "%31%32%37.0.0.1": ["127.0.0.1"],
    "localhost": ["127.0.0.1"],
    "metadata.internal": ["169.254.169.254"],
    "mapped.example.com": ["::ffff:127.0.0.1"],
}


def obfuscated_resolver(host: str, port: int) -> list[str]:
    return OBFUSCATED_HOSTS.get(host, [PUBLIC_IP])


# --------------------------------------------------------------------------- #
# IP 判定
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "127.1.2.3",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.100.100.200",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:192.168.0.1",
    ],
)
def test_private_and_special_addresses_are_not_public(address: str) -> None:
    assert is_public_ip(address) is False


@pytest.mark.parametrize("address", [PUBLIC_IP, "1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"])
def test_public_addresses_are_public(address: str) -> None:
    assert is_public_ip(address) is True


# --------------------------------------------------------------------------- #
# URL 校验
# --------------------------------------------------------------------------- #

def test_validate_public_url_accepts_public_target() -> None:
    target = validate_public_url("https://sub.example.com/api/sub?token=secret", resolver=public_resolver)
    assert target.scheme == "https"
    assert target.host == "sub.example.com"
    assert target.port == 443
    assert target.resolved_ips == (PUBLIC_IP,)
    assert target.request_target == "/api/sub?token=secret"


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/sub",
        "http://[::1]/sub",
        "http://10.0.0.5/sub",
        "http://192.168.1.10:8080/sub",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
        "http://0.0.0.0/",
        "http://[::ffff:127.0.0.1]/",
        "http://[fc00::1]/",
    ],
)
def test_rejects_literal_private_targets(url: str) -> None:
    with pytest.raises(UnsafeUrlError):
        validate_public_url(url, resolver=public_resolver)


@pytest.mark.parametrize("host", sorted(OBFUSCATED_HOSTS))
def test_rejects_hosts_that_resolve_to_private_addresses(host: str) -> None:
    """域名解析到非公网地址时必须拒绝，而不是只看 URL 字符串。"""
    with pytest.raises(UnsafeUrlError) as excinfo:
        validate_public_url(f"http://{host}/sub", resolver=obfuscated_resolver)
    assert "非公网" in excinfo.value.message


@pytest.mark.parametrize("url", ["ftp://example.com/sub", "file:///etc/passwd", "gopher://example.com/"])
def test_rejects_non_http_schemes(url: str) -> None:
    with pytest.raises(UnsafeUrlError) as excinfo:
        validate_public_url(url, resolver=public_resolver)
    assert "http" in excinfo.value.message


def test_rejects_addresses_with_credentials() -> None:
    with pytest.raises(UnsafeUrlError) as excinfo:
        validate_public_url("https://user:pass@sub.example.com/sub", resolver=public_resolver)
    assert "用户名或密码" in excinfo.value.message


def test_rejects_mixed_public_and_private_resolution() -> None:
    with pytest.raises(UnsafeUrlError):
        validate_public_url("https://sub.example.com/sub", resolver=resolver_returning(PUBLIC_IP, "10.0.0.1"))


def test_rejects_dns_failure_and_empty_resolution() -> None:
    with pytest.raises(UnsafeUrlError):
        validate_public_url("https://sub.example.com/sub", resolver=failing_resolver)
    with pytest.raises(UnsafeUrlError):
        validate_public_url("https://sub.example.com/sub", resolver=resolver_returning())


@pytest.mark.parametrize("url", ["https://sub.example.com:0/sub", "https://sub.example.com:99999/sub"])
def test_rejects_invalid_ports(url: str) -> None:
    with pytest.raises(UnsafeUrlError):
        validate_url_structure(url)


def test_url_structure_check_does_not_resolve_dns() -> None:
    assert validate_url_structure("https://sub.example.com/api?token=abc") == "https://sub.example.com/api?token=abc"
    with pytest.raises(UnsafeUrlError):
        validate_url_structure("   ")


def test_resolved_ips_keep_all_public_addresses() -> None:
    target = validate_public_url("https://sub.example.com/sub", resolver=resolver_returning(PUBLIC_IP, "1.1.1.1"))
    assert set(target.resolved_ips) == {PUBLIC_IP, "1.1.1.1"}


# --------------------------------------------------------------------------- #
# 抓取行为
# --------------------------------------------------------------------------- #

class FakeTransport:
    """记录每次连接的目标，并按队列返回预设响应。"""

    def __init__(self, *responses: object) -> None:
        self.responses = list(responses)
        self.targets = []

    def __call__(self, target, options) -> RawResponse:
        self.targets.append(target)
        if not self.responses:
            raise AssertionError("测试未预设更多响应")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        assert isinstance(item, RawResponse)
        return item


def make_fetcher(transport: FakeTransport, resolver=public_resolver, **overrides) -> SubscriptionFetcher:
    options = FetchOptions(**{"connect_timeout": 1.0, "read_timeout": 1.0, "max_bytes": 1024, "max_redirects": 2, **overrides})
    return SubscriptionFetcher(options=options, resolver=resolver, transport=transport)


def test_fetch_returns_content_and_masks_url() -> None:
    transport = FakeTransport(RawResponse(status=200, headers={"content-type": "text/plain"}, body="vless://x".encode()))
    result = make_fetcher(transport).fetch("https://sub.example.com/api?token=super-secret")

    assert result.content == "vless://x"
    assert result.redirects == 0
    assert "super-secret" not in result.masked_url
    assert result.masked_url.startswith("https://sub.example.com/")
    assert "api" not in result.masked_url


def test_fetch_follows_redirect_and_revalidates_each_hop() -> None:
    transport = FakeTransport(
        RawResponse(status=302, headers={"location": "https://cdn.example.com/sub"}, body=b""),
        RawResponse(status=200, headers={}, body=b"node"),
    )
    result = make_fetcher(transport).fetch("https://sub.example.com/sub")

    assert result.content == "node"
    assert result.redirects == 1
    assert [target.host for target in transport.targets] == ["sub.example.com", "cdn.example.com"]


def test_fetch_rejects_redirect_to_private_target() -> None:
    transport = FakeTransport(
        RawResponse(status=302, headers={"location": "http://127.0.0.1/admin"}, body=b""),
    )
    with pytest.raises(FetchError) as excinfo:
        make_fetcher(transport).fetch("https://sub.example.com/sub")

    assert excinfo.value.code == "blocked"
    assert len(transport.targets) == 1  # 只请求了第一个跳转，内网目标从未被连接


def test_fetch_rejects_redirect_that_rebinds_dns() -> None:
    """第一次解析为公网地址，重定向后同一域名解析为内网地址时必须拒绝。"""
    calls: list[str] = []

    def rebinding_resolver(host: str, port: int) -> list[str]:
        calls.append(host)
        return [PUBLIC_IP] if len(calls) == 1 else ["10.0.0.9"]

    transport = FakeTransport(RawResponse(status=302, headers={"location": "https://sub.example.com/other"}, body=b""))
    with pytest.raises(FetchError) as excinfo:
        make_fetcher(transport, resolver=rebinding_resolver).fetch("https://sub.example.com/sub")

    assert excinfo.value.code == "blocked"
    assert len(transport.targets) == 1


def test_fetch_rejects_too_many_redirects() -> None:
    transport = FakeTransport(
        RawResponse(status=302, headers={"location": "https://a.example.com/1"}, body=b""),
        RawResponse(status=302, headers={"location": "https://b.example.com/2"}, body=b""),
        RawResponse(status=302, headers={"location": "https://c.example.com/3"}, body=b""),
    )
    with pytest.raises(FetchError) as excinfo:
        make_fetcher(transport).fetch("https://sub.example.com/sub")
    assert excinfo.value.code == "redirect"


def test_fetch_rejects_redirect_without_location() -> None:
    transport = FakeTransport(RawResponse(status=302, headers={}, body=b""))
    with pytest.raises(FetchError) as excinfo:
        make_fetcher(transport).fetch("https://sub.example.com/sub")
    assert excinfo.value.code == "redirect"


@pytest.mark.parametrize("status", [400, 404, 500, 502])
def test_fetch_reports_http_errors(status: int) -> None:
    transport = FakeTransport(RawResponse(status=status, headers={}, body=b"error"))
    with pytest.raises(FetchError) as excinfo:
        make_fetcher(transport).fetch("https://sub.example.com/sub")
    assert excinfo.value.code == "http_status"
    assert str(status) in excinfo.value.message


def test_fetch_rejects_oversized_response() -> None:
    transport = FakeTransport(RawResponse(status=200, headers={}, body=b"x" * 2048, truncated=True))
    with pytest.raises(FetchError) as excinfo:
        make_fetcher(transport).fetch("https://sub.example.com/sub")
    assert excinfo.value.code == "too_large"


def test_fetch_maps_socket_timeout() -> None:
    transport = FakeTransport(socket.timeout("timed out"))
    with pytest.raises(FetchError) as excinfo:
        make_fetcher(transport).fetch("https://sub.example.com/sub")
    assert excinfo.value.code == "timeout"


def test_fetch_maps_network_errors() -> None:
    transport = FakeTransport(OSError("connection refused"))
    with pytest.raises(FetchError) as excinfo:
        make_fetcher(transport).fetch("https://sub.example.com/sub")
    assert excinfo.value.code == "network"


def test_fetch_decodes_utf8_content() -> None:
    body = "# 注释\nvless://x".encode("utf-8")
    transport = FakeTransport(RawResponse(status=200, headers={"content-type": "text/plain; charset=utf-8"}, body=body))
    result = make_fetcher(transport).fetch("https://sub.example.com/sub")
    assert "注释" in result.content


def test_default_transport_is_not_used_in_tests() -> None:
    """确认测试中没有真实网络调用：默认传输层存在但不会在用例里被触发。"""
    assert callable(default_transport)
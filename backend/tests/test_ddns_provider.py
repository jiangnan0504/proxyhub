"""DDNS provider 与公网地址解析的单元测试（第四阶段 D）。

全部离线：唯一 provider 是本地 mock，探测使用替身抓取器。
"""

from __future__ import annotations

import pytest

from app.core.config import Settings
from app.services.ddns.base import DdnsProviderError
from app.services.ddns.ip_source import (
    DdnsIpProbeError,
    PublicIpResolver,
    build_probe_fetcher,
    normalize_ipv4,
    parse_probe_body,
)
from app.services.ddns.mock import MockDdnsProvider, mock_calls, reset_mock_calls
from app.services.ddns.registry import get_provider, is_known_provider, list_providers
from app.services.errors import ValidationError
from app.services.subscription_fetcher import FetchError, FetchResult


@pytest.fixture(autouse=True)
def _reset_mock() -> None:
    reset_mock_calls()


def test_registry_only_exposes_mock() -> None:
    providers = list_providers()
    assert [item.slug for item in providers] == ["mock"]
    assert providers[0].real_network is False
    assert providers[0].requires_credentials is False
    assert providers[0].record_types == ("A",)
    assert is_known_provider("mock") is True
    assert is_known_provider("cloudflare") is False


def test_unknown_provider_is_rejected() -> None:
    with pytest.raises(ValidationError):
        get_provider("cloudflare")


def test_mock_provider_records_calls_without_network() -> None:
    provider = MockDdnsProvider()
    result = provider.update_a_record(
        domain="home.example.com", ip="203.0.113.10", ttl=600, config={}
    )
    assert result.changed is True
    calls = mock_calls()
    assert len(calls) == 1
    assert calls[0].domain == "home.example.com"
    assert calls[0].ip == "203.0.113.10"
    assert calls[0].ttl == 600


def test_mock_provider_simulates_failure() -> None:
    provider = MockDdnsProvider()
    with pytest.raises(DdnsProviderError):
        provider.update_a_record(
            domain="home.example.com",
            ip="203.0.113.10",
            ttl=600,
            config={"simulate_failure": True},
        )
    assert mock_calls() == []


def test_normalize_ipv4_accepts_only_ipv4() -> None:
    assert normalize_ipv4(" 203.0.113.10 ") == "203.0.113.10"
    with pytest.raises(ValueError):
        normalize_ipv4("2001:db8::1")
    with pytest.raises(ValueError):
        normalize_ipv4("not-an-ip")
    with pytest.raises(ValueError):
        normalize_ipv4("")


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("203.0.113.10", "203.0.113.10"),
        ("203.0.113.10\n", "203.0.113.10"),
        ('{"ip": "203.0.113.10"}', "203.0.113.10"),
        ('{"address": "203.0.113.11"}', "203.0.113.11"),
        ('{"query": "203.0.113.12"}', "203.0.113.12"),
        ('"203.0.113.13"', "203.0.113.13"),
    ],
)
def test_parse_probe_body_supported_forms(body: str, expected: str) -> None:
    assert parse_probe_body(body) == expected


@pytest.mark.parametrize(
    "body",
    ["", "   ", "hello", "2001:db8::1", '{"ip": "nope"}', '{"other": "203.0.113.10"}'],
)
def test_parse_probe_body_rejects_invalid(body: str) -> None:
    with pytest.raises(DdnsIpProbeError):
        parse_probe_body(body)


class _StubFetcher:
    def __init__(self, result: FetchResult | None = None, error: Exception | None = None) -> None:
        self.result = result
        self.error = error
        self.urls: list[str] = []

    def fetch(self, url: str) -> FetchResult:
        self.urls.append(url)
        if self.error is not None:
            raise self.error
        assert self.result is not None
        return self.result


def _fetch_result(content: str) -> FetchResult:
    return FetchResult(
        content=content,
        status_code=200,
        content_type="text/plain",
        masked_url="https://ip.example.com/***",
        redirects=0,
        bytes_read=len(content),
    )


def test_probe_resolver_reads_fetcher_content() -> None:
    fetcher = _StubFetcher(_fetch_result("203.0.113.10\n"))
    resolver = PublicIpResolver(fetcher)  # type: ignore[arg-type]
    assert resolver.resolve("https://ip.example.com/ip") == "203.0.113.10"
    assert fetcher.urls == ["https://ip.example.com/ip"]


def test_probe_resolver_requires_url() -> None:
    resolver = PublicIpResolver(_StubFetcher(_fetch_result("203.0.113.10")))  # type: ignore[arg-type]
    with pytest.raises(DdnsIpProbeError):
        resolver.resolve("")


def test_probe_resolver_wraps_fetch_error() -> None:
    resolver = PublicIpResolver(
        _StubFetcher(error=FetchError("blocked", "目标解析到非公网地址"))  # type: ignore[arg-type]
    )
    with pytest.raises(DdnsIpProbeError) as excinfo:
        resolver.resolve("https://127.0.0.1/ip")
    assert "非公网" in str(excinfo.value)


def test_probe_fetcher_uses_tighter_limits() -> None:
    settings = Settings(ddns_probe_timeout=7.0, ddns_probe_max_bytes=1234)
    fetcher = build_probe_fetcher(settings)
    assert fetcher.options.total_timeout == 7.0
    assert fetcher.options.max_bytes == 1234
    assert fetcher.options.connect_timeout <= 7.0
    assert fetcher.options.read_timeout <= 7.0
"""订阅地址与异常文本脱敏测试。

全部使用虚构令牌，断言的是"原始令牌绝不出现在脱敏结果里"。
"""

from __future__ import annotations

import pytest

from app.core.redaction import UNPARSABLE, mask_url, redact_text, safe_error_message

# 虚构令牌（不含任何真实凭据）
PATH_TOKEN = "9f8e7d6c5b4a1c2d3e4f5a6b7c8d9e0f"
SHORT_TOKEN = "9f8e7d6c5b4a1"
QUERY_TOKEN = "zq4t7w9e1r5y3u8i2o6p0aSdFgHjKlMn"
SUBDOMAIN_TOKEN = "a1b2c3d4e5f6a7b8"
USER_PASSWORD = "sup3r-s3cret-pass"


def assert_token_hidden(masked: str, *tokens: str) -> None:
    for token in tokens:
        assert token not in masked, f"令牌泄露到脱敏结果中：{masked}"


# --------------------------------------------------------------------------- #
# 路径中的令牌
# --------------------------------------------------------------------------- #

def test_single_segment_path_token_is_masked() -> None:
    masked = mask_url(f"https://sub.example.com/{PATH_TOKEN}")
    assert_token_hidden(masked, PATH_TOKEN)
    assert masked == "https://sub.example.com/***"


def test_short_single_segment_path_token_is_masked() -> None:
    masked = mask_url(f"https://sub.example.com/{SHORT_TOKEN}")
    assert_token_hidden(masked, SHORT_TOKEN)


def test_multi_segment_path_token_is_masked() -> None:
    masked = mask_url(f"https://sub.example.com/sub/{PATH_TOKEN}")
    assert_token_hidden(masked, PATH_TOKEN)
    assert masked == "https://sub.example.com/***/***"


def test_trailing_slash_token_path_is_masked() -> None:
    masked = mask_url(f"https://sub.example.com/{PATH_TOKEN}/")
    assert_token_hidden(masked, PATH_TOKEN)
    assert masked == "https://sub.example.com/***"


def test_nested_path_and_query_token_are_masked() -> None:
    masked = mask_url(f"https://sub.example.com/api/v1/client/subscribe?token={QUERY_TOKEN}&flag=1")
    assert_token_hidden(masked, QUERY_TOKEN)
    # 参数名保留，便于排错
    assert "token=***" in masked
    assert "flag=***" in masked
    # 主机仍然可识别
    assert masked.startswith("https://sub.example.com/")


# --------------------------------------------------------------------------- #
# 主机名中的令牌
# --------------------------------------------------------------------------- #

def test_token_subdomain_is_masked() -> None:
    masked = mask_url(f"https://{SUBDOMAIN_TOKEN}.sub.example.com/x")
    assert_token_hidden(masked, SUBDOMAIN_TOKEN)
    assert masked == "https://***.sub.example.com/***"


def test_token_as_only_subdomain_is_masked() -> None:
    masked = mask_url(f"https://{PATH_TOKEN}.example.com/sub")
    assert_token_hidden(masked, PATH_TOKEN)
    assert masked == "https://***.example.com/***"


@pytest.mark.parametrize(
    "host",
    ["sub.example.com", "www.example.com", "api.example.com", "example.com", "localhost"],
)
def test_plain_hosts_stay_readable(host: str) -> None:
    masked = mask_url(f"https://{host}/some/path")
    assert host in masked
    assert masked.endswith("/***/***")


# --------------------------------------------------------------------------- #
# 凭据、端口、IP、fragment
# --------------------------------------------------------------------------- #

def test_url_credentials_are_masked() -> None:
    masked = mask_url(f"https://user:{USER_PASSWORD}@sub.example.com/sub")
    assert_token_hidden(masked, USER_PASSWORD, "user")
    assert masked == "https://***@sub.example.com/***"


def test_fragment_is_dropped() -> None:
    masked = mask_url(f"https://sub.example.com/sub#{PATH_TOKEN}")
    assert_token_hidden(masked, PATH_TOKEN)
    assert "#" not in masked


def test_ipv4_host_with_port_keeps_host_and_masks_path() -> None:
    masked = mask_url(f"http://127.0.0.1:8080/{PATH_TOKEN}")
    assert_token_hidden(masked, PATH_TOKEN)
    assert masked == "http://127.0.0.1:8080/***"


def test_ipv6_host_with_port_keeps_host_and_masks_path() -> None:
    masked = mask_url(f"http://[2001:db8::1]:8443/{PATH_TOKEN}")
    assert_token_hidden(masked, PATH_TOKEN)
    assert masked == "http://[2001:db8::1]:8443/***"


@pytest.mark.parametrize("value", ["", "   ", "not-a-url", "://missing-scheme"])
def test_unparsable_values(value: str) -> None:
    assert mask_url(value) == UNPARSABLE


def test_mask_url_is_stable_for_already_masked_value() -> None:
    once = mask_url(f"https://sub.example.com/{PATH_TOKEN}?token={QUERY_TOKEN}")
    twice = mask_url(once)
    assert once == twice


# --------------------------------------------------------------------------- #
# 异常文本与日志
# --------------------------------------------------------------------------- #

def test_redact_text_masks_embedded_url() -> None:
    message = f"网络错误：https://sub.example.com/{PATH_TOKEN}?token={QUERY_TOKEN} 无法连接"
    redacted = redact_text(message)
    assert_token_hidden(redacted, PATH_TOKEN, QUERY_TOKEN)
    assert "网络错误" in redacted


def test_redact_text_masks_token_subdomain_in_embedded_url() -> None:
    message = f"请求 https://{SUBDOMAIN_TOKEN}.example.com/x 失败"
    assert_token_hidden(redact_text(message), SUBDOMAIN_TOKEN)


def test_redact_text_masks_uuid_and_long_tokens() -> None:
    uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    long_token = "A" * 40
    redacted = redact_text(f"节点 {uuid} 令牌 {long_token}")
    assert uuid not in redacted
    assert long_token not in redacted


def test_safe_error_message_masks_credentials() -> None:
    error = OSError(f"connection failed: https://user:{USER_PASSWORD}@sub.example.com/{PATH_TOKEN}")
    message = safe_error_message(error)
    assert_token_hidden(message, USER_PASSWORD, PATH_TOKEN)
    assert len(message) <= 500


def test_safe_error_message_of_empty_exception_uses_class_name() -> None:
    assert safe_error_message(OSError()) == "OSError"
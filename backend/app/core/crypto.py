"""敏感数据静态加密（第四阶段）。

为什么需要静态加密：
    ``subscriptions.url`` 里通常带着机场的访问令牌，``nodes.params`` 里带着 UUID、
    密码与插件参数。这些是长期保存、一旦泄露即可直接冒用节点或订阅的凭据；
    前端隐藏与日志脱敏都只保护"传输与展示"，保护不了"磁盘上的数据"。

设计要点：
* **独立的加密密钥**：数据加密密钥（``PROXYHUB_ENCRYPTION_KEY`` /
  ``PROXYHUB_ENCRYPTION_KEY_FILE``）与登录令牌签名密钥完全分离。
  签名密钥可以随时轮换（代价只是重新登录），加密密钥一旦丢失数据就不可读，
  两者的生命周期与风险完全不同，不能复用同一份密钥材料。
* **成熟的实现**：直接使用 ``cryptography`` 的 Fernet
  （AES-128-CBC + HMAC-SHA256，密文自带版本号与时间戳），不自行设计加密结构。
* **集中封装**：加解密只在这里实现；业务模块通过
  :class:`app.db.types.EncryptedText` / :class:`app.db.types.EncryptedJSON` 透明使用，
  不需要各自处理密钥、编码与异常。
* **fail closed**：缺少密钥时拒绝加解密；带前缀但解不开的密文一律抛
  :class:`CredentialDecryptionError`，**不会**被当成明文继续使用。
* 密钥本身不写入数据库、日志、备份或错误响应；错误消息只包含固定文案，
  对外只用 :func:`key_fingerprint` 这个不可逆的短摘要标识"当前加载了哪把密钥"。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

# 密文前缀：带版本号，便于将来无痛更换算法
ENCRYPTED_PREFIX = "enc:v1:"

# 密钥长度（Fernet 要求 32 字节的 urlsafe base64）
KEY_BYTES = 32
KEY_STRING_LENGTH = len(base64.urlsafe_b64encode(b"\x00" * KEY_BYTES))

MISSING_KEY_MESSAGE = (
    "未配置数据加密密钥（PROXYHUB_ENCRYPTION_KEY 或 PROXYHUB_ENCRYPTION_KEY_FILE），"
    "已拒绝读写敏感数据"
)
INVALID_KEY_MESSAGE = "数据加密密钥格式不合法，无法用于加解密（需要 Fernet 密钥）"
MISSING_KEY_FILE_MESSAGE = "无法读取数据加密密钥文件"
EMPTY_KEY_FILE_MESSAGE = "数据加密密钥文件为空或不含有效内容"
DECRYPT_FAILED_MESSAGE = "敏感数据解密失败（加密密钥不匹配或密文损坏），已拒绝返回内容"


class CredentialCipherError(RuntimeError):
    """加解密相关错误的基类。

    API 层会把它转换为 503，绝不把密文或密钥写进响应。
    """


class EncryptionKeyMissingError(CredentialCipherError):
    """缺少或无法解析加密密钥。"""


class CredentialDecryptionError(CredentialCipherError):
    """密文无法解密：密钥不匹配、密文被篡改或数据损坏。"""


def generate_encryption_key() -> str:
    """生成一把新的 Fernet 密钥（供部署时手工执行一次）。"""
    return Fernet.generate_key().decode("ascii")


def is_encrypted(value: Any) -> bool:
    """值是否为本模块产生的密文。"""
    return isinstance(value, str) and value.startswith(ENCRYPTED_PREFIX)


def key_fingerprint(key: str) -> str:
    """密钥的不可逆短摘要，仅用于日志中区分"当前是哪把密钥"。"""
    digest = hashlib.sha256(f"proxyhub::encryption::{key}".encode("utf-8")).hexdigest()
    return digest[:12]


def resolve_encryption_key(settings: Any = None) -> str | None:
    """按"环境变量优先，其次密钥文件"的顺序解析加密密钥。"""
    if settings is None:
        from app.core.config import get_settings

        settings = get_settings()

    inline = (getattr(settings, "encryption_key", None) or "").strip()
    if inline:
        return inline

    key_file = (getattr(settings, "encryption_key_file", None) or "").strip()
    if not key_file:
        return None

    try:
        content = Path(key_file).read_text(encoding="utf-8")
    except OSError as exc:
        raise EncryptionKeyMissingError(f"{MISSING_KEY_FILE_MESSAGE}：{type(exc).__name__}") from exc

    for line in content.splitlines():
        candidate = line.strip()
        if candidate and not candidate.startswith("#"):
            return candidate
    raise EncryptionKeyMissingError(EMPTY_KEY_FILE_MESSAGE)


def encryption_configured(settings: Any = None) -> bool:
    """密钥是否已配置且可用；只用于健康检查与启动日志，不抛异常。"""
    try:
        get_cipher(settings)
    except CredentialCipherError:
        return False
    return True


def current_key_fingerprint(settings: Any = None) -> str | None:
    """当前密钥的短摘要；未配置或不可用时返回 ``None``。仅用于日志中区分密钥。"""
    try:
        key = resolve_encryption_key(settings)
    except CredentialCipherError:
        return None
    return key_fingerprint(key) if key else None


@lru_cache(maxsize=8)
def _fernet_for(key: str) -> Fernet:
    """构造并缓存 Fernet 实例。密钥不合法时抛 :class:`EncryptionKeyMissingError`。"""
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, TypeError, binascii.Error) as exc:
        raise EncryptionKeyMissingError(INVALID_KEY_MESSAGE) from exc


def get_cipher(settings: Any = None) -> "CredentialCipher":
    """获取当前进程使用的加密器；密钥缺失或不合法时抛异常（fail closed）。"""
    key = resolve_encryption_key(settings)
    if not key:
        raise EncryptionKeyMissingError(MISSING_KEY_MESSAGE)
    return CredentialCipher(_fernet_for(key), key)


def reset_cipher_cache() -> None:
    """清除加密器缓存（主要供测试使用）。"""
    _fernet_for.cache_clear()


class CredentialCipher:
    """对字符串与 JSON 结构做透明加解密的薄封装。

    只暴露"字符串进、字符串出"的接口，调用方不需要接触 Fernet 令牌或密钥。
    """

    __slots__ = ("_fernet", "_key_fingerprint")

    def __init__(self, fernet: Fernet, key: str) -> None:
        self._fernet = fernet
        self._key_fingerprint = key_fingerprint(key)

    @classmethod
    def from_key(cls, key: str) -> "CredentialCipher":
        """用给定密钥直接构造（迁移脚本与测试使用）。"""
        return cls(_fernet_for(key), key)

    @property
    def fingerprint(self) -> str:
        return self._key_fingerprint

    def encrypt_text(self, plaintext: str) -> str:
        """加密字符串，返回带前缀的密文。"""
        if not isinstance(plaintext, str):
            raise CredentialCipherError("只能加密字符串")
        token = self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
        return f"{ENCRYPTED_PREFIX}{token}"

    def decrypt_text(self, stored: str) -> str:
        """解密字符串。

        * 没有前缀的值视为升级前的历史明文，原样返回（便于旧库在迁移前后都能读）。
        * 有前缀但解不开 → 抛 :class:`CredentialDecryptionError`，
          绝不把密文当成明文返回。
        """
        if not isinstance(stored, str):
            raise CredentialDecryptionError(DECRYPT_FAILED_MESSAGE)
        if not stored.startswith(ENCRYPTED_PREFIX):
            return stored

        token = stored[len(ENCRYPTED_PREFIX) :].strip()
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError, TypeError, binascii.Error, UnicodeDecodeError) as exc:
            raise CredentialDecryptionError(DECRYPT_FAILED_MESSAGE) from exc

    def encrypt_json(self, value: Any) -> str:
        """把 JSON 可序列化的值加密为一个字符串。"""
        try:
            payload = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise CredentialCipherError("该值无法序列化为 JSON，不能加密存储") from exc
        return self.encrypt_text(payload)

    def decrypt_json(self, stored: str) -> Any:
        """解密并还原 JSON 值。"""
        text = self.decrypt_text(stored)
        try:
            return json.loads(text)
        except (TypeError, ValueError) as exc:
            raise CredentialDecryptionError(DECRYPT_FAILED_MESSAGE) from exc

    def __repr__(self) -> str:  # pragma: no cover - 调试用，不暴露密钥
        return f"CredentialCipher(fingerprint={self._key_fingerprint!r})"
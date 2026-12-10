"""透明加密的 SQLAlchemy 列类型。

业务代码只写普通值，加密与解密在类型层完成，避免每个 service 各写一遍密钥处理：

* :class:`EncryptedText` —— 字符串列（订阅 URL 这类带令牌的地址）。
* :class:`EncryptedJSON` —— JSON 列（节点参数，含 UUID / 密码 / 插件参数）。

两者都把值写成 ``enc:v1:<fernet token>``，读取时解密。缺少密钥或密文损坏时
解密会抛 :class:`~app.core.crypto.CredentialDecryptionError`，由 API 层统一转成 503，
**不会**退化成把密文当明文使用。
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import JSON, Text
from sqlalchemy.types import TypeDecorator

from app.core.crypto import get_cipher


class EncryptedText(TypeDecorator):
    """TEXT 列，写入加密、读取解密。"""

    impl = Text
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            value = str(value)
        return get_cipher().encrypt_text(value)

    def process_result_value(self, value: Any, dialect: Any) -> str | None:
        if value is None:
            return None
        return get_cipher().decrypt_text(value)


class EncryptedJSON(TypeDecorator):
    """JSON 列，实际存放的是"密文字符串标量"。

    底层仍然使用 ``JSON`` 而不是改成 ``TEXT``，是刻意为之：SQLite 修改列类型要
    重建整张表，而 ``nodes`` 被 ``node_subscriptions`` 以
    ``ON DELETE CASCADE`` 外键引用，重建父表会连带删除来源关系。
    因此密文以 JSON 字符串的形式存回原列（落库为 ``"enc:v1:..."``），
    表结构完全不变，第四阶段的迁移因此是一次**纯数据迁移**（只做 UPDATE）。
    """

    impl = JSON
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> str | None:
        if value is None:
            return None
        return get_cipher().encrypt_json(value)

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        if value is None:
            return None
        if not isinstance(value, str):
            # 升级前遗留的明文 JSON 对象（迁移尚未执行时）原样返回
            return value
        return get_cipher().decrypt_json(value)
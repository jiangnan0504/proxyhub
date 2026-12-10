"""第四阶段：敏感数据静态加密

把 ``subscriptions.url``（含机场访问令牌）与 ``nodes.params``（含 UUID / 密码 /
插件参数）从明文就地转换为密文（``enc:v1:<fernet token>``）。

为什么是纯数据迁移：
    密文以 JSON 字符串标量的形式写回 ``nodes.params``，列类型保持 ``JSON`` 不变，
    因此不需要改变任何表结构。SQLite 修改列类型必须重建整张表，而 ``nodes``
    被 ``node_subscriptions`` 以 ``ON DELETE CASCADE`` 外键引用，
    重建父表会连带删除来源关系——那是不可逆的数据丢失，必须避免。

可恢复性：
* 整个 upgrade 在一个事务里完成，任何异常都回滚，不会留下"加密了一半"的数据；
* 每个值加密后立即解密回读校验；
* 已是密文的值会被跳过，因此迁移可重复执行，失败后可以直接重跑；
* 缺少密钥时，只要存在待加密的数据就明确失败并保持原样，不会静默保留明文。

注意：部署已有数据的实例升级时，必须先设置 PROXYHUB_ENCRYPTION_KEY
（或 PROXYHUB_ENCRYPTION_KEY_FILE），否则容器入口的 alembic upgrade 会失败退出，
这是刻意的 fail closed 行为。

Revision ID: 0003_encrypt_credentials
Revises: 0002_nodes_subscriptions
Create Date: 2026-10-16
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from app.db.encryption_migration import decrypt_sensitive_columns, encrypt_sensitive_columns

revision: str = "0003_encrypt_credentials"
down_revision: str | None = "0002_nodes_subscriptions"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    encrypt_sensitive_columns(op.get_bind())


def downgrade() -> None:
    decrypt_sensitive_columns(op.get_bind())
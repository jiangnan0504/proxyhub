"""受控脚本的分发与执行。

脚本不通过命令行拼接，而是：
1. 用 SFTP 上传到 ``/opt/proxyhub/bin/<版本>/`` 并校验 sha256；
2. 把参数写成 ``/opt/proxyhub/run/<随机>/params.env``（``600``，值base64 编码），
   避免密码、Token 出现在 argv 或 ``ps`` 输出里；
3. 以 ``/bin/bash <脚本> <参数文件>`` 执行，脚本用 ``RESULT_KEY=VALUE`` 行返回结构化结果；
4. 执行结束后立即删除参数文件。

不在白名单里的脚本名一律拒绝执行。
"""

from __future__ import annotations

import base64
import hashlib
import logging
import shlex
import uuid
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Mapping

from app.services.vps.errors import RemoteCommandError
from app.services.vps.ssh import SshSession, iter_lines

logger = logging.getLogger(__name__)

SCRIPT_DIR = Path(__file__).resolve().parent / "scripts"
SCRIPT_VERSION = "v3"
REMOTE_BASE = "/opt/proxyhub/bin"
REMOTE_RUN = "/opt/proxyhub/run"

ALLOWED_SCRIPTS = (
    "sysinfo",
    "preflight",
    "install_xui",
    "install_sui",
    "issue_cert",
    "renew_cert",
    "manage_camouflage",
    "xui_status",
)


@dataclass(frozen=True)
class ScriptSpec:
    name: str
    version: str
    content: bytes
    sha256: str

    @property
    def remote_path(self) -> str:
        return f"{REMOTE_BASE}/{self.version}/{self.name}.sh"


@dataclass(frozen=True)
class ScriptResult:
    data: dict[str, str]
    stdout: str
    stderr: str


@lru_cache(maxsize=None)
def get_spec(name: str) -> ScriptSpec:
    if name not in ALLOWED_SCRIPTS:
        raise RemoteCommandError(f"脚本不在白名单内：{name}")
    path = SCRIPT_DIR / f"{name}.sh"
    if not path.is_file():
        raise RemoteCommandError(f"脚本文件缺失：{name}")
    content = path.read_bytes()
    return ScriptSpec(
        name=name,
        version=SCRIPT_VERSION,
        content=content,
        sha256=hashlib.sha256(content).hexdigest(),
    )


def ensure_script(session: SshSession, name: str) -> ScriptSpec:
    """确保远端脚本存在且内容一致；不一致时重新上传。"""

    spec = get_spec(name)
    check = session.run(f"sha256sum {shlex.quote(spec.remote_path)} 2>/dev/null | awk '{{print $1}}'")
    if check.ok and check.stdout.strip() == spec.sha256:
        return spec

    session.run(f"mkdir -p {shlex.quote(f'{REMOTE_BASE}/{spec.version}')} {REMOTE_RUN}")
    session.upload(spec.content, spec.remote_path, mode=0o755)
    verify = session.run(f"sha256sum {shlex.quote(spec.remote_path)} | awk '{{print $1}}'")
    actual = verify.stdout.strip()
    if actual != spec.sha256:
        raise RemoteCommandError(f"脚本校验失败：{name}（期望 {spec.sha256[:12]}…，实际 {actual[:12]}…）")
    return spec


def _encode_params(params: Mapping[str, str]) -> bytes:
    lines = []
    for key, value in params.items():
        name = key.upper()
        if not name or not all(ch.isalnum() or ch == "_" for ch in name):
            raise RemoteCommandError(f"非法参数名：{key}")
        encoded = base64.b64encode(str(value).encode("utf-8")).decode("ascii")
        lines.append(f"{name} {encoded}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def run_script(
    session: SshSession,
    name: str,
    params: Mapping[str, str] | None = None,
    *,
    timeout: float = 180.0,
) -> ScriptResult:
    """上传并执行脚本，返回解析后的结果。失败时抛 RemoteCommandError。"""

    spec = ensure_script(session, name)
    token = uuid.uuid4().hex
    run_dir = f"{REMOTE_RUN}/{token}"
    param_path = f"{run_dir}/params.env"

    session.run(f"mkdir -p {shlex.quote(run_dir)} && chmod 700 {shlex.quote(run_dir)}")
    try:
        session.upload(_encode_params(params or {}), param_path, mode=0o600)
        command = f"/bin/bash {shlex.quote(spec.remote_path)} {shlex.quote(param_path)}"
        result = session.run(command, timeout=timeout)
    finally:
        try:
            session.run(f"rm -rf {shlex.quote(run_dir)}", timeout=15.0)
        except Exception:  # noqa: BLE001 - 清理失败不影响主流程
            logger.warning("清理远端参数目录失败：%s", run_dir)

    data: dict[str, str] = {}
    for key, value in iter_lines(result.stdout):
        data[key] = value

    if result.exit_code != 0 or data.get("ok") != "1":
        detail = data.get("error") or result.stderr.strip() or result.stdout.strip()
        raise RemoteCommandError(
            f"远端脚本 {name} 执行失败：{(detail or '未知错误')[:300]}"
        )

    return ScriptResult(data=data, stdout=result.stdout, stderr=result.stderr)

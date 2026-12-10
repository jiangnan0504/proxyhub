"""受控脚本层测试：白名单、参数编码与临时文件权限。"""

from __future__ import annotations

import base64
import hashlib

import pytest

from app.services.vps.errors import RemoteCommandError
from app.services.vps.scripts import ALLOWED_SCRIPTS, _encode_params, get_spec, run_script
from app.services.vps.ssh import CommandResult


class CaptureSession:
    """记录上传与命令，模拟 sha256 校验与脚本执行。"""

    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.modes: dict[str, int] = {}
        self.commands: list[str] = []

    def run(
        self,
        command: str,
        timeout: float = 120.0,
        *,
        cwd: str | None = None,
        use_pty: bool = False,
        login_shell: bool = False,
    ) -> CommandResult:
        self.commands.append(command)
        if command.startswith("sha256sum"):
            path = command.split()[1].strip("'\"")
            content = self.files.get(path)
            if content is None:
                return CommandResult(1, "", "not found")
            return CommandResult(0, hashlib.sha256(content).hexdigest(), "")
        if command.startswith("/bin/bash"):
            return CommandResult(0, "RESULT_ok=1\nRESULT_value=x\n", "")
        return CommandResult(0, "", "")

    def upload(self, content: bytes, remote_path: str, mode: int = 0o600) -> None:
        self.files[remote_path] = content
        self.modes[remote_path] = mode

    def open_tunnel(self, remote_host: str, remote_port: int):
        raise AssertionError("脚本层不应建立隧道")

    def close(self) -> None:
        pass


def test_all_whitelisted_scripts_exist() -> None:
    assert "sysinfo" in ALLOWED_SCRIPTS
    for name in ALLOWED_SCRIPTS:
        spec = get_spec(name)
        assert spec.content
        assert spec.sha256 == hashlib.sha256(spec.content).hexdigest()
        assert spec.remote_path.endswith(f"/{name}.sh")


def test_preflight_reports_armv7_and_keeps_structured_failure_output() -> None:
    content = get_spec("preflight").content.decode("utf-8")
    assert 'ARCH="armv7"' in content
    assert 'ARCH="arm32"' not in content
    assert 'emit ok 1' in content
    assert 'emit fatal "$FATAL"' in content


def test_certificate_scripts_enforce_automatic_renewal_and_token_refresh() -> None:
    issue = get_spec("issue_cert").content.decode("utf-8")
    renew = get_spec("renew_cert").content.decode("utf-8")
    assert "systemctl enable --now proxyhub-acme-renew.timer" in issue
    assert "systemctl is-enabled --quiet proxyhub-acme-renew.timer" in issue
    assert "systemctl is-active --quiet proxyhub-acme-renew.timer" in issue
    assert "systemctl reload nginx" in issue
    assert "docker exec OpenResty nginx -s reload" in issue
    assert 'OPENRESTY_BASE=/opt/1panel/apps/openresty/openresty' in issue
    assert 'OPENRESTY_SITE="\\$OPENRESTY_BASE/www/sites/$DOMAIN/ssl"' in issue
    assert '"\\$OPENRESTY_SITE/fullchain.pem"' in issue
    assert '"\\$OPENRESTY_SITE/privkey.pem"' in issue
    assert get_spec("issue_cert").version == "v3"
    assert 'CF_TOKEN="${CF_TOKEN:-}"' in renew
    assert "printf 'CF_Token=%s\\n' \"$CF_TOKEN\"" in renew


def test_unknown_script_is_rejected() -> None:
    with pytest.raises(RemoteCommandError):
        get_spec("rm_rf")


def test_params_never_appear_in_plaintext() -> None:
    encoded = _encode_params(
        {"DOMAIN": "panel.example.com", "PANEL_PASSWORD": "p w\"d$`x", "EMPTY": ""}
    ).decode("utf-8")
    assert "p w" not in encoded
    assert "panel.example.com" not in encoded
    lines = [line for line in encoded.splitlines() if line]
    decoded = {}
    for line in lines:
        key, _, value = line.partition(" ")
        decoded[key] = base64.b64decode(value).decode("utf-8")
    assert decoded["PANEL_PASSWORD"] == "p w\"d$`x"
    assert decoded["EMPTY"] == ""


def test_run_script_uploads_script_and_cleans_params() -> None:
    session = CaptureSession()
    result = run_script(
        session, "preflight", {"DOMAIN": "panel.example.com", "PANEL_PASSWORD": "secret-value"}
    )
    assert result.data["ok"] == "1"

    script_path = [path for path in session.files if path.endswith("preflight.sh")]
    assert script_path, "脚本应被上传"
    assert session.modes[script_path[0]] == 0o755

    params_path = [path for path in session.files if path.endswith("params.env")]
    assert params_path, "参数文件应被上传"
    assert session.modes[params_path[0]] == 0o600
    assert b"secret-value" not in session.files[params_path[0]]

    assert any(command.startswith("rm -rf") for command in session.commands)

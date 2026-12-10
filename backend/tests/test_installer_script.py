"""一键安装脚本的部署配置回归测试。"""

from __future__ import annotations

from pathlib import Path


def test_embedded_compose_loads_full_env_file() -> None:
    """内嵌 compose 必须把 .env 注入后端，避免新增配置项被漏传。"""

    script_path = Path(__file__).resolve().parents[2] / "deploy" / "install-debian13.sh"
    script = script_path.read_text(encoding="utf-8")
    embedded = script.split("write_embedded_compose() {", 1)[1].split(
        "\n}\n\nenv_get() {", 1
    )[0]

    assert "    env_file:\n      - .env\n    environment:" in embedded


def test_one_command_installer_only_bootstraps_runtime() -> None:
    root = Path(__file__).resolve().parents[2]
    script = (root / "deploy" / "install.sh").read_text(encoding="utf-8")

    assert "compose.onboarding.yaml" in script
    assert "http://${PUBLIC_IP}:8080" in script
    assert "ensure_admin" not in script
    assert "--admin-password" not in script
    assert "--web-domain" not in script
    assert "prepare_local_ssh" in script
    assert "PROXYHUB_ENCRYPTION_KEY" in script
    assert "2??|3??" in script


def test_onboarding_compose_keeps_frontend_private_and_adds_gateway() -> None:
    root = Path(__file__).resolve().parents[2]
    overlay = (root / "compose.onboarding.yaml").read_text(encoding="utf-8")
    initial_gateway = (root / "deploy" / "gateway" / "Caddyfile").read_text(
        encoding="utf-8"
    )

    assert "PROXYHUB_GATEWAY_ADMIN_URL: http://gateway:2019" in overlay
    assert "ports: !reset []" in overlay
    assert '      - "80:80"' in overlay
    assert '      - "443:443"' in overlay
    assert '      - "8080:8080"' in overlay
    assert "reverse_proxy frontend:80" in initial_gateway

"""DeepSeek 系统设置：加密保存、环境变量回退与连接测试。"""

from __future__ import annotations

import io
import json
import urllib.error

from fastapi.testclient import TestClient

from app.services import deepseek_service


def _payload(**overrides) -> dict:
    values = {
        "api_key": "sk-test-abcdefghijklmnopqrstuvwxyz0123456789",
        "base_url": "https://api.deepseek.com/",
        "model": "deepseek-chat",
        "timeout": 20,
    }
    values.update(overrides)
    return values


def test_deepseek_settings_defaults_to_environment(client: TestClient) -> None:
    response = client.get("/api/system/deepseek")

    assert response.status_code == 200
    body = response.json()
    assert body["api_key_configured"] is False
    assert body["api_key_source"] == "none"
    assert body["source"] == "environment"
    assert body["base_url"] == "https://api.deepseek.com"
    assert body["model"] == "deepseek-chat"


def test_deepseek_settings_encrypts_key_and_never_echoes_it(
    client: TestClient, engine
) -> None:
    key = _payload()["api_key"]
    saved = client.put("/api/system/deepseek", json=_payload())

    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["api_key_configured"] is True
    assert body["api_key_source"] == "runtime"
    assert body["source"] == "runtime"
    assert body["base_url"] == "https://api.deepseek.com"
    assert "api_key" not in body
    assert key not in saved.text

    with engine.connect() as connection:
        raw = connection.exec_driver_sql(
            "SELECT api_key FROM deepseek_settings WHERE id = 1"
        ).scalar_one()
    assert raw.startswith("enc:v1:")
    assert key not in raw

    cleared = client.put(
        "/api/system/deepseek",
        json=_payload(api_key=None, clear_api_key=True),
    )
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["api_key_configured"] is False
    assert cleared.json()["api_key_source"] == "none"


def test_deepseek_settings_delete_falls_back_to_environment(
    client: TestClient, engine, monkeypatch
) -> None:
    from app.core.config import get_settings

    environment_key = "environment-test-deepseek-key-1234567890"
    monkeypatch.setattr(get_settings(), "deepseek_api_key", environment_key)
    assert client.put("/api/system/deepseek", json=_payload()).status_code == 200

    deleted = client.delete("/api/system/deepseek")

    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["deleted"] is True
    fallback = client.get("/api/system/deepseek").json()
    assert fallback["api_key_configured"] is True
    assert fallback["api_key_source"] == "environment"
    assert fallback["source"] == "environment"
    with engine.connect() as connection:
        assert (
            connection.exec_driver_sql(
                "SELECT COUNT(*) FROM deepseek_settings"
            ).scalar_one()
            == 0
        )


def test_deepseek_verify_records_success(client: TestClient, monkeypatch) -> None:
    assert client.put("/api/system/deepseek", json=_payload()).status_code == 200
    monkeypatch.setattr(
        deepseek_service,
        "_request_json",
        lambda *args, **kwargs: {"data": [{"id": "deepseek-chat"}]},
    )

    response = client.post("/api/system/deepseek/verify")

    assert response.status_code == 200, response.text
    body = response.json()
    assert "连接成功" in body["message"]
    assert body["settings"]["verified_at"] is not None
    assert body["settings"]["last_error"] is None


def test_deepseek_verify_records_redacted_failure(
    client: TestClient, monkeypatch
) -> None:
    from app.core.config import get_settings

    key = _payload()["api_key"]
    assert client.put("/api/system/deepseek", json=_payload()).status_code == 200
    monkeypatch.setattr(get_settings(), "deepseek_api_key", None)

    def fail_request(*args, **kwargs):
        body = io.BytesIO(
            json.dumps({"error": {"message": f"Invalid API key: {key}"}}).encode()
        )
        raise urllib.error.HTTPError(
            "https://api.deepseek.com/models",
            401,
            "Unauthorized",
            {},
            body,
        )

    monkeypatch.setattr(deepseek_service.urllib.request, "urlopen", fail_request)

    response = client.post("/api/system/deepseek/verify")

    assert response.status_code == 502, response.text
    assert key not in response.text
    stored = client.get("/api/system/deepseek").json()
    assert stored["verified_at"] is None
    assert stored["last_error"]
    assert key not in stored["last_error"]

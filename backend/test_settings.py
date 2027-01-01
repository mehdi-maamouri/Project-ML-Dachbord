from fastapi.testclient import TestClient

from main import app


client = TestClient(app)


def test_settings_api_returns_read_only_configuration():
    response = client.get("/api/settings")
    assert response.status_code == 200

    result = response.json()
    assert result["application"]["name"] == "CyberShield SOC"
    assert result["application"]["frontend_version"] == "0.1.0"
    assert result["api"]["url"] == "http://127.0.0.1:8000"
    assert result["api"]["backend_available"] is True

    assert result["detection"]["binary_available"] is True
    assert result["detection"]["multiclass_available"] is True
    assert result["detection"]["feature_count"] == 33
    assert result["detection"]["threshold"] == 0.5
    assert result["detection"]["threshold_mutable"] is False

    assert result["geolocation"]["provider"] == "ipwho.is"
    assert result["geolocation"]["cache_duration_seconds"] == 86400


def test_settings_api_exposes_no_secret_fields():
    response = client.get("/api/settings")
    assert response.status_code == 200

    text = str(response.json()).lower()
    for forbidden in ("api_key", "password", "secret", "token", "authorization"):
        assert forbidden not in text

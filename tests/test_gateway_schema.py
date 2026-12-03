import pytest
from security import rate_limiter
from pathlib import Path

from gateway.agent_mesh_gateway import app

PROJECT_ROOT = Path(__file__).resolve().parent.parent
GATEWAY_KEY_FILE = PROJECT_ROOT / "security" / ".gateway_client_secret"
GATEWAY_KEY = GATEWAY_KEY_FILE.read_text().strip()

HEADERS = {
    "X-Gateway-Key": GATEWAY_KEY
}

@pytest.fixture(autouse=True)
def isolate_rate_limit_database(tmp_path, monkeypatch):
    database = tmp_path / "test_rate_limits.sqlite3"
    monkeypatch.setattr(rate_limiter, "DATABASE_FILE", database)
    rate_limiter.initialize_database()

def test_missing_json_body_is_rejected():
    with app.test_client() as client:
        response = client.post(
            "/forward/agent_b",
            headers=HEADERS
        )

    assert response.status_code == 400


def test_malformed_json_is_rejected():
    with app.test_client() as client:
        response = client.post(
            "/forward/agent_b",
            headers={
                **HEADERS,
                "Content-Type": "application/json"
            },
            data='{"action": '
        )

    assert response.status_code == 400


def test_json_array_is_rejected():
    with app.test_client() as client:
        response = client.post(
            "/forward/agent_b",
            headers=HEADERS,
            json=["system_check", "message"]
        )

    assert response.status_code == 400


def test_unexpected_field_is_rejected():
    with app.test_client() as client:
        response = client.post(
            "/forward/agent_b",
            headers=HEADERS,
            json={
                "action": "system_check",
                "message": "Check system status",
                "admin": True
            }
        )

    assert response.status_code == 400


def test_non_string_action_is_rejected():
    with app.test_client() as client:
        response = client.post(
            "/forward/agent_b",
            headers=HEADERS,
            json={
                "action": 123,
                "message": "Check system status"
            }
        )

    assert response.status_code == 400


def test_non_string_message_is_rejected():
    with app.test_client() as client:
        response = client.post(
            "/forward/agent_b",
            headers=HEADERS,
            json={
                "action": "system_check",
                "message": 123
            }
        )

    assert response.status_code == 400


def test_oversized_message_is_rejected():
    with app.test_client() as client:
        response = client.post(
            "/forward/agent_b",
            headers=HEADERS,
            json={
                "action": "system_check",
                "message": "A" * 12001
            }
        )

    assert response.status_code == 400

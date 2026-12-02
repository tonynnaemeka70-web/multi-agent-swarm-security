import jwt
import pytest

from datetime import datetime, timedelta, timezone
from pathlib import Path

from security.jwt_signing import create_token
from security.jwt_auth import verify_token


PROJECT_ROOT = Path(__file__).resolve().parent.parent
PRIVATE_KEY = (
    PROJECT_ROOT / "security" / "keys" / "jwt_private.pem"
).read_text()


def test_forged_token_is_rejected():
    token = create_token(
        delegator_id="agent_a",
        permitted_tool="system_check",
        recipient_id="agent_b"
    )

    parts = token.split(".")
    signature = parts[2]

    replacement = "A" if signature[-1] != "A" else "B"
    parts[2] = signature[:-1] + replacement

    forged_token = ".".join(parts)

    valid, result = verify_token(
        forged_token,
        expected_recipient="agent_b",
        required_tool="system_check"
    )

    assert valid is False


def test_expired_token_is_rejected():
    now = datetime.now(timezone.utc)

    expired_payload = {
        "iss": "agent-mesh-gateway",
        "sub": "agent_a",
        "aud": "agent_b",
        "iat": now - timedelta(minutes=2),
        "exp": now - timedelta(seconds=10),
        "jti": "expired-test-token",
        "delegator_id": "agent_a",
        "recipient_id": "agent_b",
        "permitted_tool": "system_check",
        "scope": ["system_check"],
        "act": {"sub": "agent_a"},
        "delegation_chain": ["agent_a", "agent_b"]
    }

    expired_token = jwt.encode(
        expired_payload,
        PRIVATE_KEY,
        algorithm="RS256"
    )

    valid, result = verify_token(
        expired_token,
        expected_recipient="agent_b",
        required_tool="system_check"
    )

    assert valid is False
    assert result == "Token expired"


def test_replayed_token_is_rejected():
    # Create one valid JWT.
    token = create_token(
        delegator_id="supervisor",
        permitted_tool="system_check",
        recipient_id="agent_b"
    )

    # First verification should succeed.
    first_valid, first_result = verify_token(
        token,
        expected_recipient="agent_b",
        required_tool="system_check"
    )

    assert first_valid is True

    # Reusing the exact same JWT should fail.
    second_valid, second_result = verify_token(
        token,
        expected_recipient="agent_b",
        required_tool="system_check"
    )

    assert second_valid is False
    assert second_result == "Token replay detected"

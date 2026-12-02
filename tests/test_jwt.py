
import pytest

from security.jwt_signing import create_token
from security.jwt_auth import verify_token


@pytest.fixture
def valid_token():
    return create_token(
        delegator_id="supervisor",
        permitted_tool="system_check",
        recipient_id="agent_b"
    )


def test_valid_token_is_accepted(valid_token):
    valid, result = verify_token(
        valid_token,
        expected_recipient="agent_b",
        required_tool="system_check"
    )

    assert valid is True


def test_unauthorized_tool_is_rejected(valid_token):
    valid, result = verify_token(
        valid_token,
        expected_recipient="agent_b",
        required_tool="delete_all_files"
    )

    assert valid is False
    assert result == "Unauthorized tool"


def test_wrong_recipient_is_rejected(valid_token):
    valid, result = verify_token(
        valid_token,
        expected_recipient="agent_c",
        required_tool="system_check"
    )

    assert valid is False


def test_invalid_scope_is_rejected():
    token = create_token(
        delegator_id="supervisor",
        permitted_tool="system_check",
        recipient_id="agent_b"
    )

    valid, result = verify_token(
        token,
        expected_recipient="agent_b",
        required_tool="delete_all_files"
    )

    assert valid is False

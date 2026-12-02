
import uuid
import jwt

from datetime import datetime, timedelta, timezone
from pathlib import Path


# Locate the RSA private signing key.
SECURITY_DIR = Path(__file__).resolve().parent
PRIVATE_KEY_FILE = SECURITY_DIR / "keys" / "jwt_private.pem"

PRIVATE_KEY = PRIVATE_KEY_FILE.read_text()

ALGORITHM = "RS256"
ISSUER = "agent-mesh-gateway"
TOKEN_LIFETIME_SECONDS = 60


def create_token(delegator_id, permitted_tool, recipient_id):
    """
    Create a short-lived RS256 JWT with a restricted delegation path.
    """

    delegation_chain = [
        delegator_id,
        "gateway",
        recipient_id
    ]

    if (
        not isinstance(delegator_id, str)
        or not delegator_id
        or not isinstance(recipient_id, str)
        or not recipient_id
        or not isinstance(permitted_tool, str)
        or not permitted_tool
    ):
        raise ValueError("Invalid token identity or permission")

    now = datetime.now(timezone.utc)

    payload = {
        "iss": ISSUER,
        "sub": delegator_id,
        "aud": recipient_id,
        "iat": now,
        "exp": now + timedelta(
            seconds=TOKEN_LIFETIME_SECONDS
        ),
        "jti": str(uuid.uuid4()),
        "delegator_id": delegator_id,
        "recipient_id": recipient_id,
        "permitted_tool": permitted_tool,
        "scope": [permitted_tool],
        "act": {
            "sub": "gateway"
        },
        "delegation_chain": delegation_chain
    }

    token = jwt.encode(
        payload,
        PRIVATE_KEY,
        algorithm=ALGORITHM
    )

    return token

def get_token_jti(token):
    """Extract the JTI from a locally generated JWT for audit logging."""

    try:
        payload = jwt.decode(
            token,
            options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_aud": False
            }
        )

        return payload.get("jti")

    except jwt.InvalidTokenError:
        return None

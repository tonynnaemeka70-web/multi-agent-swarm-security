
import jwt

from pathlib import Path
from security.replay_protection import consume_token


# Locate the RSA public verification key.
SECURITY_DIR = Path(__file__).resolve().parent
PUBLIC_KEY_FILE = SECURITY_DIR / "keys" / "jwt_public.pem"

PUBLIC_KEY = PUBLIC_KEY_FILE.read_text()

ALGORITHM = "RS256"
ISSUER = "agent-mesh-gateway"


def verify_token(token, expected_recipient, required_tool):
    """
    Verify an RS256 JWT and enforce identity,
    delegation-chain, recipient, tool and replay restrictions.
    """

    try:
        payload = jwt.decode(
            token,
            PUBLIC_KEY,
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            audience=expected_recipient
        )

        # Confirm the intended recipient.
        if payload.get("recipient_id") != expected_recipient:
            return False, "Wrong recipient"

        # Confirm the original delegating service.
        if payload.get("sub") != "supervisor":
            return False, "Invalid token subject"

        if payload.get("delegator_id") != "supervisor":
            return False, "Invalid delegator"

        # Confirm the Gateway is the acting service.
        if payload.get("act") != {"sub": "gateway"}:
            return False, "Invalid acting service"

        # Confirm the permitted tool.
        if payload.get("permitted_tool") != required_tool:
            return False, "Unauthorized tool"

        # Confirm the tool is included in the token scope.
        scope = payload.get("scope")

        if not isinstance(scope, list) or required_tool not in scope:
            return False, "Unauthorized scope"

        # Enforce the exact delegation path.
        expected_chain = [
            "supervisor",
            "gateway",
            expected_recipient
        ]

        if payload.get("delegation_chain") != expected_chain:
            return False, "Invalid delegation chain"

        # Enforce one-time token usage.
        token_id = payload.get("jti")
        expiration = payload.get("exp")

        if not isinstance(token_id, str) or not token_id:
            return False, "Missing token ID"

        if not isinstance(expiration, (int, float)):
            return False, "Invalid token expiration"

        if not consume_token(token_id, expiration):
            return False, "Token replay detected"

        return True, payload

    except jwt.ExpiredSignatureError:
        return False, "Token expired"

    except jwt.InvalidIssuerError:
        return False, "Invalid issuer"

    except jwt.InvalidAudienceError:
        return False, "Invalid audience"

    except jwt.InvalidTokenError:
        return False, "Invalid token"

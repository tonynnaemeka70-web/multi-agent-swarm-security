from flask import Flask, jsonify, request, g
from uuid import uuid4, UUID

from security.jwt_auth import verify_token
from security.mtls import create_server_context, get_peer_certificate_subject
from security.audit_logger import write_audit_event


app = Flask(__name__)

AGENT_NAME = "Data Retrieval Agent"


SECURITY_RECORDS = [
    {
        "id": 1,
        "event": "Failed login",
        "severity": "Medium"
    },
    {
        "id": 2,
        "event": "Suspicious PowerShell activity",
        "severity": "High"
    },
    {
        "id": 3,
        "event": "New user account created",
        "severity": "Low"
    }
]


@app.before_request
def assign_correlation_id():
    supplied_id = request.headers.get("X-Correlation-ID", "")

    try:
        g.correlation_id = str(UUID(supplied_id))
    except (ValueError, AttributeError):
        g.correlation_id = str(uuid4())
    g.mtls_subject = get_peer_certificate_subject(request.environ)


def audit_event(event_type, decision, reason, jwt_jti=None):
    write_audit_event(
        event_type=event_type,
        correlation_id=getattr(g, "correlation_id", None),
        agent_id="agent_c",
        jwt_jti=jwt_jti,
        action="read_records",
        decision=decision,
        reason=reason,
        mtls_subject=getattr(g, "mtls_subject", None)
    )


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "agent": AGENT_NAME,
        "status": "running",
        "transport": "HTTPS with mutual TLS"
    })


@app.route("/records", methods=["GET"])
def get_records():

    auth_header = request.headers.get("Authorization", "")

    if not auth_header.startswith("Bearer "):
        audit_event(
            "agent_authentication_failure",
            "blocked",
            "Missing or invalid authorization token"
        )

        return jsonify({
            "error": "Missing or invalid authorization token"
        }), 403

    token = auth_header.split(" ", 1)[1]

    valid, result = verify_token(
        token,
        expected_recipient="agent_c",
        required_tool="read_records"
    )

    if not valid:
        audit_event(
            "agent_token_verification_failure",
            "blocked",
            str(result)
        )

        return jsonify({
            "error": result
        }), 403

    audit_event(
        "agent_records_retrieved",
        "allowed",
        "JWT verified and security records retrieved",
        jwt_jti=result.get("jti")
    )

    return jsonify({
        "agent": AGENT_NAME,
        "delegator": result["delegator_id"],
        "records": SECURITY_RECORDS,
        "status": "authorized"
    })


if __name__ == "__main__":
    tls_context = create_server_context("agent_c")

    app.run(
        host="127.0.0.1",
        port=5003,
        debug=False,
        ssl_context=tls_context
    )

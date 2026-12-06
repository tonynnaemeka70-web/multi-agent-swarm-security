from flask import Flask, request, jsonify, g
from uuid import uuid4, UUID

from security.jwt_auth import verify_token
from security.mtls import create_server_context, get_peer_certificate_subject
from security.audit_logger import write_audit_event


app = Flask(__name__)

AGENT_NAME = "Code Runner Agent"

ALLOWED_ACTIONS = {
    "system_check": "System check completed successfully",
    "security_status": "Security status check completed"
}


@app.before_request
def assign_correlation_id():
    supplied_id = request.headers.get("X-Correlation-ID", "")

    try:
        g.correlation_id = str(UUID(supplied_id))
    except (ValueError, AttributeError):
        g.correlation_id = str(uuid4())
    g.mtls_subject = get_peer_certificate_subject(request.environ)


def audit_event(event_type, decision, reason, action=None, jwt_jti=None):
    write_audit_event(
        event_type=event_type,
        correlation_id=getattr(g, "correlation_id", None),
        agent_id="agent_b",
        jwt_jti=jwt_jti,
        action=action,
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


@app.route("/execute", methods=["POST"])
def execute_task():

    data = request.get_json(silent=True) or {}
    action = data.get("action")

    if not action:
        audit_event(
            "invalid_agent_request",
            "blocked",
            "No action provided"
        )

        return jsonify({
            "error": "No action provided"
        }), 400

    if action not in ALLOWED_ACTIONS:
        audit_event(
            "unauthorized_agent_action",
            "blocked",
            "Action not in allowlist",
            action=action
        )

        return jsonify({
            "error": "Action not allowed"
        }), 403

    auth_header = request.headers.get("Authorization", "")

    if not auth_header.startswith("Bearer "):
        audit_event(
            "agent_authentication_failure",
            "blocked",
            "Missing or invalid authorization token",
            action=action
        )

        return jsonify({
            "error": "Missing or invalid authorization token"
        }), 403

    token = auth_header.split(" ", 1)[1]

    valid, result = verify_token(
        token,
        expected_recipient="agent_b",
        required_tool=action
    )

    if not valid:
        audit_event(
            "agent_token_verification_failure",
            "blocked",
            str(result),
            action=action
        )

        return jsonify({
            "error": result
        }), 403

    audit_event(
        "agent_task_completed",
        "allowed",
        "JWT verified and action completed",
        action=action,
        jwt_jti=result.get("jti")
    )

    return jsonify({
        "agent": AGENT_NAME,
        "delegator": result["delegator_id"],
        "action": action,
        "result": ALLOWED_ACTIONS[action],
        "status": "completed"
    })


if __name__ == "__main__":
    tls_context = create_server_context("agent_b")

    app.run(
        host="127.0.0.1",
        port=5002,
        debug=False,
        ssl_context=tls_context
    )

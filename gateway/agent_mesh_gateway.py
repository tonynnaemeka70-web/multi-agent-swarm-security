from flask import Flask, request, jsonify, g
from uuid import uuid4, UUID
from security.audit_logger import write_audit_event
from pathlib import Path
from security.jwt_signing import create_token, get_token_jti
from security.rate_limiter import persistent_limit
from security.quarantine import is_quarantined, quarantine_agent
import requests
import hmac
from security.mtls import create_server_context, get_peer_certificate_subject
from security.prompt_defense import inspect_content

app = Flask(__name__)

ALLOWED_REQUEST_FIELDS = {"action", "message"}
MAX_MESSAGE_LENGTH = 12000
@app.before_request
def assign_correlation_id():
    supplied_id = request.headers.get("X-Correlation-ID", "")

    try:
        g.correlation_id = str(UUID(supplied_id))
    except (ValueError, AttributeError):
        g.correlation_id = str(uuid4())
    g.mtls_subject = get_peer_certificate_subject(request.environ)
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Certificate paths.
CA_CERT = PROJECT_ROOT / "security" / "certs" / "ca" / "root_ca.crt"

CERT_DIR = PROJECT_ROOT / "security" / "certs" / "services"

GATEWAY_CERT = CERT_DIR / "gateway.crt"
GATEWAY_KEY = CERT_DIR / "gateway.key"

# Load the gateway client secret.
GATEWAY_SECRET_FILE = (
    PROJECT_ROOT / "security" / ".gateway_client_secret"
)

GATEWAY_SECRET = GATEWAY_SECRET_FILE.read_text().strip()

# Registered agents.
AGENTS = {
    "agent_b": {
        "url": "https://127.0.0.1:5002",
        "actions": ["system_check", "security_status"],
        "method": "POST",
        "endpoint": "/execute"
    },
    "agent_c": {
        "url": "https://127.0.0.1:5003",
        "actions": ["read_records"],
        "method": "GET",
        "endpoint": "/records"
    }
}

def audit_event(
    event_type,
    agent_id=None,
    action=None,
    decision=None,
    reason=None,
    jwt_jti=None,
    content_tainted=None,
    content_path=None,
    indicator=None
):
    write_audit_event(
        event_type=event_type,
        correlation_id=getattr(g, "correlation_id", None),
        agent_id=agent_id,
        jwt_jti=jwt_jti,
        action=action,
        decision=decision,
        reason=reason,
        mtls_subject=getattr(g, "mtls_subject", None),
        content_tainted=content_tainted,
        content_path=content_path,
        indicator=indicator
    )


def sanitize_input(content):
    """Return the complete prompt-defense inspection result."""
    return inspect_content(content)

@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "gateway": "Agent Mesh Security Gateway",
        "status": "running"
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "healthy",
        "protected_agents": list(AGENTS.keys())
    })

@app.route("/forward/<agent_id>", methods=["POST"])
@persistent_limit
def forward_request(agent_id):

    if agent_id not in AGENTS:
        audit_event(
            event_type="unknown_agent_request",
            agent_id=agent_id,
            decision="blocked",
            reason="Requested agent is not registered"
        )
        return jsonify({"error": "Unknown agent"}), 404

    # Block agents currently in quarantine.
    if is_quarantined(agent_id):
        audit_event(
            event_type="quarantined_agent_access_attempt",
            agent_id=agent_id,
            decision="blocked",
            reason="Agent is currently quarantined"
        )
        return jsonify({
            "error": "Agent is quarantined",
            "agent_id": agent_id
        }), 403

    # Authenticate the caller.
    supplied_secret = request.headers.get("X-Gateway-Key", "")

    if not hmac.compare_digest(supplied_secret, GATEWAY_SECRET):
        audit_event(
            event_type="gateway_authentication_failure",
            agent_id=agent_id,
            decision="blocked",
            reason="Invalid gateway client credentials"
        )
        return jsonify({
            "error": "Unauthorized gateway client"
        }), 403

    # Enforce JSON content type.
    if not request.is_json:
        audit_event(
            event_type="invalid_request_format",
            agent_id=agent_id,
            decision="blocked",
            reason="Request must use JSON content type"
        )
        return jsonify({"error": "Content-Type must be application/json"}), 400

    data = request.get_json(silent=True)

    # Reject malformed JSON and non-object JSON values.
    if not isinstance(data, dict):
        audit_event(
            event_type="invalid_request_schema",
            agent_id=agent_id,
            decision="blocked",
            reason="Request body must be a valid JSON object"
        )
        return jsonify({"error": "Request body must be a valid JSON object"}), 400

    # Reject fields outside the permitted request schema.
    unexpected_fields = set(data.keys()) - ALLOWED_REQUEST_FIELDS

    if unexpected_fields:
        audit_event(
            event_type="unexpected_request_fields",
            agent_id=agent_id,
            decision="blocked",
            reason="Request contains unexpected fields"
        )
        return jsonify({
            "error": "Unexpected request fields",
            "fields": sorted(unexpected_fields)
        }), 400

    action = data.get("action")
    message = data.get("message", "")

    if not isinstance(action, str) or not action:
        audit_event(
            event_type="invalid_action",
            agent_id=agent_id,
            decision="blocked",
            reason="Action is missing or invalid"
        )
        return jsonify({"error": "Action is required"}), 400

    if not isinstance(message, str):
        audit_event(
            event_type="invalid_message",
            agent_id=agent_id,
            action=action,
            decision="blocked",
            reason="Message must be text"
        )
        return jsonify({"error": "Message must be text"}), 400

    if len(message) > MAX_MESSAGE_LENGTH:
        audit_event(
            event_type="oversized_message",
            agent_id=agent_id,
            action=action,
            decision="blocked",
            reason="Message exceeds maximum permitted length"
        )
        return jsonify({"error": "Message exceeds maximum length"}), 400

    if action not in AGENTS[agent_id]["actions"]:
        audit_event(
            event_type="unauthorized_action",
            agent_id=agent_id,
            action=action,
            decision="blocked",
            reason="Action is not permitted for this agent"
        )
        return jsonify({
            "error": "Action not permitted for this agent"
        }), 403

    inspection = sanitize_input(message)

    if not inspection["allowed"]:
        audit_event(
            event_type="prompt_injection_attempt",
            agent_id=agent_id,
            action=action,
            decision="blocked",
            reason=inspection["reason"],
            content_tainted=inspection["tainted"],
            content_path=inspection.get("path"),
            indicator=inspection.get("indicator")
        )
        return jsonify({
            "error": "Suspicious inter-agent instruction blocked"
        }), 403

    # Create a signed JWT for the destination agent.
    token = create_token(
        delegator_id="supervisor",
        permitted_tool=action,
        recipient_id=agent_id
    )

    token_jti = get_token_jti(token)

    audit_event(
        event_type="agent_delegation",
        agent_id=agent_id,
        action=action,
        decision="allowed",
        reason="Signed JWT created for authorized agent",
        jwt_jti=token_jti,
        content_tainted=inspection["tainted"],
        content_path=inspection.get("path"),
        indicator=inspection.get("indicator")
    )

    # mTLS client authentication.
    tls_options = {
        "verify": str(CA_CERT),
        "cert": (
            str(GATEWAY_CERT),
            str(GATEWAY_KEY)
        ),
        "timeout": 5
    }

    try:
        if AGENTS[agent_id]["method"] == "GET":
            response = requests.get(
                AGENTS[agent_id]["url"] + AGENTS[agent_id]["endpoint"],
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-Correlation-ID": g.correlation_id
                },
                **tls_options
            )
        else:
            response = requests.post(
                AGENTS[agent_id]["url"] + AGENTS[agent_id]["endpoint"],
                json={"action": action},
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-Correlation-ID": g.correlation_id
                },
                **tls_options
            )

        try:
            agent_result = response.json()
        except ValueError:
            agent_result = {"error": "Invalid agent response"}

        # Inspect the complete structured agent response.
        inspection = sanitize_input(agent_result)

        if not inspection["allowed"]:
            quarantine_agent(
                agent_id,
                "Suspicious content detected in agent response"
            )

            audit_event(
                event_type="agent_quarantined",
                agent_id=agent_id,
                action=action,
                decision="quarantined",
                reason=inspection["reason"],
                jwt_jti=token_jti,
                content_tainted=inspection["tainted"],
                content_path=inspection.get("path"),
                indicator=inspection.get("indicator")
            )

            audit_event(
                event_type="suspicious_agent_response",
                agent_id=agent_id,
                action=action,
                decision="blocked",
                reason=inspection["reason"],
                jwt_jti=token_jti,
                content_tainted=inspection["tainted"],
                content_path=inspection.get("path"),
                indicator=inspection.get("indicator")
            )
            return jsonify({
                "error": "Suspicious content detected in agent response",
                "destination": agent_id
            }), 502

        audit_event(
            event_type="agent_forwarding_completed",
            agent_id=agent_id,
            action=action,
            decision="allowed",
            reason="Agent response received",
            jwt_jti=token_jti
        )

        return jsonify({
            "gateway": "Agent Mesh Security Gateway",
            "destination": agent_id,
            "agent_status": response.status_code,
            "agent_response": agent_result
        }), response.status_code

    except requests.RequestException:
        audit_event(
            event_type="agent_connection_failure",
            agent_id=agent_id,
            action=action,
            decision="blocked",
            reason="Could not reach destination agent",
            jwt_jti=token_jti
        )
        return jsonify({
            "error": "Could not reach destination agent"
        }), 502

if __name__ == "__main__":
    context = create_server_context("gateway")
    app.run(
        host="127.0.0.1",
        port=5000,
        ssl_context=context,
        debug=False
    )

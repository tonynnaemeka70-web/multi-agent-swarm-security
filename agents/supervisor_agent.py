
from flask import Flask, request, jsonify
from security.mtls import create_server_context
from pathlib import Path
import requests

app = Flask(__name__)

AGENT_NAME = "Supervisor Agent"

PROJECT_ROOT = Path(__file__).resolve().parent.parent

CA_CERT = (
    PROJECT_ROOT / "security" / "certs" / "ca" / "root_ca.crt"
)

CERT_DIR = PROJECT_ROOT / "security" / "certs" / "services"

SUPERVISOR_CERT = CERT_DIR / "supervisor.crt"
SUPERVISOR_KEY = CERT_DIR / "supervisor.key"

GATEWAY_SECRET_FILE = (
    PROJECT_ROOT / "security" / ".gateway_client_secret"
)

GATEWAY_SECRET = GATEWAY_SECRET_FILE.read_text().strip()

GATEWAY_URL = "https://127.0.0.1:5000"


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "agent": AGENT_NAME,
        "status": "running",
        "transport": "HTTPS with mutual TLS",
        "role": "Task Orchestrator"
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "agent": AGENT_NAME,
        "status": "healthy"
    })


@app.route("/task", methods=["POST"])
def receive_task():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "A JSON object is required"}), 400

    agent_id = data.get("agent_id")
    action = data.get("action")
    message = data.get("message", "")

    allowed_actions = {
        "agent_b": ["system_check", "security_status"],
        "agent_c": ["read_records"]
    }

    if not isinstance(agent_id, str) or agent_id not in allowed_actions:
        return jsonify({"error": "Invalid destination agent"}), 400

    if not isinstance(action, str) or action not in allowed_actions[agent_id]:
        return jsonify({"error": "Action not permitted"}), 403

    if not isinstance(message, str) or len(message) > 1000:
        return jsonify({"error": "Invalid or oversized message"}), 400

    try:
        response = requests.post(
            f"{GATEWAY_URL}/forward/{agent_id}",
            json={
                "action": action,
                "message": message
            },
            headers={
                "X-Gateway-Key": GATEWAY_SECRET
            },
            verify=str(CA_CERT),
            cert=(
                str(SUPERVISOR_CERT),
                str(SUPERVISOR_KEY)
            ),
            timeout=10
        )

        try:
            result = response.json()
        except ValueError:
            result = {"error": "Invalid Gateway response"}

        return jsonify({
            "agent": AGENT_NAME,
            "destination": agent_id,
            "gateway_status": response.status_code,
            "result": result,
            "status": "completed" if response.ok else "failed"
        }), response.status_code

    except requests.RequestException:
        return jsonify({
            "error": "Could not communicate securely with Gateway"
        }), 502


if __name__ == "__main__":

    tls_context = create_server_context("supervisor")

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False,
        ssl_context=tls_context
    )

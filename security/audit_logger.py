import json
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = PROJECT_ROOT / "logs"
AUDIT_LOG_FILE = LOG_DIR / "swarm_audit.jsonl"

LOG_LOCK = Lock()


def write_audit_event(
    event_type,
    correlation_id=None,
    agent_id=None,
    jwt_jti=None,
    action=None,
    decision=None,
    reason=None,
    mtls_subject=None,
    content_tainted=None,
    content_path=None,
    indicator=None
):
    """Write one structured security event to the JSONL audit log."""

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "correlation_id": correlation_id,
        "agent_id": agent_id,
        "jwt_jti": jwt_jti,
        "action": action,
        "decision": decision,
        "reason": reason,
        "mtls_subject": mtls_subject,
        "content_tainted": content_tainted,
        "content_path": content_path,
        "indicator": indicator
    }

    LOG_DIR.mkdir(parents=True, exist_ok=True)

    with LOG_LOCK:
        with AUDIT_LOG_FILE.open("a", encoding="utf-8") as log_file:
            log_file.write(json.dumps(event) + "\n")

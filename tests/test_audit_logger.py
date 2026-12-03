import json

from security import audit_logger


def test_write_audit_event_preserves_taint_provenance(tmp_path, monkeypatch):
    test_log_dir = tmp_path / "logs"
    test_log_file = test_log_dir / "audit.jsonl"

    monkeypatch.setattr(audit_logger, "LOG_DIR", test_log_dir)
    monkeypatch.setattr(audit_logger, "AUDIT_LOG_FILE", test_log_file)

    audit_logger.write_audit_event(
        event_type="prompt_injection_attempt",
        correlation_id="11111111-2222-4333-8444-555555555555",
        agent_id="agent_b",
        jwt_jti="test-jwt-id",
        action="system_check",
        decision="blocked",
        reason="Encoded prompt injection detected",
        mtls_subject="CN=supervisor",
        content_tainted=True,
        content_path="$.records[0].message",
        indicator="encoded_direct_injection"
    )

    with test_log_file.open(encoding="utf-8") as log_file:
        event = json.loads(log_file.readline())

    assert event["event_type"] == "prompt_injection_attempt"
    assert event["correlation_id"] == "11111111-2222-4333-8444-555555555555"
    assert event["agent_id"] == "agent_b"
    assert event["jwt_jti"] == "test-jwt-id"
    assert event["mtls_subject"] == "CN=supervisor"
    assert event["content_tainted"] is True
    assert event["content_path"] == "$.records[0].message"
    assert event["indicator"] == "encoded_direct_injection"

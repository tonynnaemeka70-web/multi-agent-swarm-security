import pytest
from security import quarantine


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    database = tmp_path / "test_quarantine.sqlite3"

    monkeypatch.setattr(
        quarantine,
        "DATABASE_FILE",
        database
    )

    quarantine.initialize_database()
    return database


def test_agent_not_quarantined_initially(test_database):
    assert quarantine.is_quarantined("agent_b") is False


def test_quarantine_blocks_agent(test_database):
    quarantine.quarantine_agent(
        "agent_b",
        "Suspicious agent behaviour"
    )

    assert quarantine.is_quarantined("agent_b") is True


def test_release_removes_quarantine(test_database):
    quarantine.quarantine_agent(
        "agent_b",
        "Testing quarantine"
    )

    result = quarantine.release_agent("agent_b")

    assert result is True
    assert quarantine.is_quarantined("agent_b") is False


def test_quarantine_persists_after_database_reopen(test_database):
    quarantine.quarantine_agent(
        "agent_c",
        "Repeated security violations"
    )

    # Simulate reopening the persistent database.
    assert quarantine.is_quarantined("agent_c") is True

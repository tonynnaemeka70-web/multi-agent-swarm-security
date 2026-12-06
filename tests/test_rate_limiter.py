import pytest

from flask import Flask, jsonify
from security import rate_limiter


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    database = tmp_path / "test_rate_limits.sqlite3"

    monkeypatch.setattr(
        rate_limiter,
        "DATABASE_FILE",
        database
    )

    rate_limiter.initialize_database()

    return database


def create_test_app():
    app = Flask(__name__)

    @app.route("/test")
    @rate_limiter.persistent_limit
    def test_endpoint():
        return jsonify({"message": "Request allowed"}), 200

    return app


def test_allows_first_ten_requests(test_database):
    app = create_test_app()

    with app.test_client() as client:
        for _ in range(10):
            response = client.get("/test")
            assert response.status_code == 200


def test_blocks_eleventh_request(test_database):
    app = create_test_app()

    with app.test_client() as client:
        for _ in range(10):
            client.get("/test")

        response = client.get("/test")

        assert response.status_code == 429


def test_rate_limit_persists_after_app_restart(test_database):
    first_app = create_test_app()

    with first_app.test_client() as client:
        for _ in range(10):
            client.get("/test")

    # Simulate an application restart.
    second_app = create_test_app()

    with second_app.test_client() as client:
        response = client.get("/test")

        assert response.status_code == 429

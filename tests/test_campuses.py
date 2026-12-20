from app import create_app
from app.config import Config


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-campuses-secret-key"


class FakeCursor:
    def __init__(self):
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql):
        assert "FROM campuses" in sql
        assert "is_active = TRUE" in sql

    def fetchall(self):
        return self.rows


class FakeConnection:
    def cursor(self):
        return FakeCursor()


def test_list_campuses_returns_active_campuses(monkeypatch):
    app = create_app(TestConfig)
    monkeypatch.setattr("app.routes.campuses.get_db", lambda: FakeConnection())

    response = app.test_client().get("/api/campuses/")

    assert response.status_code == 200
    assert response.get_json() == {"campuses": []}

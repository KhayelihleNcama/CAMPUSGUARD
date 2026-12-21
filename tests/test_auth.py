import psycopg
import pytest

from app import create_app
from app.config import Config
from app.security import hash_password


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-auth-secret-key"


class FakeTransaction:
    def __init__(self, db):
        self.db = db

    def __enter__(self):
        self.db.in_transaction = True
        return self

    def __exit__(self, exc_type, exc, tb):
        self.db.in_transaction = False
        return False


class FakeCursor:
    def __init__(self, db):
        self.db = db
        self._one = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=None):
        query = " ".join(sql.split()).upper()
        self.db.query_transactions.append(self.db.in_transaction)

        if query.startswith("INSERT INTO USERS"):
            assert params is not None
            full_name, email, password_hash, role = params
            if email in self.db.users_by_email:
                raise psycopg.errors.UniqueViolation("duplicate email")
            user_id = self.db.next_id
            self.db.next_id += 1
            user = {
                "user_id": user_id,
                "full_name": full_name,
                "email": email,
                "password_hash": password_hash,
                "role": role,
                "account_status": "ACTIVE",
            }
            self.db.users_by_email[email] = user
            self._one = dict(user)

        elif query.startswith("SELECT USER_ID"):
            assert params is not None
            (email,) = params
            user = self.db.users_by_email.get(email)
            self._one = dict(user) if user else None

        elif query.startswith("INSERT INTO AUDIT_LOGS"):
            self.db.audit_logs.append(params)
            self.db.audit_transactions.append(self.db.in_transaction)
            self._one = None

    def fetchone(self):
        return self._one


class FakeConnection:
    def __init__(self):
        self.users_by_email = {}
        self.audit_logs = []
        self.audit_transactions = []
        self.query_transactions = []
        self.next_id = 1

    def transaction(self):
        return FakeTransaction(self)

    def cursor(self):
        return FakeCursor(self)


@pytest.fixture()
def fake_db():
    return FakeConnection()


@pytest.fixture()
def app(fake_db, monkeypatch):
    application = create_app(TestConfig)
    monkeypatch.setattr("app.routes.auth.get_db", lambda _app: fake_db)
    return application


@pytest.fixture()
def client(app):
    return app.test_client()


def test_register_rejects_non_dut_email(client):
    res = client.post(
        "/auth/register",
        json={
            "full_name": "Sipho Dlamini",
            "email": "sipho@gmail.com",
            "password": "StrongPassword123",
            "role": "STUDENT",
        },
    )
    assert res.status_code == 400
    assert "DUT email" in res.get_json()["error"]


@pytest.mark.parametrize("email,role", [
    ("22101234@dut4life.ac.za", "STUDENT"),
    ("lecturer@dut.ac.za", "STAFF"),
])
def test_register_accepts_dut_domains_for_student_and_staff(client, fake_db, email, role):
    res = client.post(
        "/auth/register",
        json={
            "full_name": "Thabo Mokoena",
            "email": email,
            "password": "StrongPassword123",
            "role": role,
        },
    )
    assert res.status_code == 201
    body = res.get_json()
    assert body["role"] == role
    assert fake_db.users_by_email[email]["password_hash"] != "StrongPassword123"


def test_register_downgrades_self_requested_admin_role(client, fake_db):
    res = client.post(
        "/auth/register",
        json={
            "full_name": "Escalation Attempt",
            "email": "22109999@dut4life.ac.za",
            "password": "StrongPassword123",
            "role": "ADMIN",
        },
    )
    assert res.status_code == 201
    assert res.get_json()["role"] == "STUDENT"
    assert fake_db.users_by_email["22109999@dut4life.ac.za"]["role"] == "STUDENT"


def test_register_duplicate_email_returns_409(client, fake_db):
    payload = {
        "full_name": "Zanele Khumalo",
        "email": "22105555@dut4life.ac.za",
        "password": "StrongPassword123",
    }
    assert client.post("/auth/register", json=payload).status_code == 201
    dup = client.post("/auth/register", json=payload)
    assert dup.status_code == 409


def test_login_verifies_password_and_sets_session(client, fake_db):
    email = "officer1@dut.ac.za"
    fake_db.users_by_email[email] = {
        "user_id": 7,
        "full_name": "Officer One",
        "email": email,
        "password_hash": hash_password("OfficerPass123"),
        "role": "OFFICER",
        "account_status": "ACTIVE",
    }
    with client.session_transaction() as sess:
        sess["csrf_token"] = "before-login"
        csrf_before_login = sess["csrf_token"]
    assert csrf_before_login

    bad = client.post("/auth/login", json={"email": email, "password": "WrongPassword"})
    assert bad.status_code == 401

    ok = client.post("/auth/login", json={"email": email, "password": "OfficerPass123"})
    assert ok.status_code == 200
    assert ok.get_json() == {"user_id": 7, "role": "OFFICER"}

    with client.session_transaction() as sess:
        assert sess["user_id"] == 7
        assert sess["role"] == "OFFICER"
        assert sess["csrf_token"] != csrf_before_login

    login_audits = [
        params for params in fake_db.audit_logs if params[1] == "AUTH_LOGIN"
    ]
    assert len(login_audits) == 1
    assert fake_db.audit_transactions[-1] is True
    assert all(fake_db.query_transactions)


@pytest.mark.parametrize(
    ("role", "expected_path"),
    [
        ("ADMIN", "/incidents/queue"),
        ("OFFICER", "/incidents/queue"),
        ("STUDENT", "/incidents/mine"),
        ("STAFF", "/incidents/mine"),
    ],
)
def test_form_login_redirects_to_registered_role_route(
    client, fake_db, role, expected_path
):
    email = f"redirect-{role.lower()}@dut.ac.za"
    fake_db.users_by_email[email] = {
        "user_id": 25,
        "full_name": "Login Redirect User",
        "email": email,
        "password_hash": hash_password("OfficerPass123"),
        "role": role.lower(),
        "account_status": "ACTIVE",
    }

    response = client.post(
        "/auth/login",
        data={"email": email, "password": "OfficerPass123"},
    )

    assert response.status_code == 302
    assert response.location.endswith(expected_path)
    with client.session_transaction() as session:
        assert session["role"] == role


def test_login_blocks_suspended_account(client, fake_db):
    email = "22107777@dut4life.ac.za"
    fake_db.users_by_email[email] = {
        "user_id": 9,
        "full_name": "Suspended User",
        "email": email,
        "password_hash": hash_password("SecretPass123"),
        "role": "STUDENT",
        "account_status": "SUSPENDED",
    }

    res = client.post("/auth/login", json={"email": email, "password": "SecretPass123"})
    assert res.status_code == 403


def test_logout_clears_session_and_records_audit(client, fake_db):
    with client.session_transaction() as sess:
        sess["user_id"] = 7
        sess["role"] = "OFFICER"
        sess["full_name"] = "Officer One"
        sess["csrf_token"] = "before-logout"

    res = client.post("/auth/logout", headers={"X-Requested-With": "XMLHttpRequest"}, json={})
    assert res.status_code == 200
    assert res.get_json() == {"status": "logged_out"}

    with client.session_transaction() as sess:
        assert "user_id" not in sess
        assert "role" not in sess
        assert sess["csrf_token"] != "before-logout"

    assert any(params[1] == "AUTH_LOGOUT" for params in fake_db.audit_logs)

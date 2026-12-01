import pytest
from werkzeug.security import generate_password_hash
from db.base import db
from models import Assessment, User, AuditEvent
from tests.helpers import as_user, post, assessment


def test_only_patient_can_create_and_read_owned_snapshot(app, client, accounts):
    assert post(client, "/assessments", {}).status_code == 401
    as_user(client, accounts["patient"])
    item = assessment(client, prob=0, risk_score=0)
    assert item["result"]["prob"] != 0
    assert client.get(f"/assessments/{item['id']}").status_code == 200
    for actor in ("other", "doctor", "admin"):
        as_user(client, accounts[actor])
        assert client.get(f"/assessments/{item['id']}").status_code == 404
    assert post(client, "/assessments", {}).status_code == 403
    with app.app_context():
        row = db.session.query(Assessment).one()
        assert "Patient Sensitive Name" not in row.envelope
        assert not hasattr(row, "risk_score")
        assert db.session.query(AuditEvent).filter_by(outcome="404").count() >= 3


@pytest.mark.parametrize("field,value", [("age", -1), ("age", "nan"), ("height", 0), ("weight", True),
    ("glucose", "infinity"), ("hypertension", 2), ("gender", "invalid"), ("name", ""), ("smoking", []), ("age", None)])
def test_input_validation(client, accounts, field, value):
    from tests.helpers import INPUTS
    as_user(client, accounts["patient"])
    assert post(client, "/assessments", dict(INPUTS, **{field: value})).status_code == 400


def test_registration_cannot_assign_privileges_and_requires_csrf(client):
    data = dict(username="new-patient", password="long-password", role="admin")
    assert client.post("/auth/register", json=data).status_code == 400
    assert post(client, "/auth/register", data).status_code == 403
    data.pop("role")
    response = post(client, "/auth/register", data)
    assert response.status_code == 200 and response.get_json()["role"] == "patient"
    assert client.get("/logout").status_code == 405
    assert client.post("/auth/logout", json={}).status_code == 400
    assert post(client, "/auth/logout", {}).status_code == 200
    assert post(client, "/auth/login", data).status_code == 200


def test_admin_role_is_not_taken_from_cookie_flag(client, accounts):
    as_user(client, accounts["patient"])
    with client.session_transaction() as session:
        session["admin"] = True
    assert client.get("/admin").status_code == 403
    assert post(client, f"/admin/doctors/{accounts['unverified']}/verify", {}).status_code == 403
    as_user(client, accounts["admin"])
    assert post(client, f"/admin/doctors/{accounts['unverified']}/verify", {}).get_json()["verification_status"] == "verified"
    assert client.get("/admin").status_code == 200
    assert client.get("/admin/view/1").status_code == 404


def test_inactive_session_is_rejected(app, client, accounts):
    as_user(client, accounts["patient"])
    with app.app_context():
        db.session.get(User, accounts["patient"]).account_status = "disabled"
        db.session.commit()
    assert client.get("/assessments").status_code == 401


def test_cookie_cache_and_form_csrf(client, accounts):
    as_user(client, accounts["patient"])
    page = client.get("/calculator")
    assert b'name="csrf_token"' in page.data
    assert page.headers["Cache-Control"] == "no-store"
    assert "HttpOnly" in page.headers.get("Set-Cookie", "")
    assert b'csrf_token' in client.get('/share').data


def test_login_is_rate_limited(app, client):
    app.config["RATE_LIMIT_ENABLED"] = True
    for _ in range(10):
        assert post(client, "/auth/login", dict(username="missing", password="password123")).status_code == 401
    assert post(client, "/auth/login", dict(username="missing", password="password123")).status_code == 429

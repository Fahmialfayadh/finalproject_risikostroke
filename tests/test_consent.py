import io
from datetime import timedelta
import pytest
from db.base import db
from models import AccessGrant, User
from models.healthcare import now
from tests.helpers import assessment, as_user, post, sample_pdf


def connection(client, accounts, scope):
    as_user(client, accounts["patient"])
    response = post(client, "/consultations/invitations", dict(doctor_username="doctor", resources=scope))
    assert response.status_code == 201, response.data
    return response.get_json()["id"]


def request_access(client, accounts, connection_id, scope, allow_download=False):
    as_user(client, accounts["doctor"])
    response = post(client, "/access-requests", dict(consultation_id=connection_id,
        resources=scope, purpose="Review during consultation", allow_download=allow_download,
        requested_expiry=(now() + timedelta(days=1)).isoformat() + "Z"))
    assert response.status_code == 201, response.data
    return response.get_json()["id"]


def approve(client, accounts, request_id):
    as_user(client, accounts["patient"])
    response = post(client, f"/access-requests/{request_id}/approve", {})
    assert response.status_code == 200, response.data
    return response.get_json()["grant_id"]


def test_only_patient_connection_and_verified_doctor_may_request(client, accounts):
    for actor, expected in [("patient", 403), ("unverified", 403), ("doctor", 404)]:
        as_user(client, accounts[actor])
        assert post(client, "/access-requests", dict(consultation_id="unknown")).status_code == expected
    as_user(client, accounts["patient"])
    item = assessment(client)
    scope = [dict(type="assessment", id=item["id"])]
    assert post(client, "/consultations/invitations", dict(doctor_username="unverified", resources=scope)).status_code == 400
    invite = connection(client, accounts, scope)
    as_user(client, accounts["unverified"])
    assert post(client, "/access-requests", dict(consultation_id=invite)).status_code == 403


def test_pending_rejected_and_foreign_scopes_are_denied(client, accounts):
    as_user(client, accounts["patient"])
    item = assessment(client)
    scope = [dict(type="assessment", id=item["id"])]
    invite = connection(client, accounts, scope)
    request_id = request_access(client, accounts, invite, scope)
    assert client.get(f"/assessments/{item['id']}").status_code == 404
    as_user(client, accounts["other"])
    assert post(client, f"/access-requests/{request_id}/approve", {}).status_code == 404
    other = assessment(client)
    assert post(client, "/consultations/invitations", dict(doctor_username="doctor", resources=scope)).status_code == 404
    as_user(client, accounts["patient"])
    assert post(client, f"/access-requests/{request_id}/reject", {}).status_code == 200
    assert post(client, f"/access-requests/{request_id}/approve", {}).status_code == 409
    as_user(client, accounts["doctor"])
    assert client.get(f"/assessments/{item['id']}").status_code == 404
    assert client.get(f"/assessments/{other['id']}").status_code == 404


@pytest.mark.parametrize("end", ["revoked", "expired", "doctor_disabled", "verification_removed"])
def test_exact_scopes_expiry_and_revocation(app, client, accounts, end):
    as_user(client, accounts["patient"])
    item, unshared = assessment(client), assessment(client, age=65)
    scope = [dict(type="assessment", id=item["id"])]
    invite = connection(client, accounts, scope)
    request_id = request_access(client, accounts, invite, scope)
    grant_id = approve(client, accounts, request_id)
    as_user(client, accounts["doctor"])
    assert client.get(f"/assessments/{item['id']}").status_code == 200
    assert client.get(f"/assessments/{item['id']}/view").status_code == 200
    assert client.get(f"/assessments/{unshared['id']}").status_code == 404
    assert len(client.get("/shared/resources").get_json()) == 1
    as_user(client, accounts["patient"])
    future = assessment(client)
    if end == "revoked":
        assert post(client, f"/access-grants/{grant_id}/revoke", {}).status_code == 200
    else:
        with app.app_context():
            if end == "expired":
                db.session.get(AccessGrant, grant_id).expires_at = now() - timedelta(seconds=1)
            elif end == "doctor_disabled":
                db.session.get(User, accounts["doctor"]).account_status = "disabled"
            else:
                db.session.get(User, accounts["doctor"]).verification_status = "unverified"
            db.session.commit()
    as_user(client, accounts["doctor"])
    assert client.get(f"/assessments/{item['id']}").status_code in {401, 404}
    assert client.get(f"/assessments/{future['id']}").status_code in {401, 404}


@pytest.mark.parametrize("allow_download", [False, True])
def test_report_and_document_download_policies(client, accounts, allow_download):
    as_user(client, accounts["patient"])
    item = assessment(client)
    report = post(client, f"/assessments/{item['id']}/reports", {}).get_json()
    uploaded = post(client, "/documents", data={"document": (io.BytesIO(sample_pdf()), "supplement.pdf")}).get_json()
    scope = [dict(type="report", id=report["id"]), dict(type="document", id=uploaded["id"])]
    invite = connection(client, accounts, scope)
    request_id = request_access(client, accounts, invite, scope, allow_download)
    assert client.get(report["download_url"]).status_code == 404
    grant_id = approve(client, accounts, request_id)
    as_user(client, accounts["doctor"])
    assert client.get(f"/reports/{report['id']}/view").status_code == 200
    assert client.get(report["download_url"]).status_code == (200 if allow_download else 404)
    assert client.get(f"/documents/{uploaded['id']}").status_code == 200
    assert client.get(f"/documents/{uploaded['id']}?download=1").status_code == (200 if allow_download else 404)
    assert client.get(f"/assessments/{item['id']}").status_code == 404
    as_user(client, accounts["patient"])
    post(client, f"/access-grants/{grant_id}/revoke", {})
    as_user(client, accounts["doctor"])
    assert client.get(f"/reports/{report['id']}/view").status_code == 404
    assert client.get(f"/documents/{uploaded['id']}").status_code == 404


def test_doctor_cannot_expand_patient_offered_scope(client, accounts):
    as_user(client, accounts["patient"])
    item, second = assessment(client), assessment(client)
    scope = [dict(type="assessment", id=item["id"])]
    invite = connection(client, accounts, scope)
    as_user(client, accounts["doctor"])
    data = dict(consultation_id=invite, resources=[dict(type="assessment", id=second["id"])],
                purpose="Consultation", requested_expiry=(now() + timedelta(days=1)).isoformat() + "Z")
    assert post(client, "/access-requests", data).status_code == 403

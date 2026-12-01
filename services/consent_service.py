import json
from datetime import timedelta, datetime, timezone
from flask import abort
from sqlalchemy import update
from db.base import db
from models import User, Consultation, ConsentRequest, AccessGrant, GrantResource
from models.healthcare import now, identifier
from services.authorization_service import resource
from services.audit_service import audit


def scope_for(patient_id, entries):
    if not isinstance(entries, list) or not 1 <= len(entries) <= 50:
        abort(400, "Select 1 to 50 specific resources")
    result, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict):
            abort(400, "Invalid scope")
        kind, resource_id = entry.get("type"), entry.get("id")
        if not isinstance(kind, str) or not isinstance(resource_id, str):
            abort(400, "Invalid scope")
        item = resource(kind, resource_id)
        if item.patient_id != patient_id or (kind == "document" and item.object_type != "supplemental"):
            abort(404)
        if (kind, item.id) not in seen:
            result.append(dict(type=kind, id=item.id, version=item.version))
            seen.add((kind, item.id))
    return result


def invite(patient, username, entries):
    doctor = db.session.query(User).filter_by(username=username, role="doctor", account_status="active",
                                             verification_status="verified").first()
    if not doctor:
        abort(400, "Verified doctor not found")
    connection = Consultation(id=identifier(), patient_id=patient.id, doctor_id=doctor.id,
                               offered_scope=json.dumps(scope_for(patient.id, entries)))
    db.session.add(connection)
    audit("consultation.invited", "consultation", connection.id)
    db.session.commit()
    return connection


def create_request(doctor, data):
    connection_id = data.get("consultation_id")
    if not isinstance(connection_id, str):
        abort(400, "Consultation required")
    connection = db.session.get(Consultation, connection_id)
    if not connection or connection.doctor_id != doctor.id or connection.status != "active":
        abort(404)
    scope = scope_for(connection.patient_id, data.get("resources"))
    offered = json.loads(connection.offered_scope)
    if any(item not in offered for item in scope):
        abort(403, "Resource was not offered by the patient")
    purpose = data.get("purpose", "")
    if not isinstance(purpose, str) or not 3 <= len(purpose.strip()) <= 500:
        abort(400, "Purpose must contain 3 to 500 characters")
    try:
        expiry = datetime.fromisoformat(data["requested_expiry"].replace("Z", "+00:00"))
        if expiry.tzinfo is None:
            raise ValueError()
        expiry = expiry.astimezone(timezone.utc).replace(tzinfo=None)
        if not now() < expiry <= now() + timedelta(days=30):
            raise ValueError()
    except (ValueError, KeyError, AttributeError, TypeError):
        abort(400, "Expiry must be a UTC timestamp within 30 days")
    allow_download = data.get("allow_download", False)
    if not isinstance(allow_download, bool):
        abort(400, "allow_download must be boolean")
    item = ConsentRequest(id=identifier(), consultation_id=connection.id, patient_id=connection.patient_id,
                          doctor_id=doctor.id, purpose=purpose.strip(), requested_expiry=expiry,
                          allow_download=allow_download, scope=json.dumps(scope))
    db.session.add(item)
    audit("consent.requested", "access_request", item.id)
    db.session.commit()
    return item


def decide(patient, request_id, action):
    item = db.session.get(ConsentRequest, request_id)
    is_owner = item and patient.role == "patient" and item.patient_id == patient.id
    is_requester_cancel = item and patient.role == "doctor" and item.doctor_id == patient.id and action == "cancel"
    if not is_owner and not is_requester_cancel:
        abort(404)
    if item.status != "PENDING":
        abort(409, "Request is no longer pending")
    timestamp = now()
    if item.requested_expiry <= timestamp:
        item.status = "EXPIRED"
        db.session.commit()
        abort(409, "Request expired")
    scope = scope_for(item.patient_id, json.loads(item.scope))
    if action == "approve":
        doctor = db.session.get(User, item.doctor_id)
        connection = db.session.get(Consultation, item.consultation_id)
        if doctor.account_status != "active" or doctor.verification_status != "verified" or doctor.role != "doctor" or connection.status != "active":
            abort(409, "Doctor or consultation is no longer active")
    next_state = {"approve": "ACTIVE", "reject": "REJECTED", "cancel": "CANCELLED"}[action]
    changed = db.session.execute(update(ConsentRequest).where(
        ConsentRequest.id == item.id, ConsentRequest.status == "PENDING").values(
            status=next_state, decided_at=timestamp), execution_options={"synchronize_session": False})
    if changed.rowcount != 1:
        abort(409)
    grant = None
    if action == "approve":
        grant = AccessGrant(id=identifier(), request_id=item.id, patient_id=patient.id,
                            doctor_id=item.doctor_id, allow_download=item.allow_download,
                            starts_at=timestamp, expires_at=item.requested_expiry)
        db.session.add(grant)
        db.session.flush()
        for entry in scope:
            db.session.add(GrantResource(grant_id=grant.id, resource_type=entry["type"],
                                          resource_id=entry["id"], resource_version=entry["version"]))
    audit(f"consent.{action}", "access_request", item.id)
    db.session.commit()
    return grant


def revoke(patient, grant_id):
    item = db.session.get(AccessGrant, grant_id)
    if not item or item.patient_id != patient.id:
        abort(404)
    if item.revoked_at is None:
        item.revoked_at = now()
        audit("consent.revoked", "grant", item.id)
        db.session.commit()
    return item

import json
from datetime import timedelta
from flask import Blueprint, abort, g, jsonify, redirect, render_template, request
from sqlalchemy import or_
from db.base import db
from models import User, Assessment, Document, Report, Consultation, ConsentRequest, AccessGrant, GrantResource
from models.healthcare import now
from routes.auth import body
from services.authorization_service import require_role, authorized, resource
from services.consent_service import invite, create_request, decide, revoke

consent_bp = Blueprint("consent", __name__)


def entries(data):
    if request.is_json:
        return data.get("resources")
    result = []
    for value in request.form.getlist("resources"):
        parts = value.split(":", 1)
        if len(parts) != 2:
            abort(400)
        result.append(dict(type=parts[0], id=parts[1]))
    return result


def relevant(model):
    return db.session.query(model).filter(or_(model.patient_id == g.user.id, model.doctor_id == g.user.id)).all()


def request_data(item):
    doctor = db.session.get(User, item.doctor_id)
    state = item.status
    if state == "PENDING" and item.requested_expiry <= now():
        state = "EXPIRED"
    elif state == "ACTIVE":
        grant = db.session.query(AccessGrant).filter_by(request_id=item.id).first()
        if grant:
            state = "REVOKED" if grant.revoked_at else "EXPIRED" if grant.expires_at <= now() else "ACTIVE"
    return dict(id=item.id, patient_id=item.patient_id, doctor_id=item.doctor_id, doctor=doctor.username,
                professional_reference=doctor.professional_reference, purpose=item.purpose,
                resources=json.loads(item.scope), requested_expiry=item.requested_expiry.isoformat() + "Z",
                allow_download=item.allow_download, status=state)


def grant_data(item):
    state = "REVOKED" if item.revoked_at else "EXPIRED" if item.expires_at <= now() else "ACTIVE"
    resources = db.session.query(GrantResource).filter_by(grant_id=item.id).all()
    return dict(id=item.id, request_id=item.request_id, patient_id=item.patient_id, doctor_id=item.doctor_id,
                doctor=db.session.get(User, item.doctor_id).username, status=state,
                allow_download=item.allow_download, expires_at=item.expires_at.isoformat() + "Z",
                resources=[dict(type=r.resource_type, id=r.resource_id, version=r.resource_version) for r in resources])


@consent_bp.get("/share")
@require_role("patient", "doctor")
def dashboard():
    own = []
    if g.user.role == "patient":
        for kind, model in (("assessment", Assessment), ("report", Report), ("document", Document)):
            for item in db.session.query(model).filter_by(patient_id=g.user.id):
                if kind == "document" and item.object_type != "supplemental":
                    continue
                own.append(dict(type=kind, id=item.id, label=getattr(item, "safe_display_name", None) or f"{kind} {item.id}"))
    connections = relevant(Consultation)
    connection_data = [dict(id=c.id, patient_id=c.patient_id, doctor_id=c.doctor_id,
                            resources=json.loads(c.offered_scope)) for c in connections if c.status == "active"]
    return render_template("consent_v2.html", own=own, connections=connection_data,
                           requests=[request_data(r) for r in relevant(ConsentRequest)],
                           grants=[grant_data(r) for r in relevant(AccessGrant)],
                           default_expiry=(now() + timedelta(days=7)).isoformat(timespec="minutes") + "Z")


@consent_bp.post("/consultations/invitations")
@require_role("patient")
def invitation():
    data = body()
    username = data.get("doctor_username")
    if not isinstance(username, str):
        abort(400)
    item = invite(g.user, username, entries(data))
    return (jsonify(id=item.id), 201) if request.is_json else redirect("/share", code=303)


@consent_bp.post("/access-requests")
@require_role("doctor")
def access_request():
    data = dict(body())
    data["resources"] = entries(body())
    if not request.is_json:
        data["allow_download"] = request.form.get("allow_download") == "yes"
    item = create_request(g.user, data)
    return (jsonify(request_data(item)), 201) if request.is_json else redirect("/share", code=303)


@consent_bp.get("/access-requests")
@require_role("patient", "doctor")
def requests_list():
    return jsonify([request_data(r) for r in relevant(ConsentRequest)])


@consent_bp.post("/access-requests/<request_id>/<action>")
@require_role("patient", "doctor")
def decision(request_id, action):
    if action not in {"approve", "reject", "cancel"}:
        abort(404)
    grant = decide(g.user, request_id, action)
    if request.is_json:
        return jsonify(grant_id=grant.id if grant else None)
    return redirect("/share", code=303)


@consent_bp.get("/access-grants")
@require_role("patient", "doctor")
def grants_list():
    return jsonify([grant_data(r) for r in relevant(AccessGrant)])


@consent_bp.post("/access-grants/<grant_id>/revoke")
@require_role("patient")
def revocation(grant_id):
    item = revoke(g.user, grant_id)
    return jsonify(grant_data(item)) if request.is_json else redirect("/share", code=303)


@consent_bp.get("/shared/resources")
@require_role("doctor")
def shared():
    result, seen = [], set()
    for grant in relevant(AccessGrant):
        for entry in db.session.query(GrantResource).filter_by(grant_id=grant.id):
            key = (entry.resource_type, entry.resource_id)
            if key in seen:
                continue
            item = resource(*key)
            if authorized(g.user, entry.resource_type, item):
                result.append(dict(type=entry.resource_type, id=item.id, version=item.version,
                                   allow_download=authorized(g.user, entry.resource_type, item, download=True)))
                seen.add(key)
    return jsonify(result)

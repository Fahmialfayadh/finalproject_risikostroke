from flask import Blueprint, abort, g, jsonify, render_template, request, redirect
from db.base import db
from models import User, AuditEvent
from models.healthcare import now
from services.authorization_service import require_role
from services.audit_service import audit

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.get("")
@admin_bp.get("/")
@require_role("admin")
def dashboard():
    doctors = db.session.query(User).filter_by(role="doctor").all()
    events = db.session.query(AuditEvent).order_by(AuditEvent.id.desc()).limit(100).all()
    return render_template("admin_v2.html", doctors=doctors, events=events)


@admin_bp.post("/doctors/<int:user_id>/verify")
@require_role("admin")
def verify_doctor(user_id):
    doctor = db.session.get(User, user_id)
    if not doctor or doctor.role != "doctor" or not doctor.professional_reference:
        abort(404)
    doctor.verification_status, doctor.verified_by, doctor.verified_at = "verified", g.user.id, now()
    audit("doctor.verified", "user", doctor.id)
    db.session.commit()
    return jsonify(id=doctor.id, verification_status=doctor.verification_status) if request.is_json else redirect("/admin", code=303)

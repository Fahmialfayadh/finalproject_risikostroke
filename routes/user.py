from flask import Blueprint, g, redirect, render_template
from db.base import db
from models import Assessment
from services.authorization_service import require_role
from services.risk_service import read_snapshot
from services.audit_service import audit

user_bp = Blueprint("user", __name__, url_prefix="/user")


@user_bp.get("/")
@user_bp.get("/history")
@require_role("patient")
def user_history():
    records = []
    for item in db.session.query(Assessment).filter_by(patient_id=g.user.id).order_by(Assessment.created_at.desc()):
        snapshot = read_snapshot(item)
        records.append(dict(id=item.id, created_at=item.created_at, **snapshot))
    audit("assessment.history", "patient", g.user.id)
    db.session.commit()
    return render_template("history_v2.html", records=records)


@user_bp.get("/view/<assessment_id>")
def user_view(assessment_id):
    return redirect(f"/assessments/{assessment_id}/view")

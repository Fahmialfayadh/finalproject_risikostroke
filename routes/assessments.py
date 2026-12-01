from flask import Blueprint, g, jsonify, render_template, request
from db.base import db
from models import Assessment
from routes.auth import body
from services.authorization_service import require_role, authorize
from services.risk_service import create_assessment, read_snapshot
from services.audit_service import audit

assessments_bp = Blueprint("assessments", __name__)


def serialize(item):
    return dict(id=item.id, version=item.version, model_version=item.model_version,
                created_at=item.created_at.isoformat() + "Z", **read_snapshot(item))


def result_page(item):
    snapshot = read_snapshot(item)
    return render_template("result.html", assessment=item, data=snapshot["inputs"],
                           can_issue=g.user.role == "patient" and item.patient_id == g.user.id,
                           **snapshot["result"])


@assessments_bp.post("/assessments")
@assessments_bp.post("/predict")
@require_role("patient")
def create():
    item = create_assessment(g.user, body())
    return (jsonify(serialize(item)), 201) if request.is_json else result_page(item)


@assessments_bp.get("/assessments")
@require_role("patient")
def listing():
    items = [serialize(item) for item in db.session.query(Assessment).filter_by(patient_id=g.user.id)]
    audit("assessment.listed", "patient", g.user.id)
    db.session.commit()
    return jsonify(items)


@assessments_bp.get("/assessments/<assessment_id>")
def detail(assessment_id):
    item = authorize("assessment", assessment_id)
    response = serialize(item)
    audit("assessment.read", "assessment", item.id)
    db.session.commit()
    return jsonify(response)


@assessments_bp.get("/assessments/<assessment_id>/view")
def view(assessment_id):
    item = authorize("assessment", assessment_id)
    response = result_page(item)
    audit("assessment.read", "assessment", item.id)
    db.session.commit()
    return response

from flask import abort, current_app
from sqlalchemy.exc import IntegrityError
from db.base import db
from models import Report, IssuerKey
from models.healthcare import identifier, now
from pdf_generator import generate_pdf_report
from pdf_signing.signer import sign_report
from pdf_signing.verifier import verify_report
from services.risk_service import read_snapshot
from services.document_service import store_document, remove_object
from services.audit_service import audit


def issue_report(patient, assessment):
    if assessment.patient_id != patient.id or patient.role != "patient":
        abort(404)
    existing = db.session.query(Report).filter_by(assessment_id=assessment.id).first()
    if existing:
        return existing
    snapshot = read_snapshot(assessment)
    report_id, issued_at = identifier(), now()
    keys = current_app.extensions["key_store"]
    issuer = db.session.get(IssuerKey, keys.issuer_id)
    if not issuer or issuer.status != "active" or issuer.revoked_at:
        abort(503, "Issuer signing key is not active")
    metadata = dict(report_id=report_id, assessment_id=assessment.id,
                    assessed_at=assessment.created_at.isoformat() + "Z",
                    issued_at=issued_at.isoformat() + "Z", model_version=assessment.model_version,
                    issuer=current_app.config["ISSUER_NAME"], issuer_key_id=keys.issuer_id)
    generated = generate_pdf_report(snapshot["inputs"], snapshot["result"], metadata=metadata).getvalue()
    signed = sign_report(generated, keys)
    if verify_report(signed, [issuer])["status"] != "VALID_TRUSTED":
        abort(503, "Generated report did not pass issuer verification")
    document = store_document(patient.id, signed, f"report-{report_id}.pdf", "report")
    report = Report(id=report_id, assessment_id=assessment.id, patient_id=patient.id,
                    document_id=document.id, issuer_key_id=keys.issuer_id, issued_at=issued_at)
    try:
        db.session.add(report)
        audit("report.issued", "report", report.id)
        db.session.commit()
        return report
    except IntegrityError:
        # Unique assessment constraint makes concurrent issuance idempotent.
        db.session.rollback()
        remove_object(document)
        existing = db.session.query(Report).filter_by(assessment_id=assessment.id).first()
        if existing:
            return existing
        raise
    except Exception:
        db.session.rollback()
        remove_object(document)
        raise

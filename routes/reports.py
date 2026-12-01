import io
from flask import Blueprint, abort, g, jsonify, redirect, request, send_file
from db.base import db
from models import Document, IssuerKey
from services.authorization_service import authorize, require_role
from services.report_service import issue_report
from services.document_service import read_document, validate_pdf
from services.audit_service import audit
from pdf_signing.verifier import verify_report

reports_bp = Blueprint("reports", __name__)


@reports_bp.post("/assessments/<assessment_id>/reports")
@require_role("patient")
def issue(assessment_id):
    if request.files or (request.is_json and request.get_json(silent=True) not in (None, {})):
        abort(400, "Official reports accept only the persisted assessment reference")
    item = issue_report(g.user, authorize("assessment", assessment_id))
    if request.is_json or request.accept_mimetypes.best == "application/json":
        return jsonify(id=item.id, download_url=f"/reports/{item.id}/download"), 201
    return redirect(f"/reports/{item.id}/download", code=303)


@reports_bp.get("/reports/<report_id>/download")
@reports_bp.get("/reports/<report_id>/view")
def download(report_id):
    attachment = request.path.endswith("/download")
    item = authorize("report", report_id, download=attachment)
    document = db.session.get(Document, item.document_id)
    if not document or document.patient_id != item.patient_id or document.object_type != "report":
        abort(404)
    data = read_document(document)
    audit("report.downloaded" if attachment else "report.previewed", "report", item.id)
    db.session.commit()
    return send_file(io.BytesIO(data), mimetype="application/pdf", as_attachment=attachment,
                     download_name=document.safe_display_name, max_age=0)


@reports_bp.post("/reports/verify")
def verify():
    upload = request.files.get("signed_pdf")
    if not upload:
        abort(400, "signed_pdf required; verification sends the document to this server")
    from flask import current_app
    data = upload.read(current_app.config["MAX_PDF_BYTES"] + 1)
    validate_pdf(data)
    result = verify_report(data, db.session.query(IssuerKey).all())
    audit("report.verified", outcome=result["status"])
    db.session.commit()
    return jsonify(result)


@reports_bp.get("/issuer/certificates/<key_id>")
def certificate(key_id):
    item = db.session.get(IssuerKey, key_id)
    if item is None:
        abort(404)
    response = send_file(io.BytesIO(item.public_certificate.encode()), mimetype="application/x-pem-file",
                         download_name=f"{item.key_id}.cert.pem")
    response.headers["X-Certificate-SHA256"] = item.public_fingerprint
    response.headers["X-Issuer-Key-Status"] = item.status
    return response

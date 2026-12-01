import io
from flask import Blueprint, g, jsonify, redirect, request, send_file
from db.base import db
from services.authorization_service import require_role, authorize
from services.document_service import upload, read_document
from services.audit_service import audit

documents_bp = Blueprint("documents", __name__)


@documents_bp.post("/documents")
@require_role("patient")
def create():
    item = upload(g.user, request.files.get("document"))
    if request.accept_mimetypes.best == "application/json":
        return jsonify(id=item.id), 201
    return redirect("/share", code=303)


@documents_bp.get("/documents/<document_id>")
def detail(document_id):
    attachment = request.args.get("download") == "1"
    item = authorize("document", document_id, download=attachment)
    data = read_document(item)
    audit("document.downloaded" if attachment else "document.read", "document", item.id)
    db.session.commit()
    return send_file(io.BytesIO(data), mimetype="application/pdf", as_attachment=attachment,
                     download_name=item.safe_display_name, max_age=0)

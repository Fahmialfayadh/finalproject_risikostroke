from datetime import datetime, timezone
from io import BytesIO
import os
import uuid
from urllib.parse import quote

from flask import (
    Blueprint,
    Response,
    current_app,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.utils import secure_filename

from crypto import (
    CryptoKeyError,
    PdfSignatureError,
    build_self_signed_x509_cert,
    cert_der_to_pem,
    decrypt_data,
    decrypt_file,
    decrypt_key_rsa,
    encrypt_data,
    encrypt_file,
    encrypt_key_rsa,
    generate_rsa_keys,
    generate_symmetric_key,
    sign_pdf_bytes,
    unwrap_key,
    verify_pdf_signatures,
    wrap_key,
)
from models import AccessRequest, PrivateDocument, StrokeRecord, User, db
from pdf_generator import generate_pdf_report
from stroke_model import calc

share_bp = Blueprint("share", __name__, url_prefix="/share")

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_VERIFY_BYTES = 10 * 1024 * 1024


def _upload_dir() -> str:
    path = os.path.join(current_app.instance_path, "uploads")
    os.makedirs(path, exist_ok=True)
    return path


def _current_user():
    uid = session.get("user_id")
    return db.session.get(User, uid) if uid else None


def _is_pdf(filename: str, mime_type: str, raw_bytes: bytes | None = None) -> bool:
    if filename and filename.lower().endswith(".pdf"):
        return True
    if mime_type and "pdf" in mime_type.lower():
        return True
    if raw_bytes and raw_bytes.lstrip().startswith(b"%PDF-"):
        return True
    return False


def _known_user_keys() -> dict[str, str]:
    users = db.session.query(User).filter(User.public_key.isnot(None)).all()
    return {u.username: u.public_key for u in users if u.public_key}


def _safe_next_url(candidate: str | None, default: str) -> str:
    if candidate and candidate.startswith("/share") and not candidate.startswith("//"):
        return candidate
    return default


def _read_private_key_from_form(use_session_allowed: bool = True) -> str:
    pem_file = request.files.get("private_key_file")
    if pem_file and pem_file.filename:
        return pem_file.read().decode("utf-8", errors="ignore").strip()

    pem_text = request.form.get("private_key_text", "").strip()
    if pem_text:
        return pem_text

    if use_session_allowed and request.form.get("use_session_key") == "1":
        return (session.get("pending_pem") or "").strip()

    return ""


@share_bp.route("/", strict_slashes=False, methods=["GET"])
def share_dashboard():
    user = _current_user()
    if not user:
        return redirect("/login")

    other_users = (
        db.session.query(User)
        .filter(User.id != user.id)
        .order_by(User.username.asc())
        .all()
    )
    incoming = (
        db.session.query(AccessRequest)
        .filter_by(owner_id=user.id)
        .order_by(AccessRequest.created_at.desc())
        .all()
    )
    outgoing = (
        db.session.query(AccessRequest)
        .filter_by(requester_id=user.id)
        .order_by(AccessRequest.created_at.desc())
        .all()
    )

    outbox_keys = session.get("outbox_keys", {})
    wa_links = {
        req_id: f"https://wa.me/?text={quote('Encrypted Key Stroke App: ' + enc_key)}"
        for req_id, enc_key in outbox_keys.items()
    }
    mailto_links = {
        req_id: f"mailto:?subject={quote('Encrypted Key Stroke App')}&body={quote(enc_key)}"
        for req_id, enc_key in outbox_keys.items()
    }

    return render_template(
        "share.html",
        active_tab="access",
        user=user,
        other_users=other_users,
        incoming=incoming,
        outgoing=outgoing,
        outbox_keys=outbox_keys,
        wa_links=wa_links,
        mailto_links=mailto_links,
        msg=session.pop("share_msg", None),
        err=session.pop("share_err", None),
    )


@share_bp.route("/documents", methods=["GET"])
def share_documents():
    user = _current_user()
    if not user:
        return redirect("/login")

    my_docs = (
        db.session.query(PrivateDocument)
        .filter_by(user_id=user.id)
        .order_by(PrivateDocument.created_at.desc())
        .all()
    )
    return render_template(
        "share_documents.html",
        active_tab="documents",
        user=user,
        my_docs=my_docs,
        has_pending_pem=bool(session.get("pending_pem")),
        msg=session.pop("share_msg", None),
        err=session.pop("share_err", None),
    )


@share_bp.route("/keys", methods=["GET"])
def share_keys():
    user = _current_user()
    if not user:
        return redirect("/login")

    return render_template(
        "share_keys.html",
        active_tab="keys",
        user=user,
        has_pending_pem=bool(session.get("pending_pem")),
        has_pending_cert=bool(session.get("pending_cert_pem")),
        msg=session.pop("share_msg", None),
        err=session.pop("share_err", None),
    )


@share_bp.route("/keys/generate", methods=["POST"])
def generate_keys():
    user = _current_user()
    if not user:
        return redirect("/login")

    public_key, private_key = generate_rsa_keys()
    user.public_key = public_key
    db.session.commit()

    cert_der, _, _ = build_self_signed_x509_cert(private_key, common_name=user.username)
    session["pending_pem"] = private_key
    session["pending_cert_pem"] = cert_der_to_pem(cert_der)
    session["share_msg"] = (
        "Pasangan kunci RSA-2048 berhasil dibuat. Segera unduh file .pem Anda dan simpan di perangkat."
    )
    next_url = _safe_next_url(request.form.get("next"), url_for("share.share_keys"))
    return redirect(next_url)


@share_bp.route("/keys/download", methods=["GET"])
def download_pem():
    user = _current_user()
    if not user:
        return redirect("/login")

    pem_data = session.pop("pending_pem", None)
    if not pem_data:
        session["share_err"] = "Tidak ada file .pem baru untuk diunduh. Generate ulang jika kunci hilang."
        return redirect(url_for("share.share_keys"))

    filename = f"{secure_filename(user.username)}_private.pem"
    return Response(
        pem_data,
        mimetype="application/x-pem-file",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@share_bp.route("/keys/certificate", methods=["GET"])
def download_cert():
    user = _current_user()
    if not user:
        return redirect("/login")

    cert_pem = session.get("pending_cert_pem")
    if not cert_pem:
        session["share_err"] = (
            "Sertifikat X.509 sesi tidak tersedia. Sertifikat selalu disematkan langsung di dalam setiap PDF yang Anda tandatangani."
        )
        return redirect(url_for("share.share_keys"))

    filename = f"{secure_filename(user.username)}_cert.crt"
    return Response(
        cert_pem,
        mimetype="application/x-x509-ca-cert",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@share_bp.route("/documents/upload", methods=["POST"])
def upload_document():
    user = _current_user()
    if not user:
        return redirect("/login")

    uploaded = request.files.get("document")
    if not uploaded or not uploaded.filename:
        session["share_err"] = "Pilih file gambar atau dokumen terlebih dahulu."
        return redirect(url_for("share.share_documents"))

    raw_bytes = uploaded.read()
    if not raw_bytes or len(raw_bytes) > MAX_UPLOAD_BYTES:
        session["share_err"] = "Ukuran file harus antara 1 byte hingga 5 MB."
        return redirect(url_for("share.share_documents"))

    safe_name = secure_filename(uploaded.filename) or "document"
    mime_type = uploaded.mimetype or "application/octet-stream"
    is_pdf_file = _is_pdf(safe_name, mime_type, raw_bytes)
    if is_pdf_file:
        mime_type = "application/pdf"

    sign_now = request.form.get("sign_now") == "1"
    is_signed = False
    signed_at = None
    sig_reason = None
    extra_msg = ""

    if sign_now:
        if not is_pdf_file:
            session["share_err"] = "Penandatanganan digital hanya berlaku untuk dokumen berformat PDF."
            return redirect(url_for("share.share_documents"))

        reason = (request.form.get("reason") or "Dokumen Medis Risiko Stroke Terverifikasi").strip()[:255]
        location = (request.form.get("location") or "Stroke Risk Calculator Web App").strip()[:120]
        visible = request.form.get("visible_stamp", "1") == "1"

        pem_text = _read_private_key_from_form(use_session_allowed=True)

        # If user doesn't have an RSA key pair yet and opted to auto-generate, create one seamlessly
        if not user.public_key:
            if request.form.get("auto_generate_key") == "1":
                pub_key, priv_key = generate_rsa_keys()
                user.public_key = pub_key
                db.session.commit()
                cert_der, _, _ = build_self_signed_x509_cert(priv_key, common_name=user.username)
                session["pending_pem"] = priv_key
                session["pending_cert_pem"] = cert_der_to_pem(cert_der)
                pem_text = priv_key
                extra_msg = " Pasangan kunci RSA-2048 baru telah dibangkitkan — segera unduh private_key.pem di tab Kunci RSA."
            else:
                session["share_err"] = (
                    "Anda belum memiliki pasangan kunci RSA. Aktifkan opsi bangkitkan kunci otomatis atau buat kunci di tab Kunci RSA (.pem)."
                )
                return redirect(url_for("share.share_documents"))

        if not pem_text:
            session["share_err"] = (
                "Masukkan file atau teks Private Key (.pem) Anda untuk menandatangani PDF saat unggah."
            )
            return redirect(url_for("share.share_documents"))

        try:
            raw_bytes, _meta = sign_pdf_bytes(
                pdf_bytes=raw_bytes,
                private_key_pem=pem_text,
                signer_name=user.username,
                expected_public_key_pem=user.public_key,
                reason=reason,
                location=location,
                visible=visible,
            )
            is_signed = True
            signed_at = datetime.now(timezone.utc)
            sig_reason = reason
        except (CryptoKeyError, PdfSignatureError) as exc:
            session["share_err"] = f"Gagal menandatangani PDF: {exc}"
            return redirect(url_for("share.share_documents"))
    elif is_pdf_file:
        # Detect if the uploaded PDF already carries a valid embedded digital signature
        probe = verify_pdf_signatures(raw_bytes)
        if probe.has_signatures and probe.all_valid:
            is_signed = True
            signed_at = datetime.now(timezone.utc)
            sig_reason = probe.signatures[-1].reason if probe.signatures else None

    doc_key = generate_symmetric_key()
    enc_filename = f"doc_{user.id}_{uuid.uuid4().hex}.enc"
    with open(os.path.join(_upload_dir(), enc_filename), "wb") as f:
        f.write(encrypt_file(raw_bytes, doc_key))

    doc = PrivateDocument(
        user_id=user.id,
        filename=safe_name,
        mime_type=mime_type,
        encrypted_filepath=enc_filename,
        wrapped_key=wrap_key(doc_key),
        is_signed=is_signed,
        signed_at=signed_at,
        signature_reason=sig_reason,
    )
    db.session.add(doc)
    db.session.commit()

    if sign_now:
        session["share_msg"] = (
            f"PDF '{doc.filename}' berhasil ditandatangani secara digital (embedded PKCS#7), dienkripsi, dan disimpan.{extra_msg}"
        )
    else:
        session["share_msg"] = f"File '{doc.filename}' berhasil dienkripsi dan disimpan."
    return redirect(url_for("share.share_documents"))


@share_bp.route("/documents/save_report", methods=["POST"])
def save_stroke_report_pdf():
    """Generate Stroke Risk Report PDF from calculator result, store encrypted, and open signing page."""
    user = _current_user()
    if not user:
        return redirect("/login")

    form = request.form
    data_input = {
        "name": form.get("name", "Pasien"),
        "age": float(form.get("age", 0)),
        "weight": float(form.get("weight", 0)),
        "height": float(form.get("height", 1)),
        "glucose": float(form.get("glucose", 0)),
        "gender": form.get("gender", "Other"),
        "ever_married": form.get("ever_married", "No"),
        "work_type": form.get("work_type", "Private"),
        "residence": form.get("residence", "Urban"),
        "smoking": form.get("smoking", "Unknown"),
        "hypertension": int(form.get("hypertension", 0)),
        "heart_disease": int(form.get("heart_disease", 0)),
    }
    prob, level, bmi, bins, contrib = calc(data_input)
    pdf_bytes = generate_pdf_report(
        data_input,
        {"prob": prob, "level": level, "bmi": bmi, "bins": bins, "contrib": contrib},
    ).getvalue()

    doc_key = generate_symmetric_key()
    enc_filename = f"doc_{user.id}_{uuid.uuid4().hex}.enc"
    with open(os.path.join(_upload_dir(), enc_filename), "wb") as f:
        f.write(encrypt_file(pdf_bytes, doc_key))

    safe_patient = secure_filename(data_input["name"]) or "report"
    doc = PrivateDocument(
        user_id=user.id,
        filename=f"Stroke_Risk_Report_{safe_patient}.pdf",
        mime_type="application/pdf",
        encrypted_filepath=enc_filename,
        wrapped_key=wrap_key(doc_key),
        is_signed=False,
    )
    db.session.add(doc)
    db.session.commit()

    session["share_msg"] = (
        f"Laporan PDF '{doc.filename}' disimpan ke Dokumen Privat. Anda dapat menandatanganinya di bawah ini."
    )
    return redirect(url_for("share.sign_own_document", doc_id=doc.id))


@share_bp.route("/documents/<int:doc_id>", methods=["GET"])
def view_own_document(doc_id):
    user = _current_user()
    if not user:
        return redirect("/login")

    doc = db.session.get(PrivateDocument, doc_id)
    if not doc or doc.user_id != user.id:
        return "Dokumen tidak ditemukan", 404

    file_path = os.path.join(_upload_dir(), doc.encrypted_filepath)
    if not os.path.exists(file_path):
        return "File terenkripsi tidak ditemukan", 404

    with open(file_path, "rb") as f:
        raw_bytes = decrypt_file(f.read(), unwrap_key(doc.wrapped_key))

    return send_file(
        BytesIO(raw_bytes),
        mimetype=doc.mime_type,
        as_attachment=request.args.get("download") == "1",
        download_name=doc.filename,
    )


@share_bp.route("/documents/<int:doc_id>/sign", methods=["GET", "POST"])
def sign_own_document(doc_id):
    user = _current_user()
    if not user:
        return redirect("/login")

    doc = db.session.get(PrivateDocument, doc_id)
    if not doc or doc.user_id != user.id:
        session["share_err"] = "Dokumen tidak ditemukan."
        return redirect(url_for("share.share_documents"))

    if not _is_pdf(doc.filename, doc.mime_type):
        session["share_err"] = "Hanya dokumen berformat PDF yang dapat ditandatangani secara digital."
        return redirect(url_for("share.share_documents"))

    file_path = os.path.join(_upload_dir(), doc.encrypted_filepath)
    if not os.path.exists(file_path):
        session["share_err"] = "Berkas terenkripsi tidak ditemukan di server."
        return redirect(url_for("share.share_documents"))

    with open(file_path, "rb") as f:
        doc_key = unwrap_key(doc.wrapped_key)
        raw_bytes = decrypt_file(f.read(), doc_key)

    existing_report = verify_pdf_signatures(raw_bytes, known_user_keys=_known_user_keys())
    error = None

    if request.method == "POST":
        if not user.public_key:
            error = "Anda belum memiliki pasangan kunci RSA. Bangkitkan pasangan kunci terlebih dahulu."
        else:
            pem_text = _read_private_key_from_form(use_session_allowed=True)
            reason = (
                request.form.get("reason") or "Dokumen Medis Risiko Stroke Terverifikasi"
            ).strip()[:255]
            location = (
                request.form.get("location") or "Stroke Risk Calculator Web App"
            ).strip()[:120]
            visible = request.form.get("visible_stamp") == "1"

            if not pem_text:
                error = "Unggah file Private Key (.pem), tempel teks kunci, atau gunakan kunci sesi baru."
            else:
                try:
                    signed_bytes, meta = sign_pdf_bytes(
                        pdf_bytes=raw_bytes,
                        private_key_pem=pem_text,
                        signer_name=user.username,
                        expected_public_key_pem=user.public_key,
                        reason=reason,
                        location=location,
                        visible=visible,
                    )
                    tmp_path = file_path + ".tmp"
                    with open(tmp_path, "wb") as f:
                        f.write(encrypt_file(signed_bytes, doc_key))
                    os.replace(tmp_path, file_path)

                    doc.is_signed = True
                    doc.signed_at = datetime.now(timezone.utc)
                    doc.signature_reason = reason
                    db.session.commit()

                    session["share_msg"] = (
                        f"PDF '{doc.filename}' berhasil ditandatangani oleh {user.username} "
                        f"(SHA-256: {meta.document_sha256[:16]}...). Tanda tangan PKCS#7 telah disematkan di dalam PDF."
                    )
                    return redirect(url_for("share.verify_own_document", doc_id=doc.id))
                except (CryptoKeyError, PdfSignatureError) as exc:
                    error = str(exc)

    return render_template(
        "share_sign_pdf.html",
        active_tab="documents",
        user=user,
        doc=doc,
        existing_report=existing_report,
        has_pending_pem=bool(session.get("pending_pem")),
        error=error,
        msg=session.pop("share_msg", None),
        err=session.pop("share_err", None),
    )


@share_bp.route("/documents/<int:doc_id>/verify", methods=["GET"])
def verify_own_document(doc_id):
    user = _current_user()
    if not user:
        return redirect("/login")

    doc = db.session.get(PrivateDocument, doc_id)
    if not doc or doc.user_id != user.id:
        session["share_err"] = "Dokumen tidak ditemukan."
        return redirect(url_for("share.share_documents"))

    file_path = os.path.join(_upload_dir(), doc.encrypted_filepath)
    if not os.path.exists(file_path):
        session["share_err"] = "File terenkripsi tidak ditemukan."
        return redirect(url_for("share.share_documents"))

    with open(file_path, "rb") as f:
        raw_bytes = decrypt_file(f.read(), unwrap_key(doc.wrapped_key))

    report = verify_pdf_signatures(raw_bytes, known_user_keys=_known_user_keys())
    all_users = (
        db.session.query(User)
        .filter(User.public_key.isnot(None))
        .order_by(User.username.asc())
        .all()
    )

    return render_template(
        "share_verify.html",
        active_tab="verify",
        user=user,
        all_users=all_users,
        report=report,
        verified_filename=doc.filename,
        source_label="Dokumen Privat Anda",
        download_url=url_for("share.view_own_document", doc_id=doc.id, download=1),
        view_url=url_for("share.view_own_document", doc_id=doc.id),
        sign_url=url_for("share.sign_own_document", doc_id=doc.id),
        back_url=url_for("share.share_documents"),
        back_label="Kembali ke Dokumen & Gambar",
        msg=session.pop("share_msg", None),
        err=session.pop("share_err", None),
    )


@share_bp.route("/documents/<int:doc_id>/delete", methods=["POST"])
def delete_own_document(doc_id):
    user = _current_user()
    if not user:
        return redirect("/login")

    doc = db.session.get(PrivateDocument, doc_id)
    if doc and doc.user_id == user.id:
        file_path = os.path.join(_upload_dir(), doc.encrypted_filepath)
        if os.path.exists(file_path):
            os.remove(file_path)
        db.session.delete(doc)
        db.session.commit()
        session["share_msg"] = f"File '{doc.filename}' dihapus."

    return redirect(url_for("share.share_documents"))


@share_bp.route("/verify", methods=["GET", "POST"])
def verify_uploaded_pdf():
    """Standalone PDF Digital Signature Verifier (works for logged-in users and public verifiers)."""
    user = _current_user()
    all_users = (
        db.session.query(User)
        .filter(User.public_key.isnot(None))
        .order_by(User.username.asc())
        .all()
    )

    report = None
    verified_filename = None
    error = None
    expected_label = None

    if request.method == "POST":
        uploaded = request.files.get("pdf_file")
        if not uploaded or not uploaded.filename:
            error = "Pilih berkas PDF yang ingin diverifikasi terlebih dahulu."
        else:
            raw_bytes = uploaded.read()
            if not raw_bytes or len(raw_bytes) > MAX_VERIFY_BYTES:
                error = "Ukuran berkas PDF harus antara 1 byte hingga 10 MB."
            else:
                verified_filename = secure_filename(uploaded.filename) or "uploaded.pdf"
                expected_pub_pem = None

                selected_uid = request.form.get("expected_user_id", type=int)
                if selected_uid:
                    target_u = db.session.get(User, selected_uid)
                    if target_u and target_u.public_key:
                        expected_pub_pem = target_u.public_key
                        expected_label = f"Public Key terdaftar milik {target_u.username}"

                pub_file = request.files.get("public_key_file")
                pub_text = request.form.get("public_key_text", "").strip()
                if pub_file and pub_file.filename:
                    expected_pub_pem = pub_file.read().decode("utf-8", errors="ignore").strip()
                    expected_label = f"File Public Key ({secure_filename(pub_file.filename)})"
                elif pub_text:
                    expected_pub_pem = pub_text
                    expected_label = "Public Key PEM yang ditempel"

                report = verify_pdf_signatures(
                    raw_bytes,
                    known_user_keys=_known_user_keys(),
                    expected_public_key_pem=expected_pub_pem,
                )

    return render_template(
        "share_verify.html",
        active_tab="verify",
        user=user,
        all_users=all_users,
        report=report,
        verified_filename=verified_filename,
        expected_label=expected_label,
        source_label="PDF yang Diunggah untuk Verifikasi",
        error=error,
        msg=session.pop("share_msg", None),
        err=session.pop("share_err", None),
    )


@share_bp.route("/request", methods=["POST"])
def create_request():
    user = _current_user()
    if not user:
        return redirect("/login")

    if not user.public_key:
        session["share_err"] = "Buat pasangan kunci RSA (.pem) terlebih dahulu sebelum meminta akses."
        return redirect(url_for("share.share_keys"))

    owner_id = request.form.get("owner_id", type=int)
    owner = db.session.get(User, owner_id) if owner_id else None
    if not owner or owner.id == user.id:
        session["share_err"] = "Pengguna tujuan tidak valid."
        return redirect(url_for("share.share_dashboard"))

    existing = (
        db.session.query(AccessRequest)
        .filter_by(requester_id=user.id, owner_id=owner.id, status="PENDING")
        .first()
    )
    if existing:
        session["share_err"] = f"Permintaan ke {owner.username} masih menunggu persetujuan."
        return redirect(url_for("share.share_dashboard"))

    db.session.add(AccessRequest(requester_id=user.id, owner_id=owner.id, status="PENDING"))
    db.session.commit()

    session["share_msg"] = f"Permintaan akses dikirim ke {owner.username}."
    return redirect(url_for("share.share_dashboard"))


@share_bp.route("/approve/<int:req_id>", methods=["POST"])
def approve_request(req_id):
    user = _current_user()
    if not user:
        return redirect("/login")

    req = db.session.get(AccessRequest, req_id)
    if not req or req.owner_id != user.id or req.status != "PENDING":
        session["share_err"] = "Permintaan tidak ditemukan atau sudah diproses."
        return redirect(url_for("share.share_dashboard"))

    if not req.requester or not req.requester.public_key:
        session["share_err"] = "Peminta akses belum memiliki RSA public key."
        return redirect(url_for("share.share_dashboard"))

    k_share = generate_symmetric_key()

    # Kumpulkan data rekam medis pemilik untuk dienkripsi dengan K_share
    records_data = []
    owner_records = db.session.query(StrokeRecord).filter_by(user_id=user.id).all()
    for rec in owner_records:
        try:
            payload = decrypt_data(rec.encrypted_payload)
        except Exception:
            payload = {"name": "Tidak dapat didekripsi"}
        payload["risk_score"] = round(rec.risk_score * 100, 1)
        payload["created_at"] = rec.created_at.strftime("%Y-%m-%d %H:%M") if rec.created_at else "-"
        records_data.append(payload)

    # Salin dan enkripsi ulang gambar/dokumen pemilik dengan K_share
    shared_docs = []
    owner_docs = db.session.query(PrivateDocument).filter_by(user_id=user.id).all()
    for doc in owner_docs:
        src_path = os.path.join(_upload_dir(), doc.encrypted_filepath)
        if not os.path.exists(src_path):
            continue
        with open(src_path, "rb") as f:
            plain_bytes = decrypt_file(f.read(), unwrap_key(doc.wrapped_key))

        shared_name = f"shared_{req.id}_{doc.id}.enc"
        with open(os.path.join(_upload_dir(), shared_name), "wb") as f:
            f.write(encrypt_file(plain_bytes, k_share))

        shared_docs.append({
            "filename": doc.filename,
            "mime_type": doc.mime_type,
            "enc_path": shared_name,
            "is_signed": bool(doc.is_signed),
        })

    req.shared_payload = encrypt_data({"records": records_data, "documents": shared_docs}, key=k_share)
    req.wrapped_sym_key = wrap_key(k_share)
    req.status = "APPROVED"
    req.approved_at = datetime.now(timezone.utc)
    db.session.commit()

    # Enkripsi K_share dengan RSA public key peminta untuk dikirim via WA/Email
    outbox = session.get("outbox_keys", {})
    outbox[str(req.id)] = encrypt_key_rsa(k_share, req.requester.public_key)
    session["outbox_keys"] = outbox

    session["share_msg"] = f"Akses untuk {req.requester.username} disetujui. Salin dan kirim ciphertext kunci lewat WA atau Email."
    return redirect(url_for("share.share_dashboard"))


@share_bp.route("/revoke/<int:req_id>", methods=["POST"])
def revoke_request(req_id):
    user = _current_user()
    if not user:
        return redirect("/login")

    req = db.session.get(AccessRequest, req_id)
    if req and req.owner_id == user.id:
        for fname in os.listdir(_upload_dir()):
            if fname.startswith(f"shared_{req.id}_"):
                os.remove(os.path.join(_upload_dir(), fname))
        req.status = "REVOKED"
        req.wrapped_sym_key = None
        req.shared_payload = None
        db.session.commit()

        outbox = session.get("outbox_keys", {})
        outbox.pop(str(req.id), None)
        session["outbox_keys"] = outbox
        session["share_msg"] = "Akses berhasil dicabut."

    return redirect(url_for("share.share_dashboard"))


@share_bp.route("/unlock/<int:req_id>", methods=["GET", "POST"])
def unlock_shared_data(req_id):
    user = _current_user()
    if not user:
        return redirect("/login")

    req = db.session.get(AccessRequest, req_id)
    if not req or req.requester_id != user.id or req.status != "APPROVED":
        session["share_err"] = "Akses tidak tersedia atau belum disetujui."
        return redirect(url_for("share.share_dashboard"))

    error = None
    bundle = None

    if request.method == "POST":
        enc_key = request.form.get("encrypted_key", "").strip()
        pem_file = request.files.get("private_key_file")
        pem_text = request.form.get("private_key_text", "").strip()

        if pem_file and pem_file.filename:
            pem_text = pem_file.read().decode("utf-8", errors="ignore").strip()

        if not enc_key or not pem_text:
            error = "Masukkan ciphertext kunci dari WA/Email dan file atau teks Private Key (.pem)."
        else:
            try:
                sym_key = decrypt_key_rsa(enc_key, pem_text)
                bundle = decrypt_data(req.shared_payload, key=sym_key)
                share_keys = session.get("share_keys", {})
                share_keys[str(req.id)] = sym_key
                session["share_keys"] = share_keys
            except (CryptoKeyError, Exception):
                error = "Dekripsi gagal. Pastikan ciphertext kunci dan file .pem sesuai."
    else:
        existing_sym_key = session.get("share_keys", {}).get(str(req.id))
        if existing_sym_key:
            try:
                bundle = decrypt_data(req.shared_payload, key=existing_sym_key)
            except Exception:
                bundle = None

    return render_template(
        "share_view.html",
        active_tab="access",
        user=user,
        req=req,
        bundle=bundle,
        error=error,
    )


@share_bp.route("/file/<int:req_id>/<int:idx>", methods=["GET"])
def serve_shared_file(req_id, idx):
    user = _current_user()
    if not user:
        return redirect("/login")

    req = db.session.get(AccessRequest, req_id)
    if not req or req.requester_id != user.id or req.status != "APPROVED":
        return "Akses ditolak", 403

    sym_key = session.get("share_keys", {}).get(str(req_id))
    if not sym_key:
        return "Kunci belum dibuka", 403

    bundle = decrypt_data(req.shared_payload, key=sym_key)
    docs = bundle.get("documents", [])
    if idx < 0 or idx >= len(docs):
        return "File tidak ditemukan", 404

    doc_info = docs[idx]
    file_path = os.path.join(_upload_dir(), doc_info["enc_path"])
    if not os.path.exists(file_path):
        return "File terenkripsi tidak ditemukan", 404

    with open(file_path, "rb") as f:
        raw_bytes = decrypt_file(f.read(), sym_key)

    return send_file(
        BytesIO(raw_bytes),
        mimetype=doc_info["mime_type"],
        as_attachment=request.args.get("download") == "1",
        download_name=doc_info["filename"],
    )


@share_bp.route("/file/<int:req_id>/<int:idx>/verify", methods=["GET"])
def verify_shared_file(req_id, idx):
    """Verify the embedded digital signature of a shared PDF against the data owner's public key."""
    user = _current_user()
    if not user:
        return redirect("/login")

    req = db.session.get(AccessRequest, req_id)
    if not req or req.requester_id != user.id or req.status != "APPROVED":
        session["share_err"] = "Akses tidak tersedia."
        return redirect(url_for("share.share_dashboard"))

    sym_key = session.get("share_keys", {}).get(str(req_id))
    if not sym_key:
        session["share_err"] = "Buka data bersama terlebih dahulu sebelum memverifikasi lampiran."
        return redirect(url_for("share.unlock_shared_data", req_id=req_id))

    bundle = decrypt_data(req.shared_payload, key=sym_key)
    docs = bundle.get("documents", [])
    if idx < 0 or idx >= len(docs):
        return "File tidak ditemukan", 404

    doc_info = docs[idx]
    file_path = os.path.join(_upload_dir(), doc_info["enc_path"])
    if not os.path.exists(file_path):
        return "File terenkripsi tidak ditemukan", 404

    with open(file_path, "rb") as f:
        raw_bytes = decrypt_file(f.read(), sym_key)

    owner_pub = req.owner.public_key if req.owner else None
    report = verify_pdf_signatures(
        raw_bytes,
        known_user_keys=_known_user_keys(),
        expected_public_key_pem=owner_pub,
    )
    all_users = (
        db.session.query(User)
        .filter(User.public_key.isnot(None))
        .order_by(User.username.asc())
        .all()
    )

    return render_template(
        "share_verify.html",
        active_tab="verify",
        user=user,
        all_users=all_users,
        report=report,
        verified_filename=doc_info["filename"],
        expected_label=(
            f"Public Key pemilik data ({req.owner.username})" if owner_pub else None
        ),
        source_label=f"Dokumen Dibagikan oleh {req.owner.username}",
        download_url=url_for("share.serve_shared_file", req_id=req_id, idx=idx, download=1),
        view_url=url_for("share.serve_shared_file", req_id=req_id, idx=idx),
        back_url=url_for("share.unlock_shared_data", req_id=req_id),
        back_label=f"Kembali ke Data Bersama ({req.owner.username})",
        msg=session.pop("share_msg", None),
        err=session.pop("share_err", None),
    )

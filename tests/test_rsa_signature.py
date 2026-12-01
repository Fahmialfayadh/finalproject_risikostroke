import hashlib
import io

import pytest
from reportlab.pdfgen import canvas

from crypto import generate_rsa_keys
from pdf_signing.educational.pdf import PDFSignatureError, sign_pdf, verify_pdf
from pdf_signing.educational.rsa import sign_digest, verify_digest


def test_rsa_signature_verifies_only_original_digest():
    public_key, private_key = generate_rsa_keys(2048)
    private_pem = private_key.encode("ascii")
    public_pem = public_key.encode("ascii")
    digest = hashlib.sha256(b"original PDF bytes").digest()

    signature = sign_digest(private_pem, digest)

    assert verify_digest(public_pem, digest, signature)
    assert not verify_digest(public_pem, hashlib.sha256(b"modified PDF bytes").digest(), signature)


def test_pdf_signature_verifies_and_detects_tampering():
    pdf_buffer = io.BytesIO()
    pdf_canvas = canvas.Canvas(pdf_buffer)
    pdf_canvas.drawString(72, 720, "Original report")
    pdf_canvas.save()
    _, private_key = generate_rsa_keys(2048)

    signed_pdf = sign_pdf(pdf_buffer.getvalue(), private_key.encode("ascii"), "test-user")

    assert verify_pdf(signed_pdf)["signer"] == "test-user"
    tampered_pdf = signed_pdf.replace(b"/UseNone", b"/UseNonE")
    assert tampered_pdf != signed_pdf
    with pytest.raises(PDFSignatureError):
        verify_pdf(tampered_pdf)
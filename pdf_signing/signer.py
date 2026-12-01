"""Trusted issuer path: pyHanko owns CMS construction and RSA operations.

pdf.py/cms.py/rsa.py are retained only as educational fixtures.
"""
import io
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers


def sign_report(pdf, key_store):
    return signers.sign_pdf(
        IncrementalPdfFileWriter(io.BytesIO(pdf)),
        signers.PdfSignatureMetadata(field_name="ApplicationIssuer", md_algorithm="sha256",
                                     reason="Application-issued stroke risk estimate"),
        signer=key_store.signer(),
    ).getvalue()

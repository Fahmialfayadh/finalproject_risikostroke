"""PDF signature-field handling and ByteRange integrity verification."""

from __future__ import annotations

import hashlib
import io
import re

from pypdf import PdfReader, PdfWriter
from pypdf.generic import (
    ArrayObject,
    ByteStringObject,
    DictionaryObject,
    NameObject,
    NumberObject,
    TextStringObject,
)

from .cms import build_detached_cms, verify_detached_cms


CONTENTS_CAPACITY = 16_384
CONTENTS_PATTERN = re.compile(rb"/Contents\s*<([0-9A-Fa-f]+)>")
BYTE_RANGE_PATTERN = re.compile(rb"/ByteRange\s*\[\s*([0-9 ]+)\]")


class PDFSignatureError(ValueError):
    pass


class _ByteRangePlaceholder(NumberObject):
    def write_to_stream(self, stream, encryption_key=None) -> None:
        stream.write(b"0" * 20)


def _signature_contents_match(data: bytes) -> re.Match[bytes]:
    candidates = [
        match
        for match in CONTENTS_PATTERN.finditer(data)
        if len(match.group(1)) == CONTENTS_CAPACITY * 2
    ]
    if len(candidates) != 1:
        raise PDFSignatureError("Slot tanda tangan PDF tidak ditemukan atau ambigu.")
    return candidates[0]


def _byte_range_match(data: bytes) -> re.Match[bytes]:
    candidates = list(BYTE_RANGE_PATTERN.finditer(data))
    if len(candidates) != 1:
        raise PDFSignatureError("ByteRange PDF tidak ditemukan atau ambigu.")
    return candidates[0]


def _set_byte_range(data: bytes, values: tuple[int, int, int, int]) -> bytes:
    match = _byte_range_match(data)
    replacement = b" ".join(f"{value:020d}".encode("ascii") for value in values) + b" "
    return data[: match.start(1)] + replacement + data[match.end(1) :]


def sign_pdf(
    source_pdf: bytes,
    private_pem: bytes,
    signer_name: str,
) -> bytes:
    try:
        reader = PdfReader(io.BytesIO(source_pdf), strict=True)
        if reader.is_encrypted:
            raise PDFSignatureError("PDF terenkripsi tidak didukung.")
        existing_fields = reader.get_fields() or {}
        if any(str(field.get("/FT")) == "/Sig" for field in existing_fields.values()):
            raise PDFSignatureError("PDF yang sudah memiliki field tanda tangan ditolak.")
        if not reader.pages:
            raise PDFSignatureError("PDF tidak memiliki halaman.")

        writer = PdfWriter(clone_from=reader)
        signature = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Sig"),
                NameObject("/Filter"): NameObject("/Adobe.PPKLite"),
                NameObject("/SubFilter"): NameObject("/adbe.pkcs7.detached"),
                NameObject("/ByteRange"): ArrayObject(
                    [_ByteRangePlaceholder(0) for _ in range(4)]
                ),
                NameObject("/Contents"): ByteStringObject(b"\x00" * CONTENTS_CAPACITY),
                NameObject("/Name"): TextStringObject(signer_name),
                NameObject("/Reason"): TextStringObject("Stroke risk report owner signature"),
            }
        )
        signature_ref = writer._add_object(signature)
        page = writer.pages[-1]
        widget = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Annot"),
                NameObject("/Subtype"): NameObject("/Widget"),
                NameObject("/FT"): NameObject("/Sig"),
                NameObject("/T"): TextStringObject("RisikostrokeSignature"),
                NameObject("/F"): NumberObject(4),
                NameObject("/Rect"): ArrayObject(
                    [NumberObject(0), NumberObject(0), NumberObject(0), NumberObject(0)]
                ),
                NameObject("/V"): signature_ref,
                NameObject("/P"): page.indirect_reference,
            }
        )
        widget_ref = writer._add_object(widget)
        annotations = page.get("/Annots")
        if annotations is None:
            annotations = ArrayObject()
            page[NameObject("/Annots")] = annotations
        else:
            annotations = annotations.get_object()
        annotations.append(widget_ref)

        acro_form = writer.root_object.get("/AcroForm")
        if acro_form is None:
            acro_form = DictionaryObject()
            writer.root_object[NameObject("/AcroForm")] = acro_form
        else:
            acro_form = acro_form.get_object()
        fields = acro_form.get("/Fields")
        if fields is None:
            fields = ArrayObject()
            acro_form[NameObject("/Fields")] = fields
        else:
            fields = fields.get_object()
        fields.append(widget_ref)
        acro_form[NameObject("/SigFlags")] = NumberObject(
            int(acro_form.get("/SigFlags", 0)) | 3
        )

        output = io.BytesIO()
        writer.write(output)
        data = output.getvalue()

        content_match = _signature_contents_match(data)
        contents_start = content_match.start(1) - 1
        contents_end = content_match.end(1) + 1
        ranges = (0, contents_start, contents_end, len(data) - contents_end)
        data = _set_byte_range(data, ranges)
        content_digest = hashlib.sha256(data[:contents_start] + data[contents_end:]).digest()
        cms = build_detached_cms(content_digest, private_pem, signer_name)
        if len(cms) > CONTENTS_CAPACITY:
            raise PDFSignatureError("CMS signature melebihi kapasitas PDF.")

        content_match = _signature_contents_match(data)
        contents_hex = cms.hex().upper().encode("ascii")
        contents_hex += b"0" * (CONTENTS_CAPACITY * 2 - len(contents_hex))
        return data[: content_match.start(1)] + contents_hex + data[content_match.end(1) :]
    except PDFSignatureError:
        raise
    except Exception as exc:
        raise PDFSignatureError("PDF tidak dapat ditandatangani.") from exc


def verify_pdf(pdf_data: bytes) -> dict[str, str]:
    try:
        reader = PdfReader(io.BytesIO(pdf_data), strict=True)
        fields = reader.get_fields() or {}
        signatures = [
            field.get("/V")
            for field in fields.values()
            if str(field.get("/FT")) == "/Sig" and field.get("/V") is not None
        ]
        if len(signatures) != 1:
            raise PDFSignatureError("PDF harus memiliki tepat satu tanda tangan.")

        signature = signatures[0].get_object()
        ranges = tuple(int(value) for value in signature.get("/ByteRange", []))
        if len(ranges) != 4:
            raise PDFSignatureError("ByteRange tidak valid.")

        content_match = _signature_contents_match(pdf_data)
        contents_start = content_match.start(1) - 1
        contents_end = content_match.end(1) + 1
        expected_ranges = (0, contents_start, contents_end, len(pdf_data) - contents_end)
        if ranges != expected_ranges or ranges[1] < 0 or ranges[3] < 0:
            raise PDFSignatureError("ByteRange tidak mencakup dokumen dengan benar.")

        hex_contents = content_match.group(1)
        contents = bytes.fromhex(hex_contents.decode("ascii"))
        cms_tag, _, cms_end = _read_cms_tlv(contents)
        if cms_tag != 0x30 or any(contents[cms_end:]):
            raise PDFSignatureError("CMS PDF tidak valid atau slot signature rusak.")
        digest = hashlib.sha256(pdf_data[: ranges[1]] + pdf_data[ranges[2] :]).digest()
        result = verify_detached_cms(contents[:cms_end], digest)
        result["signer"] = str(signature.get("/Name", "Unknown"))
        return result
    except PDFSignatureError:
        raise
    except Exception as exc:
        raise PDFSignatureError("Tanda tangan PDF tidak valid.") from exc


def _read_cms_tlv(data: bytes) -> tuple[int, bytes, int]:
    from .cms import _read_tlv

    return _read_tlv(data)
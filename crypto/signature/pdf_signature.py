"""
ISO 32000-1 embedded PDF digital signature writer (Incremental Update) and verifier.

Allowed library boundaries:
- pypdf.PdfReader: ONLY for reading/inspecting uploaded PDF structure (Catalog, Pages,
  AcroForm, Annots, XRef) and serializing modified dictionary objects.
- hashlib: ONLY for SHA-256 hashing.

All digital signature creation, ByteRange computation, PKCS#7 detached embedding,
extraction, ByteRange integrity checks, and cryptographic verification are implemented
directly in this project (asn1.py, rsa_sign.py, cms.py, pdf_signature.py).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from io import BytesIO
import re
import struct
from typing import Dict, List, Optional, Tuple

import pypdf
from pypdf.generic import (
    ArrayObject,
    DictionaryObject,
    IndirectObject,
    NameObject,
    NumberObject,
)

from ..exceptions import CryptoKeyError
from .asn1 import Asn1Error, der_decode
from .cms import CmsVerificationDetail, build_pkcs7_detached, verify_pkcs7_detached
from .rsa_sign import extract_rsa_public_components, public_key_matches_private_key

# Reserved space for DER-encoded CMS/PKCS#7 SignedData (8192 bytes -> 16384 hex chars)
# Typical RSA-2048 SignedData + self-signed X.509 v3 cert is ~1800 bytes.
CONTENTS_PLACEHOLDER_BYTES = 8192
BYTERANGE_PLACEHOLDER = b"[0 1000000000 1000000000 1000000000]"


class PdfSignatureError(ValueError):
    """Raised when a PDF cannot be parsed or signed."""


@dataclass
class PdfSignMetadata:
    signer_name: str
    signing_time_utc: str
    reason: str
    location: str
    document_sha256: str
    byte_range: List[int]
    cms_size_bytes: int
    visible_stamp: bool


@dataclass
class SingleSignatureVerification:
    field_name: str
    signer_name: str
    reason: str
    location: str
    pdf_signing_time: str
    cms_signing_time: Optional[str]
    filter_name: str
    subfilter: str
    byte_range: List[int]
    byte_range_valid: bool
    covers_whole_document: bool
    digest_algorithm: str
    document_digest_hex: str
    embedded_digest_hex: str
    digest_matches: bool
    signature_valid: bool
    overall_valid: bool
    matched_username: Optional[str] = None
    expected_key_matched: Optional[bool] = None
    cert_subject: str = ""
    cert_issuer: str = ""
    cert_serial_hex: str = ""
    cert_fingerprint: str = ""
    cert_not_before: str = ""
    cert_not_after: str = ""
    cert_self_signed_valid: bool = False
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@dataclass
class PdfVerificationReport:
    is_valid_pdf: bool
    has_signatures: bool
    all_valid: bool
    file_sha256: str
    pdf_size_bytes: int
    page_count: int
    signatures: List[SingleSignatureVerification] = field(default_factory=list)
    error: Optional[str] = None


# =============================================================================
# PDF HELPERS
# =============================================================================


def _pdf_escape_string(text: str) -> bytes:
    """Escape a string for PDF literal string (...) using Latin-1/ASCII safe chars."""
    safe = text.encode("latin-1", errors="replace").decode("latin-1")
    safe = safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    safe = safe.replace("\r", " ").replace("\n", " ")
    return safe.encode("latin-1")


def _pdf_date(dt: datetime) -> bytes:
    dt_utc = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return dt_utc.strftime("D:%Y%m%d%H%M%S+00'00'").encode("ascii")


def _find_last_startxref(pdf_bytes: bytes) -> int:
    matches = list(re.finditer(rb"startxref\s+(\d+)\s+%%EOF", pdf_bytes))
    if not matches:
        matches = list(re.finditer(rb"startxref\s+(\d+)", pdf_bytes))
    if not matches:
        raise PdfSignatureError("Penanda startxref tidak ditemukan pada berkas PDF")
    return int(matches[-1].group(1))


def _uses_xref_stream(pdf_bytes: bytes, startxref_offset: int) -> bool:
    snippet = pdf_bytes[startxref_offset : startxref_offset + 64].lstrip()
    return not snippet.startswith(b"xref")


def _serialize_pdf_object(obj) -> bytes:
    buf = BytesIO()
    obj.write_to_stream(buf)
    return buf.getvalue()


def _clone_dict_shallow(pdf_dict: DictionaryObject) -> DictionaryObject:
    cloned = DictionaryObject()
    for key in pdf_dict.keys():
        cloned[NameObject(key)] = pdf_dict.raw_get(key)
    return cloned


def _build_visual_stamp_stream(
    signer_name: str,
    signing_time: datetime,
    reason: str,
    width: float = 216.0,
    height: float = 48.0,
) -> bytes:
    """Build a crisp, self-contained Form XObject content stream using Base-14 Helvetica."""
    dt_str = signing_time.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    short_signer = signer_name[:34]
    short_reason = (reason or "Document Integrity & Authenticity")[:40]

    lines = [
        b"q",
        # Subtle light background + clinical accent border
        b"0.965 0.976 0.996 rg",
        f"0 0 {width:.1f} {height:.1f} re f".encode("ascii"),
        b"0.145 0.388 0.922 RG",
        b"0.8 w",
        f"0.4 0.4 {width - 0.8:.1f} {height - 0.8:.1f} re S".encode("ascii"),
        # Left accent bar
        b"0.145 0.388 0.922 rg",
        f"0.4 0.4 3.2 {height - 0.8:.1f} re f".encode("ascii"),
        # Header text
        b"BT",
        b"0.114 0.306 0.847 rg",
        b"/F2 7.5 Tf",
        b"8 36 Td",
        b"(DIGITALLY SIGNED  |  RSA-2048 / SHA-256) Tj",
        # Signer line
        b"0.059 0.090 0.165 rg",
        b"/F2 7.5 Tf",
        b"0 -10.5 Td",
        b"(Signer: " + _pdf_escape_string(short_signer) + b") Tj",
        # Timestamp line
        b"0.278 0.333 0.412 rg",
        b"/F1 6.8 Tf",
        b"0 -9.5 Td",
        b"(Date: " + _pdf_escape_string(dt_str) + b") Tj",
        # Reason line
        b"0 -9.0 Td",
        b"(Reason: " + _pdf_escape_string(short_reason) + b") Tj",
        b"ET",
        b"Q",
    ]
    return b"\n".join(lines) + b"\n"


def _build_xref_table_section(
    entries: List[Tuple[int, int]],
    new_size: int,
    root_ref: IndirectObject,
    prev_startxref: int,
    trailer_info_ref=None,
    trailer_id_obj=None,
) -> Tuple[bytes, int]:
    """Build traditional PDF xref table + trailer for incremental update."""
    sorted_entries = sorted(entries, key=lambda x: x[0])

    # Group into contiguous object-number subsections
    groups: List[List[Tuple[int, int]]] = []
    for obj_id, offset in sorted_entries:
        if groups and obj_id == groups[-1][-1][0] + 1:
            groups[-1].append((obj_id, offset))
        else:
            groups.append([(obj_id, offset)])

    parts = [b"xref\n"]
    for grp in groups:
        parts.append(f"{grp[0][0]} {len(grp)}\n".encode("ascii"))
        for _obj_id, offset in grp:
            parts.append(f"{offset:010d} 00000 n \n".encode("ascii"))

    trailer_dict = DictionaryObject()
    trailer_dict[NameObject("/Size")] = NumberObject(new_size)
    trailer_dict[NameObject("/Root")] = root_ref
    trailer_dict[NameObject("/Prev")] = NumberObject(prev_startxref)
    if trailer_info_ref is not None:
        trailer_dict[NameObject("/Info")] = trailer_info_ref
    if trailer_id_obj is not None:
        trailer_dict[NameObject("/ID")] = trailer_id_obj

    parts.append(b"trailer\n")
    parts.append(_serialize_pdf_object(trailer_dict))
    parts.append(b"\n")
    return b"".join(parts), 0


def _build_xref_stream_object(
    xref_obj_id: int,
    xref_offset: int,
    entries: List[Tuple[int, int]],
    new_size: int,
    root_ref: IndirectObject,
    prev_startxref: int,
    trailer_info_ref=None,
    trailer_id_obj=None,
) -> bytes:
    """Build PDF 1.5+ Cross-Reference Stream (/Type /XRef) for incremental update."""
    all_entries = sorted(entries + [(xref_obj_id, xref_offset)], key=lambda x: x[0])

    groups: List[List[Tuple[int, int]]] = []
    for obj_id, offset in all_entries:
        if groups and obj_id == groups[-1][-1][0] + 1:
            groups[-1].append((obj_id, offset))
        else:
            groups.append([(obj_id, offset)])

    index_arr = ArrayObject()
    stream_buf = bytearray()
    for grp in groups:
        index_arr.append(NumberObject(grp[0][0]))
        index_arr.append(NumberObject(len(grp)))
        for _obj_id, offset in grp:
            # /W [1 4 2]: type=1 (uncompressed object), 4-byte offset, 2-byte gen=0
            stream_buf.extend(struct.pack(">BIH", 1, offset, 0))

    stream_bytes = bytes(stream_buf)
    xref_dict = DictionaryObject()
    xref_dict[NameObject("/Type")] = NameObject("/XRef")
    xref_dict[NameObject("/Size")] = NumberObject(new_size)
    xref_dict[NameObject("/W")] = ArrayObject(
        [NumberObject(1), NumberObject(4), NumberObject(2)]
    )
    xref_dict[NameObject("/Index")] = index_arr
    xref_dict[NameObject("/Root")] = root_ref
    xref_dict[NameObject("/Prev")] = NumberObject(prev_startxref)
    xref_dict[NameObject("/Length")] = NumberObject(len(stream_bytes))
    if trailer_info_ref is not None:
        xref_dict[NameObject("/Info")] = trailer_info_ref
    if trailer_id_obj is not None:
        xref_dict[NameObject("/ID")] = trailer_id_obj

    return (
        f"{xref_obj_id} 0 obj\n".encode("ascii")
        + _serialize_pdf_object(xref_dict)
        + b"\nstream\n"
        + stream_bytes
        + b"\nendstream\nendobj\n"
    )


# =============================================================================
# EMBEDDED PDF SIGNING (INCREMENTAL UPDATE)
# =============================================================================


def sign_pdf_bytes(
    pdf_bytes: bytes,
    private_key_pem: str,
    signer_name: str,
    expected_public_key_pem: Optional[str] = None,
    reason: str = "Dokumen Medis Risiko Stroke Terverifikasi",
    location: str = "Stroke Risk Calculator Web App",
    visible: bool = True,
    signing_time: Optional[datetime] = None,
) -> Tuple[bytes, PdfSignMetadata]:
    """
    Embed a standards-compliant ISO 32000-1 (/adbe.pkcs7.detached) digital signature
    into a PDF using an incremental update, signed with custom RSASSA-PKCS1-v1_5 +
    custom ASN.1/X.509/CMS logic.
    """
    if not pdf_bytes or not pdf_bytes.lstrip().startswith(b"%PDF-"):
        raise PdfSignatureError("Berkas yang diunggah bukan dokumen PDF yang valid")

    if expected_public_key_pem:
        if not public_key_matches_private_key(expected_public_key_pem, private_key_pem):
            raise CryptoKeyError(
                "Private key (.pem) tidak cocok dengan public key RSA yang terdaftar pada akun Anda"
            )

    try:
        reader = pypdf.PdfReader(BytesIO(pdf_bytes))
    except Exception as exc:
        raise PdfSignatureError(f"PDF rusak atau tidak dapat dibaca: {exc}") from exc

    if reader.is_encrypted:
        raise PdfSignatureError(
            "PDF terenkripsi/terproteksi kata sandi tidak didukung untuk penandatanganan"
        )
    if len(reader.pages) == 0:
        raise PdfSignatureError("PDF tidak memiliki halaman")

    prev_startxref = _find_last_startxref(pdf_bytes)
    use_xref_stream = _uses_xref_stream(pdf_bytes, prev_startxref)

    root_ref = reader.trailer.raw_get("/Root")
    if not isinstance(root_ref, IndirectObject):
        raise PdfSignatureError("Objek /Root Catalog tidak berbentuk IndirectObject")
    root_obj = root_ref.get_object()
    if not isinstance(root_obj, DictionaryObject):
        raise PdfSignatureError("Objek /Root Catalog tidak valid")

    page0 = reader.pages[0]
    page0_ref = page0.indirect_reference
    if not isinstance(page0_ref, IndirectObject):
        raise PdfSignatureError("Halaman pertama PDF tidak memiliki IndirectObject reference")

    # Determine next available object ID safely
    old_size = int(reader.trailer.get("/Size", 0))
    max_xref_id = 0
    for gen_map in reader.xref.values():
        if gen_map:
            max_xref_id = max(max_xref_id, max(gen_map.keys()))
    next_id = max(old_size, max_xref_id + 1, root_ref.idnum + 1, page0_ref.idnum + 1)

    sig_obj_id = next_id
    field_obj_id = next_id + 1
    ap_obj_id = next_id + 2 if visible else None
    next_after_objs = next_id + (3 if visible else 2)

    sig_ref = IndirectObject(sig_obj_id, 0, reader)
    field_ref = IndirectObject(field_obj_id, 0, reader)
    ap_ref = IndirectObject(ap_obj_id, 0, reader) if ap_obj_id is not None else None

    now = (signing_time or datetime.now(timezone.utc)).astimezone(timezone.utc)
    field_name = f"StrokeRiskSig_{now.strftime('%Y%m%d%H%M%S')}"

    # Count existing signatures to avoid overlapping field names or visual boxes
    existing_fields: List = []
    if "/AcroForm" in root_obj:
        acro = root_obj["/AcroForm"].get_object()
        if isinstance(acro, DictionaryObject) and "/Fields" in acro:
            fields_arr = acro["/Fields"].get_object()
            if isinstance(fields_arr, ArrayObject):
                existing_fields = list(fields_arr)

    sig_index = len(existing_fields)
    if sig_index > 0:
        field_name = f"{field_name}_{sig_index + 1}"

    # 1. Build updated Catalog (preserving all existing keys + existing AcroForm fields)
    new_root = _clone_dict_shallow(root_obj)
    if "/AcroForm" in root_obj and isinstance(root_obj["/AcroForm"].get_object(), DictionaryObject):
        new_acro = _clone_dict_shallow(root_obj["/AcroForm"].get_object())
    else:
        new_acro = DictionaryObject()

    new_fields = ArrayObject(existing_fields)
    new_fields.append(field_ref)
    new_acro[NameObject("/Fields")] = new_fields
    # SigFlags = 3 -> SignaturesExist (1) | AppendOnly (2)
    new_acro[NameObject("/SigFlags")] = NumberObject(3)
    new_root[NameObject("/AcroForm")] = new_acro

    # 2. Build updated Page 0 (preserving existing annotations)
    new_page0 = _clone_dict_shallow(page0)
    existing_annots: List = []
    if "/Annots" in page0:
        annots_obj = page0["/Annots"].get_object()
        if isinstance(annots_obj, ArrayObject):
            existing_annots = list(annots_obj)
    new_annots = ArrayObject(existing_annots)
    new_annots.append(field_ref)
    new_page0[NameObject("/Annots")] = new_annots

    # Compute widget placement in bottom-right corner of Page 0
    if visible:
        mb = page0.mediabox
        x0, y0, x1, y1 = float(mb.left), float(mb.bottom), float(mb.right), float(mb.top)
        stamp_w, stamp_h = 216.0, 48.0
        margin = 18.0
        rx2 = max(x0 + stamp_w + margin, x1 - margin)
        rx1 = rx2 - stamp_w
        ry1 = y0 + margin + (sig_index * (stamp_h + 8.0))
        if ry1 + stamp_h > y1 - margin:
            ry1 = y0 + margin
        ry2 = ry1 + stamp_h
        rect_bytes = f"[{rx1:.2f} {ry1:.2f} {rx2:.2f} {ry2:.2f}]".encode("ascii")
    else:
        rect_bytes = b"[0 0 0 0]"

    # 3. Assemble Incremental Update bytes
    out = bytearray(pdf_bytes)
    if not out.endswith(b"\n"):
        out.extend(b"\n")

    xref_entries: List[Tuple[int, int]] = []

    # 3a. Updated Catalog object
    xref_entries.append((root_ref.idnum, len(out)))
    out.extend(f"{root_ref.idnum} {root_ref.generation} obj\n".encode("ascii"))
    out.extend(_serialize_pdf_object(new_root))
    out.extend(b"\nendobj\n")

    # 3b. Updated Page 0 object
    xref_entries.append((page0_ref.idnum, len(out)))
    out.extend(f"{page0_ref.idnum} {page0_ref.generation} obj\n".encode("ascii"))
    out.extend(_serialize_pdf_object(new_page0))
    out.extend(b"\nendobj\n")

    # 3c. Optional Visual Appearance Form XObject
    if visible and ap_obj_id is not None:
        ap_stream = _build_visual_stamp_stream(signer_name, now, reason)
        xref_entries.append((ap_obj_id, len(out)))
        ap_header = (
            f"{ap_obj_id} 0 obj\n"
            f"<<\n"
            f"/Type /XObject\n"
            f"/Subtype /Form\n"
            f"/BBox [0 0 216 48]\n"
            f"/Resources << /Font << "
            f"/F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> "
            f"/F2 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> "
            f">> >>\n"
            f"/Length {len(ap_stream)}\n"
            f">>\n"
            f"stream\n"
        ).encode("ascii")
        out.extend(ap_header)
        out.extend(ap_stream)
        out.extend(b"endstream\nendobj\n")

    # 3d. Signature Field & Widget Annotation object
    xref_entries.append((field_obj_id, len(out)))
    ap_entry = f"/AP << /N {ap_obj_id} 0 R >>\n".encode("ascii") if ap_obj_id is not None else b""
    field_bytes = (
        f"{field_obj_id} 0 obj\n".encode("ascii")
        + b"<<\n"
        + b"/Type /Annot\n"
        + b"/Subtype /Widget\n"
        + b"/FT /Sig\n"
        + b"/T (" + _pdf_escape_string(field_name) + b")\n"
        + f"/V {sig_obj_id} 0 R\n".encode("ascii")
        + f"/P {page0_ref.idnum} {page0_ref.generation} R\n".encode("ascii")
        + b"/Rect " + rect_bytes + b"\n"
        + b"/F 132\n"
        + ap_entry
        + b">>\nendobj\n"
    )
    out.extend(field_bytes)

    # 3e. Signature Dictionary object (/Type /Sig) with fixed-width placeholders
    xref_entries.append((sig_obj_id, len(out)))
    out.extend(f"{sig_obj_id} 0 obj\n".encode("ascii"))
    out.extend(b"<<\n")
    out.extend(b"/Type /Sig\n")
    out.extend(b"/Filter /Adobe.PPKLite\n")
    out.extend(b"/SubFilter /adbe.pkcs7.detached\n")
    out.extend(b"/Name (" + _pdf_escape_string(signer_name) + b")\n")
    if reason:
        out.extend(b"/Reason (" + _pdf_escape_string(reason) + b")\n")
    if location:
        out.extend(b"/Location (" + _pdf_escape_string(location) + b")\n")
    out.extend(b"/M (" + _pdf_date(now) + b")\n")

    out.extend(b"/ByteRange ")
    byterange_pos = len(out)
    out.extend(BYTERANGE_PLACEHOLDER)
    out.extend(b"\n")

    out.extend(b"/Contents ")
    contents_lt_pos = len(out)
    out.extend(b"<" + (b"0" * (CONTENTS_PLACEHOLDER_BYTES * 2)) + b">")
    contents_gt_pos = len(out) - 1
    out.extend(b"\n>>\nendobj\n")

    # 3f. Incremental XRef section (matches original PDF's xref type!)
    trailer_info_ref = reader.trailer.raw_get("/Info") if "/Info" in reader.trailer else None
    trailer_id_obj = reader.trailer.raw_get("/ID") if "/ID" in reader.trailer else None

    xref_offset = len(out)
    if use_xref_stream:
        xref_obj_id = next_after_objs
        new_size = xref_obj_id + 1
        out.extend(
            _build_xref_stream_object(
                xref_obj_id=xref_obj_id,
                xref_offset=xref_offset,
                entries=xref_entries,
                new_size=new_size,
                root_ref=root_ref,
                prev_startxref=prev_startxref,
                trailer_info_ref=trailer_info_ref,
                trailer_id_obj=trailer_id_obj,
            )
        )
    else:
        new_size = next_after_objs
        xref_table_bytes, _ = _build_xref_table_section(
            entries=xref_entries,
            new_size=new_size,
            root_ref=root_ref,
            prev_startxref=prev_startxref,
            trailer_info_ref=trailer_info_ref,
            trailer_id_obj=trailer_id_obj,
        )
        out.extend(xref_table_bytes)

    out.extend(f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii"))

    # 4. Patch exact /ByteRange in place without shifting any offsets
    total_len = len(out)
    b0 = 0
    b1 = contents_lt_pos
    b2 = contents_gt_pos + 1
    b3 = total_len - b2
    actual_br = f"[{b0} {b1} {b2} {b3}]".encode("ascii")
    if len(actual_br) > len(BYTERANGE_PLACEHOLDER):
        raise PdfSignatureError("Ukuran file PDF melebihi kapasitas placeholder ByteRange")
    padded_br = actual_br + b" " * (len(BYTERANGE_PLACEHOLDER) - len(actual_br))
    out[byterange_pos : byterange_pos + len(BYTERANGE_PLACEHOLDER)] = padded_br

    # 5. Compute SHA-256 over the two ByteRange slices (everything except /Contents <...>)
    signed_region = bytes(out[b0 : b0 + b1]) + bytes(out[b2 : b2 + b3])
    doc_digest = hashlib.sha256(signed_region).digest()

    # 6. Build custom CMS/PKCS#7 SignedData (using our custom ASN.1 + X.509 + RSA signer)
    cms_der = build_pkcs7_detached(
        document_digest_sha256=doc_digest,
        private_key_pem=private_key_pem,
        signer_name=signer_name,
        signing_time=now,
    )
    if len(cms_der) > CONTENTS_PLACEHOLDER_BYTES:
        raise PdfSignatureError("Ukuran PKCS#7 melebihi ruang /Contents yang dialokasikan")

    # 7. Patch hex-encoded CMS/PKCS#7 into /Contents <...> (zero-padded to placeholder width)
    cms_hex = cms_der.hex().upper().encode("ascii")
    padded_hex = cms_hex + b"0" * (CONTENTS_PLACEHOLDER_BYTES * 2 - len(cms_hex))
    out[contents_lt_pos + 1 : contents_gt_pos] = padded_hex

    meta = PdfSignMetadata(
        signer_name=signer_name,
        signing_time_utc=now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        reason=reason,
        location=location,
        document_sha256=doc_digest.hex(),
        byte_range=[b0, b1, b2, b3],
        cms_size_bytes=len(cms_der),
        visible_stamp=visible,
    )
    return bytes(out), meta


# =============================================================================
# EMBEDDED PDF SIGNATURE EXTRACTION & VERIFICATION
# =============================================================================


def _collect_signature_fields(reader: pypdf.PdfReader) -> List[Tuple[str, DictionaryObject]]:
    """Traverse AcroForm /Fields (including /Kids) to find all /FT /Sig dictionaries."""
    found: List[Tuple[str, DictionaryObject]] = []
    seen_ids = set()

    root = reader.trailer.get("/Root")
    if isinstance(root, IndirectObject):
        root = root.get_object()
    if not isinstance(root, DictionaryObject) or "/AcroForm" not in root:
        return found

    acro = root["/AcroForm"].get_object()
    if not isinstance(acro, DictionaryObject) or "/Fields" not in acro:
        return found

    def walk(fields_arr, parent_name: str = ""):
        for item in fields_arr:
            obj = item.get_object() if isinstance(item, IndirectObject) else item
            if not isinstance(obj, DictionaryObject):
                continue
            part_name = str(obj.get("/T", ""))
            full_name = f"{parent_name}.{part_name}" if parent_name and part_name else (part_name or parent_name)

            if obj.get("/FT") == "/Sig" and "/V" in obj:
                v_ref = obj.raw_get("/V")
                v_key = v_ref.idnum if isinstance(v_ref, IndirectObject) else id(v_ref)
                if v_key not in seen_ids:
                    v_obj = obj["/V"].get_object()
                    if isinstance(v_obj, DictionaryObject):
                        seen_ids.add(v_key)
                        found.append((full_name or f"Signature_{len(found) + 1}", v_obj))

            if "/Kids" in obj:
                kids = obj["/Kids"].get_object()
                if isinstance(kids, ArrayObject):
                    walk(kids, full_name)

    fields_obj = acro["/Fields"].get_object()
    if isinstance(fields_obj, ArrayObject):
        walk(fields_obj)
    return found


def _format_pdf_date_display(raw_date: str) -> str:
    if not raw_date:
        return "-"
    m = re.match(r"D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})", raw_date)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)} {m.group(4)}:{m.group(5)}:{m.group(6)} UTC"
    return raw_date


def verify_pdf_signatures(
    pdf_bytes: bytes,
    known_user_keys: Optional[Dict[str, str]] = None,
    expected_public_key_pem: Optional[str] = None,
) -> PdfVerificationReport:
    """
    Extract and cryptographically verify all embedded digital signatures in a PDF
    using custom ByteRange validation, custom ASN.1/CMS/X.509 parsing, and custom
    RSASSA-PKCS1-v1_5 mathematical verification.
    """
    file_sha256 = hashlib.sha256(pdf_bytes).hexdigest() if pdf_bytes else ""
    if not pdf_bytes or not pdf_bytes.lstrip().startswith(b"%PDF-"):
        return PdfVerificationReport(
            is_valid_pdf=False,
            has_signatures=False,
            all_valid=False,
            file_sha256=file_sha256,
            pdf_size_bytes=len(pdf_bytes or b""),
            page_count=0,
            error="Berkas yang diberikan bukan dokumen PDF yang valid.",
        )

    try:
        reader = pypdf.PdfReader(BytesIO(pdf_bytes))
        page_count = len(reader.pages)
    except Exception as exc:
        return PdfVerificationReport(
            is_valid_pdf=False,
            has_signatures=False,
            all_valid=False,
            file_sha256=file_sha256,
            pdf_size_bytes=len(pdf_bytes),
            page_count=0,
            error=f"Gagal membaca struktur PDF: {exc}",
        )

    sig_fields = _collect_signature_fields(reader)
    if not sig_fields:
        return PdfVerificationReport(
            is_valid_pdf=True,
            has_signatures=False,
            all_valid=False,
            file_sha256=file_sha256,
            pdf_size_bytes=len(pdf_bytes),
            page_count=page_count,
        )

    # Pre-parse known user public keys into (n, e) -> username map
    key_to_user: Dict[Tuple[int, int], str] = {}
    if known_user_keys:
        for username, pub_pem in known_user_keys.items():
            if not pub_pem:
                continue
            try:
                key_to_user[extract_rsa_public_components(pub_pem)] = username
            except CryptoKeyError:
                continue

    expected_ne: Optional[Tuple[int, int]] = None
    expected_key_error: Optional[str] = None
    if expected_public_key_pem and expected_public_key_pem.strip():
        try:
            expected_ne = extract_rsa_public_components(expected_public_key_pem.strip())
        except CryptoKeyError as exc:
            expected_key_error = str(exc)

    results: List[SingleSignatureVerification] = []
    pdf_len = len(pdf_bytes)

    for idx, (field_name, sig_dict) in enumerate(sig_fields):
        errors: List[str] = []
        warnings: List[str] = []

        filter_name = str(sig_dict.get("/Filter", ""))
        subfilter = str(sig_dict.get("/SubFilter", ""))
        signer_name = str(sig_dict.get("/Name", ""))
        reason = str(sig_dict.get("/Reason", ""))
        location = str(sig_dict.get("/Location", ""))
        pdf_time = _format_pdf_date_display(str(sig_dict.get("/M", "")))

        br_obj = sig_dict.get("/ByteRange")
        contents_obj = sig_dict.get("/Contents")

        byte_range: List[int] = []
        byte_range_valid = False
        covers_whole_doc = False
        cms_detail: Optional[CmsVerificationDetail] = None

        if not isinstance(br_obj, ArrayObject) or len(br_obj) != 4:
            errors.append("Field /ByteRange tidak ditemukan atau formatnya tidak valid.")
        else:
            try:
                byte_range = [int(x) for x in br_obj]
                b0, b1, b2, b3 = byte_range
                if b0 != 0 or b1 < 0 or b2 <= b1 or b3 < 0 or (b2 + b3) > pdf_len:
                    errors.append("Rentang /ByteRange di luar batas dokumen PDF atau tidak valid.")
                else:
                    gap = pdf_bytes[b1:b2]
                    if not (gap.startswith(b"<") and gap.endswith(b">")):
                        errors.append(
                            "Celah /ByteRange tidak mengapit blok heksadesimal /Contents <...> secara persis."
                        )
                    else:
                        byte_range_valid = True
                        covers_whole_doc = (b2 + b3) == pdf_len
                        if not covers_whole_doc:
                            # If this is not the last signature, another incremental signature may follow;
                            # if it IS the last signature, trailing bytes were appended after signing!
                            if idx == len(sig_fields) - 1:
                                errors.append(
                                    f"Terdapat {pdf_len - (b2 + b3)} byte tambahan setelah cakupan tanda tangan "
                                    "(indikasi modifikasi pasca-penandatanganan)."
                                )
                            else:
                                warnings.append(
                                    "Dokumen memiliki revisi inkremental tambahan (tanda tangan berikutnya)."
                                )
            except Exception as exc:
                errors.append(f"Gagal mem-parsing /ByteRange: {exc}")

        if byte_range_valid:
            b0, b1, b2, b3 = byte_range
            signed_bytes = pdf_bytes[b0 : b0 + b1] + pdf_bytes[b2 : b2 + b3]

            # Extract raw CMS bytes directly from the PDF gap (<HEX...>) and cross-check /Contents
            gap_hex = pdf_bytes[b1 + 1 : b2 - 1]
            try:
                raw_cms_padded = bytes.fromhex(gap_hex.decode("ascii").strip())
            except Exception as exc:
                raw_cms_padded = b""
                errors.append(f"Isi heksadesimal /Contents tidak valid: {exc}")

            if raw_cms_padded:
                try:
                    _root_node, exact_der_len = der_decode(raw_cms_padded, 0)
                    trailing = raw_cms_padded[exact_der_len:]
                    if any(byte != 0 for byte in trailing):
                        errors.append("Terdapat byte non-nol setelah struktur ASN.1 PKCS#7 di /Contents.")
                    cms_der = raw_cms_padded[:exact_der_len]
                except Asn1Error as exc:
                    cms_der = raw_cms_padded
                    errors.append(f"Struktur ASN.1 DER pada /Contents tidak valid: {exc}")

                cms_detail = verify_pkcs7_detached(cms_der, signed_bytes)
                errors.extend(cms_detail.errors)
        elif contents_obj is None:
            errors.append("Field /Contents tidak ditemukan pada kamus tanda tangan.")

        matched_username: Optional[str] = None
        expected_key_matched: Optional[bool] = None
        cert_subject = ""
        cert_issuer = ""
        cert_serial_hex = ""
        cert_fingerprint = ""
        cert_not_before = ""
        cert_not_after = ""
        cert_self_signed_valid = False

        if cms_detail and cms_detail.certificate:
            cert = cms_detail.certificate
            cert_subject = cert.subject_dn
            cert_issuer = cert.issuer_dn
            cert_serial_hex = f"{cert.serial_number:X}"
            cert_fingerprint = cert.sha256_fingerprint
            cert_not_before = cert.not_before.strftime("%Y-%m-%d %H:%M UTC")
            cert_not_after = cert.not_after.strftime("%Y-%m-%d %H:%M UTC")
            cert_self_signed_valid = cert.self_signature_valid

            cert_ne = (cert.rsa_n, cert.rsa_e)
            matched_username = key_to_user.get(cert_ne)

            if expected_key_error:
                expected_key_matched = False
                errors.append(f"Public key pembanding tidak valid: {expected_key_error}")
            elif expected_ne is not None:
                expected_key_matched = cert_ne == expected_ne
                if not expected_key_matched:
                    errors.append(
                        "Kunci publik pada tanda tangan PDF TIDAK cocok dengan public key pembanding yang diberikan."
                    )

            if not signer_name and cert.common_name:
                signer_name = cert.common_name
        elif expected_ne is not None or expected_key_error:
            expected_key_matched = False

        digest_matches = bool(cms_detail and cms_detail.digest_matches)
        signature_valid = bool(cms_detail and cms_detail.signature_valid)
        cms_time_str = (
            cms_detail.signing_time.strftime("%Y-%m-%d %H:%M:%S UTC")
            if (cms_detail and cms_detail.signing_time)
            else None
        )

        overall_valid = (
            byte_range_valid
            and digest_matches
            and signature_valid
            and (expected_key_matched is not False)
            and len(errors) == 0
        )

        results.append(
            SingleSignatureVerification(
                field_name=field_name,
                signer_name=signer_name or "-",
                reason=reason or "-",
                location=location or "-",
                pdf_signing_time=pdf_time,
                cms_signing_time=cms_time_str,
                filter_name=filter_name,
                subfilter=subfilter,
                byte_range=byte_range,
                byte_range_valid=byte_range_valid,
                covers_whole_document=covers_whole_doc,
                digest_algorithm=cms_detail.digest_algorithm if cms_detail else "-",
                document_digest_hex=cms_detail.document_digest_hex if cms_detail else "",
                embedded_digest_hex=cms_detail.embedded_digest_hex if cms_detail else "",
                digest_matches=digest_matches,
                signature_valid=signature_valid,
                overall_valid=overall_valid,
                matched_username=matched_username,
                expected_key_matched=expected_key_matched,
                cert_subject=cert_subject,
                cert_issuer=cert_issuer,
                cert_serial_hex=cert_serial_hex,
                cert_fingerprint=cert_fingerprint,
                cert_not_before=cert_not_before,
                cert_not_after=cert_not_after,
                cert_self_signed_valid=cert_self_signed_valid,
                warnings=warnings,
                errors=errors,
            )
        )

    all_valid = bool(results) and all(r.overall_valid for r in results)
    return PdfVerificationReport(
        is_valid_pdf=True,
        has_signatures=True,
        all_valid=all_valid,
        file_sha256=file_sha256,
        pdf_size_bytes=pdf_len,
        page_count=page_count,
        signatures=results,
    )

"""
Custom X.509 v3 self-signed certificate and CMS/PKCS#7 SignedData (adbe.pkcs7.detached)
builder and parser/verifier built from scratch over asn1.py and rsa_sign.py.

Standards implemented:
- RFC 5280: X.509 v3 Public Key Certificate
- RFC 5652: Cryptographic Message Syntax (CMS / PKCS#7) SignedData
- ISO 32000-1 Section 12.8.3.3: adbe.pkcs7.detached PDF digital signatures
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from typing import Dict, List, Optional, Tuple

from .asn1 import (
    Asn1Error,
    Asn1Node,
    TAG_INTEGER,
    TAG_OCTET_STRING,
    TAG_SEQUENCE,
    TAG_SET,
    der_bit_string,
    der_boolean,
    der_decode,
    der_decode_bit_string,
    der_decode_integer,
    der_decode_octet_string,
    der_decode_oid,
    der_decode_string,
    der_decode_time,
    der_explicit_tag,
    der_implicit_constructed,
    der_integer,
    der_null,
    der_octet_string,
    der_oid,
    der_sequence,
    der_set,
    der_time,
    der_tlv,
    der_utf8_string,
)
from .rsa_sign import (
    HASH_OID_TO_NAME,
    OID_RSA_ENCRYPTION,
    OID_SHA256,
    compute_hash,
    extract_rsa_private_components,
    rsa_public_key_to_spki_der,
    rsa_sign_pkcs1v15,
    rsa_verify_pkcs1v15,
    spki_node_to_rsa_components,
)

# Standard OIDs
OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
OID_SHA384_WITH_RSA = "1.2.840.113549.1.1.12"
OID_SHA512_WITH_RSA = "1.2.840.113549.1.1.13"
OID_SHA1_WITH_RSA = "1.2.840.113549.1.1.5"

OID_DATA = "1.2.840.113549.1.7.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"

OID_ATTR_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_ATTR_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_ATTR_SIGNING_TIME = "1.2.840.113549.1.9.5"

# X.500 Distinguished Name OIDs
OID_CN = "2.5.4.3"
OID_O = "2.5.4.10"
OID_OU = "2.5.4.11"
OID_C = "2.5.4.6"

DN_OID_LABELS = {
    OID_CN: "CN",
    OID_O: "O",
    OID_OU: "OU",
    OID_C: "C",
}

# X.509 v3 Extension OIDs
OID_EXT_SUBJECT_KEY_ID = "2.5.29.14"
OID_EXT_KEY_USAGE = "2.5.29.15"
OID_EXT_BASIC_CONSTRAINTS = "2.5.29.19"

SIG_OID_TO_HASH = {
    OID_SHA256_WITH_RSA: "sha256",
    OID_SHA384_WITH_RSA: "sha384",
    OID_SHA512_WITH_RSA: "sha512",
    OID_SHA1_WITH_RSA: "sha1",
}


@dataclass
class ParsedCertificate:
    der_bytes: bytes
    serial_number: int
    subject: Dict[str, str]
    issuer: Dict[str, str]
    not_before: datetime
    not_after: datetime
    rsa_n: int
    rsa_e: int
    sha256_fingerprint: str
    self_signature_valid: bool
    raw_issuer_der: bytes

    @property
    def common_name(self) -> str:
        return self.subject.get("CN", "")

    @property
    def subject_dn(self) -> str:
        return ", ".join(f"{k}={v}" for k, v in self.subject.items())

    @property
    def issuer_dn(self) -> str:
        return ", ".join(f"{k}={v}" for k, v in self.issuer.items())


@dataclass
class CmsVerificationDetail:
    valid: bool
    digest_algorithm: str
    document_digest_hex: str
    embedded_digest_hex: str
    digest_matches: bool
    signature_valid: bool
    certificate: Optional[ParsedCertificate] = None
    signing_time: Optional[datetime] = None
    errors: List[str] = field(default_factory=list)


# =============================================================================
# X.509 v3 SELF-SIGNED CERTIFICATE BUILDER & PARSER
# =============================================================================


def _encode_dn(entries: List[Tuple[str, str]]) -> bytes:
    """Encode an X.500 Name (RDNSequence) from [(oid, value), ...]."""
    rdns = []
    for oid, value in entries:
        atv = der_sequence([der_oid(oid), der_utf8_string(value)])
        rdns.append(der_set([atv]))
    return der_sequence(rdns)


def _decode_dn(name_node: Asn1Node) -> Dict[str, str]:
    result: Dict[str, str] = {}
    if name_node.tag != TAG_SEQUENCE:
        return result
    for rdn in name_node.children:
        if rdn.tag != TAG_SET:
            continue
        for atv in rdn.children:
            if atv.tag == TAG_SEQUENCE and len(atv.children) >= 2:
                oid = der_decode_oid(atv.children[0])
                label = DN_OID_LABELS.get(oid, oid)
                try:
                    val = der_decode_string(atv.children[1])
                except Asn1Error:
                    val = atv.children[1].value.decode("utf-8", errors="replace")
                result[label] = val
    return result


def _alg_id(oid: str) -> bytes:
    return der_sequence([der_oid(oid), der_null()])


def build_self_signed_x509_cert(
    private_key_pem: str,
    common_name: str,
    organization: str = "Stroke Risk Calculator",
    organizational_unit: str = "Digital Signature",
    signing_time: Optional[datetime] = None,
    validity_days: int = 365,
) -> Tuple[bytes, bytes, int]:
    """
    Build a self-signed RFC 5280 X.509 v3 certificate in DER format using our custom
    ASN.1 encoder and custom RSASSA-PKCS1-v1_5 signer.

    Returns:
        (cert_der, issuer_der, serial_number)
    """
    n, e, _d = extract_rsa_private_components(private_key_pem)
    now = (signing_time or datetime.now(timezone.utc)).astimezone(timezone.utc)
    not_before = now - timedelta(minutes=5)
    not_after = now + timedelta(days=validity_days)

    # Deterministic positive 127-bit serial derived from public key + common name
    serial_seed = hashlib.sha256(f"{n}:{e}:{common_name}".encode("utf-8")).digest()[:16]
    serial_number = int.from_bytes(serial_seed, "big") & ((1 << 127) - 1)
    if serial_number == 0:
        serial_number = 1

    dn_der = _encode_dn([
        (OID_O, organization),
        (OID_OU, organizational_unit),
        (OID_CN, common_name),
    ])

    spki_der = rsa_public_key_to_spki_der(n, e)

    # RFC 5280 §4.2.1.2 SubjectKeyIdentifier: SHA-1 of RSAPublicKey DER inside BIT STRING
    rsa_pub_seq = der_sequence([der_integer(n), der_integer(e)])
    ski_digest = hashlib.sha1(rsa_pub_seq).digest()

    # Extensions: BasicConstraints (CA:FALSE), KeyUsage (digitalSignature + contentCommitment), SKI
    ext_basic_constraints = der_sequence([
        der_oid(OID_EXT_BASIC_CONSTRAINTS),
        der_boolean(True),
        der_octet_string(der_sequence([])),
    ])
    # Bit 0 = digitalSignature (0x80), Bit 1 = nonRepudiation/contentCommitment (0x40) -> 0xC0, 6 unused bits
    ext_key_usage = der_sequence([
        der_oid(OID_EXT_KEY_USAGE),
        der_boolean(True),
        der_octet_string(der_bit_string(b"\xc0", unused_bits=6)),
    ])
    ext_ski = der_sequence([
        der_oid(OID_EXT_SUBJECT_KEY_ID),
        der_octet_string(der_octet_string(ski_digest)),
    ])

    extensions_field = der_explicit_tag(
        3, der_sequence([ext_basic_constraints, ext_key_usage, ext_ski])
    )

    tbs_cert = der_sequence([
        der_explicit_tag(0, der_integer(2)),  # version v3 (2)
        der_integer(serial_number),
        _alg_id(OID_SHA256_WITH_RSA),
        dn_der,  # issuer
        der_sequence([der_time(not_before), der_time(not_after)]),  # validity
        dn_der,  # subject (self-signed)
        spki_der,
        extensions_field,
    ])

    cert_sig = rsa_sign_pkcs1v15(tbs_cert, private_key_pem, hash_alg="sha256")
    cert_der = der_sequence([
        tbs_cert,
        _alg_id(OID_SHA256_WITH_RSA),
        der_bit_string(cert_sig, unused_bits=0),
    ])
    return cert_der, dn_der, serial_number


def cert_der_to_pem(cert_der: bytes) -> str:
    b64 = base64.b64encode(cert_der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def parse_x509_certificate(cert_node: Asn1Node) -> ParsedCertificate:
    """Parse an X.509 certificate ASN.1 node and verify its self-signature if self-issued."""
    if cert_node.tag != TAG_SEQUENCE or len(cert_node.children) != 3:
        raise Asn1Error("Struktur sertifikat X.509 tidak valid")

    tbs_node, sig_alg_node, sig_val_node = cert_node.children
    if tbs_node.tag != TAG_SEQUENCE:
        raise Asn1Error("TBSCertificate tidak valid")

    idx = 0
    if tbs_node.children and tbs_node.children[0].tag == 0xA0:
        idx = 1  # optional version [0] EXPLICIT

    if len(tbs_node.children) < idx + 6:
        raise Asn1Error("Field TBSCertificate tidak lengkap")

    serial_number = der_decode_integer(tbs_node.children[idx])
    # tbs_node.children[idx + 1] is signature AlgorithmIdentifier
    issuer_node = tbs_node.children[idx + 2]
    validity_node = tbs_node.children[idx + 3]
    subject_node = tbs_node.children[idx + 4]
    spki_node = tbs_node.children[idx + 5]

    issuer = _decode_dn(issuer_node)
    subject = _decode_dn(subject_node)

    if validity_node.tag != TAG_SEQUENCE or len(validity_node.children) != 2:
        raise Asn1Error("Validity X.509 tidak valid")
    not_before = der_decode_time(validity_node.children[0])
    not_after = der_decode_time(validity_node.children[1])

    rsa_n, rsa_e = spki_node_to_rsa_components(spki_node)

    # Verify certificate signature against its own public key (self-signed check)
    cert_sig_oid = der_decode_oid(sig_alg_node.children[0])
    cert_hash_alg = SIG_OID_TO_HASH.get(cert_sig_oid, "sha256")
    cert_sig_bytes = der_decode_bit_string(sig_val_node)
    self_sig_valid = rsa_verify_pkcs1v15(
        tbs_node.raw, cert_sig_bytes, (rsa_n, rsa_e), hash_alg=cert_hash_alg
    )

    fp_raw = hashlib.sha256(cert_node.raw).hexdigest().upper()
    fingerprint = ":".join(fp_raw[i : i + 2] for i in range(0, len(fp_raw), 2))

    return ParsedCertificate(
        der_bytes=cert_node.raw,
        serial_number=serial_number,
        subject=subject,
        issuer=issuer,
        not_before=not_before,
        not_after=not_after,
        rsa_n=rsa_n,
        rsa_e=rsa_e,
        sha256_fingerprint=fingerprint,
        self_signature_valid=self_sig_valid,
        raw_issuer_der=issuer_node.raw,
    )


# =============================================================================
# CMS / PKCS#7 SIGNEDDATA BUILDER & VERIFIER (adbe.pkcs7.detached)
# =============================================================================


def build_pkcs7_detached(
    document_digest_sha256: bytes,
    private_key_pem: str,
    signer_name: str,
    signing_time: Optional[datetime] = None,
) -> bytes:
    """
    Build a DER-encoded RFC 5652 CMS/PKCS#7 ContentInfo(SignedData) detached
    signature compatible with PDF SubFilter /adbe.pkcs7.detached.
    """
    if len(document_digest_sha256) != 32:
        raise ValueError("document_digest_sha256 harus berukuran 32 byte (SHA-256)")

    now = (signing_time or datetime.now(timezone.utc)).astimezone(timezone.utc)
    cert_der, issuer_der, serial_number = build_self_signed_x509_cert(
        private_key_pem=private_key_pem,
        common_name=signer_name,
        signing_time=now,
    )

    # SignedAttributes (RFC 5652 Section 5.3)
    attr_content_type = der_sequence([
        der_oid(OID_ATTR_CONTENT_TYPE),
        der_set([der_oid(OID_DATA)]),
    ])
    attr_signing_time = der_sequence([
        der_oid(OID_ATTR_SIGNING_TIME),
        der_set([der_time(now)]),
    ])
    attr_message_digest = der_sequence([
        der_oid(OID_ATTR_MESSAGE_DIGEST),
        der_set([der_octet_string(document_digest_sha256)]),
    ])

    attrs_sorted = sorted([attr_content_type, attr_signing_time, attr_message_digest])

    # RFC 5652 §5.4: Message digest for signing uses explicit universal SET tag (0x31)
    signed_attrs_for_signing = der_set(attrs_sorted)
    signature_bytes = rsa_sign_pkcs1v15(
        signed_attrs_for_signing, private_key_pem, hash_alg="sha256"
    )

    # Inside SignerInfo, signedAttrs uses [0] IMPLICIT tag (0xA0)
    signed_attrs_implicit = der_implicit_constructed(0, attrs_sorted, sort_der=False)

    issuer_and_serial = der_sequence([issuer_der, der_integer(serial_number)])

    signer_info = der_sequence([
        der_integer(1),  # version = 1 (IssuerAndSerialNumber)
        issuer_and_serial,
        _alg_id(OID_SHA256),
        signed_attrs_implicit,
        _alg_id(OID_RSA_ENCRYPTION),
        der_octet_string(signature_bytes),
    ])

    signed_data = der_sequence([
        der_integer(1),  # CMSVersion = 1
        der_set([_alg_id(OID_SHA256)]),  # digestAlgorithms
        der_sequence([der_oid(OID_DATA)]),  # encapContentInfo (detached: no eContent)
        der_implicit_constructed(0, [cert_der]),  # certificates [0] IMPLICIT
        der_set([signer_info]),  # signerInfos
    ])

    content_info = der_sequence([
        der_oid(OID_SIGNED_DATA),
        der_explicit_tag(0, signed_data),
    ])
    return content_info


def verify_pkcs7_detached(
    cms_der: bytes,
    signed_content_bytes: bytes,
) -> CmsVerificationDetail:
    """
    Parse and cryptographically verify a DER-encoded CMS/PKCS#7 detached signature
    against the exact PDF ByteRange bytes using our custom ASN.1 decoder and custom
    RSASSA-PKCS1-v1_5 verifier.
    """
    errors: List[str] = []
    try:
        root, _ = der_decode(cms_der, 0)
    except Asn1Error as exc:
        return CmsVerificationDetail(
            valid=False,
            digest_algorithm="unknown",
            document_digest_hex=hashlib.sha256(signed_content_bytes).hexdigest(),
            embedded_digest_hex="",
            digest_matches=False,
            signature_valid=False,
            errors=[f"Gagal mendekode struktur ASN.1 DER PKCS#7: {exc}"],
        )

    try:
        if root.tag != TAG_SEQUENCE or len(root.children) != 2:
            raise Asn1Error("ContentInfo tidak valid")
        if der_decode_oid(root.children[0]) != OID_SIGNED_DATA:
            raise Asn1Error("ContentType bukan id-signedData (PKCS#7)")

        content_wrapper = root.children[1]
        if content_wrapper.tag != 0xA0 or not content_wrapper.children:
            raise Asn1Error("Wrapper [0] SignedData tidak ditemukan")
        sd = content_wrapper.children[0]
        if sd.tag != TAG_SEQUENCE or len(sd.children) < 4:
            raise Asn1Error("Struktur SignedData tidak valid")

        # Locate certificates [0] IMPLICIT and signerInfos (last SET)
        certs: List[ParsedCertificate] = []
        signer_infos_node: Optional[Asn1Node] = None
        for child in sd.children[3:]:
            if child.tag == 0xA0:
                for cert_node in child.children:
                    try:
                        certs.append(parse_x509_certificate(cert_node))
                    except Exception as exc:
                        errors.append(f"Gagal mem-parsing sertifikat X.509: {exc}")
            elif child.tag == TAG_SET:
                signer_infos_node = child

        if not signer_infos_node or not signer_infos_node.children:
            raise Asn1Error("SignerInfo tidak ditemukan dalam PKCS#7 SignedData")

        si = signer_infos_node.children[0]
        if si.tag != TAG_SEQUENCE or len(si.children) < 5:
            raise Asn1Error("Struktur SignerInfo tidak valid")

        # Parse SignerInfo fields:
        # 0: version, 1: sid, 2: digestAlgorithm, [3: signedAttrs (0xA0)], signatureAlgorithm, signature
        sid_node = si.children[1]
        digest_alg_node = si.children[2]
        digest_oid = der_decode_oid(digest_alg_node.children[0])
        digest_alg = HASH_OID_TO_NAME.get(digest_oid)
        if not digest_alg:
            raise Asn1Error(f"Algoritma hash tidak didukung: {digest_oid}")

        cursor = 3
        signed_attrs_node: Optional[Asn1Node] = None
        if cursor < len(si.children) and si.children[cursor].tag == 0xA0:
            signed_attrs_node = si.children[cursor]
            cursor += 1

        if cursor + 1 >= len(si.children):
            raise Asn1Error("signatureAlgorithm atau signature tidak ditemukan di SignerInfo")

        sig_alg_node = si.children[cursor]
        sig_value_node = si.children[cursor + 1]
        sig_alg_oid = der_decode_oid(sig_alg_node.children[0])
        if sig_alg_oid not in (OID_RSA_ENCRYPTION, *SIG_OID_TO_HASH.keys()):
            raise Asn1Error(f"Algoritma tanda tangan bukan RSA ({sig_alg_oid})")
        signature_bytes = der_decode_octet_string(sig_value_node)

        # Match signer certificate by IssuerAndSerialNumber if possible
        signer_cert: Optional[ParsedCertificate] = None
        if sid_node.tag == TAG_SEQUENCE and len(sid_node.children) == 2:
            target_issuer_der = sid_node.children[0].raw
            target_serial = der_decode_integer(sid_node.children[1])
            for c in certs:
                if c.serial_number == target_serial and c.raw_issuer_der == target_issuer_der:
                    signer_cert = c
                    break
        if signer_cert is None and certs:
            signer_cert = certs[0]
        if signer_cert is None:
            raise Asn1Error("Sertifikat penandatangan tidak ditemukan di dalam PKCS#7")

        computed_doc_digest = compute_hash(signed_content_bytes, digest_alg)
        embedded_digest: Optional[bytes] = None
        signing_time: Optional[datetime] = None

        if signed_attrs_node is not None:
            for attr in signed_attrs_node.children:
                if attr.tag != TAG_SEQUENCE or len(attr.children) != 2:
                    continue
                attr_oid = der_decode_oid(attr.children[0])
                attr_vals = attr.children[1]
                if not attr_vals.children:
                    continue
                if attr_oid == OID_ATTR_MESSAGE_DIGEST:
                    embedded_digest = der_decode_octet_string(attr_vals.children[0])
                elif attr_oid == OID_ATTR_SIGNING_TIME:
                    try:
                        signing_time = der_decode_time(attr_vals.children[0])
                    except Asn1Error:
                        pass

            if embedded_digest is None:
                errors.append("Atribut messageDigest tidak ditemukan pada signedAttrs")
                digest_matches = False
            else:
                digest_matches = hmac.compare_digest(computed_doc_digest, embedded_digest)
                if not digest_matches:
                    errors.append(
                        "Hash dokumen tidak cocok dengan messageDigest (isi PDF telah diubah setelah ditandatangani)"
                    )

            # RFC 5652 §5.4: replace [0] IMPLICIT (0xA0) with universal SET (0x31)
            retagged_signed_attrs = der_tlv(TAG_SET, signed_attrs_node.value)
            sig_hash_alg = SIG_OID_TO_HASH.get(sig_alg_oid, digest_alg)
            signature_valid = rsa_verify_pkcs1v15(
                retagged_signed_attrs,
                signature_bytes,
                (signer_cert.rsa_n, signer_cert.rsa_e),
                hash_alg=sig_hash_alg,
            )
        else:
            # Direct signature over content (no signedAttrs)
            embedded_digest = computed_doc_digest
            digest_matches = True
            sig_hash_alg = SIG_OID_TO_HASH.get(sig_alg_oid, digest_alg)
            signature_valid = rsa_verify_pkcs1v15(
                signed_content_bytes,
                signature_bytes,
                (signer_cert.rsa_n, signer_cert.rsa_e),
                hash_alg=sig_hash_alg,
            )

        if not signature_valid:
            errors.append("Verifikasi matematis RSA PKCS#1 v1.5 gagal (tanda tangan tidak valid atau rusak)")

        overall_valid = digest_matches and signature_valid and not errors
        return CmsVerificationDetail(
            valid=overall_valid,
            digest_algorithm=digest_alg.upper(),
            document_digest_hex=computed_doc_digest.hex(),
            embedded_digest_hex=embedded_digest.hex() if embedded_digest else "",
            digest_matches=digest_matches,
            signature_valid=signature_valid,
            certificate=signer_cert,
            signing_time=signing_time,
            errors=errors,
        )
    except Exception as exc:
        return CmsVerificationDetail(
            valid=False,
            digest_algorithm="unknown",
            document_digest_hex=hashlib.sha256(signed_content_bytes).hexdigest(),
            embedded_digest_hex="",
            digest_matches=False,
            signature_valid=False,
            errors=[f"Gagal memverifikasi struktur PKCS#7: {exc}"],
        )

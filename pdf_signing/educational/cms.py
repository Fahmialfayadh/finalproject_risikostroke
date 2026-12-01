"""Minimal detached CMS SignedData encoder and verifier for this project."""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from .rsa import public_key_fingerprint, sign_digest, verify_digest


OID_DATA = "1.2.840.113549.1.7.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"


class CMSVerificationError(ValueError):
    pass


def _length(size: int) -> bytes:
    if size < 128:
        return bytes([size])
    encoded = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _length(len(value)) + value


def _sequence(*values: bytes) -> bytes:
    return _tlv(0x30, b"".join(values))


def _set(*values: bytes) -> bytes:
    return _tlv(0x31, b"".join(sorted(values)))


def _integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("DER integer must be non-negative.")
    encoded = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if encoded[0] & 0x80:
        encoded = b"\x00" + encoded
    return _tlv(0x02, encoded)


def _oid(value: str) -> bytes:
    components = [int(component) for component in value.split(".")]
    encoded = bytearray()
    encoded.extend(_base128(components[0] * 40 + components[1]))
    for component in components[2:]:
        encoded.extend(_base128(component))
    return _tlv(0x06, bytes(encoded))


def _base128(value: int) -> bytes:
    parts = [value & 0x7F]
    value >>= 7
    while value:
        parts.append(0x80 | (value & 0x7F))
        value >>= 7
    return bytes(reversed(parts))


def _algorithm(identifier: str, include_null: bool = True) -> bytes:
    fields = [_oid(identifier)]
    if include_null:
        fields.append(_tlv(0x05, b""))
    return _sequence(*fields)


def _attribute(identifier: str, value: bytes) -> bytes:
    return _sequence(_oid(identifier), _set(value))


def _read_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise CMSVerificationError("CMS DER terpotong.")
    tag = data[offset]
    first_length = data[offset + 1]
    cursor = offset + 2
    if first_length & 0x80:
        length_bytes = first_length & 0x7F
        if length_bytes == 0 or length_bytes > 4 or cursor + length_bytes > len(data):
            raise CMSVerificationError("Panjang DER tidak valid.")
        length = int.from_bytes(data[cursor : cursor + length_bytes], "big")
        cursor += length_bytes
    else:
        length = first_length
    end = cursor + length
    if end > len(data):
        raise CMSVerificationError("Isi DER terpotong.")
    return tag, data[cursor:end], end


def _children(data: bytes) -> list[tuple[int, bytes, bytes]]:
    result = []
    cursor = 0
    while cursor < len(data):
        start = cursor
        tag, value, cursor = _read_tlv(data, cursor)
        result.append((tag, value, data[start:cursor]))
    return result


def _decode_oid(encoded: bytes) -> str:
    if not encoded:
        raise CMSVerificationError("OID kosong.")
    values = []
    current = 0
    for byte in encoded:
        current = (current << 7) | (byte & 0x7F)
        if byte & 0x80 == 0:
            values.append(current)
            current = 0
    if current:
        raise CMSVerificationError("OID DER terpotong.")
    first = values.pop(0)
    first_arc = min(first // 40, 2)
    second_arc = first - (first_arc * 40)
    return ".".join(str(item) for item in [first_arc, second_arc, *values])


def _algorithm_oid(encoded: bytes) -> str:
    tag, content, end = _read_tlv(encoded)
    if tag != 0x30 or end != len(encoded):
        raise CMSVerificationError("AlgorithmIdentifier CMS tidak valid.")
    fields = _children(content)
    if not fields or fields[0][0] != 0x06:
        raise CMSVerificationError("OID algoritma CMS tidak ditemukan.")
    return _decode_oid(fields[0][1])


def build_detached_cms(
    content_digest: bytes,
    private_pem: bytes,
    signer_name: str,
) -> bytes:
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("Kunci privat bukan kunci RSA.")
    certificate_der = _build_self_signed_certificate(private_pem, signer_name)
    certificate = x509.load_der_x509_certificate(certificate_der)
    signing_time = datetime.now(timezone.utc).strftime("%y%m%d%H%M%SZ").encode("ascii")
    signed_attributes = _set(
        _attribute(OID_CONTENT_TYPE, _oid(OID_DATA)),
        _attribute(OID_MESSAGE_DIGEST, _tlv(0x04, content_digest)),
        _attribute(OID_SIGNING_TIME, _tlv(0x17, signing_time)),
    )
    attributes_digest = hashlib.sha256(signed_attributes).digest()
    signature = sign_digest(private_pem, attributes_digest)

    signer_identifier = _sequence(
        certificate.issuer.public_bytes(), _integer(certificate.serial_number)
    )
    signed_attributes_implicit = _tlv(0xA0, _read_tlv(signed_attributes)[1])
    signer_info = _sequence(
        _integer(1),
        signer_identifier,
        _algorithm(OID_SHA256),
        signed_attributes_implicit,
        _algorithm(OID_SHA256_WITH_RSA),
        _tlv(0x04, signature),
    )
    signed_data = _sequence(
        _integer(1),
        _set(_algorithm(OID_SHA256)),
        _sequence(_oid(OID_DATA)),
        _tlv(0xA0, certificate_der),
        _set(signer_info),
    )
    return _sequence(_oid(OID_SIGNED_DATA), _tlv(0xA0, signed_data))


def _build_self_signed_certificate(private_pem: bytes, signer_name: str) -> bytes:
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("Kunci privat bukan kunci RSA.")

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, signer_name)])
    subject_der = subject.public_bytes()
    public_key_der = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    now = datetime.now(timezone.utc)
    validity = _sequence(
        _tlv(0x17, (now - timedelta(minutes=5)).strftime("%y%m%d%H%M%SZ").encode("ascii")),
        _tlv(0x17, (now + timedelta(days=3650)).strftime("%y%m%d%H%M%SZ").encode("ascii")),
    )
    signature_algorithm = _algorithm(OID_SHA256_WITH_RSA)
    tbs_certificate = _sequence(
        _integer(x509.random_serial_number()),
        signature_algorithm,
        subject_der,
        validity,
        subject_der,
        public_key_der,
    )
    certificate_signature = sign_digest(
        private_pem, hashlib.sha256(tbs_certificate).digest()
    )
    return _sequence(
        tbs_certificate,
        signature_algorithm,
        _tlv(0x03, b"\x00" + certificate_signature),
    )


OID_SIGNING_TIME = "1.2.840.113549.1.9.5"


def verify_detached_cms(cms: bytes, content_digest: bytes) -> dict[str, str]:
    tag, content_info, end = _read_tlv(cms)
    if tag != 0x30 or cms[end:].strip(b"\x00"):
        raise CMSVerificationError("CMS bukan DER SignedData yang valid.")
    content_info_fields = _children(content_info)
    if len(content_info_fields) != 2 or _decode_oid(content_info_fields[0][1]) != OID_SIGNED_DATA:
        raise CMSVerificationError("Tipe CMS tidak didukung.")
    if content_info_fields[1][0] != 0xA0:
        raise CMSVerificationError("SignedData CMS tidak ditemukan.")

    signed_data_tag, signed_data_content, signed_data_end = _read_tlv(
        content_info_fields[1][1]
    )
    if signed_data_tag != 0x30 or signed_data_end != len(content_info_fields[1][1]):
        raise CMSVerificationError("SignedData CMS tidak valid.")
    signed_data_fields = _children(signed_data_content)
    if [item[0] for item in signed_data_fields] != [0x02, 0x31, 0x30, 0xA0, 0x31]:
        raise CMSVerificationError("Struktur SignedData CMS tidak didukung.")
    if int.from_bytes(signed_data_fields[0][1], "big") != 1:
        raise CMSVerificationError("Versi SignedData CMS tidak didukung.")

    digest_algorithms = _children(signed_data_fields[1][1])
    if len(digest_algorithms) != 1 or _algorithm_oid(digest_algorithms[0][2]) != OID_SHA256:
        raise CMSVerificationError("SignedData tidak menggunakan SHA-256.")
    encap_content = _children(signed_data_fields[2][1])
    if len(encap_content) != 1 or _decode_oid(encap_content[0][1]) != OID_DATA:
        raise CMSVerificationError("CMS harus menggunakan detached data content.")

    certificates_field = signed_data_fields[3]
    signer_infos_field = signed_data_fields[4]
    if certificates_field is None or signer_infos_field is None:
        raise CMSVerificationError("Sertifikat atau signer CMS tidak ditemukan.")

    certificate_der = certificates_field[1]
    cert_tag, _, certificate_end = _read_tlv(certificate_der)
    if cert_tag != 0x30 or certificate_end != len(certificate_der):
        raise CMSVerificationError("Sertifikat CMS tidak valid.")
    certificate = x509.load_der_x509_certificate(certificate_der)
    signer_items = _children(signer_infos_field[1])
    if len(signer_items) != 1 or signer_items[0][0] != 0x30:
        raise CMSVerificationError("CMS harus memiliki tepat satu penandatangan.")

    signer_fields = _children(signer_items[0][1])
    if len(signer_fields) != 6 or signer_fields[3][0] != 0xA0 or signer_fields[5][0] != 0x04:
        raise CMSVerificationError("Struktur SignerInfo tidak valid.")
    if _algorithm_oid(signer_fields[2][2]) != OID_SHA256:
        raise CMSVerificationError("SignerInfo tidak menggunakan SHA-256.")
    if _algorithm_oid(signer_fields[4][2]) != OID_SHA256_WITH_RSA:
        raise CMSVerificationError("SignerInfo tidak menggunakan RSA-SHA256.")
    signer_identifier = _children(signer_fields[1][1])
    if len(signer_identifier) != 2 or signer_identifier[1][0] != 0x02:
        raise CMSVerificationError("Identitas penandatangan CMS tidak valid.")
    serial_number = int.from_bytes(signer_identifier[1][1], "big")
    issuer_der = signer_identifier[0][2]
    if serial_number != certificate.serial_number or issuer_der != certificate.issuer.public_bytes():
        raise CMSVerificationError("Sertifikat tidak cocok dengan signer CMS.")

    attributes_content = signer_fields[3][1]
    attributes = _children(attributes_content)
    message_digest = None
    content_type = None
    for _, attribute_content, _ in attributes:
        fields = _children(attribute_content)
        if len(fields) != 2:
            raise CMSVerificationError("Atribut CMS tidak valid.")
        identifier = _decode_oid(fields[0][1])
        values = _children(fields[1][1])
        if len(values) != 1:
            raise CMSVerificationError("Nilai atribut CMS tidak valid.")
        if identifier == OID_MESSAGE_DIGEST and values[0][0] == 0x04:
            message_digest = values[0][1]
        elif identifier == OID_CONTENT_TYPE and values[0][0] == 0x06:
            content_type = _decode_oid(values[0][1])

    if content_type != OID_DATA or message_digest is None:
        raise CMSVerificationError("Atribut digest CMS tidak lengkap.")
    if not hmac.compare_digest(message_digest, content_digest):
        raise CMSVerificationError("Hash PDF tidak cocok dengan CMS.")

    signed_attributes_der = _tlv(0x31, attributes_content)
    attributes_digest = hashlib.sha256(signed_attributes_der).digest()
    public_pem = certificate.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if not verify_digest(public_pem, attributes_digest, signer_fields[5][1]):
        raise CMSVerificationError("Tanda tangan RSA tidak valid.")

    return {
        "subject": certificate.subject.rfc4514_string(),
        "fingerprint": public_key_fingerprint(public_pem),
        "public_key_pem": public_pem.decode("ascii"),
    }
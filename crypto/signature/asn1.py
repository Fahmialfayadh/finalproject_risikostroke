"""
Pure-Python ASN.1 DER encoder and decoder implemented from scratch.

Used to build and parse X.509 v3 certificates (RFC 5280) and CMS/PKCS#7
SignedData structures (RFC 5652) for embedded PDF digital signatures without
relying on high-level certificate/CMS signing libraries.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, List, Optional, Tuple

# Universal ASN.1 tag numbers
TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8_STRING = 0x0C
TAG_PRINTABLE_STRING = 0x13
TAG_IA5_STRING = 0x16
TAG_UTC_TIME = 0x17
TAG_GENERALIZED_TIME = 0x18
TAG_SEQUENCE = 0x30
TAG_SET = 0x31


class Asn1Error(ValueError):
    """Raised when ASN.1 DER encoding or decoding fails."""


@dataclass(frozen=True)
class Asn1Node:
    """Decoded ASN.1 TLV node retaining exact raw bytes for signature hashing."""

    tag: int
    value: bytes
    raw: bytes
    children: Tuple["Asn1Node", ...] = ()

    @property
    def is_constructed(self) -> bool:
        return bool(self.tag & 0x20)

    @property
    def tag_class(self) -> int:
        return (self.tag >> 6) & 0x03

    @property
    def tag_number(self) -> int:
        return self.tag & 0x1F


# =============================================================================
# DER ENCODERS
# =============================================================================


def der_length(length: int) -> bytes:
    if length < 0:
        raise Asn1Error("DER length cannot be negative")
    if length < 0x80:
        return bytes([length])
    length_bytes = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(length_bytes)]) + length_bytes


def der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + der_length(len(value)) + value


def der_boolean(val: bool) -> bytes:
    return der_tlv(TAG_BOOLEAN, b"\xff" if val else b"\x00")


def der_integer(val: int) -> bytes:
    if val == 0:
        return der_tlv(TAG_INTEGER, b"\x00")
    if val > 0:
        byte_len = (val.bit_length() + 7) // 8
        raw = val.to_bytes(byte_len, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return der_tlv(TAG_INTEGER, raw)
    # Minimal two's complement for negative integers
    byte_len = (val.bit_length() + 8) // 8
    raw = val.to_bytes(byte_len, "big", signed=True)
    while len(raw) > 1 and raw[0] == 0xFF and (raw[1] & 0x80):
        raw = raw[1:]
    return der_tlv(TAG_INTEGER, raw)


def der_bit_string(data: bytes, unused_bits: int = 0) -> bytes:
    if not (0 <= unused_bits <= 7):
        raise Asn1Error("unused_bits must be between 0 and 7")
    return der_tlv(TAG_BIT_STRING, bytes([unused_bits]) + data)


def der_octet_string(data: bytes) -> bytes:
    return der_tlv(TAG_OCTET_STRING, data)


def der_null() -> bytes:
    return bytes([TAG_NULL, 0x00])


def der_oid(oid_str: str) -> bytes:
    parts = [int(p) for p in oid_str.strip().split(".")]
    if len(parts) < 2 or parts[0] not in (0, 1, 2) or (parts[0] < 2 and parts[1] >= 40):
        raise Asn1Error(f"Invalid OID: {oid_str}")

    out = bytearray([40 * parts[0] + parts[1]])
    for arc in parts[2:]:
        if arc < 0:
            raise Asn1Error(f"Negative OID arc in {oid_str}")
        if arc == 0:
            out.append(0)
            continue
        encoded = []
        while arc > 0:
            encoded.append(arc & 0x7F)
            arc >>= 7
        encoded.reverse()
        for idx, b in enumerate(encoded):
            out.append(b | (0x80 if idx < len(encoded) - 1 else 0))
    return der_tlv(TAG_OID, bytes(out))


def der_utf8_string(text: str) -> bytes:
    return der_tlv(TAG_UTF8_STRING, text.encode("utf-8"))


def der_printable_string(text: str) -> bytes:
    return der_tlv(TAG_PRINTABLE_STRING, text.encode("ascii"))


def der_time(dt: datetime) -> bytes:
    """Encode UTC datetime as UTCTime (1950-2049) or GeneralizedTime per RFC 5280."""
    dt_utc = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    if 1950 <= dt_utc.year <= 2049:
        return der_tlv(TAG_UTC_TIME, dt_utc.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return der_tlv(TAG_GENERALIZED_TIME, dt_utc.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def der_sequence(elements: Iterable[bytes]) -> bytes:
    return der_tlv(TAG_SEQUENCE, b"".join(elements))


def der_set(elements: Iterable[bytes]) -> bytes:
    """Encode a DER SET OF with canonical ascending lexicographic ordering."""
    sorted_items = sorted(elements)
    return der_tlv(TAG_SET, b"".join(sorted_items))


def der_explicit_tag(tag_num: int, inner_der: bytes) -> bytes:
    if not (0 <= tag_num <= 30):
        raise Asn1Error(f"Unsupported context tag number: {tag_num}")
    return der_tlv(0xA0 | tag_num, inner_der)


def der_implicit_constructed(tag_num: int, elements: Iterable[bytes], sort_der: bool = False) -> bytes:
    if not (0 <= tag_num <= 30):
        raise Asn1Error(f"Unsupported context tag number: {tag_num}")
    items = list(elements)
    if sort_der:
        items.sort()
    return der_tlv(0xA0 | tag_num, b"".join(items))


# =============================================================================
# DER / BER DECODERS
# =============================================================================


def _decode_length(data: bytes, offset: int) -> Tuple[Optional[int], int]:
    if offset >= len(data):
        raise Asn1Error("Unexpected end of ASN.1 data while reading length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    if first == 0x80:
        # Indefinite length (BER)
        return None, offset
    num_bytes = first & 0x7F
    if num_bytes > 4 or offset + num_bytes > len(data):
        raise Asn1Error("Invalid ASN.1 length field")
    length = int.from_bytes(data[offset : offset + num_bytes], "big")
    return length, offset + num_bytes


def der_decode(data: bytes, offset: int = 0) -> Tuple[Asn1Node, int]:
    """Decode one ASN.1 TLV node starting at offset, returning (node, next_offset)."""
    if offset >= len(data):
        raise Asn1Error("Unexpected end of ASN.1 data")

    start = offset
    tag = data[offset]
    offset += 1
    if (tag & 0x1F) == 0x1F:
        raise Asn1Error("High-tag-number form is not supported")

    length, value_start = _decode_length(data, offset)
    is_constructed = bool(tag & 0x20)

    if length is None:
        if not is_constructed:
            raise Asn1Error("Indefinite length is only valid for constructed ASN.1 types")
        children: List[Asn1Node] = []
        cursor = value_start
        while True:
            if cursor + 2 > len(data):
                raise Asn1Error("Unterminated indefinite-length ASN.1 element")
            if data[cursor] == 0x00 and data[cursor + 1] == 0x00:
                value = data[value_start:cursor]
                end = cursor + 2
                return Asn1Node(tag=tag, value=value, raw=data[start:end], children=tuple(children)), end
            child, cursor = der_decode(data, cursor)
            children.append(child)

    end = value_start + length
    if end > len(data):
        raise Asn1Error(f"Truncated ASN.1 element: needed {end} bytes, got {len(data)}")

    value = data[value_start:end]
    children_list: List[Asn1Node] = []
    if is_constructed:
        cursor = 0
        while cursor < len(value):
            child, cursor = der_decode(value, cursor)
            children_list.append(child)

    return Asn1Node(tag=tag, value=value, raw=data[start:end], children=tuple(children_list)), end


def der_decode_integer(node: Asn1Node) -> int:
    if node.tag != TAG_INTEGER or not node.value:
        raise Asn1Error(f"Expected INTEGER (0x02), got 0x{node.tag:02x}")
    return int.from_bytes(node.value, "big", signed=True)


def der_decode_oid(node: Asn1Node) -> str:
    if node.tag != TAG_OID or not node.value:
        raise Asn1Error(f"Expected OID (0x06), got 0x{node.tag:02x}")
    first = node.value[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]

    acc = 0
    for b in node.value[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(acc)
            acc = 0
    if node.value[-1] & 0x80:
        raise Asn1Error("Truncated OID arc")
    return ".".join(str(a) for a in arcs)


def der_decode_octet_string(node: Asn1Node) -> bytes:
    if node.tag == TAG_OCTET_STRING and not node.is_constructed:
        return node.value
    # Handle BER constructed OCTET STRING (0x24)
    if node.tag == 0x24:
        return b"".join(der_decode_octet_string(child) for child in node.children)
    raise Asn1Error(f"Expected OCTET STRING, got 0x{node.tag:02x}")


def der_decode_bit_string(node: Asn1Node) -> bytes:
    if node.tag != TAG_BIT_STRING or len(node.value) < 1:
        raise Asn1Error(f"Expected BIT STRING (0x03), got 0x{node.tag:02x}")
    unused_bits = node.value[0]
    if unused_bits != 0:
        raise Asn1Error(f"Non-zero unused bits ({unused_bits}) not supported here")
    return node.value[1:]


def der_decode_string(node: Asn1Node) -> str:
    if node.tag in (TAG_UTF8_STRING, TAG_PRINTABLE_STRING, TAG_IA5_STRING, 0x14, 0x1E):
        if node.tag == 0x1E:  # BMPString
            return node.value.decode("utf-16-be", errors="replace")
        return node.value.decode("utf-8", errors="replace")
    raise Asn1Error(f"Unsupported ASN.1 string tag 0x{node.tag:02x}")


def der_decode_time(node: Asn1Node) -> datetime:
    raw_str = node.value.decode("ascii")
    if node.tag == TAG_UTC_TIME:
        # YYMMDDHHMMSSZ
        yy = int(raw_str[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        return datetime(
            year,
            int(raw_str[2:4]),
            int(raw_str[4:6]),
            int(raw_str[6:8]),
            int(raw_str[8:10]),
            int(raw_str[10:12]),
            tzinfo=timezone.utc,
        )
    if node.tag == TAG_GENERALIZED_TIME:
        return datetime(
            int(raw_str[0:4]),
            int(raw_str[4:6]),
            int(raw_str[6:8]),
            int(raw_str[8:10]),
            int(raw_str[10:12]),
            int(raw_str[12:14]),
            tzinfo=timezone.utc,
        )
    raise Asn1Error(f"Expected UTCTime/GeneralizedTime, got 0x{node.tag:02x}")

"""
Custom RSASSA-PKCS1-v1_5 digital signature implementation (RFC 8017 Section 8.2).

Allowed library boundaries:
- Crypto.PublicKey.RSA: ONLY for PEM key parsing / keypair generation (extracting n, e, d).
- hashlib: ONLY for cryptographic hash computation (SHA-256 / SHA-384 / SHA-512).

All signature padding (EMSA-PKCS1-v1_5), raw RSA modular exponentiation signing
(s = m^d mod n), and verification (m' = s^e mod n) are implemented directly here.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Tuple, Union

from Crypto.PublicKey import RSA as PyCryptoRSA

from ..exceptions import CryptoKeyError
from .asn1 import (
    Asn1Node,
    TAG_BIT_STRING,
    TAG_SEQUENCE,
    der_bit_string,
    der_decode,
    der_decode_bit_string,
    der_decode_integer,
    der_decode_oid,
    der_integer,
    der_null,
    der_oid,
    der_sequence,
)

OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_SHA1 = "1.3.14.3.2.26"

# RFC 8017 Section 9.2 Notes 1 — DER-encoded DigestInfo prefixes
DIGEST_INFO_PREFIXES = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
}

HASH_OID_TO_NAME = {
    OID_SHA256: "sha256",
    OID_SHA384: "sha384",
    OID_SHA512: "sha512",
    OID_SHA1: "sha1",
}


def compute_hash(data: bytes, algorithm: str = "sha256") -> bytes:
    """Compute message digest using hashlib (allowed hash primitive)."""
    algo = algorithm.lower()
    if algo not in DIGEST_INFO_PREFIXES:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    return hashlib.new(algo, data).digest()


def _import_rsa_key(pem: Union[str, bytes]):
    if not pem:
        raise CryptoKeyError("Kunci RSA tidak boleh kosong")
    key_bytes = pem.encode("utf-8") if isinstance(pem, str) else pem
    try:
        return PyCryptoRSA.import_key(key_bytes)
    except (ValueError, IndexError, TypeError) as exc:
        raise CryptoKeyError("Format kunci RSA (.pem) tidak valid") from exc


def extract_rsa_public_components(pem: Union[str, bytes]) -> Tuple[int, int]:
    """Return RSA (modulus n, public exponent e) from a public or private PEM key."""
    key = _import_rsa_key(pem)
    return int(key.n), int(key.e)


def extract_rsa_private_components(pem: Union[str, bytes]) -> Tuple[int, int, int]:
    """Return RSA (modulus n, public exponent e, private exponent d) from a private PEM key."""
    key = _import_rsa_key(pem)
    if not key.has_private():
        raise CryptoKeyError("Kunci yang diberikan bukan Private Key RSA")
    return int(key.n), int(key.e), int(key.d)


def public_key_matches_private_key(public_key_pem: str, private_key_pem: str) -> bool:
    """Verify whether a PEM private key corresponds to the user's registered public key."""
    pub_n, pub_e = extract_rsa_public_components(public_key_pem)
    priv_n, priv_e, _ = extract_rsa_private_components(private_key_pem)
    return pub_n == priv_n and pub_e == priv_e


def rsa_public_key_to_spki_der(n: int, e: int) -> bytes:
    """Encode RSA (n, e) into X.509 SubjectPublicKeyInfo DER."""
    rsa_pub_seq = der_sequence([der_integer(n), der_integer(e)])
    alg_id = der_sequence([der_oid(OID_RSA_ENCRYPTION), der_null()])
    return der_sequence([alg_id, der_bit_string(rsa_pub_seq)])


def spki_node_to_rsa_components(spki_node: Asn1Node) -> Tuple[int, int]:
    """Extract RSA (n, e) from a decoded SubjectPublicKeyInfo ASN.1 node."""
    if spki_node.tag != TAG_SEQUENCE or len(spki_node.children) != 2:
        raise CryptoKeyError("Struktur SubjectPublicKeyInfo X.509 tidak valid")
    alg_seq, bit_str = spki_node.children
    if not alg_seq.children or der_decode_oid(alg_seq.children[0]) != OID_RSA_ENCRYPTION:
        raise CryptoKeyError("Algoritma kunci publik sertifikat bukan RSA")
    if bit_str.tag != TAG_BIT_STRING:
        raise CryptoKeyError("SubjectPublicKeyInfo tidak berisi BIT STRING")

    pub_der = der_decode_bit_string(bit_str)
    rsa_seq, _ = der_decode(pub_der)
    if rsa_seq.tag != TAG_SEQUENCE or len(rsa_seq.children) != 2:
        raise CryptoKeyError("Struktur RSAPublicKey ASN.1 tidak valid")
    n = der_decode_integer(rsa_seq.children[0])
    e = der_decode_integer(rsa_seq.children[1])
    if n <= 0 or e <= 0:
        raise CryptoKeyError("Komponen kunci RSA (n, e) tidak valid")
    return n, e


def emsa_pkcs1_v1_5_encode(message: bytes, em_len: int, hash_alg: str = "sha256") -> bytes:
    """
    RFC 8017 Section 9.2 — EMSA-PKCS1-V1_5-ENCODE(M, emLen).

    Produces: 0x00 || 0x01 || PS (0xFF * psLen) || 0x00 || T
    where T = DigestInfo(hash_alg, Hash(message)).
    """
    algo = hash_alg.lower()
    if algo not in DIGEST_INFO_PREFIXES:
        raise ValueError(f"Unsupported hash algorithm: {hash_alg}")

    digest = compute_hash(message, algo)
    t_bytes = DIGEST_INFO_PREFIXES[algo] + digest
    if em_len < len(t_bytes) + 11:
        raise CryptoKeyError("Panjang modulus RSA terlalu pendek untuk EMSA-PKCS1-v1_5")

    ps_len = em_len - len(t_bytes) - 3
    return b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t_bytes


def rsa_sign_pkcs1v15(
    message: bytes,
    private_key_pem: Union[str, bytes],
    hash_alg: str = "sha256",
) -> bytes:
    """
    Custom RSASSA-PKCS1-V1_5-SIGN (RFC 8017 Section 8.2.1).

    1. Encode message via EMSA-PKCS1-v1_5(SHA-256).
    2. Convert EM to integer m (OS2IP).
    3. Compute signature primitive s = m^d mod n (RSASP1).
    4. Convert s to fixed-width k-byte big-endian octet string (I2OSP).
    """
    n, _e, d = extract_rsa_private_components(private_key_pem)
    k = (n.bit_length() + 7) // 8
    em = emsa_pkcs1_v1_5_encode(message, k, hash_alg=hash_alg)
    m = int.from_bytes(em, "big")
    s = pow(m, d, n)
    return s.to_bytes(k, "big")


def rsa_verify_pkcs1v15(
    message: bytes,
    signature: bytes,
    public_key: Union[str, bytes, Tuple[int, int]],
    hash_alg: str = "sha256",
) -> bool:
    """
    Custom RSASSA-PKCS1-V1_5-VERIFY (RFC 8017 Section 8.2.2).

    1. Validate signature length equals modulus length k and 0 <= s < n.
    2. Compute verification primitive m = s^e mod n (RSAVP1).
    3. Convert m to k-byte big-endian octet string EM (I2OSP).
    4. Compute expected EM' = EMSA-PKCS1-v1_5(message, k).
    5. Constant-time compare EM == EM'.
    """
    if isinstance(public_key, tuple):
        n, e = public_key
    else:
        n, e = extract_rsa_public_components(public_key)

    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False

    s = int.from_bytes(signature, "big")
    if s < 0 or s >= n:
        return False

    m = pow(s, e, n)
    em_recovered = m.to_bytes(k, "big")
    em_expected = emsa_pkcs1_v1_5_encode(message, k, hash_alg=hash_alg)
    return hmac.compare_digest(em_recovered, em_expected)

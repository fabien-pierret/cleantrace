"""RFC 3161 ASN.1 DER Time-Stamp Protocol (TSP) builder, parser, and signer.

Implements genuine ASN.1 DER encoding/decoding for RFC 3161 structures:
  - ``TimeStampReq`` (for querying any external RFC 3161 TSA such as FreeTSA or DigiCert)
  - ``TSTInfo`` (version, policy OID, MessageImprint with SHA-256 OID, serialNumber, GeneralizedTime, nonce)
  - ``LocalRFC3161Authority`` (Ed25519 cryptographic signature over the exact ASN.1 DER ``TSTInfo`` bytes,
    bundled with the signer's public key PEM for 100% offline verification in local/CI/air-gapped deployments).

Honesty invariant: tokens explicitly declare ``tsa_mode`` as either
``"local_ed25519_rfc3161"`` or ``"external_rfc3161_tsa"``.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SHA256_OID = "2.16.840.1.101.3.4.2.1"
CLEANTRACE_LOCAL_TSA_POLICY_OID = "1.3.6.1.4.1.55555.3161.1"
ID_CT_TSTINFO_OID = "1.2.840.113549.1.9.16.1.4"

# ASN.1 DER universal tag constants
TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_GENERALIZED_TIME = 0x18
TAG_SEQUENCE = 0x30


# ---------------------------------------------------------------------------
# Minimal, strict ASN.1 DER encoder & decoder
# ---------------------------------------------------------------------------


def _der_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("DER length cannot be negative")
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(content)) + content


def der_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("Only non-negative integers are encoded here")
    if value == 0:
        return der_tlv(TAG_INTEGER, b"\x00")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return der_tlv(TAG_INTEGER, raw)


def der_boolean(value: bool) -> bytes:
    return der_tlv(TAG_BOOLEAN, b"\xff" if value else b"\x00")


def der_null() -> bytes:
    return der_tlv(TAG_NULL, b"")


def der_octet_string(data: bytes) -> bytes:
    return der_tlv(TAG_OCTET_STRING, data)


def der_oid(oid: str) -> bytes:
    arcs = [int(part) for part in oid.split(".")]
    if len(arcs) < 2 or arcs[0] > 2 or (arcs[0] < 2 and arcs[1] >= 40):
        raise ValueError(f"Invalid OID: {oid}")
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        if arc < 0:
            raise ValueError(f"Negative arc in OID: {oid}")
        if arc == 0:
            out.append(0)
            continue
        chunks: list[int] = []
        v = arc
        while v > 0:
            chunks.append(v & 0x7F)
            v >>= 7
        chunks.reverse()
        for i, c in enumerate(chunks):
            out.append(c | 0x80 if i < len(chunks) - 1 else c)
    return der_tlv(TAG_OID, bytes(out))


def der_generalized_time(dt: datetime) -> bytes:
    utc = dt.astimezone(timezone.utc)
    formatted = utc.strftime("%Y%m%d%H%M%SZ").encode("ascii")
    return der_tlv(TAG_GENERALIZED_TIME, formatted)


def der_sequence(*elements: bytes) -> bytes:
    return der_tlv(TAG_SEQUENCE, b"".join(elements))


def _read_tlv(buf: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    if offset >= len(buf):
        raise ValueError("Unexpected end of DER buffer")
    tag = buf[offset]
    offset += 1
    if offset >= len(buf):
        raise ValueError("Truncated DER length byte")
    first_len = buf[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(buf):
            raise ValueError("Invalid or truncated long-form DER length")
        length = int.from_bytes(buf[offset : offset + num_bytes], "big")
        offset += num_bytes
    if offset + length > len(buf):
        raise ValueError("Truncated DER value bytes")
    value = buf[offset : offset + length]
    return tag, value, offset + length


def _decode_sequence(content: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(content):
        tag, val, pos = _read_tlv(content, pos)
        items.append((tag, val))
    return items


def _decode_integer(val: bytes) -> int:
    if not val:
        raise ValueError("Empty DER INTEGER")
    return int.from_bytes(val, "big", signed=True)


def _decode_oid(val: bytes) -> str:
    if not val:
        raise ValueError("Empty DER OID")
    first = val[0]
    arcs = [first // 40, first % 40]
    acc = 0
    for b in val[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(acc)
            acc = 0
    return ".".join(str(a) for a in arcs)


# ---------------------------------------------------------------------------
# RFC 3161 Structures: TimeStampReq & TSTInfo
# ---------------------------------------------------------------------------


def build_timestamp_request(
    digest_bytes: bytes,
    nonce: int | None = None,
    cert_req: bool = True,
    policy_oid: str | None = None,
) -> bytes:
    """Build a spec-compliant RFC 3161 ASN.1 DER ``TimeStampReq`` for SHA-256."""
    if len(digest_bytes) != 32:
        raise ValueError("SHA-256 digest must be exactly 32 bytes")

    alg_id = der_sequence(der_oid(SHA256_OID), der_null())
    msg_imprint = der_sequence(alg_id, der_octet_string(digest_bytes))

    elements = [der_integer(1), msg_imprint]
    if policy_oid:
        elements.append(der_oid(policy_oid))
    if nonce is not None:
        elements.append(der_integer(nonce))
    if cert_req:
        elements.append(der_boolean(True))
    return der_sequence(*elements)


def parse_timestamp_request(der_bytes: bytes) -> dict[str, Any]:
    """Decode an RFC 3161 ASN.1 DER ``TimeStampReq``."""
    tag, content, end = _read_tlv(der_bytes, 0)
    if tag != TAG_SEQUENCE or end != len(der_bytes):
        raise ValueError("TimeStampReq must be a single DER SEQUENCE")

    items = _decode_sequence(content)
    if len(items) < 2 or items[0][0] != TAG_INTEGER or items[1][0] != TAG_SEQUENCE:
        raise ValueError("Malformed TimeStampReq header")

    version = _decode_integer(items[0][1])
    imprint_items = _decode_sequence(items[1][1])
    if len(imprint_items) != 2 or imprint_items[0][0] != TAG_SEQUENCE or imprint_items[1][0] != TAG_OCTET_STRING:
        raise ValueError("Malformed MessageImprint in TimeStampReq")

    alg_items = _decode_sequence(imprint_items[0][1])
    hash_oid = _decode_oid(alg_items[0][1])
    hashed_message_hex = imprint_items[1][1].hex()

    policy_oid: str | None = None
    nonce: int | None = None
    cert_req = False
    for t, v in items[2:]:
        if t == TAG_OID:
            policy_oid = _decode_oid(v)
        elif t == TAG_INTEGER:
            nonce = _decode_integer(v)
        elif t == TAG_BOOLEAN:
            cert_req = v != b"\x00"

    return {
        "version": version,
        "hash_algorithm_oid": hash_oid,
        "hashed_message_hex": hashed_message_hex,
        "policy_oid": policy_oid,
        "nonce": nonce,
        "cert_req": cert_req,
    }


def build_tst_info(
    digest_bytes: bytes,
    serial_number: int,
    gen_time: datetime,
    nonce: int | None = None,
    policy_oid: str = CLEANTRACE_LOCAL_TSA_POLICY_OID,
) -> bytes:
    """Build an RFC 3161 Section 2.4.2 ASN.1 DER ``TSTInfo`` structure."""
    if len(digest_bytes) != 32:
        raise ValueError("SHA-256 digest must be exactly 32 bytes")

    alg_id = der_sequence(der_oid(SHA256_OID), der_null())
    msg_imprint = der_sequence(alg_id, der_octet_string(digest_bytes))
    elements = [
        der_integer(1),  # version v1
        der_oid(policy_oid),  # policy TSAPolicyId
        msg_imprint,  # messageImprint
        der_integer(serial_number),  # serialNumber
        der_generalized_time(gen_time),  # genTime
    ]
    if nonce is not None:
        elements.append(der_integer(nonce))
    return der_sequence(*elements)


def parse_tst_info(der_bytes: bytes) -> dict[str, Any]:
    """Decode an RFC 3161 ASN.1 DER ``TSTInfo`` structure."""
    tag, content, end = _read_tlv(der_bytes, 0)
    if tag != TAG_SEQUENCE or end != len(der_bytes):
        raise ValueError("TSTInfo must be a single DER SEQUENCE")

    items = _decode_sequence(content)
    if len(items) < 5:
        raise ValueError("TSTInfo requires at least 5 fields")

    version = _decode_integer(items[0][1])
    policy_oid = _decode_oid(items[1][1])

    imprint_items = _decode_sequence(items[2][1])
    alg_items = _decode_sequence(imprint_items[0][1])
    hash_oid = _decode_oid(alg_items[0][1])
    hashed_message_hex = imprint_items[1][1].hex()

    serial_number = _decode_integer(items[3][1])
    if items[4][0] != TAG_GENERALIZED_TIME:
        raise ValueError("Missing GeneralizedTime in TSTInfo")
    gen_time_raw = items[4][1].decode("ascii")

    nonce: int | None = None
    for t, v in items[5:]:
        if t == TAG_INTEGER:
            nonce = _decode_integer(v)

    return {
        "version": version,
        "policy_oid": policy_oid,
        "hash_algorithm_oid": hash_oid,
        "hashed_message_hex": hashed_message_hex,
        "serial_number": serial_number,
        "gen_time_raw": gen_time_raw,
        "nonce": nonce,
    }


@dataclass(frozen=True)
class TimestampToken:
    """Verifiable RFC 3161 Timestamp Token anchored to a Merkle root."""

    tsa_mode: str
    merkle_root: str
    hash_algorithm_oid: str
    policy_oid: str
    serial_number: int
    nonce: int
    gen_time_utc: str
    tsq_der_b64: str
    tst_info_der_b64: str
    signature_b64: str
    signer_public_key_pem: str
    signer_key_fingerprint: str
    tsa_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class LocalRFC3161Authority:
    """Offline cryptographic RFC 3161-compliant TSTInfo signer using Ed25519."""

    def __init__(
        self,
        private_key: Ed25519PrivateKey | None = None,
        policy_oid: str = CLEANTRACE_LOCAL_TSA_POLICY_OID,
    ) -> None:
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self._policy_oid = policy_oid
        self._serial_counter = 0

    @property
    def public_key_pem(self) -> str:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

    @property
    def key_fingerprint(self) -> str:
        raw_pub = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return hashlib.sha256(raw_pub).hexdigest()[:32]

    def timestamp_merkle_root(
        self,
        merkle_root_hex: str,
        gen_time: datetime | None = None,
    ) -> TimestampToken:
        """Create an RFC 3161 ``TimeStampReq`` + signed ``TSTInfo`` DER for a Merkle root."""
        digest = bytes.fromhex(merkle_root_hex)
        if len(digest) != 32:
            raise ValueError("Merkle root must be a 32-byte SHA-256 hex string")

        self._serial_counter += 1
        nonce = secrets.randbits(63)
        now = (gen_time or datetime.now(timezone.utc)).astimezone(timezone.utc)

        tsq_der = build_timestamp_request(digest, nonce=nonce, cert_req=True, policy_oid=self._policy_oid)
        tst_info_der = build_tst_info(
            digest_bytes=digest,
            serial_number=self._serial_counter,
            gen_time=now,
            nonce=nonce,
            policy_oid=self._policy_oid,
        )
        signature = self._private_key.sign(tst_info_der)

        return TimestampToken(
            tsa_mode="local_ed25519_rfc3161",
            merkle_root=merkle_root_hex,
            hash_algorithm_oid=SHA256_OID,
            policy_oid=self._policy_oid,
            serial_number=self._serial_counter,
            nonce=nonce,
            gen_time_utc=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            tsq_der_b64=base64.b64encode(tsq_der).decode("ascii"),
            tst_info_der_b64=base64.b64encode(tst_info_der).decode("ascii"),
            signature_b64=base64.b64encode(signature).decode("ascii"),
            signer_public_key_pem=self.public_key_pem,
            signer_key_fingerprint=self.key_fingerprint,
            tsa_url=None,
        )


def verify_local_timestamp_token(token: dict[str, Any], expected_merkle_root: str) -> tuple[bool, list[str]]:
    """Cryptographically verify a CleanTrace RFC 3161 DER timestamp token offline."""
    errors: list[str] = []

    try:
        tsq_der = base64.b64decode(token["tsq_der_b64"], validate=True)
        tst_der = base64.b64decode(token["tst_info_der_b64"], validate=True)
        sig_bytes = base64.b64decode(token["signature_b64"], validate=True)
    except Exception as exc:
        return False, [f"Invalid base64 encoding in RFC 3161 token: {exc}"]

    try:
        parsed_req = parse_timestamp_request(tsq_der)
        parsed_tst = parse_tst_info(tst_der)
    except Exception as exc:
        return False, [f"ASN.1 DER parsing failed: {exc}"]

    if parsed_req["hash_algorithm_oid"] != SHA256_OID or parsed_tst["hash_algorithm_oid"] != SHA256_OID:
        errors.append("RFC 3161 MessageImprint algorithm OID is not SHA-256")

    if parsed_req["hashed_message_hex"] != expected_merkle_root:
        errors.append("TimeStampReq MessageImprint digest does not match Merkle root")

    if parsed_tst["hashed_message_hex"] != expected_merkle_root:
        errors.append("TSTInfo MessageImprint digest does not match Merkle root")

    if parsed_req["nonce"] != parsed_tst["nonce"]:
        errors.append("Nonce mismatch between TimeStampReq and TSTInfo")

    if parsed_tst["serial_number"] != int(token.get("serial_number", -1)):
        errors.append("Serial number mismatch between metadata and ASN.1 DER TSTInfo")

    if token.get("tsa_mode") == "local_ed25519_rfc3161":
        try:
            pub = serialization.load_pem_public_key(token["signer_public_key_pem"].encode("ascii"))
            if not isinstance(pub, Ed25519PublicKey):
                errors.append("Embedded signer public key is not Ed25519")
            else:
                pub.verify(sig_bytes, tst_der)
                raw_pub = pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                expected_fp = hashlib.sha256(raw_pub).hexdigest()[:32]
                if expected_fp != token.get("signer_key_fingerprint"):
                    errors.append("Signer public key fingerprint mismatch")
        except InvalidSignature:
            errors.append("Ed25519 signature over ASN.1 DER TSTInfo is INVALID")
        except Exception as exc:
            errors.append(f"Public key verification error: {exc}")

    return (len(errors) == 0), errors


async def request_external_tsa(
    merkle_root_hex: str,
    tsa_url: str = "https://freetsa.org/tsr",
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Send a genuine RFC 3161 ``TimeStampReq`` to an external public TSA (opt-in)."""
    digest = bytes.fromhex(merkle_root_hex)
    nonce = secrets.randbits(63)
    tsq_der = build_timestamp_request(digest, nonce=nonce, cert_req=True)

    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(
            tsa_url,
            content=tsq_der,
            headers={"Content-Type": "application/timestamp-query"},
        )
        resp.raise_for_status()
        tsr_der = resp.content

    # Parse outer TimeStampResp SEQUENCE { status PKIStatusInfo, timeStampToken ... }
    tag, content, _ = _read_tlv(tsr_der, 0)
    if tag != TAG_SEQUENCE:
        raise ValueError("External TSA response is not a DER SEQUENCE")
    resp_items = _decode_sequence(content)
    status_items = _decode_sequence(resp_items[0][1])
    pki_status = _decode_integer(status_items[0][1])
    if pki_status not in (0, 1):
        raise ValueError(f"External TSA rejected timestamp request with PKIStatus={pki_status}")

    return {
        "tsa_mode": "external_rfc3161_tsa",
        "tsa_url": tsa_url,
        "pki_status": pki_status,
        "merkle_root": merkle_root_hex,
        "nonce": nonce,
        "tsq_der_b64": base64.b64encode(tsq_der).decode("ascii"),
        "tsr_der_b64": base64.b64encode(tsr_der).decode("ascii"),
        "gen_time_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

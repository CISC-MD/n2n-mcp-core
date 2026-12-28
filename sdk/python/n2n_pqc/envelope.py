"""48-byte Sign-then-Encrypt binary envelope (RFC-001 v2.0)."""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .types import (
    GCM_TAG_LEN,
    HEADER_LEN,
    MAX_CLOCK_SKEW_MS,
    N2N_VERSION,
    PROFILE_CLASSICAL,
    PROFILE_HYBRID_PQC,
    err_signature,
    err_skew,
)


@dataclass(frozen=True)
class ParsedEnvelope:
    version: int
    profile: int
    flags: int
    session_id: bytes
    nonce: bytes
    timestamp_ms: int
    payload_len: int
    kem_ct_len: int
    sig_len: int
    header_bytes: bytes
    kem_ciphertext: bytes
    ciphertext_with_tag: bytes


def seal_envelope(
    *,
    profile: int,
    flags: int,
    session_id: bytes,
    nonce: bytes,
    timestamp_ms: int,
    aead_key: bytes,
    canonical_payload: bytes,
    signature: bytes = b"",
    kem_ciphertext: bytes = b"",
) -> bytes:
    inner = canonical_payload + signature
    payload_len = len(inner) + GCM_TAG_LEN
    header = (
        bytes([N2N_VERSION, profile, flags, 0x00])
        + session_id
        + nonce
        + struct.pack(">QIHH", timestamp_ms, payload_len, len(kem_ciphertext), len(signature))
    )
    assert len(header) == HEADER_LEN
    encrypted = AESGCM(aead_key).encrypt(nonce, inner, header)  # ct || 16B tag
    return header + kem_ciphertext + encrypted


def parse_envelope_header(frame: bytes, now_ms: int | None = None) -> ParsedEnvelope:
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    if len(frame) < HEADER_LEN + GCM_TAG_LEN:
        raise err_signature()
    header = bytes(frame[:HEADER_LEN])
    version, profile, flags = header[0], header[1], header[2]
    if version != N2N_VERSION or profile not in (PROFILE_CLASSICAL, PROFILE_HYBRID_PQC):
        raise err_signature()
    timestamp_ms, payload_len, kem_ct_len, sig_len = struct.unpack(">QIHH", header[32:48])
    if abs(now_ms - timestamp_ms) > MAX_CLOCK_SKEW_MS:
        raise err_skew()
    if payload_len < GCM_TAG_LEN or len(frame) != HEADER_LEN + kem_ct_len + payload_len:
        raise err_signature()
    return ParsedEnvelope(
        version=version,
        profile=profile,
        flags=flags,
        session_id=header[4:20],
        nonce=header[20:32],
        timestamp_ms=timestamp_ms,
        payload_len=payload_len,
        kem_ct_len=kem_ct_len,
        sig_len=sig_len,
        header_bytes=header,
        kem_ciphertext=bytes(frame[HEADER_LEN : HEADER_LEN + kem_ct_len]),
        ciphertext_with_tag=bytes(frame[HEADER_LEN + kem_ct_len :]),
    )


def open_envelope(parsed: ParsedEnvelope, aead_key: bytes) -> tuple[bytes, bytes]:
    """Returns ``(canonical_payload, signature)``; full 48B header is the AAD."""
    try:
        plain = AESGCM(aead_key).decrypt(
            parsed.nonce, parsed.ciphertext_with_tag, parsed.header_bytes
        )
    except (InvalidTag, ValueError):
        raise err_signature() from None
    if len(plain) < parsed.sig_len:
        raise err_signature()
    split = len(plain) - parsed.sig_len
    return plain[:split], plain[split:]


def make_nonce(direction: int, seq: int, worker_salt3: bytes | None = None) -> bytes:
    import os

    salt = worker_salt3 if worker_salt3 is not None else os.urandom(3)
    return bytes([direction]) + salt + struct.pack(">Q", seq)

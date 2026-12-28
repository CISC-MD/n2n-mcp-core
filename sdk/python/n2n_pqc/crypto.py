"""RFC-001 v2.0 crypto primitives on top of ``cryptography`` (OpenSSL 3.5+).

Byte-for-byte compatible with ``src/pqc/crypto-provider.ts``.
"""

from __future__ import annotations

import hmac
import struct
import time
from dataclasses import dataclass, field
from typing import Any

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from .types import (
    DIR_RX,
    DIR_TX,
    HYBRID_KEM_CT_LEN,
    HYBRID_KEM_PK_LEN,
    HYBRID_SIGN_PK_LEN,
    HYBRID_SIG_LEN,
    PROFILE_CLASSICAL,
    PROFILE_HYBRID_PQC,
    TICKET_MAX_AGE_MS,
    TICKET_MAX_FRAMES,
    err_kem,
    err_session_expired,
    err_signature,
)

_ZERO32 = bytes(32)


def _sha3(data: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA3_256())
    h.update(data)
    return h.finalize()


def _len16(data: bytes) -> bytes:
    if len(data) > 0xFFFF:
        raise ValueError("length-prefixed field exceeds 65535 bytes")
    return struct.pack(">H", len(data)) + data


def _lp_utf8(s: str) -> bytes:
    return _len16(s.encode("utf-8"))


@dataclass
class KemKeyPair:
    """Hybrid KEM key pair. ``public_key`` = X25519(32) || ML-KEM-768(1184) = 1216 B."""

    profile: int
    x25519_private: X25519PrivateKey
    mlkem_private: MLKEM768PrivateKey | None
    public_key: bytes


@dataclass
class SignKeyPair:
    """Hybrid signing key pair. ``public_key`` = Ed25519(32) || ML-DSA-65(1952) = 1984 B."""

    profile: int
    ed25519_private: Ed25519PrivateKey
    mldsa_private: MLDSA65PrivateKey | None
    public_key: bytes


@dataclass
class SessionKeys:
    session_id: bytes
    profile: int
    k_tx: bytes
    k_rx: bytes
    k_ticket: bytes
    created_at_ms: int
    frames_used: int = 0


@dataclass(frozen=True)
class KemContext:
    profile: int
    session_id: bytes
    sender_node_id: str
    receiver_node_id: str
    transcript_hash: bytes


@dataclass(frozen=True)
class AttestMeta:
    profile: int
    canonicalization_id: int
    session_id: bytes
    timestamp_ms: int
    key_id: str
    receiver_node_id: str


def _now_ms() -> int:
    return int(time.time() * 1000)


def canonicalize_jcs(payload: Any) -> bytes:
    """RFC 8785 JCS canonical UTF-8 bytes."""
    return rfc8785.dumps(payload)


def generate_kem_key_pair(profile: int = PROFILE_HYBRID_PQC) -> KemKeyPair:
    x = X25519PrivateKey.generate()
    x_pub = x.public_key().public_bytes_raw()
    if profile == PROFILE_CLASSICAL:
        return KemKeyPair(profile, x, None, x_pub)
    ml = MLKEM768PrivateKey.generate()
    return KemKeyPair(profile, x, ml, x_pub + ml.public_key().public_bytes_raw())


def generate_sign_key_pair(profile: int = PROFILE_HYBRID_PQC) -> SignKeyPair:
    ed = Ed25519PrivateKey.generate()
    ed_pub = ed.public_key().public_bytes_raw()
    if profile == PROFILE_CLASSICAL:
        return SignKeyPair(profile, ed, None, ed_pub)
    ml = MLDSA65PrivateKey.generate()
    return SignKeyPair(profile, ed, ml, ed_pub + ml.public_key().public_bytes_raw())


def _derive_session_keys(
    ikm: bytes, ct: bytes, pk: bytes, ctx: KemContext, now_ms: int
) -> SessionKeys:
    salt = _sha3(ct + pk)
    info = (
        b"N2N-PQC-HYBRID-KEM-v1\x00"
        + bytes([ctx.profile])
        + ctx.session_id
        + _lp_utf8(ctx.sender_node_id)
        + _lp_utf8(ctx.receiver_node_id)
        + ctx.transcript_hash
    )
    okm = HKDF(algorithm=hashes.SHA3_256(), length=96, salt=salt, info=info).derive(ikm)
    return SessionKeys(
        session_id=bytes(ctx.session_id),
        profile=ctx.profile,
        k_tx=okm[0:32],
        k_rx=okm[32:64],
        k_ticket=okm[64:96],
        created_at_ms=now_ms,
        frames_used=0,
    )


def encapsulate_session(
    peer_kem_public_key: bytes, ctx: KemContext, now_ms: int | None = None
) -> tuple[bytes, SessionKeys]:
    """Initiator side. Returns ``(kem_ciphertext, session)``."""
    now_ms = _now_ms() if now_ms is None else now_ms
    expected = HYBRID_KEM_PK_LEN if ctx.profile == PROFILE_HYBRID_PQC else 32
    if len(peer_kem_public_key) != expected:
        raise err_kem()
    try:
        eph = X25519PrivateKey.generate()
        eph_pub = eph.public_key().public_bytes_raw()
        ss_x = eph.exchange(X25519PublicKey.from_public_bytes(peer_kem_public_key[:32]))
    except ValueError:
        raise err_kem() from None
    if hmac.compare_digest(ss_x, _ZERO32):
        raise err_kem()
    if ctx.profile == PROFILE_CLASSICAL:
        return eph_pub, _derive_session_keys(ss_x, eph_pub, peer_kem_public_key, ctx, now_ms)
    try:
        ss_ml, ct_ml = MLKEM768PublicKey.from_public_bytes(
            peer_kem_public_key[32:]
        ).encapsulate()
    except ValueError:
        raise err_kem() from None
    ct = eph_pub + ct_ml  # 32 + 1088 = 1120
    return ct, _derive_session_keys(ss_x + ss_ml, ct, peer_kem_public_key, ctx, now_ms)


def decapsulate_session(
    ciphertext: bytes, own: KemKeyPair, ctx: KemContext, now_ms: int | None = None
) -> SessionKeys:
    """Responder side."""
    now_ms = _now_ms() if now_ms is None else now_ms
    expected = HYBRID_KEM_CT_LEN if ctx.profile == PROFILE_HYBRID_PQC else 32
    if len(ciphertext) != expected or own.profile != ctx.profile:
        raise err_kem()
    try:
        ss_x = own.x25519_private.exchange(X25519PublicKey.from_public_bytes(ciphertext[:32]))
    except ValueError:
        raise err_kem() from None
    if hmac.compare_digest(ss_x, _ZERO32):
        raise err_kem()
    if ctx.profile == PROFILE_CLASSICAL:
        return _derive_session_keys(ss_x, ciphertext, own.public_key, ctx, now_ms)
    if own.mlkem_private is None:
        raise err_kem()
    try:
        ss_ml = own.mlkem_private.decapsulate(ciphertext[32:])
    except ValueError:
        raise err_kem() from None
    return _derive_session_keys(ss_x + ss_ml, ciphertext, own.public_key, ctx, now_ms)


def derive_resumed_frame_key(
    session: SessionKeys, direction: int, nonce12: bytes, now_ms: int | None = None
) -> bytes:
    now_ms = _now_ms() if now_ms is None else now_ms
    if (
        now_ms - session.created_at_ms > TICKET_MAX_AGE_MS
        or session.frames_used >= TICKET_MAX_FRAMES
    ):
        raise err_session_expired()
    info = b"N2N-MSG-KEY-v1\x00" + session.session_id + bytes([direction]) + nonce12
    return HKDFExpand(algorithm=hashes.SHA3_256(), length=32, info=info).derive(
        session.k_ticket
    )


def build_attestation_digest(canonical_payload: bytes, meta: AttestMeta) -> bytes:
    """``M_sig`` — byte-identical to ``buildAttestationDigest`` in TypeScript."""
    return (
        b"N2N-MCP-ATTEST-v1\x00"
        + bytes([meta.profile, meta.canonicalization_id])
        + meta.session_id
        + struct.pack(">Q", meta.timestamp_ms)
        + _lp_utf8(meta.key_id)
        + _lp_utf8(meta.receiver_node_id)
        + _sha3(canonical_payload)
    )


def sign_attestation(
    canonical_payload: bytes, meta: AttestMeta, sign_key_pair: SignKeyPair
) -> bytes:
    if sign_key_pair.profile != meta.profile:
        raise err_signature()
    m_sig = build_attestation_digest(canonical_payload, meta)
    sig_ed = sign_key_pair.ed25519_private.sign(m_sig)
    if meta.profile == PROFILE_CLASSICAL:
        return sig_ed
    if sign_key_pair.mldsa_private is None:
        raise err_signature()
    sig_ml = sign_key_pair.mldsa_private.sign(m_sig, b"")  # pure FIPS 204, ctx = ""
    return sig_ed + sig_ml  # 64 + 3309 = 3373


def _safe_verify(fn: Any) -> bool:
    try:
        fn()
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_attestation(
    canonical_payload: bytes,
    signature: bytes,
    meta: AttestMeta,
    peer_sign_public_key: bytes,
) -> bool:
    """Strict conjunctive ``Ed25519 AND ML-DSA-65``; both legs always evaluated."""
    m_sig = build_attestation_digest(canonical_payload, meta)
    if meta.profile == PROFILE_CLASSICAL:
        if len(signature) != 64 or len(peer_sign_public_key) != 32:
            return False
        return _safe_verify(
            lambda: Ed25519PublicKey.from_public_bytes(peer_sign_public_key).verify(
                signature, m_sig
            )
        )
    if len(signature) != HYBRID_SIG_LEN or len(peer_sign_public_key) != HYBRID_SIGN_PK_LEN:
        return False
    ok_ed = _safe_verify(
        lambda: Ed25519PublicKey.from_public_bytes(peer_sign_public_key[:32]).verify(
            signature[:64], m_sig
        )
    )
    ok_ml = _safe_verify(
        lambda: MLDSA65PublicKey.from_public_bytes(peer_sign_public_key[32:]).verify(
            signature[64:], m_sig, b""
        )
    )
    return ok_ed & ok_ml


def compute_negotiation_transcript(
    local_initiator_hello: Any, responder_hello: Any, selected_profile: int
) -> bytes:
    return _sha3(
        b"N2N-CAP-NEG-v1\x00"
        + canonicalize_jcs(local_initiator_hello)
        + canonicalize_jcs(responder_hello)
        + bytes([selected_profile])
    )


__all__ = [
    "AttestMeta",
    "DIR_RX",
    "DIR_TX",
    "KemContext",
    "KemKeyPair",
    "SessionKeys",
    "SignKeyPair",
    "build_attestation_digest",
    "canonicalize_jcs",
    "compute_negotiation_transcript",
    "decapsulate_session",
    "derive_resumed_frame_key",
    "encapsulate_session",
    "generate_kem_key_pair",
    "generate_sign_key_pair",
    "sign_attestation",
    "verify_attestation",
]

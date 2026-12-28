"""Constants and error types for N2N-PQC v2.0 (RFC-001)."""

from __future__ import annotations

N2N_VERSION = 0x02
HEADER_LEN = 48
GCM_TAG_LEN = 16
MAX_CLOCK_SKEW_MS = 30_000
TICKET_MAX_AGE_MS = 900_000
TICKET_MAX_FRAMES = 10_000

PROFILE_CLASSICAL = 0x01
PROFILE_HYBRID_PQC = 0x02

FLAG_NONE = 0x00
FLAG_DETACHED_SIG = 0x01
FLAG_CBOR_PAYLOAD = 0x02
FLAG_SESSION_TICKET = 0x04

DIR_TX = 1  # initiator -> responder
DIR_RX = 2  # responder -> initiator

ERR_DOWNGRADE_DETECTED = -32041
ERR_SIGNATURE_INVALID = -32042
ERR_TIMESTAMP_SKEW = -32043
ERR_KEM_DECAPSULATION_FAILED = -32044
ERR_REPLAY_DETECTED = -32045
ERR_SESSION_EXPIRED = -32046

HYBRID_KEM_PK_LEN = 1216  # 32 (X25519) + 1184 (ML-KEM-768)
HYBRID_KEM_CT_LEN = 1120  # 32 (X25519 eph) + 1088 (ML-KEM-768)
HYBRID_SIGN_PK_LEN = 1984  # 32 (Ed25519) + 1952 (ML-DSA-65)
HYBRID_SIG_LEN = 3373  # 64 + 3309


class N2NPqcError(Exception):
    """Protocol error carrying a JSON-RPC 2.0 code from RFC-001 (-32041..-32046)."""

    def __init__(self, code: int, symbol: str, message: str | None = None) -> None:
        super().__init__(message or symbol)
        self.code = code
        self.symbol = symbol

    def __repr__(self) -> str:
        return f"N2NPqcError(code={self.code}, symbol={self.symbol!r})"


def err_downgrade() -> N2NPqcError:
    return N2NPqcError(ERR_DOWNGRADE_DETECTED, "ERR_CRYPTO_DOWNGRADE_DETECTED")


def err_signature() -> N2NPqcError:
    return N2NPqcError(ERR_SIGNATURE_INVALID, "ERR_SIGNATURE_INVALID")


def err_kem() -> N2NPqcError:
    return N2NPqcError(ERR_KEM_DECAPSULATION_FAILED, "ERR_KEM_DECAPSULATION_FAILED")


def err_session_expired() -> N2NPqcError:
    return N2NPqcError(ERR_SESSION_EXPIRED, "ERR_SESSION_EXPIRED_OR_RESYNC")


def err_skew() -> N2NPqcError:
    return N2NPqcError(ERR_TIMESTAMP_SKEW, "ERR_TIMESTAMP_SKEW")

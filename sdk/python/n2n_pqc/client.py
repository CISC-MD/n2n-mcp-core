"""N2NPqcClient — RFC-001 v2.0 HTTP client (stdlib ``urllib`` only)."""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

from .crypto import (
    AttestMeta,
    KemContext,
    SessionKeys,
    SignKeyPair,
    compute_negotiation_transcript,
    derive_resumed_frame_key,
    encapsulate_session,
    canonicalize_jcs,
    sign_attestation,
    verify_attestation,
)
from .envelope import make_nonce, open_envelope, parse_envelope_header, seal_envelope
from .types import (
    DIR_RX,
    DIR_TX,
    ERR_SESSION_EXPIRED,
    ERR_SIGNATURE_INVALID,
    FLAG_NONE,
    FLAG_SESSION_TICKET,
    N2NPqcError,
    PROFILE_CLASSICAL,
    PROFILE_HYBRID_PQC,
    err_downgrade,
    err_signature,
)

PQC_HELLO_PATH = "/v1/pqc/hello"
PQC_RPC_PATH = "/v1/pqc/rpc"


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass
class _ActiveSession:
    session: SessionKeys
    kem_ciphertext: bytes
    peer_key_id: str
    peer_sign_public_key: bytes
    handshake_sent: bool = False
    seq: int = 0


@dataclass
class CallToolResult:
    result: Any
    profile: int
    flags: int
    kem_ct_len: int
    sig_len: int
    session_id_hex: str


class N2NPqcClient:
    def __init__(
        self,
        base_url: str,
        node_id: str,
        key_id: str,
        sign_key_pair: SignKeyPair,
        server_node_id: str,
        *,
        min_profile: int = PROFILE_HYBRID_PQC,
        pin_store: dict[str, int] | None = None,
        expected_server_sign_public_key: bytes | None = None,
        timeout: float = 30.0,
        now_ms: Callable[[], int] | None = None,
        user_agent: str = "n2n-pqc-python/2.0.0",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.node_id = node_id
        self.key_id = key_id
        self.sign_key_pair = sign_key_pair
        self.server_node_id = server_node_id
        self.min_profile = min_profile
        self.pin_store: dict[str, int] = pin_store if pin_store is not None else {}
        self.expected_server_sign_public_key = expected_server_sign_public_key
        self.timeout = timeout
        self._now = now_ms or (lambda: int(time.time() * 1000))
        self.user_agent = user_agent
        self._active: _ActiveSession | None = None
        self.last_request_frame: bytes | None = None

    # ------------------------------------------------------------------ HTTP
    def _post(self, path: str, body: bytes, content_type: str) -> tuple[int, bytes]:
        req = urllib.request.Request(
            self.base_url + path,
            data=body,
            method="POST",
            headers={
                "content-type": content_type,
                "user-agent": self.user_agent,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    @staticmethod
    def _raise_from_error_body(raw: bytes, default_code: int, default_symbol: str) -> None:
        try:
            err = json.loads(raw.decode("utf-8")).get("error") or {}
            code, msg = err.get("code"), err.get("message")
            if isinstance(code, int) and isinstance(msg, str):
                raise N2NPqcError(code, msg)
        except (ValueError, AttributeError):
            pass
        raise N2NPqcError(default_code, default_symbol)

    # --------------------------------------------------------------- connect
    def connect(self) -> None:
        now_ms = self._now()
        supported = (
            [PROFILE_HYBRID_PQC, PROFILE_CLASSICAL]
            if self.sign_key_pair.profile == PROFILE_HYBRID_PQC
            else [PROFILE_CLASSICAL]
        )
        local_hello: dict[str, Any] = {
            "nodeId": self.node_id,
            "keyId": self.key_id,
            "nonce": b64u_encode(os.urandom(16)),
            "timestampMs": now_ms,
            "supportedProfiles": supported,
            "minProfile": self.min_profile,
            "signPublicKey": b64u_encode(self.sign_key_pair.public_key),
        }
        status, raw = self._post(
            PQC_HELLO_PATH, json.dumps(local_hello).encode("utf-8"), "application/json"
        )
        if not 200 <= status < 300:
            self._raise_from_error_body(raw, -32041, "ERR_CRYPTO_DOWNGRADE_DETECTED")

        try:
            hello_res = json.loads(raw.decode("utf-8"))
            responder_hello = hello_res["responder_hello"]
            selected = responder_hello["selectedProfile"]
            session_id = b64u_decode(responder_hello["sessionId"])
            peer_kem_pk = b64u_decode(responder_hello["kemPublicKey"])
            peer_sign_pk = b64u_decode(responder_hello["signPublicKey"])
            transcript_sig = b64u_decode(hello_res["transcript_signature"])
            responder_node_id = responder_hello["nodeId"]
            responder_key_id = responder_hello["keyId"]
            responder_ts = responder_hello["timestampMs"]
            if not isinstance(selected, int) or isinstance(selected, bool):
                raise TypeError
        except (ValueError, KeyError, TypeError):
            raise err_downgrade() from None

        required_min = max(self.min_profile, self.pin_store.get(responder_node_id, 0))
        if selected < required_min:
            raise err_downgrade()
        if (
            self.expected_server_sign_public_key is not None
            and peer_sign_pk != self.expected_server_sign_public_key
        ):
            raise err_downgrade()

        # T_neg is recomputed strictly from the locally transmitted initiator_hello.
        transcript = compute_negotiation_transcript(local_hello, responder_hello, selected)
        meta = AttestMeta(
            profile=selected,
            canonicalization_id=0x01,
            session_id=session_id,
            timestamp_ms=responder_ts,
            key_id=responder_key_id,
            receiver_node_id=self.node_id,
        )
        if not verify_attestation(transcript, transcript_sig, meta, peer_sign_pk):
            raise err_downgrade()

        self.pin_store[responder_node_id] = max(
            self.pin_store.get(responder_node_id, 0), selected
        )
        ciphertext, session = encapsulate_session(
            peer_kem_pk,
            KemContext(
                profile=selected,
                session_id=session_id,
                sender_node_id=self.node_id,
                receiver_node_id=responder_node_id,
                transcript_hash=transcript,
            ),
            now_ms,
        )
        self._active = _ActiveSession(session, ciphertext, responder_key_id, peer_sign_pk)

    # ------------------------------------------------------------- call_tool
    def call_tool(
        self, mcp_payload: Any, attest: bool = True, _retried: bool = False
    ) -> CallToolResult:
        if self._active is None:
            self.connect()
        active = self._active
        assert active is not None
        is_initial = not active.handshake_sent
        attest = True if is_initial else attest
        now_ms = self._now()
        payload = canonicalize_jcs(mcp_payload)
        seq = 0 if is_initial else active.seq
        nonce = make_nonce(DIR_TX, seq)
        sess = active.session

        signature = b""
        if attest:
            signature = sign_attestation(
                payload,
                AttestMeta(
                    profile=sess.profile,
                    canonicalization_id=0x01,
                    session_id=sess.session_id,
                    timestamp_ms=now_ms,
                    key_id=self.key_id,
                    receiver_node_id=self.server_node_id,
                ),
                self.sign_key_pair,
            )

        if is_initial:
            frame = seal_envelope(
                profile=sess.profile,
                flags=FLAG_NONE,
                session_id=sess.session_id,
                nonce=nonce,
                timestamp_ms=now_ms,
                aead_key=sess.k_tx,
                canonical_payload=payload,
                signature=signature,
                kem_ciphertext=active.kem_ciphertext,
            )
        else:
            frame = seal_envelope(
                profile=sess.profile,
                flags=FLAG_SESSION_TICKET,
                session_id=sess.session_id,
                nonce=nonce,
                timestamp_ms=now_ms,
                aead_key=derive_resumed_frame_key(sess, DIR_TX, nonce, now_ms),
                canonical_payload=payload,
                signature=signature,
            )

        self.last_request_frame = frame
        parsed_req = parse_envelope_header(frame, now_ms)
        status, raw = self._post(PQC_RPC_PATH, frame, "application/octet-stream")
        if not 200 <= status < 300:
            code = None
            try:
                code = (json.loads(raw.decode("utf-8")).get("error") or {}).get("code")
            except (ValueError, AttributeError):
                pass
            if code == ERR_SESSION_EXPIRED and not _retried:
                self._active = None  # one automatic re-handshake
                return self.call_tool(mcp_payload, attest, True)
            self._raise_from_error_body(raw, ERR_SIGNATURE_INVALID, "ERR_SIGNATURE_INVALID")

        resp_now = self._now()
        parsed_resp = parse_envelope_header(raw, resp_now)
        if is_initial:
            resp_key = sess.k_rx
        else:
            resp_key = derive_resumed_frame_key(sess, DIR_RX, parsed_resp.nonce, resp_now)
        resp_payload, resp_sig = open_envelope(parsed_resp, resp_key)

        if attest:
            ok = verify_attestation(
                resp_payload,
                resp_sig,
                AttestMeta(
                    profile=sess.profile,
                    canonicalization_id=0x01,
                    session_id=sess.session_id,
                    timestamp_ms=parsed_resp.timestamp_ms,
                    key_id=active.peer_key_id,
                    receiver_node_id=self.node_id,
                ),
                active.peer_sign_public_key,
            )
            if not ok:
                raise err_signature()

        active.handshake_sent = True
        active.seq = seq + 1
        return CallToolResult(
            result=json.loads(resp_payload.decode("utf-8")),
            profile=parsed_req.profile,
            flags=parsed_req.flags,
            kem_ct_len=parsed_req.kem_ct_len,
            sig_len=parsed_req.sig_len,
            session_id_hex=parsed_req.session_id.hex(),
        )

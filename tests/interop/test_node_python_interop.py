"""Live cross-language interop: Python N2NPqcClient <-> Node.js N2NPqcServer (RFC-001 v2.0)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from n2n_pqc import (
    ERR_DOWNGRADE_DETECTED,
    ERR_REPLAY_DETECTED,
    ERR_SIGNATURE_INVALID,
    N2NPqcClient,
    N2NPqcError,
    canonicalize_jcs,
    generate_sign_key_pair,
)
from n2n_pqc.client import b64u_decode

REPO_ROOT = Path(__file__).resolve().parents[2]
HYBRID_CT_LEN = 1120
HYBRID_SIG_LEN = 3373


def _tsx_command() -> list[str]:
    local = REPO_ROOT / "node_modules" / ".bin" / "tsx"
    if local.exists():
        return [str(local)]
    npx = shutil.which("npx")
    if npx is None:
        raise RuntimeError("tsx not found: run `npm ci` first")
    return [npx, "--no-install", "tsx"]


class NodeServer:
    """Runs tests/interop/node_server_runner.ts as a real subprocess."""

    def __init__(self, allow_symmetric_only: bool = False) -> None:
        env = dict(os.environ)
        env["ALLOW_SYMMETRIC_ONLY"] = "1" if allow_symmetric_only else "0"
        self.proc = subprocess.Popen(
            _tsx_command() + ["tests/interop/node_server_runner.ts"],
            cwd=REPO_ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if not line:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"Node test server failed to start: {err}")
        info = json.loads(line)
        self.url: str = info["url"]
        self.node_id: str = info["nodeId"]
        self.sign_pk: bytes = b64u_decode(info["signPublicKey"])
        self.kem_pk: bytes = b64u_decode(info["kemPublicKey"])

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        for pipe in (self.proc.stdout, self.proc.stderr):
            if pipe:
                pipe.close()


def _make_client(server: NodeServer, node_id: str = "interop-py-client") -> N2NPqcClient:
    return N2NPqcClient(
        base_url=server.url,
        node_id=node_id,
        key_id=f"{node_id}-key-1",
        sign_key_pair=generate_sign_key_pair(),
        server_node_id=server.node_id,
        expected_server_sign_public_key=server.sign_pk,
    )


JCS_PAYLOAD: dict[str, Any] = {
    "jsonrpc": "2.0",
    "id": 7,
    "method": "tools/call",
    "params": {
        "name": "echo",
        "arguments": {
            "text": "Привет, 世界 😀 ü €",
            "ключ": "значение",
            "numbers": [1, 0.1, 1e21, 1.5e-7, -0.0, 123456789012, 4.0, 1e-7],
            "flag": True,
            "nothing": None,
            "b": 2,
            "a": 1,
        },
    },
}


class NodePythonInterop(unittest.TestCase):
    server: NodeServer

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = NodeServer()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()

    def test_1_to_3_hello_full_and_ticket(self) -> None:
        client = _make_client(self.server)
        # 1) HELLO / HELLO_ACK + server T_neg signature verified in Python
        client.connect()

        # 2) full handshake frame: kem_ct_len=1120, sig_len=3373, JCS parity
        first = client.call_tool(JCS_PAYLOAD)
        self.assertEqual(first.kem_ct_len, HYBRID_CT_LEN)
        self.assertEqual(first.sig_len, HYBRID_SIG_LEN)
        self.assertEqual(first.profile, 0x02)
        res = first.result["result"]
        self.assertEqual(first.result["id"], 7)
        self.assertFalse(res["resumed"])
        self.assertTrue(res["attested"])
        expected = hashlib.sha256(canonicalize_jcs(JCS_PAYLOAD)).hexdigest()
        self.assertEqual(res["jcsSha256"], expected, "RFC 8785 JCS mismatch Node vs Python")
        self.assertEqual(res["echo"]["params"]["arguments"]["text"], "Привет, 世界 😀 ü €")

        # 3) SESSION_TICKET frame: kem_ct_len=0, sig_len=3373
        second = client.call_tool({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {}})
        self.assertEqual(second.kem_ct_len, 0)
        self.assertEqual(second.sig_len, HYBRID_SIG_LEN)
        self.assertEqual(second.flags & 0x04, 0x04)
        self.assertTrue(second.result["result"]["resumed"])
        self.assertEqual(second.session_id_hex, first.session_id_hex)

        third = client.call_tool({"jsonrpc": "2.0", "id": 9, "method": "ping"})
        self.assertEqual(third.result["id"], 9)

    def test_4_unattested_rejected_by_default_server(self) -> None:
        client = _make_client(self.server, "interop-py-neg4")
        client.call_tool({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        with self.assertRaises(N2NPqcError) as cm:
            client.call_tool({"jsonrpc": "2.0", "id": 2, "method": "ping"}, attest=False)
        self.assertEqual(cm.exception.code, ERR_SIGNATURE_INVALID)

    def test_5_replayed_raw_frame_rejected(self) -> None:
        client = _make_client(self.server, "interop-py-neg5")
        client.call_tool({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        frame = client.last_request_frame
        assert frame is not None
        req = urllib.request.Request(
            self.server.url + "/v1/pqc/rpc",
            data=frame,
            method="POST",
            headers={"content-type": "application/octet-stream"},
        )
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req, timeout=30)
        self.assertEqual(cm.exception.code, 400)
        body = json.loads(cm.exception.read().decode("utf-8"))
        self.assertEqual(body["error"]["code"], ERR_REPLAY_DETECTED)

    def test_6_forged_profile_01_server_response_rejected(self) -> None:
        class ForgedHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                self.rfile.read(int(self.headers.get("content-length", "0")))
                body = json.dumps(
                    {
                        "responder_hello": {
                            "nodeId": "forged-server",
                            "keyId": "k",
                            "sessionId": "A" * 22,
                            "nonce": "A" * 22,
                            "timestampMs": 0,
                            "selectedProfile": 1,
                            "kemPublicKey": "A" * 43,
                            "signPublicKey": "A" * 43,
                        },
                        "transcript_signature": "A" * 86,
                    }
                ).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:
                pass

        httpd = HTTPServer(("127.0.0.1", 0), ForgedHandler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            client = N2NPqcClient(
                base_url=f"http://127.0.0.1:{httpd.server_address[1]}",
                node_id="interop-py-neg6",
                key_id="k1",
                sign_key_pair=generate_sign_key_pair(),
                server_node_id="forged-server",
            )
            with self.assertRaises(N2NPqcError) as cm:
                client.connect()
            self.assertEqual(cm.exception.code, ERR_DOWNGRADE_DETECTED)
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=5)


class NodePythonSymmetricOnly(unittest.TestCase):
    def test_unattested_accepted_when_symmetric_only_enabled(self) -> None:
        server = NodeServer(allow_symmetric_only=True)
        try:
            client = _make_client(server, "interop-py-sym")
            client.call_tool({"jsonrpc": "2.0", "id": 1, "method": "ping"})
            out = client.call_tool({"jsonrpc": "2.0", "id": 2, "method": "ping"}, attest=False)
            self.assertEqual(out.sig_len, 0)
            self.assertFalse(out.result["result"]["attested"])
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()

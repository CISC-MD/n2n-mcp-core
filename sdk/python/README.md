# n2n-pqc

Python client SDK (`n2n-pqc==2.0.0b1`) for N2N-PQC (RFC-001 Profile `0x02`): hybrid `X25519 + ML-KEM-768` key encapsulation, `Ed25519 + ML-DSA-65` signatures, and `AES-256-GCM` 48-byte binary envelope framing for Model Context Protocol (MCP `2024-11-05`) over HTTP.

## Install

```bash
pip install --pre n2n-pqc
```

## Usage

```python
from n2n_pqc import N2NPqcClient, generate_sign_key_pair

sign_kp = generate_sign_key_pair()
client = N2NPqcClient(
    base_url="https://api.n2n.md",
    node_id="python-agent",
    key_id="python-agent#1",
    sign_key_pair=sign_kp,
    server_node_id="gateway-api-n2n-md",
)

print(client.call_tool({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
print(client.call_tool({
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {"name": "gateway_status", "arguments": {}},
}))
```

## License

Apache-2.0 (I.P. CISC). See [https://github.com/CISC-MD/n2n-mcp-core](https://github.com/CISC-MD/n2n-mcp-core).

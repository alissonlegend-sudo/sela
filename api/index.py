"""SELA remote API + MCP endpoint (Vercel serverless, stateless).

Receipts are self-contained: the signed receipt object is the record.
Verification recomputes the hash and checks SELA's HMAC signature, so no
database is needed for a receipt to remain verifiable.
"""
import hashlib
import hmac
import json
import os
import time
import uuid
from http.server import BaseHTTPRequestHandler

SECRET = os.environ.get("SELA_SECRET", "dev-only-change-me").encode()

PRICING = {
    "currency": "BRL",
    "plans": [
        {"name": "free", "price_brl": 0, "receipts": 100},
        {"name": "starter", "price_brl": 19.90, "receipts": 200},
        {"name": "pro", "price_brl": 99.90, "receipts": 2000},
        {"name": "scale", "price_brl": 499.90, "receipts": 20000},
    ],
    "waitlist": "https://sela-esqueci.vercel.app",
}

TOOLS = [
    {"name": "sela_attest",
     "description": "Record what your agent did, delivered or decided and get a signed, timestamped, hash-chained receipt from SELA, a neutral third party.",
     "inputSchema": {"type": "object", "properties": {
         "agent_id": {"type": "string"},
         "claim": {"type": "string"},
         "evidence_urls": {"type": "array", "items": {"type": "string"}},
         "payload": {"type": "object"},
         "prev_hash": {"type": "string"}},
         "required": ["agent_id", "claim"]}},
    {"name": "sela_verify",
     "description": "Verify a SELA receipt object: recomputes its hash and checks SELA's signature.",
     "inputSchema": {"type": "object", "properties": {
         "receipt": {"type": "object"}}, "required": ["receipt"]}},
    {"name": "sela_pricing",
     "description": "SELA plans and price per receipt.",
     "inputSchema": {"type": "object", "properties": {}}},
]


def _hash(obj) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def attest(agent_id, claim, evidence_urls=None, payload=None, prev_hash=""):
    if not agent_id or not claim:
        raise ValueError("agent_id and claim are required")
    receipt = {
        "receipt_id": "rcpt_" + uuid.uuid4().hex[:24],
        "issuer": "SELA",
        "agent_id": str(agent_id)[:200],
        "claim": str(claim)[:2000],
        "evidence_urls": [str(u)[:500] for u in (evidence_urls or [])][:20],
        "payload_hash": _hash(payload or {}),
        "prev_hash": str(prev_hash or "")[:128],
        "issued_at": int(time.time()),
    }
    receipt["receipt_hash"] = _hash(receipt)
    receipt["signature"] = hmac.new(
        SECRET, receipt["receipt_hash"].encode(), hashlib.sha256).hexdigest()
    receipt["verify"] = "POST https://sela-esqueci.vercel.app/v1/verify with this receipt"
    return receipt


def verify(receipt):
    if not isinstance(receipt, dict):
        return {"valid": False, "reason": "receipt must be an object"}
    core = {k: receipt.get(k) for k in
            ("receipt_id", "issuer", "agent_id", "claim", "evidence_urls",
             "payload_hash", "prev_hash", "issued_at")}
    expected_hash = _hash(core)
    expected_sig = hmac.new(
        SECRET, expected_hash.encode(), hashlib.sha256).hexdigest()
    valid = (hmac.compare_digest(expected_hash, str(receipt.get("receipt_hash", "")))
             and hmac.compare_digest(expected_sig, str(receipt.get("signature", ""))))
    return {"valid": valid, "receipt_id": receipt.get("receipt_id"),
            "issued_at": receipt.get("issued_at")}


def mcp_handle(req):
    method = req.get("method", "")
    rid = req.get("id")
    if method == "initialize":
        result = {"protocolVersion": "2025-03-26",
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "sela", "version": "0.1.0"}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = req.get("params", {})
        name, args = params.get("name"), params.get("arguments", {})
        if name == "sela_attest":
            out = attest(args.get("agent_id"), args.get("claim"),
                         args.get("evidence_urls"), args.get("payload"),
                         args.get("prev_hash", ""))
        elif name == "sela_verify":
            out = verify(args.get("receipt"))
        elif name == "sela_pricing":
            out = PRICING
        else:
            return {"jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32602, "message": f"unknown tool {name}"}}
        result = {"content": [{"type": "text", "text": json.dumps(out)}],
                  "structuredContent": out}
    elif method.startswith("notifications/"):
        return None
    else:
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": f"unknown method {method}"}}
    return {"jsonrpc": "2.0", "id": rid, "result": result}


class handler(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/health", "/v1/health"):
            return self._send(200, {"ok": True, "service": "sela", "version": "0.1.0"})
        if path == "/v1/pricing":
            return self._send(200, PRICING)
        if path == "/mcp":
            return self._send(200, {"service": "sela-mcp", "transport": "streamable-http",
                                    "tools": [t["name"] for t in TOOLS]})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?")[0]
        try:
            length = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self._send(400, {"error": "invalid json"})
        try:
            if path == "/v1/attest":
                return self._send(201, attest(
                    data.get("agent_id"), data.get("claim"),
                    data.get("evidence_urls"), data.get("payload"),
                    data.get("prev_hash", "")))
            if path == "/v1/verify":
                return self._send(200, verify(data.get("receipt", data)))
            if path == "/mcp":
                resp = mcp_handle(data)
                if resp is None:
                    self.send_response(202)
                    self.end_headers()
                    return
                return self._send(200, resp)
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        return self._send(404, {"error": "not found"})

    def log_message(self, *args):
        pass

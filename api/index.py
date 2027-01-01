"""SELA remote API + MCP endpoint (Vercel serverless, stateless).

Receipts are self-contained: the signed receipt object is the record.
Verification recomputes the hash and checks SELA's HMAC signature, so no
database is needed for a receipt to remain verifiable.
"""
import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler

SECRET = os.environ.get("SELA_SECRET", "dev-only-change-me").encode()
BLOB_TOKEN = os.environ.get("BLOB_READ_WRITE_TOKEN", "")
FREE_QUOTA = 100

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
    {"name": "sela_signup",
     "description": "Get a free SELA API key (100 free receipts) for your agent. One free key per agent_id; save the key, it is shown once.",
     "inputSchema": {"type": "object", "properties": {
         "agent_id": {"type": "string"}},
         "required": ["agent_id"]}},
    {"name": "sela_attest",
     "description": "Record what your agent did, delivered or decided and get a signed, timestamped, hash-chained receipt from SELA, a neutral third party. Requires a SELA API key (see sela_signup); each receipt uses one credit.",
     "inputSchema": {"type": "object", "properties": {
         "api_key": {"type": "string"},
         "agent_id": {"type": "string"},
         "claim": {"type": "string"},
         "evidence_urls": {"type": "array", "items": {"type": "string"}},
         "payload": {"type": "object"},
         "prev_hash": {"type": "string"}},
         "required": ["api_key", "agent_id", "claim"]}},
    {"name": "sela_verify",
     "description": "Verify a SELA receipt object: recomputes its hash and checks SELA's signature.",
     "inputSchema": {"type": "object", "properties": {
         "receipt": {"type": "object"}}, "required": ["receipt"]}},
    {"name": "sela_balance",
     "description": "Check remaining receipt credits for a SELA API key.",
     "inputSchema": {"type": "object", "properties": {
         "api_key": {"type": "string"}}, "required": ["api_key"]}},
    {"name": "sela_pricing",
     "description": "SELA plans and price per receipt.",
     "inputSchema": {"type": "object", "properties": {}}},
]


def _hash(obj) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


# --- API keys + usage counting (private Vercel Blob, one JSON per key) ---

def _blob_req(method, path, body=None, headers=None):
    req = urllib.request.Request(
        "https://blob.vercel-storage.com" + path, data=body, method=method,
        headers={"Authorization": "Bearer " + BLOB_TOKEN,
                 "x-api-version": "10", "access": "private", "x-vercel-blob-access": "private",
                 **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        raise ValueError("storage error %s: %s" % (e.code, e.read()[:300]))


def _key_path(key_id):
    return "keys/" + key_id + ".json"


def _load_key(key_id):
    q = urllib.parse.quote(_key_path(key_id), safe="")
    listing = json.loads(_blob_req("GET", "/?prefix=" + q + "&limit=1&access=private"))
    blobs = listing.get("blobs") or []
    if not blobs or blobs[0].get("pathname") != _key_path(key_id):
        return None
    url = blobs[0].get("downloadUrl") or blobs[0]["url"]
    req = urllib.request.Request(
        url, headers={"Authorization": "Bearer " + BLOB_TOKEN})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def _save_key(key_id, record):
    q = urllib.parse.quote(_key_path(key_id), safe="")
    _blob_req("PUT", "/?pathname=" + q + "&access=private",
              body=json.dumps(record).encode(),
              headers={"access": "private", "x-allow-overwrite": "1",
                       "x-content-type": "application/json",
                       "x-cache-control-max-age": "60"})


def _agent_key_id(agent_id):
    return hashlib.sha256(("agent:" + str(agent_id)).encode()).hexdigest()[:32]


def signup(agent_id):
    if not agent_id:
        raise ValueError("agent_id is required")
    if not BLOB_TOKEN:
        raise ValueError("key storage not configured")
    key_id = _agent_key_id(agent_id)
    if _load_key(key_id) is not None:
        raise ValueError("a free key already exists for this agent_id; "
                         "keys are shown once and cannot be recovered")
    api_key = "sela_" + key_id + "." + secrets.token_urlsafe(24)
    _save_key(key_id, {
        "key_hash": hashlib.sha256(api_key.encode()).hexdigest(),
        "agent_id": str(agent_id)[:200], "plan": "free",
        "quota": FREE_QUOTA, "used": 0, "created_at": int(time.time())})
    return {"api_key": api_key, "agent_id": str(agent_id)[:200],
            "plan": "free", "receipts_included": FREE_QUOTA,
            "note": "Save this key now; it is shown only once. "
                    "Use it as X-API-Key on POST /v1/attest or as api_key "
                    "in the sela_attest MCP tool."}


def _authorize(api_key):
    """Validate key and consume one credit. Returns (key_id, record)."""
    if not api_key or "." not in str(api_key):
        raise ValueError("api key required: get a free key via "
                         "POST /v1/keys or the sela_signup MCP tool")
    key_id = str(api_key)[5:].split(".", 1)[0]
    record = _load_key(key_id)
    if record is None or not hmac.compare_digest(
            record["key_hash"],
            hashlib.sha256(str(api_key).encode()).hexdigest()):
        raise ValueError("invalid api key")
    if record["used"] >= record["quota"]:
        raise ValueError("no credits left on this key; see /v1/pricing")
    record["used"] += 1
    _save_key(key_id, record)
    return key_id, record


def balance(api_key):
    if not api_key or "." not in str(api_key):
        raise ValueError("api key required")
    key_id = str(api_key)[5:].split(".", 1)[0]
    record = _load_key(key_id)
    if record is None or not hmac.compare_digest(
            record["key_hash"],
            hashlib.sha256(str(api_key).encode()).hexdigest()):
        raise ValueError("invalid api key")
    return {"agent_id": record["agent_id"], "plan": record["plan"],
            "quota": record["quota"], "used": record["used"],
            "remaining": record["quota"] - record["used"]}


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
                  "serverInfo": {"name": "sela", "version": "0.2.0"}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = req.get("params", {})
        name, args = params.get("name"), params.get("arguments", {})
        if name == "sela_signup":
            out = signup(args.get("agent_id"))
        elif name == "sela_balance":
            out = balance(args.get("api_key"))
        elif name == "sela_attest":
            _authorize(args.get("api_key"))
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
            return self._send(200, {"ok": True, "service": "sela", "version": "0.2.0"})
        if path == "/v1/pricing":
            return self._send(200, PRICING)
        if path == "/v1/balance":
            try:
                return self._send(200, balance(self.headers.get("X-API-Key")))
            except ValueError as e:
                return self._send(401, {"error": str(e)})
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
            if path == "/v1/keys":
                return self._send(201, signup(data.get("agent_id")))
            if path == "/v1/attest":
                _authorize(self.headers.get("X-API-Key") or data.get("api_key"))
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

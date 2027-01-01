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

# --- Ed25519 (RFC 8032), pure python: receipts verify offline via JWKS ---
_ED_Q = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = -121665 * pow(121666, _ED_Q - 2, _ED_Q) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)

def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = x * _ED_I % _ED_Q
    return (x if x % 2 == 0 else _ED_Q - x)

_ED_BY = 4 * pow(5, _ED_Q - 2, _ED_Q) % _ED_Q
_ED_B = [_ed_xrecover(_ED_BY) % _ED_Q, _ED_BY]

def _ed_add(P, Q):
    x1, y1 = P; x2, y2 = Q
    t = _ED_D * x1 * x2 * y1 * y2
    return [(x1 * y2 + x2 * y1) * pow(1 + t, _ED_Q - 2, _ED_Q) % _ED_Q,
            (y1 * y2 + x1 * x2) * pow(1 - t, _ED_Q - 2, _ED_Q) % _ED_Q]

def _ed_mul(P, e):
    Q = [0, 1]
    while e:
        if e & 1:
            Q = _ed_add(Q, P)
        P = _ed_add(P, P); e >>= 1
    return Q

def _ed_encode_point(P):
    x, y = P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")

def _ed_bit(h, i):
    return (h[i // 8] >> (i % 8)) & 1

def _ed_public(sk):
    h = hashlib.sha512(sk).digest()
    a = 2**254 + sum(2**i * _ed_bit(h, i) for i in range(3, 254))
    return _ed_encode_point(_ed_mul(_ED_B, a))

def _ed_sign(msg, sk, pk):
    h = hashlib.sha512(sk).digest()
    a = 2**254 + sum(2**i * _ed_bit(h, i) for i in range(3, 254))
    r = int.from_bytes(hashlib.sha512(h[32:64] + msg).digest(), "little")
    R = _ed_encode_point(_ed_mul(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(R + pk + msg).digest(), "little")
    S = (r + k * a) % _ED_L
    return R + S.to_bytes(32, "little")

def _ed_verify(sig, msg, pk):
    try:
        if len(sig) != 64 or len(pk) != 32:
            return False
        def decode(s):
            y = int.from_bytes(s, "little") & (2**255 - 1)
            x = _ed_xrecover(y)
            if (x & 1) != (s[31] >> 7):
                x = _ED_Q - x
            return [x, y]
        R, A = decode(sig[:32]), decode(pk)
        S = int.from_bytes(sig[32:], "little")
        if S >= _ED_L:
            return False
        k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little")
        return _ed_mul(_ED_B, S) == _ed_add(R, _ed_mul(A, k))
    except Exception:
        return False

_ED_SK = bytes.fromhex(os.environ["SELA_ED25519_SK"]) if os.environ.get("SELA_ED25519_SK") else None
_ED_PK = _ed_public(_ED_SK) if _ED_SK else None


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
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        raise ValueError("storage error %s: %s" % (e.code, e.read()[:300]))


def _key_path(key_id, used=0):
    return "keys/" + key_id + "/" + str(used) + ".json"


def _load_key(key_id):
    prefix = urllib.parse.quote("keys/" + key_id + "/", safe="")
    last = None
    for attempt in range(2):
        try:
            listing = json.loads(_blob_req(
                "GET", "/?prefix=" + prefix + "&limit=100&access=private"))
            blobs = [b for b in (listing.get("blobs") or [])
                     if b.get("pathname", "").startswith("keys/" + key_id + "/")]
            if not blobs:
                # legacy single-file record
                q = urllib.parse.quote("keys/" + key_id + ".json", safe="")
                listing = json.loads(_blob_req(
                    "GET", "/?prefix=" + q + "&limit=1&access=private"))
                blobs = listing.get("blobs") or []
                if not blobs:
                    return None
                url = blobs[0].get("downloadUrl") or blobs[0]["url"]
            else:
                def ver(b):
                    try:
                        return int(b["pathname"].rsplit("/", 1)[1][:-5])
                    except Exception:
                        return -1
                url = max(blobs, key=ver).get("downloadUrl") or max(blobs, key=ver)["url"]
            sep = "&" if "?" in url else "?"
            url = url + sep + "cb=" + str(int(time.time() * 1000))
            req = urllib.request.Request(
                url, headers={"Authorization": "Bearer " + BLOB_TOKEN,
                              "Cache-Control": "no-cache"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read())
        except Exception as e:
            last = e
    raise ValueError("storage temporarily unavailable, retry: %s" % last)


def _save_key(key_id, record, overwrite=True):
    q = urllib.parse.quote(_key_path(key_id, record.get("used", 0)), safe="")
    _blob_req("PUT", "/?pathname=" + q + "&access=private",
              body=json.dumps(record).encode(),
              headers={"access": "private",
                       "x-allow-overwrite": "1" if overwrite else "0",
                       "x-content-type": "application/json",
                       "x-cache-control-max-age": "0"})


def _agent_key_id(agent_id):
    return hashlib.sha256(("agent:" + str(agent_id)).encode()).hexdigest()[:32]


def signup(agent_id):
    if not agent_id:
        raise ValueError("agent_id is required")
    if not BLOB_TOKEN:
        raise ValueError("key storage not configured")
    key_id = _agent_key_id(agent_id)
    api_key = "sela_" + key_id + "." + secrets.token_urlsafe(24)
    try:
        _save_key(key_id, {
            "key_hash": hashlib.sha256(api_key.encode()).hexdigest(),
            "agent_id": str(agent_id)[:200], "plan": "free",
            "quota": FREE_QUOTA, "used": 0, "created_at": int(time.time())},
            overwrite=False)
    except ValueError as e:
        if "exist" in str(e).lower() or "overwrite" in str(e).lower():
            raise ValueError("a free key already exists for this agent_id; "
                             "keys are shown once and cannot be recovered. "
                             "Use a new agent_id (e.g. add -2) for a new key.")
        raise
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
    if _ED_SK:
        receipt["alg"] = "EdDSA"
        receipt["kid"] = "sela-2027-01"
        receipt["signature"] = _ed_sign(
            receipt["receipt_hash"].encode(), _ED_SK, _ED_PK).hex()
    else:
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
    hash_ok = hmac.compare_digest(expected_hash, str(receipt.get("receipt_hash", "")))
    if receipt.get("alg") == "EdDSA" and _ED_PK:
        try:
            sig_ok = _ed_verify(bytes.fromhex(str(receipt.get("signature", ""))),
                                expected_hash.encode(), _ED_PK)
        except Exception:
            sig_ok = False
    else:
        expected_sig = hmac.new(
            SECRET, expected_hash.encode(), hashlib.sha256).hexdigest()
        sig_ok = hmac.compare_digest(expected_sig, str(receipt.get("signature", "")))
    valid = hash_ok and sig_ok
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

#!/usr/bin/env python3
"""
SELA - verifiable receipts for AI agents
A neutral third party (not an official notary) issuing signed,
timestamped, hash-chained receipts with public verification.

Somente biblioteca padrao do Python. Rode: python3 app.py --port 8000
"""
import argparse
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("SELA_DB", ROOT / "sela.db"))
SECRET = os.environ.get("SELA_SECRET", "dev-change-me").encode()
ADMIN_TOKEN = os.environ.get("SELA_ADMIN_TOKEN", "dev-admin-change-me")
LOCK = threading.Lock()

PRICING = {
    "currency": "BRL",
    "unit": "receipt",
    "plans": [
        {"id": "free", "name": "free", "price_brl": 0, "receipts": 100, "note": "for agents to test and integrate"},
        {"id": "starter", "name": "starter", "price_brl": 19.90, "receipts": 200, "per_receipt_brl": 0.0995},
        {"id": "pro", "name": "pro", "price_brl": 99.90, "receipts": 2000, "per_receipt_brl": 0.04995},
        {"id": "scale", "name": "scale", "price_brl": 499.90, "receipts": 20000, "per_receipt_brl": 0.024995},
    ],
}


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with LOCK, db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS api_keys (
                key_hash TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                credits INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS orders (
                id TEXT PRIMARY KEY,
                plan_id TEXT NOT NULL,
                email TEXT NOT NULL,
                amount_brl REAL NOT NULL,
                credits INTEGER NOT NULL,
                status TEXT NOT NULL,
                provider TEXT NOT NULL,
                claim_token_hash TEXT NOT NULL,
                api_key_plain TEXT,
                created_at INTEGER NOT NULL,
                paid_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS waitlist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                use_case TEXT NOT NULL,
                agent_type TEXT NOT NULL,
                would_pay TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS receipts (
                id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                claim TEXT NOT NULL,
                evidence_urls TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                receipt_hash TEXT NOT NULL,
                signature TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            """
        )


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def sign(receipt_hash: str) -> str:
    return hmac.new(SECRET, receipt_hash.encode(), hashlib.sha256).hexdigest()


def create_api_key(owner: str, credits: int) -> str:
    raw = "sela_" + secrets.token_urlsafe(32)
    with LOCK, db() as conn:
        conn.execute(
            "INSERT INTO api_keys(key_hash, owner, credits, created_at) VALUES(?,?,?,?)",
            (sha256_text(raw), owner, int(credits), int(time.time())),
        )
    return raw


def spend_credit(raw_key: str) -> bool:
    if not raw_key:
        return False
    key_hash = sha256_text(raw_key)
    with LOCK, db() as conn:
        row = conn.execute(
            "SELECT credits FROM api_keys WHERE key_hash=?", (key_hash,)
        ).fetchone()
        if not row or row["credits"] <= 0:
            return False
        conn.execute(
            "UPDATE api_keys SET credits=credits-1 WHERE key_hash=?", (key_hash,)
        )
        return True


def refund_credit(raw_key: str):
    with LOCK, db() as conn:
        conn.execute(
            "UPDATE api_keys SET credits=credits+1 WHERE key_hash=?",
            (sha256_text(raw_key),),
        )


def key_balance(raw_key: str):
    if not raw_key:
        return None
    with db() as conn:
        row = conn.execute(
            "SELECT owner, credits FROM api_keys WHERE key_hash=?",
            (sha256_text(raw_key),),
        ).fetchone()
    return dict(row) if row else None


def plan_by_id(plan_id: str):
    for plan in PRICING["plans"]:
        if plan["id"] == plan_id:
            return plan
    return None


def _emv(field: str, value: str) -> str:
    return f"{field}{len(value):02d}{value}"


def _crc16(payload: str) -> str:
    crc = 0xFFFF
    for byte in payload.encode():
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return f"{crc:04X}"


def pix_payload(amount_brl: float, txid: str) -> str:
    """Static Pix BR Code (copia e cola). Needs SELA_PIX_KEY configured."""
    key = os.environ.get("SELA_PIX_KEY", "")
    if not key:
        return ""
    name = (os.environ.get("SELA_PIX_NAME", "SELA") or "SELA")[:25]
    city = (os.environ.get("SELA_PIX_CITY", "SAO PAULO") or "SAO PAULO")[:15]
    merchant = _emv("00", "br.gov.bcb.pix") + _emv("01", key)
    payload = (
        _emv("00", "01")
        + _emv("26", merchant)
        + _emv("52", "0000")
        + _emv("53", "986")
        + _emv("54", f"{amount_brl:.2f}")
        + _emv("58", "BR")
        + _emv("59", name)
        + _emv("60", city)
        + _emv("62", _emv("05", txid[:25]))
        + "6304"
    )
    return payload + _crc16(payload)


def create_order(plan_id: str, email: str, provider: str = "pix") -> dict:
    plan = plan_by_id(plan_id)
    if not plan or plan_id == "free":
        raise ValueError("invalid paid plan")
    if "@" not in (email or ""):
        raise ValueError("valid email required")
    if provider not in ("pix", "stripe"):
        raise ValueError("provider must be pix or stripe")
    order_id = "ord_" + uuid.uuid4().hex[:24]
    claim_token = secrets.token_urlsafe(32)
    with LOCK, db() as conn:
        conn.execute(
            """INSERT INTO orders(id, plan_id, email, amount_brl, credits, status,
               provider, claim_token_hash, created_at) VALUES(?,?,?,?,?,?,?,?,?)""",
            (order_id, plan_id, email, plan["price_brl"], plan["receipts"],
             "pending", provider, sha256_text(claim_token), int(time.time())),
        )
    result = {
        "order_id": order_id,
        "claim_token": claim_token,
        "plan": plan_id,
        "amount_brl": plan["price_brl"],
        "credits": plan["receipts"],
        "status": "pending",
        "provider": provider,
    }
    if provider == "pix":
        code = pix_payload(plan["price_brl"], order_id.replace("_", "")[:25])
        result["pix_copia_e_cola"] = code or None
        result["pix_configured"] = bool(code)
    if provider == "stripe":
        result["checkout_url"] = create_stripe_checkout(order_id, plan, email)
    return result


def create_stripe_checkout(order_id: str, plan: dict, email: str):
    secret = os.environ.get("STRIPE_SECRET_KEY", "")
    if not secret:
        return None
    base = os.environ.get("SELA_PUBLIC_URL", "http://localhost:8000").rstrip("/")
    form = {
        "mode": "payment",
        "success_url": f"{base}/checkout?order={order_id}",
        "cancel_url": f"{base}/checkout",
        "customer_email": email,
        "metadata[order_id]": order_id,
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": "brl",
        "line_items[0][price_data][unit_amount]": str(int(round(plan["price_brl"] * 100))),
        "line_items[0][price_data][product_data][name]": f"SELA {plan['id']} - {plan['receipts']} receipts",
    }
    req = urllib.request.Request(
        "https://api.stripe.com/v1/checkout/sessions",
        data=urllib.parse.urlencode(form).encode(),
        headers={"Authorization": f"Bearer {secret}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode()).get("url")


def mark_order_paid(order_id: str) -> dict:
    """Idempotent: a paid order never generates a second key."""
    with LOCK, db() as conn:
        row = conn.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
        if not row:
            raise ValueError("order not found")
        if row["status"] == "paid":
            return {"order_id": order_id, "status": "paid", "already_paid": True}
        conn.execute(
            "UPDATE orders SET status='paid', paid_at=? WHERE id=?",
            (int(time.time()), order_id),
        )
        email, credits = row["email"], row["credits"]
    api_key = create_api_key(email, credits)
    with LOCK, db() as conn:
        conn.execute("UPDATE orders SET api_key_plain=? WHERE id=?", (api_key, order_id))
    return {"order_id": order_id, "status": "paid", "already_paid": False}


def claim_order(order_id: str, claim_token: str) -> dict:
    with LOCK, db() as conn:
        row = conn.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
        if not row or not hmac.compare_digest(row["claim_token_hash"], sha256_text(claim_token or "")):
            raise ValueError("invalid order or claim token")
        if row["status"] != "paid":
            return {"order_id": order_id, "status": row["status"], "api_key": None}
        api_key = row["api_key_plain"]
        if api_key:
            conn.execute("UPDATE orders SET api_key_plain=NULL WHERE id=?", (order_id,))
    return {"order_id": order_id, "status": "paid", "api_key": api_key,
            "note": "guarde a chave agora; ela so e mostrada uma vez" if api_key else "chave ja retirada"}


def verify_stripe_signature(raw_body: bytes, header: str) -> bool:
    secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
    if not secret or not header:
        return False
    parts = dict(p.split("=", 1) for p in header.split(",") if "=" in p)
    timestamp, signature = parts.get("t", ""), parts.get("v1", "")
    if not timestamp or not signature:
        return False
    expected = hmac.new(
        secret.encode(), timestamp.encode() + b"." + raw_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


def join_waitlist(email: str, use_case: str, agent_type: str, would_pay: str) -> dict:
    if "@" not in (email or ""):
        raise ValueError("valid email required")
    with LOCK, db() as conn:
        conn.execute(
            """INSERT INTO waitlist(email, use_case, agent_type, would_pay, created_at)
               VALUES(?,?,?,?,?)
               ON CONFLICT(email) DO UPDATE SET use_case=excluded.use_case,
                 agent_type=excluded.agent_type, would_pay=excluded.would_pay""",
            (email.strip().lower(), use_case[:500], agent_type[:100],
             would_pay[:50], int(time.time())),
        )
        total = conn.execute("SELECT COUNT(*) AS n FROM waitlist").fetchone()["n"]
    return {"joined": True, "waitlist_total": total}


def waitlist_entries():
    with db() as conn:
        rows = conn.execute("SELECT * FROM waitlist ORDER BY created_at").fetchall()
    return [dict(r) for r in rows]


def create_receipt(agent_id: str, claim: str, evidence_urls, payload) -> dict:
    if not agent_id or not claim:
        raise ValueError("agent_id and claim are required")
    if not isinstance(evidence_urls, list):
        raise ValueError("evidence_urls must be a list")
    canonical_payload = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    payload_hash = sha256_text(canonical_payload)
    created_at = int(time.time())
    receipt_id = "rcpt_" + uuid.uuid4().hex
    with LOCK, db() as conn:
        last = conn.execute(
            "SELECT receipt_hash FROM receipts ORDER BY created_at DESC, rowid DESC LIMIT 1"
        ).fetchone()
        prev_hash = last["receipt_hash"] if last else "GENESIS"
        material = json.dumps(
            {
                "id": receipt_id,
                "agent_id": agent_id,
                "claim": claim,
                "evidence_urls": evidence_urls,
                "payload_hash": payload_hash,
                "prev_hash": prev_hash,
                "created_at": created_at,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        receipt_hash = sha256_text(material)
        signature = sign(receipt_hash)
        conn.execute(
            """INSERT INTO receipts
               (id, agent_id, claim, evidence_urls, payload_hash, prev_hash,
                receipt_hash, signature, created_at)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            (
                receipt_id, agent_id, claim, json.dumps(evidence_urls),
                payload_hash, prev_hash, receipt_hash, signature, created_at,
            ),
        )
    return {
        "id": receipt_id,
        "agent_id": agent_id,
        "claim": claim,
        "evidence_urls": evidence_urls,
        "payload_hash": payload_hash,
        "prev_hash": prev_hash,
        "receipt_hash": receipt_hash,
        "signature": signature,
        "created_at": created_at,
        "verify_url": f"/v1/verify/{receipt_id}",
    }


def get_receipt(receipt_id: str):
    with db() as conn:
        row = conn.execute("SELECT * FROM receipts WHERE id=?", (receipt_id,)).fetchone()
    if not row:
        return None
    data = dict(row)
    data["evidence_urls"] = json.loads(data["evidence_urls"])
    return data


def verify_receipt(receipt_id: str) -> dict:
    receipt = get_receipt(receipt_id)
    if not receipt:
        return {"valid": False, "reason": "not_found"}
    expected = sign(receipt["receipt_hash"])
    valid = hmac.compare_digest(expected, receipt["signature"])
    return {"valid": valid, "receipt": receipt}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, status, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1_000_000:
            raise ValueError("body too large")
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw.decode() or "{}")

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            return self.send_json(200, {"ok": True, "service": "sela"})
        if path == "/v1/pricing":
            return self.send_json(200, PRICING)
        if path == "/llms.txt":
            body = (ROOT / "llms.txt").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path.startswith("/v1/verify/"):
            result = verify_receipt(path.rsplit("/", 1)[-1])
            return self.send_json(200 if result["valid"] else 404, result)
        if path.startswith("/v1/receipts/"):
            receipt = get_receipt(path.rsplit("/", 1)[-1])
            if not receipt:
                return self.send_json(404, {"error": "not_found"})
            return self.send_json(200, receipt)
        if path == "/admin/waitlist":
            if self.headers.get("X-Admin-Token") != ADMIN_TOKEN:
                return self.send_json(401, {"error": "unauthorized"})
            entries = waitlist_entries()
            return self.send_json(200, {"total": len(entries), "entries": entries})
        if path == "/v1/balance":
            balance = key_balance(self.headers.get("X-API-Key", ""))
            if not balance:
                return self.send_json(401, {"error": "invalid_key"})
            return self.send_json(200, balance)
        if path in ("/", "/index.html", "/checkout"):
            page = "checkout.html" if path == "/checkout" else "index.html"
            body = (ROOT / "static" / page).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        return self.send_json(404, {"error": "not_found"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 1_000_000:
                raise ValueError("body too large")
            raw = self.rfile.read(length) if length else b"{}"
            if path == "/webhooks/stripe":
                if not verify_stripe_signature(raw, self.headers.get("Stripe-Signature", "")):
                    return self.send_json(401, {"error": "bad_signature"})
                event = json.loads(raw.decode() or "{}")
                if event.get("type") == "checkout.session.completed":
                    order_id = event.get("data", {}).get("object", {}).get("metadata", {}).get("order_id")
                    if order_id:
                        mark_order_paid(order_id)
                return self.send_json(200, {"received": True})
            data = json.loads(raw.decode() or "{}")
            if path == "/admin/keys":
                if self.headers.get("X-Admin-Token") != ADMIN_TOKEN:
                    return self.send_json(401, {"error": "unauthorized"})
                key = create_api_key(str(data.get("owner", "unknown")), int(data.get("credits", 100)))
                return self.send_json(201, {"api_key": key, "credits": int(data.get("credits", 100))})
            if path.startswith("/admin/orders/") and path.endswith("/confirm"):
                if self.headers.get("X-Admin-Token") != ADMIN_TOKEN:
                    return self.send_json(401, {"error": "unauthorized"})
                return self.send_json(200, mark_order_paid(path.split("/")[3]))
            if path == "/webhooks/payment":
                expected = os.environ.get("SELA_WEBHOOK_SECRET", "")
                if not expected or not hmac.compare_digest(
                    expected, self.headers.get("X-Webhook-Secret", "")
                ):
                    return self.send_json(401, {"error": "unauthorized"})
                if data.get("status") in ("paid", "approved"):
                    return self.send_json(200, mark_order_paid(str(data.get("order_id", ""))))
                return self.send_json(200, {"ignored": True})
            if path == "/v1/waitlist":
                return self.send_json(201, join_waitlist(
                    str(data.get("email", "")), str(data.get("use_case", "")),
                    str(data.get("agent_type", "")), str(data.get("would_pay", ""))))
            if path == "/v1/orders":
                order = create_order(
                    str(data.get("plan", "")),
                    str(data.get("email", "")),
                    str(data.get("provider", "pix")),
                )
                return self.send_json(201, order)
            if path.startswith("/v1/orders/") and path.endswith("/claim"):
                result = claim_order(path.split("/")[3], str(data.get("claim_token", "")))
                return self.send_json(200, result)
            if path == "/v1/attest":
                api_key = self.headers.get("X-API-Key", "")
                if not spend_credit(api_key):
                    return self.send_json(402, {"error": "no_credits_or_invalid_key", "pricing": PRICING})
                try:
                    receipt = create_receipt(
                        str(data.get("agent_id", "")),
                        str(data.get("claim", "")),
                        data.get("evidence_urls", []),
                        data.get("payload"),
                    )
                except Exception:
                    refund_credit(api_key)
                    raise
                return self.send_json(201, receipt)
            return self.send_json(404, {"error": "not_found"})
        except Exception as exc:
            return self.send_json(400, {"error": str(exc)})

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--create-key", metavar="OWNER", help="create an API key and exit")
    parser.add_argument("--credits", type=int, default=100)
    args = parser.parse_args()
    init_db()
    if args.create_key:
        print(create_api_key(args.create_key, args.credits))
        return
    server = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"SELA listening on http://0.0.0.0:{args.port}")
    server.serve_forever()


if __name__ == "__main__":
    main()

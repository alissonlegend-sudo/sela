import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

os.environ["SELA_DB"] = str(Path(tempfile.mkdtemp()) / "test2.db")
os.environ["SELA_SECRET"] = "test-secret"
os.environ["SELA_PIX_KEY"] = "teste@example.com"
os.environ["SELA_PIX_NAME"] = "SELA"
os.environ["SELA_PIX_CITY"] = "PELOTAS"

import app
import mcp_server


class PaymentsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()

    def test_pix_payload_crc(self):
        payload = app.pix_payload(19.90, "ord123")
        self.assertTrue(payload.startswith("000201"))
        self.assertIn("br.gov.bcb.pix", payload)
        self.assertEqual(payload[-4:], app._crc16(payload[:-4]))

    def test_order_paid_claim_once_idempotent(self):
        order = app.create_order("starter", "cliente@example.com", "pix")
        self.assertTrue(order["pix_copia_e_cola"])
        pending = app.claim_order(order["order_id"], order["claim_token"])
        self.assertIsNone(pending["api_key"])
        app.mark_order_paid(order["order_id"])
        again = app.mark_order_paid(order["order_id"])
        self.assertTrue(again["already_paid"])
        claimed = app.claim_order(order["order_id"], order["claim_token"])
        self.assertTrue(claimed["api_key"].startswith("sela_"))
        self.assertEqual(app.key_balance(claimed["api_key"])["credits"], 200)
        second = app.claim_order(order["order_id"], order["claim_token"])
        self.assertIsNone(second["api_key"])


class McpTest(unittest.TestCase):
    def test_mcp_stdio_roundtrip(self):
        key = app.create_api_key("mcp-agent", 5)
        env = dict(os.environ, SELA_API_KEY=key, SELA_DB=str(app.DB_PATH),
                   SELA_SECRET="test-secret")
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "sela_attest",
                        "arguments": {"agent_id": "mcp-agent", "claim": "via MCP"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "sela_balance", "arguments": {}}},
        ]
        proc = subprocess.run(
            [sys.executable, "mcp_server.py"],
            input="\n".join(json.dumps(r) for r in requests),
            capture_output=True, text=True, env=env,
            cwd=str(Path(__file__).parent), timeout=20,
        )
        lines = [json.loads(l) for l in proc.stdout.strip().splitlines()]
        self.assertEqual(len(lines), 4)
        tools = [t["name"] for t in lines[1]["result"]["tools"]]
        self.assertIn("sela_attest", tools)
        receipt = lines[2]["result"]["structuredContent"]
        self.assertTrue(receipt["id"].startswith("rcpt_"))
        self.assertEqual(lines[3]["result"]["structuredContent"]["credits"], 4)


if __name__ == "__main__":
    unittest.main()

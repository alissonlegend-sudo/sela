import os
import tempfile
import unittest
from pathlib import Path

os.environ["SELA_DB"] = str(Path(tempfile.mkdtemp()) / "test.db")
os.environ["SELA_SECRET"] = "test-secret"

import app


class SelaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.init_db()

    def test_key_credits_and_receipt_chain(self):
        key = app.create_api_key("agent-test", 2)
        self.assertTrue(app.spend_credit(key))
        first = app.create_receipt("agent-1", "entreguei o relatorio", ["https://example.com/a"], {"x": 1})
        second = app.create_receipt("agent-1", "entreguei a revisao", [], {"x": 2})
        self.assertEqual(second["prev_hash"], first["receipt_hash"])
        self.assertTrue(app.verify_receipt(first["id"])["valid"])
        self.assertTrue(app.verify_receipt(second["id"])["valid"])

    def test_no_credit_no_spend(self):
        self.assertFalse(app.spend_credit("sela_invalid"))


if __name__ == "__main__":
    unittest.main()

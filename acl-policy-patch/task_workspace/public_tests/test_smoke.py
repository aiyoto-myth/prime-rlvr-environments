"""Minimal public smoke tests visible to the agent."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from policy_engine import append_audit_entry, evaluate_request, verify_audit_log


class PublicSmokeTests(unittest.TestCase):
    def test_basic_allow(self) -> None:
        policy = {
            "roles": {
                "viewer": {
                    "inherits": [],
                    "rules": [
                        {"id": "allow-docs", "effect": "allow", "action": "read", "resource": "docs/*"}
                    ],
                }
            }
        }
        res = evaluate_request(policy, ["viewer"], "read", "docs/readme")
        self.assertTrue(res["allowed"])
        self.assertEqual(res["decision"], "allow")

    def test_basic_audit_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "audit.jsonl"
            append_audit_entry(log, {"action": "read", "user": "alice"})
            res = verify_audit_log(log)
            self.assertTrue(res["valid"])
            self.assertEqual(res["count"], 1)


if __name__ == "__main__":
    unittest.main()

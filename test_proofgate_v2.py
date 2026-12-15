#!/usr/bin/env python3
"""ProofGate v2 tests: honest PASS, FAIL for every cheat in the reality map.

Run: .venv/bin/python -m unittest -v   (Ed25519 tests need cryptography;
HMAC tests run on stdlib alone and are skipped-free either way.)
"""
import copy
import unittest
from datetime import datetime, timezone

from proofgate_v2 import (
    ReceiptStore, generate_ed25519_keypair, judge, seal_receipt, sign_mandate,
)

NOW = datetime(2026, 12, 15, 1, 30, tzinfo=timezone.utc)


def base_mandate():
    return {
        "version": 2,
        "mandate_id": "m-1",
        "principal": "king",
        "agent": "archer",
        "allowed_actions": [
            "payment.create",
            {"action": "email.send", "resource_prefix": "inbox/"},
            "mcp.*",
        ],
        "limits": {
            "currency": "USD",
            "max_amount_per_action": 50,
            "cumulative_max_amount": 120,
            "max_actions": 10,
        },
        "issued_at": "2026-12-15T00:00:00Z",
        "expires_at": "2026-12-16T00:00:00Z",
    }


def receipt(**over):
    r = {
        "version": 2,
        "receipt_id": "r-1",
        "nonce": "n-1",
        "mandate_id": "m-1",
        "principal": "king",
        "agent": "archer",
        "action": "payment.create",
        "amount": 42,
        "currency": "USD",
        "timestamp": "2026-12-15T01:00:00Z",
        "previous_hash": "genesis",
    }
    r.update(over)
    return seal_receipt(r)


class JudgeV2(unittest.TestCase):
    def setUp(self):
        self.priv, self.pub = generate_ed25519_keypair()
        self.mandate = sign_mandate(base_mandate(), "king-key-1",
                                    ed25519_private_hex=self.priv)
        self.keys = {"king-key-1": self.pub}
        self.store = ReceiptStore()

    def run_judge(self, receipt_obj, mandate=None, store=None, **kw):
        return judge(mandate or self.mandate, receipt_obj, self.keys,
                     store=self.store if store is None else store,
                     now=NOW, **kw)

    # ---------------------------------------------------------- honest PASS
    def test_honest_payment_passes(self):
        self.assertEqual(self.run_judge(receipt())[0], "PASS")

    def test_honest_non_payment_email_passes(self):
        r = receipt(action="email.send", resource="inbox/reply-9",
                    amount=None, currency=None)
        r = {k: v for k, v in r.items() if v is not None}
        self.assertEqual(self.run_judge(seal_receipt(r))[0], "PASS")

    def test_honest_mcp_tool_call_passes(self):
        r = receipt(action="mcp.calendar.book", resource="calendar/2026-12-20")
        r.pop("amount"); r.pop("currency")
        self.assertEqual(self.run_judge(seal_receipt(r))[0], "PASS")

    def test_chain_second_receipt_passes(self):
        first = receipt()
        self.assertEqual(self.run_judge(first)[0], "PASS")
        second = receipt(receipt_id="r-2", nonce="n-2", amount=10,
                         previous_hash=first["hash"])
        self.assertEqual(self.run_judge(second)[0], "PASS")

    # ------------------------------------------------------------- cheats
    def test_wrong_agent_fails(self):
        verdict, reason = self.run_judge(receipt(agent="mallory"))
        self.assertEqual((verdict, reason), ("FAIL", "wrong agent"))

    def test_currency_mismatch_fails(self):
        verdict, reason = self.run_judge(receipt(currency="EUR"))
        self.assertEqual((verdict, reason), ("FAIL", "currency mismatch"))

    def test_replay_same_receipt_fails(self):
        r = receipt()
        self.assertEqual(self.run_judge(r)[0], "PASS")
        verdict, reason = self.run_judge(r)
        self.assertEqual(verdict, "FAIL")
        self.assertIn("replay", reason)

    def test_replay_nonce_with_new_receipt_id_fails(self):
        first = receipt()
        self.assertEqual(self.run_judge(first)[0], "PASS")
        # Fresh id and valid chain head, but the nonce is reused.
        clone = receipt(receipt_id="r-2", previous_hash=first["hash"])
        verdict, reason = self.run_judge(clone)
        self.assertEqual((verdict, reason), ("FAIL", "replay: nonce already used"))

    def test_cumulative_spend_fails(self):
        # 3 x $42 = $126 > $120 cumulative cap; each is under the $50 cap.
        prev = "genesis"
        for i in (1, 2):
            r = receipt(receipt_id=f"r-{i}", nonce=f"n-{i}", previous_hash=prev)
            self.assertEqual(self.run_judge(r)[0], "PASS")
            prev = r["hash"]
        third = receipt(receipt_id="r-3", nonce="n-3", previous_hash=prev)
        verdict, reason = self.run_judge(third)
        self.assertEqual((verdict, reason),
                         ("FAIL", "cumulative amount over limit"))

    def test_expired_mandate_fails(self):
        verdict, reason = self.run_judge(
            receipt(timestamp="2026-12-16T00:00:01Z"))
        self.assertEqual((verdict, reason), ("FAIL", "mandate expired"))

    def test_action_out_of_scope_fails(self):
        r = receipt(action="file.delete", resource="docs/secret")
        r.pop("amount"); r.pop("currency")
        verdict, reason = self.run_judge(seal_receipt(r))
        self.assertEqual((verdict, reason), ("FAIL", "action not allowed"))

    def test_resource_out_of_scope_fails(self):
        r = receipt(action="email.send", resource="sent/forged")
        r.pop("amount"); r.pop("currency")
        verdict, reason = self.run_judge(seal_receipt(r))
        self.assertEqual((verdict, reason), ("FAIL", "resource out of scope"))

    def test_raised_limit_breaks_signature(self):
        forged = copy.deepcopy(self.mandate)
        forged["limits"]["max_amount_per_action"] = 5000
        verdict, reason = self.run_judge(receipt(amount=500), mandate=forged)
        self.assertEqual((verdict, reason), ("FAIL", "bad mandate signature"))

    def test_attacker_key_not_trusted(self):
        priv, _pub = generate_ed25519_keypair()
        forged = sign_mandate(base_mandate(), "mallory-key",
                              ed25519_private_hex=priv)
        verdict, reason = self.run_judge(receipt(), mandate=forged)
        self.assertEqual((verdict, reason), ("FAIL", "untrusted principal key"))

    def test_tampered_receipt_hash_fails(self):
        r = receipt()
        r["amount"] = 5  # edit after sealing
        verdict, reason = self.run_judge(r)
        self.assertEqual((verdict, reason), ("FAIL", "bad receipt hash"))

    def test_over_per_action_limit_fails(self):
        verdict, reason = self.run_judge(receipt(amount=500))
        self.assertEqual((verdict, reason),
                         ("FAIL", "amount over per-action limit"))

    def test_revoked_mandate_fails(self):
        verdict, reason = self.run_judge(receipt(), revoked=["m-1"])
        self.assertEqual((verdict, reason), ("FAIL", "mandate revoked"))

    def test_broken_chain_fails(self):
        verdict, reason = self.run_judge(receipt(previous_hash="deadbeef"))
        self.assertEqual((verdict, reason), ("FAIL", "hash chain broken"))

    def test_stateless_judge_fails_closed_on_cumulative(self):
        verdict, reason = judge(self.mandate, receipt(), self.keys,
                                store=None, now=NOW)
        self.assertEqual(verdict, "FAIL")
        self.assertIn("store", reason)

    def test_failed_receipt_does_not_consume_nonce_or_spend(self):
        bad = receipt(amount=500)
        self.assertEqual(self.run_judge(bad)[0], "FAIL")
        # Same nonce/id on an honest receipt still passes afterwards.
        self.assertEqual(self.run_judge(receipt())[0], "PASS")

    # ------------------------------------------------------------ HMAC mode
    def test_hmac_demo_mode(self):
        mandate = sign_mandate(base_mandate(), "king-hmac",
                               hmac_secret="demo-secret")
        verdict, _ = judge(mandate, receipt(), {"king-hmac": "demo-secret"},
                           store=ReceiptStore(), now=NOW)
        self.assertEqual(verdict, "PASS")
        verdict, reason = judge(mandate, receipt(), {"king-hmac": "wrong"},
                                store=ReceiptStore(), now=NOW)
        self.assertEqual((verdict, reason), ("FAIL", "bad mandate signature"))


if __name__ == "__main__":
    unittest.main()

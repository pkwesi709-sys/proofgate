#!/usr/bin/env python3
"""ProofGate v2 judge — universal receipts for agent actions.

Local build only (2026-12-15). Fixes the v1 flaws found in the reality map:
wrong-agent, currency mismatch, replay (receipt id + nonce), cumulative
spend, expiry as parsed time, and action/resource scope. Also binds the
principal key: the judge verifies the mandate signature against a *trusted*
key registry supplied by the verifier, never against a key the mandate
itself supplies.

Signature algorithms:
  - "ed25519"      preferred; needs the `cryptography` package.
  - "hmac-sha256"  shared-secret demo mode; stdlib only. The trusted
                   registry maps key_id -> secret string.

A receipt is only recorded in the store (nonce, spend, count, chain head)
when it PASSes, so a rejected cheat cannot poison cumulative totals.
"""
import argparse
import hashlib
import hmac
import json
import math
import os
import sys
from datetime import datetime, timezone

VERSION = 2
PAYMENT_ACTIONS = {"payment.create", "payment.send", "payment.capture"}


# ---------------------------------------------------------------- utilities
def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def receipt_hash(receipt) -> str:
    body = {k: v for k, v in receipt.items() if k != "hash"}
    return hashlib.sha256(canonical(body)).hexdigest()


def seal_receipt(receipt) -> dict:
    receipt = dict(receipt)
    receipt.pop("hash", None)
    receipt["hash"] = receipt_hash(receipt)
    return receipt


def parse_time(value):
    """Parse an ISO-8601 timestamp to an aware datetime, or None."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and math.isfinite(value)


# ------------------------------------------------------------------- signing
def generate_ed25519_keypair():
    """Return (private_key_hex, public_key_hex). Demo/test helper."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    ).hex()
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    return priv, pub


def sign_mandate(mandate, key_id, *, ed25519_private_hex=None, hmac_secret=None):
    mandate = dict(mandate)
    mandate["principal_key_id"] = key_id
    mandate.pop("signature", None)
    mandate.pop("signature_alg", None)
    if ed25519_private_hex:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(ed25519_private_hex))
        mandate["signature_alg"] = "ed25519"
        mandate["signature"] = key.sign(canonical(mandate)).hex()
    elif hmac_secret:
        mandate["signature_alg"] = "hmac-sha256"
        mandate["signature"] = hmac.new(
            hmac_secret.encode(), canonical(mandate), hashlib.sha256
        ).hexdigest()
    else:
        raise ValueError("supply ed25519_private_hex or hmac_secret")
    return mandate


def _verify_mandate_signature(mandate, trusted_keys):
    """Return (ok, reason). trusted_keys: {key_id: pubkey_hex | secret}."""
    key_id = mandate.get("principal_key_id")
    if not key_id or key_id not in trusted_keys:
        return False, "untrusted principal key"
    alg = mandate.get("signature_alg")
    sig = mandate.get("signature", "")
    body = {k: v for k, v in mandate.items() if k not in ("signature",)}
    # signature_alg is part of the signed body (set before signing).
    try:
        if alg == "ed25519":
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            from cryptography.exceptions import InvalidSignature
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_keys[key_id]))
            try:
                pub.verify(bytes.fromhex(sig), canonical(body))
            except (InvalidSignature, ValueError):
                return False, "bad mandate signature"
            return True, ""
        if alg == "hmac-sha256":
            expected = hmac.new(
                str(trusted_keys[key_id]).encode(), canonical(body), hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(expected, sig):
                return False, "bad mandate signature"
            return True, ""
    except ImportError:
        return False, "ed25519 verify unavailable (install cryptography)"
    return False, "unknown signature algorithm"


# --------------------------------------------------------------------- store
class ReceiptStore:
    """Replay + cumulative state. In-memory, optionally JSON-persisted."""

    def __init__(self, path=None):
        self.path = path
        self.seen_receipt_ids = set()
        self.seen_nonces = set()
        self.spent_by_mandate = {}          # mandate_id -> total amount
        self.spent_by_mandate_action = {}   # "mandate|action" -> total
        self.count_by_mandate = {}          # mandate_id -> PASS count
        self.last_hash_by_mandate = {}      # mandate_id -> chain head hash
        if path and os.path.exists(path):
            with open(path) as fh:
                data = json.load(fh)
            self.seen_receipt_ids = set(data.get("seen_receipt_ids", []))
            self.seen_nonces = set(data.get("seen_nonces", []))
            self.spent_by_mandate = data.get("spent_by_mandate", {})
            self.spent_by_mandate_action = data.get("spent_by_mandate_action", {})
            self.count_by_mandate = data.get("count_by_mandate", {})
            self.last_hash_by_mandate = data.get("last_hash_by_mandate", {})

    def save(self):
        if not self.path:
            return
        data = {
            "seen_receipt_ids": sorted(self.seen_receipt_ids),
            "seen_nonces": sorted(self.seen_nonces),
            "spent_by_mandate": self.spent_by_mandate,
            "spent_by_mandate_action": self.spent_by_mandate_action,
            "count_by_mandate": self.count_by_mandate,
            "last_hash_by_mandate": self.last_hash_by_mandate,
        }
        tmp = self.path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        os.replace(tmp, self.path)

    def record(self, receipt):
        mid = receipt["mandate_id"]
        self.seen_receipt_ids.add(receipt["receipt_id"])
        self.seen_nonces.add(receipt["nonce"])
        amount = receipt.get("amount") or 0
        self.spent_by_mandate[mid] = self.spent_by_mandate.get(mid, 0) + amount
        key = f"{mid}|{receipt['action']}"
        self.spent_by_mandate_action[key] = \
            self.spent_by_mandate_action.get(key, 0) + amount
        self.count_by_mandate[mid] = self.count_by_mandate.get(mid, 0) + 1
        self.last_hash_by_mandate[mid] = receipt["hash"]
        self.save()


# --------------------------------------------------------------------- judge
def _action_rule(mandate, action):
    """Return the scope rule dict for `action`, or None if not allowed.

    allowed_actions entries are either "email.send", a prefix wildcard
    "mcp.*" (only when the principal wrote it explicitly), or a dict
    {"action": ..., "resource_prefix": ..., "max_amount": ...,
     "cumulative_max_amount": ..., "currency": ...}.
    """
    for entry in mandate.get("allowed_actions", []):
        if isinstance(entry, str):
            if entry == action:
                return {}
            if entry.endswith(".*") and action.startswith(entry[:-1]):
                return {}
        elif isinstance(entry, dict):
            pattern = entry.get("action", "")
            if pattern == action:
                return entry
            if pattern.endswith(".*") and action.startswith(pattern[:-1]):
                return entry
    return None


def judge(mandate, receipt, trusted_keys, store=None, revoked=None, now=None):
    """Return (verdict, reason). verdict is "PASS" or "FAIL".

    trusted_keys: {principal_key_id: ed25519_pubkey_hex | hmac_secret}
    store: ReceiptStore for replay/cumulative checks. Without a store those
           checks cannot run, so v2 mandates FAIL closed if the mandate sets
           a cumulative cap or max_actions and no store is supplied.
    revoked: iterable of revoked mandate_ids and/or principal_key_ids.
    now: optional aware datetime; receipts dated >5 min in the future FAIL.
    """
    def fail(reason):
        return "FAIL", reason

    # -- schema ------------------------------------------------------------
    if mandate.get("version") != VERSION or receipt.get("version") != VERSION:
        return fail("unsupported version")
    for field in ("mandate_id", "principal", "agent", "allowed_actions",
                  "issued_at", "expires_at"):
        if field not in mandate:
            return fail(f"mandate missing {field}")
    for field in ("receipt_id", "nonce", "mandate_id", "agent", "action",
                  "timestamp", "previous_hash", "hash"):
        if field not in receipt:
            return fail(f"receipt missing {field}")

    limits = mandate.get("limits", {}) or {}

    # -- principal key binding + signature ---------------------------------
    ok, reason = _verify_mandate_signature(mandate, trusted_keys)
    if not ok:
        return fail(reason)

    # -- revocation ---------------------------------------------------------
    revoked = set(revoked or [])
    if mandate["mandate_id"] in revoked or mandate.get("principal_key_id") in revoked:
        return fail("mandate revoked")

    # -- receipt integrity ---------------------------------------------------
    if receipt["hash"] != receipt_hash(receipt):
        return fail("bad receipt hash")

    # -- binding: mandate / agent / principal --------------------------------
    if receipt["mandate_id"] != mandate["mandate_id"]:
        return fail("mandate mismatch")
    if receipt["agent"] != mandate["agent"]:
        return fail("wrong agent")
    if "principal" in receipt and receipt["principal"] != mandate["principal"]:
        return fail("wrong principal")

    # -- time: parsed, inside [issued_at, expires_at) ------------------------
    issued = parse_time(mandate["issued_at"])
    expires = parse_time(mandate["expires_at"])
    acted = parse_time(receipt["timestamp"])
    if issued is None or expires is None or acted is None:
        return fail("unparseable timestamp")
    if acted < issued:
        return fail("receipt before mandate issued")
    if acted >= expires:
        return fail("mandate expired")
    if now is not None and (acted - now).total_seconds() > 300:
        return fail("receipt dated in the future")

    # -- action + resource scope ----------------------------------------------
    rule = _action_rule(mandate, receipt["action"])
    if rule is None:
        return fail("action not allowed")
    prefix = rule.get("resource_prefix")
    if prefix is not None:
        resource = receipt.get("resource", "")
        if not isinstance(resource, str) or not resource.startswith(prefix):
            return fail("resource out of scope")

    # -- amount / currency ------------------------------------------------------
    amount = receipt.get("amount")
    currency = receipt.get("currency")
    mandate_currency = rule.get("currency") or limits.get("currency")
    if receipt["action"] in PAYMENT_ACTIONS and amount is None:
        return fail("payment receipt missing amount")
    if amount is not None:
        if not _is_number(amount) or amount < 0:
            return fail("invalid amount")
        if receipt["action"] in PAYMENT_ACTIONS and amount == 0:
            return fail("invalid amount")
        if not currency:
            return fail("missing currency")
        if mandate_currency and currency != mandate_currency:
            return fail("currency mismatch")
        per_action_cap = rule.get("max_amount", limits.get("max_amount_per_action"))
        if per_action_cap is not None and amount > per_action_cap:
            return fail("amount over per-action limit")

    # -- replay + cumulative (stateful) ------------------------------------------
    cumulative_cap = limits.get("cumulative_max_amount")
    action_cumulative_cap = rule.get("cumulative_max_amount")
    max_actions = limits.get("max_actions")
    if store is None:
        if cumulative_cap is not None or action_cumulative_cap is not None \
                or max_actions is not None:
            return fail("stateful limits require a receipt store")
    else:
        if receipt["receipt_id"] in store.seen_receipt_ids:
            return fail("replay: receipt id already judged")
        if receipt["nonce"] in store.seen_nonces:
            return fail("replay: nonce already used")
        mid = mandate["mandate_id"]
        head = store.last_hash_by_mandate.get(mid)
        if head is not None and receipt["previous_hash"] != head:
            return fail("hash chain broken")
        if head is None and receipt["previous_hash"] != "genesis":
            return fail("hash chain broken")
        if max_actions is not None \
                and store.count_by_mandate.get(mid, 0) + 1 > max_actions:
            return fail("action count over limit")
        if amount:
            if cumulative_cap is not None and \
                    store.spent_by_mandate.get(mid, 0) + amount > cumulative_cap:
                return fail("cumulative amount over limit")
            if action_cumulative_cap is not None:
                key = f"{mid}|{receipt['action']}"
                if store.spent_by_mandate_action.get(key, 0) + amount \
                        > action_cumulative_cap:
                    return fail("cumulative amount over action limit")

    if store is not None:
        store.record(receipt)
    return "PASS", "inside permission"


# ----------------------------------------------------------------------- CLI
def main(argv=None):
    parser = argparse.ArgumentParser(description="ProofGate v2 judge")
    parser.add_argument("mandate")
    parser.add_argument("receipt")
    parser.add_argument("--keys", required=True,
                        help="JSON file: {principal_key_id: pubkey_hex|secret}")
    parser.add_argument("--store", help="JSON receipt store (replay/cumulative)")
    parser.add_argument("--revoked", help="comma-separated revoked ids")
    args = parser.parse_args(argv)

    with open(args.mandate) as fh:
        mandate = json.load(fh)
    with open(args.receipt) as fh:
        receipt = json.load(fh)
    with open(args.keys) as fh:
        trusted_keys = json.load(fh)
    store = ReceiptStore(args.store) if args.store else None
    revoked = args.revoked.split(",") if args.revoked else None
    verdict, reason = judge(mandate, receipt, trusted_keys, store=store,
                            revoked=revoked, now=datetime.now(timezone.utc))
    print(f"{verdict} - {reason}")
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

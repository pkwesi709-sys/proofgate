# ProofGate

Receipts for AI agents. Prove what an agent was allowed to do, what it did, and whether it stayed inside permission.

## Problem
AI agents will spend money, send messages, delete data, book services and sign forms.
When something goes wrong, nobody can prove permission or replay the action.

## Idea
1. Mandate: user signs permission with limits, scope and expiry.
2. Receipt: agent action is hash-chained with time, actor, action and result.
3. Replay judge: anyone can verify mandate + receipt and get PASS or FAIL.

No file storage. No vendor trust. Open format, open verifier.

## Status
v1 demo by King Sarfo Kwarteng and Archer Grey, 2026-12-14. Rough and open for feedback, especially on mandate limits and receipt fields.

## Quickstart

```bash
python3 verifier.py examples/mandate.json examples/receipt-pass.json
# PASS - inside permission

python3 verifier.py examples/mandate.json examples/receipt-fail.json
# FAIL - amount over limit
```

## Tamper rule
Demo fields are editable on purpose. Real mandates are signed and receipts hash-chained; editing amount, action, expiry or limits breaks signature/hash and Judge returns FAIL.

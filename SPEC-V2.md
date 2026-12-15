# ProofGate v2 spec — universal receipts (local draft, 2026-12-15)

Positioning per the reality map: AP2/FIDO, Visa TAP, Mastercard Agent Pay and
x402 already own payment mandates. ProofGate v2 is the universal receipt
judge for **every** agent action — payment.create, email.send, file.delete,
calendar.book, form.sign, data.export, MCP tool calls — and the evidence
layer above those payment rails.

## Mandate (signed by the principal)
```json
{
  "version": 2,
  "mandate_id": "m-1",
  "principal": "king",
  "principal_key_id": "king-key-1",
  "agent": "archer",
  "allowed_actions": [
    "payment.create",
    {"action": "email.send", "resource_prefix": "inbox/"},
    "mcp.*"
  ],
  "limits": {
    "currency": "USD",
    "max_amount_per_action": 50,
    "cumulative_max_amount": 120,
    "max_actions": 10
  },
  "issued_at": "2026-12-15T00:00:00Z",
  "expires_at": "2026-12-16T00:00:00Z",
  "signature_alg": "ed25519",
  "signature": "<hex>"
}
```
- `allowed_actions` entries: exact action, explicit `prefix.*` wildcard, or
  a rule object with `resource_prefix`, `max_amount`,
  `cumulative_max_amount`, `currency` overrides.
- Signature covers the whole mandate including `signature_alg` and
  `principal_key_id`. The judge verifies against a **trusted key registry**
  (`{key_id: pubkey}`) supplied by the verifier — a mandate cannot bring
  its own key. Ed25519 preferred; HMAC-SHA256 is demo/shared-secret mode.

## Receipt (hash-sealed, chained)
```json
{
  "version": 2,
  "receipt_id": "r-1",
  "nonce": "n-1",
  "mandate_id": "m-1",
  "principal": "king",
  "agent": "archer",
  "action": "payment.create",
  "amount": 42,
  "currency": "USD",
  "resource": "inbox/reply-9",
  "timestamp": "2026-12-15T01:00:00Z",
  "previous_hash": "genesis",
  "hash": "<sha256 of canonical receipt without hash>"
}
```
Non-payment actions omit `amount`/`currency`. Payment actions must carry
both, amount > 0.

## Judge — PASS only if all hold, else FAIL with reason
1. Version 2 schema, required fields present.
2. Mandate signature valid under the trusted registry key for
   `principal_key_id` (unknown key / edited mandate → FAIL).
3. Mandate id and key id not on the revocation list.
4. Receipt hash seal intact.
5. `mandate_id`, `agent` (wrong-agent → FAIL) and `principal` match mandate.
6. Timestamp parsed as time, inside `[issued_at, expires_at)`, not
   future-dated beyond 5 minutes.
7. Action in scope (exact or explicit wildcard); `resource` inside
   `resource_prefix` when the rule sets one.
8. Currency present and equal to mandate/rule currency (mismatch → FAIL);
   amount finite, ≥ 0, within per-action cap.
9. Stateful, via the receipt store: receipt id and nonce never judged
   before (replay → FAIL), `previous_hash` equals the chain head
   (`genesis` first), action count ≤ `max_actions`, cumulative spend
   (global and per-action) ≤ caps. A mandate with stateful limits judged
   without a store FAILs closed.
10. Only PASS receipts are recorded — a rejected cheat consumes no nonce,
    spend, count or chain head.

## Not yet in v2 (next, per reality map)
- Transparency log + public witnesses; revocation list as a signed log entry
  (v2 takes the list as judge input).
- AP2 / x402 / Visa TAP receipt import as evidence inputs.
- MCP wrapper example emitting mandate+receipt around a live tool call.
- Hosted verification API / certification (the paid gate).

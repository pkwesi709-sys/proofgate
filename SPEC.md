# ProofGate v0 Spec

## Mandate
{
  "mandate_id": "uuid",
  "principal": "user-id-or-public-key",
  "agent": "agent-id",
  "allowed_actions": ["payment.create", "email.send"],
  "limits": {"max_amount_usd": 50, "currency": "USD"},
  "expires_at": "2026-12-15T00:00:00Z",
  "signature": "principal-signature"
}

## Receipt
{
  "receipt_id": "uuid",
  "mandate_id": "uuid",
  "agent": "agent-id",
  "action": "payment.create",
  "amount_usd": 42,
  "timestamp": "2026-12-14T22:00:00Z",
  "previous_hash": "sha256:...",
  "hash": "sha256:..."
}

## Judge
PASS if action allowed, amount within limit, timestamp before expiry, hash chain valid.
FAIL otherwise, with reason.

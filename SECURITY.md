# ProofGate Security Model

Goal: make cheating detectable even by smart models, hackers, insiders and governments.

1. Signed mandates: Ed25519 user key, hardware/passkey where possible. Agent never holds user private key.
2. Hash-chained receipts: SHA-256 previous_hash, any edit breaks chain.
3. Transparency log: append-only Merkle tree, public witnesses, gossip between logs.
4. Timestamp anchors: periodic root hash anchored to multiple public chains / RFC3161 TSA.
5. Replay judge: deterministic open verifier, no vendor trust.
6. Revocation: signed revoke list in log, expiry short by default.
7. Separation: principal signs, agent acts, log witnesses, judge verifies. No single party can rewrite history alone.
8. Post-quantum path: hybrid Ed25519 + ML-DSA signatures when libraries mature.

Limit: cryptography cannot stop coercion, stolen keys, or a government banning the log. It makes silent rewriting detectable.

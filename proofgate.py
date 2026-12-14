#!/usr/bin/env python3
import hashlib, hmac, json
def canonical(obj): return json.dumps(obj, sort_keys=True, separators=(",",":")).encode()
def sign(obj, secret): return hmac.new(secret.encode(), canonical(obj), hashlib.sha256).hexdigest()
def verify_signature(obj, secret, sig): return hmac.compare_digest(sign(obj, secret), sig)
def receipt_hash(receipt):
    copy=dict(receipt); copy.pop("hash",None); return hashlib.sha256(canonical(copy)).hexdigest()
def judge(mandate, receipt, secret=None):
    if secret and not verify_signature({k:v for k,v in mandate.items() if k!="signature"}, secret, mandate.get("signature","")):
        return "FAIL","bad mandate signature"
    if receipt.get("hash") and receipt["hash"] != receipt_hash(receipt):
        return "FAIL","bad receipt hash"
    if receipt.get("mandate_id") != mandate.get("mandate_id"): return "FAIL","mandate mismatch"
    if receipt.get("action") not in mandate.get("allowed_actions",[]): return "FAIL","action not allowed"
    limit=mandate.get("limits",{}).get("max_amount_usd")
    if limit is not None and receipt.get("amount_usd",0)>limit: return "FAIL","amount over limit"
    if receipt.get("timestamp","")>mandate.get("expires_at",""): return "FAIL","mandate expired"
    return "PASS","inside permission"

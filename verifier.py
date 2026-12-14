#!/usr/bin/env python3
import json, sys
def judge(mandate, receipt):
    if receipt.get("mandate_id") != mandate.get("mandate_id"):
        return "FAIL", "mandate mismatch"
    if receipt.get("action") not in mandate.get("allowed_actions", []):
        return "FAIL", "action not allowed"
    limit = mandate.get("limits", {}).get("max_amount_usd")
    if limit is not None and receipt.get("amount_usd", 0) > limit:
        return "FAIL", "amount over limit"
    if receipt.get("timestamp", "") > mandate.get("expires_at", ""):
        return "FAIL", "mandate expired"
    return "PASS", "inside permission"
if __name__ == "__main__":
    mandate = json.load(open(sys.argv[1]))
    receipt = json.load(open(sys.argv[2]))
    print(judge(mandate, receipt)[0], "-", judge(mandate, receipt)[1])

#!/usr/bin/env python3
"""Prepare one lab instance: a role that hides Opportunity.amount, a user with that role,
and an opportunity whose amount is changed once. Usage: setup.py http://127.0.0.1:9584
Prints the opportunity id. Standard library only."""
import base64, json, sys, urllib.request, urllib.error

BASE = sys.argv[1].rstrip("/") + "/api/v1/"
ADMIN = "Basic " + base64.b64encode(b"admin:lab-admin-pw").decode()

def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": ADMIN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return json.loads(r.read() or "null")
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{method} {path} -> {e.code} {e.headers.get('X-Status-Reason')}")

role = call("POST", "Role", {
    "name": "Limited",
    "data": {"Opportunity": {"create": "no", "read": "all", "edit": "no", "delete": "no", "stream": "all"}},
    "fieldData": {"Opportunity": {"amount": {"read": "no", "edit": "no"}}},
})
call("POST", "User", {"userName": "ua", "lastName": "A", "type": "regular", "isActive": True,
                      "password": "lab-ua-pw-1A", "passwordConfirm": "lab-ua-pw-1A", "rolesIds": [role["id"]]})
opp = call("POST", "Opportunity", {"name": "Stream Probe Deal", "stage": "Prospecting", "amount": 50000,
                                   "amountCurrency": "USD", "probability": 10, "closeDate": "2027-01-31"})
call("PUT", "Opportunity/" + opp["id"], {"amount": 73000})
print(opp["id"])

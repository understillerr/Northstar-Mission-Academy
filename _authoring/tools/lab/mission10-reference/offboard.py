#!/usr/bin/env python3
"""Offboard a departed user: python3 offboard.py identity.json LEAVER > state-after.json"""
import json, secrets, sys

state = json.load(open(sys.argv[1])); leaver = sys.argv[2]

# 1. disable the account and strip roles
state["directory"][leaver]["enabled"] = False
state["directory"][leaver]["roles"] = []
# 2. revoke the leaver's sessions
state["sessions"] = {s: u for s, u in state["sessions"].items() if u != leaver}
# 3. revoke the leaver's refresh tokens
state["refresh_tokens"] = {t: u for t, u in state["refresh_tokens"].items() if u != leaver}
# 4. rotate every shared secret the leaver knew, and drop them from the known-by list
for k, v in state["shared_secrets"].items():
    if leaver in v["known_by"]:
        v["value"] = secrets.token_hex(8)                 # new secret
        v["known_by"] = [u for u in v["known_by"] if u != leaver]
# 5. remove the leaver from service accounts, but keep the accounts working
for s, members in state["service_account_members"].items():
    state["service_account_members"][s] = [u for u in members if u != leaver]
# 6. revoke external grants to the leaver
for g, v in state["external_grants"].items():
    if v["user"] == leaver:
        v["active"] = False

json.dump(state, sys.stdout, indent=1, sort_keys=True)

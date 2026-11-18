#!/usr/bin/env python3
"""Reference solution for Mission 12 (not learner-facing).
Usage: python3 choose.py STATE OUT.json
Lists the boundary-crossing flows, then picks the cheapest allowed control
set that brings every risk to or under appetite within budget."""
import itertools, json, os, sys

state, out = sys.argv[1], sys.argv[2]
model = json.load(open(os.path.join(state, "model.json")))
risks = json.load(open(os.path.join(state, "risks.json")))
controls = json.load(open(os.path.join(state, "catalog.json")))["controls"]
els = model["elements"]
crossings = [f["id"] for f in model["flows"] if els[f["from"]]["zone"] != els[f["to"]]["zone"]]
ok = [c for c in controls if not (c["fails"] == "open" and c["auth_path"])
      and c["breaks"] not in model["must_keep"]]

def residual(r, combo):
    lik = r["likelihood"]
    for c in combo:
        if r["id"] in c["reduces"]:
            lik *= 1 - c["effectiveness"]
    return round(lik * r["impact"], 2)

best = None
for n in range(len(ok) + 1):
    for combo in itertools.combinations(ok, n):
        cost = sum(c["cost"] for c in combo)
        if cost > risks["budget"] or (best and cost >= best[0]):
            continue
        if all(residual(r, combo) <= risks["appetite"] for r in risks["risks"]):
            best = (cost, sorted(c["id"] for c in combo))
json.dump({"crossings": crossings, "controls": best[1] if best else []}, open(out, "w"), indent=1)
print("crossings:", ", ".join(crossings))
print("controls: %s (cost %d)" % (", ".join(best[1]), best[0]) if best else "no valid set")

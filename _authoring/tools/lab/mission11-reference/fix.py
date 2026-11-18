#!/usr/bin/env python3
"""Reference solution for Mission 11 (course authors only).
Repeatedly take the shortest remaining path from any standard user to Tier 0
and remove the removable (not must_keep) edge on it that is nearest to Tier 0.
usage: python3 fix.py state/ad.json fixes.json"""
import json, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from mission11 import shortest, fmt  # copy setup-mission-11.py to mission11.py next to this folder
env = json.load(open(sys.argv[1])); keep = env["must_keep"]; edges = [list(e) for e in env["edges"]]
removed, targets = [], set(env["targets"])
while True:
    found = [p for p in (shortest(u, edges, targets) for u in env["start"]) if p]
    if not found: break
    p = min(found, key=len)
    hops = [[p[i - 1], p[i], p[i + 1]] for i in range(1, len(p), 2)]
    e = next(h for h in reversed(hops) if h not in keep)
    print(f"path {fmt(p)}\n  remove {e[0]} {e[1]} {e[2]}: {env['fix_hint'][e[1]]}")
    edges.remove(e); removed.append(e)
json.dump({"remove": removed}, open(sys.argv[2], "w"), indent=1)
print(f"wrote {sys.argv[2]} with {len(removed)} removals")

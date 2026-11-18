#!/usr/bin/env python3
"""Mission 13 reference solution (not learner-facing).
Usage: plan.py STATE_DIR > answer.json
Imports the rules from mission13.py (copy setup-mission-13.py to mission13.py beside this folder)."""
import itertools, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import mission13 as m

d = sys.argv[1]
services, fixes, sc = m.load(d)
deps = {s['name']: s['depends_on'] for s in services}
order, done = [], set()
while len(order) < len(deps):
    for n in sorted(deps):
        if n not in done and all(x in done for x in deps[n]):
            order.append(n); done.add(n)
rpo, rto, _ = m.evaluate(m.apply(services, fixes, ()))
best = None
ids = [f['id'] for f in fixes]
for k in range(len(ids) + 1):
    for combo in itertools.combinations(ids, k):
        c = m.cost_of(fixes, combo)
        if c > sc['budget'] or (best and c >= best[0]):
            continue
        _, _, probs = m.evaluate(m.apply(services, fixes, combo))
        if not any(probs.values()):
            best = (c, list(combo))
print(json.dumps({'order': order, 'rpo_hours': rpo, 'rto_hours': rto,
                  'unprotected': sorted(n for n, v in rpo.items() if v is None),
                  'fixes': best[1] if best else []}, indent=1))

#!/usr/bin/env python3
"""Mission 11 generator, path finder and checker (stdlib only).

  python3 mission11.py make  --seed 7788 --out state
  python3 mission11.py paths state/ad.json [--fixes state/fixes.json]
  python3 mission11.py check state state/fixes.json

`make` writes state/ad.json: Northstar's directory as an attack graph (nodes and
edges, in the style of BloodHound), the standard users an attacker might phish
(`start`), the Tier 0 targets, and `must_keep`: edges the business needs.
`paths` prints each standard user's shortest path to Tier 0. `check` applies the
edges listed in fixes.json ({"remove": [[from, type, to], ...]}) and grades:
no standard user may reach Tier 0, no must_keep edge may be removed, and each
removed edge (replayed in file order) must have been on a path from a standard
user to Tier 0 just before it was removed, so decoys and redundant fixes fail.
Everything is a lab model; nothing touches a real directory.
"""
import argparse, json, os, random, sys
from collections import deque

FIX_HINT = {"CanKerberoast": "make the account a gMSA (or a long random password + AES only)",
            "CanASREPRoast": "require Kerberos pre-authentication",
            "HasSession": "stop that admin signing in there (tier rule); log off and reset",
            "AdminTo": "remove the local admin right / give the machine to the right tier",
            "GenericWrite": "remove the ACE", "GenericAll": "remove the ACE", "AddMember": "remove the ACE",
            "ForceChangePassword": "remove the reset delegation on that account",
            "MemberOf": "remove the group membership / nesting", "CanRDP": "remove the RDP right"}

def make(seed, out):
    r = random.Random(seed)
    staff = r.sample(["jlee", "kpatel", "pwalsh", "mrossi", "tnguyen", "abrown", "sokafor", "lchen"], 6)
    analysts, helpdesk = staff[:3], staff[3:5]
    t0, t1 = "jdoe-t0", "rsingh-t1"
    svc = r.choice(["svc-sql", "svc-report", "svc-crm"]); sqlhost = svc.replace("svc-", "") + "01"
    shared = r.choice(["ws-0177", "ws-0203", "kiosk-02"]); legacy = r.choice(["scanner-old", "svc-fax", "copier-svc"])
    E, keep = [], []
    def edge(a, t, b, must=False):
        E.append([a, t, b]); (keep.append([a, t, b]) if must else None)
    for u in staff: edge(u, "MemberOf", "Domain Users", True)
    for u in analysts: edge(u, "MemberOf", "GG-Analysts", True)
    for u in helpdesk: edge(u, "MemberOf", "GG-Helpdesk", True)
    for u in staff: edge("GG-Helpdesk", "ForceChangePassword", u, True)          # intended delegation
    edge(t0, "MemberOf", "Domain Admins", True); edge(t1, "MemberOf", "Tier1-Admins", True)
    edge("dc01", "DCSync", "ad.lab.test", True); edge("sync01", "DCSync", "ad.lab.test", True)
    edge("Domain Admins", "AdminTo", "dc01", True); edge("Tier1-Admins", "AdminTo", "fs01", True)
    edge(svc, "AdminTo", sqlhost, True); edge("Domain Users", "CanRDP", shared, True)
    # family A: Kerberoast -> admin of a server where a Tier 0 admin left a session
    edge("Domain Users", "CanKerberoast", svc); edge(sqlhost, "HasSession", t0)
    # family B: shared PC -> Tier 1 session -> Tier 1 admins run the (Tier 0) sync server
    edge(shared, "HasSession", t1); edge("Tier1-Admins", "AdminTo", "sync01")
    # family C: helpdesk reset delegation also covers a Tier 0 account; analysts can edit helpdesk
    edge("GG-Helpdesk", "ForceChangePassword", t0); edge("GG-Analysts", "GenericWrite", "GG-Helpdesk")
    # family D (some seeds): AS-REP roastable legacy account nested into a server-admin group with DC rights
    if r.random() < 0.6:
        edge("Domain Users", "CanASREPRoast", legacy); edge(legacy, "MemberOf", "GG-Server-Ops")
        edge("GG-Server-Ops", "AdminTo", "dc01")
    # extra nesting on some seeds lengthens a path
    if r.random() < 0.5:
        E.remove(["Tier1-Admins", "AdminTo", "sync01"]); edge("Tier1-Admins", "MemberOf", "GG-Infra")
        edge("GG-Infra", "AdminTo", "sync01")
    # decoys: look bad, lead nowhere near Tier 0
    edge("GG-Analysts", "GenericAll", "All-Staff-Mail"); edge("Domain Users", "AdminTo", "kiosk-lobby")
    r.shuffle(E)
    env = {"seed": seed, "start": sorted(staff), "targets": ["Domain Admins", "ad.lab.test"],
           "edges": E, "must_keep": sorted(keep), "fix_hint": FIX_HINT}
    os.makedirs(out, exist_ok=True)
    json.dump(env, open(os.path.join(out, "ad.json"), "w"), indent=1)
    print(f"wrote {out}/ad.json | {len(staff)} standard users, {len(E)} edges, {len(keep)} must_keep")

def load_env(envfile):
    try:
        with open(envfile) as f: return json.load(f)
    except (OSError, ValueError) as e:
        sys.exit(f"cannot read {envfile}: {e}\n(stand in ~/mission-11 and run make first)")

def load_fixes(fixfile):
    """Return the edges listed in fixes.json, or raise ValueError with a plain message."""
    with open(fixfile) as f: fixes = json.load(f)
    if not isinstance(fixes, dict) or not isinstance(fixes.get("remove"), list):
        raise ValueError('expected one JSON object with a "remove" list: {"remove": [["from", "Type", "to"]]}')
    for x in fixes["remove"]:
        if not (isinstance(x, list) and len(x) == 3 and all(isinstance(v, str) for v in x)):
            raise ValueError(f'each edge must be a list of three strings ["from", "Type", "to"], not {json.dumps(x)}')
    return fixes["remove"]

def apply(env, rm):
    return [e for e in env["edges"] if e not in rm]

def shortest(start, edges, targets):
    q, seen = deque([[start]]), {start}
    while q:
        p = q.popleft()
        if p[-1] in targets: return p
        for a, t, b in edges:
            if a == p[-1] and b not in seen: seen.add(b); q.append(p + [t, b])
    return None

def fmt(p): return " ".join(x if i % 2 == 0 else f"-{x}->" for i, x in enumerate(p)) + f"  ({len(p)//2} hops)"

def paths(envfile, fixfile):
    env = load_env(envfile)
    try: rm = load_fixes(fixfile) if fixfile else []
    except (OSError, ValueError) as e: sys.exit(f"cannot use {fixfile}: {e}")
    for x in rm:
        if x not in env["edges"]: print(f"WARNING no such edge (check spelling and case): {x[0]} -{x[1]}-> {x[2]}")
    edges = apply(env, rm); n = 0
    for u in env["start"]:
        p = shortest(u, edges, set(env["targets"]))
        if p: n += 1
        print(f"{u:8} " + (fmt(p) if p else "no path to Tier 0"))
    print(f"-- {n} of {len(env['start'])} standard users can reach Tier 0" + (f" ({len(rm)} edge(s) removed)" if rm else ""))

def reach(nodes, pairs):
    seen, todo = set(nodes), list(nodes)
    while todo:
        n = todo.pop()
        for x, y in pairs:
            if x == n and y not in seen: seen.add(y); todo.append(y)
    return seen

def check(statedir, fixfile):
    env = load_env(os.path.join(statedir, "ad.json"))
    try: rm = load_fixes(fixfile)
    except (OSError, ValueError) as e: print(f"FAIL cannot use {fixfile}: {e}"); return 1
    edges = apply(env, rm); ok = True
    def chk(c, m):
        nonlocal ok; ok = ok and c; print(f"{'PASS' if c else 'FAIL'} {m}")
    unknown = [x for x in rm if x not in env["edges"]]
    chk(not unknown, "every removed edge exists" + (f" (not found: {unknown})" if unknown else ""))
    broke = [x for x in rm if x in env["must_keep"]]
    chk(not broke, "no business-required (must_keep) edge removed" + (f" (removed: {broke})" if broke else ""))
    live = [list(e) for e in env["edges"]]          # replay the fixes in file order
    for x in rm:
        if x not in live: continue
        fwd = reach(env["start"], [(a, b) for a, t, b in live])
        back = reach(env["targets"], [(b, a) for a, t, b in live])
        if x[0] not in fwd or x[2] not in back:
            chk(False, f"removed {x[0]} -{x[1]}-> {x[2]}, which was on no path to Tier 0"
                       " (a decoy, or an earlier fix had already cut it off)")
        live.remove(x)
    for u in env["start"]:
        p = shortest(u, edges, set(env["targets"]))
        chk(p is None, f"{u} has no path to Tier 0" + (f"  [still: {fmt(p)}]" if p else ""))
    print(f"INFO removed {len(rm)} edge(s)")
    print("ALL CHECKS PASSED" if ok else "SOME CHECKS FAILED"); return 0 if ok else 1

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); sp = ap.add_subparsers(dest="cmd", required=True)
    m = sp.add_parser("make"); m.add_argument("--seed", type=int, required=True); m.add_argument("--out", required=True)
    p = sp.add_parser("paths"); p.add_argument("env"); p.add_argument("--fixes")
    c = sp.add_parser("check"); c.add_argument("state"); c.add_argument("fixes")
    a = ap.parse_args()
    if a.cmd == "make": make(a.seed, a.out)
    elif a.cmd == "paths": paths(a.env, a.fixes)
    else: sys.exit(check(a.state, a.fixes))

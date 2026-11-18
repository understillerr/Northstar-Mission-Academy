#!/usr/bin/env python3
"""Mission 12: threat-model Northstar's research portal and choose its controls.

  python3 mission12.py make --seed N --out state     build your portal model
  python3 mission12.py score state C1,C2,...         residual risk for a control set
  python3 mission12.py check state answer.json       grade your answer

Standard library only. Everything is a model in JSON files; nothing touches
a real system. Risk score = likelihood x impact (1 to 25), as in Lesson 1.1.
Each chosen control that reduces a risk multiplies its likelihood by
(1 - effectiveness), as in Lesson 12.9.
"""
import argparse, itertools, json, os, random, sys

BASE_ELEMENTS = {
    "researcher": ("external", "internet", "Researcher (browser)"),
    "vendor":     ("external", "internet", "Kestrel support engineer"),
    "idp":        ("process",  "cloud",    "Entra ID sign-in"),
    "web":        ("process",  "dmz",      "Portal web app"),
    "api":        ("process",  "internal", "Projects API"),
    "admin":      ("process",  "internal", "Admin panel"),
    "db":         ("store",    "internal", "Project database"),
    "files":      ("store",    "internal", "Research file store"),
    "backup":     ("store",    "backup",   "Backup vault"),
}
BASE_FLOWS = [
    ("researcher", "idp",    "password, MFA, session", "login"),
    ("researcher", "web",    "HTTPS pages, session cookie", "session"),
    ("web",        "api",    "API calls with access token", "api"),
    ("api",        "db",     "SQL queries", None),
    ("api",        "files",  "file reads and writes", None),
    ("vendor",     "admin",  "remote support session", "vendor"),
    ("admin",      "db",     "account and project changes", None),
    ("files",      "backup", "nightly copy", "backup"),
]
# Optional parts of the system; each seed includes some of them.
OPTIONAL = {
    "sync":    ({}, [("researcher", "files", "desktop sync client", "sync")]),
    "partner": ({"partner": ("external", "internet", "Partner university API client")},
                [("partner", "api", "dataset requests with API key", "partner")]),
    "export":  ({"bucket": ("store", "cloud", "Analytics export bucket")},
                [("api", "bucket", "nightly anonymized export", "export")]),
}
RISKS = {
    "login":   ("Spoofing", "Researcher login phished through an AitM proxy"),
    "session": ("Spoofing", "Stolen session cookie replayed against the portal"),
    "api":     ("Elevation of privilege", "Portal user reads other projects through the API"),
    "vendor":  ("Spoofing", "Shared vendor password used to log in to the admin panel"),
    "backup":  ("Tampering", "Ransomware deletes or encrypts the backup copy"),
    "sync":    ("Information disclosure", "Sync client exposes the file store to the internet"),
    "partner": ("Spoofing", "Leaked partner API key used to pull datasets"),
    "export":  ("Information disclosure", "Export bucket readable by anyone with the link"),
}
# name, cost, effectiveness, risk kinds it reduces, fails, on_auth_path, breaks
CATALOG = [
    ("Passkeys for all researchers", 3, 0.9, ["login"], "safe", True, None),
    ("Sign-in only from compliant, managed devices", 1, 0.6, ["login"], "safe", True, None),
    ("Allow sign-in without MFA when the IdP is slow", 1, 0.5, ["login"], "open", True, None),
    ("Security awareness training", 1, 0.3, ["login", "session"], "safe", False, None),
    ("Short sessions and step-up for export", 2, 0.6, ["session"], "safe", True, None),
    ("Device-bound sessions", 3, 0.8, ["session"], "safe", True, None),
    ("Object-level authorization check in the API", 2, 0.85, ["api"], "safe", True, None),
    ("Cache policy decisions and allow on cache miss", 1, 0.7, ["api"], "open", True, None),
    ("Named vendor accounts with MFA and JIT approval", 2, 0.8, ["vendor"], "safe", True, None),
    ("Block all vendor remote access", 0, 1.0, ["vendor"], "safe", True, "vendor-support"),
    ("Vendor IP allowlist", 1, 0.4, ["vendor"], "safe", False, None),
    ("Immutable backup copy with separate credentials", 2, 0.9, ["backup"], "safe", False, None),
    ("Backup job alerts on failure", 1, 0.2, ["backup"], "safe", False, None),
    ("Route sync through the API with per-file authorization", 3, 0.8, ["sync"], "safe", True, None),
    ("Turn off the sync client", 0, 1.0, ["sync"], "safe", False, "offline-field-work"),
    ("Mutual TLS with the partner's certificate", 2, 0.85, ["partner"], "safe", True, None),
    ("Rotate the partner API key monthly", 1, 0.3, ["partner"], "safe", True, None),
    ("Private bucket readable only by the analytics role", 2, 0.85, ["export"], "safe", True, None),
    ("Unguessable bucket name", 0, 0.1, ["export"], "safe", False, None),
]
MUST_KEEP = {
    "vendor-support": "Kestrel engineers must be able to support the admin panel",
    "offline-field-work": "Researchers in the field must sync files for offline work",
}
APPETITE = 6


def residuals(risks, controls, chosen):
    out = {}
    for r in risks:
        lik = r["likelihood"]
        for cid in sorted(set(chosen)):
            if r["id"] in controls[cid]["reduces"]:
                lik *= 1 - controls[cid]["effectiveness"]
        out[r["id"]] = round(lik * r["impact"], 2)
    return out


def allowed(c, must_keep):
    return not (c["fails"] == "open" and c["auth_path"]) and c["breaks"] not in must_keep


def cheapest_valid(risks, controls, must_keep):
    ok = [c for c in controls.values() if allowed(c, must_keep)]
    best = None
    for n in range(len(ok) + 1):
        for combo in itertools.combinations(ok, n):
            ids = [c["id"] for c in combo]
            cost = sum(c["cost"] for c in combo)
            if best and cost >= best[0]:
                continue
            if all(v <= APPETITE for v in residuals(risks, controls, ids).values()):
                best = (cost, sorted(ids))
    return best


def make(seed, out):
    rng = random.Random(seed)
    parts = sorted(rng.sample(sorted(OPTIONAL), rng.randint(1, 2)))
    elements = {k: {"kind": v[0], "zone": v[1], "label": v[2]} for k, v in BASE_ELEMENTS.items()}
    flow_defs = list(BASE_FLOWS)
    for p in parts:
        extra_el, extra_flows = OPTIONAL[p]
        elements.update({k: {"kind": v[0], "zone": v[1], "label": v[2]} for k, v in extra_el.items()})
        flow_defs += extra_flows
    flows, kinds = [], {}
    for i, (a, b, data, kind) in enumerate(flow_defs, 1):
        flows.append({"id": "F%d" % i, "from": a, "to": b, "data": data})
        if kind:
            kinds[kind] = "F%d" % i
    must_keep = {k: v for k, v in MUST_KEEP.items() if k != "offline-field-work" or "sync" in parts}
    while True:
        risks = []
        for n, kind in enumerate(kinds, 1):
            stride, text = RISKS[kind]
            risks.append({"id": "R%d" % n, "flow": kinds[kind], "stride": stride, "threat": text,
                          "likelihood": rng.randint(2, 5), "impact": rng.randint(3, 5), "kind": kind})
        catalog = [c for c in CATALOG if any(k in kinds for k in c[3])]
        rng.shuffle(catalog)
        controls = {}
        for n, (name, cost, eff, reduces, fails, auth, breaks) in enumerate(catalog, 1):
            rid = [r["id"] for r in risks if r["kind"] in reduces]
            controls["C%d" % n] = {"id": "C%d" % n, "name": name, "cost": cost, "effectiveness": eff,
                                   "reduces": rid, "fails": fails, "auth_path": auth, "breaks": breaks}
        best = cheapest_valid(risks, controls, must_keep)
        if best:
            break
    budget = best[0] + rng.randint(0, 1)
    for r in risks:
        del r["kind"]
    os.makedirs(out, exist_ok=True)
    json.dump({"name": "Northstar research portal (seed %d)" % seed, "elements": elements,
               "flows": flows, "must_keep": must_keep},
              open(os.path.join(out, "model.json"), "w"), indent=1)
    json.dump({"appetite": APPETITE, "budget": budget, "risks": risks},
              open(os.path.join(out, "risks.json"), "w"), indent=1)
    json.dump({"controls": list(controls.values())},
              open(os.path.join(out, "catalog.json"), "w"), indent=1)
    print("wrote %s: %d elements, %d flows, %d risks, %d controls, budget %d, appetite %d"
          % (out, len(elements), len(flows), len(risks), len(controls), budget, APPETITE))


def load(state):
    try:
        model = json.load(open(os.path.join(state, "model.json")))
        risks = json.load(open(os.path.join(state, "risks.json")))
        catalog = json.load(open(os.path.join(state, "catalog.json")))
    except (OSError, ValueError) as e:
        sys.exit("cannot read the state folder %s: %s (run make first, from ~/mission-12)" % (state, e))
    controls = {c["id"]: c for c in catalog["controls"]}
    return model, risks, controls


def score(state, ids):
    model, risks, controls = load(state)
    chosen = list(dict.fromkeys(i.strip() for i in ids.split(",") if i.strip()))
    unknown = [i for i in chosen if i not in controls]
    if unknown:
        sys.exit("unknown control(s): %s" % ", ".join(unknown))
    res = residuals(risks["risks"], controls, chosen)
    print("chosen: %s  (cost %d of budget %d)" % (", ".join(chosen) or "none",
          sum(controls[c]["cost"] for c in chosen), risks["budget"]))
    for r in risks["risks"]:
        flag = "ok" if res[r["id"]] <= risks["appetite"] else "ABOVE appetite"
        print("%s %-3s inherent=%-3d residual=%-6.2f %-14s %s"
              % (r["id"], r["flow"], r["likelihood"] * r["impact"], res[r["id"]], flag, r["threat"]))


def check(state, answer_path):
    model, risks, controls = load(state)
    try:
        answer = json.load(open(answer_path))
    except (OSError, ValueError) as e:
        sys.exit("cannot read %s: %s" % (answer_path, e))
    shape_ok = isinstance(answer, dict) and all(
        isinstance(answer.get(k), list) and all(isinstance(x, str) for x in answer[k])
        for k in ("crossings", "controls"))
    if not shape_ok:
        sys.exit('%s must look like {"crossings": ["F1", ...], "controls": ["C1", ...]}' % answer_path)
    els = model["elements"]
    want = sorted(f["id"] for f in model["flows"] if els[f["from"]]["zone"] != els[f["to"]]["zone"])
    got = sorted(answer["crossings"])
    chosen = list(dict.fromkeys(answer["controls"]))
    results = []

    def report(ok, text):
        results.append(ok)
        print("%s %s" % ("PASS" if ok else "FAIL", text))

    twice = sorted(f for f in set(got) if got.count(f) > 1)
    report(got == want, "crossing flows listed exactly"
           + ("" if got == want else " (missing %s, extra %s, listed twice %s)"
              % (sorted(set(want) - set(got)) or "none", sorted(set(got) - set(want)) or "none",
                 twice or "none")))
    unknown = [c for c in chosen if c not in controls]
    report(not unknown, "every chosen control exists" + (" (unknown: %s)" % unknown if unknown else ""))
    chosen = [c for c in chosen if c in controls]
    cost = sum(controls[c]["cost"] for c in chosen)
    report(cost <= risks["budget"], "cost %d within budget %d" % (cost, risks["budget"]))
    bad = [c for c in chosen if controls[c]["fails"] == "open" and controls[c]["auth_path"]]
    report(not bad, "no fail-open control on an authentication or authorization path"
           + (" (%s)" % ", ".join(bad) if bad else ""))
    broke = [c for c in chosen if controls[c]["breaks"] in model["must_keep"]]
    report(not broke, "no must-keep requirement broken" + (" (%s)" % ", ".join(broke) if broke else ""))
    res = residuals(risks["risks"], controls, chosen)
    for r in risks["risks"]:
        report(res[r["id"]] <= risks["appetite"], "%s residual %.2f at or under appetite %d"
               % (r["id"], res[r["id"]], risks["appetite"]))
    ok = all(results)
    print("ALL CHECKS PASSED" if ok else "SOME CHECKS FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    m = sp.add_parser("make"); m.add_argument("--seed", type=int, required=True); m.add_argument("--out", required=True)
    s = sp.add_parser("score"); s.add_argument("state"); s.add_argument("controls", nargs="?", default="")
    c = sp.add_parser("check"); c.add_argument("state"); c.add_argument("answer")
    a = ap.parse_args()
    if a.cmd == "make":
        make(a.seed, a.out)
    elif a.cmd == "score":
        score(a.state, a.controls)
    else:
        sys.exit(check(a.state, a.answer))

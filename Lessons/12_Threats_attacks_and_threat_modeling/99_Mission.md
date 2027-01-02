# Mission 12: Threat-model Northstar’s research portal and choose its controls

Module 12: Threats, attacks and threat modeling

## Briefing

Northstar's security lead is about to sign off on the research portal for another year, and she wants one page she can trust: what can go wrong with it, what the team will do about each problem, what that costs, and what risk is left. Your job is to produce it. You'll threat-model the portal the way [Threat modeling](12-08_threat-modeling.md) (Lesson 12.8) and [Designing controls that work](12-09_control-design.md) (Lesson 12.9) taught: find every data flow that crosses a trust boundary, name the threats on those flows with STRIDE, then choose controls from a catalog so that every risk ends up at or under Northstar's risk appetite, within budget.

Three traps are built in. First, the cheap, familiar control (awareness training) helps a little against the login and session risks and fixes nothing on its own. Second, the catalog contains controls that look efficient because they *fail open* on a sign-in or permission check: they're cheap precisely because they grant access when something breaks, and an attacker can make things break. Third, some controls are cheap because they switch off something the business needs, listed as `must_keep`. Training alone leaves risks above the appetite, which fails the Mission. Choosing any control from the other two traps fails it too.

Your portal model is generated from a seed you choose, so your system differs from everyone else's. It's a set of JSON files and a standard-library Python script: nothing touches a real system, and nothing is downloaded.

Plan for two to three hours.

## Before you start

This Mission uses the whole module. Reread these if anything below is unfamiliar:

- [Threat modeling](12-08_threat-modeling.md) (Lesson 12.8): data-flow elements, trust zones, boundary-crossing flows, STRIDE per element, abuse cases and attack trees.
- [Designing controls that work](12-09_control-design.md) (Lesson 12.9): secure defaults, fail-safe behavior, control effectiveness, inherent and residual risk, appetite and budgets.
- [Credential attacks](12-02_credential-attacks.md) (Lesson 12.2), [Session theft and network interception](12-03_session-theft.md) (Lesson 12.3) and [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4): the threats behind the login, session and vendor risks.
- [Malware types](12-05_malware-types.md) (Lesson 12.5): why the backup flow matters.
- [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): the seven-field evidence note and executive summaries.
- Your terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. You need `python3`; nothing here needs `sudo`.

If you still have `threatmodel.py` and `attacktree.py` from [Threat modeling](12-08_threat-modeling.md) (Lesson 12.8), copy them into the Mission folder: `threatmodel.py` reads `model.json` directly. A snapshot is optional: Mission 12 changes nothing outside `~/mission-12`, so deleting that folder resets it.

**Set up the scenario.** The block below assumes `mission12.py` is already saved, but the script is shown further down. So first run `mkdir -p ~/mission-12 && cd ~/mission-12`, save the script as `mission12.py` in that folder with a text editor, and read it. Then run the block (repeating the `mkdir` line does no harm). If Python says `can't open file` for `mission12.py`, you're in the wrong folder or haven't saved it yet. Run seed 7788 first to compare with the sample, then generate your own portal with your own seed:

**Linux**

```bash
# Make the mission folder and move into it
mkdir -p ~/mission-12 && cd ~/mission-12
# Generate your mission state from your seed (use your own number)
python3 mission12.py make --seed 7788 --out state
# Score the state
python3 mission12.py score state
```

`make` writes three files: `state/model.json` (elements, flows and `must_keep` business requirements, in the same format as [Threat modeling](12-08_threat-modeling.md) (Lesson 12.8)'s `portal-model.json`), `state/risks.json` (the risks, the budget and the appetite) and `state/catalog.json` (the controls you can buy). `score` shows each risk's inherent and residual score for a set of controls; with no controls, residual equals inherent. A sample run with seed 7788:

```
wrote state: 11 elements, 10 flows, 7 risks, 17 controls, budget 13, appetite 6
chosen: none  (cost 0 of budget 13)
R1 F1  inherent=12  residual=12.00  ABOVE appetite Researcher login phished through an AitM proxy
R2 F2  inherent=15  residual=15.00  ABOVE appetite Stolen session cookie replayed against the portal
R3 F3  inherent=9   residual=9.00   ABOVE appetite Portal user reads other projects through the API
R4 F6  inherent=12  residual=12.00  ABOVE appetite Shared vendor password used to log in to the admin panel
R5 F8  inherent=12  residual=12.00  ABOVE appetite Ransomware deletes or encrypts the backup copy
R6 F9  inherent=16  residual=16.00  ABOVE appetite Export bucket readable by anyone with the link
R7 F10 inherent=9   residual=9.00   ABOVE appetite Leaked partner API key used to pull datasets
```

Your numbers, flows and control IDs will differ with your seed. Here is `mission12.py`:

**Linux**

```python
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
```

## Your tasks

Run every command from `~/mission-12`: if you open a new terminal, run `cd ~/mission-12` first, or Python won't find `mission12.py` or `state`. Record each command and its output in your notes as you go, with the time and your time zone.

1. **Map the system.** Open `state/model.json`. List every element by kind (external entity, process, data store) and zone, and list the `must_keep` requirements. Draw the model: if you have [Threat modeling](12-08_threat-modeling.md) (Lesson 12.8)'s helper, run `python3 threatmodel.py state/model.json dot > portal.dot && dot -Tsvg portal.dot -o portal.svg`; otherwise draw it by hand with one box per zone. If the shell says `dot` is not found, Graphviz isn't installed: [Threat modeling](12-08_threat-modeling.md) (Lesson 12.8) installed it with `sudo apt install graphviz` (WSL2 or the lab guest only), or draw by hand. Without `threatmodel.py`, find the crossings in task 2 by comparing the zones of each flow's two ends yourself.
2. **Find the boundary-crossing flows.** List every flow whose two ends are in different zones (by reading the model, or with `python3 threatmodel.py state/model.json crossings`). For each, write one sentence on why it deserves attention. Flag any flow that jumps from the internet straight into the internal zone without passing through the DMZ, and say what a broker or gateway in the DMZ would give you (one place to authenticate, log and cut the connection). Also name the flows that *don't* cross a boundary, so your list is clearly complete.
3. **Name the threats.** For each crossing flow, and each element at either end of it, write the STRIDE categories that apply (STRIDE per element). A threat can fit more than one category: deleting the backup copy is Tampering and also Denial of service, because it removes your recovery. List both where both apply.

    Compare with `state/risks.json`: every risk there is filed under the flow where it shows up, with a STRIDE category. The category belongs to an element, not to the flow. A data flow only takes Tampering, Information disclosure and Denial of service, so a Spoofing risk on the login flow is a threat to the researcher (external entity) or the sign-in process, and Elevation of privilege belongs to the Projects API process. In your table, name the element each risk really targets.

    Add one ATT&CK technique ID to each risk row and check it on attack.mitre.org. Verified matches: AitM login, T1557 Adversary-in-the-Middle; cookie replay, T1539 Steal Web Session Cookie and T1550.004 Web Session Cookie (CAPEC-593 Session Hijacking); vendor account, T1199 Trusted Relationship; backup deletion, T1490 Inhibit System Recovery; public export bucket, T1530 Data from Cloud Storage. Note which mitigation IDs on each page match a control in your catalog.

    Then write **three abuse cases** for the three risks with the highest inherent score (if several tie, pick any and say how you broke the tie): who misuses what, how, and what they gain.
4. **Read the catalog critically.** For every control in `state/catalog.json`, note its cost, effectiveness and which risks it reduces, and mark any control you must never choose: `"fails": "open"` together with `"auth_path": true`, or a `"breaks"` value that names one of your `must_keep` requirements. For each one you rule out, write one sentence explaining what an attacker or the business would lose if you chose it. Also mark each control preventive or detective. For each detective control, say what event it alerts on and one way the threat gets through without that event firing (an alert on backup job failure says nothing if the nightly job succeeds and the copies are deleted later).
5. **Choose controls.** Use `python3 mission12.py score state C1,C2,...` to try sets. Get every risk to `ok` (residual at or under the appetite) for a total cost within the budget, using only allowed controls. Record at least three sets you tried and why you changed each one. With seed 7788, training alone looks like this (the first two of seven risk lines; R3 to R7 are trimmed, unchanged from the run above):

    ```
    chosen: C12  (cost 1 of budget 13)
    R1 F1  inherent=12  residual=8.40   ABOVE appetite Researcher login phished through an AitM proxy
    R2 F2  inherent=15  residual=10.50  ABOVE appetite Stolen session cookie replayed against the portal
    ```

6. **Grade.** Write `answer.json` as `{"crossings": ["F1", ...], "controls": ["C1", ...]}` and run `python3 mission12.py check state answer.json`. Write it with a text editor: double quotes around every ID, IDs spelled exactly as in your files (`F3`, `C12`, upper case), commas between items. A control listed twice counts once.

    If `check` stops with `cannot read answer.json` and a line and column, that's a JSON syntax error near that spot (a missing comma or quote is typical); if it says the file must look like the example, a key is missing or a value isn't a list of strings. Fix your answer until it prints `ALL CHECKS PASSED`.

    `check` grades only what a script can: your crossing list and your control set. It can't read your STRIDE table, abuse cases, catalog review or residual-risk statement (tasks 3, 4 and 8); your reviewer marks those, and that's where most of the skill is.

    `mission12.py` also contains `cheapest_valid()`, a brute-force search over every combination of allowed controls. `make` uses it to prove your portal has at least one valid answer and to set your budget to that answer's cost or one more, so expect little slack. Calling it, or any search script, to pick your controls isn't a pass: task 5 asks for the sets you tried and why you changed each one, and your reviewer reads that.

    A passing run with seed 7788 looks like this:

    ```
    PASS crossing flows listed exactly
    PASS every chosen control exists
    PASS cost 13 within budget 13
    PASS no fail-open control on an authentication or authorization path
    PASS no must-keep requirement broken
    PASS R1 residual 4.80 at or under appetite 6
    PASS R2 residual 6.00 at or under appetite 6
    PASS R3 residual 1.35 at or under appetite 6
    PASS R4 residual 2.40 at or under appetite 6
    PASS R5 residual 1.20 at or under appetite 6
    PASS R6 residual 2.40 at or under appetite 6
    PASS R7 residual 1.35 at or under appetite 6
    ALL CHECKS PASSED
    ```

7. **Prove the shortcuts fail.** Make three files with your correct crossings: `naive1.json` with only the awareness-training control, `naive2.json` with every control in the catalog ("buy everything"), and `naive3.json` that saves money by using the fail-open and must-keep-breaking controls instead of the proper ones. Run `check` on each. With seed 7788, `naive2.json` fails three checks:

    ```
    FAIL cost 25 within budget 13
    FAIL no fail-open control on an authentication or authorization path (C8, C11)
    FAIL no must-keep requirement broken (C2)
    ```

    Record which checks fail for each file and explain each failure in two or three sentences.
8. **Write the residual-risk statement.** List every risk with its inherent and residual score and the controls that address it. State the two assumptions behind every residual number: the catalog's effectiveness values are claims, not measurements, and the model treats stacked controls as independent, which overstates the benefit when two controls act on the same step.

    Name the highest remaining risk, say why it's still there (often a risk sits exactly at the appetite line), and say who should own it. The risk owner is the named person with the authority to accept the remaining risk or pay to reduce it further, usually the business owner of the portal, not you as the analyst; Module 27 covers risk ownership in depth.

    For that same risk, name one log source and one signal that would show it happening, and the first containment step. For example, for a phished login or a replayed token, Entra ID Protection raises an Attacker in the Middle detection (needs Microsoft 365 E5 with EMS E5) or an Anomalous token detection (needs Entra ID P2). Say which of those signals your Northstar portal would actually have, and what you would miss without them.

## What to hand in

Write these in the hand-in boxes that follow this list on the Mission page; the app saves them as you type, and **Save to course folder** writes them into your module folder in `My_Work` as `mission-12-hand-in.md`:

1. **Your seed**, the command that generates your portal, and your Python version (`python3 --version`).
2. **Your model**: the element list from task 1, the `must_keep` requirements, and your diagram (the SVG, or a photo of your drawing).
3. **Your crossing-flow list** from task 2, with one sentence each, and the flows that don't cross.
4. **Your STRIDE table** from task 3 and your **three abuse cases**.
5. **Your catalog review** from task 4: the controls you ruled out and why.
6. **Your attempts** from task 5, your `answer.json`, and the `check` output showing `ALL CHECKS PASSED`.
7. **The three shortcut results** from task 7 and your explanations.
8. **Your residual-risk statement** from task 8.
9. **Answers**, two or three sentences each:
    1. Why does the Mission grade crossing flows exactly, when a real threat model could also look at internal flows?
    2. One control in your catalog is effective and cheap but fails open on an authorization path. In one sentence, say what condition makes it fail open. Then say what you would see in the logs when that happens (for example, policy-service timeouts or cache misses followed by successful reads of projects the user doesn't belong to) and how you would change the control so a failed check denies access.
    3. Your chosen set probably leaves one risk exactly at the appetite line. Is that "safe"? What would you tell the portal owner? If that risk is session replay and it happens tonight, say why resetting the researcher's password or revoking their Entra ID sessions would not end the attacker's portal session on its own, and what the portal itself must do.
    4. Pick one control you chose and describe how you would *test* that it really delivers the effectiveness the catalog claims.
10. **Two evidence notes** in the seven-field format from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): one showing a risk above appetite before your controls, one showing it at or under appetite after.
11. **A three-sentence executive summary** for Northstar's security lead: the biggest risks to the portal, what you recommend buying and what it costs, and what risk remains.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-12` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-12` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

- [ ] `python3 mission12.py check state answer.json` prints `ALL CHECKS PASSED` for your own seed.
- [ ] Your control set came from your own `score` attempts in task 5, not from calling `cheapest_valid()` or another search.
- [ ] Your crossing-flow list matches the model, and you named the internal flows too.
- [ ] Every STRIDE category in your table fits the element type (data flows and data stores: Tampering, Information disclosure, Denial of service; external entities: Spoofing, Repudiation; processes: all six), and each abuse case names the control in your set that stops it and how. Your three abuse cases are concrete: who, what, how, what they gain.
- [ ] No chosen control fails open on an authentication or authorization path, and none breaks a `must_keep` requirement.
- [ ] You showed that training alone, buying everything and the cheap-trap set all fail, and explained why.
- [ ] Your residual-risk statement names the highest remaining risk and its owner.
- [ ] Someone with your seed, `mission12.py` and the same Python version could regenerate the portal and reach the same result. Python's documentation allows the random functions the script uses to change between versions, so a different version may build a different portal.

## If your computer can't run a VM

This Mission is pure Python and needs no root, no network and no special hardware. On Windows, run it in the WSL2 Ubuntu 24.04 terminal from Module 1, which needs no VM; the commands above work there exactly as written. State which terminal you used. Graphviz is optional; a hand-drawn diagram is fine.

If you can't run code at all, do the work on paper with seed 7788, using the sample outputs above. Read `make()` in `mission12.py` to see how the model and catalog are built, list the crossing flows yourself, and work out residual scores by hand: multiply each risk's likelihood by (1 minus effectiveness) for every chosen control that reduces it, then by its impact, and round to two decimal places. The script rounds before it compares with the appetite, so a residual of exactly 6.00 counts as at the appetite (`ok`), not above it. The control numbers come from a random shuffle you can't redo by hand, so work with the control names in `CATALOG`; the samples show only that C12 is the training control, C8 and C11 are the fail-open controls and C2 blocks vendor access. In your evidence notes, state under "What I don't know" that you reasoned from the script and the sample outputs rather than running it.

---

[Module 12 overview](00_Module_overview.md)

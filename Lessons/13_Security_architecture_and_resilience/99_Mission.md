# Mission 13: Make a secure design measurable and recoverable

Module 13: Security architecture and resilience

## Briefing

Dana, Northstar's research lead, owns the portal's data and the risk to it. After reading [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5)'s catalog example (12 hours of uploads lost, a restore that would have blown the 4-hour target), she wants a straight answer before she signs the next year's budget: if ransomware hit tomorrow, which services would come back, in what order, how much data would each lose, how long would each take, and what's the cheapest set of fixes that makes every critical service recoverable within its targets?

Your job is to answer her with numbers, not reassurance. You'll work from Northstar's service catalog: every service, what it depends on, its RTO and RPO targets, its backup copies and its last restore test. You'll work out the restore order, the RPO and RTO each service would actually achieve, which services have no protected backup at all, and then choose fixes from a priced list so that every critical service is ready, within budget.

Three traps are built in, all from this module. Frequent backups on the same host look like they solve an RPO problem, but ransomware destroys them with everything else. A restore-time problem in one service can be caused by a slow service it depends on, so speeding up the obvious server may change nothing. (Many seeds have no restore-time problem; task 5 says what to do then.) And a backup that has never been restore-tested doesn't count, however good its schedule looks.

Your catalog is generated from a seed you choose, so your services and numbers differ from everyone else's. It's a set of JSON files and a standard-library Python script: nothing touches a real system, and nothing is downloaded.

Plan for two to three hours.

## Before you start

You need two lessons of this module. The first covers the rules, the second how the chains of dependencies add up:

- [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5): protected copies, RPO and RTO, restore tests, full and incremental backups, restore order and `tsort`.
- [Availability and graceful degradation](13-04_availability.md) (Lesson 13.4): single points of failure and failure domains, and why a chain of dependencies adds up.

These help but are not required:

- [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1): business requirements, owners and risk acceptance.
- [Third-party integrations](13-03_third-party-integrations.md) (Lesson 13.3): why the KMS sits under the database.
- [Change control and control validation](13-06_change-control.md) (Lesson 13.6): turning your answer into checks that run every month.
- [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): the evidence note and executive summaries.

You also need your terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest, with `python3`, `jq` and `tsort` (part of coreutils, already installed on Ubuntu); nothing in the Mission itself needs `sudo`.

If `jq --version` fails, install it once (it's the same tool as in [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)). On Ubuntu 24.04, `jq --version` prints `jq-1.7` even though the package is 1.7.1; that's normal. If apt says it can't locate the package, run `sudo apt update` first. If you can't install anything, skip the `jq` commands: the RPO column of `score` gives the same ages as the command in task 3, and `state/fixes.json` reads fine in a text editor. This install is the only step that needs `sudo`. It changes the system: run it only in WSL2 or the lab guest.

**Linux**
```
# Install jq
sudo apt install jq
```

A snapshot is optional: Mission 13 changes nothing outside `~/mission-13`, so deleting that folder resets it. To start again from the same catalog, rerun `make` with the same seed: on the same Python version it writes the same files every time. The samples here came from Python 3.12. Python only promises that `random()` itself repeats across versions; `choice()`, `sample()` and `randrange()` may change, so another Python version can give a different catalog for the same seed.

**The rules.** `mission13.py` uses exactly the rules from [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5), made precise:

- Ransomware hits at the incident time in `state/scenario.json`. Copies of kind `same-host` and `domain-nas` are destroyed (the attacker has domain admin). Copies of kind `offline` and `immutable` survive; those are the protected copies.
- A service's **achieved RPO** is the number of hours between its newest protected copy and the incident. A service with no protected copy has no RPO: its data is gone.
- A service's **achieved RTO** is its own `restore_hours` plus the largest achieved RTO among the services it depends on. Separate teams restore independent services at the same time, so only the slowest chain matters. If the service, or anything it depends on, has no protected copy, it can't be restored at all.
- A restore test counts only if it was run within 180 days before the incident.
- A critical service is **ready** when it has a protected copy, a restore test that counts, an achieved RPO at or under its RPO target, and an achieved RTO at or under its RTO target. Non-critical services don't have to be ready.

**Where the model is simpler than real life.** Four simplifications matter for security, so don't carry them into a real plan. First, the model assumes the newest protected copy is clean. An attacker who was inside for days before the ransomware ran may have planted malware in it, so a real recovery restores from the last copy you've confirmed is clean, which can be older; CISA's #StopRansomware Guide warns to find such malware before rebuilding from backups. Second, achieved RTO here counts only restore work. NIST defines RTO as the whole time a system can spend in the recovery phase, and real recovery also includes noticing the attack, deciding to recover and checking that restored systems are clean. Third, a restore test here belongs to the service, not to a copy; a real test proves only the copy you actually restored from. Fourth, a warm standby here is one the attacker can't reach. A standby joined to the same domain, or copying live changes from production, can be encrypted along with everything else.

**Set up the scenario.** First make the folder and work in it:

**Linux**

```bash
# Make the Mission folder and move into it
mkdir -p ~/mission-13 && cd ~/mission-13
```

Next save the script from the end of this section ("Here is the script") as `~/mission-13/mission13.py`. One way: run `nano mission13.py`, paste the whole script, press Ctrl+O and Enter to save, then Ctrl+X to leave. Read it (the note after the script says where to look). Then generate your catalog and score it, replacing 8 with your own seed (any whole number); the sample below is seed 8:

**Linux**

```bash
# Work in the Mission folder
cd ~/mission-13
# Generate your scenario from seed 8 (use your own number) into the folder state
python3 mission13.py make --seed 8 --out state
# Score the scenario with no fixes chosen yet: each service's achieved RPO and RTO and whether it's ready
python3 mission13.py score state
```

If `python3` says it can't open `mission13.py`, you're in another folder or saved the file under another name. A `SyntaxError` or `IndentationError` means the paste lost or changed some lines: save it again. If a seed can't produce a solvable catalog, `make` stops with `could not build a solvable scenario for this seed; try another`: pick another number.

`make` writes four files: `state/services.json` (the services, their targets, copies and last restore tests), `state/fixes.json` (what you can buy), `state/scenario.json` (the incident time and your budget) and `state/deps.txt` (one "needed-first then" pair per line, ready for `tsort`). `score` shows each service's achieved RPO and RTO, and whether it's ready, with the fixes you name (none yet). A sample run with seed 8:

```text
wrote state: 8 services, 10 fixes, budget 10, incident 2026-11-16T14:00:00Z
chosen: none  (cost 0 of budget 10)
dns             RPO 2.0    RTO 3      NOT READY: RTO 3.00 h > target 2 h
kms             RPO 3.0    RTO 1.5    READY
ad-dc           RPO 0.0    RTO 6      NOT READY: RTO 6.00 h > target 5 h
idp-sync        RPO 11.0   RTO 8      NOT READY: no restore test in the last 180 days
portal-db       RPO 22.0   RTO 3.0    NOT READY: RPO 22.00 h > target 2 h
portal-app      RPO 2.0    RTO 8.5    NOT READY: RTO 8.50 h > target 8 h
file-share      RPO 0.0    RTO 7      READY
lims            RPO -      RTO -      NOT READY: no protected copy; no restore test in the last 180 days; cannot be restored (it or a dependency has no protected copy)
```

In `score`'s output, RPO and RTO are in hours (`3` and `3.0` are the same value), `-` means none, and the last column lists every unmet requirement of a critical service. Your own seed gives different services, numbers and fixes. `score` is your calculator, so use it to check your reasoning, but your hand-in has to show you can get the same numbers yourself.

Here is the script. Save it exactly as `mission13.py`:

```python
#!/usr/bin/env python3
"""Mission 13: make Northstar's design measurable and recoverable (teaching scenario).

  mission13.py make --seed N --out DIR    build a seeded service catalog in DIR
  mission13.py score DIR [F1,F2,...]      show every service's status with those fixes bought
  mission13.py check DIR ANSWER.json      grade an answer

Rules used by score and check (the same rules the Mission text gives):
  * Ransomware hits at the incident time. Copies of kind same-host and domain-nas are
    destroyed; offline and immutable copies survive. A surviving copy is "protected".
  * Achieved RPO = hours from the newest protected copy to the incident (null if none).
  * Achieved RTO = the service's restore hours plus the largest achieved RTO among the
    services it depends on (teams restore independent services in parallel).
    Null if the service or anything it depends on has no protected copy.
  * A restore test counts if it was run within 180 days before the incident.
  * A critical service is ready when it has a protected copy, a counted restore test,
    achieved RPO <= its RPO target and achieved RTO <= its RTO target.
Standard library only. Nothing here touches a real system."""
import argparse, itertools, json, os, random, sys
from datetime import datetime, timedelta, timezone

INCIDENT = datetime(2026, 11, 16, 14, 0, tzinfo=timezone.utc)
PROTECTED = ('offline', 'immutable')

def iso(dt):
    return dt.strftime('%Y-%m-%dT%H:%M:%SZ')

def parse(s):
    return datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)

# name, depends on, critical, rto choices, rpo choices
BASE = [
    ('dns',        [],                       True,  (2, 3),     (24,)),
    ('kms',        [],                       True,  (2, 3),     (24,)),
    ('ad-dc',      ['dns'],                  True,  (4, 5),     (24,)),
    ('idp-sync',   ['ad-dc'],                True,  (6, 8),     (12, 24)),
    ('portal-db',  ['kms'],                  True,  (6, 8),     (1, 2)),
    ('portal-app', ['portal-db', 'idp-sync'], True, (8, 10),    (4, 12)),
]
OPTIONAL = [
    ('file-share',     ['ad-dc'],                True,  (8, 12),  (4, 12)),
    ('lims',           ['portal-db', 'ad-dc'],   True,  (8, 10),  (2, 4)),
    ('payroll-export', ['idp-sync'],             False, (24, 48), (24,)),
]

def make(seed, out):
    for attempt in range(200):
        rng = random.Random(seed * 1000 + attempt)
        state = build(rng)
        if len(state['fixes']) > 14:
            continue
        _, _, everything = evaluate(apply(state['services'], state['fixes'], [f['id'] for f in state['fixes']]))
        if any(everything.values()):
            continue                                # not solvable even with every fix
        best = cheapest(state)
        if best is not None and best[0] >= 4:
            cost, ids = best
            state['budget'] = cost + rng.choice((0, 1))
            os.makedirs(out, exist_ok=True)
            for name in ('services', 'fixes'):
                json.dump(state[name], open(os.path.join(out, name + '.json'), 'w'), indent=1)
            json.dump({'incident': iso(INCIDENT), 'budget': state['budget'], 'seed': seed},
                      open(os.path.join(out, 'scenario.json'), 'w'), indent=1)
            with open(os.path.join(out, 'deps.txt'), 'w') as f:
                for s in state['services']:
                    for d in s['depends_on']:
                        f.write('%s %s\n' % (d, s['name']))
            print('wrote %s: %d services, %d fixes, budget %d, incident %s' % (
                out, len(state['services']), len(state['fixes']), state['budget'], iso(INCIDENT)))
            return
    sys.exit('could not build a solvable scenario for this seed; try another')

def build(rng):
    picks = BASE + rng.sample(OPTIONAL, rng.choice((1, 2)))
    services, fixes = [], []
    def fix(service, text, cost, effect):
        fixes.append({'id': 'F%d' % (len(fixes) + 1), 'service': service, 'fix': text,
                      'cost': cost, 'effect': effect})
    for name, deps, critical, rtos, rpos in picks:
        s = {'name': name, 'depends_on': deps, 'critical': critical,
             'rto_target_hours': rng.choice(rtos), 'rpo_target_hours': rng.choice(rpos),
             'restore_hours': rng.choice((0.5, 1, 1.5, 2, 3)), 'copies': []}
        kinds = rng.sample(('same-host', 'domain-nas', 'offline', 'immutable'), rng.choice((1, 2, 2, 3)))
        for k in kinds:
            every = {'same-host': 1, 'domain-nas': 4, 'offline': 24, 'immutable': rng.choice((4, 12))}[k]
            age = rng.randrange(0, every) + (rng.choice((0, 0, 24)) if k == 'offline' else 0)
            s['copies'].append({'kind': k, 'every_hours': every, 'newest': iso(INCIDENT - timedelta(hours=age))})
        r = rng.random()
        s['last_restore_test'] = (None if r < 0.3 else
            (INCIDENT - timedelta(days=rng.randrange(200, 400))).strftime('%Y-%m-%d') if r < 0.55 else
            (INCIDENT - timedelta(days=rng.randrange(20, 150))).strftime('%Y-%m-%d'))
        services.append(s)
    def newest_protected_age(s):
        prot = [parse(c['newest']) for c in s['copies'] if c['kind'] in PROTECTED]
        return (INCIDENT - max(prot)).total_seconds() / 3600 if prot else None
    for s in services:
        n, target = s['name'], s['rpo_target_hours']
        age = newest_protected_age(s)
        if n == 'portal-db':                    # the trap: frequent, but not protected
            fix(n, 'hourly snapshots on the same host', 1,
                {'add_copy': {'kind': 'same-host', 'every_hours': 1, 'newest': iso(INCIDENT - timedelta(minutes=20))}})
        if age is None or age > target:
            if target >= 24:
                fix(n, 'daily copy to the offline vault', 1,
                    {'add_copy': {'kind': 'offline', 'every_hours': 24, 'newest': iso(INCIDENT - timedelta(hours=rng.randrange(6, 20)))}})
            else:
                every = 1 if target <= 2 else 4
                if rng.random() < 0.6:          # a cheaper copy that is too infrequent
                    fix(n, 'daily copy to the offline vault', 1,
                        {'add_copy': {'kind': 'offline', 'every_hours': 24, 'newest': iso(INCIDENT - timedelta(hours=rng.randrange(6, 20)))}})
                fix(n, 'immutable copy every %d h' % every, 3 if every == 1 else 2,
                    {'add_copy': {'kind': 'immutable', 'every_hours': every, 'newest': iso(INCIDENT - timedelta(minutes=rng.randrange(10, every * 60)))}})
        if s['last_restore_test'] is None or parse(s['last_restore_test'] + 'T00:00:00Z') < INCIDENT - timedelta(days=180):
            fix(n, 'full-size restore test', 1, {'restore_test': (INCIDENT - timedelta(days=7)).strftime('%Y-%m-%d')})
        if s['restore_hours'] >= 2:
            fix(n, 'warm standby (restore in 0.5 h)', 3, {'restore_hours': 0.5})
    return {'services': services, 'fixes': fixes}

def apply(services, fixes, chosen):
    svc = {s['name']: json.loads(json.dumps(s)) for s in services}
    for f in fixes:
        if f['id'] in chosen:
            e, s = f['effect'], svc[f['service']]
            if 'add_copy' in e: s['copies'].append(e['add_copy'])
            if 'restore_test' in e: s['last_restore_test'] = e['restore_test']
            if 'restore_hours' in e: s['restore_hours'] = e['restore_hours']
    return svc

def evaluate(svc):
    rpo, rto, tested = {}, {}, {}
    for n, s in svc.items():
        prot = [parse(c['newest']) for c in s['copies'] if c['kind'] in PROTECTED]
        rpo[n] = round((INCIDENT - max(prot)).total_seconds() / 3600, 2) if prot else None
        t = s['last_restore_test']
        tested[n] = t is not None and parse(t + 'T00:00:00Z') >= INCIDENT - timedelta(days=180)
    def r(n):
        if n not in rto:
            deps = [r(d) for d in svc[n]['depends_on']]
            rto[n] = None if rpo[n] is None or None in deps else round(svc[n]['restore_hours'] + max(deps, default=0), 2)
        return rto[n]
    for n in svc: r(n)
    problems = {}
    for n, s in svc.items():
        p = []
        if not s['critical']: problems[n] = p; continue
        if rpo[n] is None: p.append('no protected copy')
        elif rpo[n] > s['rpo_target_hours']: p.append('RPO %.2f h > target %d h' % (rpo[n], s['rpo_target_hours']))
        if not tested[n]: p.append('no restore test in the last 180 days')
        if rto[n] is None: p.append('cannot be restored (it or a dependency has no protected copy)')
        elif rto[n] > s['rto_target_hours']: p.append('RTO %.2f h > target %d h' % (rto[n], s['rto_target_hours']))
        problems[n] = p
    return rpo, rto, problems

def cost_of(fixes, chosen):
    return sum(f['cost'] for f in fixes if f['id'] in chosen)

def cheapest(state):
    ids = [f['id'] for f in state['fixes']]
    best = None
    for k in range(len(ids) + 1):
        for combo in itertools.combinations(ids, k):
            c = cost_of(state['fixes'], combo)
            if best and c >= best[0]: continue
            _, _, probs = evaluate(apply(state['services'], state['fixes'], combo))
            if not any(probs.values()):
                best = (c, combo)
    return best

def load(d):
    try:
        return tuple(json.load(open(os.path.join(d, n + '.json'))) for n in ('services', 'fixes', 'scenario'))
    except (OSError, ValueError):
        sys.exit('cannot read the catalog in %s: run make first, from ~/mission-13' % d)

def score(d, chosen):
    services, fixes, sc = load(d)
    unknown = [c for c in chosen if c not in {f['id'] for f in fixes}]
    if unknown: sys.exit('unknown fix: %s' % ', '.join(unknown))
    rpo, rto, probs = evaluate(apply(services, fixes, chosen))
    print('chosen: %s  (cost %d of budget %d)' % (', '.join(chosen) or 'none', cost_of(fixes, chosen), sc['budget']))
    for s in services:
        n = s['name']
        status = 'not critical' if not s['critical'] else ('READY' if not probs[n] else 'NOT READY: ' + '; '.join(probs[n]))
        show = lambda v: '-' if v is None else v
        print('%-15s RPO %-6s RTO %-6s %s' % (n, show(rpo[n]), show(rto[n]), status))

def read_answer(path):
    try:
        ans = json.load(open(path))
    except OSError:
        sys.exit('cannot open %s: save it in ~/mission-13 first' % path)
    except ValueError as e:
        sys.exit('%s is not valid JSON (%s)' % (path, e))
    if not isinstance(ans, dict):
        sys.exit('answer.json must be one JSON object: {"order": [...], "rpo_hours": {...}, ...}')
    bad = []
    for key in ('order', 'unprotected', 'fixes'):
        v = ans.get(key)
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            bad.append('%s is missing or is not a list of names in double quotes' % key)
        elif len(set(v)) != len(v):
            bad.append('%s lists the same name more than once' % key)
    for key in ('rpo_hours', 'rto_hours'):
        v = ans.get(key)
        if not isinstance(v, dict):
            bad.append('%s is missing or is not an object like {"dns": 2}' % key)
            continue
        for n, x in v.items():
            if x is not None and (isinstance(x, bool) or not isinstance(x, (int, float))):
                bad.append('%s for %s must be a number or null, not %s' % (key, n, json.dumps(x)))
    if bad:
        for b in bad: print('FAIL answer.json:', b)
        sys.exit('answer.json has the wrong shape; fix it and run check again')
    return ans

def check(d, answer_path):
    services, fixes, sc = load(d)
    ans = read_answer(answer_path)
    rpo, rto, _ = evaluate(apply(services, fixes, ()))
    deps = {s['name']: s['depends_on'] for s in services}
    fails = []
    order = ans.get('order', [])
    if sorted(order) != sorted(deps):
        fails.append('order must list every service exactly once')
    else:
        pos = {n: i for i, n in enumerate(order)}
        for n, ds in deps.items():
            for dep in ds:
                if pos[dep] > pos[n]: fails.append('order: %s comes before %s, which it depends on' % (n, dep))
    for key, truth in (('rpo_hours', rpo), ('rto_hours', rto)):
        got = ans.get(key, {})
        for n, v in truth.items():
            g = got.get(n, 'missing')
            if not ((v is None and g is None) or (isinstance(g, (int, float)) and v is not None and abs(g - v) < 0.01)):
                fails.append('%s for %s: expected a different value (got %s)' % (key, n, g))
    unprot = sorted(n for n, v in rpo.items() if v is None)
    if sorted(ans.get('unprotected', [])) != unprot:
        fails.append('unprotected: missing %s, extra %s' % (sorted(set(unprot) - set(ans.get('unprotected', []))),
                                                          sorted(set(ans.get('unprotected', [])) - set(unprot))))
    chosen = ans.get('fixes', [])
    known = {f['id'] for f in fixes}
    if any(c not in known for c in chosen):
        fails.append('fixes: unknown id in %s' % chosen)
    else:
        c = cost_of(fixes, chosen)
        if c > sc['budget']: fails.append('fixes cost %d, over the budget of %d' % (c, sc['budget']))
        _, _, probs = evaluate(apply(services, fixes, chosen))
        for n, p in probs.items():
            for x in p: fails.append('after your fixes, %s: %s' % (n, x))
    for f in fails: print('FAIL', f)
    print('PASS: every critical service is recoverable within its targets' if not fails else 'problems found: %d' % len(fails))
    sys.exit(1 if fails else 0)

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make'); m.add_argument('--seed', type=int, required=True); m.add_argument('--out', required=True)
    s = sub.add_parser('score'); s.add_argument('dir'); s.add_argument('fixes', nargs='?', default='')
    c = sub.add_parser('check'); c.add_argument('dir'); c.add_argument('answer')
    a = ap.parse_args()
    if a.cmd == 'make': make(a.seed, a.out)
    elif a.cmd == 'score': score(a.dir, [x for x in a.fixes.split(',') if x])
    else: check(a.dir, a.answer)
```

**Where to look in the script.** You don't need every line. `evaluate()` is the rules above in code: it works out each service's RPO from its newest protected copy, then its RTO with a small function `r()` that first works out the RTO of everything the service depends on. `apply()` copies the catalog and applies the fixes you name, `score()` prints the result, and `check()` grades `answer.json`. `build()` and `make()` generate the catalog: `make()` keeps trying until `cheapest()`, which tries every combination of fixes and keeps the cheapest one that makes every critical service ready, finds a solution, then sets your budget to that cost or one more. That's how every catalog is solvable within its budget, and why calling `cheapest()` would skip the skill this Mission tests.

## Your tasks

Run every command below from `~/mission-13`; if you open a new terminal, run `cd ~/mission-13` first.

1. **Read the catalog.** Open `state/services.json` and `state/fixes.json` and list the services, which are critical, their RTO and RPO targets, and their copies. For each copy, write whether it survives the incident (protected) or not.
2. **Work out the restore order.** Run `tsort state/deps.txt` and record the order. Check two lines of it by hand against `depends_on` in `services.json`. With seed 8 the run printed:

    ```text
    dns
    kms
    ad-dc
    portal-db
    file-share
    idp-sync
    lims
    portal-app
    ```

    Several orders can be valid; any order in which every service comes after everything it depends on is accepted.

    The order is only as complete as the catalog. In your notes, answer in three or four sentences: what must already work before the first service on your list can be restored? Two things are missing from the data. The catalog has no backup server and no place for the restore tools, their sign-in or the encryption keys. And it says that `ad-dc` needs `dns`, but not that DNS often runs on the domain controllers, which makes a loop that `tsort` never sees. Say how you would get past each one, with [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5)'s section on dependency order.
3. **Calculate achieved RPO, and find the unprotected services.** This `jq` command finds each service's newest protected copy and its age in hours at the incident:

    **Linux**

    ```bash
    # For each service, print the age in hours of its newest offline or immutable copy at the incident time ($i), or "none"
    jq -r --arg i "$(jq -r .incident state/scenario.json)" '.[] | [.copies[] | select(.kind == "offline" or .kind == "immutable") | .newest] as $p
      | "\(.name) \(if $p == [] then "none" else ((($i | fromdateiso8601) - ($p | max | fromdateiso8601)) / 3600) end)"' state/services.json
    ```

    Read it in pieces. `--arg i ...` hands the incident time to jq as the variable `$i` (the `$( )` part is command substitution, reading it from `scenario.json`). For each service, `select(...)` keeps only offline and immutable copies, and `as $p` saves their `newest` times as a list. `max` picks the newest (these timestamps sort correctly as text), `fromdateiso8601` turns a time like `2026-11-16T14:00:00Z` into seconds, and dividing the difference by 3600 gives hours. `\(...)` inside a string inserts a value, and the `if ... then "none"` part prints `none` when a service has no protected copy. The ages should match the RPO column of `score`, where `-` means none; if they don't, check that you're in `~/mission-13` and reading the right `state` folder.

    With seed 8 it printed:

    ```text
    dns 2
    kms 3
    ad-dc 0
    idp-sync 11
    portal-db 22
    portal-app 2
    file-share 0
    lims none
    ```

    Explain in one sentence each, using your own catalog, why a service can lose many hours even though it has a frequent copy (with seed 8, `portal-db` loses 22 hours despite a copy every 4 hours on the domain NAS), and why a service with no protected copy loses everything (with seed 8, `lims`). If your seed has no such service, say which service comes closest and why.
4. **Calculate achieved RTO.** Working through the services in your restore order, add each service's `restore_hours` to the largest achieved RTO among the services it depends on. Do it by hand in a table, or write a short script of your own. Compare your numbers with `python3 mission13.py score state`. If one differs, find the first service in your restore order where it differs: the mistake is in its own `restore_hours` or in which dependency you took as the slowest.
5. **Say what's wrong.** For each critical service that isn't ready, name every unmet requirement: no protected copy, no counted restore test, RPO over target, RTO over target or can't be restored. For each RTO problem, walk its dependency chain and name the service whose restore time you'd cut, and why: look for the slowest step, and check whether that service misses its own target too. With seed 8, `dns` and `ad-dc` each take 3 hours, so "the slowest" alone doesn't decide it. If your catalog has no RTO problem, say so, and walk the chain of `portal-app` in the seed 8 sample above instead.
6. **Choose fixes within budget.** List the fixes with `jq -r '.[] | "\(.id)  \(.service)  \(.fix)  cost \(.cost)"' state/fixes.json`. Choose a set that makes every critical service ready, at or under your budget, and test it with `python3 mission13.py score state F1,F2,...` (your IDs). For every fix you buy, say which requirement it meets; for every fix you skip, say why (too expensive, unnecessary, or a trap).
7. **Write your answer and check it.** Save `answer.json` in `~/mission-13` with a text editor (for example `nano answer.json`) in this shape, with your own values (`null` where a service has no RPO or can't be restored), then run `python3 mission13.py check state answer.json`:

    ```text
    {"order": ["dns", "kms", ...],
     "rpo_hours": {"dns": 2, ...},
     "rto_hours": {"dns": 3, ...},
     "unprotected": ["lims"],
     "fixes": ["F..", "F.."]}
    ```

    `rpo_hours` and `rto_hours` are the values *before* your fixes; `fixes` is your chosen set. If `answer.json` isn't valid JSON, or isn't one JSON object, `check` says so in one line (for invalid JSON it names the line and column of the mistake). If it has the wrong shape (a missing key, text where a number belongs, a name listed twice), `check` prints what's wrong on lines starting `FAIL answer.json:`. Either way it stops before grading: fix the file and run it again. Keep going until `check` prints `PASS`.
8. **Write Dana a recovery note.** One page, `recovery-plan.md`: what must work before the first restore (your answer from task 2), then the restore order; a table of each critical service's targets and achieved RPO and RTO before and after your fixes; the fixes, their total cost and what each buys; anything still at risk (for example, a non-critical service you left unprotected, or a target you meet with no margin); and two checks you'd add to a monthly control-validation job like [Change control and control validation](13-06_change-control.md) (Lesson 13.6)'s so these numbers can't quietly decay.

## What to hand in

- `answer.json`, and the output of `python3 mission13.py check state answer.json` showing `PASS`.
- Your RTO working from task 4 (the table or your script). It must be your own: don't call the script's `cheapest()` or copy `score` output into `answer.json`. `score` prints every value `check` grades, so the working, not the PASS, is what shows the skill.
- Your notes from tasks 1, 3, 5 and 6: which copies survive, your two explanations, every unmet requirement, and why you bought or skipped each fix.
- `recovery-plan.md`, written for Dana: she owns the risk, not the servers, so lead with what she has to decide.
- One paragraph on the trap that nearly caught you, or that you think would catch most people, and how you spotted it.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-13` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-13` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

A passing `check` is necessary but not sufficient: it grades the numbers, not your reasoning. These are the shortcuts that fail, all from one real run with seed 8 (your seed's details will differ).

**Doing nothing** fails every unready service (`check` exits with status 1 whenever anything fails):

```text
FAIL after your fixes, dns: RTO 3.00 h > target 2 h
FAIL after your fixes, ad-dc: RTO 6.00 h > target 5 h
FAIL after your fixes, idp-sync: no restore test in the last 180 days
FAIL after your fixes, portal-db: RPO 22.00 h > target 2 h
FAIL after your fixes, portal-app: RTO 8.50 h > target 8 h
FAIL after your fixes, lims: no protected copy
FAIL after your fixes, lims: no restore test in the last 180 days
FAIL after your fixes, lims: cannot be restored (it or a dependency has no protected copy)
problems found: 8
```

**Buying the cheap fixes** (here F3, F5, F6, F8 and F9, cost 6) fixes the restore tests and `lims`, but the hourly same-host snapshots don't survive the incident, and the daily offline copy is too old for a 2-hour RPO, so `portal-db` still loses 6 hours. Nothing cheap shortens a restore:

```text
FAIL after your fixes, dns: RTO 3.00 h > target 2 h
FAIL after your fixes, ad-dc: RTO 6.00 h > target 5 h
FAIL after your fixes, portal-db: RPO 6.00 h > target 2 h
FAIL after your fixes, portal-app: RTO 8.50 h > target 8 h
problems found: 4
```

**Buying everything** fails on cost:

```text
FAIL fixes cost 21, over the budget of 10
problems found: 1
```

**Speeding up the wrong server.** With seed 8, putting a warm standby on `ad-dc`, the server that's itself over its RTO, plus the other necessary fixes, still fails:

```text
FAIL after your fixes, dns: RTO 3.00 h > target 2 h
problems found: 1
```

Every RTO problem in seed 8 runs through `dns`, which takes 3 hours to restore and sits at the bottom of the chain. Fix the foundation and all three RTO problems clear at once; fix only the server you noticed first and the foundation still misses its own target.

**Sloppy analysis** (an order with `portal-app` before something it depends on, and no unprotected services listed) fails even when the numbers and fixes are right. `check` reports every failure it finds, not just the first:

```text
FAIL order: portal-app comes before idp-sync, which it depends on
FAIL unprotected: missing ['lims'], extra []
problems found: 2
```

When your own answer passes, read it back as Dana would. Can she see, without reading JSON, which services were at risk, why, what she's buying and what's left? If you'd need to explain it out loud, the note isn't finished.

**The question in task 2.** A good answer names at least three things that must exist before the first restore and don't depend on the lost domain: a clean machine to restore from, the backup system itself or a copy of its settings and catalog, a sign-in for it that doesn't need Active Directory, and the passphrase or key for the backups, kept somewhere else. For the loop, it writes down one bootstrap step: restore the first domain controller together with its DNS role, pointing at itself for names, and then everything else.

## If your computer can't run a VM

On Windows, run the Mission in the WSL2 Ubuntu 24.04 terminal from Module 1, which needs no VM; the commands above work there exactly as written. Everything in this Mission is plain Python 3, `jq` and `tsort`, with no root and no network. If you'd rather not use `tsort`, work out the restore order by hand from `deps.txt`: `check` accepts any order in which every service comes after what it depends on.

---

[Module 13 overview](00_Module_overview.md)

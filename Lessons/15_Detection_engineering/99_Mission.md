# Mission 15: Investigate a burst of failures followed by success, then write the detection

Module 15: Detection engineering

## Briefing

Sometime in the week of November 2, someone got into a Northstar account. Nobody noticed at the time: no rule for it was running yet, and the week's sign-in log is long and noisy. Now Pat Walsh (`pwalsh`), the security lead, has asked you for two things before Monday's SOC review. First, investigate: which account, from where, how many attempts, when the attacker got in, and what they did next. Second, write the detection that would have caught it, prove it on this week's data, and make sure it would also work next week without burying the two-person SOC in false alerts.

You have Northstar's identity provider sign-in log for the week (`signins.csv`) and its account-change audit log (`audit.csv`). Five traps are built in, all from this module. A service account with a stale password fails around the clock. An outside address runs a password spray that never succeeds. On Monday morning several people mistype their passwords through the shared VPN address, which hides many users behind one IP. One person registers a new MFA device for a good reason, from their own workstation. And ordinary people mistype their passwords and then sign in successfully, every day. A detection that ignores any of these will either miss the attack or alert all week.

Your rule is graded twice: on this week's data, which you can test against as often as you like, and on a second week you never see, generated from the same seed: the same staff and the same traps at different times, with two attacks on two different users from new addresses. A rule tuned to this week's exact numbers can fail there. That's the point: [Measuring a detection: precision and recall](15-03_precision-and-recall.md) (Lesson 15.3)'s precision and recall on data the rule wasn't written against.

This is a practice week of its own, built from a seed. It isn't the break-in of Module 16, and Dana's stolen account from [Searching and correlating events](15-01_event-search.md) (Lesson 15.1) isn't in this log. The same names appear, and that means nothing here. Your week is generated from a seed you choose. It's a few CSV files and a standard-library Python script: nothing touches a real system, and nothing is downloaded.

Plan for two to three hours, plus about 20 minutes for the optional task 8.

## Before you start

This Mission uses Lessons 15.1 to 15.5, plus *Detection as code* for the optional task 8, and one lesson from Module 12. Reread these if anything below is unfamiliar:

- [Searching and correlating events](15-01_event-search.md) (Lesson 15.1): grouping, correlation keys, windows and thresholds, and the `q.py` tool.
- [Baselines, anomalies and measurement](15-02_baselines.md) (Lesson 15.2): what normal looks like, per user and per source.
- [Measuring a detection: precision and recall](15-03_precision-and-recall.md) (Lesson 15.3): scoring a rule against labeled data.
- [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4): positive and negative samples, detection-as-code.
- [Testing detections with adversary emulation](15-05_adversary-emulation.md) (Lesson 15.5): how you'd prove the rule in the lab.
- [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2): brute force, spraying and stuffing.

Work in WSL2 Ubuntu 24.04 or a Linux VM. You need `python3`, and the `q.py` tool from [Searching and correlating events](15-01_event-search.md) (Lesson 15.1)'s first worked example (in `~/m15lab/event-search`). If `~/m15lab/event-search/q.py` is missing, go back to that worked example and recreate it in that folder before you copy it below. Nothing here needs `sudo`, changes your system or uses the network, so no snapshot is needed.

**How rules work.** A detection rule is a JSON object with these fields:

| Field | Meaning |
| --- | --- |
| `group_by` | What failures are counted per: `"user"`, `"source"` (the IP address), or `"user+source"` (each user and address pair) |
| `window_minutes` | How far back, in minutes, from each trigger event to count failures |
| `min_failures` | The threshold: how many failures in the window make an alert |
| `require_success` | If `true`, the trigger is a successful sign-in (failures *then* success); if `false`, every failure is a trigger |
| `exclude_sources` | Optional list of address prefixes to ignore, such as `["10.20.40."]` |
| `exclude_users` | Optional list of user names to ignore |

`mission15.py test` runs your rule over this week and prints its totals: alerts, how many were on the attack, attacks caught, precision and recall. It labels each alert as on the attack or a false positive only after `check` has accepted your investigation (task 5), so a loose rule can't simply list the attack for you (the totals still say whether it was caught). `check` grades your investigation and runs your rule on the unseen week: it must catch every attack there (recall 1.00) with precision of at least 0.75.

A few details of `test` and `check` matter when you read their numbers. If you leave out `require_success`, it counts as `true`. When it's `false`, the failure that triggers counts as one of the failures in its own window. An event from an excluded user or address is neither counted nor a trigger. After a key alerts, the same key can't alert again until `window_minutes` have passed since that alert, so one burst gives one alert, not one per failure; Splunk calls a similar setting throttling. An alert counts as on the attack when its key is the attacker's user, address or pair (whichever you grouped by) and its time falls between the attack's first failure and one hour after its success. With `group_by` set to `"user"`, an unrelated alert on the victim inside that hour counts too. Precision counts alerts and recall counts attacks. A rule file that isn't valid JSON, or a field of the wrong kind (a number in quotes, an unknown `group_by`, a list without square brackets), stops `test` and `check` with a one-line message naming the problem.

**Set up the week.** Make a folder and copy in `q.py`:

**Linux**

```bash
# Make the Mission folder and move into it
mkdir -p ~/mission-15 && cd ~/mission-15
# Copy q.py from Lesson 15.1 here (. = this folder)
cp ~/m15lab/event-search/q.py .
```

Now save the script below exactly as `mission15.py` in that folder, and read it:

```python
#!/usr/bin/env python3
"""Mission 15: investigate a burst of failures followed by success, then write the detection.

  mission15.py make --seed N --out DIR          build a week of sign-in and audit events in DIR
  mission15.py test DIR RULE.json               run a detection rule on DIR's week and score it
  mission15.py check DIR ANSWER.json RULE.json  grade the investigation and the rule

DIR/signins.csv holds a week of sign-ins (time, user, src_ip, result) for Northstar's
identity provider; DIR/audit.csv holds account changes. A rule is a small JSON object:
  {"group_by": "user" | "source" | "user+source", "window_minutes": 10, "min_failures": 5,
   "require_success": true, "exclude_sources": ["10.20.40."], "exclude_users": ["svc-x"]}
It alerts when, at a trigger event (a success if require_success, otherwise a failure),
at least min_failures failures with the same group key happened in the window before it.
check runs the rule on a second, unseen week built from the same seed. test prints only totals
until check has accepted the investigation (check then writes DIR/accepted.txt); after that,
test also labels each alert as on the attack or a false positive.
Standard library only. Nothing here touches a real system."""
import argparse, csv, hashlib, json, os, random, sys
from datetime import datetime, timedelta, timezone

STAFF = {'jlee': 7, 'pwalsh': 12, 'dana': 3, 'jdoe': 15, 'mpatel': 21, 'tgray': 9, 'rkhan': 18, 'lnovak': 24}
VPN = '10.20.99.1'
SERVICE, SERVICE_IP = 'svc-backup', '10.20.40.20'

def iso(t):
    return t.strftime('%Y-%m-%dT%H:%M:%SZ')

def parse(s):
    return datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)

def week(rng, start, attacks):
    signins, audit, truth = [], [], []
    def add(t, user, ip, result):
        signins.append((t, user, ip, result))
    users = sorted(STAFF)
    for day in range(7):
        d = start + timedelta(days=day)
        if day < 5:
            for user in users:
                for _ in range(rng.randint(2, 4)):
                    t = d + timedelta(hours=7.5 + rng.random() * 10.5)
                    ip = VPN if rng.random() < 0.3 else '10.20.30.%d' % STAFF[user]
                    if rng.random() < 0.15:
                        for k in range(rng.randint(1, 2)):
                            add(t - timedelta(seconds=20 * (k + 1)), user, ip, 'failure')
                    add(t, user, ip, 'success')
        for half in range(48):
            add(d + timedelta(minutes=30 * half, seconds=rng.randint(0, 59)), SERVICE, SERVICE_IP, 'failure')
    # decoy: one user mistypes several times, then gets in from their own workstation
    u = rng.choice(users)
    t = start + timedelta(days=rng.randint(0, 4), hours=rng.randint(8, 16), minutes=rng.randint(0, 59))
    n = rng.randint(3, 4)
    for k in range(n):
        add(t + timedelta(seconds=40 * k), u, '10.20.30.%d' % STAFF[u], 'failure')
    add(t + timedelta(seconds=40 * n + 15), u, '10.20.30.%d' % STAFF[u], 'success')
    # decoy: a password spray from outside, no success
    sp = '198.51.100.%d' % rng.randint(10, 99)
    t = start + timedelta(days=rng.randint(0, 6), hours=rng.randint(0, 23), minutes=rng.randint(0, 59))
    for k, user in enumerate(users + ['admin', 'test']):
        add(t + timedelta(seconds=30 * k), user, sp, 'failure')
    # decoy: Monday-morning VPN rush, several users mistype once through the shared VPN address
    t = start + timedelta(hours=8, minutes=rng.randint(0, 20))
    for k, user in enumerate(rng.sample(users, 6)):
        add(t + timedelta(seconds=60 * k), user, VPN, 'failure')
        add(t + timedelta(seconds=60 * k + 25), user, VPN, 'success')
    # decoy: a legitimate new MFA device, registered from the user's own workstation
    u = rng.choice(users)
    t = start + timedelta(days=rng.randint(0, 4), hours=rng.randint(9, 15))
    audit.append((t, u, 'mfa_device_registered', 'iPhone (new)', '10.20.30.%d' % STAFF[u]))
    # the attacks
    victims = rng.sample(users, attacks)
    for victim in victims:
        ip = '203.0.113.%d' % rng.randint(10, 250)
        t = start + timedelta(days=rng.randint(0, 6), hours=rng.randint(0, 23), minutes=rng.randint(0, 59))
        first = t
        for _ in range(rng.randint(10, 18)):
            add(t, victim, ip, 'failure')
            t += timedelta(seconds=rng.randint(25, 50))
        success = t + timedelta(seconds=rng.randint(30, 90))
        add(success, victim, ip, 'success')
        reg = success + timedelta(minutes=rng.randint(2, 6), seconds=rng.randint(0, 59))
        audit.append((reg, victim, 'mfa_device_registered', 'Android (unknown)', ip))
        truth.append({'user': victim, 'source_ip': ip, 'first_failure': iso(first),
                      'success_time': iso(success),
                      'failures': sum(1 for s in signins if s[1] == victim and s[2] == ip and s[3] == 'failure'),
                      'follow_on': 'mfa_device_registered', 'follow_on_time': iso(reg)})
    signins.sort()
    audit.sort()
    return signins, audit, truth

def build(seed):
    rng = random.Random(seed)
    visible = week(rng, datetime(2026, 11, 2, tzinfo=timezone.utc), 1)
    hidden = week(rng, datetime(2026, 11, 9, tzinfo=timezone.utc), 2)
    return visible, hidden

def write(out, signins, audit):
    with open(os.path.join(out, 'signins.csv'), 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['time', 'user', 'src_ip', 'result'])
        w.writerows([iso(t), u, ip, r] for t, u, ip, r in signins)
    with open(os.path.join(out, 'audit.csv'), 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['time', 'user', 'action', 'detail', 'src_ip'])
        w.writerows([iso(t), u, a, d, ip] for t, u, a, d, ip in audit)

def run_rule(rule, signins):
    keyf = {'user': lambda e: (e[1],), 'source': lambda e: (e[2],),
            'user+source': lambda e: (e[1], e[2])}[rule['group_by']]
    window = timedelta(minutes=rule['window_minutes'])
    def excluded(e):
        return (any(e[2].startswith(p) for p in rule.get('exclude_sources', []))
                or e[1] in rule.get('exclude_users', []))
    fails = {}
    for e in signins:
        if e[3] == 'failure' and not excluded(e):
            fails.setdefault(keyf(e), []).append(e[0])
    want = 'success' if rule.get('require_success', True) else 'failure'
    alerts, last = [], {}
    for e in signins:
        if e[3] != want or excluded(e):
            continue
        k = keyf(e)
        n = sum(1 for t in fails.get(k, []) if e[0] - window <= t < e[0] or (want == 'failure' and t == e[0]))
        if n >= rule['min_failures'] and not (k in last and e[0] - last[k] <= window):
            alerts.append((e[0], k, n))
            last[k] = e[0]
    return alerts

def score(rule, signins, truth, show=False):
    alerts = run_rule(rule, signins)
    def hits(a, t):
        lo, hi = parse(t['first_failure']), parse(t['success_time']) + timedelta(hours=1)
        k = a[1]
        if rule['group_by'] == 'user':
            same = k == (t['user'],)
        elif rule['group_by'] == 'source':
            same = k == (t['source_ip'],)
        else:
            same = k == (t['user'], t['source_ip'])
        return same and lo <= a[0] <= hi
    tp_alerts = [a for a in alerts if any(hits(a, t) for t in truth)]
    caught = [t for t in truth if any(hits(a, t) for a in alerts)]
    precision = len(tp_alerts) / len(alerts) if alerts else 0.0
    recall = len(caught) / len(truth)
    if show:
        for a in alerts:
            print('  alert %s  %-28s %3d failures  %s' % (iso(a[0]), '/'.join(a[1]), a[2],
                  'attack' if a in tp_alerts else 'false positive'))
    return len(alerts), len(tp_alerts), len(caught), len(truth), precision, recall

def accept_key(seed, truth):
    return hashlib.sha256(('%d %s' % (seed, json.dumps(truth[0], sort_keys=True))).encode()).hexdigest()

def accepted(state, key):
    try:
        return open(os.path.join(state, 'accepted.txt')).read().strip() == key
    except OSError:
        return False

def load_json(path, what):
    try:
        with open(path) as f:
            data = json.load(f)
    except OSError as e:
        sys.exit('cannot read %s file %s: %s' % (what, path, e.strerror))
    except ValueError as e:
        sys.exit('%s file %s is not valid JSON: %s' % (what, path, e))
    if not isinstance(data, dict):
        sys.exit('%s file %s must hold one JSON object, in curly braces' % (what, path))
    return data

def load_rule(path):
    rule = load_json(path, 'rule')
    for k in ('group_by', 'window_minutes', 'min_failures'):
        if k not in rule:
            sys.exit('rule is missing %s' % k)
    if rule['group_by'] not in ('user', 'source', 'user+source'):
        sys.exit('rule: group_by must be "user", "source" or "user+source"')
    for k in ('window_minutes', 'min_failures'):
        v = rule[k]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 10080:
            sys.exit('rule: %s must be a number from 0 to 10080, without quotes' % k)
    if not isinstance(rule.get('require_success', True), bool):
        sys.exit('rule: require_success must be true or false, without quotes')
    for k in ('exclude_sources', 'exclude_users'):
        v = rule.get(k, [])
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            sys.exit('rule: %s must be a list of strings in square brackets' % k)
    return rule

def main():
    p = argparse.ArgumentParser(description='Mission 15')
    sub = p.add_subparsers(dest='cmd', required=True)
    m = sub.add_parser('make')
    m.add_argument('--seed', type=int, required=True)
    m.add_argument('--out', required=True)
    t = sub.add_parser('test')
    t.add_argument('state')
    t.add_argument('rule')
    c = sub.add_parser('check')
    c.add_argument('state')
    c.add_argument('answer')
    c.add_argument('rule')
    a = p.parse_args()
    if a.cmd == 'make':
        (signins, audit, _), _ = build(a.seed)
        try:
            os.makedirs(a.out, exist_ok=True)
        except OSError as e:
            sys.exit('cannot create folder %s: %s' % (a.out, e.strerror))
        write(a.out, signins, audit)
        json.dump({'seed': a.seed, 'week_start': '2026-11-02'}, open(os.path.join(a.out, 'scenario.json'), 'w'))
        print('wrote %s: %d sign-ins, %d audit events, week of 2026-11-02' % (a.out, len(signins), len(audit)))
        return
    scen = os.path.join(a.state, 'scenario.json')
    if not os.path.isfile(scen):
        sys.exit('%s not found: run "python3 mission15.py make --seed N --out %s" first' % (scen, a.state))
    seed = load_json(scen, 'scenario').get('seed')
    if isinstance(seed, bool) or not isinstance(seed, int):
        sys.exit('%s has no whole-number seed: run make again' % scen)
    (signins, _, truth), (h_signins, _, h_truth) = build(seed)
    rule = load_rule(a.rule)
    if a.cmd == 'test':
        labels = accepted(a.state, accept_key(seed, truth))
        if not labels:
            print('totals only: alert labels appear after check accepts your answer.json')
        n, tp, caught, total, pr, rc = score(rule, signins, truth, show=labels)
        print('%d alerts, %d on the attack; caught %d of %d attacks; precision %.2f, recall %.2f' % (
            n, tp, caught, total, pr, rc))
        return
    ans, problems = load_json(a.answer, 'answer'), []
    for k, v in truth[0].items():
        if ans.get(k) != v:
            problems.append('%s: %r is not right' % (k, ans.get(k)))
    if not problems:
        with open(os.path.join(a.state, 'accepted.txt'), 'w') as f:
            f.write(accept_key(seed, truth) + '\n')
    n, tp, caught, total, pr, rc = score(rule, h_signins, h_truth)
    print('rule on the unseen week: %d alerts, caught %d of %d attacks, precision %.2f, recall %.2f' % (
        n, caught, total, pr, rc))
    if rc < 1.0:
        problems.append('rule: recall %.2f on the unseen week; it must catch every attack' % rc)
    if pr < 0.75:
        problems.append('rule: precision %.2f on the unseen week; at least 0.75 is required' % pr)
    for x in problems:
        print('FAIL ' + x)
    print('PASS' if not problems else 'problems found: %d' % len(problems))
    sys.exit(1 if problems else 0)

if __name__ == '__main__':
    main()
```

Then generate your week with your own seed (any whole number; the samples below use 8). The same seed builds the same week every time on the same Python version, and the samples were made with Python 3.12.3. Python guarantees only that `random()` repeats across versions, and this script also uses `randint`, `choice` and `sample`, so on a different Python version seed 8 may build a different week from the samples:

**Linux**

```bash
# Generate your week of sign-ins from seed 8 (use your own number) into state
cd ~/mission-15 && python3 mission15.py make --seed 8 --out state
```

A sample run with seed 8:

```text
wrote state: 529 sign-ins, 2 audit events, week of 2026-11-02
```

## Your tasks

1. **Get oriented.** Look at the first lines of `state/signins.csv` and all of `state/audit.csv`, and count the sign-ins per result. Who and what are in this week's data?

    **Linux**

    ```bash
    # Show the first five sign-ins and the audit events
    cd ~/mission-15/state && head -5 signins.csv && cat audit.csv
    ```

    ```text
    time,user,src_ip,result
    2026-11-02T00:00:05Z,svc-backup,10.20.40.20,failure
    2026-11-02T00:30:37Z,svc-backup,10.20.40.20,failure
    2026-11-02T01:00:04Z,svc-backup,10.20.40.20,failure
    2026-11-02T01:30:18Z,svc-backup,10.20.40.20,failure
    time,user,action,detail,src_ip
    2026-11-03T10:00:00Z,jdoe,mfa_device_registered,iPhone (new),10.20.30.15
    2026-11-08T05:53:50Z,jdoe,mfa_device_registered,Android (unknown),203.0.113.227
    ```

    `head -5` prints the header line and the first four sign-ins. To count per result, run a `q.py` query from `state` the way task 2 does, with `SELECT result, COUNT(*) AS n FROM signins GROUP BY result`. Expect two rows, `failure` and `success`; most failures belong to `svc-backup` (task 2's table shows 336 with seed 8). If `state` or its CSV files are missing, rerun the `make` command above from `~/mission-15`.

2. **Find the bursts.** Group the failures by user and source address, the way [Searching and correlating events](15-01_event-search.md) (Lesson 15.1) did. `q.py` loads every CSV in the current folder, so run it from `state`:

    **Linux**

    ```bash
    # Per user and source IP: failures, first and last time, for pairs with 3 or more failures
    cd ~/mission-15/state && python3 ../q.py "SELECT user, src_ip, COUNT(*) AS failures, MIN(time) AS first, MAX(time) AS last
                        FROM signins WHERE result = 'failure'
                        GROUP BY user, src_ip HAVING failures >= 3 ORDER BY failures DESC"
    ```

    With seed 8 it printed:

    ```text
    user        src_ip         failures  first                 last
    svc-backup  10.20.40.20    336       2026-11-02T00:00:05Z  2026-11-08T23:30:00Z
    jdoe        203.0.113.227  12        2026-11-08T05:41:00Z  2026-11-08T05:47:43Z
    jlee        10.20.30.7     6         2026-11-02T11:33:04Z  2026-11-06T15:03:14Z
    pwalsh      10.20.30.12    4         2026-11-04T09:51:00Z  2026-11-05T16:11:56Z
    rkhan       10.20.30.18    4         2026-11-04T14:37:48Z  2026-11-06T17:23:03Z
    dana        10.20.99.1     3         2026-11-02T08:17:00Z  2026-11-05T14:05:44Z
    lnovak      10.20.30.24    3         2026-11-02T13:51:53Z  2026-11-06T11:13:44Z
    mpatel      10.20.30.21    3         2026-11-02T08:54:22Z  2026-11-04T08:39:34Z
    ```

    For every row, decide what it is: attack, service account, ordinary mistyping spread across the week, or something else. Which pairs had a burst inside a few minutes, and which only add up over days? Then group by source alone and find the spray and the VPN address: group by `src_ip` only and add `COUNT(DISTINCT user) AS users`, which counts how many different user names failed from each address. The spray is an outside address with failures for many names; the VPN address is `10.20.99.1`. Your seed's rows and numbers differ from the sample, but the kinds of rows are the same. If `q.py` fails or prints nothing, check that you're standing in `~/mission-15/state`.

3. **Investigate the attack.** For the pair you believe is the attack, list its sign-ins in time order, then everything that user and address did afterward, including `audit.csv`. Record: the user, the source IP, the time of the first failure, the number of failures before the success, the time of the success, the follow-on action and its time. Two `q.py` queries from `state` are enough: one on `signins` with `WHERE user = '...' AND src_ip = '...' ORDER BY time`, and one on `audit` with `WHERE user = '...'`. Count failures the way `check` does: every failure by that user from that address in the week. If the audit log holds more than one change for that user, compare each one's address and time with the attack before you choose.

4. **Write the detection.** Save your rule as `rule.json` and test it.

    Start from one of the weak rules under "Check your work", so you can watch it improve. A heredoc writes the file:

    **Linux**

    ```bash
    # Write rule.json: your rule's settings (group by source, 15-minute window, 5 failures, then a success)
    cd ~/mission-15 && cat > rule.json <<'EOF'
    {"group_by": "source", "window_minutes": 15, "min_failures": 5, "require_success": true}
    EOF
    # Test the rule on your week: alerts, attacks caught, precision and recall
    python3 mission15.py test state rule.json
    ```

    ```text
    totals only: alert labels appear after check accepts your answer.json
    2 alerts, 1 on the attack; caught 1 of 1 attacks; precision 0.50, recall 1.00
    ```

    Until `check` accepts your investigation in task 5, `test` prints a line saying it shows totals only, then one line of totals. If it stops with a line starting `rule`, fix the field it names. Change `rule.json` with the same heredoc or any text editor, then run the `test` line again.

    Change one field at a time and record how the totals change. Write down why you chose each value, in terms of the decoys in task 2: what does `group_by` protect you from, why that window, why that threshold?

5. **Check it.** Save `answer.json` in `~/mission-15` in this shape, with your own values (a heredoc like task 4's works):

    ```text
    {"user": "...", "source_ip": "...",
     "first_failure": "2026-11-0...Z", "success_time": "2026-11-0...Z",
     "failures": 0, "follow_on": "...", "follow_on_time": "2026-11-0...Z"}
    ```

    Copy each time exactly as it appears in the CSV, including the `T` and the final `Z`. `failures` is a number without quotes, `source_ip` holds the address from the `src_ip` column, and `follow_on` is the text of the `action` column. Then run the check:

    **Linux**

    ```bash
    # Check your answers and rule against an unseen week
    cd ~/mission-15 && python3 mission15.py check state answer.json rule.json
    ```

    It prints one line with your rule's numbers on the unseen week, a `FAIL` line for each problem, then `PASS` or the number of problems found. Every field must match exactly. Once the seven investigation fields are right, `check` writes `state/accepted.txt`, and `test` starts labeling each alert; use that to see which alerts your rule wastes. Keep going until `check` prints `PASS`.

6. **Write it up.** One page, `detection.md`, in the detection-as-code style of [Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4): what the rule detects and its ATT&CK technique; the rule; your reasoning for each field; its precision and recall on both weeks; known blind spots (name at least two attacks it would miss and why); and the same logic as a KQL or SPL query ([Searching and correlating events](15-01_event-search.md) (Lesson 15.1)). End with one paragraph for Pat on what the attacker did after getting in, and what she should do about that account today.

7. **Plan the emulation.** In three or four sentences, describe how you'd prove this rule with real sign-ins, as [Testing detections with adversary emulation](15-05_adversary-emulation.md) (Lesson 15.5) described: only in an isolated, snapshotted lab you own, against a lab identity provider and test accounts you created, never Northstar's real sign-in service or anyone's real account. Say what you'd run, against what, what you'd expect to see, and how you'd clean up. This is a plan only: don't run it. Then write the one paragraph on the trap that nearly caught you, for the hand-in list.

8. **Optional: keep the follow-on detection as code.** Do this task if you've worked through [Detection as code](15-06_detection-as-code.md) (Lesson 15.6) (the SOC analyst track leaves that lesson out, so this task is optional). Your sign-in rule is graded by `mission15.py`, but the attacker's follow-on action from task 3 deserves its own rule in the SIEM, kept the way [Detection as code](15-06_detection-as-code.md) (Lesson 15.6) keeps rules. Add it to that lesson's `~/m15lab/detections` repository, after its worked examples. First turn `audit.csv` into one JSON event per line, so you can see each row as a sample:

    **Linux**

    ```bash
    # Work in the detections repository from Lesson 15.6
    cd ~/m15lab/detections
    # Make the rule's test folder
    mkdir -p tests/mfa-device-outside
    # Turn each audit.csv row into one JSON event per line, and look at them
    python3 -c "import csv, json, sys; [print(json.dumps(row)) for row in csv.DictReader(open(sys.argv[1]))]" ~/mission-15/state/audit.csv
    ```

    With seed 8 it prints the two rows from task 1:

    ```text
    {"time": "2026-11-03T10:00:00Z", "user": "jdoe", "action": "mfa_device_registered", "detail": "iPhone (new)", "src_ip": "10.20.30.15"}
    {"time": "2026-11-08T05:53:50Z", "user": "jdoe", "action": "mfa_device_registered", "detail": "Android (unknown)", "src_ip": "203.0.113.227"}
    ```

    Now write `rules/mfa-device-outside.yml`: a Sigma rule that matches `action: mfa_device_registered` unless `src_ip` is inside Northstar's own network, `10.20.0.0/16`. Use `logsource` with `product: northstar` and `service: idp_audit`, a new `id` ([Writing rules: Sigma and YARA](15-04_sigma-and-yara.md) (Lesson 15.4) shows how to make one), and the ATT&CK tag for registering a device to an account (look it up on attack.mitre.org; the runner's `sigma check` rejects a tag that doesn't exist). For the address, use a filter selection with the `cidr` modifier, `src_ip|cidr: 10.20.0.0/16`: sigma-cli 4.0.1's SQLite backend converts that to `src_ip LIKE '10.20.%'`. Put the attack's row in `tests/mfa-device-outside/match.jsonl` and every other row in `nomatch.jsonl`: paste them from the output above, or add `| grep` and `>` to that command. Run `python3 tools/test_rules.py` until it prints `0 failed`, then commit the rule and both sample files together, so the hook runs the tests once more. If `sigma check` fails, read its message: a misspelled tag or a missing field is the usual cause.

## What to hand in

- `answer.json`, `rule.json`, and the output of `python3 mission15.py check state answer.json rule.json` showing `PASS`.
- Your notes from tasks 2 and 4: what each burst was, and how each rule change moved the alerts.
- `detection.md`, written for the SOC review: lead with what the rule catches, what it costs in alerts, and what it can't see.
- Your emulation plan from task 7.
- If you did the optional task 8: `rules/mfa-device-outside.yml`, its two sample files, the test runner's output ending `0 failed`, and `git log --oneline -1` showing your commit.
- One paragraph on the trap that nearly caught you, or that you think would catch most people, and how you spotted it.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-15` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-15` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

A passing `check` is necessary but not sufficient: it grades the facts and the rule's numbers, not your reasoning or write-up. These are the shortcuts that fail. Each shows its rule, then `test` and `check` with seed 8 after `check` had accepted the investigation, so `test` labels its alerts (your seed's details will differ).

**Grouping by source address with a low threshold.** The rule `{"group_by": "source", "window_minutes": 15, "min_failures": 5, "require_success": true}` catches the attack, but also the Monday VPN rush, when several people mistyped through one shared address. Raising the threshold above the size of the rush may pass `check`, but a source-only key still lumps everyone behind a shared address together, and a real VPN rush can be bigger than this one:

```text
  alert 2026-11-02T08:17:25Z  10.20.99.1                     5 failures  false positive
  alert 2026-11-08T05:49:20Z  203.0.113.227                 12 failures  attack
2 alerts, 1 on the attack; caught 1 of 1 attacks; precision 0.50, recall 1.00
```

On the unseen week it has the same problem:

```text
rule on the unseen week: 3 alerts, caught 2 of 2 attacks, precision 0.67, recall 1.00
FAIL rule: precision 0.67 on the unseen week; at least 0.75 is required
problems found: 1
```

**Alerting on failures alone.** The rule `{"group_by": "user", "window_minutes": 60, "min_failures": 3, "require_success": false}` groups by user with a low threshold and no success required, and alerts all week on the service account's stale password:

```text
91 alerts, 1 on the attack; caught 1 of 1 attacks; precision 0.01, recall 1.00
rule on the unseen week: 86 alerts, caught 2 of 2 attacks, precision 0.02, recall 1.00
FAIL rule: precision 0.02 on the unseen week; at least 0.75 is required
problems found: 1
```

**A window too short for the threshold.** The rule `{"group_by": "user+source", "window_minutes": 5, "min_failures": 10, "require_success": true}` requires 10 failures within 5 minutes. It looks strict and precise, but the attacker paced attempts 25 to 50 seconds apart (37.5 on average), so 10 failures and the success almost never fit in 5 minutes:

```text
0 alerts, 0 on the attack; caught 0 of 1 attacks; precision 0.00, recall 0.00
rule on the unseen week: 0 alerts, caught 0 of 2 attacks, precision 0.00, recall 0.00
FAIL rule: recall 0.00 on the unseen week; it must catch every attack
FAIL rule: precision 0.00 on the unseen week; at least 0.75 is required
problems found: 2
```

`check` exits with status 1 whenever anything fails, and it compares each investigation field exactly: a first-failure time from the wrong row, or a count that includes failures from another address, fails. The unseen week is built from your seed by the printed script, so you could regenerate it and tune the rule to it. That passes `check` and defeats the exercise: tune on this week only, and treat the unseen week as the honor-rule test it is. When your own answer passes, read `detection.md` as `pwalsh` would. Could she deploy the rule tomorrow, explain its alert rate to her manager, and know which attacks it won't catch? If not, it isn't finished.

## If your computer can't run a VM

This Mission doesn't need a VM: it is plain Python 3 with no root and no network, so WSL2 or any Linux or macOS terminal works. On Windows without WSL, install Python and use Git Bash for the shell commands; `q.py` uses Python's built-in `sqlite3`, so nothing else is needed.

---

[Module 15 overview](00_Module_overview.md)

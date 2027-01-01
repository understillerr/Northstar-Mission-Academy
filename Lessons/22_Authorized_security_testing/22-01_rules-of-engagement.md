# Lesson 22.1: Rules of engagement and safety

Module 22: Authorized security testing · about 95 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

On September 11, 2019, two Coalfire penetration testers were arrested while testing the Dallas County courthouse in Iowa. Iowa's State Court Administration had hired them in writing, but Coalfire's CEO later said it had been unclear who actually owned the buildings they were hired to test, and the testers' lawyer called what followed a "turf war" between the county sheriff and the state's Judicial Branch. Felony burglary charges were reduced to misdemeanor trespass and then dropped on January 30, 2020. On January 21, 2026, Dallas County and Chad Leonard, the sheriff who had them jailed, agreed to pay the two testers $600,000 to settle their lawsuit over the arrests. KrebsOnSecurity documents the arrests, the ownership question and the dismissal; the testers' lawyer published the settlement terms. The lesson is more demanding than "get something signed": the people responsible for a location or system must understand and recognize the permission. A tester cannot settle an authority dispute by continuing the test.

Northstar's portal incident happened November 3 to 4 in the fictional course story. The web review that followed examined lab copies. Now Pat Walsh (`pwalsh`) wants a separate authorized assessment. That request does not automatically cover every service on the same computer. When this module was written in November 2026, the course's Kali VM already ran unrelated services: an MQTT broker on port 1883, PostgreSQL on 5432 and a web service on 8834. The WSL2 test system had none of them, and yours may run different ones. To see your own listeners without contacting them, run this command. It only reads the kernel's socket table:

**Linux**

```
# List this machine's listening (-l) TCP (-t) sockets, with numbers instead of names (-n)
ss -ltn
```

Read the Local Address:Port column: `127.0.0.1:5432` would mean a program listens on loopback port 5432, while `0.0.0.0` or `*` before the colon means every address. Such services remain outside this exercise even though the testing tools could reach them. This lesson turns a vague request into explicit decisions that later labs can check before making a connection.

## Before you start

- Recall written permission and legal boundaries from [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4).
- Recall observation, inference and uncertainty from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5).
- Recall careful collection from [Handling evidence you can defend](../17_Digital_forensics/17-01_evidence-handling.md) (Lesson 17.1).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3. Nothing needs root or extra packages. Every captured output was confirmed in WSL2 Ubuntu 24.04 with Python 3.12.3 on November 13, 2026; the first run was on Kali Rolling with Python 3.13.12.

All people, signatures, records and dates in the authorization are fictional. The scenario window is November 30 through December 4, 2026 UTC. The checker uses an explicit scenario clock so this exercise remains reproducible; it is not a production authorization system or a legal document. Run these blocks in order. Keep `~/m22lab/authorization.json` and `scopecheck.py` for later lessons. No network connection is made in this lesson.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Translate permission into exact target, technique, time and data limits.
- Refuse an unlisted target before a tool contacts it.
- Choose a minimal proof and follow stop and restart decisions.
- Save useful evidence without retaining unnecessary private fields.

## Written authorization

### The problem

"Check the portal" does not identify who may authorize access, which copy to test, or what a successful test permits. A developer might control the application code but not the hosting account. A research lead might own the records but not approve service downtime. Separate those responsibilities before treating a message as permission to act.

### Turn a request into a boundary

An authorization should identify the approving owner, tester, system, permitted activity, dates and exclusions. Ask who can amend it and how the tester verifies an amendment. In Northstar, Pat signs and owns stop decisions; Jordan Lee (`jlee`) tests; Joe Doe (`jdoe`) operates the service; Dana (`dana`) decides which made-up research records may be used. These are exercise roles. Writing their names into JSON does not create signatures or authenticate their identity.

Treat a host and its exact port as a pair. Permission for `127.0.0.1:22200` does not cover PostgreSQL on `127.0.0.1:5432`. It also does not cover the same port on another address, IPv6 loopback, the Windows host, or a redirect to a different service. The checker deliberately accepts only the literal IPv4 loopback address. Avoid clever normalization in a beginner gate: an alternate spelling creates a new interpretation to review. Under WSL2's default NAT networking, a connection to `127.0.0.1` from Linux reaches only Linux programs (Windows programs can still reach a Linux listener through `localhost`). In mirrored networking mode it is shared with Windows, so a loopback port can belong to a Windows program: `wslinfo --networking-mode` prints the mode, and you confirm the intended program owns a port before testing it.

A useful gate fails closed when its file is missing, malformed, or incomplete. It must reject the entire proposed set if one member is outside scope. Quietly removing disallowed ports could hide a planning error. The following teaching gate also checks an allowed technique and a time interval. It cannot verify the signer's authority, prevent someone bypassing the script, or enforce a real engagement clock. Those limits matter as much as its successful refusal.

### Worked example: create the written boundary

The first block writes the fictional permission before any later scanning. Read it before executing it.

Every block in this lesson and the next four sits inside parentheses, which run it in a subshell: `set -eu` stops the block at the first failing command, so a refused scope check stops everything after it, and that setting, the `cd` and any cleanup end with the block instead of staying on in your terminal.

The allowed ports are reserved for programs written by this module; the list does not authorize testing an unrelated program that happens to occupy one of them. The final two calls compare an approved teaching port with the excluded database port. Port 22100 is on the list only as a placeholder for policy checks like the ones in this lesson: no lesson in this module starts anything on it, and nothing here connects to it.

The `excluded` list is a second, independent check. None of its ports is in `targets`, so today the targets check alone refuses 5432; `excluded` matters if a later edit adds 5432 to `targets` by mistake. Its last three entries (IPv6, host, internet) are notes for people; the code only compares `host:port` text.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Make the lab folder ~/m22lab if it is not there yet
mkdir -p ~/m22lab
# Work in the lab folder
cd ~/m22lab
# Write the FICTIONAL authorization: signer, tester, operator, data owner, time window, allowed hosts, ports and techniques, and the stop rules
cat > authorization.json <<'JSON'
{
  "label": "FICTIONAL teaching authorization, not permission for other systems",
  "signer": "pwalsh", "tester": "jlee", "operator": "jdoe", "data_owner": "dana",
  "window": ["2026-11-30T00:00:00+00:00", "2026-12-05T00:00:00+00:00"],
  "targets": {"127.0.0.1": [22100,22200,22201,22202,22300,22400,22500]},
  "excluded": ["127.0.0.1:1883", "127.0.0.1:5432", "127.0.0.1:8834", "IPv6", "host", "internet"],
  "techniques": ["scope-review", "connect", "service-detection", "manual-http", "config-review", "benign-proof", "report"],
  "data": "Made-up records only; redact before saving; retain for 7 days after review",
  "stop": ["unexpected-personal-data", "degraded-service", "scope-unclear"],
  "contact": "jdoe via fictional exercise channel; pwalsh approves restart"
}
JSON
# Write scopecheck.py, the teaching gate: given host, ports, scenario time and technique, print IN-SCOPE (exit 0) or OUT-OF-SCOPE (exit 2) by authorization.json
cat > scopecheck.py <<'PY'
"""Teaching gate. Explicit scenario time is a simulation, not a real clock check."""
import datetime as dt
import json
import sys
from pathlib import Path

AUTH = Path(__file__).with_name('authorization.json')
SCENARIO_TIME = '2026-12-01T10:00:00+00:00'

def allowed(host, ports, when, technique):
    try:
        a = json.loads(AUTH.read_text())
        t = dt.datetime.fromisoformat(when)
        start, end = map(dt.datetime.fromisoformat, a['window'])
        return (bool(ports) and len(set(ports)) == len(ports)
                and host == '127.0.0.1' and start <= t < end
                and isinstance(a['techniques'], list) and technique in a['techniques']
                and all(type(p) is int and p in a['targets'].get(host, []) for p in ports)
                and all(f'{host}:{p}' not in a['excluded'] for p in ports))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False

def require(host, ports, technique):
    if not allowed(host, ports, SCENARIO_TIME, technique):
        raise SystemExit('REFUSED: scope, time or technique')

if __name__ == '__main__':
    try:
        host, raw, when, technique = sys.argv[1:]
        parts = raw.split(',')
        # Only comma-separated ASCII decimal ports without leading zeros, never ranges or Nmap syntax.
        ports = [int(p) for p in parts] if all(p.isascii() and p.isdecimal() and str(int(p)) == p for p in parts) else []
        ok = allowed(host, ports, when, technique)
    except ValueError:
        ok = False
    print('IN-SCOPE' if ok else 'OUT-OF-SCOPE')
    raise SystemExit(0 if ok else 2)
PY
# Ask the gate whether a scope review of port 22100 is allowed at the scenario time
python3 scopecheck.py 127.0.0.1 22100 2026-12-01T10:00:00+00:00 scope-review
# Ask about PostgreSQL's port 5432; || test $? -eq 2 lets the block go on only if the refusal was the gate's status 2
python3 scopecheck.py 127.0.0.1 5432 2026-12-01T10:00:00+00:00 connect || test $? -eq 2
)
```
```text
IN-SCOPE
OUT-OF-SCOPE
```

Here is how the gate decides.

- `allowed()` returns True only if every test on its long line holds: the port list isn't empty and has no duplicates (`len(set(ports)) == len(ports)`, since a set drops repeats), the host is the literal text `127.0.0.1`, the time is at or after the window's start and before its end, the technique is in the technique list, every port is a real integer (`type(p) is int` also refuses `True`, which Python otherwise treats as 1) listed for that host, and no `host:port` pair appears in `excluded`.
- `datetime.fromisoformat` turns text such as `2026-12-01T10:00:00+00:00` into a time Python can compare; a time without its `+00:00` offset can't be compared with the window, so it raises a TypeError and is refused.
- Any error while reading the file or its values (missing file, broken JSON, a missing key, a value of the wrong type) lands in the `except` line, which returns False.
- `Path(__file__).with_name('authorization.json')` finds the JSON file next to the script.
- `require()` is what later scripts call: on refusal it ends the program with `REFUSED: scope, time or technique` and exit status 1 instead of returning False.

The command-line part splits the second argument on commas and accepts only plain digits without a leading zero, so `22200-22209`, `22200,` and ` 22200` are all refused. It prints IN-SCOPE with exit status 0, or OUT-OF-SCOPE with exit status 2. A typing mistake, such as a missing argument, also gives OUT-OF-SCOPE and status 2, so reread your command before treating a refusal as a scope decision. After a call you expect to be refused, `|| test $? -eq 2` runs only when the call failed and succeeds only if its status was exactly 2, so `set -eu` lets the block continue; a crash with any other status still stops it.

### Check your understanding

1. A tester says owning the teaching application lets them test every service on its VM. Explain why it doesn't.
2. What does an IN-SCOPE answer prove, and what does it leave unverified?

## Rules of engagement

### The problem

A target list alone does not tell Jordan whether service detection, bulk downloads, stress tests, or changes are acceptable. Two testers can interpret the same list very differently. The team needs an operational agreement that turns permission into predictable conduct.

### Specify how the test will run

**Rules of engagement** are the agreed operational limits and procedures for an assessment. They connect permitted actions to targets, timing, communication, evidence handling and stopping. The **Engagement window** is the interval in which approved testing may occur. Here its start is inclusive and its end exclusive. A request at exactly 00:00 UTC on December 5 is too late. Spell out the timezone; a local-time misunderstanding can put an otherwise approved test outside the agreed interval.

Many teams keep two documents: an authorization letter, signed by someone with authority over each asset, saying testing is permitted, and the rules of engagement saying how it will run. NIST SP 800-115 lets one signed assessment plan or rules-of-engagement document carry both, and says the owner of another party's network, such as a hosting provider, usually must also consent in writing. This lesson's JSON models both in one file for simplicity; the legal side is in [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4).

Decide whether reconnaissance, authenticated requests and benign proofs need separate approvals. Record prohibited activities explicitly when confusion is likely. This exercise allows connect scans and controlled HTTP requests only against its own programs. It does not authorize password guessing, persistence, exploitation of installed products, denial of service, or collecting real records. Tool defaults are not part of the agreement unless the team reviewed them.

Agree on daily coordination and changes. A new endpoint discovered during a test goes onto a question list, not automatically onto the target list. The tester pauses that line of work, describes the evidence already obtained, and waits for an approved amendment. Record the new version and its effective time. Do not retroactively rewrite the original permission to make an earlier action appear authorized.

The comma-only port grammar below is intentionally restrictive. Nmap supports much richer target and port syntax, but accepting that syntax would make this small checker responsible for interpreting every expansion correctly. The approved list is passed to the tool only after the checker accepts the exact list. A range refusal is a decision about scope representation, not a discovery about the network.

### Worked example: check ports and the end boundary

No scanner runs here. The gate accepts three individually listed ports, rejects a range expression and rejects a time at the exclusive end. The shell accepts only the checker's documented refusal exit code, so an unexpected crash does not look like a successful exercise.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Ask whether connecting to three listed ports is allowed
python3 scopecheck.py 127.0.0.1 22200,22201,22202 2026-12-01T10:00:00+00:00 connect
# Ask about a range of ten ports, expecting a refusal (status 2)
python3 scopecheck.py 127.0.0.1 22200-22209 2026-12-01T10:00:00+00:00 connect || test $? -eq 2
# Ask about port 22200 at the very end of the window, expecting a refusal (status 2)
python3 scopecheck.py 127.0.0.1 22200 2026-12-05T00:00:00+00:00 connect || test $? -eq 2
)
```
```text
IN-SCOPE
OUT-OF-SCOPE
OUT-OF-SCOPE
```

The picture puts the written boundary next to the gate's answers from the first two worked examples.

![The fictional authorization as the scope gate reads it. Targets: host 127.0.0.1 only, ports 22100, 22200, 22201, 22202, 22300, 22400 and 22500. Excluded: 127.0.0.1 ports 1883, 5432 and 8834, plus IPv6, the host and the internet. The window opens at 2026-11-30T00:00:00+00:00 inclusive and closes at 2026-12-05T00:00:00+00:00 exclusive. Seven techniques are listed. A request must match host, every port, time and technique together. The worked examples' results: 22100 scope-review IN-SCOPE, 5432 connect OUT-OF-SCOPE, 22200, 22201 and 22202 connect IN-SCOPE, the range 22200-22209 OUT-OF-SCOPE, 22200 at the window's end OUT-OF-SCOPE. The stop events degraded-service, unexpected-personal-data and scope-unclear each mean stop, contact jdoe, and pwalsh approves restart](assets/22-01-scope.svg)

### Check your understanding

3. A colleague wants to write the scope as a broad range to save typing. Explain why an exact comma-separated list is better in this lab.
4. Jordan wants to send one last request at the exact exclusive end of the window. Explain whether that's allowed.

## Safety and proportionality

### The problem

An approved technique can still cause more harm than the question requires. Repeating a request thousands of times to prove one unauthorized read increases exposure and load without necessarily improving the conclusion. Decide the evidence needed before choosing how much activity to generate.

### Define a small proof and an explicit stop

A **Stop condition** is an agreed event that requires pausing or ending testing. An **Emergency contact** is the person or channel designated for urgent coordination during the assessment. The contact must be reachable during the whole window, with a backup arrangement if necessary. A name without a working route is an incomplete plan. Our fictional channel is enough for a classroom model but would not be enough for a real engagement.

For each test, write a question, expected safe outcome, maximum activity and cleanup step. For example: can a researcher retrieve one other researcher's fake marker? Send one approved request, save the smallest redacted result, then stop. A positive result establishes that one operation failed its policy check. It does not justify exporting a table to calculate the largest possible impact.

Monitor the system while testing. Unexpected errors, sustained response changes, or an operator reporting degradation can trigger the stop rule even when the tester believes the script is harmless. The operator investigates availability, the data owner advises on exposure, and the signer decides whether to resume. The tester should preserve the last action and time without trying extra requests to prove that somebody else's system caused the problem.

Cleanup is part of the test, not an optional favor. Track each process and file the exercise creates. Stop only processes started by that block; broad process-name kills can affect unrelated work. Later lessons wait for their teaching service, perform bounded requests, and stop and wait for that process on exit. If a port is already occupied, fail rather than silently testing whichever service answers.

### Worked example: turn stop conditions into decisions

This block loads the same authorization and prints the agreed decisions. It is a decision rehearsal, not a live health monitor. The output makes the distinction clear: the proof budget is one fake record and one request, while the stop list applies before any further investigative activity.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Pass the gate, then print the stop rule for each stop event in the authorization and the proof budget
python3 - <<'PY'
import json
from scopecheck import require
require('127.0.0.1', [22100], 'scope-review')
a = json.load(open('authorization.json'))
for event in ['degraded-service', 'unexpected-personal-data', 'scope-unclear']:
    print(event + ': STOP; contact jdoe; pwalsh approves restart' if event in a['stop'] else 'MISSING RULE')
print('Proof budget: one fake record, one request, no bulk export')
PY
)
```
```text
degraded-service: STOP; contact jdoe; pwalsh approves restart
unexpected-personal-data: STOP; contact jdoe; pwalsh approves restart
scope-unclear: STOP; contact jdoe; pwalsh approves restart
Proof budget: one fake record, one request, no bulk export
```

### Check your understanding

5. A client asks why the tester stopped at one record instead of exporting everything. Explain why the one-record proof is enough.
6. Testing degraded the service and the tester wants to carry on. Explain who decides whether it resumes under this fictional agreement.

## Evidence and privacy

### The problem

A screenshot or response capture can expose more than the flaw. Session values, email addresses and unrelated records often travel beside the field that proves the problem. Saving the entire response by habit creates a second collection of sensitive material to protect.

### Preserve the claim while reducing the data

Decide what the report needs: a target, preconditions, request description, expected rule, observed result and a reference to supporting evidence. For an unauthorized read, a fake record identifier can prove that the wrong object was returned without retaining the whole object's personal fields. Prefer synthetic records specifically prepared by the data owner. If unexpected real personal data appears, follow the stop rule instead of continuing to see how much is available.

The example builds a new evidence object from an allowlist of fields. This is easier to reason about than deleting two known secrets from a large unknown object. A deletion-based filter may miss a new field added next week. The raw teaching record exists only in the running Python process; the saved file contains the redacted representation. This does not claim secure memory erasure. It demonstrates avoiding an unnecessary raw evidence file in the first place.

Hash the saved bytes after redaction. A later reviewer can compare that digest with the supplied evidence to detect a mismatch. A matching hash does not prove truthful capture, permission, source identity or correct interpretation. Someone who can replace both the file and the digest can create a consistent false pair. Keep the evidence index and approval record under suitable review controls, and state how the record was collected.

Agree on storage access, delivery and retention before gathering material. Our seven-day retention statement is a fictional classroom policy, not a universal legal requirement. An actual organization must resolve its obligations with the appropriate owner. Record deletion or retention decisions; avoid copying private evidence into public bug trackers, portfolio screenshots, or unrestricted chat histories.

### Worked example: redact first, then hash

The output retains the fake record label, replaces the owner and never saves the fake email or session. The digest covers exactly the JSON line shown, including its final newline. An editor that reformats the file will change its bytes and therefore its hash even if its visible meaning seems unchanged.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Pass the gate, keep only the allowlisted fields of a fake record (owner redacted), save it as evidence.json and print its SHA-256
python3 - <<'PY'
import hashlib, json
from pathlib import Path
from scopecheck import require
require('127.0.0.1', [22100], 'scope-review')
record = {'record': 'FAKE-7', 'owner': 'dana', 'email': 'FAKE-dana@example.invalid', 'session': 'sess-FAKE-dana-0001'}
safe = {'record': record['record'], 'owner': '[redacted]', 'result': 'teaching sample only'}
p = Path('evidence.json')
p.write_text(json.dumps(safe, sort_keys=True) + '\n')
print(p.read_text(), end='')
print('sha256 ' + hashlib.sha256(p.read_bytes()).hexdigest())
PY
)
```
```text
{"owner": "[redacted]", "record": "FAKE-7", "result": "teaching sample only"}
sha256 21beac926c7dbf08a28fb9d2c8ad6769827bc17eebe671aca38f32a395a2dee4
```

### Check your understanding

7. A colleague hashed the evidence before redacting it. Explain why the digest should come after the redaction.
8. A colleague points to a matching SHA-256 digest as proof the test was authorized. Explain what the digest does and doesn't show.

## Ethics, privacy and authorization

### The problem

The most difficult decision often occurs after an unexpected discovery. The next request might reveal an important problem, but it might also cross the agreed boundary. Curiosity, technical ability and a wish to help do not amend permission.

### Practice decisions before a surprise

Separate observing an unexpected fact from investigating it further. If an approved response names another service, document the reference without contacting that service. Ask the signer to resolve scope with its owner. If the reference includes personal data, restrict the evidence and notify the data owner through the agreed channel. The relevant question is what you are allowed to do next, not whether the discovery seems valuable.

Be honest about negative results. "No flaw observed in these cases" differs from "the portal is secure." A short window, one role, or one route leaves uncertainty. Record coverage and exclusions so the recipient can decide what follow-up is justified. A tester who stops at a boundary has completed an important part of the assignment even if the resulting report is less dramatic.

Keep reporting and disclosure within the agreement. A customer report may include enough detail for the owner to reproduce a flaw while a public summary should omit unnecessary sensitive detail. Do not contact third parties or publish findings merely because a template mentions disclosure. The signer and the relevant owner must coordinate the next step. This exercise produces local files only and sends nothing to anyone.

### Worked example: rehearse three surprises

Read each row aloud as a decision: what stops, who is contacted, and who can approve the next action? The final check confirms that port 8834, where the course's Kali VM had an unrelated web service, remains out of scope. There is no connection to it. This distinction between a policy check and a network probe keeps the rehearsal inside its intended boundary.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Pass the gate, print the decision table and ask the gate whether unlisted port 8834 is allowed
python3 - <<'PY'
from scopecheck import require, allowed, SCENARIO_TIME
require('127.0.0.1', [22100], 'scope-review')
print('Situation | Decision | Authority')
print('Unlisted service | Do not connect; request scope amendment | pwalsh')
print('Real personal data | Stop; restrict evidence; notify | dana and pwalsh')
print('Service degraded | Stop; contact operator | jdoe and pwalsh')
print('Unlisted target allowed:', allowed('127.0.0.1', [8834], SCENARIO_TIME, 'connect'))
PY
)
```
```text
Situation | Decision | Authority
Unlisted service | Do not connect; request scope amendment | pwalsh
Real personal data | Stop; restrict evidence; notify | dana and pwalsh
Service degraded | Stop; contact operator | jdoe and pwalsh
Unlisted target allowed: False
```

### Check your understanding

9. What should Jordan do after an approved response names an unlisted service?
10. A client asks why the final report spends space on exclusions and coverage gaps. Explain why they belong there.

## Common mistakes

**Treating an address as blanket permission.** Use host, port, technique and time together, and confirm the intended program occupies the port.

**Letting tool defaults set scope.** Review expanded targets before execution. A convenient default can touch unrelated services.

**Continuing after a stop condition.** Preserve the last action, notify the agreed contact and wait for the designated restart decision.

**Hashing excessive evidence.** A digest does not make a raw session value appropriate to retain. Minimize first.

## Try it

This exercise takes about twenty minutes. Work in `~/m22lab` after running the worked examples above in order. Every part uses `authorization.json` and `scopecheck.py`; if either is missing, rerun the first worked example's block ("create the written boundary"), which rewrites both. Every part is safe to repeat: nothing is appended, and Part 4 overwrites its own file.

**Part 1: Refuse a time before the window**

Purpose: confirm the start of the window is enforced, not only the end.

Do: check a request one second before the scenario window begins.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Ask about port 22200 one second before the window opens, expecting a refusal (status 2)
python3 scopecheck.py 127.0.0.1 22200 2026-11-29T23:59:59+00:00 connect || test $? -eq 2
)
```
```text
OUT-OF-SCOPE
```

Expected: one line, `OUT-OF-SCOPE`, and the block ends without an error message.

If it differs: `IN-SCOPE` means your `authorization.json` has a different window, so rerun the first worked example's block. A `No such file` message or a Python traceback means you aren't in `~/m22lab` or the files are missing.

**Part 2: Refuse a mixed set**

Purpose: see that one out-of-scope port refuses the whole request instead of being quietly dropped.

Do: mix one approved port with PostgreSQL's port 5432.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Ask about one approved port plus 5432 in the same request, expecting a refusal (status 2)
python3 scopecheck.py 127.0.0.1 22200,5432 2026-12-01T10:00:00+00:00 connect || test $? -eq 2
)
```
```text
OUT-OF-SCOPE
```

Expected: `OUT-OF-SCOPE`, although 22200 alone is approved.

If it differs: `IN-SCOPE` means 5432 was added to your copy's targets and removed from `excluded`; rerun the first worked example's block.

**Part 3: Redact a record with a new field**

Purpose: test whether the evidence example's allowlist still protects you when the input changes.

Do: a second fake record arrives with a field the redaction code has never seen, a phone number. Apply the same allowlist to it without changing the code, and check whether the new field reaches the saved line.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Pass the gate and apply the same field allowlist to a second fake record that has a phone number, then print the saved line, the field counts and whether the phone number was kept
python3 - <<'PY'
import json
from scopecheck import require
require('127.0.0.1', [22100], 'scope-review')
record = {'record': 'FAKE-8', 'owner': 'dana', 'email': 'FAKE-dana@example.invalid', 'session': 'sess-FAKE-dana-0002', 'phone': 'FAKE-555-0100'}
safe = {'record': record['record'], 'owner': '[redacted]', 'result': 'teaching sample only'}
line = json.dumps(safe, sort_keys=True)
print(line)
print('fields received:', len(record), 'fields kept:', len(safe))
print('new phone field retained:', 'FAKE-555-0100' in line)
PY
)
```
```text
{"owner": "[redacted]", "record": "FAKE-8", "result": "teaching sample only"}
fields received: 5 fields kept: 3
new phone field retained: False
```

Expected: the same three fields as in the evidence example, with `FAKE-8`, and a last line ending in `False`.

If it differs: `True` means the pasted block was changed so that `safe` copies more fields; paste it again unchanged. `REFUSED: scope, time or technique` means `authorization.json` changed; rerun the first worked example's block.

**Part 4: Write a scope amendment request**

Purpose: practice the tester's writing when an approved response points at something unlisted.

Scenario: at 10:05 UTC on December 1, 2026, an approved manual-http response from `127.0.0.1:22200` contains a link to an admin page on `127.0.0.1:8834`. You haven't connected to 8834.

Do: run the block. It asks the gate about 8834 (a policy check with no connection) and writes a request skeleton to `amendment-request.txt`. Then replace each `<...>` with your own words, in any text editor or in your notes. Running the block again overwrites the file with the blank skeleton, so copy your answer elsewhere first if you want to keep it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Ask the gate about port 8834 (a policy check, no connection) and write the amendment request skeleton to amendment-request.txt, then print it
python3 - <<'PY'
from pathlib import Path
from scopecheck import allowed, SCENARIO_TIME
ok = allowed('127.0.0.1', [8834], SCENARIO_TIME, 'connect')
lines = [
    'To: pwalsh (signer)',
    'Subject: Scope question, 127.0.0.1:8834',
    'Gate result for connect: ' + ('IN-SCOPE' if ok else 'OUT-OF-SCOPE'),
    'Observed: <what you saw, where, and when in UTC>',
    'Not done: <what you did not do>',
    'Request: <exact host, port, technique and time you ask for>',
    'Owner to confirm: <who must agree besides pwalsh>',
    'Until answered: <what you do meanwhile>',
]
Path('amendment-request.txt').write_text('\n'.join(lines) + '\n')
print(Path('amendment-request.txt').read_text(), end='')
PY
)
```
```text
To: pwalsh (signer)
Subject: Scope question, 127.0.0.1:8834
Gate result for connect: OUT-OF-SCOPE
Observed: <what you saw, where, and when in UTC>
Not done: <what you did not do>
Request: <exact host, port, technique and time you ask for>
Owner to confirm: <who must agree besides pwalsh>
Until answered: <what you do meanwhile>
```

Expected: eight lines print, starting with `To: pwalsh (signer)`, and the gate line agrees with the `False` the ethics worked example printed for 8834. Your filled-in version says what you saw and when, says you did not connect, asks for one exact host, port, technique and time, names who must agree, and says what you do meanwhile. Compare it with the model under "Try it answers".

If it differs: an IN-SCOPE gate line means your `authorization.json` was changed; rerun the first worked example's block. If you can't tell who owns 8834, write that down: finding the owner is part of what you ask Pat to do.

**Part 5: Write a stop decision**

Purpose: practice the stop rule as a written decision, not a script.

Scenario: at 10:20 UTC Joe messages you that the 22200 service is answering slowly, just after your third request.

Do: no command. Write four short lines: what you stop, who you tell and how, what you record, and who decides when testing resumes.

Expected: your note matches the `stop` and `contact` fields of `authorization.json` and the model under "Try it answers".

If it differs: if your note sends a few more requests "to check", reread "Safety and proportionality": the tester preserves the last action and doesn't investigate the degradation.

## Summary

- Confirm the authority behind permission before testing.
- Match the exact host, port, technique and window.
- Refuse an entire proposed set when any member is outside scope.
- Plan a minimal proof, stop conditions and cleanup.
- Minimize evidence before hashing and saving it.
- Record exclusions and uncertainty in the final report.

### Key terms

- **Rules of engagement:** agreed operational limits and procedures for an assessment.
- **Engagement window:** interval in which approved testing may occur.
- **Stop condition:** agreed event requiring testing to pause or end.
- **Emergency contact:** designated person or channel for urgent assessment coordination.

## Check your answers

1. **Different resources can have different owners.** The application's approval does not cover the database or other listeners.
2. **Only the modeled policy matched.** The script does not authenticate the signer, enforce a real clock or prevent bypass.
3. **It names each permitted port.** A range can include resources never approved for the exercise.
4. **No.** The end is exclusive, so the request must be refused.
5. **It proves the bounded claim.** Extra records increase exposure without being necessary for that result.
6. **Pat.** Joe handles operational coordination; the agreement gives Pat restart authority.
7. **The digest must identify the delivered artifact.** Redaction changes bytes, so the original digest would not match.
8. **No.** It tests byte consistency against a recorded value, not permission or truth.
9. **Do not connect.** Record the reference and ask for an explicit scope decision.
10. **They bound the conclusion.** Untested routes and roles remain unknown.

**Try it answers.**

1. The run printed `OUT-OF-SCOPE`: the start boundary had not been reached.
2. The run printed `OUT-OF-SCOPE`: one permitted port does not rescue a mixed set.
3. The run printed `new phone field retained: False`: five fields arrived and three were kept. The allowlist copies only the fields it names, so a field added later is left out without a code change; a deletion-based filter would have needed a new rule.
4. A good request: `Observed: an approved manual-http response from 127.0.0.1:22200 at 2026-12-01T10:05Z linked to an admin page on 127.0.0.1:8834`; `Not done: no connection or request to 8834`; `Request: connect and manual-http to 127.0.0.1:8834 only, inside the current window`; `Owner to confirm: whoever runs the service on 8834 (ask jdoe); the approval for 22200 does not cover it`; `Until answered: 8834 stays excluded; I continue only listed work`. An approval also needs a new version of the authorization with its effective time and 8834 removed from `excluded`; until then the gate keeps refusing it.
5. A good stop note: "Stopped all testing at 10:20 UTC after Joe reported slow responses (stop condition degraded-service). Told Joe through the agreed exercise channel and copied Pat. Recorded my last request and its time and sent nothing more. Waiting for Pat to approve a restart."

## Sources and further reading

Sources checked as of November 19, 2026 (Phoenix). The scope gate and decision examples are original teaching models, not tools recommended by these sources.

- KrebsOnSecurity, [Iowa Prosecutors Drop Charges Against Men Hired to Test Their Security](https://krebsonsecurity.com/2020/01/iowa-prosecutors-drop-charges-against-men-hired-to-test-their-security/) (January 31, 2020): the arrest date, the reduced and then dropped charges, and the unclear ownership of the buildings; this is not legal advice.
- The testers' lawyer, [Settlement in DeMercurio and Wynn v. Dallas County and Chad Leonard](https://thecivilrightslawyer.com/wp-content/uploads/2026/02/Marty-Diaz-Settlement-Statement-on-DW.pdf) (press release, PDF): the January 21, 2026 settlement for $600,000 and the "turf war" description.
- NIST, [SP 800-115: Technical Guide to Information Security Testing and Assessment](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-115.pdf) (September 2008), sections 6 and 7 and Appendix B: planning, coordination, data handling and rules of engagement. Our exact ports, roles and retention period are fictional course decisions.

---

[Module 22 overview](00_Module_overview.md)

Next: [Reconnaissance and enumeration](22-02_recon.md) (Lesson 22.2)

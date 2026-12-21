# Lesson 20.1: The secure development lifecycle

Module 20: Secure development and supply chain · about 90 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

On April 7, 2014, OpenSSL published an advisory for CVE-2014-0160, Heartbleed. A missing bounds check in TLS heartbeat handling could expose up to 64 KB of memory to a connected client or server. A heartbeat is a small keep-alive message: one side sends some data and the other echoes it back, and the flaw let the sender claim more data than it had sent. The advisory identified affected versions and directed users to a corrected release or a temporary build-time workaround. One missing check required work by developers, reviewers, release maintainers and the people running affected systems.

That is why secure development extends beyond writing correct code. Someone must state what correctness means, check the implementation, preserve evidence, distribute a fix and learn from reports after release. A scanner at the end cannot supply a missing requirement or decide who must act on a vulnerability report. This lesson follows one small change through those decisions, keeping its demonstrated behavior separate from the work still owed.

## Before you start

- Recall security requirements, acceptance criteria and traceability from [Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1). We apply those existing ideas to a development change.
- Recall code review and diffs from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7), and testing from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and curl. One block downloads the ASVS file; nothing needs root. Tested on Kali 2026.2 with Python 3.13.12 and re-run on Ubuntu 24.04 under WSL2 with Python 3.12.3, with the same output, including the downloaded file's hash. If you can't run the blocks, the printed output supports reading and reasoning through each step.

All Northstar data here is made up. After the portal incident and the RSX report, Jordan Lee (`jlee`) proposes a bounded export-count change. It does not prove the incident used this bug. The example processes strings locally; it does not contact the portal, the attacker address 203.0.113.77, or the fictional RSX community.

## What you'll be able to do

- Connect a security requirement to an owner, a test and reviewable evidence.
- Review a small input-handling change using both allowed and rejected cases.
- Distinguish a tested correction from a deployed fix and a closed report.
- Select versioned ASVS requirements without claiming a whole-application assessment.

## Requirements and lifecycle

### The problem

"Make exports secure" cannot tell a developer which change to make or a reviewer what result to expect. Dana (`dana`) needs legitimate research exports to keep working. Jordan needs to limit unexpected input without breaking that use. Joe Doe (`jdoe`) needs enough information to operate and recover the service. Their requirements overlap, but one passing function test cannot answer all three people.

### Security work throughout development

A **Secure development lifecycle** integrates security activities into planning, design, implementation, verification, release, operation and retirement. Teams can iterate through these activities in small increments; they do not need to postpone security until a large project reaches a final testing phase. NIST's Secure Software Development Framework (SSDF, Special Publication 800-218) describes practices that can be incorporated into different development models, including responding to vulnerabilities and reducing recurrence.

For this change, the requirement must specify the accepted representation as well as the numeric range. Does whitespace count? Are non-ASCII decimal digits allowed? What happens before conversion if the submitted string is extremely long? These are design decisions, not details a programmer should quietly guess. Record them before reviewing the fix, then revise them deliberately if the product needs different behavior.

A **Security gate** is a decision point with explicit evidence required before work may advance. A gate needs an owner and a consequence for missing evidence. A label saying "security checked" is not a gate if anyone can apply it without a review. Conversely, blocking every change indefinitely because no system is perfectly secure is not a useful release process. The gate should reflect the risk and scope of the actual change.

### Worked example: record what remains unproved

This teaching checker reads three fictional requirements. It checks whether each record's `owner` and `test` fields are filled in and whether someone recorded `pass` as the evidence. It neither executes the named tests nor authenticates the reviewer. Its purpose is to expose missing work, not to certify the portal.

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m20lab/sdlc && cd ~/m20lab/sdlc
# Write requirements.json: three requirements, each with an owner, a test and its evidence status
cat > requirements.json <<'EOF'
[
 {"id":"REQ-1","rule":"Accept ASCII decimal export counts from 1 to 100","owner":"jlee","test":"count-boundaries","evidence":"pending"},
 {"id":"REQ-2","rule":"Do not return another research group's export","owner":"jlee","test":"cross-group-denied","evidence":"pending"},
 {"id":"REQ-3","rule":"Record release recovery instructions","owner":"jdoe","test":"restore-rehearsal","evidence":"pending"}
]
EOF
# Write gate.py: blocks any requirement whose recorded owner, test or passing evidence is missing (it checks the record, not the evidence)
cat > gate.py <<'PY'
"""Teaching record checker: validates recorded status, not the evidence itself."""
import json, sys
rows = json.load(open(sys.argv[1]))
blocked = []
for r in rows:
    missing = [k for k in ('owner', 'test') if not r.get(k)]
    if r.get('evidence') != 'pass':
        missing.append('passing evidence')
    print(r['id'], 'BLOCK: ' + ', '.join(missing) if missing else 'RECORDED PASS')
    blocked += missing
print('gate:', 'BLOCK' if blocked else 'records complete; reviewer must inspect evidence')
PY
# Run the gate on the requirements
python3 gate.py requirements.json
```
```text
REQ-1 BLOCK: passing evidence
REQ-2 BLOCK: passing evidence
REQ-3 BLOCK: passing evidence
gate: BLOCK
```

All three requirements lack passing evidence. The count test is only one part of the decision. REQ-2 concerns who can retrieve an export, while REQ-3 concerns recovery. Keep those separate so completion of the easy test cannot silently close the harder tasks. A real gate should link to immutable test results for the proposed revision and constrain who can approve an exception.

### Check your understanding

1. A product owner writes the requirement "make exports secure" and moves on. Explain to them why that isn't enough for developers.
2. A colleague treats a recorded passing test in this checker as proof the test ran. Explain whether the checker can show that.

## Secure coding and review

### The problem

Python's `int` converts several representations that Northstar's proposed interface does not accept. Conversion answers whether Python can interpret a value. It does not answer whether this application should accept it. The old function also omits the allowed range. A reviewer who tries only an ordinary count sees a working feature and misses the requirement.

### Review the contract and its callers

Use code review from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) to follow input from the interface to the operation that consumes it. Locate the decision that rejects invalid data and check that callers handle that rejection. Check boundary values, not just a typical middle value. Confirm the intended behavior with the requirement owner when representation rules are ambiguous.

This example first checks the input type and character set, then bounds the representation length, then converts, then checks the numeric range. Limiting length before conversion also avoids processing an unnecessarily large integer representation. The function raises `ValueError` for rejected strings; a web caller would still need to translate that into a safe response. No HTTP error handler is tested here.

OWASP (the Open Worldwide Application Security Project, a nonprofit that publishes free security guidance) has a Secure Code Review Cheat Sheet that distinguishes diff-based reviews, which examine only a change, from baseline reviews, which examine a whole codebase. A small diff is easier to inspect, but context still matters: the corrected function could be unused, or a second route could bypass it. Ask which callers use it, which inputs arrive there, and what evidence ties the test to the code that will be released.

### Worked example: test the original and the correction

The test harness prints an ASCII representation of each string, so the non-ASCII digit is visible as an escape. `None` is the harness's marker for an expected rejection, not a value returned by the corrected function. These are deliberately narrow tests of REQ-1.

The last case, `'\u0661'`, is ARABIC-INDIC DIGIT ONE, the digit 1 as written in Arabic script. Python's `str.isdecimal()` is true for decimal digits in any script, and `int()` converts them, so the corrected function also requires `str.isascii()`, which is true only when every character is plain ASCII. `ascii(text)` returns a printable form of the string with non-ASCII characters written as escapes. `failed += not ok` adds 1 for each failing case, and `sys.exit(bool(failed))` ends the script with exit status 1 if any case failed and 0 if all passed.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/sdlc
# Write counts.py: the old count parser and the fixed one (ASCII digits, 1 to 100 only)
cat > counts.py <<'PY'
def old_count(text):
    return int(text)

def export_count(text):
    # Policy is intentionally narrow: ASCII decimal digits, 1 through 100.
    if not isinstance(text, str) or not text or not text.isascii() or not text.isdecimal():
        raise ValueError('count must be ASCII decimal digits')
    if len(text) > 3:
        raise ValueError('count representation too long')
    value = int(text)
    if not 1 <= value <= 100:
        raise ValueError('count outside 1..100')
    return value
PY
# Write test_counts.py: runs boundary and odd inputs through the parser you name (old or fixed)
cat > test_counts.py <<'PY'
import sys
from counts import old_count, export_count
fn = {'old': old_count, 'fixed': export_count}[sys.argv[1]]
cases = [('1', 1), ('100', 100), ('0', None), ('101', None), ('-1', None),
         ('1.5', None), ('', None), (' 1', None), ('\u0661', None)]
failed = 0
for text, want in cases:
    try:
        got = fn(text)
    except ValueError:
        got = None
    ok = got == want
    failed += not ok
    print(('PASS' if ok else 'FAIL'), ascii(text), 'result=' + str(got))
print('failed:', failed)
sys.exit(bool(failed))
PY
# Test the old parser
python3 test_counts.py old
# Test the fixed parser
python3 test_counts.py fixed
```
```text
PASS '1' result=1
PASS '100' result=100
FAIL '0' result=0
FAIL '101' result=101
FAIL '-1' result=-1
PASS '1.5' result=None
PASS '' result=None
FAIL ' 1' result=1
FAIL '\u0661' result=1
failed: 5
PASS '1' result=1
PASS '100' result=100
PASS '0' result=None
PASS '101' result=None
PASS '-1' result=None
PASS '1.5' result=None
PASS '' result=None
PASS ' 1' result=None
PASS '\u0661' result=None
failed: 0
```

The old function fails five of nine cases. It accepts zero, an excessive count, a negative count, leading whitespace and an Arabic-Indic digit. The corrected function passes all nine. Running the old code first shows the test suite can detect the behavior it was written to prevent. A test that passed on both implementations would not establish that the correction mattered.

Passing these tests does not prove authorization, confidentiality or performance under production load. It also does not settle every representation choice: leading zeros need an explicit decision, which the Try it explores. Keep that uncertainty visible in review rather than describing nine examples as exhaustive validation.

### Check your understanding

3. A developer wants to test only the corrected function. Explain why the old function should face the same cases first.
4. The corrected function passes its tests. Explain to a reviewer what extra question checks whether it matters to the real interface.

## Verification and disclosure

### The problem

An RSX training partner reports unexpected export counts. Jordan has a passing local fix, but the partner still uses the deployed service. Closing the report immediately would confuse code completion with risk reduction. A useful status must say what was tested and what has not yet reached users.

### Keep the report connected to the fix

**Coordinated vulnerability disclosure** is communication among relevant parties to investigate a vulnerability, prepare remediation and coordinate publication of useful information. A receiving team needs a monitored contact, enough reproduction detail, an owner and an update plan. Publication timing depends on the case and the participants. Many researchers and programs set a deadline of their own (Google Project Zero, for example, publishes details 90 days after it notifies a vendor, and its policy page says it plans to shorten that to 60 days on February 2, 2027 and 30 days on January 3, 2028), but no single deadline applies to every case, and this lab uses none.

Keep sensitive reproduction material out of public tickets and broad collaboration channels. Use synthetic data where possible, record affected and corrected versions precisely, and agree how the reporter can confirm the fix. An acknowledgement is not a fix, and a fix is not evidence that every affected deployment updated. The release and operational owners need to close that last gap.

### Worked example: preserve an honest report status

This record is fictional and remains on disk. Nothing is sent to a researcher or sharing community. The command reruns the tests and prints their actual exit status before displaying the report's next update. `subprocess.run` starts `test_counts.py` as a separate program; `capture_output=True, text=True` collects what it prints as text, `returncode` holds its exit status, and the script prints only the last line of its output.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/sdlc
# Write report.json: the made-up vulnerability report record (affected code, fix, owner, next update)
cat > report.json <<'EOF'
{"case":"RSX-DEV-20","fictional":true,"component":"portal export count","affected":"training old_count","reproduction":"test_counts.py old","fixed":"training export_count","owner":"jlee","next_update":"2026-11-13","reporter":"RSX training partner","status":"fix tested locally; release pending"}
EOF
# Run the Python below: run both tests, print each exit code and summary line, then the report's status, owner and next update
python3 - <<'PY'
import json, subprocess
r = json.load(open('report.json'))
for mode in ('old', 'fixed'):
    p = subprocess.run(['python3', 'test_counts.py', mode], capture_output=True, text=True)
    print(mode, 'exit', p.returncode, p.stdout.splitlines()[-1])
print(r['case'], '|', r['status'])
print('owner:', r['owner'], '| next update:', r['next_update'])
PY
```
```text
old exit 1 failed: 5
fixed exit 0 failed: 0
RSX-DEV-20 | fix tested locally; release pending
owner: jlee | next update: 2026-11-13
```

The report says the fix was tested locally and release is pending. That wording matches the evidence. The old implementation exits 1 and the corrected implementation exits 0. Jordan owns the next communication, while the date is a fictional Northstar commitment, not an OWASP deadline. If the release slips, update the reporter instead of silently moving the ticket to done.

### Check your understanding

5. A developer wants to close the report as soon as the local tests pass. Explain why it should stay open.
6. A colleague assumes writing the JSON record tells the reporter their issue was handled. Explain whether it does.

## Tickets and acceptance criteria

### The problem

"Fixed validation" is a weak handoff. Another reviewer cannot tell which requirement changed, what was excluded, or which evidence to inspect. A good development ticket makes the proposed decision reviewable without forcing someone to reconstruct the author's intentions from a chat history.

### Make the scope explicit

Reuse the acceptance criterion and traceability concepts from [Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1). Name the affected behavior, the permitted inputs, the expected rejection behavior, the responsible developer and reviewer, and the evidence needed to accept the change. Include exclusions when they prevent overclaiming. Excluding authorization from this ticket does not remove authorization from the release gate.

Keep a change small enough that its tests and review can be understood together. If a fix also rewrites the export service, updates dependencies and changes deployment permissions, reviewers have several independent risks to assess. Split unrelated work when practical and keep the dependency between necessary changes explicit. A ticket should help reviewers find evidence, not substitute a status field for judgment.

### Worked example: close one requirement without closing the release

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/sdlc
# Write ticket.json: the review ticket for REQ-1 (owner, reviewer, criterion, evidence, what it excludes)
cat > ticket.json <<'EOF'
{"id":"DEV-20","owner":"jlee","reviewer":"dana","requirement":"REQ-1","criterion":"ASCII decimal count in 1..100 accepted; other tested inputs rejected","evidence":"test_counts.py fixed","excluded":"authorization, production deployment, recovery rehearsal","status":"ready for review"}
EOF
# Run the Python below: print the ticket, then mark REQ-1's evidence as pass in a copy, requirements-reviewed.json
python3 - <<'PY'
import json
t = json.load(open('ticket.json'))
for k in ('id', 'owner', 'reviewer', 'requirement', 'criterion', 'evidence', 'excluded', 'status'):
    print(k + ':', t[k])
rows = json.load(open('requirements.json'))
rows[0]['evidence'] = 'pass'
json.dump(rows, open('requirements-reviewed.json', 'w'), indent=2)
PY
# Run the gate on the reviewed copy
python3 gate.py requirements-reviewed.json
```
```text
id: DEV-20
owner: jlee
reviewer: dana
requirement: REQ-1
criterion: ASCII decimal count in 1..100 accepted; other tested inputs rejected
evidence: test_counts.py fixed
excluded: authorization, production deployment, recovery rehearsal
status: ready for review
REQ-1 RECORDED PASS
REQ-2 BLOCK: passing evidence
REQ-3 BLOCK: passing evidence
gate: BLOCK
```

REQ-1 is recorded as passing, but REQ-2 and REQ-3 still block the release. The ticket says ready for review, not approved or deployed. Its evidence field names the test command; a real review would also need the precise revision and retained results. Those limitations matter because this simple checker would believe a manually edited `pass` string.

The picture follows REQ-1 through this lesson's worked examples, from the requirement to the gate's verdict.

![One requirement, REQ-1, followed through the lesson's worked examples: written with owner jlee and test count-boundaries; the nine test cases fail 5 of 9 on old_count and 0 of 9 on export_count; ticket DEV-20 is ready for review with dana as reviewer and excludes authorization, production deployment and recovery rehearsal; the gate then records REQ-1 as a recorded pass but still blocks on REQ-2 and REQ-3, so the gate says BLOCK; and report RSX-DEV-20 stays open: fix tested locally, release pending](assets/20-01-gate.svg)

### Check your understanding

7. A colleague sees authorization listed under the ticket's exclusions and wants it dropped from the release requirements too. Explain why it stays there.
8. A reviewer is handed a bare test filename as evidence. Explain what's missing for it to be durable review evidence.

## OWASP ASVS as a requirements checklist

### The problem

A team inventing its checklist from memory can miss whole categories of application behavior. A published standard helps it ask broader questions, but copying a requirement identifier into a ticket is not proof that the requirement is satisfied.

### Select requirements and preserve their version

The **OWASP Application Security Verification Standard (ASVS)** provides application security requirements for design and verification. This lesson pins version 5.0.0, published May 30, 2025. ASVS gives each requirement a level from 1 to 3, shown in the CSV's `L` column. Level 1 is the minimum starting set, about 20% of the requirements; an application that targets level 2 must meet every level 1 and level 2 requirement, and level 3 adds the rest. Include the version when citing a requirement because identifiers and wording can change. ASVS recommends the form `v<version>-<chapter>.<section>.<requirement>` with a lowercase v, for example `v5.0.0-2.2.1`. Record applicability, implementation, evidence and remaining gaps alongside the reference.

For the count change, examine section V2.2 Input Validation, which sits in chapter V2 Validation and Business Logic, and compare its complete requirements with the local tests. In 5.0.0 that section holds three requirements: V2.2.1 and V2.2.2 at level 1 and V2.2.3 at level 2. The worked example below prints only the two level 1 rows. A requirement about validation across an application is broader than one helper function. Other types, lengths, entry points and business rules remain outside this demonstration. Do not call the portal "ASVS compliant" because one test suite passed or because a requirement's level is 1.

### Worked example: inspect the pinned requirements

Download the public CSV and verify its full digest. The download block has no captured output here; the analysis below uses the exact downloaded copy. A mismatched digest means stop and investigate the changed file, not replace the expected hash automatically. In the first block, `curl -fL -o asvs.csv` follows redirects (`-L`), fails instead of saving an error page (`-f`) and writes to the named file (`-o`). `sha256sum -c -` reads the expected digest and file name from standard input and prints `asvs.csv: OK` when they match. This block needs internet access. Without it, curl prints an error and `sha256sum` reports that it can't open `asvs.csv`; the second block then stops with a `FileNotFoundError` traceback, and so does Try it Part 4. In that case read the captured outputs here and in Try it and reason from them.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m20lab/sdlc && cd ~/m20lab/sdlc
# Download the OWASP ASVS 5.0.0 requirements as asvs.csv (-f fail on HTTP error, -L follow redirects, -o file name)
curl -fL -o asvs.csv https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv
# Check the download against the expected SHA-256 (sha256sum -c reads the hash and name from standard input, -)
echo '98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680  asvs.csv' | sha256sum -c -
```

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/sdlc
# Run the Python below: check the file's hash again, count the ASVS requirements and print V2.2.1 and V2.2.2
python3 - <<'PY'
import csv, hashlib
from pathlib import Path
b = Path('asvs.csv').read_bytes()
assert hashlib.sha256(b).hexdigest() == '98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680'
rows = list(csv.DictReader(b.decode().splitlines()))
print('ASVS 5.0.0 requirements:', len(rows))
for row in rows:
    if row['req_id'] in ('V2.2.1', 'V2.2.2'):
        print('v5.0.0-' + row['req_id'][1:], '| level', row['L'], '|', row['section_name'])
print('REQ-1: partial evidence only; full application assessment not performed')
PY
```
```text
ASVS 5.0.0 requirements: 345
v5.0.0-2.2.1 | level 1 | Input Validation
v5.0.0-2.2.2 | level 1 | Input Validation
REQ-1: partial evidence only; full application assessment not performed
```

The file contains 345 requirement rows. The selected identifiers are versioned. The last line is a fixed reminder the script always prints, not a result it worked out: nothing in the script compares REQ-1's tests with the requirement text. That comparison is your job. Read the actual `req_description` fields before assigning coverage; the printed labels deliberately avoid pretending that a section name describes every obligation. Use the standard to discover work, then use tests and review to support a scoped conclusion.

### Check your understanding

9. A colleague asks why the requirement reference bothers to say `v5.0.0`. Explain what the version adds.
10. A manager reads the passing count tests as compliance with the whole Input Validation section. Explain why that's too strong a claim.

## Common mistakes

**Treating conversion as validation.** A language's accepted syntax can be wider than the product's contract. Specify and test the intended representation.

**Checking only the corrected code.** Confirm the regression tests fail on the old behavior, then pass on the fix.

**Closing the release with one passing test.** Keep authorization, recovery and other requirements visible even when this ticket excludes them.

**Using a checklist as a certificate.** A requirement reference needs scoped evidence and review; a populated JSON field is not independent verification.

## Try it

Allow 30 minutes. Stand in `~/m20lab/sdlc` and predict each result before running a block. The parts reuse files the worked examples made there: `counts.py` (from "Worked example: test the original and the correction"), `requirements.json` and `gate.py` (from "Worked example: record what remains unproved"), `requirements-reviewed.json` (from "Worked example: close one requirement without closing the release") and `asvs.csv` (from "Worked example: inspect the pinned requirements"). If any is missing, for example in a fresh lab guest, rerun those worked-example blocks in lesson order first. They overwrite their own files, so running them twice is safe. Everything works the same in WSL2 and in an Ubuntu 24.04 VM, and nothing needs sudo.

**Part 1: Test leading zeros**

Purpose: find a representation choice that REQ-1 doesn't settle yet.

Do: run the block, then decide whether the requirement should explicitly accept leading zeros.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/sdlc
# Run the Python below: try the fixed parser on counts with leading zeros
python3 - <<'PY'
from counts import export_count
for text in ('001', '0001', '99'):
    try:
        print(ascii(text), 'accepted:', export_count(text))
    except ValueError as e:
        print(ascii(text), 'rejected:', e)
PY
```
```text
'001' accepted: 1
'0001' rejected: count representation too long
'99' accepted: 99
```

Expected: `001` is accepted as 1, `0001` is rejected by the length check, and `99` is accepted.

If it differs: `ModuleNotFoundError: No module named 'counts'` means you aren't in `~/m20lab/sdlc` or `counts.py` is missing; rerun the worked example's block. Other accept or reject lines mean your `counts.py` was changed; rerun that block to restore it.

**Part 2: Probe more representations that int accepts**

Purpose: check both functions against inputs that Python's `int` converts but REQ-1 doesn't allow: a plus sign, an underscore between digits, a double zero and a trailing newline.

Do: run the block and compare each `old` line with the `fixed` line under it.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/sdlc
# Run the Python below: try four odd inputs on the old and the fixed parser, one line each
python3 - <<'PY'
from counts import old_count, export_count
for text in ('+5', '1_0', '00', '1\n'):
    for name, fn in (('old', old_count), ('fixed', export_count)):
        try:
            print(name, ascii(text), 'accepted:', fn(text))
        except ValueError as e:
            print(name, ascii(text), 'rejected:', e)
PY
```
```text
old '+5' accepted: 5
fixed '+5' rejected: count must be ASCII decimal digits
old '1_0' accepted: 10
fixed '1_0' rejected: count must be ASCII decimal digits
old '00' accepted: 0
fixed '00' rejected: count outside 1..100
old '1\n' accepted: 1
fixed '1\n' rejected: count must be ASCII decimal digits
```

Expected: eight lines. Python's `int` allows a sign, underscores between digits and surrounding whitespace, so the old function accepts all four inputs. The corrected function rejects all four: `00` by the range check, the other three by the character check.

If it differs: a `fixed` line that says `accepted` means your `counts.py` isn't the lesson's; rerun the worked example's block. Each of these inputs is a candidate case for `test_counts.py`, and a reviewer would ask for them.

**Part 3: Remove an owner**

Purpose: confirm that passing evidence alone doesn't satisfy the gate when nobody owns the requirement.

Do: run the block. It writes a labeled copy, `requirements-no-owner.json`, with REQ-1's owner emptied, and leaves `requirements-reviewed.json` unchanged. Rerunning it just rewrites the copy; `rm requirements-no-owner.json` removes it.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/sdlc
# Run the Python below: copy the reviewed requirements with REQ-1's owner blanked, as requirements-no-owner.json
python3 - <<'PY'
import json
rows = json.load(open('requirements-reviewed.json'))
rows[0]['owner'] = ''
json.dump(rows, open('requirements-no-owner.json', 'w'))
PY
# Run the gate on that copy
python3 gate.py requirements-no-owner.json
```
```text
REQ-1 BLOCK: owner
REQ-2 BLOCK: passing evidence
REQ-3 BLOCK: passing evidence
gate: BLOCK
```

Expected: REQ-1 prints `BLOCK: owner` even though its evidence is `pass`, and REQ-2 and REQ-3 still block for missing passing evidence.

If it differs: `FileNotFoundError` for `requirements-reviewed.json` means the ticket worked example hasn't run in this folder; rerun it (it needs `requirements.json` and `gate.py` from the first worked example).

**Part 4: Map the bound to ASVS**

Purpose: find which ASVS requirement Jordan's 1 to 100 export bound speaks to, and what evidence would show it's met.

Do: run the block, read the five rows, then pick the one that fits and say what would show it's met.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/sdlc
# Run the Python below: list the ASVS Business Logic Security requirements (section V2.3), first 12 words each
python3 - <<'PY'
import csv
rows = [r for r in csv.DictReader(open('asvs.csv', encoding='utf-8')) if r['section_id'] == 'V2.3']
print('Business Logic Security requirements:', len(rows))
for r in rows:
    print('v5.0.0-' + r['req_id'][1:], '| level', r['L'], '|', ' '.join(r['req_description'].split()[:12]), '...')
PY
```
```text
Business Logic Security requirements: 5
v5.0.0-2.3.1 | level 1 | Verify that the application will only process business logic flows for the ...
v5.0.0-2.3.2 | level 2 | Verify that business logic limits are implemented per the application's documentation to ...
v5.0.0-2.3.3 | level 2 | Verify that transactions are being used at the business logic level such ...
v5.0.0-2.3.4 | level 2 | Verify that business logic level locking mechanisms are used to ensure that ...
v5.0.0-2.3.5 | level 3 | Verify that high-value business logic flows require multi-user approval to prevent unauthorized ...
```

Expected: five requirements, `v5.0.0-2.3.1` to `v5.0.0-2.3.5`, at levels 1, 2, 2, 2 and 3.

If it differs: `FileNotFoundError` for `asvs.csv` means the download hasn't run in this folder; rerun the worked example's download block, which needs internet access. Without network, read the captured output above and answer from it. If the worked example's digest check didn't print `asvs.csv: OK`, stop: your file isn't the pinned copy and its rows may differ.

**Part 5: Rewrite REQ-1 as a testable requirement**

Purpose: practice the writing a reviewer needs. REQ-1's one-line rule leaves the owner's decisions implicit.

Do: run the block. It creates `req1-testable.txt` only if the file doesn't exist yet, then checks which fields you've filled in. Open the file in any text editor (for example `nano req1-testable.txt`; Ctrl+O saves and Ctrl+X exits), replace each `TODO` with your text on the same line, save, and run the block again. Cover the owner, the accepted representation (including your leading-zero decision), the range, what happens on rejection, and the evidence a reviewer should inspect. To start over, run `rm req1-testable.txt` and rerun the block.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/sdlc
# Write the skeleton requirement only if the file doesn't exist yet ([ -e ]), so your edits are never overwritten
[ -e req1-testable.txt ] || cat > req1-testable.txt <<'EOF'
Requirement: REQ-1 export count
Owner: TODO
Accepted representation: TODO
Range: TODO
Rejection behavior: TODO
Evidence: TODO
EOF
# Run the Python below: report each line of req1-testable.txt as filled or MISSING (empty or TODO)
python3 - <<'PY'
for line in open('req1-testable.txt', encoding='utf-8'):
    label, _, text = line.rstrip('\n').partition(':')
    print(label + ':', 'MISSING' if text.strip() in ('', 'TODO') else 'filled')
PY
```
```text
Requirement: filled
Owner: MISSING
Accepted representation: MISSING
Range: MISSING
Rejection behavior: MISSING
Evidence: MISSING
```

Expected: on the first run, `Requirement` prints `filled` and the other five lines print `MISSING`. After your edit, all six print `filled`.

If it differs: the check only sees whether a line has text after its colon; it can't judge your wording. A line you deleted or retyped without its label and colon won't be checked, so keep the labels exactly. Compare your text with the model under "Check your answers".

**Part 6: Write the status update to the reporter**

Purpose: practice telling a reporter what is and isn't done without overclaiming.

Do: using `report.json` and the output of "Worked example: preserve an honest report status", write four to six sentences to the RSX training partner in a file such as `status-update.txt` (any editor) or on paper. Say what was tested, what is still pending, who owns the case and when the next update comes. Keep reproduction detail out of it. Nothing is sent anywhere.

Expected: a short note that a reader outside Northstar could act on, with no claim that the issue is fixed in the service they use.

If it differs: if your draft says "fixed", "resolved" or "closed", reread the report's `status` field and Check your understanding question 5, then rewrite it.

## Summary

- Secure development connects requirements, implementation, verification, release and response.
- A useful gate names its required evidence and leaves missing work visible.
- Tests should fail on the original defect and pass on the correction.
- Reports remain open when the fix has not reached the affected deployment.
- Development tickets carry acceptance criteria, scope, owners and evidence.
- Versioned ASVS references guide verification without replacing it.

### Key terms

- **Secure development lifecycle:** Integration of security activities throughout software development and operation.
- **Security gate:** A decision point with explicit security evidence required before work advances.
- **Coordinated vulnerability disclosure:** Communication among relevant parties to investigate, remediate and coordinate publication of a vulnerability.
- **OWASP Application Security Verification Standard (ASVS):** A standard of application security requirements used in design and verification.

## Check your answers

1. **It is not testable.** State accepted representations, range, rejection behavior and scope so a reviewer can compare evidence with the requirement.
2. **No.** The checker trusts fields in a JSON record. A real reviewer must inspect the test result and its connection to the proposed revision.
3. **To demonstrate sensitivity to the defect.** The original has five failures, so passing on the correction is meaningful for those tested behaviors.
4. **Check the callers.** Establish that each relevant entry point actually uses this validation and handles rejection correctly.
5. **Deployment is still pending.** The reporter's affected system has not been shown to run the corrected version.
6. **No.** It is a local teaching record; a real process needs an actual communication channel and acknowledgement.
7. **Ticket scope and release scope differ.** This change proves one behavior; the whole release still needs authorization evidence.
8. **Revision and result identity.** Preserve the exact code revision, test inputs, execution results and review decision so later readers can inspect them.
9. **To preserve meaning.** A later standard can reuse or change an identifier; the version binds the reference to the intended requirements.
10. **No.** One function and nine cases do not cover all application input paths or every requirement in that section.

**Try it answers.**

1. `001` was accepted as 1, `0001` was rejected because the representation is too long, and `99` was accepted. This is the implementation's actual policy; clarify leading zeros with the owner instead of guessing the product intent.
2. The old function accepts `'+5'` as 5, `'1_0'` as 10, `'00'` as 0 and `'1\n'` as 1. The corrected function rejects `'+5'`, `'1_0'` and `'1\n'` with `count must be ASCII decimal digits` and `'00'` with `count outside 1..100`. Add these cases to `test_counts.py` so the next change can't quietly widen the accepted forms.
3. REQ-1 printed `BLOCK: owner` even with passing evidence. REQ-2 and REQ-3 remained blocked for missing passing evidence.
4. The real run printed five requirements, `v5.0.0-2.3.1` to `v5.0.0-2.3.5`. **The bound is a business logic limit.** `v5.0.0-2.3.2` (level 2) asks that business logic limits be implemented as the application's documentation says. Jordan's change meets it only with both halves: the documented limit, the ticket's 1 to 100, and the tests that show the export enforces it. The other four, step order, transactions, locking and multi-user approval, are separate design questions the count tests don't touch. Read each requirement's full wording before mapping evidence to it.
5. **A model answer.** Owner: Jordan, with Dana as reviewer. Accepted representation: one to three ASCII digits 0 to 9, with no sign, spaces, separators or other characters; state the leading-zero decision (the current code accepts `001`, so rejecting leading zeros means a code change and a new test). Range: 1 to 100 inclusive. Rejection behavior: no export runs, and the caller returns a safe error message that doesn't echo internal details. Evidence: `test_counts.py` cases, including the Part 2 inputs, failing on `old_count` and passing on the exact revision proposed for release, with retained results.
6. **A model answer.** "Thanks for your report on export counts (case RSX-DEV-20). We reproduced the behavior in a training copy and have a corrected check that passes our local tests, which also fail on the old code. The correction hasn't been released, so the service you use still behaves as before. Jordan owns this case and will update you by November 13, 2026, or sooner when the release happens, including how you can confirm the fix." It names what was tested, what's pending, the owner and the date, and it doesn't call the issue fixed.

## Sources and further reading

Sources and facts checked as of November 6, 2026 (the SSDF draft status and Project Zero's policy on December 21, 2026). Real public standards and advisories are separate from the fictional Northstar exercise.

- OpenSSL, [Security advisory, April 7, 2014](https://openssl-library.org/news/secadv/20140407.txt): missing heartbeat bounds check and remediation.
- NIST, [SP 800-218, SSDF version 1.1](https://csrc.nist.gov/pubs/sp/800/218/final) (February 2022): integrating secure development practices into a lifecycle. SP 800-218 Rev. 1 (SSDF version 1.2) was still an [initial public draft](https://csrc.nist.gov/pubs/sp/800/218/r1/ipd) on November 19, 2026 (published December 17, 2025; comments closed January 30, 2026); recheck practice IDs when it is final.
- OWASP, [Secure Code Review Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Code_Review_Cheat_Sheet.html): contextual review of code and changes.
- Google Project Zero, [Vulnerability Disclosure Policy](https://projectzero.google/vulnerability-disclosure-policy.html) (checked December 21, 2026): a "Full 90" policy, with planned moves to "Full 60" on February 2, 2027 and "Full 30" on January 3, 2028.
- OWASP, [Vulnerability Disclosure Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html): reporting channels, coordination and communication.
- OWASP, [ASVS overview](https://asvs.owasp.org/) and [version 5.0.0 CSV](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv): versioned requirements; CSV fetched and SHA-256 verified in the VM.
- OWASP, [What is the ASVS? (ASVS 5.0.0)](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x03-What-is-the-ASVS.md): the three levels and the recommended `v<version>-` reference format.

---

[Module 20 overview](00_Module_overview.md)

Next: [Memory safety and memory corruption](20-02_memory-safety.md) (Lesson 20.2)

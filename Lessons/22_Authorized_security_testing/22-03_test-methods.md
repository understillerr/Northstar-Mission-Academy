# Lesson 22.3: Manual and automated testing

Module 22: Authorized security testing · about 95 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

In November 2018, KrebsOnSecurity reported that a usps.com API tied to the Informed Visibility service let any logged-in user look up other users' account details, including email addresses, street addresses and phone numbers, across some 60 million accounts. Signing in worked. What was missing was a check on whether the requester was allowed to see the record. A researcher said he had reported the problem more than a year earlier without a response; USPS addressed it after Krebs contacted the agency. A test that confirms login works, or that anonymous requests are refused, would not have caught this, and finding the flaw was not the same as getting it fixed.

Northstar needs both credible findings and a clear account of coverage. A short automated checklist can run consistently while missing a role boundary that a person notices immediately. A person concentrating on access policy can overlook a response header that a simple script catches every time. This lesson combines those methods and adds a local configuration review. Each result records what was tested, rather than treating the word PASS as a verdict on the whole application.

## Before you start

- Recap the authorization matrix and object/function boundaries from [Broken access control](../21_Web_and_API_security/21-03_broken-access-control.md) (Lesson 21.3).
- Complete [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1) and keep its two files in `~/m22lab`. If `authorization.json` or `scopecheck.py` is missing, rerun that lesson's first block.
- Recall file modes from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and the GNU `find` and `stat` that Ubuntu includes. Nothing needs root or extra packages. Every captured output below was confirmed byte for byte in WSL2 Ubuntu 24.04 with Python 3.12.3 on November 13, 2026; the outputs were first captured on Kali Rolling with Python 3.13.12.

All records, accounts and tokens are fake. The app uses only `127.0.0.1:22300`. Static tokens and a single fake password simplify the exercise and are not a production login design. The mode review uses a temporary directory in Linux's own `/tmp` because Windows-backed folders (a VM's shared folder, or `/mnt/c` under WSL2) do not reliably represent Unix permission changes. It prints only relative filenames and removes that temporary directory automatically.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Describe an automated checklist's exact coverage and omissions.
- Test a role boundary with both allowed and denied requests.
- Review a configuration file's access and contents without exposing a secret.
- Combine findings into a remediation and retest plan.

## Manual and automated methods

### The problem

Jordan Lee (`jlee`) receives a checklist with three green checks: health responds, anonymous report access is denied, and an administrator can read the report. It looks reassuring. None of those cases asks whether an ordinary authenticated analyst can read the same administrative report. The checklist is accurate about its observations and incomplete about the policy.

### Use automation for repetition and people for questions

An automated method executes a defined set of inputs and comparisons. It is valuable when the same checks must be repeated after changes or across a known inventory. Its strength is consistency, but that consistency also repeats omissions. A script cannot test a business rule that nobody supplied. Inspect the target list, role set, expected results and failure handling before relying on its summary. In a real web test the automated method is often a DAST scanner, covered in [Security testing tools: SAST, DAST and SCA](../20_Secure_development_and_supply_chain/20-03_sast-dast-sca.md) (Lesson 20.3), and the same questions apply: it tests only the routes it found and the identities it was given, so a scan without a login never reaches pages behind sign-in.

Manual testing involves a person choosing and interpreting actions in context. It may still use a script to send a request or print a table. The distinction here is who supplies the question and the policy judgment, not whether fingers type every HTTP byte. In the next concept, a person specifies the authorization matrix and a small loop executes it consistently.

Use a coverage record with one row per question. Include the route, identity, expected rule, test input, observed result and evidence. A count of passed checks is meaningful only alongside that record. Ten checks for the same public health endpoint do not replace one check for a sensitive administrative operation. Repetition improves confidence in a particular behavior; breadth asks different questions.

The first checklist also examines an `X-Debug` response header. It flags that header even though the access cases pass. The app sends the header on every response, errors included, but the checklist looks only at the `/health` reply. For this fictional deployment, the owner does not want an internal build label returned. This is a configuration finding with a bounded impact, not proof of account compromise. A tester focused on authorization might miss it, which is why the two methods are complementary.

### Avoid shortcuts in interpreting automation

A tool error must not count as a successful negative test. The client below returns every HTTP status it receives, including 401, 403 and 500, as a number for the caller to compare with the expected one. Anything else stops the script with a traceback: a refused connection or a timeout (urllib raises `URLError` or a timeout error), a body that isn't JSON (`json.loads` raises `ValueError`), and a login that doesn't return 200 (`login` uses `assert`, so you see an `AssertionError`). Stopping is the point: a crash can't be miscounted as a refusal. The `assert` is a teaching shortcut, though: Python skips assert statements when it runs with `-O`, so a real tool should check the status with an `if` and raise its own error. A timeout is not the same as a deliberate 401 or 403 response. Keep this distinction in larger scanners: parse failures, expired sessions and empty responses can otherwise make every protected route appear safely inaccessible.

Review the state in which the test runs. A request sent without a valid session may never reach the authorization branch you intended to examine. Confirm login and at least one legitimate operation before interpreting denied operations. Conversely, a test using only the administrator can miss flaws that affect ordinary users. Coverage needs representative roles, and the owner should confirm those roles match the intended policy.

### Worked example: run a deliberately incomplete checklist

This block writes the teaching server, client and startup helper. The app's documented rule is simple: only Joe Doe's (`jdoe`) admin role may read `/report`. Jordan's analyst role may log in but must receive 403 for that route. The initial implementation checks login yet omits the role check. The automated checklist deliberately does not exercise Jordan's report request.

The block writes three files.

- `methods_app.py` is the server: Python's `http.server.BaseHTTPRequestHandler` calls `do_GET` or `do_POST` for each request, and `reply` sends a status code with a small JSON body.
- `methods_client.py` sends requests; `ProxyHandler({})` tells urllib to ignore any proxy settings, the same job as curl's `--noproxy '*'`.
- `start-methods.sh` is a helper you load with `source`, which runs its lines inside the block's own subshell, so what it sets up belongs to that block. It reruns the scope check (that's the second IN-SCOPE line), starts the app in the background and saves its PID in `labpid`, and sets an EXIT trap that stops the app when the block ends.

Then it checks up to 50 times, 0.1 seconds apart, that the process still exists (`kill -0` sends no signal; it only tests the PID), that `methods.log` holds the whole line READY (`grep -qx`), and that the port accepts a connection (bash opens a TCP connection when you write to the path `/dev/tcp/127.0.0.1/22300`). If the app isn't ready after about five seconds, `test "$ready" = 1` fails and `set -e` ends the block. The helper's `exit 1` ends only the block's subshell, not your terminal, because every block is wrapped in `( ... )`.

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
# Check that manual HTTP testing of port 22300 is approved
python3 scopecheck.py 127.0.0.1 22300 2026-12-01T10:00:00+00:00 manual-http
# Write methods_app.py: the made-up app on 22300 with fake accounts, a /report route and the role check switched by methods-policy.json
cat > methods_app.py <<'PY'
"""Original teaching application. Fake accounts and static fake sessions only."""
import http.server, json
from pathlib import Path
from scopecheck import require
require('127.0.0.1', [22300], 'manual-http')
USERS = {'jlee': 'analyst', 'jdoe': 'admin'}
TOKENS = {'sess-FAKE-'+u+'-0001': role for u, role in USERS.items()}
class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def reply(self, code, obj):
        data=(json.dumps(obj, sort_keys=True)+'\n').encode()
        self.send_response(code)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('X-Debug', 'teaching-build')
        self.end_headers()
        self.wfile.write(data)
    def do_POST(self):
        n=int(self.headers.get('Content-Length', '0'))
        if self.path != '/login' or n > 512: return self.reply(400, {'error':'request'})
        try: data=json.loads(self.rfile.read(n))
        except ValueError: return self.reply(400, {'error':'json'})
        u=data.get('user')
        if u not in USERS or data.get('password') != 'FAKE-lab-only':
            return self.reply(401, {'error':'login'})
        self.reply(200, {'token':'sess-FAKE-'+u+'-0001'})
    def do_GET(self):
        if self.path == '/health': return self.reply(200, {'ok':True})
        role=TOKENS.get(self.headers.get('X-Lab-Session',''))
        if role is None: return self.reply(401, {'error':'login'})
        if self.path != '/report': return self.reply(404, {'error':'route'})
        fixed=json.loads(Path('methods-policy.json').read_text())['fixed']
        if fixed and role != 'admin': return self.reply(403, {'error':'role'})
        self.reply(200, {'record':'FAKE-admin-report'})
server=http.server.HTTPServer(('127.0.0.1',22300),App)
print('READY', flush=True)
server.serve_forever()
PY
# Write methods_client.py: request() and login() helpers that check scope before every request and return status, headers and body
cat > methods_client.py <<'PY'
import json, urllib.request, urllib.error
from scopecheck import require
def request(path, token='', data=None):
    require('127.0.0.1', [22300], 'manual-http')
    req=urllib.request.Request('http://127.0.0.1:22300'+path,
        data=None if data is None else json.dumps(data).encode(),
        headers={'X-Lab-Session':token, 'Content-Type':'application/json'})
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try: response=op.open(req,timeout=3)
    except urllib.error.HTTPError as e: response=e
    with response: return response.status, dict(response.headers), json.loads(response.read())
def login(user):
    code, _, data=request('/login',data={'user':user,'password':'FAKE-lab-only'})
    assert code == 200
    return data['token']
PY
# Write start-methods.sh: check scope, start the app in the background, stop it when the shell exits (trap) and wait until 22300 answers
cat > start-methods.sh <<'SH'
python3 scopecheck.py 127.0.0.1 22300 2026-12-01T10:00:00+00:00 manual-http
python3 -u methods_app.py > methods.log 2>&1 & labpid=$!
trap 'kill "$labpid" 2>/dev/null || true; wait "$labpid" 2>/dev/null || true' EXIT
ready=0
for attempt in $(seq 1 50); do
  kill -0 "$labpid" 2>/dev/null || { echo 'Service failed to start'; exit 1; }
  if grep -qx READY methods.log 2>/dev/null && (echo > /dev/tcp/127.0.0.1/22300) 2>/dev/null; then ready=1; break; fi
  sleep 0.1
done
test "$ready" = 1
SH
# Start with the role fix switched off
printf '{"fixed": false}\n' > methods-policy.json
# Start the app, stopped again when the block ends
source ./start-methods.sh
# Run four checks (health, anonymous report, admin report, no debug header) and name the case not tested
python3 - <<'PY'
from methods_client import request, login
code,h,_=request('/health')
print('health:', 'PASS' if code==200 else 'FAIL')
print('anonymous report:', 'PASS' if request('/report')[0]==401 else 'FAIL')
print('admin report:', 'PASS' if request('/report',login('jdoe'))[0]==200 else 'FAIL')
print('no debug header:', 'PASS' if 'X-Debug' not in h else 'FAIL')
print('Coverage gap: analyst report was not tested')
PY
)
```
```text
IN-SCOPE
IN-SCOPE
health: PASS
anonymous report: PASS
admin report: PASS
no debug header: FAIL
Coverage gap: analyst report was not tested
```

The first three checks pass, while the debug-header check fails. The last line names the coverage gap rather than quietly implying completeness. A report should preserve both facts. Fixing the header would not resolve the missing authorization case, and finding the authorization flaw would not erase the header issue.

### Check your understanding

1. A manager sees three passing access-related checks and assumes there's no authorization flaw. Explain how both can be true.
2. Explain to a colleague the useful issue this checklist found that a review of roles alone could miss.

## Authentication and authorization testing

### The problem

The application recognizes Jordan correctly and then makes the wrong access decision. Authentication tells it which fake account is making a request. The authorization policy decides whether that account may obtain the administrative report. Testing only the login mechanism cannot establish that the second decision is correct.

### Test a policy in both directions

**Authenticated testing** uses valid test identities to examine behavior available after sign-in. The identities should be created for the assessment with the minimum permissions and synthetic data needed. Document their roles and avoid using production credentials merely because they are convenient. Our fake sessions are static so the result is repeatable; expiration, revocation and session rotation are outside this lab's coverage. Testers usually work from a published checklist. The OWASP Web Security Testing Guide (WSTG; v4.2 is the latest stable release and v5.0 is in development) has an Authentication Testing section (test IDs starting WSTG-ATHN) and an Authorization Testing section (WSTG-ATHZ), and its test WSTG-ATHZ-02 asks the question this lab asks: can a tester logged in as a non-admin user reach administrative functions?

Write the expected matrix before looking at the app's answers. Here the policy supplied by the exercise says analyst denied, admin allowed. If you infer the policy from current behavior, the flaw can become its own definition of correctness. In a real review, resolve ambiguous sharing rules with the data owner before assigning a failure.

Test both refusal and permission. A change that returns 403 to everybody blocks the unauthorized read but also breaks the intended admin function. A correct fix must preserve legitimate behavior. This is why the matrix includes Joe after the fix rather than stopping after Jordan is denied. Overly strict controls can be operational defects even when they reduce access.

Separate route, object, action and identity dimensions as systems grow. An administrator allowed to manage users may not be entitled to read research data. A researcher allowed to read a record may not be allowed to export or delete it. [Broken access control](../21_Web_and_API_security/21-03_broken-access-control.md) (Lesson 21.3) owns those authorization concepts; here the focus is choosing representative tests and documenting their evidence.

### Reproduce, fix and retest the same boundary

The next block runs the same two requests with a false and then true `fixed` setting. That setting is an explicit teaching convenience: the program reads a local policy file on each request so we can compare the two implementations without changing ports. This is not a recommendation to expose a remote switch that disables access checks.

The original version, as the tester found it, gives Jordan 200 where the matrix expects 403. The fixed version gives Jordan 403 and still gives Joe 200. The response contains only a fake marker. We need no bulk dataset to demonstrate the role-boundary failure. Save the command, expected policy and status comparison as the evidence; avoid saving even fake tokens when they are unnecessary to explain the result.

### Worked example: complete the missing matrix row

The helper loads the authorization before startup; the client checks scope before each request. All requests stay on the exact approved loopback endpoint. The app is stopped and waited for when the block exits, including an early shell failure.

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
# Start the app, stopped again when the block ends
source ./start-methods.sh
# With the fix off and then on, request /report as jlee and as jdoe and compare each status with the expected one
python3 - <<'PY'
import json
from pathlib import Path
from methods_client import request, login
for fixed in [False,True]:
    Path('methods-policy.json').write_text(json.dumps({'fixed':fixed}))
    print('fixed:', fixed)
    for user,expected in [('jlee',403),('jdoe',200)]:
        code,_,_=request('/report',login(user))
        print(user,'expected',expected,'observed',code,'PASS' if code==expected else 'FAIL')
PY
)
```
```text
IN-SCOPE
fixed: False
jlee expected 403 observed 200 FAIL
jdoe expected 200 observed 200 PASS
fixed: True
jlee expected 403 observed 403 PASS
jdoe expected 200 observed 200 PASS
```

The remaining debug header is still present. The access fix did not remove it. Report the two findings separately with their own remediation and retest status. Combining them under an ambiguous "security fixed" label would make it difficult for the owner to tell which behavior changed.

The picture sets the automated checklist's four cases beside the manual matrix row it never sent.

![What each method covered against the app on port 22300, as found. The automated checklist sent four cases: health 200 PASS, anonymous report 401 PASS, admin report 200 PASS, and the X-Debug header check FAIL, a configuration finding. It never sent the analyst's report request. The manual matrix, written before looking at the answers, adds that row: analyst jlee expected 403 and observed 200, FAIL, in the original version; with the role check on, jlee got 403 and admin jdoe still got 200. The expected rows were written from the policy before the app answered](assets/22-03-coverage.svg)

### Check your understanding

3. A tester tries to reproduce the flaw without logging in. Explain why a valid analyst session is needed for this one.
4. After the role check is fixed, a developer only retests that analysts are refused. Explain why the admin request must still be shown to succeed.

## Configuration and privilege review

### The problem

HTTP tests show behavior from one interface. They do not show whether a local user can modify the configuration that controls that behavior. A service with correct request checks can still depend on a file writable by people who should not control it. Review the surrounding configuration as a separate evidence source.

### Compare settings and access with an intended baseline

**Configuration review** compares settings and their access controls with an intended secure baseline. Start with the owner's requirements, then inspect both values and who can change them. A setting that says `debug=false` is not stable protection if an untrusted actor can rewrite the file before the service reloads it. Likewise, a protected file can contain an unsafe setting that only its trusted owner can change.

The example creates one file with mode 666. The last write bit makes it world-writable under ordinary Unix mode semantics. `find` lists files matching that condition: `-maxdepth 1` keeps it in the one folder, `-type f` picks regular files, `-perm -0002` matches a file whose other-write bit is set (the leading minus means "at least these bits") and `-printf` prints a fixed label with the bare filename (`%f`). `stat -c 'mode: %a %n'` prints the mode in octal (`%a`) and the name (`%n`). `tempfile.TemporaryDirectory` makes a fresh folder and deletes it when the `with` block ends. Those observations support a configuration finding. They do not prove that a different user actually modified the file, that a privileged process consumed it, or that escalation occurred. Those would require additional approved evidence.

The fake inline secret shows why content review belongs beside mode review. The script prints a Boolean presence check, never the value. Its fixed configuration names a separate protected store rather than embedding the fake secret. That is only a configuration pattern: no secret-management product is installed or tested here. A real implementation would need to verify how the service authenticates to that store and which identities can read or change it.

The example changes the mode to 600, which permits owner read and write and no group or other permissions. This is appropriate for this one-file teaching policy because the creator also performs the review. It is not a universal mode for every service. Mode bits are also only part of the answer: who owns the file matters, and so does its folder, because anyone who can write to the parent directory can delete the file and put a new one in its place. [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4) returns to ownership and parent directories. A real daemon may run under a dedicated account and need a carefully chosen group or ACL. Removing required access can break the application without achieving the intended ownership model.

### Bound the filesystem evidence

Only the temporary exercise directory is searched. Do not run a whole-filesystem permission sweep as a substitute for the agreed scope. Such a sweep can expose unrelated paths, produce large amounts of noise and inspect systems that were never included in the assessment. A targeted review starts from the application's actual configuration and dependencies supplied by its operator.

The temporary directory matters technically. A Windows-backed folder (a VM's shared folder or `/mnt/c` under WSL2) may report permissions according to its mount policy rather than preserve each chmod operation like a native Linux filesystem. The scripts pass `dir='/tmp'` on purpose instead of letting `tempfile` choose a folder from the `TMPDIR` environment variable, which could point somewhere Windows-backed. Running a permission lesson there could produce misleading evidence. This block uses native Linux temporary storage, prints stable relative names, and removes the files on exit. The lesson therefore demonstrates real Unix mode changes without changing installed services or the Windows host.

### Worked example: review and repair a lab configuration

The original state prints a world-writable match, mode 666 and the presence of an inline fake secret. The fixed state prints mode 600, no world-writable match and no inline secret field. A missing `find` line counts only together with the `stat` line, which shows the mode itself.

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
# Check that a configuration review is approved
python3 scopecheck.py 127.0.0.1 22300 2026-12-01T10:00:00+00:00 config-review
# Write config_review.py: in a temporary folder under /tmp, make a world-writable config with an inline fake secret, check it with find and stat, then fix it and check again
cat > config_review.py <<'PY'
"""Use native Linux temporary storage so real Unix modes work even if the lab folder is Windows-backed (a VM's shared folder or /mnt/c under WSL2)."""
import os, subprocess, tempfile
from pathlib import Path
from scopecheck import require
require('127.0.0.1', [22300], 'config-review')
with tempfile.TemporaryDirectory(prefix='northstar-m22-', dir='/tmp') as folder:
    p=Path(folder)/'app.conf'
    p.write_text('debug=true\nsecret=FAKE-not-a-real-secret\n')
    p.chmod(0o666)
    for label in ['found','fixed']:
        print(label, flush=True)
        subprocess.run(['find','.', '-maxdepth','1','-type','f','-perm','-0002','-printf','world-writable: %f\n'],cwd=folder,check=True)
        subprocess.run(['stat','-c','mode: %a %n','app.conf'],cwd=folder,check=True)
        print('inline fake secret:', 'secret=' in p.read_text(), flush=True)
        p.write_text('debug=false\nsecret_source=separate-protected-store\n')
        p.chmod(0o600)
PY
# Run the review (-u prints each line as it happens, in order with find and stat)
python3 -u config_review.py
)
```
```text
IN-SCOPE
found
world-writable: app.conf
mode: 666 app.conf
inline fake secret: True
fixed
mode: 600 app.conf
inline fake secret: False
```

### Check your understanding

5. A colleague reports privilege escalation because they found a world-writable file. Explain whether that alone proves it.
6. A classmate asks why the mode demonstration uses native Linux temporary storage. Explain the reason.

## Common mistakes

**Equating green checks with complete coverage.** Read the cases and identify the questions that were never asked.

**Using only the administrator.** A privileged account often bypasses the boundary you need to test.

**Fixing by denying everybody.** Retest legitimate access as well as the unauthorized case.

**Printing configuration secrets as evidence.** Record presence and relevant access conditions without copying values unnecessarily.

## Try it

This takes about twenty minutes. Run every part in `~/m22lab` after both worked examples, in order. Parts 1, 2 and 4 need `methods_app.py`, `methods_client.py`, `start-methods.sh` and `methods-policy.json` in its fixed state (the second worked example leaves it at `{"fixed": true}`). If any of them is missing, or you reran only the first worked example (it resets the policy to false), rerun the first worked example's block and then the second. If `scopecheck.py` or `authorization.json` is missing, rerun [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1)'s first block first. Each block starts and stops its own copy of the app, so running a part twice gives the same output.

**Part 1: Anonymous request after the fix**

Purpose: complete the no-session row of the matrix and confirm the role fix didn't open the route to requests without a session.

Do: run this block.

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
# Start the app, stopped again when the block ends
source ./start-methods.sh
# Request /report with no session after the fix and print the status
python3 - <<'PY'
from methods_client import request
print('No session after fix:', request('/report')[0])
PY
)
```
```text
IN-SCOPE
No session after fix: 401
```

Expected: `No session after fix: 401`. The app refuses before it reaches the role check, so the fix didn't change this row.

If it differs: `Service failed to start` means something else holds 127.0.0.1:22300 or the app crashed; read `methods.log` in `~/m22lab` for the Python error, stop the other program (or close a terminal where an earlier block was interrupted) and rerun. A traceback that names `scopecheck` or `authorization.json` means 22.1's files are missing: rerun [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1)'s first block. A missing `start-methods.sh` means the worked examples haven't run in this folder: rerun them. A 200 here would mean `methods_app.py` was changed: rerun the first worked example's block to rewrite it, then the second.

**Part 2: One wrong fake password**

Purpose: run one controlled negative authentication case and see that `request` returns the refusal as a status instead of crashing.

Do: run this block once. It's one case, not a guessing attack: don't loop it over passwords, because password guessing is outside this engagement's authorization.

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
# Start the app, stopped again when the block ends
source ./start-methods.sh
# Send one login with a wrong fake password for jdoe and print the status
python3 - <<'PY'
from methods_client import request
print('Wrong fake password:',request('/login',data={'user':'jdoe','password':'FAKE-wrong'})[0])
PY
)
```
```text
IN-SCOPE
Wrong fake password: 401
```

Expected: `Wrong fake password: 401`.

If it differs: a traceback ending in `AssertionError` means you called `login` instead of `request`; `login` stops on any status but 200, by design. For a missing service or missing files, use Part 1's fixes.

**Part 3: A group-writable config**

Purpose: see exactly what the world-writable check covers, and what it misses.

Do: run this block. It creates a lab config at mode 664 in a fresh folder under `/tmp` and runs the same `find` and `stat` commands as the worked example. `stat.S_IMODE` keeps only the permission bits of the file's mode, and `mode & stat.S_IWGRP` keeps only the group-write bit, so the result is True when that bit is set. Then explain why the world-writable check misses this file and what decides whether group write is a risk.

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
# Check that a configuration review is approved
python3 scopecheck.py 127.0.0.1 22300 2026-12-01T10:00:00+00:00 config-review
# In a fresh /tmp folder, make a config at mode 664, run the same find and stat checks and print whether it is group-writable
python3 -u - <<'PY'
"""Try it 3: a group-writable lab config (mode 664) in native Linux temporary storage."""
import stat, subprocess, tempfile
from pathlib import Path
from scopecheck import require
require('127.0.0.1', [22300], 'config-review')
with tempfile.TemporaryDirectory(prefix='northstar-m22-try-', dir='/tmp') as folder:
    p=Path(folder)/'app.conf'
    p.write_text('debug=false\nsecret_source=separate-protected-store\n')
    p.chmod(0o664)
    subprocess.run(['find','.', '-maxdepth','1','-type','f','-perm','-0002','-printf','world-writable: %f\n'],cwd=folder,check=True)
    subprocess.run(['stat','-c','mode: %a %n','app.conf'],cwd=folder,check=True)
    mode=stat.S_IMODE(p.stat().st_mode)
    print('group-writable:', bool(mode & stat.S_IWGRP), flush=True)
PY
)
```
```text
IN-SCOPE
mode: 664 app.conf
group-writable: True
```

Expected: no `world-writable:` line, then `mode: 664 app.conf` and `group-writable: True`.

If it differs: a `world-writable:` line or a mode of 777 means the folder isn't keeping Unix modes, which shouldn't happen in `/tmp` under WSL2 or in an Ubuntu VM; check that you ran the block as shown. For missing 22.1 files, rerun [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1)'s first block.

**Part 4: Write up what was and wasn't shown**

Purpose: practice the tester's writing. You turn the matrix results into two separate findings and a coverage statement for Northstar's owner.

Do: run this block. It sends the three report requests (no session, Jordan, Joe) against the fixed policy and prints one row per request, including whether that response carried the `X-Debug` header.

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
# Start the app, stopped again when the block ends
source ./start-methods.sh
# Request /report with no session, as jlee and as jdoe, printing expected and observed status and whether X-Debug was present
python3 - <<'PY'
from methods_client import request, login
rows=[('none','',401),('jlee',login('jlee'),403),('jdoe',login('jdoe'),200)]
print('route identity expected observed result x-debug')
for name,token,expected in rows:
    code,headers,_=request('/report',token)
    print('/report',name,expected,code,'PASS' if code==expected else 'FAIL','present' if 'X-Debug' in headers else 'absent')
PY
)
```
```text
IN-SCOPE
route identity expected observed result x-debug
/report none 401 401 PASS present
/report jlee 403 403 PASS present
/report jdoe 200 200 PASS present
```

Then write, in your own notes, two findings and one coverage statement. Each finding needs a title, the expected behavior, the observed behavior, the evidence (which block and which output line) and a retest status. Don't copy tokens into the notes.

Expected: your table matches the captured output, and every row's result column compares the observed status with the matrix (no session 401, analyst 403, admin 200). Your notes keep the role flaw and the debug header as separate findings with separate retest statuses.

If it differs: a `jlee` row showing observed 200 and FAIL means `methods-policy.json` is still false; rerun the second worked example's block, then this part. For a missing service or missing files, use Part 1's fixes.

## Summary

- Automated checks repeat defined cases; they do not invent missing policy questions.
- Manual review can supply context and expected authorization rules.
- Use representative test identities with synthetic data.
- Check allowed and denied behavior after a fix.
- Review configuration values and the ability to change them.
- Keep each finding's evidence and retest status separate.

### Key terms

- **Authenticated testing:** examination of behavior using valid assessment identities after sign-in.
- **Configuration review:** comparison of settings and their access controls with an intended secure baseline.

## Check your answers

1. **The analyst case was absent.** The existing checks were accurate but incomplete.
2. **An exposed debug header.** That is independent of the missing role check.
3. **An anonymous request stops at login.** It never examines whether an authenticated analyst is denied the administrative operation.
4. **The intended service must remain usable.** A universal refusal is not a correct authorization implementation.
5. **No.** A privileged consumer, a usable modification path and an actual boundary crossing remain unproven.
6. **Modes in a Windows-backed folder may be mount-defined.** A VM's shared folder or `/mnt/c` under WSL2 may not keep what chmod sets; native Linux storage in `/tmp` makes the chmod, find and stat result meaningful.

**Try it answers.**

1. The request returned 401: authentication is still required.
2. The wrong fake password returned 401. This was one controlled negative case, not a guessing attack.
3. The `find` command printed nothing, `stat` printed `mode: 664 app.conf` and the script printed `group-writable: True`. **The world-writable check tests only the other-write bit.** Mode 664 lets the owner and the file's group write, not everyone, so `-perm -0002` correctly misses it. Whether group write is a risk depends on who is in that group and whether each member should control this configuration. The run did not inspect group membership or show that anyone changed the file.
4. A model write-up. **Finding A: an analyst can read the administrative report.** Expected: Jordan (analyst) gets 403 on `/report`. Observed in the original version: 200 (second worked example, `jlee expected 403 observed 200 FAIL`). Retest: with the role check on, Jordan got 403 and Joe still got 200 (`jlee expected 403 observed 403 PASS`, `jdoe expected 200 observed 200 PASS`), and Part 4 repeats the check with the no-session row. Status: fixed in the lab, retest passed. **Finding B: an internal build label in the `X-Debug` response header.** Expected: no `X-Debug` header. Observed: present on `/health` (first worked example, `no debug header: FAIL`) and on every Part 4 row your output marks present. Status: open; retest after the owner removes it. **Coverage:** tested `/health`, `/login` with one right and one wrong fake password, and `/report` with no session, the analyst and the admin, in the original and fixed states. Not tested: session expiry, revocation and rotation, other routes and methods, malformed requests, password guessing (not authorized) and any real deployment. A PASS covers only these rows.

## Sources and further reading

Sources checked as of November 19, 2026 (Phoenix). The app, matrix and configuration policy are original teaching examples.

- KrebsOnSecurity, [USPS Site Exposed Data on 60 Million Users](https://krebsonsecurity.com/2018/11/usps-site-exposed-data-on-60-million-users/) (November 21, 2018): an API that authenticated users but did not authorize their queries, the unanswered earlier report and the fix after contact.
- OWASP, [Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html): deny by default, validate permissions and test the authorization policy.
- NIST, [SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final): combining assessment techniques and documenting limitations.
- OWASP, [Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/): the testers' checklist; v4.2 is the latest stable release and v5.0 is in development.
- OWASP WSTG v4.2, [Testing for Bypassing Authorization Schema](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema/): WSTG-ATHZ-02, whether a non-admin user can reach administrative functions.
- Python documentation, [Simple statements](https://docs.python.org/3/reference/simple_stmts.html): the code generator emits no code for an `assert` statement when optimization (`-O`) is requested.
- Python documentation, [tempfile](https://docs.python.org/3/library/tempfile.html): `TemporaryDirectory` and how the default temporary folder is chosen from `TMPDIR`, `TEMP` and `TMP`.

---

Previous: [Reconnaissance and enumeration](22-02_recon.md) (Lesson 22.2)

[Module 22 overview](00_Module_overview.md)

Next: [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4)

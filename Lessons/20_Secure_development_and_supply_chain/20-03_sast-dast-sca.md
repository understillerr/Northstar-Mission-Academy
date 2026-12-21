# Lesson 20.3: Security testing tools: SAST, DAST and SCA

Module 20: Secure development and supply chain · about 90 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

On May 20, 2024, the maintainers of Requests, one of the most widely used Python HTTP libraries, published advisory GHSA-9wx4-h78v-vm56 (CVE-2024-35195). A Requests `Session` object keeps connections open and reuses them across requests. If the first request in a `Session` to a given origin (scheme, host and port, such as `https://reports.example.com:443`) was made with `verify=False`, which turns off TLS certificate validation, later requests to that origin could keep skipping certificate verification, even when the code asked for verification again. The pooled connection carried the first setting forward. Versions before 2.32.0 were affected.

Nothing in an application's own source would look wrong. A reviewer reading `verify=True` on the later call would reasonably believe the request was verified. A scanner reading the application's code would see the same thing. The defect lived in a dependency, and the way to find it was to know which version of Requests the application actually used and compare it with published advisory data.

That's the point of this lesson. Static analysis, dynamic testing and dependency analysis each see a different slice of a program. Each finds things the others can't, and each has blind spots you have to name before you trust a clean result. The last section adds the reviewer's own pass over a whole codebase: a fast search for risky patterns, then a careful trace of each hit.

## Before you start

- Recall requirements, security gates and regression tests from [The secure development lifecycle](20-01_secure-sdlc.md) (Lesson 20.1). This lesson uses one requirement for Northstar's made-up export service: the `count` value in an export request must be a whole number from 1 to 100, and anything else is rejected.
- Recall memory errors and sanitizers from [Memory safety and memory corruption](20-02_memory-safety.md) (Lesson 20.2); a sanitizer is one kind of dynamic check.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3. Two tools need installing once: Clang, and Semgrep in its own virtual environment. The install steps follow this list. One block downloads an advisory. No lesson block needs root. Tested on Kali 2026.2 with Clang 21.1.8 and Python 3.13.12, and re-run on Ubuntu 24.04 under WSL2 with Clang 18.1.3, Python 3.12.3 and Semgrep 1.184.0, with the same output. The fast code review section was run with GNU grep 3.11 and installs nothing.
- Recall CVE records and version ranges from [CVE, CWE and CVSS](../18_Vulnerability_management/18-03_cve-and-cvss.md) (Lesson 18.3), and false positives and false negatives from [Measuring a detection: precision and recall](../15_Detection_engineering/15-03_precision-and-recall.md) (Lesson 15.3).
- Recall `grep` and its `-r`, `-n` and `-i` options from [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1), regular expressions from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3), and shell command injection and its fixes from [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5). The fast code review section uses all three.

Install the tools once. These commands change the system: run them in WSL2 or the lab guest only. They need internet, and `apt` asks for your sudo password.

**Linux**
```
# Install Clang
sudo apt install clang
# Install the Python venv module
sudo apt install python3-venv
```

The next two commands change only your home folder (they make `~/semgrep-venv`), but they need internet, download about 90 MB and take about 350 MB of disk once installed. The pin installs the Semgrep version this lesson was tested with; PyPI had 1.186.0 on November 19, 2026.

**Linux**
```
# Make a virtual environment for Semgrep
python3 -m venv ~/semgrep-venv
# Install the pinned Semgrep version into it
~/semgrep-venv/bin/pip install semgrep==1.184.0
```

If you can't install one of them, you can still do most of the lesson. The dynamic test and the dependency matcher need neither tool, only Python 3 (the matcher also needs the advisory download). Without Clang, the analyzer block in the first worked example and Part 1 of the Try it print `clang not found: install it first (see Before you start)` and stop with exit status 1. Without Semgrep, the Semgrep block prints `semgrep not found: install it first (see Before you start)` and stops the same way. Read the captured output under each block instead. Those blocks stop with `exit 1`, and `exit` ends the shell that runs it: if you pasted the block into an open terminal, that terminal closes. Open a new one; every later block starts with its own `cd`.

All code, the Northstar export service, the report viewer and the package inventory are made-up training examples. The advisory is a real public record, downloaded from the OSV API; the matcher checks it against the copy this lesson uses. Work only in `~/m20lab/testing`. The dynamic test binds to `127.0.0.1` and never contacts another host. The report viewer in the last section is never started as a server.

## What you'll be able to do

- Run a static analyzer on source code and interpret one finding.
- Write a bounded dynamic test against a loopback-only service and show it catches a defect the happy path misses.
- Compare a dependency inventory with one real advisory and state exactly what the comparison does and doesn't prove.
- Explain why each kind of testing needs the others.
- Run a fast pattern search over a codebase and trace each hit from source to sink before calling it a finding.

## SAST, DAST and SCA

### The problem

Jordan Lee's (`jlee`) change to Northstar's export service, which is meant to enforce that 1 to 100 limit, is ready for review. The ticket says "tested". Northstar's security gate asks a harder question: tested how, and what would that testing have missed? Three families of tools answer different parts of it.

### Three ways to look at a program

**Static application security testing (SAST)** analyzes source code, bytecode or binaries without running the program, looking for patterns and data flows that indicate security defects. It sees every path in the code it's given, including paths no test reaches. It doesn't know the runtime configuration, the data or the environment, so it can report a path that can never actually happen (a false positive) and miss a flaw that depends on runtime behavior. Compiler analyzers like Clang's and rule-based tools like Semgrep, which matches code against patterns written as rules (`semgrep scan --config <rules>`), are both SAST. This lesson runs one of each.

**Dynamic application security testing (DAST)** tests a running application from the outside by sending it requests and examining its responses. It sees what the deployed program actually does, with its real configuration. It only exercises the inputs it sends and the paths those inputs reach, and an active scan sends attack traffic. ZAP's own documentation calls active scanning an attack on the targets and says not to use it on web applications you don't own.

**Software composition analysis (SCA)** identifies the third-party components in a program and their versions, then compares them with vulnerability and license data. It finds problems no amount of reading your own code would show, like the Requests advisory. It is only as good as the inventory it's given and the advisory data it compares against.

### Worked example: static analysis of a C function

Clang includes a static analyzer. The first block writes a small function with a null-pointer path and runs the analyzer on it. The analyzer reads the code; it never runs it. In the command, `--analyze` runs the analyzer instead of building a program, `-Xanalyzer -analyzer-output=text` passes the analyzer an option asking for plain-text diagnostics, and `2> static.txt` saves what Clang writes to standard error, where its warnings go. `command -v clang` prints Clang's path if it's installed (`> /dev/null` hides it), and the part after `||` runs only when that check fails. The short Python step prints the warning lines and whether the checker name appears.

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m20lab/testing && cd ~/m20lab/testing
# Write count.c: a small function with a null pointer path
cat > count.c <<'C'
int count(int enabled) {
    int *value = 0;
    if (enabled) return *value;
    return 0;
}
C
# Stop with a message unless Clang is installed (command -v prints its path, > /dev/null hides it, || runs only on failure)
command -v clang > /dev/null || { echo 'clang not found: install it first (see Before you start)'; exit 1; }
# Run Clang's static analyzer instead of building (--analyze), asking for plain-text diagnostics, and save stderr, where warnings go, to static.txt
clang --analyze -Xanalyzer -analyzer-output=text count.c 2> static.txt
# Run the Python below: print the warning lines and whether the checker name appears
python3 - <<'PY'
from pathlib import Path
t = Path('static.txt').read_text()
if 'warning:' not in t:
    raise SystemExit('analyzer ran: no warnings captured')
for line in t.splitlines():
    if 'warning:' in line: print(line)
print('null dereference finding:', 'core.NullDereference' in t)
PY
```
```text
count.c:3:25: warning: Dereference of null pointer (loaded from variable 'value') [core.NullDereference]
null dereference finding: True
```

The analyzer reports the dereference on line 3 and names the checker that found it, `core.NullDereference`. Clang's checker documentation describes that checker simply as a check for dereferences of null pointers. Notice what produced the finding: a path through the code where `enabled` is nonzero and `value` is still null. No test supplied that input. The analyzer reasoned about the path.

This example is deliberately tiny and obviously wrong. In real code, the same analyzer reports findings that need judgment. Clang's own documentation says its experimental checkers are switched off by default and may emit a higher number of false positives. Its page for `optin.taint.GenericTaint`, a checker that tracks values coming from untrusted input, says the checker cannot discover automatically that the programmer has checked and cleaned that input, so it can warn about code that is already safe. A static finding is a lead to verify, not a verdict.

### Worked example: a Semgrep rule on Python code

Clang's checkers are built in. Semgrep lets you write the pattern yourself. The next block writes a small Python file that makes the mistake from "Why this matters", a first `Session` request with `verify=False` followed by one with `verify=True`, and a one-rule Semgrep file. Its pattern `$X.$METHOD(..., verify=False, ...)` matches a method-style call (something, a dot, a name and arguments) that has the keyword argument `verify=False` anywhere among its arguments. `$X` and `$METHOD` are metavariables, placeholders that match whatever code is there, so `session.get(...)` and `requests.post(...)` both match. The `...` stands for any other arguments. The rule only knows this one shape: it would also flag another library's method that takes a `verify` argument, and it misses code that turns verification off another way, such as the assignment `session.verify = False`. The rule is a local file, so nothing is downloaded; `--metrics=off` makes sure Semgrep sends no usage data, `--disable-version-check` skips its online check for a newer release, and `--emacs` prints one plain line per finding.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m20lab/testing && cd ~/m20lab/testing
# Write sample.py: a Requests session whose first call turns certificate checks off (verify=False)
cat > sample.py <<'PY'
import requests

session = requests.Session()

def fetch_status(url):
    session.get(url, verify=False, timeout=5)
    return session.get(url, verify=True, timeout=5).status_code

def fetch_report(url):
    return requests.get(url, timeout=5).text
PY
# Write verify-off.yml: a one-rule Semgrep file matching any method call with verify=False among its arguments
cat > verify-off.yml <<'YML'
rules:
  - id: requests-verify-disabled
    languages: [python]
    severity: WARNING
    message: TLS certificate verification turned off in a Requests call
    pattern: $X.$METHOD(..., verify=False, ...)
YML
# Stop with a message unless Semgrep is installed in its virtual environment (test -x: file exists and can run)
test -x ~/semgrep-venv/bin/semgrep || { echo 'semgrep not found: install it first (see Before you start)'; exit 1; }
# Scan sample.py with the rule: no usage data sent, no online version check, no progress output, one plain line per finding (--emacs)
~/semgrep-venv/bin/semgrep scan --metrics=off --disable-version-check --quiet --emacs --config verify-off.yml sample.py
# Print Semgrep's exit status ($? is the last command's)
echo "semgrep exit: $?"
```
```text
sample.py:6:5:warning(requests-verify-disabled):    session.get(url, verify=False, timeout=5):TLS certificate verification turned off in a Requests call
semgrep exit: 0
```

Semgrep reports line 6, column 5: the call that turns verification off, with the rule's ID and message. The scan still exits 0, because by default findings don't make Semgrep fail. In a pipeline you add `--error`, which makes Semgrep exit 1 when there are findings, so the job fails and the change stops at the gate.

Line 7 is the one "Why this matters" is about. It asks for verification, and on Requests before 2.32.0 it may not get it, because the pooled connection from line 6 carries `verify=False` forward. Semgrep can't see that. It reads this file, not the installed version of Requests, and the rule only knows the pattern it was given. The finding is still worth acting on: without the `verify=False` call on line 6, that advisory can't affect line 7 on any version. Whether the installed Requests is affected is a question for the third family.

### Worked example: a bounded dynamic test on loopback

The next block starts a small HTTP service on `127.0.0.1` with a random free port, sends it five requests, and shuts it down. It is a regression test written for one requirement, not a scanner. Mode `old` is the first version of the export handler, which only checks that `count` is an integer. Mode `fixed` accepts only one to three plain digits with a value from 1 to 100: `raw.isascii()` is true when every character is ASCII, and `raw.isdecimal()` is true when every character is a decimal digit. Both checks matter, because `int()` on its own also accepts a sign, surrounding spaces and digits from other scripts, such as Arabic-Indic digits. `opener.open` raises `HTTPError` for a 4xx status, so the client catches it to read the code. Each mismatch adds 1 to `failed` (`True` counts as 1), and the script exits with status 1 if any case failed, which is what a pipeline gate would act on.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/testing
# Write dynamic.py: starts a small HTTP service on 127.0.0.1, sends it five requests and exits 1 if any result is wrong
cat > dynamic.py <<'PY'
"""Bounded loopback-only HTTP regression test; not ZAP or a general scanner."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from urllib.error import HTTPError
from urllib.request import build_opener, ProxyHandler
from urllib.parse import parse_qs, urlsplit
import sys
mode = sys.argv[1]
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query)
        raw = q.get('count', [''])[0]
        try:
            n = int(raw)
            if mode == 'fixed' and not (raw.isascii() and raw.isdecimal() and len(raw) <= 3 and 1 <= n <= 100):
                raise ValueError()
            status = 200
        except ValueError:
            status = 400
        self.send_response(status)
        self.end_headers()
        self.wfile.write(b'fictional export test only\n')
server = HTTPServer(('127.0.0.1', 0), Handler)
thread = Thread(target=server.serve_forever, daemon=True)
thread.start()
opener = build_opener(ProxyHandler({}))
failed = 0
try:
    for count, want in [('1', 200), ('100', 200), ('0', 400), ('101', 400), ('x', 400)]:
        try:
            with opener.open('http://127.0.0.1:%d/export?count=%s' % (server.server_port, count), timeout=3) as r:
                got = r.status
        except HTTPError as e:
            got = e.code
            e.close()
        failed += got != want
        print(count, 'status', got, 'PASS' if got == want else 'FAIL')
finally:
    server.shutdown()
    thread.join()
    server.server_close()
print('failed:', failed)
sys.exit(bool(failed))
PY
# Test the old export handler
python3 dynamic.py old
# Test the fixed export handler
python3 dynamic.py fixed
```
```text
1 status 200 PASS
100 status 200 PASS
0 status 200 FAIL
101 status 200 FAIL
x status 400 PASS
failed: 2
1 status 200 PASS
100 status 200 PASS
0 status 400 PASS
101 status 400 PASS
x status 400 PASS
failed: 0
```

The old handler accepted `0` and `101`. It rejected `x` only because `int('x')` raised an error, not because anything checked the range. The fixed handler passes all five cases. The test found a defect static analysis of this Python code wouldn't flag: nothing is unsafe about converting a string to an integer. The problem is a missing business rule, and only running the code with boundary values showed it.

The test is bounded on purpose. It binds to loopback, bypasses any configured proxy, uses a three-second timeout and stops the server in a `finally` block. A real DAST tool such as ZAP explores far more inputs. That breadth is also why it needs written permission and a target you own, which [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1) covers.

### Worked example: compare an inventory with one advisory

SCA starts with an inventory. Northstar's made-up inventory lists two versions of `requests` and one internal package. The download block fetches the real record for the advisory in "Why this matters" from OSV, a public vulnerability database for open source packages that offers an API. It prints nothing when it works: `-f` makes curl fail on an HTTP error instead of saving the error page, `-sS` hides the progress meter but still shows errors, `-L` follows redirects and `-o` names the output file. This block needs internet. Without it, curl prints an error, no `advisory.json` is made, and the matcher below stops with a `FileNotFoundError` traceback; read the captured output under the matcher instead.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m20lab/testing && cd ~/m20lab/testing
# Download the Requests advisory record from OSV as advisory.json (-f fail on HTTP error, -s silent, -S show errors, -L follow redirects)
curl -fsSL -o advisory.json https://api.osv.dev/v1/vulns/GHSA-9wx4-h78v-vm56
```

The matcher first checks that the record's content is the content this lesson uses, then confirms its range is exactly what the code expects, and compares each inventory entry with it. It checks parsed content, not the file's bytes. On November 8, 2026, OSV served this record with the keys inside `database_specific` in a different order than on November 6, so the file's SHA-256 changed from `07a0249f...` to `90d6e56f...` while every field stayed the same. A pin on the raw bytes stopped the lesson for a change that meant nothing. The matcher sorts the keys, hashes the result, and if the content itself has changed it stops with a message saying what to compare.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/testing
# Write inventory.json: the components and versions to check
cat > inventory.json <<'EOF'
[{"ecosystem":"PyPI","name":"requests","version":"2.31.0"},
 {"ecosystem":"PyPI","name":"requests","version":"2.32.0"},
 {"ecosystem":"PyPI","name":"northstar-fictional-helper","version":"1.0.0"}]
EOF
# Write match.py: checks the advisory's content and range, then compares each inventory entry with it
cat > match.py <<'PY'
"""One-advisory teaching matcher. Only numeric three-part versions supported."""
import hashlib, json, re, sys
from pathlib import Path
a = json.loads(Path('advisory.json').read_bytes())
content = json.dumps(a, sort_keys=True, separators=(',', ':')).encode()
if hashlib.sha256(content).hexdigest() != 'd7087a1eaa73a35a525a245b04314d07e4904467b26832826ed0d5a67ef2fb92':
    print('advisory content differs from the copy this matcher was written for; modified:', a.get('modified'))
    print("compare the 'modified' field and the requests ranges with the lesson before trusting this matcher")
    sys.exit(1)
record = next(x for x in a['affected'] if x['package']['ecosystem'] == 'PyPI' and x['package']['name'] == 'requests')
assert record['ranges'] == [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '2.32.0'}]}]
print('advisory:', a['id'])
for p in json.load(open(sys.argv[1])):
    if (p['ecosystem'], p['name']) != ('PyPI', 'requests'):
        verdict = 'NOT ASSESSED by this advisory'
    elif not re.fullmatch(r'\d+\.\d+\.\d+', p['version']):
        verdict = 'UNSUPPORTED version; manual review'
    else:
        verdict = 'AFFECTED range' if tuple(map(int, p['version'].split('.'))) < (2, 32, 0) else 'OUTSIDE this advisory range'
    print(p['name'], p['version'], '|', verdict)
PY
# Match the inventory against the advisory
python3 match.py inventory.json
```
```text
advisory: GHSA-9wx4-h78v-vm56
requests 2.31.0 | AFFECTED range
requests 2.32.0 | OUTSIDE this advisory range
northstar-fictional-helper 1.0.0 | NOT ASSESSED by this advisory
```

The record's single range for PyPI `requests` runs from `introduced: 0` (before any version) to `fixed: 2.32.0`. OSV's schema says a version at or above the fixed version is not vulnerable to that record. So 2.31.0 is in the affected range and 2.32.0 is outside it. One practical note on the fix: PyPI marks Requests 2.32.0 and 2.32.1 as yanked, with the reason "Yanked due to conflicts with CVE-2024-35195 mitigation". Installers skip a yanked release when another version satisfies the request (an exact `==` pin can still select it), so the first ordinary release with the fix is 2.32.2. The advisory range is still right: 2.32.0 contains the fix.

Read the three verdicts with their limits:

- "AFFECTED range" means the version falls in this one advisory's range. Whether the application is exposed depends on whether it uses `Session` with `verify=False` first. The version match is where the investigation starts.
- "OUTSIDE this advisory range" means only that. Requests 2.32.0 is not covered by GHSA-9wx4-h78v-vm56. It says nothing about any other advisory, past or future. In fact 2.32.0 is inside the range of a later Requests advisory, GHSA-9hjg-9r4m-mvj7 (CVE-2024-47081, published June 9, 2025): crafted URLs can make Requests send credentials from a `.netrc` file (a file in your home folder that stores logins for hosts) to the wrong party, and the fix is in 2.32.4. A real SCA tool queries every relevant advisory, and even then a clean result means "no known matching advisory today".
- "NOT ASSESSED" is honest about the internal package. No public advisory database knows `northstar-fictional-helper`. Internal code has to be covered by your own review and testing.

The matcher also refuses version strings it can't order correctly, which matters in the Try it. Its test is `re.fullmatch(r'\d+\.\d+\.\d+', ...)`: the whole version must be three groups of digits separated by dots. Anything else, such as `2.32.0rc1`, `2.32.0.post1`, a local version like `2.31.0+ns1` or a two-part `2.32`, gets `UNSUPPORTED version; manual review`. A supported version becomes a tuple of integers, and Python compares tuples item by item, so `(2, 31, 0)` sorts before `(2, 32, 0)`. Real Python packages are ordered by PEP 440, the Python packaging standard for version numbers, not by splitting on dots, and a careless comparison is a silent false negative. The inventory's `ecosystem` field says which package world a name belongs to: `PyPI` is the Python Package Index, and the same name can mean a different package in another ecosystem.

The picture sets the three families side by side, with what each found in this lesson and what it can't see.

![Three columns for the three testing families in this lesson. SAST reads code without running it: Clang's analyzer found a null dereference on count.c line 3 and Semgrep found verify=False on sample.py line 6, but neither sees the installed Requests version. DAST sends requests to the running service on 127.0.0.1: the old handler accepted 0 and 101 and failed 2 of 5 cases, the fixed one passed all 5, but it only covers the inputs it sends. SCA compares an inventory with advisory data: requests 2.31.0 is in the affected range of GHSA-9wx4-h78v-vm56, 2.32.0 is outside it, and the internal helper is not assessed](assets/20-03-families.svg)

### Check your understanding

1. The fixed handler passed all five dynamic tests, and a corrected C function produces no analyzer output (you'll see that in Part 1 of the Try it). Why isn't that proof the export change is secure?
2. Which of the three families would have found the Requests `verify=False` problem in an application whose own code was correct, and what would it need to be given?
3. A manager reads "no known vulnerabilities" in an SCA report for an internal library as a clean bill of health. Explain what it really tells them.

## Fast code review

### The problem

Jordan's export change came as a diff: a short list of changed lines that a reviewer could read in one sitting. The next request is different. Another team wrote a small report viewer for the portal, and Northstar wants it reviewed before it goes live. There's no diff, the code is new to the reviewer, and there's one day. Reading every file top to bottom spends most of that day on code that can't hurt anyone.

### White-box review in two passes

**White-box testing** means testing with the source code in hand, so you can see why a program does what it does. Black-box testing works only from outside, through inputs and outputs, as the dynamic test above did. OWASP's Secure Code Review Cheat Sheet calls a review of a whole codebase a baseline review, and a review of one change, like Jordan's in [The secure development lifecycle](20-01_secure-sdlc.md) (Lesson 20.1), a diff-based review. A baseline review of unfamiliar code goes faster in two passes.

The fast pass searches the whole tree for a short list of things that are risky wherever they appear, and keeps every hit. The cheat sheet's own command-line examples use `grep` to look for hard-coded secrets and unsafe functions. Four searches cover what a fast pass is for:

- Dangerous functions: calls that run text as code or as a shell command, or turn bytes back into objects, such as Python's `eval` and `exec`, `subprocess` with `shell=True`, `os.system` and `pickle.loads`. Python's documentation says `pickle` is not secure: crafted data can run arbitrary code while it's being unpickled.
- Secrets: names like key, password and token assigned a literal value. The weakness is CWE-798, Use of Hard-coded Credentials.
- Debug features: debug flags and debug routes. CWE-489, Active Debug Code, is a product released with debugging still switched on. Flask's documentation, for one, warns that its built-in debugger lets whoever reaches it run Python code from the browser.
- Dependencies: the pinned versions, compared with advisory data. That's the SCA worked example again, and the weakness is CWE-1395, Dependency on Vulnerable Third-Party Component.

A hit is not a finding. `grep` matches text, not meaning, so it can't tell whether anything an attacker sends ever reaches the matched line. The detailed pass takes the hits one at a time. A **Sink** is an operation where data can do harm if an attacker controls it: a shell command, an `eval`, a deserializer, a SQL query. Start at the sink, follow its arguments back, and ask whether any path leads from a source the attacker controls, such as a query parameter, a header or an uploaded file. A hit with such a path is a true positive. A hit fed only by a constant in the code is a false positive, though it may still be worth cleaning up. CWE's pages on eval injection and deserialization describe automated static analysis the same way: it looks for paths from input sources to dangerous sinks.

### Worked example: the fast pass

The first block writes the report viewer: three made-up Python files with planted flaws and a requirements file. It's never started as a server in this lesson. Then three searches run over the tree. In them, `-r` searches every file under the folder and `-n` adds line numbers (both from [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1)), `-i` ignores case, and `--include='*.py'` limits the search to Python files. `-E` reads the pattern as an extended regular expression, in which `|` means "or", `\(` and `\.` match a literal parenthesis and dot, ` *` (a space and a star) matches any run of spaces, `?` makes the letter before it optional, and `\b` matches the edge of a word. `grep -r` lists files in whatever order the filesystem returns them, which can differ between machines, so each search goes through `LC_ALL=C sort` to give the same order everywhere.

**Linux**

```bash
# Make the review folder and its tests folder, then move into the review folder
mkdir -p ~/m20lab/testing/review/tests && cd ~/m20lab/testing/review
# Write app.py: the made-up report viewer, with flaws planted for the review
cat > app.py <<'PY'
"""Northstar report viewer: made-up training code with planted flaws. Never deploy it."""
import os
import pickle
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit


def list_reports(team):
    # List one team's report folder for the download page
    return subprocess.run('ls reports/' + team, shell=True, capture_output=True, text=True).stdout


def load_prefs(blob):
    return pickle.loads(blob)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == '/reports':
            body = list_reports(query.get('team', [''])[0])
        elif url.path == '/prefs':
            body = str(load_prefs(bytes.fromhex(query.get('p', [''])[0])))
        elif url.path == '/debug/env':
            body = repr(dict(os.environ))
        else:
            body = 'not found'
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body.encode())


if __name__ == '__main__':
    HTTPServer(('127.0.0.1', 8020), Handler).serve_forever()
PY
# Write settings.py: the app's settings, with a made-up key
cat > settings.py <<'PY'
import os

DEBUG = True
API_KEY = 'NSFAKE-7f3a-training-only'
DB_PASSWORD = os.environ.get('DB_PASSWORD', '')
PY
# Write tests/test_units.py: one unit test
cat > tests/test_units.py <<'PY'
def test_page_size():
    assert eval('2 * 50') == 100
PY
# Write requirements.txt: the app's dependencies, one pinned and one not
printf 'requests==2.31.0\npyyaml\n' > requirements.txt
# Print a heading for the first search
echo '== dangerous functions'
# Search for code execution, shell commands and unsafe deserialization, sorted the same way on every machine
grep -rnE --include='*.py' '\b(eval|exec)\(|shell=True|os\.system\(|pickle\.loads?\(|yaml\.load\(' . | LC_ALL=C sort
# Print a heading for the second search
echo '== secrets'
# Search for a name like key, secret, password or token assigned a quoted value (-i ignores case)
grep -rniE --include='*.py' "(key|secret|password|token)[a-z_]* *= *['\"]" . | LC_ALL=C sort
# Print a heading for the third search
echo '== debug features'
# Search for debug flags switched on and for debug routes
grep -rnE --include='*.py' 'DEBUG *= *True|debug=True|/debug' . | LC_ALL=C sort
```
```text
== dangerous functions
./app.py:11:    return subprocess.run('ls reports/' + team, shell=True, capture_output=True, text=True).stdout
./app.py:15:    return pickle.loads(blob)
./tests/test_units.py:2:    assert eval('2 * 50') == 100
== secrets
./settings.py:4:API_KEY = 'NSFAKE-7f3a-training-only'
== debug features
./app.py:26:        elif url.path == '/debug/env':
./settings.py:3:DEBUG = True
```

Six hits in three searches, from three files. Read them as a to-do list, not a report. The secrets search matched `API_KEY` but not `DB_PASSWORD`, because that line reads its value from the environment and has no quoted value after the `=`. Patterns cut both ways: this one would also miss a key kept in a JSON or YAML file, because `--include` limited the search to Python files, and it says nothing about secrets that were committed once and deleted. [Secrets in code and pipelines](20-05_secrets-in-code.md) (Lesson 20.5) covers scanners built for that, and the history a search of today's files can't see.

The fourth check is the dependencies. The next block turns `requirements.txt` into the inventory format the SCA worked example's matcher reads, and lists any line without an exact `==` pin, since the matcher needs one exact version to compare. `re.fullmatch` checks that the whole line has the shape name, `==`, version. The matcher reads `advisory.json` from the folder it runs in, so the block runs it from `~/m20lab/testing`, where the SCA worked example downloaded the advisory.

**Linux**

```bash
# Work in the review folder
cd ~/m20lab/testing/review
# Write pins.py: turns exact pins into the matcher's inventory format and lists lines that aren't pinned
cat > pins.py <<'PY'
import json, re, sys
rows, loose = [], []
for line in open(sys.argv[1], encoding='utf-8'):
    line = line.split('#')[0].strip()
    if not line:
        continue
    m = re.fullmatch(r'([A-Za-z0-9._-]+)==([A-Za-z0-9.+!-]+)', line)
    if m:
        rows.append({'ecosystem': 'PyPI', 'name': m.group(1).lower(), 'version': m.group(2)})
    else:
        loose.append(line)
json.dump(rows, open('inventory-review.json', 'w'))
print('pinned:', len(rows), '| not pinned, so not matched:', ', '.join(loose) or 'none')
PY
# Make the inventory from the app's requirements file
python3 pins.py requirements.txt
# Move up to the folder that holds advisory.json and match.py
cd ~/m20lab/testing
# Match the review's inventory against the advisory
python3 match.py review/inventory-review.json
```
```text
pinned: 1 | not pinned, so not matched: pyyaml
advisory: GHSA-9wx4-h78v-vm56
requests 2.31.0 | AFFECTED range
```

`requests 2.31.0` is in the advisory's range, which starts the same investigation as Try it Part 4. `pyyaml` has no pin, so nothing here can say which version gets installed. That's a finding of its own: the install can change from one day to the next without anyone changing the code.

### Worked example: the detailed pass

Take the `shell=True` hit in `list_reports` first, because a shell command is the most dangerous sink in the list. Is it reachable? The first command shows every line of `app.py` that names `list_reports` or the word `team`. Then the block confirms the hit the safe way: it calls the function directly, on your own machine, with a team name that adds a harmless second command, `echo`, after a semicolon. Nothing is sent to a server. `python3 -c` runs the Python in the quotes, and `end=''` stops `print` from adding a second line break.

**Linux**

```bash
# Work in the review folder
cd ~/m20lab/testing/review
# Show every line of app.py that names list_reports or the word team
grep -n "list_reports\|team" app.py
# Make one report folder with one empty file, so the listing has something to show
mkdir -p reports/blue && touch reports/blue/q3.csv
# Call the function directly with a team name that adds a harmless echo after a semicolon
python3 -c "from app import list_reports; print(list_reports('blue; echo INJECTED by review'), end='')"
```
```text
9:def list_reports(team):
10:    # List one team's report folder for the download page
11:    return subprocess.run('ls reports/' + team, shell=True, capture_output=True, text=True).stdout
23:            body = list_reports(query.get('team', [''])[0])
q3.csv
INJECTED by review
```

Read the trace from the bottom up. Line 23 passes the `team` query value from a `/reports` request, a source anyone can set, straight into `list_reports`, and line 11 joins it into a shell command. The payload printed `INJECTED by review` after the real listing: the shell ran a second command the caller chose. That's a true positive, CWE-78, OS command injection, which [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5) explains in full. The next block applies that lesson's fixes, an allowlist and an argument list with no shell, and retests with the same payload. Python's `subprocess` documentation says that without a shell, metacharacters pass to the program as plain characters. The last line looks for anything that reads the `DEBUG` flag.

**Linux**

```bash
# Work in the review folder
cd ~/m20lab/testing/review
# Write fixed.py: list_reports with an allowlist for the team name and no shell
cat > fixed.py <<'PY'
import re
import subprocess


def list_reports(team):
    # Team names are 1 to 20 lowercase letters; anything else is refused before any command runs
    if not re.fullmatch(r'[a-z]{1,20}', team):
        raise ValueError('unknown team')
    # A list of arguments and no shell
    return subprocess.run(['ls', '--', 'reports/' + team], capture_output=True, text=True).stdout
PY
# Run the Python below: try a real team and the payload against the fixed function
python3 - <<'PY'
from fixed import list_reports
for team in ('blue', 'blue; echo INJECTED by review'):
    try:
        print(repr(team), '->', list_reports(team).strip())
    except ValueError as e:
        print(repr(team), '-> rejected:', e)
PY
# Search every Python file for the DEBUG flag
grep -rn --include='*.py' 'DEBUG' .
```
```text
'blue' -> q3.csv
'blue; echo INJECTED by review' -> rejected: unknown team
./settings.py:3:DEBUG = True
```

The fixed function lists the real team and refuses the payload before any command runs. The `DEBUG` search finds only the line that sets it: nothing in this tree reads the flag. The table records a verdict for every hit, which is what the review hands back.

| Hit | Source that reaches it | Verdict |
| --- | --- | --- |
| `shell=True` in `list_reports` (app.py line 11) | The `team` query value on `/reports` | True positive, CWE-78; confirmed with a harmless payload and fixed |
| `eval` in tests/test_units.py line 2 | None: a constant in a test | False positive; replace it with `2 * 50` anyway, so the next search is quieter |
| `pickle.loads` in `load_prefs` (app.py line 15) | Not traced yet | Open: Try it Part 5 |
| `API_KEY` in settings.py line 4 | Not an input question: the key is in the code | True positive, CWE-798; rotate the key and load it from the environment |
| The `/debug/env` route (app.py line 26) | Any request to that path | True positive, CWE-489; it prints the whole environment, `DB_PASSWORD` included |
| `DEBUG = True` in settings.py line 3 | Nothing reads it | Low; remove it so a later change can't quietly rely on it |
| `requests==2.31.0`; `pyyaml` unpinned | The installed packages | In the advisory's range; exposure decided as in Try it Part 4. Pin `pyyaml` |

A clean fast pass proves less than a clean scanner run: it found only what four patterns describe. Flaws with no dangerous function in them, such as the missing range check from the dynamic test or a route with no authorization, never show up in a search. The fast pass decides where to read first, not when to stop.

### Check your understanding

4. A search for `shell=True` finds a line in a web app. Why isn't that a finding yet?
5. The secrets search didn't match `DB_PASSWORD`. Does that make `settings.py` safe to publish?
6. Why confirm the `list_reports` hit by calling the function with `echo`, rather than starting the app and sending it a real command?

## Common mistakes

**Treating a clean scan as proof of safety.** Every tool reports only what it can see. Write down what each run covered and what it couldn't.

**Testing only the happy path.** Valid inputs pass in both the broken and the fixed code. Boundary and invalid values are where the requirement is tested.

**Running active scans against systems you don't own.** Active DAST sends attack traffic. Use your own isolated target and written permission.

**Comparing versions as plain numbers or text.** Ecosystems have their own ordering rules. A wrong comparison quietly turns an affected version into a clean one.

**Reading "outside this advisory" as "safe".** One advisory's range covers one problem. Check every relevant advisory, and the code paths that use the component.

## Try it

This exercise takes about 35 minutes. Work in `~/m20lab/testing` (every block starts with `cd ~/m20lab/testing`). Part 1 makes its own file. Parts 2 and 4 need `advisory.json`, and Part 2 also needs `inventory.json` and `match.py`; Part 3 needs `dynamic.py`. If one is missing, rerun the worked example blocks that made it: the download block and the matcher block for `advisory.json`, `inventory.json` and `match.py`, the dynamic test block for `dynamic.py`. Every part writes its own new files and overwrites them on a second run, so repeating a part gives the same result, and the worked examples' files stay as they were. Part 5 needs the review folder that the fast code review worked examples made.

**Part 1: Run the analyzer on a corrected function**

Purpose: see what a clean static result looks like, and why it means something only next to a run that found the known bug.

Do: write a corrected copy of the C function, run the same analyzer command and count the bytes Clang wrote to standard error. How many bytes of diagnostics does it produce?

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/testing
# Write count-fixed.c: the function without the null pointer path
cat > count-fixed.c <<'C'
int count(int enabled) {
    int value = 1;
    if (enabled) return value;
    return 0;
}
C
# Stop with a message unless Clang is installed
command -v clang > /dev/null || { echo 'clang not found: install it first (see Before you start)'; exit 1; }
# Run the analyzer on the fixed function and save its diagnostics to static-fixed.txt
clang --analyze -Xanalyzer -analyzer-output=text count-fixed.c 2> static-fixed.txt
# Run the Python below: print how many bytes of diagnostics the analyzer wrote
python3 - <<'PY'
from pathlib import Path
print('fixed diagnostic bytes:', len(Path('static-fixed.txt').read_bytes()))
PY
```
```text
fixed diagnostic bytes: 0
```

Expected: one line, `fixed diagnostic bytes: 0`.

If it differs: `clang not found: install it first (see Before you start)` means Clang isn't installed, and the terminal may have closed (see Before you start); read the captured output instead. If the count is above 0, run `cat static-fixed.txt`. A line with `error:` means the C file was typed differently from the block, so rerun the whole block. A `warning:` line means the analyzer found a path: read it before going on.

**Part 2: Give the matcher a version it can't order**

Purpose: see how the matcher handles a pre-release version, the case where a careless comparison gives a silent false negative.

Do: the Python step writes a copy, `inventory-prerelease.json`, with the first entry changed to the release candidate `2.32.0rc1`, and leaves `inventory.json` untouched. The last line runs the matcher on the copy. What does it do, and why is that the right behavior?

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/testing
# Run the Python below: copy the inventory with the first entry's version changed to 2.32.0rc1, as inventory-prerelease.json
python3 - <<'PY'
import json
rows = json.load(open('inventory.json'))
rows[0]['version'] = '2.32.0rc1'
json.dump(rows, open('inventory-prerelease.json', 'w'))
PY
# Match the prerelease inventory
python3 match.py inventory-prerelease.json
```
```text
advisory: GHSA-9wx4-h78v-vm56
requests 2.32.0rc1 | UNSUPPORTED version; manual review
requests 2.32.0 | OUTSIDE this advisory range
northstar-fictional-helper 1.0.0 | NOT ASSESSED by this advisory
```

Expected: four lines. The first entry now reads `requests 2.32.0rc1 | UNSUPPORTED version; manual review`, and the other two keep their verdicts from the worked example.

If it differs: if the matcher prints `advisory content differs from the copy this matcher was written for`, OSV has changed the record since this lesson was written. Compare its `modified` field and the `requests` range with the worked example, and read the captured output here. A `FileNotFoundError` means `advisory.json`, `inventory.json` or `match.py` is missing: rerun the download and matcher blocks of the worked example.

**Part 3: Run only the happy path**

Purpose: show that a test set with only valid inputs can't tell broken code from fixed code.

Do: the Python step copies `dynamic.py` to `dynamic-valid-only.py` with only the two valid cases, `1` and `100`, runs the copy against the old handler, and prints its output and exit status. What happens?

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/testing
# Run the Python below: copy dynamic.py with only the two valid cases, run the copy against the old handler, and print its output and exit status
python3 - <<'PY'
from pathlib import Path
import subprocess
t = Path('dynamic.py').read_text()
old = "[('1', 200), ('100', 200), ('0', 400), ('101', 400), ('x', 400)]"
assert t.count(old) == 1
Path('dynamic-valid-only.py').write_text(t.replace(old, "[('1', 200), ('100', 200)]"))
r = subprocess.run(['python3', 'dynamic-valid-only.py', 'old'], capture_output=True, text=True)
print(r.stdout, end='')
print('old implementation exit with valid-only tests:', r.returncode)
PY
```
```text
1 status 200 PASS
100 status 200 PASS
failed: 0
old implementation exit with valid-only tests: 0
```

Expected: two `PASS` lines, `failed: 0` and `old implementation exit with valid-only tests: 0`.

If it differs: an `AssertionError` means `dynamic.py` isn't the worked example's version, so the list of test cases wasn't found exactly once. Rerun the dynamic test block of the worked example to rewrite it, then rerun this part. A `FAIL` line means the copy still holds a boundary case: check the same thing.

**Part 4: Write the triage note for `requests 2.31.0`**

Purpose: practice the analyst's decision. The matcher put Northstar's `requests 2.31.0` in the affected range. Your note says what that proves and what it doesn't, what must be checked in the code, and what the fix is.

Do: print the facts you need from the advisory record.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/testing
# Run the Python below: print the advisory's id, publication date, aliases and its affected version ranges for Requests
python3 - <<'PY'
import json
a = json.load(open('advisory.json'))
print('id:', a['id'])
print('published:', a.get('published'))
print('aliases:', ', '.join(sorted(a.get('aliases', []))))
for x in a['affected']:
    if x['package']['ecosystem'] == 'PyPI' and x['package']['name'] == 'requests':
        for r in x['ranges']:
            print('range:', r['type'], json.dumps(r['events']))
PY
```
```text
id: GHSA-9wx4-h78v-vm56
published: 2024-05-20T20:15:00Z
aliases: CVE-2024-35195, PYSEC-2026-1873
range: ECOSYSTEM [{"introduced": "0"}, {"fixed": "2.32.0"}]
```

Then write a note of six to ten sentences in `triage-requests-2.31.0.txt` with any text editor, for example `nano triage-requests-2.31.0.txt`. Cover four things: the finding (package, version, advisory ID and CVE, the range and why 2.31.0 is in it); exposure (what you'd have to find in Northstar's code for this advisory to matter, and how you'd search for it); the fix (which version to move to, and a stopgap until then); and what the scan didn't show.

Expected: the block prints the advisory ID, its publication time, its aliases, which include `CVE-2024-35195`, and one `ECOSYSTEM` range with an `introduced` event of `0` and a `fixed` event of `2.32.0`. Compare your note with the model note under Check your answers on the four points.

If it differs: a `FileNotFoundError` means `advisory.json` is missing, so rerun the download block (it needs internet). Without internet, write the note from the worked example's facts: the matcher's checks guarantee the range shown there. Saving the note again simply replaces it.

**Part 5: Trace the pickle hit**

Purpose: finish the review. The table left one hit open: `pickle.loads` in `load_prefs`.

Do: run the block, then answer two questions. Can a value an attacker controls reach `pickle.loads`, and through what? What would you change?

**Linux**

```bash
# Work in the review folder
cd ~/m20lab/testing/review
# Show every line of app.py that names load_prefs or reads the p value
grep -n "load_prefs\|'p'" app.py
```
```text
14:def load_prefs(blob):
25:            body = str(load_prefs(bytes.fromhex(query.get('p', [''])[0])))
```

Expected: two lines, line 14 with `def load_prefs(blob):` and line 25, the `/prefs` route that calls it.

If it differs: `No such file or directory` means the review folder is missing, so rerun the fast pass block of the worked example. Don't test this hit with a crafted pickle: reading the path is enough to decide it, and a payload that runs code proves nothing more here.

## Summary

- SAST reads code without running it. It sees paths no test reaches, and it can report impossible paths and miss runtime problems.
- DAST tests the running program from outside. It sees real behavior for the inputs it sends, and active scanning is an attack that needs permission and an owned target.
- SCA compares an inventory of components and versions with advisory data. It finds flaws in code you didn't write, and it's only as good as the inventory and the data.
- A version inside an advisory's range starts an investigation. A version outside one advisory's range proves nothing about the others.
- Boundary and invalid inputs test requirements. Tests that only use valid inputs can pass on broken code.
- Record what each tool covered and what it couldn't before calling a change tested.
- A fast code review searches a whole codebase for dangerous functions, secrets, debug features and dependency pins, then traces each hit from source to sink. A hit is a lead, not a finding.

### Key terms

- **Static application security testing (SAST):** Analyzing source code, bytecode or binaries without running the program, to find patterns and data flows that indicate security defects.
- **Dynamic application security testing (DAST):** Testing a running application from the outside by sending it requests and examining its responses.
- **Software composition analysis (SCA):** Identifying the third-party components in software and their versions, and comparing them with vulnerability and license data.
- **White-box testing:** Testing with the source code available, so the tester can see why the program behaves as it does.
- **Sink:** An operation where data can do harm if an attacker controls it, such as a shell command, `eval`, a deserializer or a SQL query.

## Check your answers

1. **Each check covered one slice.** The analyzer looked at one C function and the dynamic test checked five inputs on one handler. Neither looked at dependencies, configuration or the rest of the code paths, so together they support the change but don't prove it secure.
2. **SCA, given an accurate inventory.** The application's code asked for verification correctly, so SAST and DAST of that code would look fine. SCA needs the exact installed version of `requests` and current advisory data; then the investigator checks whether the code uses `Session` with `verify=False` first.
3. **Almost nothing.** Public advisory databases don't know internal packages, so "no known vulnerabilities" means nothing was matched, not that the library was checked. It needs review and testing of its own.
4. **It's a lead, not a finding.** `grep` matched text. The detailed pass has to show that a value an attacker controls reaches that command; if only a constant does, it's a false positive.
5. **No.** `DB_PASSWORD` takes its value from the environment, so that line leaks nothing. But line 4 holds a literal `API_KEY`, which the same search found. The file isn't safe to publish until the key is out of the code and has been rotated.
6. **It proves the path without doing harm.** `echo` shows a second command ran without changing anything, and a direct call on your own machine touches no server, yours or anyone else's. Starting the app and sending a real command adds risk and proves nothing more.

**Try it answers.**

1. The real run printed `fixed diagnostic bytes: 0`. **No path the analyzer could find leads to a null dereference.** That's the expected result for the corrected function, and it's evidence about that one function and those checkers, not about the rest of the program. An empty result only means something because the same command found the known bug in Worked example 1: if the analyzer had not run at all, the file would be empty too, which is why both blocks first check that `clang` exists.
2. The real run printed `requests 2.32.0rc1 | UNSUPPORTED version; manual review`. **The matcher refuses to guess.** Under PEP 440, a release candidate sorts before its final release, so `2.32.0rc1` would fall inside the affected range. A matcher that compared only the numbers would call it outside the range: a silent false negative. Refusing and asking for review is safer than a confident wrong answer.
3. The real run printed `old implementation exit with valid-only tests: 0` after both valid cases passed. **The broken handler passes.** With only valid inputs, the test can't tell the old handler from the fixed one, so "all tests pass" would have approved code that accepts `0` and `101`.
4. **The version match starts the investigation; the code decides exposure.** A model note: "Finding: Northstar's inventory lists PyPI `requests` 2.31.0. GHSA-9wx4-h78v-vm56 (CVE-2024-35195) covers versions from `introduced: 0` up to, but not including, `fixed: 2.32.0`, so 2.31.0 is in range. Exposure: the advisory matters only where code makes the first request to an origin in a `Session` with `verify=False` and later requests to that origin expect verification. Search the code for `verify=False` (this lesson's Semgrep rule finds method calls such as `session.get(..., verify=False)`) and for `session.verify = False`, then read each hit. Fix: upgrade to a current Requests release, not 2.32.0 or 2.32.1, which were yanked; 2.32.4 or later also fixes GHSA-9hjg-9r4m-mvj7. Until then, the advisory's workaround is to call `close()` on a `Session` after using `verify=False`, and better still remove `verify=False`, which is a risk on any version. Not shown: whether 2.31.0 is what's actually installed, other advisories for this version, and whether any code path reaches the affected behavior." A good note keeps what the version match proved (in range) apart from what it didn't (exposure), and names the evidence still needed.
5. The real run printed line 14, `def load_prefs(blob):`, and line 25, the `/prefs` route. **It's reachable: a true positive, CWE-502.** The `p` query value goes through `bytes.fromhex` straight into `pickle.loads`, so anyone who can send `/prefs?p=` chooses the bytes that get unpickled, and Python's documentation says crafted pickle data can run code while it's unpickled. The fix is a format that can only hold data: store the preferences as JSON, read them with `json.loads`, and check that the keys and types are the ones you expect.

## Sources and further reading

Sources and facts checked as of November 13, 2026 (Semgrep's size and newest version on November 19, 2026; the fast code review sources on December 4, 2026).

- Python Software Foundation, [Requests advisory GHSA-9wx4-h78v-vm56](https://github.com/psf/requests/security/advisories/GHSA-9wx4-h78v-vm56) (May 20, 2024): affected versions before 2.32.0, the `Session` and `verify=False` behavior, and the recommended upgrade and workarounds.
- OSV, [GHSA-9wx4-h78v-vm56 record](https://api.osv.dev/v1/vulns/GHSA-9wx4-h78v-vm56) (downloaded November 6, 2026, file SHA-256 07a0249f7b5b44ffde672d5a117b004317a1664a81099ad5827f08d4a4154354; downloaded again November 8, 2026 with the same content in a different key order, file SHA-256 90d6e56f2f5cf3400fd612940b9d471cf38f27e19c3c8a939434d86627f4e7f6; sorted-content SHA-256 d7087a1eaa73a35a525a245b04314d07e4904467b26832826ed0d5a67ef2fb92 on both days) and [OSV API](https://google.github.io/osv.dev/api/): the record used by the matcher and the endpoint that served it.
- OpenSSF, [OSV schema](https://ossf.github.io/osv-schema/): `ECOSYSTEM` ranges, `introduced: "0"` and `fixed` events, and ecosystem-specific ordering.
- Python Enhancement Proposals, [PEP 440, Version Identification and Dependency Specification](https://peps.python.org/pep-0440/): release candidates sort before the final release.
- LLVM, [Clang Static Analyzer available checkers](https://clang.llvm.org/docs/analyzer/checkers.html): `core.NullDereference`, experimental checkers and false positives, and `optin.taint.GenericTaint` on sanitized data.
- ZAP, [Active Scan](https://www.zaproxy.org/docs/desktop/start/features/ascan/): active scanning uses known attacks, is an attack on its targets, and shouldn't be used on applications you don't own. ZAP was not installed or run here.
- Semgrep, [Running rules](https://docs.semgrep.dev/running-rules) and [Semgrep metrics](https://docs.semgrep.dev/metrics) (checked November 8, 2026): `semgrep scan --config` with a local rule file; with `--metrics=off` metrics are never sent, and by default (`auto`) they're sent only when rules are pulled from the Semgrep Registry or the user is logged in, so not for a local rule file alone. Semgrep 1.184.0 was run here with one local rule; no registry rules were used.
- Semgrep, [Pattern syntax](https://docs.semgrep.dev/writing-rules/pattern-syntax) and [CLI reference](https://docs.semgrep.dev/cli-reference): metavariables, the `...` ellipsis in call arguments, and `--error`, which exits 1 when there are findings.
- PyPI, [semgrep JSON metadata](https://pypi.org/pypi/semgrep/json) (checked November 19, 2026): 1.186.0 the newest release; `pip download` of 1.184.0 and its dependencies for Python 3.12 on 64-bit Linux came to about 88 MB, and an installed environment to about 343 MB (measured with Python 3.13).
- PyPI, [requests JSON metadata](https://pypi.org/pypi/requests/json) (checked November 13, 2026): 2.32.0 and 2.32.1 yanked with the reason "Yanked due to conflicts with CVE-2024-35195 mitigation"; 2.32.2 not yanked.
- Python Enhancement Proposals, [PEP 592, Adding "Yank" Support to the Simple API](https://peps.python.org/pep-0592/): installers ignore yanked releases when a non-yanked version satisfies the request; an exact `==` pin can still select one.
- Python Software Foundation, [Requests advisory GHSA-9hjg-9r4m-mvj7](https://github.com/psf/requests/security/advisories/GHSA-9hjg-9r4m-mvj7) (June 9, 2025): `.netrc` credentials leaked with crafted URLs; affected before 2.32.4, fixed in 2.32.4.
- OWASP, [Secure Code Review Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Code_Review_Cheat_Sheet.html): baseline and diff-based reviews, command-line pattern searches for hard-coded secrets and unsafe functions, data flow from sources to sinks, and human judgment on automated findings.
- OWASP, [Code Review Guide](https://owasp.org/www-project-code-review-guide/) (version 2.0, July 2017): the longer guide, with a code reviewer's checklist.
- MITRE, [CWE-78](https://cwe.mitre.org/data/definitions/78.html), [CWE-95](https://cwe.mitre.org/data/definitions/95.html), [CWE-489](https://cwe.mitre.org/data/definitions/489.html), [CWE-502](https://cwe.mitre.org/data/definitions/502.html), [CWE-798](https://cwe.mitre.org/data/definitions/798.html) and [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html) (CWE 5.0): the weaknesses the fast pass looks for; the CWE-95 and CWE-502 pages describe static analysis as tracing paths from input sources to dangerous sinks.
- Python documentation, [subprocess, Security Considerations](https://docs.python.org/3/library/subprocess.html#security-considerations) and [pickle](https://docs.python.org/3/library/pickle.html): no shell unless asked for, quoting is the application's job with `shell=True`, and pickle is not secure.
- Flask, [Debugging Application Errors](https://flask.palletsprojects.com/en/stable/debugging/): the built-in debugger lets whoever reaches it run Python code from the browser, and must not run in production.
- GNU grep 3.11, grep(1) on Ubuntu 24.04 (`man grep`): `-r`, `-n`, `-i`, `-E` and `--include`.

---

Previous: [Memory safety and memory corruption](20-02_memory-safety.md) (Lesson 20.2)

[Module 20 overview](00_Module_overview.md)

Next: [Dependencies and SBOMs](20-04_sbom.md) (Lesson 20.4)

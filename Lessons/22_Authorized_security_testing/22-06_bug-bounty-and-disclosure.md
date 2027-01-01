# Lesson 22.6: Bug bounty and disclosure

Module 22: Authorized security testing · about 90 minutes · status: reviewed · facts checked 2026-12-04

## Why this matters

On November 29, 2025, Lachlan Davidson reported a flaw in React Server Components through Meta's bug bounty program. Meta's security researchers confirmed it the next day and began working with the React team. A fix existed on December 1, and the team spent the following two days working with hosting providers and open source projects to validate and roll it out. On December 3 the fixed packages went out and the flaw was published as CVE-2025-55182, an unauthenticated remote code execution scored CVSS 10.0. The React team's announcement thanks him for discovering, reporting and helping to fix it.

Four days from report to public fix, for a flaw that serious, needed three things to exist before he found it: a published program telling him where to report and that he was allowed to look, a report good enough to be confirmed in a day, and an agreed point at which everyone could talk about it. This lesson is about those three things. You'll read a program's scope and rules, prove a flaw inside them, write the report, and follow it through triage, a duplicate, a retest and disclosure, all against a made-up company's program running on your own machine.

## Before you start

- Recall what makes testing legal from [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4): the CFAA, the Department of Justice's 2022 charging policy, and authorization in writing. A bug bounty program's published rules are that written authorization.
- Recall scope, stop conditions and evidence minimization from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1). A program's rules play the part of the rules of engagement, written by the owner for everyone at once.
- Recall the report outline, status words and coordinated vulnerability disclosure from [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5). That lesson wrote a report for a client; this one writes it for a stranger in a triage queue.
- Recall passive recon from [Recon from public sources and exposed files](../21_Web_and_API_security/21-18_recon-from-public-sources-and-exposed-files.md) (Lesson 21.18). It is a bug bounty hunter's first step, and the step most likely to wander out of scope.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and curl. Nothing needs sudo, extra packages or the network.

The course ran every block on December 4, 2026 in WSL2 Ubuntu 24.04 with Python 3.12.3 and curl 8.5.0. Ridgeline Supply, its program, its accounts and its orders are made up; its names end in `.example`, which RFC 2606 reserves so they can never belong to anyone. The program and its API listen on `127.0.0.1:22601` only and stop at the end of each block. This lesson doesn't use the Northstar authorization from earlier lessons: Ridgeline's published program is the permission here. The scripts judge dates by a fixed scenario date, December 3, 2026, so their verdicts don't change with the day you run them. Nothing in this lesson contacts a real program or platform. Never test a real program until you have read its whole policy, and never test anything outside it.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Tell a vulnerability disclosure policy from a bug bounty program, read a scope file, and decide whether a host or a finding type is in scope.
- Check a security.txt file against RFC 9116, and say what a safe harbor statement covers and what it doesn't.
- Prove a flaw with the program's test accounts, header and rate, and write a report that a triager can reproduce from the steps alone.
- Follow a report through New, Needs More Info, Triaged, Duplicate, Retesting and Resolved, and work out disclosure dates under published policies.

## Programs, platforms and scope

### The problem

Jordan Lee (`jlee`) wants to look for flaws in Ridgeline Supply's shop. Ridgeline has never hired Northstar. Before a single request, Jordan needs to know whether Ridgeline invites outside reports at all, where to send them, and which of Ridgeline's many host names that invitation covers.

### Policies, programs and platforms

A **vulnerability disclosure policy (VDP)** is an organization's public statement of how to report a security flaw to it: which systems it covers, what testing is allowed, how to report and what the organization commits to in return. CISA's template for federal agencies has exactly those parts: authorization, guidelines, test methods, scope, how to report, and what you can expect, including acknowledgment within three business days. A **bug bounty program** is a program run under a vulnerability disclosure policy that also pays rewards for valid, in-scope findings, usually set by severity. A bounty is a VDP plus money; a VDP on its own pays nothing.

Programs are public, listed for anyone, or private, open by invitation. Many run on a platform such as HackerOne or Bugcrowd. The platform hosts the policy, takes the reports, and often supplies the first triage: Bugcrowd's docs say its application security engineers confirm that a submission is valid and unique before the company is asked to accept it. A program can also run on its own, with a form or a mailbox. disclose.io, a vendor-neutral nonprofit project, keeps an open directory of programs and publishes policy terms any organization can adopt.

When there's no program at all, RFC 9116 gives organizations one place to say where reports go: `/.well-known/security.txt`. It must be served over HTTPS as plain text. Two fields are required: `Contact`, one or more, and `Expires`, exactly once, which the RFC recommends should be less than a year ahead. `Policy`, `Encryption`, `Acknowledgments`, `Canonical`, `Preferred-Languages` and `Hiring` are optional. A legacy copy at the top level is allowed, but the `/.well-known/` copy wins. An expired file is a sign that nobody maintains it, and its contact may be dead.

Scope is a list, and nothing outside it is authorized. Bugcrowd's advice is blunt: if an asset isn't listed as in scope, treat it as out of scope. Read three things in order. Exclusions first, because they win. Then the listed assets, where a wildcard such as `*.dev.ridgeline.example` covers names under `dev.ridgeline.example` but usually not that name itself; read the program's own wording. Then the excluded finding types, such as denial of service or missing headers without impact, which make an in-scope host's finding worthless or worse. Third-party services on the company's names, such as a hosted status page or blog, are almost always excluded, because the company can't authorize testing of someone else's systems.

### Worked example: read the contact files and the scope

From this lesson on, the blocks run in your own shell instead of inside parentheses. Paste each block whole: its `cd` stays in effect afterward, and a server it starts runs until the block's `kill` line.

The block writes Ridgeline's lab program, two checkers and the helpers, then reads both of Ridgeline's security.txt files, downloads its scope file, and asks the scope checker about eight names and one finding type.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m22lab/bounty && cd ~/m22lab/bounty
# Write program_app.py: Ridgeline's made-up program and shop API, found or fixed, logging every request
cat > program_app.py <<'PY'
"""Ridgeline Supply, a made-up company's bug bounty program and shop API, for Lesson 22.6. Listens on 127.0.0.1 only.
usage: python3 program_app.py found|fixed PORT LOG   (found: any signed-in user can read any order; fixed: owners only)"""
import json, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer

MODE, PORT, LOG = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SECURITY_TXT = ('Contact: mailto:security@ridgeline.example\n'
                'Contact: https://ridgeline.example/security/report\n'
                'Expires: 2027-06-30T23:59:59Z\n'
                'Policy: https://ridgeline.example/security-policy\n'
                'Preferred-Languages: en\n'
                'Canonical: https://ridgeline.example/.well-known/security.txt\n')
LEGACY_TXT = 'Contact: mailto:webmaster@ridgeline.example\nExpires: 2025-01-31T23:59:59Z\n'
SCOPE = {
    'program': 'Ridgeline Supply (made up)', 'kind': 'bug bounty',
    'in_scope': ['shop.ridgeline.example', 'api.ridgeline.example', '*.dev.ridgeline.example'],
    'out_of_scope': {'status.ridgeline.example': 'third-party status page, report to its vendor',
                     'blog.ridgeline.example': 'hosted blog, not ours to authorize',
                     '*.corp.ridgeline.example': 'staff systems'},
    'excluded_findings': ['denial of service', 'social engineering', 'physical testing',
                          'missing headers without impact', 'self-xss'],
    'rules': {'max_requests_per_second': 5, 'header': 'X-Bounty-Researcher',
              'accounts': 'program test accounts only', 'personal_data': 'stop, report, keep nothing'},
    'safe_harbor': 'good-faith research within these rules is authorized; no legal action',
    'disclosure': {'after': 'resolved', 'days_if_no_objection': 30},
    'rewards_usd': {'critical': 3000, 'high': 1500, 'medium': 500, 'low': 100}}
SESSIONS = {'sess-TEST-ridge-a1': 'tester-a', 'sess-TEST-ridge-b2': 'tester-b'}
ORDERS = {'5001': {'owner': 'tester-a', 'item': 'Trail stove', 'ship_to': 'TEST ADDRESS A'},
          '5002': {'owner': 'tester-b', 'item': 'Climbing rope 30 m', 'ship_to': 'TEST ADDRESS B'},
          '5003': {'owner': 'customer-c', 'item': 'Tent', 'ship_to': 'MADE-UP CUSTOMER ADDRESS'}}
HITS = []


class H(BaseHTTPRequestHandler):
    server_version, sys_version = 'Ridgeline/1.0', ''

    def log_message(self, *a):
        pass

    def user(self):
        c = self.headers.get('Cookie', '')
        return SESSIONS.get(c.split('session=', 1)[1].split(';')[0], '') if 'session=' in c else ''

    def send(self, code, body, ctype='application/json'):
        data = (body if isinstance(body, str) else json.dumps(body) + '\n').encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype + '; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        with open(LOG, 'a') as f:
            f.write(json.dumps({'path': self.path, 'status': code, 'user': self.user(),
                                'researcher': self.headers.get('X-Bounty-Researcher', '')}) + '\n')

    def do_GET(self):
        now = time.time()
        HITS[:] = [t for t in HITS if now - t < 1] + [now]
        if len(HITS) > SCOPE['rules']['max_requests_per_second']:
            return self.send(429, {'error': 'over 5 requests a second; read the program rules'})
        p = self.path
        if p == '/.well-known/security.txt':
            return self.send(200, SECURITY_TXT, 'text/plain')
        if p == '/security.txt':
            return self.send(200, LEGACY_TXT, 'text/plain')
        if p == '/scope.json':
            return self.send(200, SCOPE)
        if p.startswith('/api/orders/'):
            who, oid = self.user(), p.rsplit('/', 1)[1]
            order = ORDERS.get(oid)
            if not who:
                return self.send(401, {'error': 'sign in first'})
            if order is None or (MODE == 'fixed' and order['owner'] != who):
                return self.send(404, {'error': 'no such order'})
            return self.send(200, dict(order, id=oid))
        self.send(404, {'error': 'not found'})


HTTPServer(('127.0.0.1', PORT), H).serve_forever()
PY
# Write sectxt.py: fetch security.txt files and check them against RFC 9116
cat > sectxt.py <<'PY'
"""Fetch security.txt files and check them against RFC 9116's rules.
usage: python3 sectxt.py NOW URL...   (NOW is the date, YYYY-MM-DD, to judge Expires by)"""
import datetime, sys, urllib.request

now = datetime.datetime.fromisoformat(sys.argv[1] + 'T00:00:00+00:00')
for url in sys.argv[2:]:
    text = urllib.request.urlopen(url, timeout=5).read().decode('utf-8')
    fields = []
    for line in text.splitlines():
        if line.strip() and not line.startswith('#'):
            name, _, value = line.partition(':')
            fields.append((name.strip().lower(), value.strip()))
    print(url.rsplit('/', 1)[1] if url.startswith('file:') else url)
    for name, value in fields:
        print('  %-20s %s' % (name, value))
    problems = []
    if not any(name == 'contact' for name, _ in fields):
        problems.append('no Contact field, which is required')
    expires = [value for name, value in fields if name == 'expires']
    if len(expires) != 1:
        problems.append('Expires must appear exactly once; found %d' % len(expires))
    else:
        when = datetime.datetime.fromisoformat(expires[0].replace('Z', '+00:00'))
        if when <= now:
            problems.append('expired on %s, so treat what it says as stale' % expires[0][:10])
        elif (when - now).days > 365:
            problems.append('Expires is more than a year ahead; RFC 9116 recommends less')
    print('  verdict:', 'do not rely on it' if problems else 'usable')
    for p in problems:
        print('  problem:', p)
    if not url.startswith('https://'):
        print('  note: fetched without https; RFC 9116 requires https for the real file')
PY
# Write programscope.py: decide whether hosts and finding types are in a program's scope
cat > programscope.py <<'PY'
"""Decide whether targets are in a program's scope. Exclusions win over inclusions; '*.x' covers names under x but
not x itself; anything not listed is not authorized.
usage: python3 programscope.py SCOPE.json TARGET... [--finding TYPE]"""
import json, sys, urllib.parse


def host(target):
    name = urllib.parse.urlsplit(target).hostname if '://' in target else target
    return (name or '').lower().rstrip('.')


def covers(pattern, name):
    return name.endswith(pattern[1:]) if pattern.startswith('*.') else name == pattern


def decide(scope, name):
    out = [p for p in scope['out_of_scope'] if covers(p, name)]
    if out:
        return 'OUT', 'excluded by %s (%s)' % (out[0], scope['out_of_scope'][out[0]])
    listed = [p for p in scope['in_scope'] if covers(p, name)]
    if listed:
        return 'IN', 'listed as ' + listed[0]
    return 'OUT', 'not listed, so not authorized'


if __name__ == '__main__':
    args = sys.argv[1:]
    scope = json.load(open(args.pop(0)))
    if '--finding' in args:
        i = args.index('--finding')
        kind = args[i + 1].lower()
        del args[i:i + 2]
        bad = kind in scope['excluded_findings']
        print('%-4s finding type: %s (%s)' % ('OUT' if bad else 'OK', kind,
                                              'excluded by the program' if bad else 'not excluded; the asset decides'))
    for target in args:
        verdict, why = decide(scope, host(target))
        print('%-4s %-30s %s' % (verdict, host(target), why))
PY
# Write lab.sh: wait_port, call, the program's address, the scenario date, and the header and test sessions
cat > lab.sh <<'SH'
# Helpers for this lesson. Ridgeline's program and API listen on 127.0.0.1:22601; in a real program the same requests
# would go to https://api.ridgeline.example. NOW is the scenario date the checks judge dates by.
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
call() { curl --noproxy '*' -s -m 5 "$@"; }
PROG=http://127.0.0.1:22601; NOW=2026-12-03
ME="X-Bounty-Researcher: jlee-northstar"; A="Cookie: session=sess-TEST-ridge-a1"; B="Cookie: session=sess-TEST-ridge-b2"
SH
# Load the helpers
. ./lab.sh
# Start the program in found mode with a fresh log, in the background, and wait for it
rm -f program.log; python3 program_app.py found 22601 program.log & S=$!; wait_port 22601
# Check the current contact file and the legacy one against the scenario date
python3 sectxt.py $NOW $PROG/.well-known/security.txt $PROG/security.txt
# Download the scope file and save it
call $PROG/scope.json -o scope.json
# Print what it lists as in scope, out of scope and excluded
python3 -c "import json; s = json.load(open('scope.json')); print('in:', s['in_scope']); print('out:', list(s['out_of_scope'])); print('excluded findings:', s['excluded_findings'])"
# Ask the checker about eight names and one finding type
python3 programscope.py scope.json https://shop.ridgeline.example/cart api.ridgeline.example staging.dev.ridgeline.example dev.ridgeline.example ridgeline.example status.ridgeline.example vpn.corp.ridgeline.example cdn.ridgeline.example --finding "denial of service"
# Stop the program and wait for it to exit
kill $S; wait 2>/dev/null
```

```text
http://127.0.0.1:22601/.well-known/security.txt
  contact              mailto:security@ridgeline.example
  contact              https://ridgeline.example/security/report
  expires              2027-06-30T23:59:59Z
  policy               https://ridgeline.example/security-policy
  preferred-languages  en
  canonical            https://ridgeline.example/.well-known/security.txt
  verdict: usable
  note: fetched without https; RFC 9116 requires https for the real file
http://127.0.0.1:22601/security.txt
  contact              mailto:webmaster@ridgeline.example
  expires              2025-01-31T23:59:59Z
  verdict: do not rely on it
  problem: expired on 2025-01-31, so treat what it says as stale
  note: fetched without https; RFC 9116 requires https for the real file
in: ['shop.ridgeline.example', 'api.ridgeline.example', '*.dev.ridgeline.example']
out: ['status.ridgeline.example', 'blog.ridgeline.example', '*.corp.ridgeline.example']
excluded findings: ['denial of service', 'social engineering', 'physical testing', 'missing headers without impact', 'self-xss']
OUT  finding type: denial of service (excluded by the program)
IN   shop.ridgeline.example         listed as shop.ridgeline.example
IN   api.ridgeline.example          listed as api.ridgeline.example
IN   staging.dev.ridgeline.example  listed as *.dev.ridgeline.example
OUT  dev.ridgeline.example          not listed, so not authorized
OUT  ridgeline.example              not listed, so not authorized
OUT  status.ridgeline.example       excluded by status.ridgeline.example (third-party status page, report to its vendor)
OUT  vpn.corp.ridgeline.example     excluded by *.corp.ridgeline.example (staff systems)
OUT  cdn.ridgeline.example          not listed, so not authorized
```

The current file is usable: two contacts, an expiry seven months out, and a policy link. The legacy file at the top level names a different mailbox and expired in January 2025. A finder who found only the top-level file would have written to an address nobody reads. In the lab both were fetched over plain HTTP, which the checker notes, because the real files must be HTTPS.

The scope answers hold the surprises. `dev.ridgeline.example` is out although `staging.dev.ridgeline.example` is in, because the wildcard covers names under it, not the name itself. `ridgeline.example` and `cdn.ridgeline.example` are out because nothing lists them, not because anything excludes them. The status page belongs to a vendor, and the program says to report its problems there. A denial of service finding would be out on any host.

### Check your understanding

1. Ridgeline's VDP and its bug bounty program share a scope. What does the bounty program add?
2. Two security.txt files disagree on the contact. Which one do you use, and why might the other exist?
3. The scope lists `*.dev.ridgeline.example`. Is `dev.ridgeline.example` in scope, and what do you do if the program's wording is unclear?

## Safe harbor and program rules

### The problem

The scope says which names `jlee` may test. It doesn't yet say how, and Jordan also wants to know what protects a researcher who follows the rules and what doesn't.

### What safe harbor covers

**Safe harbor** is a program's promise that research done in good faith and within its rules is authorized and won't bring legal action from the organization. CISA's template says the agency won't pursue legal action over such research and will make that known if someone else does. HackerOne's Gold Standard Safe Harbor, which HackerOne enables by default on new programs, adds that the organization treats the research as authorized, waives terms of service that would conflict, and won't sue or report the researcher. HackerOne's statement defines the protected activity the way the Department of Justice's May 2022 policy does: accessing a computer solely to test, investigate or correct a security flaw, in a way designed to avoid harm, with the information used mainly to promote security.

Read what it doesn't cover. HackerOne's statement says plainly that the organization can't authorize research on third-party infrastructure and that third parties aren't bound by it, which is why the status page is out of scope. The DOJ policy binds federal prosecutors charging under the CFAA; its announcement says nothing about state prosecutors or private lawsuits. It also says claims of research are no shield for bad faith, and gives extortion as the example: finding flaws in order to demand money from their owners is not good faith, whatever it is called. Safe harbor holds while you keep to the rules; step outside them and you are back where [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4) left you.

The rules themselves follow a pattern. CISA's template asks researchers to report promptly, avoid privacy violations and service degradation, use an exploit only to confirm a flaw, never to take data, keep access or move to other systems, and to stop and report immediately on finding sensitive data. It rules out denial of service, physical testing and social engineering. BOD 20-01, the directive that made federal agencies publish VDPs in 2020, sets limits from the other side: an agency's VDP may not demand personal information from reporters, limit testing to vetted people or U.S. citizens, or forbid disclosure beyond a reasonable, time-limited response period. Programs add their own operational rules. Ridgeline's say: at most five requests a second, an `X-Bounty-Researcher` header on every request so its defenders can tell testers from attackers, the program's test accounts only, and stop at any personal data.

Those rules decide how a flaw like Ridgeline's is proved. [Broken access control](../21_Web_and_API_security/21-03_broken-access-control.md) (Lesson 21.3) found object-level access flaws by reading another user's record. Here, with two test accounts the program supplies, Jordan reads account B's order while signed in as account A: proof that the server never checks the owner, with nobody's real data touched. Order 5003 belongs to a customer, and the rules say not to ask for it.

### Worked example: prove the flaw within the rules

The block reads the rules, proves the flaw with the two test accounts at a polite pace, shows what a tool with no rate cap gets, and reads the program's log.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m22lab/bounty && . ./lab.sh
# Write proglog.py: the program's log by researcher header, user, path and status
cat > proglog.py <<'PY'
"""What Ridgeline's log saw: requests by researcher header, user and status. usage: python3 proglog.py LOG"""
import collections, json, sys

rows = collections.Counter()
for e in map(json.loads, open(sys.argv[1])):
    rows[(e['researcher'] or '(no header)', e['user'] or '-', e['path'], e['status'])] += 1
for (who, user, path, status), n in sorted(rows.items()):
    print('%-16s %-9s %-28s %s x%d' % (who, user, path, status, n))
PY
# Start the program in found mode with a fresh log, in the background, and wait for it
rm -f program.log; python3 program_app.py found 22601 program.log & S=$!; wait_port 22601
# Print the program's rules from the scope file
python3 -c "import json; [print(k, '=', v) for k, v in json.load(open('scope.json'))['rules'].items()]"
# A asks for A's own order 5001, then pauses to stay under the rate
call -H "$ME" -H "$A" $PROG/api/orders/5001; sleep 0.3
# B asks for B's own order 5002: what B should see
call -H "$ME" -H "$B" $PROG/api/orders/5002; sleep 0.3
# A asks for B's order 5002: the flaw
call -H "$ME" -H "$A" $PROG/api/orders/5002; sleep 0.3
# The same request with no session at all
call -H "$ME" $PROG/api/orders/5002; sleep 1.2
# A tool with no rate cap: eight requests back to back, printing only the status codes
for i in $(seq 8); do call -o /dev/null -w '%{http_code} ' -H "$ME" -H "$A" $PROG/api/orders/5001; done; echo
# Stop the program and wait for it to exit
kill $S; wait 2>/dev/null
# What Ridgeline's log saw
python3 proglog.py program.log
```

```text
max_requests_per_second = 5
header = X-Bounty-Researcher
accounts = program test accounts only
personal_data = stop, report, keep nothing
{"owner": "tester-a", "item": "Trail stove", "ship_to": "TEST ADDRESS A", "id": "5001"}
{"owner": "tester-b", "item": "Climbing rope 30 m", "ship_to": "TEST ADDRESS B", "id": "5002"}
{"owner": "tester-b", "item": "Climbing rope 30 m", "ship_to": "TEST ADDRESS B", "id": "5002"}
{"error": "sign in first"}
200 200 200 200 200 429 429 429 
jlee-northstar   -         /api/orders/5002             401 x1
jlee-northstar   tester-a  /api/orders/5001             200 x6
jlee-northstar   tester-a  /api/orders/5001             429 x3
jlee-northstar   tester-a  /api/orders/5002             200 x1
jlee-northstar   tester-b  /api/orders/5002             200 x1
```

Signed in as A, the API returned B's order with B's test address. That is the whole proof: one request, test data only, with a baseline from B's own session showing it was B's order. Without a session the API refused, so the flaw needs an account, which matters for severity. The burst got five answers and then 429s: the program enforces its own rate, and a researcher who ignores it shows up in the log as a problem rather than a test. Every line in the log carries `jlee-northstar`, so Ridgeline's defenders can match the traffic to the report.

### Check your understanding

4. A program's safe harbor covers its shop. Its checkout page loads a payment provider's form. Does the safe harbor let you test the form?
5. Why does the proof use two test accounts instead of asking for order 5003?

## Writing the report and its states

### The problem

The flaw is proved. Now a triager who has never seen Ridgeline's API, and who handles many reports a day, has to reproduce it from Jordan's words alone.

### What a triager needs

HackerOne's guide to quality reports names the parts in order: a title that states the nature of the flaw, numbered steps to reproduce with URLs, parameters and roles, expected against actual behavior, the impact, and supporting material. Bugcrowd's advice says the same from the other side: unclear reports heavy with jargon may be closed as not reproducible. [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6) taught writing for a reader who wasn't there, and [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5) the report outline; a bounty report is that outline cut to one finding and written for someone who can't ask you a question for days.

Name the weakness with its CWE. Ridgeline's flaw is CWE-639, Authorization Bypass Through User-Controlled Key, which MITRE's page lists with the alternate names Insecure Direct Object Reference and Broken Object Level Authorization. Give severity as a vector, not a word: [CVE, CWE and CVSS](../18_Vulnerability_management/18-03_cve-and-cvss.md) (Lesson 18.3) read CVSS 3.1 vectors, and this lesson's `cvss31.py` computes the base score from one with the equations and weights in section 7 of FIRST's specification. Say what you observed and what you inferred. Programs often rate by their own table instead: Bugcrowd's Vulnerability Rating Taxonomy gives a baseline priority from P1, critical, to P5, informational, for each type of flaw, and lists IDOR as anything from P4 to P1 depending on what it exposes.

A report then moves through states. HackerOne's are New; Pending Program Review, when the platform's triage has validated it; Triaged, validated and sent for fixing; Needs More Info, when the program can't reproduce it or can't see the impact, which closes as Informative after 30 days without an answer; Retesting, when a fix is in and the researcher checks it; and the closed states Resolved, Informative, Duplicate, Not Applicable and Spam. Bugcrowd groups its own as Open (New, Triaged), Accepted (Unresolved, Resolved) and Rejected (Out of Scope, Not Reproducible, Informational, Not Applicable). The names differ; the shape is the same. On HackerOne the closing state also moves your reputation: Resolved adds 7, Not Applicable takes 5 and Spam 10.

![HackerOne's report states: New, Pending Program Review, Triaged and Retesting, with Needs More Info closing as Informative after 30 days without an answer, and the closed states Resolved, Informative, Duplicate, Not Applicable and Spam, each with its reputation change.](assets/22-06-report-states.svg)

### Worked example: a draft, a lint, a triage queue

The block writes a score calculator, a report linter and a model of Ridgeline's triage queue. The queue checks scope, looks for duplicates, then replays the report's curl steps against the lab and looks for the text the report says the answer contains. Jordan's first draft goes in first.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m22lab/bounty && . ./lab.sh
# Write cvss31.py: CVSS 3.1 base scores from FIRST's equations
cat > cvss31.py <<'PY'
"""CVSS 3.1 base score from a vector, with the equations and weights in section 7 of FIRST's specification.
usage: python3 cvss31.py VECTOR..."""
import math, sys

W = {'AV': {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2}, 'AC': {'L': 0.77, 'H': 0.44}, 'UI': {'N': 0.85, 'R': 0.62},
     'CIA': {'H': 0.56, 'L': 0.22, 'N': 0.0}}
PR = {'U': {'N': 0.85, 'L': 0.62, 'H': 0.27}, 'C': {'N': 0.85, 'L': 0.68, 'H': 0.5}}


def roundup(x):
    # smallest number with one decimal place that is >= x, in integers to avoid floating-point slips
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def score(vector):
    parts = vector.split('/')
    assert parts[0] == 'CVSS:3.1', 'not a CVSS 3.1 vector'
    m = dict(p.split(':') for p in parts[1:])
    assert set(m) == {'AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'}, 'needs all eight base metrics'
    iss = 1 - (1 - W['CIA'][m['C']]) * (1 - W['CIA'][m['I']]) * (1 - W['CIA'][m['A']])
    impact = 6.42 * iss if m['S'] == 'U' else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = 8.22 * W['AV'][m['AV']] * W['AC'][m['AC']] * PR[m['S']][m['PR']] * W['UI'][m['UI']]
    if impact <= 0:
        return 0.0
    total = impact + exploitability if m['S'] == 'U' else 1.08 * (impact + exploitability)
    return roundup(min(total, 10))


def rating(s):
    return 'None' if s == 0 else 'Low' if s < 4 else 'Medium' if s < 7 else 'High' if s < 9 else 'Critical'


if __name__ == '__main__':
    for v in sys.argv[1:]:
        s = score(v)
        print('%-46s %4.1f %s' % (v, s, rating(s)))
PY
# Write reportlint.py: check a report's sections, title, scope, CWE, vector, steps and header
cat > reportlint.py <<'PY'
"""Check a bug bounty report's shape before sending it. usage: python3 reportlint.py SCOPE.json REPORT.md (exit 1 on a FAIL)"""
import json, re, sys
from programscope import decide, host
from cvss31 import score, rating

NEED = ['Asset', 'Weakness', 'Severity', 'Steps to reproduce', 'Expected and actual', 'Impact', 'Remediation']
scope = json.load(open(sys.argv[1]))
text = open(sys.argv[2]).read()
sec = dict(re.findall(r'(?ms)^## (.+?)\n(.*?)(?=^## |\Z)', text))
title = (re.findall(r'(?m)^# (.+)$', text) or [''])[0]
checks = []
missing = [s for s in NEED if s not in sec]
checks.append(('sections', not missing, 'missing: ' + ', '.join(missing) if missing else 'all %d present' % len(NEED)))
good_title = len(title.split()) >= 6 and '/' in title
checks.append(('title', good_title, 'names the flaw and where' if good_title else 'too vague: name the flaw and the endpoint'))
asset = (sec.get('Asset', '').split() or ['-'])[0]
verdict, why = decide(scope, host(asset))
checks.append(('asset in scope', verdict == 'IN', '%s: %s' % (asset, why)))
cwe = re.search(r'CWE-\d+', sec.get('Weakness', ''))
checks.append(('weakness', bool(cwe), cwe.group(0) if cwe else 'name the CWE'))
vec = re.search(r'CVSS:3\.1/[A-Z:/]+', sec.get('Severity', ''))
if vec:
    s = score(vec.group(0))
    checks.append(('severity', True, '%s = %.1f %s' % (vec.group(0), s, rating(s))))
else:
    checks.append(('severity', False, 'give a CVSS 3.1 vector, not only a word'))
steps = sec.get('Steps to reproduce', '')
n, cmds = len(re.findall(r'(?m)^\d+\. ', steps)), re.findall(r'(?m)^curl .*$', steps)
checks.append(('steps', n >= 2 and bool(cmds), '%d numbered steps, %d curl commands' % (n, len(cmds))))
hdr = scope['rules']['header']
sent = bool(cmds) and all(hdr in c for c in cmds)
checks.append(('program header', sent, 'every request sends ' + hdr if sent else 'some requests lack ' + hdr))
for name, ok, why in checks:
    print('%-4s %-15s %s' % ('PASS' if ok else 'FAIL', name, why))
sys.exit(0 if all(ok for _, ok, _ in checks) else 1)
PY
# Write triage.py: the model triage queue, with one earlier report from another researcher
cat > triage.py <<'PY'
"""A small model of a program's triage inbox for Lesson 22.6. It checks scope, looks for a duplicate and replays the
report's curl steps, against the lab address only. State names follow HackerOne's report states.
usage: python3 triage.py SCOPE.json submit REPORT.md | respond ID REPORT.md | retest ID REPORT.md | list"""
import json, os, re, shlex, subprocess, sys
from programscope import decide, host

LAB = 'http://127.0.0.1:22601/'
scope, cmd, args = json.load(open(sys.argv[1])), sys.argv[2], sys.argv[3:]
inbox = json.load(open('inbox.json')) if os.path.exists('inbox.json') else {'next': 1012, 'reports': {
    'R-1007': {'title': 'Any signed-in user can read any invoice at /api/invoices/{id}', 'by': 'another researcher',
               'key': ['api.ridgeline.example', '/api/invoices/N', 'CWE-639'], 'states': ['New', 'Triaged']}}}


def sections(text):
    return dict(re.findall(r'(?ms)^## (.+?)\n(.*?)(?=^## |\Z)', text))


def replay(text):
    """Run the steps' curl commands in order; True if the last answer holds the report's marker."""
    s, out = sections(text), ''
    marker = re.search(r'(?m)^Actual:.*?`([^`]+)`', s.get('Expected and actual', ''))
    for line in re.findall(r'(?m)^curl .*$', s.get('Steps to reproduce', '')):
        argv = shlex.split(line)
        if not any(a.startswith(LAB) for a in argv):
            return False, 'refused to run a step that is not aimed at the lab: ' + line[:60]
        out = subprocess.run(argv + ['--noproxy', '*', '-s', '-m', '5'], capture_output=True, text=True).stdout
    if not marker:
        return False, 'the report never says what the actual answer contains'
    if marker.group(1) in out:
        return True, 'the last step returned %s' % marker.group(1)
    return False, 'the last answer was ' + ' '.join(out.split())[:70]


def judge(text):
    s = sections(text)
    name = host((s.get('Asset', '').split() or ['-'])[0])
    verdict, why = decide(scope, name)
    if verdict != 'IN':
        return 'Informative', 'asset %s is out of scope: %s' % (name, why), None
    urls = re.findall(r'%s(\S+)' % re.escape(LAB), s.get('Steps to reproduce', ''))
    cwe = re.search(r'CWE-\d+', s.get('Weakness', ''))
    key = [name, '/' + re.sub(r'\d+', 'N', urls[-1].rstrip("'\"")) if urls else '-', cwe.group(0) if cwe else '-']
    for rid, r in inbox['reports'].items():
        if r.get('key') == key and 'Duplicate' not in r['states']:
            return 'Duplicate', 'same asset, endpoint and weakness as %s, reported earlier by %s' % (rid, r['by']), key
    ok, why = replay(text)
    return ('Triaged', why, key) if ok else ('Needs More Info', 'following the steps, ' + why, key)


def save():
    json.dump(inbox, open('inbox.json', 'w'), indent=1)


if cmd in ('submit', 'respond'):
    rid = args[0] if cmd == 'respond' else 'R-%d' % inbox['next']
    text = open(args[-1]).read()
    if cmd == 'submit':
        inbox['next'] += 1
        inbox['reports'][rid] = {'by': 'you', 'states': ['New']}
    state, why, key = judge(text)
    r = inbox['reports'][rid]
    r['title'] = (re.findall(r'(?m)^# (.+)$', text) or ['(no title)'])[0]
    r['states'].append(state)
    r['key'] = key
    save()
    print('%s  %s\n  %s\n  reason: %s' % (rid, r['title'], ' -> '.join(r['states']), why))
elif cmd == 'retest':
    r = inbox['reports'][args[0]]
    ok, why = replay(open(args[1]).read())
    r['states'] += ['Retesting', 'Triaged' if ok else 'Resolved']
    save()
    print('%s  %s\n  %s\n  reason: %s' % (args[0], r['title'], ' -> '.join(r['states']),
                                         'fix not confirmed: ' + why if ok else 'the steps no longer work: ' + why))
elif cmd == 'list':
    for rid, r in sorted(inbox['reports'].items()):
        print('%-7s %-10s %-19s %s' % (rid, r['states'][-1], r['by'], r['title'][:62]))
PY
# Write draft.md: jlee's first draft
cat > draft.md <<'MD'
# IDOR found

## Asset
api.ridgeline.example

## Weakness
IDOR

## Severity
High

## Steps to reproduce
1. Ask for someone else's order:
curl -H 'X-Bounty-Researcher: jlee-northstar' http://127.0.0.1:22601/api/orders/5002

## Expected and actual
Actual: I could see `"owner": "tester-b"`.

## Impact
Very bad, attackers can see orders.
MD
# Write report.md: the rewritten report
cat > report.md <<'MD'
# Any signed-in customer can read another customer's order at /api/orders/{id}

## Asset
api.ridgeline.example (in the lab, http://127.0.0.1:22601)

## Weakness
CWE-639 Authorization Bypass Through User-Controlled Key (IDOR)

## Severity
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
Reached over the network with any customer account and no victim action. Observed: one other account's order, with its
shipping address. Inferred, not tested: every order, because nothing in the request but the ID chooses the order. Nothing
is changed, so I:N and A:N.

## Steps to reproduce
1. Test account A (session sess-TEST-ridge-a1) owns order 5001. Test account B (session sess-TEST-ridge-b2) owns 5002.
2. Ask for B's order 5002 with A's session:
curl -H 'X-Bounty-Researcher: jlee-northstar' -H 'Cookie: session=sess-TEST-ridge-a1' http://127.0.0.1:22601/api/orders/5002
3. Compare with A's own order 5001: both answer 200, so the server never checks who owns the order.

## Expected and actual
Expected: 404 "no such order", the answer for an order that doesn't exist.
Actual: 200 with B's order, including `"owner": "tester-b"` and B's test shipping address.

## Impact
Any customer can read other customers' orders, including names of items and shipping addresses, by changing the number
in the URL. Only the two program test accounts were used; no other customer's order was requested.

## Supporting material
Answer to step 2, test data only: {"owner": "tester-b", "item": "Climbing rope 30 m", "ship_to": "TEST ADDRESS B", "id": "5002"}

## Remediation
Look the order up by ID and owner together, so another customer's ID answers 404 exactly like a missing one. Add a test
that signs in as A and asks for B's order.
MD
# Check the calculator against Log4Shell's vector from Lesson 18.3 (10.0), then score jlee's vector
python3 cvss31.py CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
# Start the program in found mode with a fresh log and an empty queue, in the background, and wait for it
rm -f program.log inbox.json; python3 program_app.py found 22601 program.log & S=$!; wait_port 22601
# Lint the draft, printing the linter's exit code
python3 reportlint.py scope.json draft.md; echo "lint exit $?"
# Send the draft anyway, to see what triage makes of it
python3 triage.py scope.json submit draft.md
# Lint the rewritten report
python3 reportlint.py scope.json report.md; echo "lint exit $?"
# Answer the Needs More Info on the same report with the rewrite
python3 triage.py scope.json respond R-1012 report.md
# Stop the program and wait for it to exit
kill $S; wait 2>/dev/null
```

```text
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H   10.0 Critical
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N    6.5 Medium
FAIL sections        missing: Remediation
FAIL title           too vague: name the flaw and the endpoint
PASS asset in scope  api.ridgeline.example: listed as api.ridgeline.example
FAIL weakness        name the CWE
FAIL severity        give a CVSS 3.1 vector, not only a word
FAIL steps           1 numbered steps, 1 curl commands
PASS program header  every request sends X-Bounty-Researcher
lint exit 1
R-1012  IDOR found
  New -> Needs More Info
  reason: following the steps, the last answer was {"error": "sign in first"}
PASS sections        all 7 present
PASS title           names the flaw and where
PASS asset in scope  api.ridgeline.example: listed as api.ridgeline.example
PASS weakness        CWE-639
PASS severity        CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N = 6.5 Medium
PASS steps           3 numbered steps, 1 curl commands
PASS program header  every request sends X-Bounty-Researcher
lint exit 0
R-1012  Any signed-in customer can read another customer's order at /api/orders/{id}
  New -> Needs More Info -> Triaged
  reason: the last step returned "owner": "tester-b"
```

The calculator agrees with the 10.0 that Log4Shell's vector carries, and scores Jordan's vector 6.5, Medium. The linter failed the draft on five counts. Triage then showed what the missing cookie costs: the analyst followed the steps, got "sign in first", and set Needs More Info. A real queue would take days to say so. The rewrite passed every check, and answering on the same report, rather than opening a new one, moved it to Triaged once the last step returned the text the report promised.

### Check your understanding

6. The draft's title was "IDOR found". Write a better one and say what it tells the triager.
7. The report's vector says `C:H`, but only one other account's order was read. How does the report keep that honest?
8. A report sits in Needs More Info. On HackerOne, what happens if you don't answer for 30 days?

## Triage, disputes and disclosure

### The problem

Jordan's report is triaged. Then a second finding comes back as a duplicate, Ridgeline ships a fix, and Jordan wants to write about both. Each step has rules, and some of them are someone else's.

### Duplicates, disputes and waiting

A **duplicate report** is a report of a flaw the program already knew about, from an earlier report or its own work; the first valid report usually gets the credit and the reward. Triage matches on the flaw, not the wording: the same weakness on the same endpoint is the same report, even with a different ID in the URL. HackerOne's reputation rule shows the incentive: a duplicate earns 2 if the original was resolved, and costs 5 if the original was not applicable. Duplicates are normal on busy programs. They say more about where everyone else is looking than about your skill, and they are one reason hunters move to less crowded assets, new features and the parts of an application that need setup or a second account.

Disagreements follow the platform's path. HackerOne's post-submission guide says to keep all communication on the report, not to contact program staff elsewhere, not to probe or retest without approval, and never to disclose or threaten to disclose. If a report stalls, comment asking for an update; if five business days pass with no answer, request mediation from the report. A severity dispute is argued with the vector and the evidence, never by testing further to prove a point. CERT/CC also helps when a vendor and a reporter disagree on whether a flaw exists or how severe it is.

### When it becomes public

Disclosure is the point when details become public, and the program's policy sets it. HackerOne's Vulnerability Disclosure Guidelines, version 1.3 of July 27, 2026, let either side request disclosure once a report is closed; under the default setting a Resolved report becomes public 30 days later if neither side objects, and the program can hold it while a complex fix takes longer. Under the mutual agreement setting, nothing is public without the program's approval, unless the program ignores a formal request for 180 days while the researcher follows up at least every 30, and its policy doesn't forbid it. CERT/CC, coordinating, targets publication 45 days after its first attempt to contact the vendor, earlier if there's evidence of active exploitation. [The secure development lifecycle](../20_Secure_development_and_supply_chain/20-01_secure-sdlc.md) (Lesson 20.1) cited Project Zero's 90-day deadline. CISA's directive recommends agencies resolve reports within 90 days, and its FAQ notes that many researchers consider 45 to 90 days reasonable.

A CVE ID makes a disclosed flaw findable. If the vendor is a CVE Numbering Authority, it assigns the ID. If not, MITRE's CNA of Last Resort assigns it, preferably at the vendor's request; a researcher may ask directly only if the vendor won't or can't be reached. Asking MITRE for an ID doesn't make MITRE a coordinator: coordination stays between finder and vendor.

### Worked example: a duplicate, a fix, a retest and a date

The block sends a second report, restarts Ridgeline with its fix, retests Jordan's report, lists the queue and works out the disclosure dates.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m22lab/bounty && . ./lab.sh
# Write dup.md: a second finding, on invoices
cat > dup.md <<'MD'
# Any signed-in customer can read another customer's invoice at /api/invoices/{id}

## Asset
api.ridgeline.example

## Weakness
CWE-639 Authorization Bypass Through User-Controlled Key (IDOR)

## Severity
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N

## Steps to reproduce
1. Sign in as test account A.
2. Ask for test account B's invoice 7002 with A's session:
curl -H 'X-Bounty-Researcher: jlee-northstar' -H 'Cookie: session=sess-TEST-ridge-a1' http://127.0.0.1:22601/api/invoices/7002

## Expected and actual
Expected: 404. Actual: 200 with `"owner": "tester-b"`.

## Impact
Any customer can read other customers' invoices.

## Remediation
Check the invoice's owner against the session.
MD
# Write disclose.py: disclosure dates under the policies this lesson cites
cat > disclose.py <<'PY'
"""Disclosure dates for one report under the published rules this lesson cites.
usage: python3 disclose.py REPORTED RESOLVED|- REQUESTED|-
REPORTED: the day the vendor first heard of it; RESOLVED: the day it was fixed; REQUESTED: the day you asked to disclose"""
import datetime as dt, sys


def day(s):
    return None if s == '-' else dt.date.fromisoformat(s)


reported, resolved, requested = map(day, sys.argv[1:4])
plus = lambda d, n: d + dt.timedelta(days=n)
print('Reported %s, resolved %s, disclosure requested %s' % (reported, resolved or 'not yet', requested or 'not yet'))
if resolved:
    print('  %-47s %s' % ('Program rule: resolved + 30 days, no objection', plus(resolved, 30)))
else:
    print('  %-47s %s' % ('Program rule: resolved + 30 days, no objection', 'does not start until it is fixed'))
print('  %-47s %s' % ('CERT/CC target: its first contact + 45 days', plus(reported, 45)))
print('  %-47s %s' % ('A 90-day finder deadline (Lesson 20.1)', plus(reported, 90)))
if requested:
    print('  %-47s %s' % ('Last resort: request + 180 days of silence', plus(requested, 180)))
    print('  %-47s %s' % ('  follow up at least every 30 days', ', '.join(str(plus(requested, 30 * k)) for k in range(1, 6))))
PY
# Send the invoice report to the queue
python3 triage.py scope.json submit dup.md
# Start the fixed program with its own log, in the background, and wait for it
python3 program_app.py fixed 22601 fixed.log & S=$!; wait_port 22601
# Retest R-1012 by replaying its steps against the fix
python3 triage.py scope.json retest R-1012 report.md
# Show A's own order still works after the fix, then pause
call -H "$ME" -H "$A" $PROG/api/orders/5001; sleep 0.3
# Stop the program and wait for it to exit
kill $S; wait 2>/dev/null
# The queue now
python3 triage.py scope.json list
# Dates for R-1012: reported December 3, resolved December 17, disclosure requested the same day
python3 disclose.py 2026-12-03 2026-12-17 2026-12-17
```

```text
R-1013  Any signed-in customer can read another customer's invoice at /api/invoices/{id}
  New -> Duplicate
  reason: same asset, endpoint and weakness as R-1007, reported earlier by another researcher
R-1012  Any signed-in customer can read another customer's order at /api/orders/{id}
  New -> Needs More Info -> Triaged -> Retesting -> Resolved
  reason: the steps no longer work: the last answer was {"error": "no such order"}
{"owner": "tester-a", "item": "Trail stove", "ship_to": "TEST ADDRESS A", "id": "5001"}
R-1007  Triaged    another researcher  Any signed-in user can read any invoice at /api/invoices/{id}
R-1012  Resolved   you                 Any signed-in customer can read another customer's order at /a
R-1013  Duplicate  you                 Any signed-in customer can read another customer's invoice at 
Reported 2026-12-03, resolved 2026-12-17, disclosure requested 2026-12-17
  Program rule: resolved + 30 days, no objection  2027-01-16
  CERT/CC target: its first contact + 45 days     2027-01-17
  A 90-day finder deadline (Lesson 20.1)          2027-03-03
  Last resort: request + 180 days of silence      2027-06-15
    follow up at least every 30 days              2027-01-16, 2027-02-15, 2027-03-17, 2027-04-16, 2027-05-16
```

The invoice report never reached replay: R-1007 already held the same asset, endpoint pattern and weakness from another researcher, so it closed as a duplicate. Against the fixed program, Jordan's own steps now got the same 404 a missing order gets, so the retest moved R-1012 to Resolved, and A still saw A's order, so the fix isn't a blanket refusal. Under Ridgeline's rule the report can go public on January 16 if nobody objects. The CERT/CC and 90-day lines are the outside limits people cite when a vendor stops answering, not dates to publish on while a program is cooperating.

### Check your understanding

9. Your report is closed as a duplicate of one filed a month earlier. You think yours shows more impact. What do you do?
10. A program hasn't answered your report for six weeks. Name two things to do before thinking about disclosure.
11. Ridgeline isn't a CVE Numbering Authority. Who should request the CVE ID for its flaw?

## Common mistakes

**Testing a name because it belongs to the company.** Only listed assets are authorized, exclusions win, and a wildcard may not cover its own parent name. When in doubt, ask the program in writing and wait for the answer.

**Proving more than the flaw needs.** One request with your own test accounts proves an object-level access flaw. Walking through real customers' records to show scale breaks the rules that keep safe harbor in place.

**Writing for yourself.** A triager can't ask what you meant for days. Name the flaw and the endpoint in the title, give every header and cookie in the steps, and say what the answer should contain.

**Opening a new report to answer a question.** Reply on the same report. A second report on the same flaw is a duplicate of your own and costs reputation.

**Treating a deadline as a threat.** Disclosure dates come from the program's policy or an agreed coordinator, and a disagreement over severity or a reward is never a reason to publish. Use the report thread, then mediation.

## Try it

This exercise takes about 25 minutes. Work in `~/m22lab/bounty` for every part. Part 1 needs `scope.json` and `programscope.py`, Part 2 needs `sectxt.py`, and Part 3 needs `disclose.py`; if any is missing, rerun the lesson's blocks in order. Nothing here needs sudo or the network, and nothing starts a service.

**Part 1: Five scope calls**

Purpose: practice reading scope before testing, the way you would before every new target.

Do: ask the checker about four more names and one finding type, then decide which you'd test.

**Linux**

```bash
# Work in the lab folder
cd ~/m22lab/bounty
# Four names and one finding type against Ridgeline's scope
python3 programscope.py scope.json https://beta.dev.ridgeline.example/login mail.corp.ridgeline.example blog.ridgeline.example SHOP.ridgeline.example. --finding self-xss
```

```text
OUT  finding type: self-xss (excluded by the program)
IN   beta.dev.ridgeline.example     listed as *.dev.ridgeline.example
OUT  mail.corp.ridgeline.example    excluded by *.corp.ridgeline.example (staff systems)
OUT  blog.ridgeline.example         excluded by blog.ridgeline.example (hosted blog, not ours to authorize)
IN   shop.ridgeline.example         listed as shop.ridgeline.example
```

Expected: two names in scope, two out, and the finding type out. The last name was typed in capitals with a trailing dot: why does the checker still match it, and what would you do before testing `beta.dev.ridgeline.example` if its login page belonged to a different company?

**Part 2: A security.txt of your own**

Purpose: write the file a small organization should publish, and see what the checker rejects.

Do: write three versions of a security.txt for a made-up site and check them as files.

**Linux**

```bash
# Work in the lab folder
cd ~/m22lab/bounty
# Version A: one contact and one expiry, three months after the scenario date
printf 'Contact: mailto:security@club.example\nExpires: 2027-03-01T00:00:00Z\n' > sec-a.txt
# Version B: the same with a second Expires line
printf 'Contact: mailto:security@club.example\nExpires: 2027-03-01T00:00:00Z\nExpires: 2027-06-01T00:00:00Z\n' > sec-b.txt
# Version C: no contact, and an expiry more than a year ahead
printf 'Policy: https://club.example/security\nExpires: 2028-02-01T00:00:00Z\n' > sec-c.txt
# Check all three against the scenario date
python3 sectxt.py 2026-12-03 file://$PWD/sec-a.txt file://$PWD/sec-b.txt file://$PWD/sec-c.txt
```

```text
sec-a.txt
  contact              mailto:security@club.example
  expires              2027-03-01T00:00:00Z
  verdict: usable
  note: fetched without https; RFC 9116 requires https for the real file
sec-b.txt
  contact              mailto:security@club.example
  expires              2027-03-01T00:00:00Z
  expires              2027-06-01T00:00:00Z
  verdict: do not rely on it
  problem: Expires must appear exactly once; found 2
  note: fetched without https; RFC 9116 requires https for the real file
sec-c.txt
  policy               https://club.example/security
  expires              2028-02-01T00:00:00Z
  verdict: do not rely on it
  problem: no Contact field, which is required
  problem: Expires is more than a year ahead; RFC 9116 recommends less
  note: fetched without https; RFC 9116 requires https for the real file
```

Expected: A usable, B and C not, each with its reason; all three get the note about https, because they were read as files. Which one field would you add to A so that a researcher can encrypt a report, and which lesson taught the tool for it?

**Part 3: A program that goes quiet**

Purpose: plan the waiting, not the publishing.

Do: work out the dates for a report sent on December 3, 2026, never fixed, with a disclosure request on January 4, 2027.

**Linux**

```bash
# Work in the lab folder
cd ~/m22lab/bounty
# Reported December 3, not resolved, disclosure requested January 4
python3 disclose.py 2026-12-03 - 2027-01-04
```

```text
Reported 2026-12-03, resolved not yet, disclosure requested 2027-01-04
  Program rule: resolved + 30 days, no objection  does not start until it is fixed
  CERT/CC target: its first contact + 45 days     2027-01-17
  A 90-day finder deadline (Lesson 20.1)          2027-03-03
  Last resort: request + 180 days of silence      2027-07-03
    follow up at least every 30 days              2027-02-03, 2027-03-05, 2027-04-04, 2027-05-04, 2027-06-03
```

Expected: no program date, because nothing is fixed, and a last-resort date in July 2027. List the steps you'd take, in order, before that date, and say what still has to be true for publishing on it to be allowed.

## Summary

- A vulnerability disclosure policy says how to report a flaw, what's covered and what the organization promises; a bug bounty program adds rewards. Platforms host programs and often triage for them.
- security.txt at `/.well-known/` names the contact; RFC 9116 requires `Contact` and exactly one `Expires`. An expired or legacy file may point to a dead mailbox.
- Scope is a list: exclusions win, unlisted means not authorized, a wildcard may not cover its parent, and excluded finding types are worthless even on in-scope hosts.
- Safe harbor protects good-faith research inside the rules from the program's own legal action; it can't bind third parties, and the DOJ's policy covers federal CFAA charges only.
- Prove the flaw with the program's test accounts, header and rate; one request across two test accounts proves an object-level access flaw without touching real data.
- A report a triager can act on names the flaw and endpoint, the CWE and a CVSS vector, exact steps, expected against actual, impact and a fix; vague steps come back as Needs More Info.
- Reports move through states such as New, Triaged, Needs More Info, Duplicate, Retesting and Resolved; answer on the same report, dispute with evidence, and escalate through mediation.
- Disclosure follows the program's policy or a coordinator's timeline, such as 30 days after Resolved by default on HackerOne or 45 days at CERT/CC; a CVE ID comes from the vendor's CNA or MITRE's CNA of Last Resort.

### Key terms

- **Vulnerability disclosure policy (VDP):** An organization's public statement of how to report a security flaw to it, which systems are covered, what testing is allowed and what the organization commits to in return.
- **Bug bounty program:** A vulnerability disclosure program that also pays rewards for valid, in-scope findings, usually set by severity.
- **Safe harbor:** A program's promise that good-faith research within its rules is authorized and won't bring legal action from the organization.
- **Duplicate report:** A report of a flaw the program already knew about, from an earlier report or its own work; the first valid report usually gets the credit.

## Check your answers

1. **Money for valid, in-scope findings.** The scope, rules, reporting route and safe harbor can be the same; a bounty program pays rewards, usually by severity.
2. **The one under `/.well-known/`.** RFC 9116 says that copy wins; the legacy one at the top level is an older file nobody updated, and here it had expired.
3. **No: a wildcard covers names under `dev.ridgeline.example`, not that name itself.** If the wording is unclear, ask the program in writing and wait; an unlisted name is not authorized.
4. **No.** The payment provider is a third party; the program can't authorize testing of someone else's systems, and the provider isn't bound by its safe harbor.
5. **The rules say test accounts only and stop at personal data.** Two accounts the program supplies prove that the server never checks the owner, and order 5003 is a real customer's.
6. **For example, "Any signed-in customer can read another customer's order at /api/orders/{id}".** It says who can do what to whose data and where, before the triager reads a word more.
7. **It separates what was observed from what was inferred.** One other account's order was read; every order is inferred, not tested, because only the ID chooses the order, and the report says so.
8. **It closes as Informative.** HackerOne's docs say reports left in Needs More Info for more than 30 days close automatically that way.
9. **Comment on the report with the extra impact and evidence, and accept the program's decision.** If it stalls, ask for an update, then mediation; don't open a new report or test further to prove the point.
10. **For example: comment on the report asking for an update, then request mediation after five business days with no answer, then ask a coordinator such as CERT/CC for help.** All of it stays inside the program's channels until a policy's timeline says otherwise.
11. **Ridgeline should request it from MITRE's CNA of Last Resort.** A researcher may ask directly only if Ridgeline won't, or can't be reached; asking doesn't make MITRE a coordinator.

**Try it answers.**

1. The real run printed the finding type and two names OUT, and `beta.dev.ridgeline.example` and `shop.ridgeline.example` IN. **The checker lowercases each name and drops a trailing dot before comparing, so `SHOP.ridgeline.example.` became `shop.ridgeline.example`, a listed asset. If the beta login page belonged to another company, it would be third-party infrastructure: ask the program in writing before testing it.**
2. The real run found A usable, B with two Expires lines, and C with no contact and an expiry more than a year ahead; all three carried the https note. **Add an `Encryption:` field pointing to an OpenPGP key**, which [Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6) taught you to make with GnuPG.
3. The real run printed no program date, a CERT/CC target of January 17, 2027, a 90-day date of March 3, 2027 and a last-resort date of July 3, 2027, with follow-ups every 30 days from February 3. **Follow up on the report at least every 30 days, request mediation, and ask a coordinator such as CERT/CC for help. Publishing on that date needs the program's policy not to forbid it, and leaves out third parties' confidential and personal data.**

## Sources and further reading

Sources and facts checked as of December 4, 2026. The web pages below were read again on December 21, 2026.

- React, [Critical Security Vulnerability in React Server Components](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components) (December 3, 2025): the timeline from the Meta Bug Bounty report on November 29 to the fix and CVE-2025-55182 on December 3, CVSS 10.0.
- CISA, [Vulnerability Disclosure Policy Template](https://www.cisa.gov/resources-tools/resources/vulnerability-disclosure-policy-template): sections, authorization, guidelines, test methods not authorized, scope, reporting, acknowledgment within three business days. CISA, [Binding Operational Directive 20-01](https://www.cisa.gov/news-events/directives/bod-20-01-develop-and-publish-vulnerability-disclosure-policy) (September 2, 2020): what a VDP must contain and may not do, recommended timelines, and the FAQ's 45 to 90 days.
- RFC Editor, [RFC 9116: A File Format to Aid in Security Vulnerability Disclosure](https://www.rfc-editor.org/rfc/rfc9116) (April 2022) and [RFC 2606: Reserved Top Level DNS Names](https://www.rfc-editor.org/rfc/rfc2606).
- HackerOne docs: [Report States](https://docs.hackerone.com/en/articles/8475030-report-states), [Quality Reports](https://docs.hackerone.com/en/articles/8475116-quality-reports), [Post-Submission Guide](https://docs.hackerone.com/en/articles/15518592-post-submission-guide), [Gold Standard Safe Harbor statement](https://docs.hackerone.com/en/articles/8494525-gold-standard-safe-harbor-statement) and [Safe Harbor](https://docs.hackerone.com/en/articles/8494502-safe-harbor-overview-faq); HackerOne, [Vulnerability Disclosure Guidelines](https://www.hackerone.com/terms/disclosure-guidelines), version 1.3, July 27, 2026.
- Bugcrowd docs: [Understanding Substates](https://docs.bugcrowd.com/researchers/reporting-managing-submissions/understanding-substates/) and [Assigning Submission Statuses](https://docs.bugcrowd.com/customers/submission-management/submission-status); Bugcrowd, [Three common hacker mistakes to avoid](https://www.bugcrowd.com/blog/three-common-hacker-mistakes-to-avoid/); [Vulnerability Rating Taxonomy](https://bugcrowd.com/vulnerability-rating-taxonomy) (version 1.19) and its [GitHub README](https://github.com/bugcrowd/vulnerability-rating-taxonomy).
- [disclose.io](https://disclose.io/): the open directory of programs and the policy terms.
- U.S. Department of Justice, [Department of Justice Announces New Policy for Charging Cases under the Computer Fraud and Abuse Act](https://www.justice.gov/archives/opa/pr/department-justice-announces-new-policy-charging-cases-under-computer-fraud-and-abuse-act) (May 19, 2022).
- CERT/CC, [The CERT Guide to Coordinated Vulnerability Disclosure](https://certcc.github.io/CERT-Guide-to-CVD/), its page for [vendors working with CERT/CC](https://certcc.github.io/CERT-Guide-to-CVD/tutorials/coord_certcc/vendor) (the 45-day target) and its page on [response process problems](https://certcc.github.io/CERT-Guide-to-CVD/tutorials/response_process/) (when to bring in a coordinator).
- MITRE, [MITRE CNA of Last Resort](https://mitre.github.io/mitre-cve-roles/CNA-LR/): who assigns a CVE ID when the supplier isn't a CNA.
- MITRE, [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html) (CWE 5.1). FIRST, [CVSS v3.1 Specification Document](https://www.first.org/cvss/v3.1/specification-document): the base equations, weights and rating scale `cvss31.py` uses.
- WSL2 Ubuntu 24.04 runs on December 4, 2026 with Python 3.12.3 and curl 8.5.0: every answer, state, score and date shown.

---

Previous: [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5)

[Module 22 overview](00_Module_overview.md)

Next: [Metasploit in the lab](22-07_metasploit-in-the-lab.md) (Lesson 22.7)

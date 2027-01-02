# Lesson 21.3: Broken access control

Module 21: Web and API security · about 150 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

On May 24, 2019, KrebsOnSecurity reported that First American Financial's website had exposed about 885 million files from real estate transactions, the earliest from 2003. The SEC later described them as document images containing sensitive personal data such as Social Security numbers and financial information. The site sent customers links to documents, and each link carried a document number that appears to have been issued in sequence. Anyone holding one link could change a digit and read someone else's document. No sign-in was needed. The SEC also found that the company's own security staff had identified the flaw months earlier and hadn't fixed it under the company's policies, and that the executives who spoke publicly didn't know. In June 2021 the company settled for a $487,616 penalty over its disclosure controls.

Nothing about that flaw needed a clever attacker. The server answered "which document?" and never asked "may this person see it?" In the previous lesson, a replayed request let Maya Patel (`mpatel`) read Dana's (`dana`) record by changing 8 to 7. This lesson finds out how far that goes in Northstar's record API, fixes it on the server, and tests the fix the way an access policy should be tested: every user against every target.

## Before you start

- Recall authentication versus authorization from [Authentication, authorization and accounting](../10_Identity_and_access/10-01_aaa.md) (Lesson 10.1), and roles, attributes and least privilege from [Authorization models](../10_Identity_and_access/10-04_authorization.md) (Lesson 10.4).
- Recall authorization bypass from [Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7), and replaying a captured request with one change from [Using an intercepting proxy](21-02_intercepting-proxy.md) (Lesson 21.2).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and curl. Nothing needs root or extra packages. Tested on Kali Rolling with Python 3.13.12 and curl 8.20.0, and re-run on Ubuntu 24.04 under WSL2 on November 13, 2026 with Python 3.12.3 and curl 8.5.0, with the same output.
- For Try it Part 6 only: Podman, which [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5) installs in its Try it Part 7 (the PC & lab setup page "Podman" has the one sudo line), an internet connection for one download, and about 400 MB of free disk space. Podman and OWASP Juice Shop are free. Part 6's outputs were captured on December 13, 2026 in WSL2 Ubuntu 24.04.5 with Podman 4.9.3, Python 3.12.3 and Juice Shop 20.5.0. If you can't run containers, do Part 6 from the outputs shown and in Check your answers.

The record API, users, lab groups, records and session cookies are made up; cookies are labeled `FAKE`. Dana's sharing rule is the policy the lab tests. Each app listens on `127.0.0.1` only and stops at the end of its block. Work in `~/m21lab/access`. Try it Part 6 uses OWASP Juice Shop, a deliberately insecure training shop whose shoppers and baskets are made up too.

Did you do the optional [Building a web app with Django](../08_Scripting_automation_and_version_control/08-11_django-app.md) (Lesson 8.11)? There you wrote the owner filter yourself. Here you meet a different small app, where that filter is missing.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Tell object, function and tenant authorization apart, and find a failure of each, in a lab API and in a real deliberately insecure shop (OWASP Juice Shop).
- Explain why hiding links or using random IDs doesn't fix an insecure direct object reference.
- Write the access check yourself, on the server side, for listing, reading and changing, by comparing the stored object with the signed-in user.
- Test an access policy with an authorization matrix and read the result.

## Object, function and tenant authorization

### The problem

Northstar's record API has four kinds of user. Dana leads the polar lab group; Maya is a researcher in it; Theo Gray (`tgray`) is a researcher in the marine group; Joe Doe (`jdoe`) is an IT administrator. Dana's rule for research records is simple: researchers read their own records, a lead reads every record in their own group, and IT administrators manage accounts but don't read research data. The question is whether the API enforces that rule or only the dashboard does.

### Three questions on every request

**Broken access control** is a failure to enforce, on the server, what each signed-in user may do or see. It's A01 in the OWASP Top 10:2025, which also maps server-side request forgery, a flaw *CSRF and SSRF* covers, into this category. It comes in three common shapes, each a question the server forgot to ask.

**Object authorization: may this user see this object?** An **Insecure direct object reference (IDOR)** is an access control flaw where a user reaches another user's object by changing an identifier in a request, because the server looks the object up without checking who's asking. First American's document numbers and record 7 are both IDORs. OWASP's IDOR cheat sheet is direct about the tempting fix: complex random identifiers, such as UUIDs (universally unique identifiers, 128-bit values written as 32 hex digits in five groups; Microsoft calls them GUIDs), make guessing practically impossible, but access control checks are still essential, and an application must still block someone who obtains the URL of an object they may not see. They do obtain them: IDs leak through shared links, logs, emails and browser history. MITRE's CWE list files this weakness as CWE-639, Authorization Bypass Through User-Controlled Key.

**Function authorization: may this user do this at all?** **Function-level authorization** is checking that the signed-in user's role permits an operation, such as an administrator function, on every request to it, not just hiding the button. A function that isn't linked in the user interface is still one request away for anyone with a proxy. OWASP's 2025 A01 page lists force browsing, guessing URLs to reach pages you shouldn't, as a classic form.

**Tenant authorization: does this request stay inside the user's group?** **Tenant isolation** is keeping each tenant's data, meaning a customer's, department's or lab group's, out of reach of every other tenant, even when they share one application and database. A tenant flaw is often an IDOR one level up: the request names a group, and the server believes it.

All three come down to the same rule from [Authorization models](../10_Identity_and_access/10-04_authorization.md) (Lesson 10.4): decide from server-side facts. The user comes from the session, the object's owner and group come from the database, and nothing the client sends about who it is or what it may see counts.

### Where the checks usually go missing

The obvious read endpoint is rarely the only door to an object. When you review an API for access control, list every path that can return or change a record and ask the same three questions of each:

- Writes and deletes. A team checks `GET /records/7` and forgets `PUT` and `DELETE` on the same path. OWASP's A01 page names missing checks on POST, PUT and DELETE specifically.
- Side doors. Exports, search results, file downloads, thumbnails and reports often load records through a different code path that never calls the read check. Northstar's November 3 exports are a reminder of how much one export endpoint carries.
- Indirect identifiers. A record can be reached by a filename, an email address or a share token as well as its number. Each is an identifier the server must check against the user.
- Upward moves. A researcher reading another researcher's record is moving sideways; a researcher calling an administrator function is moving up. Test both, because they fail in different code.

### Testing a policy, not a page

You can't test access control by clicking through the dashboard as one user. You need every user against every target, and a written statement of what each should get. An **Authorization matrix** is a table of users or roles against operations or objects, showing what the policy allows in each cell, used to design access control and to test it. The lab's `matrix.py` holds Dana's rule as the expected matrix, sends all 24 combinations with each user's fake cookie, and reports every cell where the API disagrees with the policy, in either direction.

### Worked example: test the API as found

The block writes the API (`records_app.py`, with a `v1` and a `v2` mode), the matrix test and a helper, then tests `v1`.

**Linux**

```bash
# Make the lab folder for this lesson and move into it
mkdir -p ~/m21lab/access && cd ~/m21lab/access
# Write records_app.py: the made-up record API as found (v1) or fixed (v2), with four users, their records and the admin and group endpoints
cat > records_app.py <<'PY'
"""Teaching app: Northstar's record API, version v1 (as found) or v2 (fixed).
Made-up users, records and fake session cookies. Loopback only.
Usage: python3 records_app.py v1|v2 PORT"""
import http.server, json, sys
VERSION, PORT = sys.argv[1], int(sys.argv[2])
USERS = {'sess-FAKE-dana-0001':   {'name': 'dana',   'role': 'lead',       'group': 'polar'},
         'sess-FAKE-mpatel-0002': {'name': 'mpatel', 'role': 'researcher', 'group': 'polar'},
         'sess-FAKE-tgray-0003':  {'name': 'tgray',  'role': 'researcher', 'group': 'marine'},
         'sess-FAKE-jdoe-0004':   {'name': 'jdoe',   'role': 'admin',      'group': 'it'}}
RECORDS = {7: {'owner': 'dana',   'group': 'polar',  'title': 'arctic-seq sample plan'},
           8: {'owner': 'mpatel', 'group': 'polar',  'title': 'mpatel field notes'},
           9: {'owner': 'tgray',  'group': 'marine', 'title': 'lims-samples batch list'}}

def can_read(user, rec):
    """dana's sharing rule: owners read their records; a lead reads the group's records."""
    return rec['owner'] == user['name'] or (user['role'] == 'lead' and rec['group'] == user['group'])

class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def reply(self, code, obj):
        body = (json.dumps(obj) + '\n').encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def deny(self, user, what, code):
        print('DENY user=%s %s' % (user['name'], what), flush=True)
        self.reply(code, {'error': 'not found' if code == 404 else 'forbidden'})
    def do_GET(self):
        user = USERS.get(self.headers.get('Cookie', '').removeprefix('session='))
        if user is None:
            return self.reply(401, {'error': 'sign in'})
        parts = self.path.strip('/').split('/')
        if parts[:2] == ['api', 'records'] and len(parts) == 3 and parts[2].isdigit():
            rid = int(parts[2])
            if rid not in RECORDS:
                return self.reply(404, {'error': 'not found'})
            if VERSION == 'v2' and not can_read(user, RECORDS[rid]):          # object
                return self.deny(user, 'record %d' % rid, 404)
            return self.reply(200, dict(RECORDS[rid], id=rid))
        if parts == ['api', 'admin', 'users']:
            if VERSION == 'v2' and user['role'] != 'admin':                    # function
                return self.deny(user, 'admin users', 403)
            return self.reply(200, sorted(u['name'] for u in USERS.values()))
        if parts[:2] == ['api', 'groups'] and len(parts) == 4 and parts[3] == 'records':
            group = parts[2]
            if VERSION == 'v2' and group != user['group']:                      # tenant
                return self.deny(user, 'group ' + group, 403)
            return self.reply(200, [i for i, r in RECORDS.items() if r['group'] == group])
        self.reply(404, {'error': 'not found'})

http.server.HTTPServer(('127.0.0.1', PORT), App).serve_forever()
PY
# Write matrix.py: send every user's request to every target and compare each answer with the expected policy
cat > matrix.py <<'PY'
"""Send every user's request to every target and compare with the expected policy.
Usage: python3 matrix.py PORT [user=path ...]  (extra paths a user should be allowed)"""
import sys, urllib.request, urllib.error
PORT, extra = sys.argv[1], sys.argv[2:]
COOKIES = {'dana': 'sess-FAKE-dana-0001', 'mpatel': 'sess-FAKE-mpatel-0002',
           'tgray': 'sess-FAKE-tgray-0003', 'jdoe': 'sess-FAKE-jdoe-0004'}
TARGETS = {'rec7': '/api/records/7', 'rec8': '/api/records/8', 'rec9': '/api/records/9',
           'admin': '/api/admin/users', 'polar': '/api/groups/polar/records',
           'marine': '/api/groups/marine/records'}
EXPECTED = {'dana':   {'rec7', 'rec8', 'polar'},          # lead of polar
            'mpatel': {'rec8', 'polar'},
            'tgray':  {'rec9', 'marine'},
            'jdoe':   {'admin'}}                           # admin: users, not research data
for item in extra:
    user, name = item.split('=')
    EXPECTED[user].add(name)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def status(path, cookie):
    req = urllib.request.Request('http://127.0.0.1:%s%s' % (PORT, path), headers={'Cookie': 'session=' + cookie})
    try:
        return opener.open(req, timeout=3).status
    except urllib.error.HTTPError as e:
        return e.code

problems = []
print('%-7s' % 'user' + ''.join('%7s' % t for t in TARGETS))
for user, cookie in COOKIES.items():
    row = []
    for name, path in TARGETS.items():
        code = status(path, cookie)
        row.append(code)
        allowed = name in EXPECTED[user]
        if allowed != (code == 200):
            problems.append('%s %s: got %d, policy says %s' % (user, path, code, 'allow' if allowed else 'deny'))
    print('%-7s' % user + ''.join('%7d' % c for c in row))
print('policy violations: %d' % len(problems))
for p in problems:
    print('  ' + p)
PY
# Write lab.sh with the wait_port helper: wait until a loopback port accepts connections
cat > lab.sh <<'SH'
# Helper: wait until a loopback port accepts connections.
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
SH
# Load the helper into this shell
. ./lab.sh
# Start the as-found v1 on port 21301 in the background, its log going to v1.log; APP=$! keeps its process ID
python3 records_app.py v1 21301 > v1.log & APP=$!
# Wait until it answers
wait_port 21301
# Run the whole user by target matrix against v1
python3 matrix.py 21301
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
```
```text
user      rec7   rec8   rec9  admin  polar marine
dana       200    200    200    200    200    200
mpatel     200    200    200    200    200    200
tgray      200    200    200    200    200    200
jdoe       200    200    200    200    200    200
policy violations: 16
  dana /api/records/9: got 200, policy says deny
  dana /api/admin/users: got 200, policy says deny
  dana /api/groups/marine/records: got 200, policy says deny
  mpatel /api/records/7: got 200, policy says deny
  mpatel /api/records/9: got 200, policy says deny
  mpatel /api/admin/users: got 200, policy says deny
  mpatel /api/groups/marine/records: got 200, policy says deny
  tgray /api/records/7: got 200, policy says deny
  tgray /api/records/8: got 200, policy says deny
  tgray /api/admin/users: got 200, policy says deny
  tgray /api/groups/polar/records: got 200, policy says deny
  jdoe /api/records/7: got 200, policy says deny
  jdoe /api/records/8: got 200, policy says deny
  jdoe /api/records/9: got 200, policy says deny
  jdoe /api/groups/polar/records: got 200, policy says deny
  jdoe /api/groups/marine/records: got 200, policy says deny
```

Every user got 200 for everything: 16 violations. Look at them by kind. The record lines are object failures: Maya reads Dana's plan, Theo reads polar records, and Joe, who should never see research data, reads all three. The `admin/users` lines are function failures: every signed-in user can list the accounts. The group lines are tenant failures: Theo lists the polar group's records just by naming it in the URL. The dashboard never showed any of these links. That's why the API looked fine in a demo.

Here's how the block works. `cat > file <<'PY'` ... `PY` is a here-document: the shell copies the lines up to `PY` into the file, and the quotes around the first `PY` stop it from changing anything inside. `lab.sh` defines one shell function, `wait_port`, and `. ./lab.sh` runs that file in your current shell so the function exists there. `wait_port` tries up to 50 times, 0.2 seconds apart, to open a connection to the port through bash's special path `/dev/tcp/127.0.0.1/PORT`, and returns as soon as one works; after about 10 seconds it prints `port N not ready` and gives up. The `&` after the `python3 records_app.py` line starts the app as a background job so the shell carries on, `$!` is that job's process ID, saved in `APP`, `kill $APP` sends it the terminate signal, and `wait` waits for the shell's background jobs to end. `> v1.log` sends the app's standard output, where `DENY` lines go, to a file; errors still reach your terminal.

In `records_app.py`, `do_GET` runs for every GET request. It reads the `Cookie` header, drops the `session=` prefix with `removeprefix`, and looks the rest up in `USERS`; no match means 401. Then it splits the path: `strip('/')` removes slashes at both ends and `split('/')` cuts the rest into parts, so `/api/records/7` becomes the list `'api', 'records', '7'`. A record path needs exactly three parts, the third made only of digits (`isdigit`), and `int` turns that into the record number. `dict(RECORDS[rid], id=rid)` copies the record and adds its ID for the reply. `matrix.py` sends its requests through `urllib.request` with an empty `ProxyHandler`, so a proxy set in your environment is never used, and counts only status 200 as allowed. One difference from real frameworks matters for the Try it: this app doesn't percent-decode the path, so `%37` is just text to it, while most frameworks decode `%37` to `7` before routing.

### Fixing it on the server

Look at `v2` in `records_app.py`. It adds three checks. Each runs after the server has identified both the user (from the session) and the target (from its own data):

- Records: `can_read(user, RECORDS[rid])` encodes Dana's rule from the record's stored owner and group.
- Admin functions: the user's role must be `admin`.
- Group listings: the group in the URL must be the user's own group.

Three status codes carry the answers. 401 Unauthorized means the request has no valid sign-in: both versions send it, with `{"error": "sign in"}`, when the cookie is missing or isn't one of the four fake sessions, before any other check, and without a `DENY` line. 403 Forbidden means the server understood the request and refuses it. 404 Not Found means there's no such resource, or the server won't say whether there is. RFC 9110, the HTTP standard, allows that second use: a server that wants to hide that a forbidden resource exists may answer 404 instead of 403. RFC 9110 also says a real 401 response must carry a `WWW-Authenticate` header saying how to authenticate; this teaching app leaves it out.

Two design choices are worth copying. Denied record reads return 404, the same as a record that doesn't exist, so a researcher can't map which IDs are real; denied functions return 403. That hiding has a hole in this teaching app, though. `v2`'s group listing still returns the ID of every record in the user's own group, so Maya's `polar` listing tells her record 7 exists even though she can't read it. The 404 only hides records in other groups. A real API would pass each listed record through `can_read` too, or return only what the user may read. The expected matrix also lets every member of a group list it. Dana's rule doesn't mention listings, so those cells are the lab's reading of her rule, one to confirm with her. And every denial is logged with the user and the target, because a burst of denials is what someone walking IDs looks like. The OWASP Authorization Cheat Sheet recommends denying by default and checking permissions on every request, and OWASP's A01 page adds logging access control failures and alerting on repeated ones.

A real application would also put these checks in one place, such as a policy function every handler must call, or scope the database query to the user so other records can't be loaded at all. OWASP's IDOR cheat sheet gives that second pattern: look the object up through the current user, not across the whole table. Scattered checks like the three in `v2` are how one handler gets forgotten.

### Worked example: test the fix

**Linux**

```bash
# Work in the lab folder and load the helper
cd ~/m21lab/access && . ./lab.sh
# Start the fixed v2 on port 21302 in the background, its log going to v2.log
python3 records_app.py v2 21302 > v2.log & APP=$!
# Wait until it answers
wait_port 21302
# Run the same matrix against v2
python3 matrix.py 21302
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
# Print a heading, then what v2 logged
echo "--- v2 log"; cat v2.log
```
```text
user      rec7   rec8   rec9  admin  polar marine
dana       200    200    404    403    200    403
mpatel     404    200    404    403    200    403
tgray      404    404    200    403    403    200
jdoe       404    404    404    200    403    403
policy violations: 0
--- v2 log
DENY user=dana record 9
DENY user=dana admin users
DENY user=dana group marine
DENY user=mpatel record 7
DENY user=mpatel record 9
DENY user=mpatel admin users
DENY user=mpatel group marine
DENY user=tgray record 7
DENY user=tgray record 8
DENY user=tgray admin users
DENY user=tgray group polar
DENY user=jdoe record 7
DENY user=jdoe record 8
DENY user=jdoe record 9
DENY user=jdoe group polar
DENY user=jdoe group marine
```

The matrix matches Dana's rule exactly: zero violations. Each user gets 200 only where the policy allows, 404 for records they may not see and 403 for functions and groups that aren't theirs. The log has one `DENY` line per refused request, 16 in all, the same 16 cells that `v1` got wrong. On the real portal, those lines would go to the SIEM.

If a block shows `OSError: [Errno 98] Address already in use`, an app from an earlier, interrupted block still holds the port, `wait_port` finds that old app, and the results you see come from it, which may be the wrong version. Stop it with `pkill -f records_app.py` and run the block again.

Note what the matrix proves and what it doesn't. It proves the API enforces this policy for these four users and six targets. It doesn't prove the policy is right; that's Dana's decision. And it covers only the targets listed. A new endpoint added next month needs its own row in the expected matrix, or it's untested.

The picture shows the three questions version 2 asks of every signed-in request, and what each refusal looks like.

![How version 2 of the record API decides a signed-in request. The user comes from the session and the target from the server's own data. A record read goes through can_read: the owner, or a lead in the record's group; otherwise 404, the same as a record that doesn't exist. The admin users function needs the admin role; otherwise 403. A group listing must name the user's own group; otherwise 403. Every refusal writes a DENY line with the user and the target. Version 1 skipped all three checks and broke the policy in 16 of 24 cells; version 2 broke it in none](assets/21-03-checks.svg)

### Check your understanding

1. Joe is an administrator. Why does the expected matrix deny him every research record, and which kind of authorization does that test?
2. A developer wants to swap record numbers for random UUIDs instead of adding `can_read`. Explain what would still go wrong.
3. Explain to a developer why `v2` answers a refused record read with 404 but a refused admin function with 403.

## Common mistakes

**Hiding the link and calling it access control.** An unlinked endpoint is one request away. Check the role on the server for every call.

**Trusting identifiers from the client.** User IDs, group names and record numbers in the request say what's wanted, not what's allowed. Decide from the session and stored data.

**Relying on random IDs.** They slow guessing; they don't stop someone who has the ID. Check every object.

**Testing as one user.** Access control bugs show up between users. Test every user or role against every target with a written expected result.

**Checking in every handler separately.** One forgotten handler is a breach. Put the rule in one function or scope queries to the user.

## Try it

Parts 1 to 6 take about 55 minutes, and Part 7, where you write the check yourself, about 40 more. Parts 1 to 6 work in `~/m21lab/access`, Part 7 in a folder of its own. Parts 1 to 5 need `records_app.py`, `matrix.py` and `lab.sh` from the first worked example. If they're missing, or you're not sure they're unchanged, rerun the block in "Worked example: test the API as found"; it rewrites all three and is safe to run again. Parts 1 to 5 install nothing, need no sudo and don't use the network: each starts its own app on `127.0.0.1`, sends its requests past any proxy set in your environment, and stops the app at the end. If a part prints `Address already in use`, stop the leftover app with `pkill -f records_app.py` and run the part again. Part 6 runs OWASP Juice Shop in a Podman container on `127.0.0.1` and downloads its image once. Testing your own lab app is fine; testing anyone else's application needs written authorization first, the subject of [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1).

In the `curl` lines, `--noproxy '*'` bypasses any proxy, `-s` hides the progress meter, `-m 3` gives up after 3 seconds, `-H` adds the cookie header, `-o /dev/null` throws the body away, and `-w` prints the text you give it after the reply, with `%{http_code}` replaced by the status code.

**Part 1: A lead outside her group**

Purpose: see the object check refuse a lead's read across the group boundary, and see what the log keeps.

Do: start `v2`, ask for Theo's record 9 with Dana's cookie, stop the app and show the log.

**Linux**

```bash
# Work in the lab folder and load the helper
cd ~/m21lab/access && . ./lab.sh
# Start v2 in the background, its log going to try1.log
python3 records_app.py v2 21302 > try1.log & APP=$!
# Wait until it answers
wait_port 21302
# Ask for tgray's record 9 with dana's cookie; -w prints the HTTP status after the body
curl --noproxy '*' -s -m 3 -w ' HTTP %{http_code}\n' -H 'Cookie: session=sess-FAKE-dana-0001' http://127.0.0.1:21302/api/records/9
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
# Show what the app logged
cat try1.log
```
```text
{"error": "not found"}
 HTTP 404
DENY user=dana record 9
```

Expected: the body `{"error": "not found"}`, ` HTTP 404`, and one log line, `DENY user=dana record 9`.

If it differs: a 200 means you started `v1`, or an old app still holds port 21302 (stop it as above). A 401 means the cookie was mistyped. An empty log means the app never handled the request: check that `wait_port` didn't print `port 21302 not ready`. Rerunning the part overwrites `try1.log`, so repeating it is safe.

**Part 2: Three spellings of one ID**

Purpose: check that the fix sits on the resolved object, not on the text of the ID, and see where this teaching app differs from a real framework.

Do: start both versions, then as `mpatel` request record 7 written three ways on each.

**Linux**

```bash
# Work in the lab folder and load the helper
cd ~/m21lab/access && . ./lab.sh
# Start v1 on port 21301 in the background, log discarded
python3 records_app.py v1 21301 > /dev/null & V1=$!
# Start v2 on port 21302 in the background, log discarded
python3 records_app.py v2 21302 > /dev/null & V2=$!
# Wait until both answer
wait_port 21301; wait_port 21302
# For each version's port:
for port in 21301 21302; do
  # for record 7 written three ways (leading zeros, trailing slash, %37 for the digit 7):
  for path in /api/records/007 /api/records/7/ /api/records/%37; do
    # Print the port and the path, padded to 20 characters
    printf '%s %-20s ' $port $path
    # Request it as mpatel and print only the HTTP status code
    curl --noproxy '*' -s -m 3 -o /dev/null -w '%{http_code}\n' -H 'Cookie: session=sess-FAKE-mpatel-0002' http://127.0.0.1:$port$path
  done
done
# Stop both apps and wait for them to exit
kill $V1 $V2; wait 2>/dev/null
```
```text
21301 /api/records/007     200
21301 /api/records/7/      200
21301 /api/records/%37     404
21302 /api/records/007     404
21302 /api/records/7/      404
21302 /api/records/%37     404
```

Expected: on 21301 (`v1`), 200 for `007` and `7/` and 404 for `%37`; on 21302 (`v2`), 404 for all three.

If it differs: if `v2` answers 200 for any spelling, the object check isn't running; rerun the first worked example to restore `records_app.py`. If one port answers `000`, that app didn't start: look for an error above the table. The `DENY` lines go to `/dev/null` in this part, so there's no log to read.

**Part 3: An expectation the API doesn't meet**

Purpose: see that the matrix reports a disagreement in either direction, including when the API is right and the expectation is wrong.

Do: run the matrix against `v2` with one extra expectation, that Maya may read record 7. The extra argument `mpatel=rec7` adds that cell to the expected matrix for this run only; `matrix.py` itself isn't changed, so there's nothing to undo.

**Linux**

```bash
# Work in the lab folder and load the helper
cd ~/m21lab/access && . ./lab.sh
# Start v2 in the background, log discarded
python3 records_app.py v2 21302 > /dev/null & APP=$!
# Wait until it answers
wait_port 21302
# Run the matrix with one extra expectation for this run only: mpatel may read record 7
python3 matrix.py 21302 mpatel=rec7
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
```
```text
user      rec7   rec8   rec9  admin  polar marine
dana       200    200    404    403    200    403
mpatel     404    200    404    403    200    403
tgray      404    404    200    403    403    200
jdoe       404    404    404    200    403    403
policy violations: 1
  mpatel /api/records/7: got 404, policy says allow
```

Expected: the same table as the second worked example, then `policy violations: 1` and the line for Maya and record 7.

If it differs: a `KeyError` means the user name before `=` isn't one of the four users; a name after `=` that isn't a target (such as `record7`) adds nothing and the run shows 0 violations. Check the spelling against the table's header.

**Part 4: No session at all**

Purpose: see what the API does before any authorization check, when the request has no cookie or a session it doesn't know, and whether that shows up in the log.

Do: start `v2`, ask for record 8 with no cookie and then with a made-up session, stop the app and count the log lines.

**Linux**

```bash
# Work in the lab folder and load the helper
cd ~/m21lab/access && . ./lab.sh
# Start v2 in the background, its log going to try4.log
python3 records_app.py v2 21302 > try4.log & APP=$!
# Wait until it answers
wait_port 21302
# Ask for record 8 with no cookie at all, printing the status after the body
curl --noproxy '*' -s -m 3 -w ' HTTP %{http_code}\n' http://127.0.0.1:21302/api/records/8
# Ask for record 8 with a made-up session the app doesn't know
curl --noproxy '*' -s -m 3 -w ' HTTP %{http_code}\n' -H 'Cookie: session=sess-FAKE-nobody-0009' http://127.0.0.1:21302/api/records/8
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
# Count the lines the app logged (wc -l reads the file from standard input, so only the number prints)
echo "log lines: $(wc -l < try4.log)"
```
```text
{"error": "sign in"}
 HTTP 401
{"error": "sign in"}
 HTTP 401
log lines: 0
```

Expected: both requests print `{"error": "sign in"}` followed by ` HTTP 401`, and the last line is `log lines: 0`, because the app answers 401 before it reaches any check that writes a `DENY` line.

If it differs: a 200 means the app accepted the made-up session, so check the cookie value you typed. A nonzero log count means `try4.log` held lines from something else; the `>` overwrites it on each run, so run the part again.

**Part 5: Write the test note**

Purpose: practice the analyst's writing: a test note that says what the `v2` matrix proved and what it didn't, so nobody reads "0 violations" as "secure".

Do: write a note of 6 to 10 sentences for the ticket, using the second worked example's output and Parts 2 and 4. Say what was tested (method, targets, users, how many requests, against which written policy), the result and the log evidence, what that proves, and at least three things it doesn't prove. Plain text in any editor is fine; there's no command to run.

Expected: a note a developer and Dana could act on, comparable with the model note under "Check your answers".

If it differs: if your note only says the test passed, add the limits. Name the methods and endpoints that weren't sent, the requests with no session, and the policy questions that are Dana's to answer.

**Part 6: The same flaw in a real shop, OWASP Juice Shop**

Purpose: Parts 1 to 5 tested an API written for this lesson. Here you find the same object authorization failure in OWASP Juice Shop, a free, open-source and deliberately insecure web shop that OWASP keeps for training, and see what the shop's own access log keeps. Every shopper has a basket with a number, and the shop's API is asked for a basket by that number.

Do: this is the one part of the lesson that downloads anything. Start Juice Shop 20.5.0 in a Podman container that listens only on your own machine (`127.0.0.1`); Podman is the container engine [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5) installed in its Try it Part 7. The first `podman run` downloads the Juice Shop image once (about 360 MB). `shop.py` signs up a made-up shopper, sam, signs in, and asks for sam's own basket and then for baskets 1, 2 and 3, which belong to other shoppers. It asks once more with no token, then reads the shop's score board, which records each training challenge solved. The password `Lab-pass-1` is a lab value for a shop nobody else can reach; never reuse it. Juice Shop is built to be attacked, so never publish its port on any address but `127.0.0.1`.

**Linux**

```bash
# Show the Podman version (Lesson 10.5 Part 7 installed it; the PC & lab setup page "Podman" shows how)
podman --version
# Work in the lab folder
mkdir -p ~/m21lab/access && cd ~/m21lab/access
# Start Juice Shop 20.5.0, published only on 127.0.0.1 port 3000 (> /dev/null hides the new container's ID)
podman run -d --name juice -p 127.0.0.1:3000:3000 docker.io/bkimminich/juice-shop:v20.5.0 > /dev/null
# Wait until Juice Shop answers, then print ready
until curl --noproxy '*' -sf -o /dev/null http://127.0.0.1:3000/; do sleep 2; done; echo ready
# Write shop.py: signs sam up, signs in, then asks the API for four baskets, with and without a token
cat > shop.py <<'PY'
# shop.py: sign up and sign in to the lab Juice Shop as sam, then ask its API for baskets
import base64, json, urllib.error, urllib.request
J = 'http://127.0.0.1:3000'
web = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # no proxy for 127.0.0.1

def call(path, body=None, token=None):
    """Send one request; return the status and the JSON answer (or the first 60 characters of an error)."""
    req = urllib.request.Request(J + path, data=json.dumps(body).encode() if body else None,
                                 headers={'Content-Type': 'application/json'})
    if token:
        req.add_header('Authorization', 'Bearer ' + token)
    try:
        with web.open(req, timeout=5) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:60]

sam = {'email': 'sam@northstar.test', 'password': 'Lab-pass-1'}
print('a. sign up sam       :', call('/api/Users', dict(sam, passwordRepeat='Lab-pass-1'))[0])
status, login = call('/rest/user/login', sam)
token, bid = login['authentication']['token'], login['authentication']['bid']
p = token.split('.')[1]
claims = json.loads(base64.urlsafe_b64decode(p + '=' * (-len(p) % 4)))
print('b. sign in           :', status, 'as user', claims['data']['id'], 'with basket', bid)
for n in (bid, 1, 2, 3):
    status, answer = call(f'/rest/basket/{n}', token=token)
    b = answer['data']
    print(f'c. basket {n} as sam   : {status}, owner user {b["UserId"]}, product lines {len(b["Products"])}')
print('d. basket 1, no token:', call('/rest/basket/1')[0])
status, answer = call('/api/Challenges/?key=basketAccessChallenge')
c = answer['data'][0]
print('e. score board       :', c['name'], '(' + c['category'] + ')', 'solved' if c['solved'] else 'not solved')
PY
# Run shop.py
python3 shop.py
```

```text
podman version 4.9.3
ready
a. sign up sam       : 201
b. sign in           : 200 as user 26 with basket 6
c. basket 6 as sam   : 200, owner user 26, product lines 0
c. basket 1 as sam   : 200, owner user 1, product lines 3
c. basket 2 as sam   : 200, owner user 2, product lines 1
c. basket 3 as sam   : 200, owner user 3, product lines 1
d. basket 1, no token: 401
e. score board       : View Basket (Broken Access Control) solved
```

Now read what the shop logged, check what is listening, and remove the container.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/access
# Copy Juice Shop's access logs out of the container (the image has no shell to run grep inside it)
podman cp juice:/juice-shop/logs ./juice-logs
# Print status, request and client name of every basket request in the access log
cat juice-logs/access.log.* | grep '/rest/basket/' | awk -F'"' '{split($3, s, " "); print s[1], $2, $6}'
# Show what Juice Shop wrote when the View Basket challenge was solved
podman logs juice 2>&1 | grep 'Solved.*basketAccess'
# Show what listens on port 3000
ss -ltn | grep 3000
# Stop and remove the Juice Shop container (the image stays for next time)
podman stop juice > /dev/null && podman rm juice
```

```text
200 GET /rest/basket/6 HTTP/1.1 Python-urllib/3.12
200 GET /rest/basket/1 HTTP/1.1 Python-urllib/3.12
200 GET /rest/basket/2 HTTP/1.1 Python-urllib/3.12
200 GET /rest/basket/3 HTTP/1.1 Python-urllib/3.12
401 GET /rest/basket/1 HTTP/1.1 Python-urllib/3.12
info: Solved 2-star basketAccessChallenge (View Basket)
LISTEN 0      4096        127.0.0.1:3000      0.0.0.0:*
juice
```

Expected: `ready`, then `201` for the sign-up and `200` for the sign-in. On a new container sam is user 26 with basket 6; the numbers can differ if you signed up other shoppers first. All four basket lines should be `200`, and only the first is sam's: baskets 1, 2 and 3 belong to users 1, 2 and 3. Line d should be `401` and line e `solved`. The access log should list the five basket requests with their status codes, and `ss` should show Juice Shop only on `127.0.0.1`. Before you read the answer, decide which question from "Three questions on every request" the basket API never asks, and what the access log is missing for a defender who wants to know which shopper read basket 1.

If it differs: If `podman --version` says `command not found`, install Podman as the PC & lab setup page "Podman" shows, then start again. If `podman run` says `address already in use`, another program has port 3000: `ss -ltnp | grep 3000` names it; stop it, or run `podman rm -f juice` if an old lab container holds it. If `podman run` says the name `juice` is already in use, run `podman rm -f juice` and start again. If line a prints `400`, sam already exists from an earlier run in the same container; the other lines still work, and `podman rm -f juice` followed by the block gives a fresh shop, because Juice Shop wipes its database every time it starts. If a basket line prints a `401` error instead of `200`, the token was refused; check that line b printed `200`. If the log block prints nothing, `podman cp` may have put the logs in `juice-logs/logs` because `juice-logs` was there from an earlier try: run `rm -rf juice-logs` and the block again.

**Part 7: Write it from blank: the access rules for field notes**

Purpose: a data owner gives you a rule in plain words, and you write the check that enforces it, for listing, reading and changing alike. It is the first step to Mission 21, where you repair a service that has several routes to the same record.

Do: The rules are those of the write-it-from-blank parts in Module 8. Start from an empty file and type the code yourself. You may look at this lesson's programs and at Python's own help; don't paste from them, and don't ask an AI assistant to write it, because the point is to find out what you can produce alone. This time there is no server. You write three ordinary Python functions, and the checker calls them, so nothing listens on your network. Plan 40 minutes, then compare with "Check your answers".

Dana's rule for field notes is a new one, made up for this part:

- The author of a note may read it and change its title. That stays so if the author moves to another group; the note keeps the group it was written in.
- The lead of a note's group may read every note of that group, but may change only the notes they wrote themselves.
- If a note is marked `shared`, everyone in the note's group may read it. Only the author may change it.
- An administrator gets no notes at all, also when their account is in the note's group or when they wrote the note.
- Everyone else gets nothing.

Write `notes_api.py` in `~/m21own` with these three functions. `store` holds the sessions and the notes in the shape you see in `sample.py` below. `session` is the cookie value, or `None` if the request had none. Each function returns two things, a status and a dictionary: `return 404, {'error': 'not found'}`.

| Function | If all is well |
|---|---|
| `list_notes(store, session)` | `200` and `{'notes': [...]}`: the IDs of every note this user may read, as numbers, smallest first. An empty list is fine |
| `read_note(store, session, note_id)` | `200` and `{'id': 32, 'title': 'Ice core 4'}` |
| `change_title(store, session, note_id, title)` | Changes the title in `store`, then `200` and the same dictionary with the new title |

The refusals:

- No session, or one that isn't in `store`: `401` and `{'error': 'sign in'}`. This comes before everything else.
- A note that doesn't exist, or that this user may not read: `404` and `{'error': 'not found'}`, for reading and for changing. The two cases must look the same.
- A change to a note that the user may read but not change: `403` and `{'error': 'forbidden'}`. Nothing in `store` changes.
- Listing and reading change nothing in `store`.
- `note_id` is the piece of text that stood in the URL. One to nine of the digits 0 to 9 name a note, and zeros in front don't matter: `'032'` is note 32, with the same answer as `'32'`. Anything else, such as `'x'`, `'-32'`, `' 32'`, `None` or the number `32`, is a note that doesn't exist. The function must not stop with an error.

This block writes the sample data and the checker. Read `sample.py` first, then `MATRIX` near the top of the checker: that table is the specification once more, one row for each person. You don't have to follow the rest of the checker.

**Linux**

```bash
# Make a folder for your own work and move into it
mkdir -p ~/m21own && cd ~/m21own
# Write sample.py: four made-up sessions and four made-up notes
cat > sample.py <<'PY'
"""Made-up field notes for Lesson 21.3, Part 7. Sessions are labeled FAKE."""
STORE = {
    'sessions': {
        'FAKE-dana':   {'name': 'dana',   'role': 'lead',       'group': 'polar'},
        'FAKE-mpatel': {'name': 'mpatel', 'role': 'researcher', 'group': 'polar'},
        'FAKE-tgray':  {'name': 'tgray',  'role': 'researcher', 'group': 'marine'},
        'FAKE-jdoe':   {'name': 'jdoe',   'role': 'admin',      'group': 'it'},
    },
    'notes': [
        {'id': 31, 'author': 'dana',   'group': 'polar',  'shared': False, 'title': 'Budget draft'},
        {'id': 32, 'author': 'mpatel', 'group': 'polar',  'shared': False, 'title': 'Ice core 4'},
        {'id': 33, 'author': 'dana',   'group': 'polar',  'shared': True,  'title': 'Camp rules'},
        {'id': 34, 'author': 'tgray',  'group': 'marine', 'shared': True,  'title': 'Tide times'},
    ],
}
PY
# Write check_notes.py: the checker
cat > check_notes.py <<'PY'
"""check_notes.py: judges notes_api.py (Lesson 21.3, Part 7).
It calls your three functions directly. No server runs and nothing listens on the network."""
import copy, importlib.util, io, json, os, random, subprocess, sys

ANSWER = 'notes_api.py'
# The expected matrix: what each person may do with each note. r = read, w = change the title,
# nothing = the note must look missing. "moved" wrote a note in the group, then went to the other group.
NOTES = ['private', 'shared', 'moved', 'lead', 'away', 'admin']
MATRIX = {
    'author':       ['rw', 'rw', '',   '',   '',   ''],
    'group lead':   ['r',  'r',  'r',  'rw', '',   'r'],
    'group member': ['',   'r',  '',   '',   '',   ''],
    'outsider':     ['',   '',   '',   '',   'rw', ''],
    'other lead':   ['',   '',   '',   '',   'r',  ''],
    'administrator': ['',  '',   '',   '',   '',   ''],
    'moved author': ['',   '',   'rw', '',   'r',  ''],
}

CHANGED = 'the answer is right, but the function changed something in store'


def world(seed):
    """New people, groups and note numbers for every seed, in the shape of sample.py."""
    rnd = random.Random('notes-%d' % seed)
    one = rnd.choice(['delta', 'forest', 'glacier', 'harbor', 'lichen'])
    two = one + '-west'  # another group, though its name begins like the first one
    seats = {'author': ('researcher', one), 'group lead': ('lead', one), 'group member': ('researcher', one),
             'outsider': ('researcher', two), 'other lead': ('lead', two), 'administrator': ('admin', one),
             'moved author': ('researcher', two)}
    names = {who: 'user%d' % n for who, n in zip(seats, rnd.sample(range(100, 999), len(seats)))}
    names['group lead'], names['outsider'] = names['author'] + '0', names['author'] + '1'  # names that begin alike
    names['moved author'] = names['group lead'] + '2'
    sessions = {'FAKE-' + names[w]: {'name': names[w], 'role': r, 'group': g} for w, (r, g) in seats.items()}
    wrote = [('author', one, False), ('author', one, True), ('moved author', one, False),
             ('group lead', one, False), ('outsider', two, True), ('administrator', one, False)]
    ids = rnd.sample(range(12, 99), 4) + rnd.sample(range(100, 999), 2)
    notes = [{'id': i, 'author': names[w], 'group': g, 'shared': s, 'title': 'Title %d' % rnd.randrange(10**6)}
             for i, (w, g, s) in zip(ids, wrote)]
    rnd.shuffle(notes)
    return {'sessions': sessions, 'notes': notes}, {w: 'FAKE-' + n for w, n in names.items()}, dict(zip(NOTES, ids))


def call(api, store, name, *args):
    """Call one function. Return its status and body, or a text that says how it broke."""
    try:
        got = getattr(api, name)(store, *args)
    except BaseException as e:
        return 'an error (%s)' % type(e).__name__, None
    if not (isinstance(got, tuple) and len(got) == 2 and type(got[0]) is int and isinstance(got[1], dict)):
        return 'something other than (status, dictionary)', None
    return got


def judge(got, want):
    """Say what kind of fault this is, or return an empty text."""
    if got == want:
        return ''
    if got[0] not in (200, 401, 403, 404):
        return 'the function returned %s' % (got[0],)
    if got[0] == 200 and want[0] != 200:
        return 'TOO OPEN, this must be refused'
    if got[0] != 200 and want[0] == 200:
        return 'TOO CLOSED, this is allowed'
    if got[0] != want[0]:
        return 'refused, but not with the status the specification gives (got %s)' % got[0]
    have, due = got[1].get('notes'), want[1].get('notes')
    if isinstance(have, list) and due is not None:
        more, less = [i for i in have if i not in due], [i for i in due if i not in have]
        return ('TOO OPEN, notes too many in the list' if more else 'TOO CLOSED, a note is missing in the list' if less
                else 'the right notes, but not as the specification wants the list')
    return 'the status is right, the body is not: %s' % str(got[1])[:70]


def cases(api):
    """Yield (case, fault) for every request. An empty fault means the answer was right."""
    signin, missing, forbidden = ((c, {'error': t}) for c, t in
                                  ((401, 'sign in'), (404, 'not found'), (403, 'forbidden')))
    spec = importlib.util.spec_from_file_location('sample', 'sample.py')
    sample = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sample)
    for who, ids in (('dana', [31, 32, 33]), ('mpatel', [32, 33]), ('tgray', [34]), ('jdoe', [])):
        got = call(api, copy.deepcopy(sample.STORE), 'list_notes', 'FAKE-' + who)
        yield 'sample.py: the four lists', judge(got, (200, {'notes': ids})) and who + ': ' + judge(got, (200, {'notes': ids}))
    for seed in range(20):
        store, session, ids = world(seed)
        titles = {n['id']: n['title'] for n in store['notes']}
        for who, row in MATRIX.items():
            may = dict(zip(NOTES, row))
            for kind, i in ids.items():
                label = 'note "%s"' % kind
                want = (200, {'id': i, 'title': titles[i]}) if 'r' in may[kind] else missing
                seen = copy.deepcopy(store)
                fault = judge(call(api, seen, 'read_note', session[who], str(i)), want) or (seen != store and CHANGED)
                yield who + ': reading', fault and '%s: %s' % (label, fault)
                want = (200, {'id': i, 'title': 'New'}) if 'w' in may[kind] else forbidden if may[kind] else missing
                after, wanted = copy.deepcopy(store), copy.deepcopy(store)
                fault = judge(call(api, after, 'change_title', session[who], str(i), 'New'), want)
                if 'w' in may[kind]:
                    next(n for n in wanted['notes'] if n['id'] == i)['title'] = 'New'
                if not fault and after != wanted:
                    fault = 'the answer is right, but the stored notes are not what they should be now'
                yield who + ': changing', fault and '%s: %s' % (label, fault)
            want = (200, {'notes': sorted(i for kind, i in ids.items() if 'r' in may[kind])})
            seen = copy.deepcopy(store)
            yield who + ': list', judge(call(api, seen, 'list_notes', session[who]), want) or (seen != store and CHANGED)
        for bad in (None, '', 'FAKE-nobody'):
            for name, args in (('list_notes', ()), ('read_note', (str(ids['shared']),)), ('read_note', ('x',)),
                               ('change_title', (str(ids['shared']), 'New')), ('change_title', ('x', 'New'))):
                yield 'no session, or an unknown one', judge(call(api, copy.deepcopy(store), name, bad, *args), signin)
        i, j = ids['private'], ids['lead']
        for text in ('0%d', '0000000%d'):  # the second one has nine digits
            got = call(api, copy.deepcopy(store), 'read_note', session['author'], text % i)
            yield 'the same ID with zeros in front', judge(got, (200, {'id': i, 'title': titles[i]}))
            got = call(api, copy.deepcopy(store), 'read_note', session['author'], text % j)
            yield 'the same ID with zeros in front', judge(got, missing)
        for odd in ('', 'x', '-%d' % i, '%d.0' % i, ' %d' % i, '%d\n' % i, '\u00b2', chr(0x660 + i // 10) + chr(0x660 + i % 10),
                    '0' * 8 + str(i), '9' * 9, i, float(i), None, True, [str(i)]):
            for name, args in (('read_note', (odd,)), ('change_title', (odd, 'New'))):
                fault = judge(call(api, copy.deepcopy(store), name, session['author'], *args), missing)
                yield 'an ID of the wrong kind', fault and '%.20r: %s' % (odd, fault)


def child():
    """Load the answer, run every case and print one JSON line."""
    out, sys.stdout = sys.stdout, io.StringIO()
    sys.dont_write_bytecode = True
    results, problem = {}, ''
    try:
        spec = importlib.util.spec_from_file_location('notes_api', ANSWER)
        api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api)
        lacks = [n for n in ('list_notes', 'read_note', 'change_title') if not callable(getattr(api, n, None))]
        problem = 'there is no function ' + ', '.join(lacks) if lacks else ''
    except SyntaxError as e:
        problem = 'line %s is not valid Python: %s' % (e.lineno or '?', e.msg)
    except BaseException as e:
        problem = 'the file stopped while it was being loaded: %s' % type(e).__name__
    for case, fault in () if problem else cases(api):
        results[case] = results.get(case) or fault
    print(json.dumps([problem, results]), file=out)


def main():
    if not os.path.isfile(ANSWER):
        sys.exit('FAIL  there is no %s in this folder yet' % ANSWER)
    if not os.path.isfile('sample.py'):
        sys.exit('FAIL  sample.py is missing: run the block that writes it again, in this folder')
    try:
        run = subprocess.run([sys.executable, __file__, 'child'], capture_output=True, text=True, timeout=30)
        problem, results = json.loads(run.stdout)
    except subprocess.TimeoutExpired:
        sys.exit('FAIL  %s did not finish in 30 seconds: look for a loop that never ends' % ANSWER)
    except ValueError:
        sys.exit('FAIL  %s ended the program before the checker was done' % ANSWER)
    if problem:
        sys.exit('FAIL  %s: %s' % (ANSWER, problem))
    for case, fault in results.items():
        print('FAIL  %s: %s' % (case, fault) if fault else 'PASS  ' + case)
    good = sum(not f for f in results.values())
    print('%d of %d passed' % (good, len(results)))
    sys.exit(good != len(results))


child() if sys.argv[1:] == ['child'] else main()
PY
```

Run the checker once before you have written a line. Then write `notes_api.py` and run it until everything passes:

**Linux**

```bash
# Go to your folder
cd ~/m21own
# Run the checker against your notes_api.py
python3 check_notes.py
```

Expected: the first run prints `FAIL  there is no notes_api.py in this folder yet`. After that you see one line for each case. Besides the sample, the checker makes 20 sets of new people, groups and notes, so an answer that only knows Dana and note 32 fails. When your code is right, the last line is `25 of 25 passed`.

If it differs: `TOO OPEN` means that somebody got something the rule doesn't give them; `TOO CLOSED` means that a person who may do it was refused. Both are faults: a check that refuses everyone is not a repair. If reading passes and the list is too open, the list doesn't ask the same question as the read, which is the gap this lesson left open in `v2`. If only the moved author fails, look at which group you compare: the user's or the note's. If the case "an ID of the wrong kind" stops with an error, something turned the text into a number before it was checked; `isdigit` also says yes to characters such as a raised 2, which `int` refuses. If the administrator's cases are too open, look at the order of your tests.

## Summary

- Broken access control means the server doesn't enforce what each user may see or do. It's A01 in the OWASP Top 10:2025.
- Object authorization asks whether this user may see this object; an IDOR is the failure. Random IDs don't replace the check. OWASP Juice Shop's basket API shows it in a real app: any signed-in shopper reads any basket by its number.
- Function authorization asks whether this role may call this operation at all. Hiding a link isn't a check.
- Tenant isolation keeps one group's data away from another even in a shared application.
- Decide from the session and stored data, deny by default, return 404 for objects the user may not see, and log denials.
- Test with an authorization matrix of every user against every target. It proves enforcement of the written policy, not that the policy is right.

### Key terms

- **Broken access control:** A failure to enforce, on the server, what each signed-in user may do or see.
- **Insecure direct object reference (IDOR):** An access control flaw where a user reaches another user's object by changing an identifier, because the server doesn't check who's asking.
- **Function-level authorization:** Checking on every request that the user's role permits the operation, such as an administrator function, rather than only hiding it.
- **Tenant isolation:** Keeping each tenant's data out of reach of every other tenant that shares the same application.
- **Authorization matrix:** A table of users or roles against operations or objects showing what the policy allows, used to design and test access control.

## Check your answers

1. **Administrators manage accounts, not research data.** Dana's rule gives IT no reason to read records, so least privilege says deny. The record cells test object authorization: whether Joe may see those particular objects, regardless of his powerful role.
2. **Anyone who has a UUID still gets the record.** IDs leak through shared links, logs and browser history. The server would still hand any record to any signed-in user who presented its ID, which is exactly First American's flaw with longer numbers.
3. **404 hides whether the record exists.** A researcher who gets 403 for record 9 learns that record 9 exists. The admin function's existence isn't secret, so 403 is clearer for it.

**Try it answers.**

1. The real run printed `{"error": "not found"}`, `HTTP 404` and `DENY user=dana record 9`. **Being a lead stops at the group boundary.** Dana leads polar, and record 9 belongs to marine. She gets the same answer as for a record that doesn't exist, and the log keeps the attempt.
2. The real run printed 200, 200 and 404 for `v1` and 404 for all three on `v2`. **The check is on the object, not the text.** Both versions parse the path the same way: `strip('/')` drops the trailing slash of `7/`, and `int('007')` is 7, so both spellings reach record 7. `v1` serves it; `v2` then checks the resolved record with `can_read`, so any spelling that reaches record 7 is refused. `%37` fails the digits-only test and falls through to the final 404 in both versions, because this server doesn't percent-decode the path. A real framework usually decodes it to `7`, and there `%37` would reach record 7 too, which is why a check on the ID's text, rather than on the record, is never enough.
3. The real run printed `policy violations: 1` and `mpatel /api/records/7: got 404, policy says allow`. **The matrix catches both directions.** The API is right by Dana's rule; the new expectation is wrong. A policy change has to come from the data owner, and then the code and the matrix change together.
4. The real run printed `{"error": "sign in"}` and ` HTTP 401` for both requests, then `log lines: 0`. **Authentication comes before authorization.** With no known session there's no user to check, so the app answers 401 at once. It also writes nothing, so a run of unauthenticated attempts leaves no `DENY` trace in this app: a gap worth naming in a review.
5. A model note: "Tested GET on six targets of the records API `v2` (records 7, 8 and 9, `/api/admin/users`, and the polar and marine group listings) as `dana`, `mpatel`, `tgray` and `jdoe`, 24 requests, against an expected matrix written from Dana's sharing rule. Result: 0 policy violations, and the log has one `DENY` line for each of the 16 refusals. Three ID spellings of record 7 were also refused for Maya.

    This shows `v2` enforces that matrix for these users and targets on GET. It doesn't show the policy is right: Dana should confirm it, including whether group members should see every record ID in their group's listing, which tells Maya that record 7 exists. It doesn't cover PUT, POST or DELETE on these paths, exports, search or any other endpoint, or users added later. Requests with no session get 401 and aren't logged. Next: add rows for each new endpoint and method, and rerun the matrix after every change."

    **A test note states its limits.** Yours passes if it names what was sent, the result with its evidence, and at least three things it doesn't prove.

6. The real run printed `201`, then `200` as user 26 with basket 6, `200` for all four baskets with owners 26, 1, 2 and 3, `401` with no token, and View Basket solved.

    **The basket API asks only whether there's a valid sign-in, never whether this shopper may see this basket.** Juice Shop 20.5.0's own source shows why: `server.ts` lets a request to `/rest/basket/:id` through when it carries a valid token, and `retrieveBasket` in `routes/basket.ts` then loads the basket by the `id` from the path alone. That's an IDOR, CWE-639, the same flaw as record 7 in `v1`, and the score board files the challenge under Broken Access Control.

    The fix is the one from "Fixing it on the server": look the basket up by its number and the signed-in user together, and answer 404 when they don't match.

    The access log has the five requests, their status codes and the client name, but no user, because the token isn't logged. To say which shopper read basket 1, a defender needs an application log that names the user, as `v2`'s `DENY` lines do; in the access log alone, one client reading consecutive basket numbers with `200` is the pattern to alert on.

7. All 25 cases pass with this `notes_api.py`:

```python
"""Access rules for the field notes: list, read, change a title."""
import re


def may_read(user, note):
    if user['role'] == 'admin':
        return False
    if note['author'] == user['name']:
        return True
    return note['group'] == user['group'] and (user['role'] == 'lead' or note['shared'])


def find(store, user, note_id):
    """The note this ID means, if this user may read it. Otherwise None."""
    if not isinstance(note_id, str) or not re.fullmatch('[0-9]{1,9}', note_id):
        return None
    for note in store['notes']:
        if note['id'] == int(note_id) and may_read(user, note):
            return note
    return None


def list_notes(store, session):
    user = store['sessions'].get(session)
    if user is None:
        return 401, {'error': 'sign in'}
    return 200, {'notes': sorted(n['id'] for n in store['notes'] if may_read(user, n))}


def read_note(store, session, note_id):
    user = store['sessions'].get(session)
    if user is None:
        return 401, {'error': 'sign in'}
    note = find(store, user, note_id)
    if note is None:
        return 404, {'error': 'not found'}
    return 200, {'id': note['id'], 'title': note['title']}


def change_title(store, session, note_id, title):
    user = store['sessions'].get(session)
    if user is None:
        return 401, {'error': 'sign in'}
    note = find(store, user, note_id)
    if note is None:
        return 404, {'error': 'not found'}
    if note['author'] != user['name']:
        return 403, {'error': 'forbidden'}
    note['title'] = title
    return 200, {'id': note['id'], 'title': note['title']}
```

**One function holds the rule, and all three doors ask it.** `may_read` decides from the session's user and the stored note, never from the request. `find` turns the ID into a note and refuses what this user may not read in the same step, so a missing note and a forbidden one can't look different. The administrator is turned away first. Further down, the line for the author would let them read a note they wrote, and the line for shared notes would let them in when they are in the group. The author is asked before the group, because an author keeps their note after a move.

Another good answer keeps the same rule in a loop: build a dictionary of the notes this user may read, then list, read and change only from that dictionary. That is the pattern "scope the query to the user" from OWASP's cheat sheet. For the ID, `note_id.isascii() and note_id.isdigit() and len(note_id) <= 9` does the same as the pattern.

The common wrong answer checks `read_note` well and lets `list_notes` return every note of the user's group, as `v2` does. The second most common one asks `may_read` before a change too and stops there, so a lead can rename everybody's notes: the right to read isn't the right to write.

## Sources and further reading

Sources and facts checked as of November 19, 2026.

- Brian Krebs, [First American Financial Corp. Leaked Hundreds of Millions of Title Insurance Records](https://krebsonsecurity.com/2019/05/first-american-financial-corp-leaked-hundreds-of-millions-of-title-insurance-records/) (KrebsOnSecurity, May 24, 2019): about 885 million files, sequential document numbers, no authentication, documents back to 2003.
- U.S. Securities and Exchange Commission, [SEC Charges Issuer With Cybersecurity Disclosure Controls Failures](https://www.sec.gov/newsroom/press-releases/2021-102) (press release 2021-102, June 15, 2021): over 800 million images, the flaw known internally months earlier, Rule 13a-15(a) and the $487,616 penalty.
- OWASP Cheat Sheet Series, [Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html): deny by default, validate permissions on every request, server-side checks, logging, tests, and why randomized IDs aren't sufficient.
- OWASP Cheat Sheet Series, [Insecure Direct Object Reference Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html): the definition, complex identifiers such as UUIDs as defense in depth only, blocking access even when an attacker obtains a URL, and scoping lookups to the current user.
- OWASP, [A01:2025 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/): IDOR, force browsing and missing access controls for POST, PUT and DELETE in the description; logging access control failures in the prevention list; CWE-918 among the mapped CWEs.
- IETF, [RFC 9110: HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html) (June 2022): 401 Unauthorized and its required `WWW-Authenticate` header, 403 Forbidden, and 404 for hiding a forbidden resource.
- MITRE, [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html): the weakness behind IDOR, with IDOR listed as an alternate term.
- OWASP Juice Shop, [Running OWASP Juice Shop](https://pwning.owasp-juice.shop/companion-guide/latest/part1/running.html) (Pwning OWASP Juice Shop companion guide): the `bkimminich/juice-shop` image, `docker run -d -p 127.0.0.1:3000:3000`, the `vX.Y.Z` release tags, the database wiped at every start, and one user per instance. The [README](https://github.com/juice-shop/juice-shop) and the image's own labels give the version and the MIT license.
- OWASP Juice Shop source for v20.5.0, [`routes/basket.ts`](https://github.com/juice-shop/juice-shop/blob/v20.5.0/routes/basket.ts) and [`server.ts`](https://github.com/juice-shop/juice-shop/blob/v20.5.0/server.ts) and [`lib/insecurity.ts`](https://github.com/juice-shop/juice-shop/blob/v20.5.0/lib/insecurity.ts): the basket loaded by its ID alone, the token check in front of `/rest/basket/:id` (`isAuthorized`, which verifies the token's signature and nothing else), and the daily access log, written by the morgan logger in its `combined` format, under `logs/`. The outputs in Part 6 come from running it on the course's test PC on December 13, 2026 (Podman 4.9.3, Juice Shop 20.5.0), twice, with the same output.

---

Previous: [Using an intercepting proxy](21-02_intercepting-proxy.md) (Lesson 21.2)

[Module 21 overview](00_Module_overview.md)

Next: [Cross-site scripting](21-04_xss.md) (Lesson 21.4)

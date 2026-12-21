# Lesson 21.7: Business logic and race conditions

Module 21: Web and API security · about 85 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

On May 21, 2015, Egor Homakov published how he had made money appear on Starbucks gift cards. Starbucks let you move balance from one card to another in two steps: the first request stored the transfer in your session, the second confirmed it, and the session was destroyed afterward so the confirmation couldn't be repeated. Homakov prepared the same transfer in two separate sessions on his account and sent both confirmations at the same moment. On his sixth try, a card holding $5 sent $5 twice, and his three cards went from $15 in total to $20. Every request was valid on its own. He reported it on March 23, Starbucks replied on April 29, and by his account the bug was fixed in about ten days.

There was no injection and no broken authentication. The application checked the balance, then moved the money, and two requests both passed the check before either moved anything. Flaws like this don't match any signature a scanner looks for, because they break the application's own rules, not the language or the protocol. Northstar has rules like that too: Dana's (`dana`) daily export allowance, and the ability to give part of it to a colleague. This lesson breaks both on a lab copy and fixes them.

## Before you start

- Recall race conditions and why "check, then act" fails under concurrency from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6), and Northstar's 1 to 100 row limit from [The secure development lifecycle](../20_Secure_development_and_supply_chain/20-01_secure-sdlc.md) (Lesson 20.1).
- Recall replaying and editing requests from [Using an intercepting proxy](21-02_intercepting-proxy.md) (Lesson 21.2), and the authorization matrix from [Broken access control](21-03_broken-access-control.md) (Lesson 21.3).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and curl. Nothing needs root or extra packages. Tested on Kali Rolling with Python 3.13.12, its SQLite 3.46.1 and curl 8.20.0, and re-run on Ubuntu 24.04 under WSL2 on November 13, 2026 with Python 3.12.3, its SQLite 3.45.1 and curl 8.5.0, with the same output.

The allowance rule, users and sessions are made up; cookies are labeled `FAKE`. The app keeps its data in an in-memory SQLite database through Python's `sqlite3` module. It listens on `127.0.0.1` only and stops at the end of each block. The race test sends at most 20 requests at once to your own lab app. Work in `~/m21lab/logic`.

## What you'll be able to do

- Find a business logic flaw by asking what the application's rule assumes about its inputs, and fix it by stating the rule in full on the server.
- Show a time-of-check to time-of-use race with simultaneous requests, and explain why it also loses updates.
- Fix the race by making the check and the change one atomic operation.
- Test a limit with concurrent requests rather than one at a time.

## Business logic and races

### The problem

Dana's rule for exports is simple: each researcher may export 500 rows a day, and may give part of their unused allowance to someone in the same lab group. Version 1 of the allowance service implements that rule the way it reads, one sentence at a time. Each export request still obeys NS-412's limit of 1 to 100 rows, so no single request is out of bounds.

### When the rule is the vulnerability

A **Business logic flaw** is a flaw in how an application enforces its own rules, such as limits, prices, workflows or allowances, that lets a user get an outcome the rules forbid using only requests the application accepts. MITRE groups these as CWE-840, Business Logic Errors, and OWASP's 2025 A06 Insecure Design category includes flaws in business logic. CWE-840 is a grouping that MITRE marks as prohibited for mapping a real finding, so a write-up names the root cause instead, such as CWE-367 for the race below. Scanners rarely find them, because the requests look normal. You find them by reading the rule and asking what it silently assumes: that amounts are positive, that steps happen in order, that a user gives to someone else, that requests arrive one at a time.

### Worked example: a negative gift

Version 1's transfer checks that the giver has enough unused allowance, then subtracts the amount from the giver and adds it to the recipient. The block writes the app and a helper, shows everyone's allowance, then sends one request as `mpatel`: give Dana minus 300 rows.

**Linux**

```bash
# Make the lab folder for this lesson and move into it
mkdir -p ~/m21lab/logic && cd ~/m21lab/logic
# Write quota_app.py: the made-up daily export allowance (500 rows each, gifts within a lab group) as found (v1) or fixed (v2)
cat > quota_app.py <<'PY'
"""Teaching app: Northstar's daily export allowance, v1 (as found) or v2 (fixed).
Made-up rule from dana: each researcher may export 500 rows a day and may give part of
their allowance to someone in the same lab group. Loopback only, fake sessions.
Usage: python3 quota_app.py v1|v2 PORT"""
import http.server, sqlite3, sys, threading, time
from urllib.parse import urlsplit, parse_qs
MODE, PORT = sys.argv[1], int(sys.argv[2])
GROUP = {'dana': 'polar', 'mpatel': 'polar', 'tgray': 'marine'}
db = sqlite3.connect(':memory:', check_same_thread=False, isolation_level=None)
db.execute('CREATE TABLE allowance (user TEXT PRIMARY KEY, lim INTEGER, used INTEGER)')
db.executemany('INSERT INTO allowance VALUES (?, 500, 0)', [(u,) for u in GROUP])
one_at_a_time = threading.Lock()

def sql(statement, args=()):
    """Run one statement. Like a database server, this runs one statement at a time."""
    with one_at_a_time:
        cur = db.execute(statement, args)
        return cur.fetchall(), cur.rowcount

def export(user, rows):
    if MODE == 'v1':
        (lim, used), = sql('SELECT lim, used FROM allowance WHERE user = ?', (user,))[0]
        if used + rows > lim:                                   # check ...
            return False
        time.sleep(1.5)                                         # ... writing the export file ...
        sql('UPDATE allowance SET used = ? WHERE user = ?', (used + rows, user))   # ... act
        return True
    _, changed = sql('UPDATE allowance SET used = used + ? WHERE user = ? AND used + ? <= lim',
                     (rows, user, rows))                        # check and act in one statement
    if changed != 1:
        return False
    time.sleep(0.2)                                             # write the file after reserving rows
    return True

def transfer(giver, to, amount):
    if MODE == 'v1':
        (lim, used), = sql('SELECT lim, used FROM allowance WHERE user = ?', (giver,))[0]
        if amount > lim - used:                                 # check ...
            return 'refused: not enough allowance'
        sql('UPDATE allowance SET lim = lim - ? WHERE user = ?', (amount, giver))   # ... act
    else:
        if to not in GROUP or to == giver or GROUP[to] != GROUP[giver] or amount < 1:
            return 'refused: amount must be positive and the recipient another member of your group'
        _, changed = sql('UPDATE allowance SET lim = lim - ? WHERE user = ? AND lim - used >= ?',
                         (amount, giver, amount))               # check and debit in one statement
        if changed != 1:
            return 'refused: not enough allowance'
    sql('UPDATE allowance SET lim = lim + ? WHERE user = ?', (amount, to))
    return 'moved %d rows of allowance from %s to %s' % (amount, giver, to)

class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def reply(self, code, text):
        data = (text + '\n').encode()
        self.send_response(code)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        rows = sql('SELECT user, lim, used FROM allowance ORDER BY user')[0]
        self.reply(200, ' '.join('%s=%d/%d' % (u, used, lim) for u, lim, used in rows))
    def do_POST(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        user = self.headers.get('Cookie', '').removeprefix('session=sess-FAKE-')
        if user not in GROUP:
            return self.reply(401, 'sign in')
        if url.path == '/export':
            rows = int(q['rows'])
            if not 1 <= rows <= 100:                            # NS-412, already fixed in 1.4.0
                return self.reply(400, 'rows must be 1 to 100')
            return self.reply(200, 'exported') if export(user, rows) else self.reply(429, 'allowance used up')
        if url.path == '/transfer':
            return self.reply(200, transfer(user, q['to'], int(q['amount'])))
        self.reply(404, 'not found')

http.server.ThreadingHTTPServer(('127.0.0.1', PORT), App).serve_forever()
PY
# Write lab.sh: wait_port, as USER PORT PATH (a POST with that user's fake session) and show PORT (print each user's used/limit)
cat > lab.sh <<'SH'
# Helpers for this lesson: everything on 127.0.0.1.
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
as() { curl --noproxy '*' -s -m 5 -X POST -H "Cookie: session=sess-FAKE-$1" "http://127.0.0.1:$2$3"; }
show() { printf 'used/limit: '; curl --noproxy '*' -s -m 5 "http://127.0.0.1:$1/"; }
SH
# Load the helpers into this shell
. ./lab.sh
# Start v1 on port 21701 in the background; APP=$! keeps its process ID
python3 quota_app.py v1 21701 & APP=$!
# Wait until it answers
wait_port 21701
# Show every allowance before the test
show 21701
# As mpatel, give dana a negative amount: -300 rows
as mpatel 21701 '/transfer?to=dana&amount=-300'
# Show the allowances again
show 21701
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
```
```text
used/limit: dana=0/500 mpatel=0/500 tgray=0/500
moved -300 rows of allowance from mpatel to dana
used/limit: dana=0/200 mpatel=0/800 tgray=0/500
```

The check passed, because minus 300 is less than Maya Patel's (`mpatel`) 500 unused rows. Subtracting minus 300 raised Maya's limit to 800 and cut Dana's to 200. Maya took 300 rows of Dana's allowance without asking, using a feature that was meant to give. The rule said "part of their allowance", and the code never checked that a part is positive.

A few pieces of `quota_app.py` are new. The database lives in memory (`':memory:'`), so every start of the app begins again at 0 of 500 rows for everyone, and running a block twice gives the same starting state. `sql()` runs one statement and returns two things: the rows it found and `rowcount`, the number of rows an `UPDATE` changed. In `(lim, used), = sql(...)[0]`, the `[0]` picks the list of rows, and the trailing comma unpacks its single row into `lim` and `used`; the line raises an error if there isn't exactly one row. The handler takes the user name from the cookie by removing the `session=sess-FAKE-` prefix with `removeprefix`, so the cookie is a label, not a real session.

### Questions that find logic flaws

A short list of questions finds most logic flaws in a feature, because each one targets an assumption developers rarely write down. Ask them of every rule, and send the matching request through a proxy:

- Amounts: what happens with 0, a negative number, a fraction, the maximum, and one more than the maximum?
- People: can the user act on themselves, on someone outside their group, or on an account that's disabled?
- Order: can a later step be sent without the earlier one, or an earlier step be repeated after the later one?
- Repetition: what happens if the same confirmation, coupon or gift is sent twice, or ten times at once?
- Time: what happens just before and after a daily reset, or after an approval has expired?
- Combinations: does using two features together, such as giving allowance away and then exporting, add up to more than the rule allows?

Write the answers down as the rule's edge cases, and turn each one into a test. Dana should confirm the answers, because they're her rule, not the developer's. The lab app has no input handling: a fraction such as `amount=0.5` makes `int()` fail, so the app prints a traceback ending in `ValueError` in its terminal and curl prints nothing, because the connection closes with no reply, where a real app would answer 400.

### Races in web applications

Web servers handle many requests at once, so every rule that reads a value, decides, and then writes is exposed to the race conditions you met in [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6). A **Time-of-check to time-of-use (TOCTOU)** flaw is a race condition where a program checks a condition and later acts on it, and the condition can change in between, so the check no longer holds when the action happens. MITRE's CWE-367 describes exactly that: the product checks the state of a resource before using it, but the state can change between the check and the use. In version 1, the export reads `used`, checks it against the limit, spends a moment writing the export file, then stores `used + rows`.

### Worked example: ten exports at once

`race.py` starts ten threads, holds them at a barrier, then releases them together, each asking to export 100 rows as `tgray`. His allowance is 500, so at most five should succeed. `threading.Barrier(n)` makes each thread's `start.wait()` block until all `n` threads have reached it, so the requests leave together instead of one by one. `urllib` raises `HTTPError` for a status such as 429, so the script catches it and counts its code too, and a `collections.Counter` keeps the count per status code. `ProxyHandler({})` makes the opener ignore any proxy set in your environment, the same job `--noproxy '*'` does for curl. The "rows actually exported" figure is the number of 200 answers times the rows per request: what left the building, whatever the app stored.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/logic && . ./lab.sh
# Write race.py: send N export requests for one user at the same moment (threads) and count exported, refused and rows
cat > race.py <<'PY'
"""Send N export requests for one user at the same moment and count the results.
Usage: python3 race.py PORT USER N ROWS"""
import collections, sys, threading, urllib.error, urllib.request
port, user, n, rows = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
start = threading.Barrier(n)
results = collections.Counter()
def one():
    req = urllib.request.Request('http://127.0.0.1:%s/export?rows=%d' % (port, rows), method='POST',
                                 headers={'Cookie': 'session=sess-FAKE-' + user})
    start.wait()                              # release all requests together
    try:
        results[opener.open(req, timeout=10).status] += 1
    except urllib.error.HTTPError as e:
        results[e.code] += 1
threads = [threading.Thread(target=one) for _ in range(n)]
for t in threads: t.start()
for t in threads: t.join()
print('%d requests of %d rows: %d exported, %d refused; rows actually exported: %d'
      % (n, rows, results[200], results[429], results[200] * rows))
PY
# Start v1 in the background
python3 quota_app.py v1 21701 & APP=$!
# Wait until it answers
wait_port 21701
# As tgray, send 10 simultaneous 100 row exports
python3 race.py 21701 tgray 10 100
# Show what the app recorded as used
show 21701
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
```
```text
10 requests of 100 rows: 10 exported, 0 refused; rows actually exported: 1000
used/limit: dana=0/500 mpatel=0/500 tgray=100/500
```

All ten succeeded: 1,000 rows exported against a 500-row allowance. Every request read `used = 0` before any of them wrote, so every check passed.

Then the second bug appeared: the stored total says Theo Gray (`tgray`) used 100 rows, not 1,000, because each request wrote its own `0 + 100` over the others. That's a lost update. The allowance is now wrong in the other direction too: it shows 400 rows still free for Theo today, and the records hide 900 of the 1,000 rows that went out. The app's 1.5-second "writing the export file" pause makes the window wide enough to hit almost every time; a real one might be milliseconds, which Homakov's six attempts show is still enough.

Because this is about timing, your numbers can differ from the captured run: a request that reaches the app after the others have already written reads a later value, so on a slow or busy machine the stored total can come out at 200 or more instead of 100, while the export count still goes well past five. On the test system, five runs of this block in a row all gave the result shown. Either result shows the same two bugs.

### Fixing both

The logic fix is to state the whole rule in code: the amount must be at least 1, the recipient must exist, can't be the giver, and must be in the same group. The race fix is to stop separating the check from the change. An **Atomic operation** is an operation that happens completely or not at all, with no point at which another request can see or change its intermediate state. Version 2 reserves rows with one SQL statement:

`UPDATE allowance SET used = used + ? WHERE user = ? AND used + ? <= lim`

The condition and the update are a single statement, so the database evaluates and applies them together. If the reservation would exceed the limit, the statement changes no rows, and the app sees a row count of 0 and refuses.

SQLite's documentation says every statement runs inside a transaction, and only one write transaction can be active at a time. The lab's app keeps that property by running one statement at a time. That lock is a teaching shortcut, and the comment "like a database server" in `sql()` is loose.

The app shares one in-memory connection between all the server's request threads: `check_same_thread=False` allows that, and Python's documentation warns that writes on a shared connection may then need to be serialized by you, which is what the lock does. `isolation_level=None` tells Python's `sqlite3` module never to open a transaction on its own, so each statement runs in SQLite's automatic transaction and is committed when it finishes.

Notice what the lock does not do: it covers one statement, never the gap between version 1's `SELECT` and its `UPDATE`, so adding a lock like this to version 1 would not fix it. A real application usually opens a connection per request and relies on the database's own locking: in SQLite a second writer waits (Python's `timeout`, five seconds by default) and then fails with a busy error if the first write transaction hasn't finished.

Version 2 also reserves the rows before writing the export file, so a failed export would need to give them back, not the other way round. Version 2's transfer follows the same rule: `UPDATE allowance SET lim = lim - ? WHERE user = ? AND lim - used >= ?` takes the gift only if the giver still has that much unused, in the same statement that reduces the limit. Two simultaneous gifts can't both pass the check, and a gift racing an export can't leave `used` above `lim`, which answers the Combinations question from earlier.

In a larger application the same idea appears as a conditional update, a database constraint, a lock held across the check and the write, or an idempotency key that makes a repeated request count once.

### Worked example: the fixed service

The block sends the negative gift and a genuine one to version 2, then repeats the ten simultaneous exports.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/logic && . ./lab.sh
# Start the fixed v2 on port 21702 in the background
python3 quota_app.py v2 21702 & APP=$!
# Wait until it answers
wait_port 21702
# Try the negative gift against v2
as mpatel 21702 '/transfer?to=dana&amount=-300'
# Give dana a normal 50 rows
as mpatel 21702 '/transfer?to=dana&amount=50'
# Run the same 10 request race as tgray
python3 race.py 21702 tgray 10 100
# Show the allowances
show 21702
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
```
```text
refused: amount must be positive and the recipient another member of your group
moved 50 rows of allowance from mpatel to dana
10 requests of 100 rows: 5 exported, 5 refused; rows actually exported: 500
used/limit: dana=0/550 mpatel=0/450 tgray=500/500
```

The negative gift was refused; the genuine 50-row gift worked, moving Dana to 550 and Maya to 450. Of ten simultaneous exports, exactly five succeeded and five were refused with `allowance used up`, and the stored total is 500, matching what was exported. Testing a limit means testing it like this, with concurrent requests. A test that sends ten requests one after another would have passed version 1.

The picture lays the ten simultaneous exports side by side for both versions.

![Ten simultaneous 100-row exports as tgray against a 500-row allowance. In version 1 every request reads used = 0, passes the check, spends 1.5 seconds writing the export file, then writes used = 0 + 100: ten exports succeed, 1,000 rows leave, and the stored total says 100 of 500, a lost update. In version 2 each request runs one conditional UPDATE that adds the rows only if used + rows stays within the limit: the first five change one row each and succeed, the last five change none and are refused with allowance used up, and the stored total is 500 of 500](assets/21-07-race.svg)

### Check your understanding

1. Maya's minus 300 gift passed version 1's check. Which assumption in Dana's rule did the code never enforce, and what else in the transfer should the server check?
2. Explain to a developer why Theo's stored total ended at 100 in the version 1 race, not 500 or 1,000.
3. Why is `UPDATE ... WHERE used + ? <= lim` safe under concurrency when a `SELECT` followed by an `UPDATE` isn't?

## Common mistakes

**Checking only the bounds you thought of.** "Not more than you have" says nothing about negative, zero or self-directed amounts. Write the full rule and test its edges.

**Reading, deciding, then writing in separate steps.** Another request can act in between. Make the check and the change one atomic operation.

**Testing limits one request at a time.** Sequential tests pass racy code. Send concurrent requests in testing.

**Writing a computed total back.** `SET used = 100` overwrites concurrent updates. Use relative updates such as `used = used + ?` inside the condition.

**Assuming the user interface enforces the order of steps.** Requests can be replayed, repeated or sent out of order with a proxy. The server must hold the state.

## Try it

This exercise takes about 30 minutes. Stand in `~/m21lab/logic`. You need `quota_app.py` and `lab.sh` from the first worked example and `race.py` from the second. If `ls` doesn't show all three, rerun those two worked-example blocks; they only write files and run the app, so rerunning them is safe. Every part starts its own copy of the app with a fresh in-memory database and stops it at the end, so you can repeat any part and get the same starting state. Nothing here needs sudo, an install or the network: the app and `race.py` use only Python's standard library, and both curl (`--noproxy '*'`) and `race.py` (`ProxyHandler({})`) ignore a proxy set in your environment. If a part prints `port 21701 not ready` or `port 21702 not ready`, or Python reports `Address already in use`, an earlier copy of the app is still running: stop it with `pkill -f quota_app.py` and run the part again.

**Part 1: Scope and self-transfer on version 2**

Purpose: confirm that version 2 enforces the whole gift rule, not only the sign of the amount.

Do: have Maya (polar group) give 50 rows to Theo, who is in the marine group, and then to herself.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/logic && . ./lab.sh
# Start v2 in the background
python3 quota_app.py v2 21702 & APP=$!
# Wait until it answers
wait_port 21702
# As mpatel (polar group), give 50 rows to tgray (marine group)
as mpatel 21702 '/transfer?to=tgray&amount=50'
# As mpatel, give 50 rows to herself
as mpatel 21702 '/transfer?to=mpatel&amount=50'
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
```
```text
refused: amount must be positive and the recipient another member of your group
refused: amount must be positive and the recipient another member of your group
```

Expected: two refusals with exactly that text, one per request.

If it differs: a `moved 50 rows` line means the app was started as `v1`, so check the command says `v2`. No output at all means the app didn't start: see the port note above.

**Part 2: The fix still allows legitimate work**

Purpose: test a limit with concurrent requests and check that the fix refuses nothing the rule allows.

Do: send 20 simultaneous 25-row exports as `dana` to version 2. Does the fix also allow everything that should be allowed?

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/logic && . ./lab.sh
# Start v2 in the background
python3 quota_app.py v2 21702 & APP=$!
# Wait until it answers
wait_port 21702
# As dana, send 20 simultaneous 25 row exports (exactly her 500)
python3 race.py 21702 dana 20 25
# Show the allowances
show 21702
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
```
```text
20 requests of 25 rows: 20 exported, 0 refused; rows actually exported: 500
used/limit: dana=500/500 mpatel=0/500 tgray=0/500
```

Expected: 20 exported, 0 refused, 500 rows, and `dana=500/500`. Version 2's result doesn't depend on timing, so every run should match.

If it differs: `dana=25/500` with 20 exported means the app ran as `v1`. A refusal or a `timed out` error on a very slow machine means a request took longer than `race.py`'s 10-second limit; run the part again.

**Part 3: The conditional update on its own**

Purpose: see the row count that tells version 2 whether the check passed.

Do: run the conditional update directly in SQLite with 450 of 500 rows used: reserve 50, then 1. This block needs no app and no port.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/logic
# In an in-memory SQLite table with 450 of 500 used, run the conditional update to reserve 50 rows, then 1, printing the row count each time
python3 -c "
import sqlite3
db = sqlite3.connect(':memory:', isolation_level=None)
db.execute('CREATE TABLE allowance (user TEXT, lim INTEGER, used INTEGER)')
db.execute(\"INSERT INTO allowance VALUES ('tgray', 500, 450)\")
for rows in (50, 1):
    cur = db.execute('UPDATE allowance SET used = used + ? WHERE user = ? AND used + ? <= lim', (rows, 'tgray', rows))
    print('reserve %2d rows: rowcount %d, used now %d' % (rows, cur.rowcount, db.execute('SELECT used FROM allowance').fetchone()[0]))
"
```
```text
reserve 50 rows: rowcount 1, used now 500
reserve  1 rows: rowcount 0, used now 500
```

Expected: the first reservation changes one row and fills the allowance; the second changes none and `used` stays 500.

If it differs: a second line with `rowcount 1, used now 501` means the condition was mistyped; copy the block again rather than retyping it.

**Part 4: Collect the evidence for the version 1 race**

Purpose: capture, in a file, the two numbers a finding about the race needs: what was exported and what was stored.

Do: run the version 1 race again and save its output in `evidence-v1.txt`. The first `>` replaces the file, so running the block twice starts the file fresh.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/logic && . ./lab.sh
# Start v1 in the background
python3 quota_app.py v1 21701 & APP=$!
# Wait until it answers
wait_port 21701
# Run the v1 race and save its line to evidence-v1.txt (> starts the file fresh)
python3 race.py 21701 tgray 10 100 > evidence-v1.txt
# Add the recorded allowances to the same file (>> appends)
show 21701 >> evidence-v1.txt
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
# Print the evidence file
cat evidence-v1.txt
```
```text
10 requests of 100 rows: 10 exported, 0 refused; rows actually exported: 1000
used/limit: dana=0/500 mpatel=0/500 tgray=100/500
```

Expected: two lines like the worked example's: far more than five exports, rows actually exported above 500, and a stored total for Theo much lower than the rows exported.

If it differs: a stored total of 200 or more instead of 100 means a request arrived after others had written; it's still evidence of the same race, so use your own numbers in Part 5. If you see `5 exported, 5 refused`, the app ran as `v2`.

**Part 5: Write the finding**

Purpose: practice the analyst's write-up: what happened, the evidence, the impact and the fix.

Do: in `finding-v1-race.txt` (any editor), write a short finding for Dana and the developer with these headings: Title; Affected request (method, path and parameter); Steps to reproduce; Evidence (quote both lines of `evidence-v1.txt`); Impact; Fix; Retest. Name the weakness with a specific CWE, not CWE-840. In Fix, name the layer: an atomic conditional update, not a check in the browser or a sleep.

Expected: a finding of about 150 words that a developer could act on without asking you anything. Compare it with the model answer under Check your answers.

If it differs: if your Evidence section gives only the exported count, add the stored total; the gap between the two is the lost update, and it's why the records can't be trusted.

**Part 6: Questions for the rule's owner**

Purpose: practice the decision that only the owner can make: what the gift rule really allows.

Do: write three questions for Dana about the gift rule that the code can't answer for you, using the list in Questions that find logic flaws. Don't propose code yet.

Expected: three questions, each about an assumption in her rule, each with a yes-or-no or numeric answer she can give.

If it differs: if a question asks how to implement something, rewrite it as a question about what the rule should allow.

## Summary

- Business logic flaws break the application's own rules with requests it accepts. Find them by asking what each rule assumes.
- A negative gift turned a giving feature into taking: always enforce sign, recipient and scope on the server.
- TOCTOU races appear whenever a request reads, decides and writes in separate steps. Ten simultaneous exports all passed a 500-row check.
- Writing back a computed total also loses updates, so the records understate what happened.
- Make the check and the change one atomic operation, such as a conditional `UPDATE`, and reserve before you do the work.
- Test limits with concurrent requests, and confirm the fix still allows everything the rule allows.

### Key terms

- **Business logic flaw:** A flaw in how an application enforces its own rules, such as limits or workflows, that lets a user reach a forbidden outcome using only requests the application accepts.
- **Time-of-check to time-of-use (TOCTOU):** A race condition where a program checks a condition and later acts on it, and the condition can change in between.
- **Atomic operation:** An operation that happens completely or not at all, with no point at which another request can see or change its intermediate state.

## Check your answers

1. **That the amount is positive.** "Part of their allowance" assumes more than zero, but the code only checked the upper bound. The server should also check that the recipient exists, isn't the giver, and is in the giver's group, which version 2 does.
2. **Each request wrote its own total.** All ten read `used = 0`, so each stored `0 + 100`. The last write wins, and the other nine updates were lost, so the record shows 100 while 1,000 rows went out.
3. **The check and the change can't be separated.** The database evaluates the condition and applies the update as one statement, so no other request can change `used` in between. With a separate `SELECT`, every request can read the same old value before any of them writes.

**Try it answers.**

1. The real run printed `refused: amount must be positive and the recipient another member of your group` twice. **Scope and self-transfer are part of the rule.** Theo is in another group, and giving to yourself is meaningless, so both are refused before any allowance moves.
2. The real run printed `20 exported, 0 refused; rows actually exported: 500` and `dana=500/500`. **The fix is exact, not just strict.** Twenty 25-row exports add up to exactly 500, and all of them were allowed. A fix that refused legitimate work would be its own bug.
3. The real run printed `rowcount 1, used now 500` and then `rowcount 0, used now 500`. **Row count is the answer to the check.** The first reservation fits and changes one row; the second would exceed the limit, so the statement changes nothing and the app refuses.
4. The real run printed `10 requests of 100 rows: 10 exported, 0 refused; rows actually exported: 1000` and `tgray=100/500`, as in the worked example. **The gap is the evidence.** 1,000 rows went out against a 500-row allowance, and the stored total understates them; a higher stored total from a late request tells the same story.
5. **A model finding.** Title: Export allowance can be exceeded with simultaneous requests (CWE-367, time-of-check to time-of-use race). Affected request: `POST /export?rows=100` on the allowance service, version 1. Steps: start version 1, send ten simultaneous 100-row export requests as `tgray` with `race.py`, then read the allowance. Evidence: the two lines of `evidence-v1.txt`: ten exports succeeded, 1,000 rows went out, and the stored total says 100 of 500. Impact: any researcher can export several times the daily allowance, and the record understates what left, so a review of the allowance table would miss it. Fix: reserve the rows with one atomic conditional update (`UPDATE ... SET used = used + ? WHERE ... AND used + ? <= lim`) and refuse when the row count is 0, before writing the export file. Retest: rerun the ten simultaneous exports; expect exactly five exported, five refused and a stored total of 500.
6. **Questions about the rule, not the code.** For example: Can a researcher give allowance they've already used today, or only the unused part? Is there a smallest or largest gift? Can a gift be passed on again by the person who received it? Does a gift expire at the daily reset, or carry over?

## Sources and further reading

Sources and facts checked as of November 19, 2026.

- Egor Homakov, [Hacking Starbucks for unlimited coffee](https://sakurity.com/blog/2015/05/21/starbucks.html) (Sakurity, May 21, 2015): the two-step transfer, simultaneous confirmations from two sessions, $15 becoming $20, and the reporting timeline.
- MITRE, [CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition](https://cwe.mitre.org/data/definitions/367.html) and [CWE-840: Business Logic Errors](https://cwe.mitre.org/data/definitions/840.html).
- OWASP, [A06:2025 Insecure Design](https://top10.owasp.org/2025/A06_2025-Insecure_Design/): flaws in business logic, and CWE-362 race conditions among its mapped weaknesses.
- SQLite, [Transaction](https://www.sqlite.org/lang_transaction.html): every statement runs in a transaction, and only one write transaction at a time.
- Python, [sqlite3: DB-API 2.0 interface for SQLite databases](https://docs.python.org/3.12/library/sqlite3.html): `check_same_thread`, `isolation_level=None`, the five-second `timeout` and `Cursor.rowcount`.

---

Previous: [Uploads, traversal and deserialization](21-06_file-handling-flaws.md) (Lesson 21.6)

[Module 21 overview](00_Module_overview.md)

Next: [API inventory and design](21-08_api-design.md) (Lesson 21.8)

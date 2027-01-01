# Lesson 21.19: Content discovery and fuzzing

Module 21: Web and API security · about 80 minutes · status: reviewed · facts checked 2026-12-03

## Why this matters

In October 2024, Sysdig's threat research team described a campaign it named EMERALDWHALE. The attackers worked from lists: more than 500 million IP addresses, 500,000 domains and about a million cloud host names. Against each, their tools asked for a handful of paths, chiefly `/.git/config`, and anything that answered went into the next stage. One list of more than 67,000 URLs that served `/.git/config` was selling for $100. More than 15,000 cloud credentials came out the other end. MITRE ATT&CK files this kind of guessing as Active Scanning: Wordlist Scanning (T1595.003), and lists groups such as APT41 brute-forcing web server directories.

The method is old and simple: take a list of likely names, try each one, and keep whatever answers differently from "not found". The previous lesson tried seven names by hand. This one does it properly with ffuf, a fast web fuzzer, against a Northstar shop on your own machine: hidden paths, an undocumented API version, a developers' site on another host name, a debug parameter and a guessable login. Each attack is paired with the log it leaves and the setting that stops it.

## Before you start

- Recall intercepting, repeating and comparing requests from [Using an intercepting proxy](21-02_intercepting-proxy.md) (Lesson 21.2). This lesson's last section extends the same proxy, mitmproxy, with your own code.
- Recall brute force, password spraying, credential stuffing, account lockout and rate limits from [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2). Here you run them against a lab login and watch the controls work.
- Recall the ModSecurity firewall with the Core Rule Set from [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9).
- Recall robots.txt, leftover files and the dated recon report from [Recon from public sources and exposed files](21-18_recon-from-public-sources-and-exposed-files.md) (Lesson 21.18). This lesson replaces its short list of paths with wordlists.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, curl, and the venv `~/m21-venv` from [The browser security model](21-01_browser-security.md) (Lesson 21.1), which includes mitmproxy.
- ffuf, Ubuntu's `ffuf` package. The course's run used 2.1.0-1ubuntu0.24.04.3, which reports itself as `2.1.0-dev`. This command changes the system, so run it only in WSL2 or the lab guest. It asks for your sudo password and needs internet, installs one program and starts no service.

**Linux**
```
# Install ffuf
sudo apt install ffuf
```

- For the firewall example only: ModSecurity and the Core Rule Set from [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9). Without them, skip that one block.

The course ran every block on December 3, 2026 in WSL2 Ubuntu 24.04 with Python 3.12.3, ffuf 2.1.0 and mitmproxy 12.3.1. Times and counts differ per run. The shop, its users and its passwords are made up. Every service listens on `127.0.0.1` only and stops at the end of its block, and every ffuf run is held to 50 requests a second with 5 threads. Never point these commands at a system you aren't authorized to test.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Find unlinked paths with a wordlist, tell real hits from a soft 404, and hold the rate down.
- Find a host name, an API version and a parameter that nothing links to.
- Enumerate users and guess passwords through a login, map each ffuf mode to Burp Intruder's attack types, and show lockout and rate limiting stopping it.
- Extend an intercepting proxy with an addon, and read what a web application firewall makes of fuzzing traffic.

## Content discovery with ffuf

### The problem

Northstar's lab supply shop links to three pages. Jordan Lee (`jlee`) wants to know what else answers, because anything that answers can be attacked whether or not a page links to it.

### Wordlists and what counts as a hit

**Content discovery** is finding paths, files and endpoints that a web application serves but doesn't link to, usually by requesting names from a list and comparing the answers. ATT&CK's description of wordlist scanning names the goal: old or vulnerable pages and hidden admin portals. **Fuzzing** is sending many generated or listed inputs to a program and watching for answers that differ from the normal one; content discovery is fuzzing a URL path. A **wordlist** is the file of candidate inputs, one per line: path names, host names, parameter names, user names or passwords. General lists find general names; lists built from the target find the names only it uses.

ffuf's README puts it in one rule: write the keyword `FUZZ` anywhere in the URL, a header or the POST data, and ffuf replaces it with each line of the wordlist. Its default matcher keeps status codes 200 to 299, 301, 302, 307, 401, 403, 405 and 500. That works until the application answers "not found" with 200. A **soft 404** is a response that tells the user a page doesn't exist while sending a success status, so every guess looks like a hit. Filters fix it: `-fs` drops a response size, `-fw` a word count, `-fc` a status, and `-ac` calibrates automatically by first requesting a few random names and filtering whatever they get back.

Two flags are about the target, not the results. `-rate` caps requests per second, and its default, 0, means no limit. `-t` sets concurrent threads, 40 by default. Against a real application both decide whether your test is a test or an outage.

![ffuf replaces FUZZ with each wordlist line and keeps responses its default matcher accepts; a soft 404 makes every guess look like a hit, and filters by size, words or status, or -ac calibration, fix it. The -rate and -t flags decide the load on the target.](assets/21-19-what-is-a-hit.svg)

### Worked example: the found shop, unfiltered and calibrated

The block writes the shop, two helpers and the wordlists, starts the found shop, and runs three ffuf passes through the `fz` helper, which adds `-rate 50 -t 5`, saves JSON and prints each result as status, size, words and input.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m21lab/fuzz && cd ~/m21lab/fuzz
# Write shop_app.py: the lab shop in found or fixed mode, with a second virtual host, logging every request as JSON
cat > shop_app.py <<'PY'
"""Northstar's lab supply shop (teaching app), found or fixed, logging every request as one JSON line.
Virtual hosts by the Host header: dev.northstar.localhost is the developers' build; any other name gets the main shop.
found: unknown paths get 200 "page not found" (a soft 404); the login says which part was wrong and never slows down.
fixed: real 404s; one generic login error; an account locks for 300 s after 5 failures; an address making more than 10
login attempts in 10 s gets 429 for the rest of that window.
Usage: python3 shop_app.py found|fixed PORT LOGFILE"""
import json, sys, time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MODE, PORT, LOG = sys.argv[1], int(sys.argv[2]), sys.argv[3]
USERS = {'jlee': 'Sunrise2026!', 'admin': 'Northstar#Lab9'}
PAGES = {
    '/': '<h1>Northstar lab supply</h1><p>Pipettes, gloves and sample bags. Winter clearance coming soon.</p>'
         '<a href="/products">Products</a> <a href="/login">Sign in</a>',
    '/products': '<h1>Products</h1><ul><li>Nitrile gloves</li><li>Sample bags</li><li>Pipette tips</li></ul>',
    '/login': '<form method="post" action="/login"><input name="user"><input name="pass" type="password"></form>',
    '/old/': '<h1>Old shop (2023)</h1>',
    '/clearance/': '<h1>Winter clearance</h1><p>Draft prices, not published yet.</p>',
}
DEV = '<h1>Northstar lab supply DEV build</h1><p>Debug toolbar on. Test card payments enabled.</p>'
fails, locked, attempts = defaultdict(int), {}, defaultdict(deque)


class Shop(BaseHTTPRequestHandler):
    server_version = 'shop'
    sys_version = ''

    def log_message(self, *args):
        pass

    def reply(self, code, body, ctype='text/html; charset=utf-8', note='', extra=()):
        data = body.encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)
        with open(LOG, 'a') as f:
            f.write(json.dumps({'time': time.strftime('%H:%M:%S'), 'ip': self.client_address[0],
                                'host': self.headers.get('Host', '-'), 'method': self.command, 'path': self.path,
                                'status': code, 'size': len(data), 'agent': self.headers.get('User-Agent', '-'),
                                'note': note}) + '\n')

    def missing(self):
        if MODE == 'found':
            return self.reply(200, '<h1>Sorry</h1><p>We could not find that page.</p>')
        self.reply(404, '<h1>Not found</h1>')

    def do_GET(self):
        host = self.headers.get('Host', '').split(':')[0]
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if host == 'dev.northstar.localhost':
            return self.reply(200, DEV) if url.path == '/' else self.missing()
        if url.path in PAGES:
            return self.reply(200, PAGES[url.path])
        if url.path == '/admin/':
            return self.reply(403, '<h1>Forbidden</h1>')
        if url.path == '/backup.zip':
            return self.reply(200, 'PK lab backup of the shop database', 'application/zip')
        if url.path == '/api/v1/orders':
            order = {'id': q.get('id', ['1'])[0], 'item': 'Nitrile gloves', 'qty': 4}
            if 'debug' in q:
                order['debug'] = {'sql': 'SELECT * FROM orders WHERE id = ' + order['id'], 'db': 'shop-prod'}
            return self.reply(200, json.dumps(order), 'application/json')
        if url.path == '/api/':
            return self.reply(200, json.dumps({'versions': ['v1']}), 'application/json')
        if url.path == '/api/v1/':
            return self.reply(200, json.dumps({'version': '1.4', 'endpoints': ['orders']}), 'application/json')
        if url.path == '/api/v2/':
            return self.reply(200, json.dumps({'version': '2.0-beta', 'docs': None}), 'application/json')
        if url.path + '/' in PAGES or url.path in ('/admin', '/api', '/api/v1', '/api/v2'):
            return self.reply(301, '', extra=[('Location', url.path + '/')])
        self.missing()

    def do_POST(self):
        if urlsplit(self.path).path != '/login':
            return self.missing()
        form = parse_qs(self.rfile.read(int(self.headers.get('Content-Length', 0))).decode())
        user, pw = form.get('user', [''])[0], form.get('pass', [''])[0]
        ip, now = self.client_address[0], time.time()
        if MODE == 'fixed':
            window = attempts[ip]
            window.append(now)
            while window and window[0] < now - 10:
                window.popleft()
            if len(window) > 10:
                return self.reply(429, '<p>Too many attempts. Try again later.</p>', note='rate limited ' + ip,
                                  extra=[('Retry-After', '10')])
            if locked.get(user, 0) > now:
                return self.reply(200, '<p>Invalid username or password.</p>', note='locked ' + user)
        if USERS.get(user) == pw:
            fails[user] = 0
            return self.reply(302, '', note='signed in ' + user, extra=[('Location', '/'), ('Set-Cookie', 'sid=' + user)])
        fails[user] += 1
        if MODE == 'fixed':
            if fails[user] >= 5:
                locked[user] = now + 300
            return self.reply(200, '<p>Invalid username or password.</p>', note='failed %s (%d)' % (user, fails[user]))
        if user not in USERS:
            return self.reply(200, '<p>No such user.</p>', note='failed ' + user)
        self.reply(200, '<p>Wrong password for %s.</p>' % user, note='failed %s (%d)' % (user, fails[user]))


ThreadingHTTPServer(('127.0.0.1', PORT), Shop).serve_forever()
PY
# Write ffres.py: print one ffuf run's results from its JSON output
cat > ffres.py <<'PY'
"""Print the results of one ffuf run from its JSON output: status, size, words, then the input that produced it.
Usage: python3 ffres.py RESULTS.json"""
import json, sys
d = json.load(open(sys.argv[1]))
for r in d['results']:
    print('%3d %5d bytes %4d words  %s' % (r['status'], r['length'], r['words'], ' '.join('%s=%s' % kv for kv in sorted(r['input'].items()) if kv[0] != 'FFUFHASH')))
print('%d results' % len(d['results']))
PY
# Write shoplog.py: summarize the shop's log by client and status, or print its notes
cat > shoplog.py <<'PY'
"""Summarize the shop's log: requests, status codes and notes per client. Usage: python3 shoplog.py LOGFILE [notes]"""
import collections, json, sys
lines = [json.loads(x) for x in open(sys.argv[1])]
if len(sys.argv) > 2:
    for e in lines:
        if e['note']:
            print(e['time'], e['status'], e['note'])
    sys.exit()
by = collections.defaultdict(collections.Counter)
for e in lines:
    by[e['agent'][:30]][e['status']] += 1
for agent, c in by.items():
    print('%-30s %5d requests  %s' % (agent, sum(c.values()), dict(sorted(c.items()))))
if lines:
    print('first %s, last %s' % (lines[0]['time'], lines[-1]['time']))
PY
# Write words.sh: the lesson's five small wordlists
cat > words.sh <<'SH'
# A small general wordlist for content discovery, one path name per line
printf '%s\n' about account admin api assets backup backups beta billing blog cart checkout config contact css data db debug \
 dev docs download downloads files help home images img includes js login logout media new news old orders panel private \
 products profile register reports search secure shop signin signup static stats status support system temp test tmp \
 upload uploads user users v1 v2 web wp-admin > words.txt
# Host name prefixes for virtual host discovery
printf '%s\n' admin api beta dev intranet mail portal shop stage staging test vpn www > hosts.txt
# Parameter names that often switch on hidden behavior
printf '%s\n' admin callback debug format id lang limit mode page preview raw redirect sort test token trace verbose > params.txt
# User names to try, and the ten passwords of a short guessing list
printf '%s\n' admin guest jdoe jlee mallory root test > users.txt
printf '%s\n' 123456 password Password1 Winter2026! Sunrise2026! Northstar1 letmein qwerty Welcome1 admin > passwords.txt
SH
# Write lab.sh: wait_port, call, the shop's address and Host header, and fz to run ffuf at a fixed rate
cat > lab.sh <<'SH'
# Helpers for this lesson. The shop listens on 127.0.0.1:21191; ffuf is pointed at the address itself and names the
# site in the Host header, so no name resolution is involved.
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
call() { curl --noproxy '*' -s -m 20 "$@"; }
PY="$HOME/m21-venv/bin/python3"
SHOP=http://127.0.0.1:21191; WWW="Host: www.northstar.localhost"
# fz NAME ARGS: run ffuf quietly at 50 requests a second with 5 threads, save NAME.json, and print its results
fz() { local n=$1; shift; ffuf -s -noninteractive -rate 50 -t 5 -o $n.json -of json "$@" > /dev/null; python3 ffres.py $n.json; }
SH
# Make the wordlists, count their lines, and load the helpers
bash words.sh && wc -l words.txt hosts.txt params.txt users.txt passwords.txt && . ./lab.sh
# Start the found shop on 21191 with a fresh log, in the background, and wait for it
rm -f found.log fixed.log; python3 shop_app.py found 21191 found.log & S=$!; wait_port 21191
# Pass 1: every name in words.txt, default matchers only; show the last three results and the count
fz p1 -u $SHOP/FUZZ -w words.txt -H "$WWW" | tail -4
# Pass 2: the same, with automatic calibration against the soft 404
fz p2 -u $SHOP/FUZZ -w words.txt -H "$WWW" -ac
# Pass 3: names with .zip and .bak added, calibrated
fz p3 -u $SHOP/FUZZ -w words.txt -H "$WWW" -ac -e .zip,.bak | grep -v -E 'FUZZ=(login|products)$'
# Stop the shop and wait for it to exit
kill $S; wait 2>/dev/null
# What the shop's log saw, by client and status
python3 shoplog.py found.log
```

```text
 63 words.txt
 13 hosts.txt
 17 params.txt
  7 users.txt
 10 passwords.txt
110 total
200    49 bytes    6 words  FUZZ=v2
200    49 bytes    6 words  FUZZ=web
200    49 bytes    6 words  FUZZ=wp-admin
63 results
301     0 bytes    1 words  FUZZ=admin
301     0 bytes    1 words  FUZZ=api
200    97 bytes    6 words  FUZZ=login
301     0 bytes    1 words  FUZZ=old
200    90 bytes    4 words  FUZZ=products
5 results
301     0 bytes    1 words  FUZZ=admin
301     0 bytes    1 words  FUZZ=api
200    34 bytes    7 words  FUZZ=backup.zip
301     0 bytes    1 words  FUZZ=old
6 results
Fuzz Faster U Fool v2.1.0-dev    327 requests  {200: 318, 301: 9}
first 23:28:28, last 23:28:35
```

The first pass "found" nearly every name: each guess got the same 200 page, 49 bytes, saying it couldn't be found. Calibration removed that size and left the names that differ: the two linked pages and the redirects for `admin`, `api` and `old`, which a browser would follow to the real folders. The extensions pass turned up `backup.zip`. The log tells the defender exactly what happened: a few hundred requests in a few seconds from one client that names itself `Fuzz Faster U Fool`, every one answered with 200 or a redirect, because a soft 404 hides the scan from anyone counting 404s.

### Worked example: the fixed shop

The fixed shop answers missing paths with a real 404. The block runs the first pass again, with no filters at all.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/fuzz && . ./lab.sh
# Start the fixed shop on 21191 in the background and wait for it
python3 shop_app.py fixed 21191 fixed.log & S=$!; wait_port 21191
# Pass 1 again, default matchers only
fz f1 -u $SHOP/FUZZ -w words.txt -H "$WWW"
# Stop the shop and wait for it to exit
kill $S; wait 2>/dev/null
# The fixed shop's log, by client and status
python3 shoplog.py fixed.log
```

```text
301     0 bytes    1 words  FUZZ=admin
301     0 bytes    1 words  FUZZ=api
200    97 bytes    6 words  FUZZ=login
301     0 bytes    1 words  FUZZ=old
200    90 bytes    4 words  FUZZ=products
5 results
Fuzz Faster U Fool v2.1.0-dev     63 requests  {200: 2, 301: 3, 404: 58}
first 23:28:35, last 23:28:36
```

With honest status codes the scanner needs no filters, and the defender gets a clean signal: one client, a burst of 404s. Fixing the soft 404 doesn't hide anything; the admin folder, the backup and the old shop still answer, and only removing or protecting them does.

### Check your understanding

1. Why did the first pass report almost every name in the wordlist?
2. What does `-ac` do before the real requests, and what did it filter here?
3. What two things in the found shop's log would tell a defender a fuzzer had run?

## Virtual hosts, API versions and parameters

### The problem

The paths are one dimension. The same server may answer differently for other host names, other API versions and other parameters, and none of them show up in a list of paths.

### Fuzzing more than the path

ffuf's `FUZZ` keyword goes anywhere, so the same method covers three more questions.

- **Virtual hosts.** One address can serve several sites, chosen by the `Host` header. Putting `FUZZ` in that header, as `-H "Host: FUZZ.northstar.localhost"`, asks the server for each name directly, whether or not DNS has it. The answer for an unknown name is the default site, which calibration filters.
- **API versions.** An API that lists `v1` may still serve `v2`. [API inventory and design](21-08_api-design.md) (Lesson 21.8) called an endpoint nobody documents a shadow API; fuzzing one level under `/api/` is how a tester finds one.
- **Parameters.** ffuf's README shows parameter names fuzzed as `?FUZZ=value`, filtered by the size of the normal answer. Debug and test switches are the usual finds.

### Worked example: a host, a version and a switch

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/fuzz && . ./lab.sh
# Start the found shop in the background and wait for it
python3 shop_app.py found 21191 found.log & S=$!; wait_port 21191
# What the API index admits to
call -H "$WWW" $SHOP/api/; echo
# Fuzz one level under /api/, calibrated
fz v -u $SHOP/api/FUZZ/ -w words.txt -H "$WWW" -ac
# Fuzz the host name, calibrated against the default site
fz h -u $SHOP/ -w hosts.txt -H "Host: FUZZ.northstar.localhost" -ac
# Fuzz parameter names on the orders endpoint, calibrated
fz q -u "$SHOP/api/v1/orders?id=1&FUZZ=1" -w params.txt -H "$WWW" -ac
# The developers' site, and the order with the parameter found above
call -H "Host: dev.northstar.localhost" $SHOP/; echo; call -H "$WWW" "$SHOP/api/v1/orders?id=1&debug=1"; echo
# Stop the shop and wait for it to exit
kill $S; wait 2>/dev/null
```

```text
{"versions": ["v1"]}
200    43 bytes    4 words  FUZZ=v1
200    37 bytes    4 words  FUZZ=v2
2 results
200    91 bytes   11 words  FUZZ=dev
1 results
200   121 bytes   19 words  FUZZ=debug
1 results
<h1>Northstar lab supply DEV build</h1><p>Debug toolbar on. Test card payments enabled.</p>
{"id": "1", "item": "Nitrile gloves", "qty": 4, "debug": {"sql": "SELECT * FROM orders WHERE id = 1", "db": "shop-prod"}}
```

The API index admitted only `v1`; one level of fuzzing found `v2` as well, a beta with no documentation. The `dev` host name served the developers' build, with test card payments switched on, from the same address as the shop. And one parameter name out of seventeen made the orders endpoint add its SQL query and the database name to the answer. None of the three was linked from anywhere. The fixes are the boring ones: retire or protect old and beta versions, don't serve development hosts from production addresses, and remove debug switches from production builds instead of hiding them.

### Check your understanding

4. A colleague is surprised the host name fuzz found `dev` with no DNS record for it. Explain how.
5. The API index listed only `v1`. What does finding `v2` anyway mean for an API inventory?

## Login guessing, lockout and rate limits

### The problem

The shop's sign-in page posts a user name and a password. Jordan wants evidence that nobody can guess their way in.

### From one request to many: Burp Intruder and ffuf modes

Burp's Intruder automates exactly this: take one request, mark positions in it, and send it again and again with payloads from lists. PortSwigger documents four attack types. Sniper puts each payload into one position at a time from a single set. Battering ram puts the same payload into every position at once. Pitchfork gives each position its own list and steps through them together, first with first, second with second, so it sends as many requests as the shortest list. Cluster bomb tries every combination, the product of the list sizes. ffuf does the same from the command line: name each wordlist with its own keyword, `-w users.txt:USER -w passwords.txt:PASS`, and choose `-mode clusterbomb` (the default), `pitchfork` or `sniper`.

Burp's Comparer puts two responses side by side, by words or by bytes, and PortSwigger names comparing login responses for username enumeration as a typical use; [Using an intercepting proxy](21-02_intercepting-proxy.md) (Lesson 21.2) did the same with `diff`. If "no such user" and "wrong password" differ, the login tells an attacker which user names exist, and guessing can focus on them.

OWASP's Authentication Cheat Sheet gives the defenses. Answer every failure the same way, in the body, the status and the timing. Count failures per account, not per address, so rotating addresses doesn't help; lock the account for a period after a threshold, and make sure lockout can't be turned into a way to lock other people out. Throttle attempts, and above all use multi-factor authentication, which it calls by far the best defense against most password attacks. MITRE files the weakness as CWE-307, Improper Restriction of Excessive Authentication Attempts.

### Worked example: enumerate, then guess

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/fuzz && . ./lab.sh
# Start the found shop in the background and wait for it
python3 shop_app.py found 21191 found.log & S=$!; wait_port 21191
# Compare: an unknown user and a known user with a wrong password; diff exits 1 when they differ
diff <(call -H "$WWW" -d 'user=nobody&pass=x' $SHOP/login) <(call -H "$WWW" -d 'user=jlee&pass=x' $SHOP/login); echo "diff exit $?"
# Sniper-style: one position, user names only, keeping answers that say "Wrong password"
fz u -u $SHOP/login -X POST -H "$WWW" -H "Content-Type: application/x-www-form-urlencoded" -d "user=FUZZ&pass=x" -w users.txt -mr "Wrong password"
# Cluster bomb: every user name with every password, keeping only redirects (a successful sign-in)
fz c -u $SHOP/login -X POST -H "$WWW" -H "Content-Type: application/x-www-form-urlencoded" -d "user=USER&pass=PASS" -w users.txt:USER -w passwords.txt:PASS -mode clusterbomb -mc 302
# Stop the shop and wait for it to exit
kill $S; wait 2>/dev/null
# The shop's notes for the sign-ins it accepted
python3 shoplog.py found.log notes | grep signed
```

```text
1c1
< <p>No such user.</p>
\ No newline at end of file
---
> <p>Wrong password for jlee.</p>
\ No newline at end of file
diff exit 1
200    32 bytes    4 words  FUZZ=admin
200    31 bytes    4 words  FUZZ=jlee
2 results
302     0 bytes    1 words  PASS=Sunrise2026! USER=jlee
1 results
23:28:40 302 signed in jlee
```

The two answers differed by one line, so the login enumerated users: `admin` and `jlee` exist. The cluster bomb sent every combination, seven names by ten passwords, and one came back as a redirect with a session: Jordan's password was on a ten-word list. Nothing slowed it down.

### Worked example: the same guessing against the fixed shop

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/fuzz && . ./lab.sh
# Start the fixed shop with a fresh log, in the background, and wait for it
rm -f fixed.log; python3 shop_app.py fixed 21191 fixed.log & S=$!; wait_port 21191
# The same comparison: unknown user, known user with a wrong password
diff <(call -H "$WWW" -d 'user=nobody&pass=x' $SHOP/login) <(call -H "$WWW" -d 'user=jlee&pass=x' $SHOP/login); echo "diff exit $?"
# The same cluster bomb, keeping every answer this time
fz fc -u $SHOP/login -X POST -H "$WWW" -H "Content-Type: application/x-www-form-urlencoded" -d "user=USER&pass=PASS" -w users.txt:USER -w passwords.txt:PASS -mode clusterbomb -mc all > /dev/null
# Count the answers by status code
python3 -c "import json, collections; print(dict(collections.Counter(r['status'] for r in json.load(open('fc.json'))['results'])))"
# Stop the shop and wait for it to exit
kill $S; wait 2>/dev/null
# Count the shop's notes by kind
python3 shoplog.py fixed.log notes | cut -d' ' -f3,4 | sort | uniq -c
```

```text
diff exit 0
{200: 8, 429: 62}
      2 failed admin
      1 failed guest
      1 failed jdoe
      2 failed jlee
      1 failed mallory
      1 failed nobody
      1 failed root
      1 failed test
     62 rate limited
```

The two answers were identical, so the comparison learned nothing. Counting the comparison's two requests, the address made more than ten attempts in ten seconds after only eight guesses, so the other 62 got 429 Too Many Requests and no guess signed in, Jordan's included. The notes show the rate limit doing all the work: no account reached five failures, so the lockout never fired. It's there for the attacker who slows down to stay under the rate limit, who then meets a locked account after five tries. One who spreads a few guesses over many accounts, password spraying, gets past both, and needs monitoring and above all multi-factor authentication to stop.

### Check your understanding

6. What did comparing the two failure answers tell an attacker about the found shop, and how did the fixed shop close it?
7. Which Intruder attack type matches ffuf's cluster bomb with two lists of 7 and 10 entries, and how many requests does it send?
8. Why does OWASP count failures per account rather than per address, and what must lockout not allow?

## Proxy extensions and what the firewall sees

### The problem

The general wordlist missed anything named after Northstar's own business. And Jordan asks whether the web application firewall in front of the shop would have stopped any of this.

### Extending the proxy

Both Burp and mitmproxy run your code inside the proxy. PortSwigger says new Burp extensions use the Montoya API, strongly recommends Java for them, and supports Kotlin compiled to a JAR; Python through Jython is possible only with the legacy Extender API, which it says is no longer actively maintained. Extensions can add testing features, change how traffic is handled, integrate other tools and extend the interface. mitmproxy's addons are Python: a script loaded with `-s` exposes a list named `addons`, and each object in it handles events by defining methods named after them, such as `request` and `response`.

The addon here, `wordgen.py`, does two things a tester wants from an extension. On every response it collects path segments, parameter names and words from the body into a target-specific wordlist, `sitewords.txt`. And it flags any response that mentions debug output, the job a Burp HTTP handler would do.

### Worked example: a wordlist from the site itself

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/fuzz && . ./lab.sh
# Write wordgen.py: a mitmproxy addon that builds a wordlist from traffic and flags debug output
cat > wordgen.py <<'PY'
"""mitmproxy addon (teaching): build a target-specific wordlist from the traffic you browse, and flag responses worth a look.
Every response adds its path segments, parameter names and the words in its body to the list, rewritten to
sitewords.txt each time, most frequent first. A response that mentions debug output is flagged in mitmdump's output.
Usage: mitmdump -s wordgen.py --listen-host 127.0.0.1 -p PORT"""
import collections, re
from mitmproxy import ctx, http

WORD = re.compile(r'[A-Za-z][A-Za-z0-9_-]{2,24}')
SKIP = {'html', 'http', 'https', 'href', 'class', 'div', 'span', 'the', 'and', 'not', 'for', 'input', 'name', 'type',
        'form', 'method', 'post', 'action', 'password', 'www', 'northstar', 'localhost'}


class WordGen:
    def __init__(self):
        self.words = collections.Counter()

    def response(self, flow: http.HTTPFlow):
        url = flow.request
        found = [s for s in url.path.split('?')[0].split('/') if s]
        found += list(url.query.keys())
        ctype = flow.response.headers.get('content-type', '')
        if ctype.startswith(('text/', 'application/json')):
            body = flow.response.get_text(strict=False) or ''
            found += WORD.findall(re.sub(r'<[^>]+>', ' ', body))
            if re.search(r'debug', body, re.I):
                ctx.log.warn('FLAG %s %s mentions debug output' % (flow.response.status_code, url.pretty_url))
        self.words.update(w.lower() for w in found if w.lower() not in SKIP)
        with open('sitewords.txt', 'w') as f:
            f.write('\n'.join(w for w, _ in self.words.most_common()) + '\n')


addons = [WordGen()]
PY
# Start the found shop, and mitmdump on 21198 with the addon and no per-request lines, both in the background
python3 shop_app.py found 21191 found.log & S=$!; (exec ~/m21-venv/bin/mitmdump -s wordgen.py --listen-host 127.0.0.1 -p 21198 --set flow_detail=0 > mitm.out 2>&1) & M=$!; wait_port 21191; wait_port 21198
# Browse four pages through the proxy, as a tester clicking around would (plain curl: call's --noproxy would skip the proxy)
for p in / /products /login "/api/v1/orders?id=1&debug=1"; do curl -s -m 20 -o /dev/null -x http://127.0.0.1:21198 -H "$WWW" "$SHOP$p"; done
# Stop the proxy and wait for it, then show its flags and the wordlist's size and first words
kill $M; wait $M 2>/dev/null; grep FLAG mitm.out; wc -l < sitewords.txt; head -12 sitewords.txt | tr '\n' ' '; echo
# Fuzz with the site's own words, calibrated, folders this time
fz s -u $SHOP/FUZZ/ -w sitewords.txt -H "$WWW" -ac
# Stop the shop and wait for it to exit
kill $S; wait 2>/dev/null
```

```text
[23:28:43.772] FLAG 200 http://www.northstar.localhost/api/v1/orders?id=1&debug=1 mentions debug output
28
gloves products sample bags nitrile orders debug lab supply pipettes winter clearance 
200    64 bytes    6 words  FUZZ=clearance
200    20 bytes    2 words  FUZZ=api
2 results
```

Four pages gave 28 words, and the addon flagged the debug answer as it passed. The home page's own text, "Winter clearance coming soon", put `clearance` in the list, and fuzzing with the site's words found `/clearance/`, draft prices nobody had published and no general wordlist contained. That is the point of building wordlists from the target, which is also what ATT&CK means by custom lists built from earlier recon.

### Worked example: fuzzing through the firewall

The block puts ModSecurity and the Core Rule Set, blocking, at the default paranoia level, in front of the found shop on port 21190, and runs the first content discovery pass through it twice: once as ffuf, once with a browser's user agent.

**Linux**

```bash
# Work in the lab folder, load the helpers and start a fresh waf folder
cd ~/m21lab/fuzz && . ./lab.sh && rm -rf waf && mkdir -p waf/data waf/tmp
# Copy the recommended ModSecurity configuration with the engine blocking, its audit log, temporary files and data in the waf folder
sed -e 's/^SecRuleEngine DetectionOnly$/SecRuleEngine On/' -e "s#^SecAuditLog .*#SecAuditLog $PWD/waf/audit.log#" -e "s#^SecTmpDir .*#SecTmpDir $PWD/waf/tmp#" -e "s#^SecDataDir .*#SecDataDir $PWD/waf/data#" /etc/modsecurity/modsecurity.conf-recommended > waf/modsecurity.conf
# Copy the character map that configuration names
cp /etc/modsecurity/unicode.mapping waf/
# Write waf.conf (up to EOF): Apache on 127.0.0.1:21190 in front of the shop, passing the Host header through
cat > waf/waf.conf <<EOF
ServerRoot "$PWD/waf"
PidFile "$PWD/waf/httpd.pid"
Listen 127.0.0.1:21190
ServerName waf.northstar.localhost
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule unique_id_module /usr/lib/apache2/modules/mod_unique_id.so
LoadModule proxy_module /usr/lib/apache2/modules/mod_proxy.so
LoadModule proxy_http_module /usr/lib/apache2/modules/mod_proxy_http.so
LoadModule security2_module /usr/lib/apache2/modules/mod_security2.so
ErrorLog "$PWD/waf/error.log"
ProxyPreserveHost On
ProxyPass / http://127.0.0.1:21191/
Include "$PWD/waf/modsecurity.conf"
SecAuditLogFormat JSON
Include /etc/modsecurity/crs/crs-setup.conf
Include /usr/share/modsecurity-crs/rules/*.conf
EOF
# Write wafcount.py: count the audit log by status and by rule
cat > wafcount.py <<'PY'
"""Count a ModSecurity JSON audit log by response status and by rule (teaching tool). Usage: python3 wafcount.py AUDIT_LOG"""
import collections, json, re, sys
status, rules = collections.Counter(), collections.Counter()
for line in open(sys.argv[1]):
    e = json.loads(line)
    status[e['response'].get('status')] += 1
    for m in e.get('audit_data', {}).get('messages', []):
        found = re.search(r'\[id "(\d+)"\] \[msg "([^"]*)"\]', m)
        if found and found.group(1) not in ('949110', '980130'):
            rules['%s %s' % (found.group(1), found.group(2)[:70])] += 1
print('logged responses by status:', dict(status))
for r, n in rules.most_common(6):
    print('%5d  %s' % (n, r))
PY
# Start the found shop in the background, then Apache as your account, and wait for both
python3 shop_app.py found 21191 found.log & S=$!; wait_port 21191; /usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k start; wait_port 21190
# Through the firewall as ffuf, keeping every answer, then count them by status
ffuf -s -noninteractive -rate 50 -t 5 -u http://127.0.0.1:21190/FUZZ -w words.txt -H "$WWW" -mc all -o w1.json -of json > /dev/null; python3 -c "import json, collections; print('as ffuf:', dict(collections.Counter(r['status'] for r in json.load(open('w1.json'))['results'])))"
# The same with a browser's user agent
ffuf -s -noninteractive -rate 50 -t 5 -u http://127.0.0.1:21190/FUZZ -w words.txt -H "$WWW" -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64)" -mc all -o w2.json -of json > /dev/null; python3 -c "import json, collections; print('as a browser:', dict(collections.Counter(r['status'] for r in json.load(open('w2.json'))['results'])))"
# Stop Apache and the shop
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k stop; kill $S; wait 2>/dev/null
# What the firewall's audit log recorded
python3 wafcount.py waf/audit.log
```

```text
as ffuf: {403: 63}
as a browser: {200: 60, 301: 3}
logged responses by status: {403: 63}
   63  913100 Found User-Agent associated with security scanner
```

As ffuf, every request was refused: the Core Rule Set keeps a list of scanner user agents, and ffuf's default name is on it. With a browser's user agent the same scan went straight through to the shop and its soft 404s. The firewall caught the scanner that announced itself and nothing else, because a request for `/backup` is an ordinary request. Rate limits, honest 404s, removing what shouldn't be served, and logs someone reads are what stop or show content discovery; the user agent rule only removes the laziest scans.

### Check your understanding

9. What does `wordgen.py` collect from each response, and why did its list find a path that `words.txt` didn't?
10. Why did the firewall refuse ffuf's requests, and why is that a weak control on its own?

## Common mistakes

**Fuzzing without a rate limit.** ffuf's defaults are 40 threads and no rate limit. Set `-rate` and `-t` for every run, inside the written scope, and agree the rate with the system's owner.

**Trusting the hit list from an application with soft 404s.** Look at the sizes, calibrate with `-ac` or filter with `-fs` and `-fw`, and check a few hits by hand.

**Stopping at paths.** Host names, API versions and parameters answer differently too, and none of them appear in a path wordlist.

**Treating different login errors as harmless.** They enumerate users. Answer every failure the same way, count failures per account, rate-limit by address, and use multi-factor authentication.

**Counting on the firewall's scanner rules.** They match a user agent the attacker chooses. Make missing pages return 404, remove what shouldn't be served, and watch the logs.

## Try it

This exercise takes about 25 minutes. Work in `~/m21lab/fuzz` for every part. Part 1 needs the wordlists, `shop_app.py` and `lab.sh`, Part 2 needs `fixed.log` from the fixed login example, and Part 3 needs the wordlists; if any is missing, rerun the lesson's blocks in order. Nothing here needs sudo or the network.

**Part 1: Pitchfork, the credential stuffing shape**

Purpose: see the attack type for leaked user name and password pairs.

Do: write three pairs, as if leaked from another site, and send them with pitchfork mode against the found shop, so each user name is tried only with its own password.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/fuzz && . ./lab.sh
# Three leaked pairs, user names in one file and passwords in the other, line by line
printf '%s\n' jdoe jlee admin > leaked-users.txt; printf '%s\n' Spring2025 Sunrise2026! hunter2 > leaked-pass.txt
# Start the found shop in the background and wait for it
python3 shop_app.py found 21191 found.log & S=$!; wait_port 21191
# Pitchfork: first with first, second with second; keep every answer and print them
fz pf -u $SHOP/login -X POST -H "$WWW" -H "Content-Type: application/x-www-form-urlencoded" -d "user=USER&pass=PASS" -w leaked-users.txt:USER -w leaked-pass.txt:PASS -mode pitchfork -mc all
# Stop the shop and wait for it to exit
kill $S; wait 2>/dev/null
```

```text
200    20 bytes    3 words  PASS=Spring2025 USER=jdoe
302     0 bytes    1 words  PASS=Sunrise2026! USER=jlee
200    32 bytes    4 words  PASS=hunter2 USER=admin
3 results
```

Expected: three answers, one of them a 302, because Jordan reused a password. How many requests would cluster bomb have sent with the same two files, and which defense from the lesson stops reuse even when the password is right?

**Part 2: An alert on the login log**

Purpose: write the check a reviewer would run on the shop's log.

Do: from the fixed shop's log, list each address with how many sign-in attempts it made and how many were refused by the rate limit.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/fuzz
# Count sign-in attempts and rate-limit refusals per address in the fixed shop's log
python3 -c "import json, collections; a = collections.Counter(); r = collections.Counter(); [(a.update([e['ip']]), r.update([e['ip']] if e['status'] == 429 else [])) for e in map(json.loads, open('fixed.log')) if e['method'] == 'POST' and e['path'] == '/login']; [print(ip, a[ip], 'attempts,', r[ip], 'rate limited') for ip in a]"
```

```text
127.0.0.1 72 attempts, 62 rate limited
```

Expected: one address with all of the attempts, most of them rate limited. What would the same check miss if an attacker sent five guesses an hour from each of many addresses?

**Part 3: Rate and duration**

Purpose: see what `-rate` costs in time, so you can agree a rate with an application's owner.

Do: run the first content discovery pass against the fixed shop at 10 and at 50 requests a second, and time both.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/fuzz && . ./lab.sh
# Start the fixed shop with a scratch log, in the background, and wait for it
python3 shop_app.py fixed 21191 rate.log & S=$!; wait_port 21191
# Time the pass at 10 and then at 50 requests a second, printing the elapsed milliseconds
for r in 10 50; do s=$(date +%s%N); ffuf -s -noninteractive -rate $r -t 5 -u $SHOP/FUZZ -w words.txt -H "$WWW" > /dev/null; echo "rate $r: $(( ($(date +%s%N) - s) / 1000000 )) ms"; done
# Stop the shop and wait for it to exit
kill $S; wait 2>/dev/null
```

```text
rate 10: 6401 ms
rate 50: 1386 ms
```

Expected: roughly four to five times longer at 10 requests a second. A real wordlist has tens of thousands of lines. At 10 requests a second, how long would 20,000 names take?

## Summary

- Content discovery fuzzes the URL path with a wordlist and keeps answers that differ from "not found"; ATT&CK calls it wordlist scanning.
- A soft 404 makes every guess look like a hit and hides the scan from anyone counting 404s. Calibrate or filter by size, and make your own applications return real 404s.
- The same method finds host names through the `Host` header, undocumented API versions, and hidden parameters such as debug switches.
- Different login errors enumerate users. Burp Intruder's sniper, pitchfork and cluster bomb map to ffuf's modes; cluster bomb sends the product of the list sizes.
- Identical failure answers, per-account lockout, per-address rate limits and multi-factor authentication stop guessing; here the rate limit refused most guesses before any account reached the lockout, and the log showed it.
- Proxy extensions, Burp's Montoya API in Java or mitmproxy's Python addons, build target-specific wordlists and flag responses as you browse.
- The firewall's scanner rules match ffuf's default user agent and nothing else; rate limits, real 404s, removing what shouldn't be served and reading the logs do the real work.

### Key terms

- **Content discovery:** Finding paths, files and endpoints a web application serves but doesn't link to, by requesting candidate names and comparing the answers.
- **Fuzzing:** Sending many generated or listed inputs to a program and watching for answers that differ from the normal one.
- **Wordlist:** A file of candidate inputs, one per line, such as path names, host names, parameter names, user names or passwords, used by a fuzzer.
- **Soft 404:** A response that tells the user a page doesn't exist while sending a success status code, so every guess looks like a hit.

## Check your answers

1. **The found shop answered every unknown path with a 200 "page not found" of the same size.** ffuf's default matchers keep 200, so a soft 404 looks like a hit.
2. **It requests a few random names first and filters whatever those answers have in common.** Here that was the 49-byte soft 404 page, which left only the real pages and redirects.
3. **The volume, hundreds of requests from one address in seconds, and the user agent `Fuzz Faster U Fool`.** With real 404s the burst of 404s would be a third sign.
4. **The host name travels in the `Host` header, not through DNS.** The server picks the site from the header, so asking for `dev.northstar.localhost` at the shop's address works whether or not anyone can resolve the name.
5. **The inventory is incomplete: `v2` is a shadow API.** Nobody documents, reviews or monitors it, so it has to be added and owned, or retired.
6. **That `admin` and `jlee` exist, because "No such user" and "Wrong password" differ.** The fixed shop answers every failure with the same text.
7. **Cluster bomb, sending 7 times 10 = 70 requests.** It tries every combination of the two lists.
8. **So an attacker can't avoid it by changing address.** Lockout must not let anyone lock other users out at will; OWASP suggests letting locked-out users recover through the forgotten-password flow.
9. **Path segments, parameter names and the words in each text or JSON body.** The home page's own text mentioned the winter clearance, so `clearance` came from the site itself, which no general list contains.
10. **The Core Rule Set lists ffuf's default user agent as a scanner.** The attacker picks the user agent, so the same scan with a browser's name went straight through.

**Try it answers.**

1. The real run printed three answers: two 200s and one 302 for Jordan. **Cluster bomb would have sent 3 times 3 = 9 requests. Multi-factor authentication stops reuse even with the right password**, and checking new passwords against known breached ones helps too.
2. The real run printed one address, `127.0.0.1`, with all of the attempts of the fixed example, most of them rate limited. **A slow, distributed attack never crosses the per-address limit, so the check misses it; counting failures per account and across the whole site catches it.**
3. The real run took between four and five times as long at 10 requests a second as at 50. **20,000 names at 10 a second take 2,000 seconds, about 33 minutes.**

## Sources and further reading

Sources and facts checked as of December 3, 2026.

- Sysdig Threat Research Team, [EMERALDWHALE](https://www.sysdig.com/blog/emeraldwhale) (October 30, 2024): target lists, scanning for `/.git/config`, the list of more than 67,000 URLs sold for $100, more than 15,000 cloud credentials.
- MITRE ATT&CK, [T1595.003 Active Scanning: Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/): content discovery, custom wordlists from earlier recon, APT41 and Volatile Cedar. MITRE, [CWE-307: Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html).
- ffuf, [README and help](https://github.com/ffuf/ffuf): `FUZZ` in URL, headers or data; default matchers; filters; `-ac`; `-rate` (default 0) and `-t` (default 40); `-e`; keywords per wordlist and `-mode clusterbomb|pitchfork|sniper`; JSON output. Ubuntu 24.04 package `ffuf` 2.1.0-1ubuntu0.24.04.3, `ffuf -h` from the run.
- PortSwigger, Burp Suite documentation: [Intruder](https://portswigger.net/burp/documentation/desktop/tools/intruder), [attack types](https://portswigger.net/burp/documentation/desktop/tools/intruder/configure-attack/attack-types), [Comparer](https://portswigger.net/burp/documentation/desktop/tools/comparer) and [creating extensions](https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating) (Montoya API, Java, Kotlin, the legacy Extender API for Jython).
- mitmproxy, [addons overview](https://docs.mitmproxy.org/stable/addons/overview/): `-s`, the `addons` list, event hooks.
- OWASP, [Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html): generic failure answers, lockout per account with threshold, window and duration, lockout as denial of service, throttling, MFA.
- WSL2 Ubuntu 24.04 runs on December 3, 2026 with ffuf 2.1.0, mitmproxy 12.3.1 and Python 3.12.3: every result, count and log line shown, including ffuf's default user agent. Files of the Ubuntu 24.04 packages `modsecurity-crs` 3.3.5-2 and `libapache2-mod-security2` 2.9.7-1build3: the firewall configuration and the scanner user agent list.

---

Previous: [Recon from public sources and exposed files](21-18_recon-from-public-sources-and-exposed-files.md) (Lesson 21.18)

[Module 21 overview](00_Module_overview.md)

Next: [Mission 21](99_Mission.md)

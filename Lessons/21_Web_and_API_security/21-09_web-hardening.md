# Lesson 21.9: Errors, headers and verification

Module 21: Web and API security · about 125 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

GAO's August 2018 report on the 2017 Equifax breach describes attackers who entered through an online dispute portal running a vulnerable Apache Struts component, ran about 9,000 database queries, and stayed for about 76 days before anyone noticed. Equifax had a device that inspected network traffic for malicious activity. Its digital certificate had expired about 10 months before the breach, so encrypted traffic went uninspected the whole time. When an administrator replaced the certificate, inspection resumed and the administrator recognized signs of intrusion. A vulnerability scan a week after the Struts flaw was announced hadn't found it on the dispute portal either. Personal information of at least 145.5 million people was exposed.

Equifax had the controls. What it didn't have was evidence that each control was working everywhere it was supposed to be. This last lesson of the module covers the small hardening controls that every web application needs, careful errors, security headers and logs that help rather than hurt, and then the habit that makes all of Module 21 hold up: checking every control on every route, not one example.

## Before you start

- Recall version banners from [Monitoring and service identification](../05_Core_network_services/05-07_service-identification.md) (Lesson 5.7), and log levels from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6).
- Recall ASVS and security gates from [The secure development lifecycle](../20_Secure_development_and_supply_chain/20-01_secure-sdlc.md) (Lesson 20.1), and SAST, DAST and SCA from [Security testing tools: SAST, DAST and SCA](../20_Secure_development_and_supply_chain/20-03_sast-dast-sca.md) (Lesson 20.3).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and curl. Only the firewall example at the end of the first section needs extra packages (below); nothing else needs root. Tested on Kali Rolling with Python 3.13.12 and curl 8.20.0, and re-run on Ubuntu 24.04 under WSL2 on November 13, 2026 with Python 3.12.3 and curl 8.5.0, with the same output apart from the Python version in one `Server` header.
- For the firewall example: Apache, installed in [Storage, kernel, network and services](../03_Linux_fundamentals/03-08_linux-system.md) (Lesson 3.8), and two Ubuntu packages, ModSecurity for Apache and the OWASP Core Rule Set. The course's run used `libapache2-mod-security2` 2.9.7-1build3 and `modsecurity-crs` 3.3.5-2 on Ubuntu 24.04 under WSL2 on December 3, 2026. This command changes the system, so run it only in WSL2 or the lab guest. It asks for your sudo password and needs internet. Installing switches the module on for the system's own Apache service, which this lesson never starts; the example runs a separate Apache as your account on 127.0.0.1.

**Linux**
```
# Install ModSecurity and the OWASP rule set
sudo apt install libapache2-mod-security2 modsecurity-crs
```

The app, its routes, users, logs and sessions are made up; cookies are labeled `FAKE`. The forged log line in "Worked example: a forged log line" reuses the row count of the November 3 `arctic-seq` export as a made-up sample. Each app listens on `127.0.0.1` only and stops at the end of its block. Work in `~/m21lab/hardening`.

## What you'll be able to do

- Replace detailed error responses with generic ones that carry a correlation ID, and log the details server-side.
- Check and set the security headers an API response should carry, and remove version banners.
- Test that a log resists injection and doesn't store session secrets, and explain how its code does it.
- Put a web application firewall in front of an app, first detecting and then blocking, and read its audit log beside the access log and the app's own log.
- Test every control against every route, and explain why breadth catches what a single test misses.

## Errors, headers and logs

### The problem

The portal service as found shows Python tracebacks when something breaks, sends no security headers, announces its server software and version, and writes logs by joining text together. Each of those is minor alone. Together they hand an attacker a map and hide what they do with it.

### Errors

OWASP's Error Handling Cheat Sheet starts from reconnaissance: unhandled errors help an attacker learn the server, frameworks and libraries, and a database error can reveal a file path. Its advice is to return a generic response for unexpected errors, log the details on the server, and use one global error handler. In the lab, the `try`/`except` around the body of `do_GET` plays that role for GET requests only; `do_POST` has none. A real framework registers one handler that covers every route. OWASP's 2025 list has a new category for this, A10 Mishandling of Exceptional Conditions, which includes errors that expose sensitive information and failing open, and A02 Security Misconfiguration still names stack traces shown to users.

A **Correlation ID** is a unique identifier assigned to one request and recorded in every log entry about it, and often shown to the user, so a support report or an alert can be matched to the server's detailed records. OWASP's Logging Cheat Sheet calls these interaction identifiers. They let the generic error stay generic without losing the detail.

### Worked example: one bad request, two services

The block writes `report_app.py` and a helper, runs the service as found on port 21901 and as fixed on 21902, and asks each for record `abc`, which isn't a number. For the found service it prints the traceback's file and error lines, with your home folder shortened to `~`.

**Linux**

```bash
# Make the lab folder, move into it and delete any old found.log and fixed.log
mkdir -p ~/m21lab/hardening && cd ~/m21lab/hardening && rm -f found.log fixed.log
# Write report_app.py: part of the made-up portal as found or fixed (error pages, security headers, logging), writing found.log or fixed.log
cat > report_app.py <<'PY'
"""Teaching app: part of Northstar's portal, as found or fixed. Made-up data, fake sessions, loopback only.
Usage: python3 report_app.py found|fixed PORT   (writes found.log or fixed.log)"""
import hashlib, http.server, itertools, json, sys, traceback
from urllib.parse import urlsplit, parse_qs
MODE, PORT = sys.argv[1], int(sys.argv[2])
SESSIONS = {'sess-FAKE-mpatel-0002': 'mpatel'}
RECORDS = {8: {'owner': 'mpatel', 'title': 'mpatel field notes'}}
SECURITY_HEADERS = [('X-Content-Type-Options', 'nosniff'),
                    ('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'"),
                    ('Cache-Control', 'no-store'), ('Referrer-Policy', 'no-referrer')]
request_ids = itertools.count(1)
logfile = open(MODE + '.log', 'a')

def log(**fields):
    if MODE == 'found':
        logfile.write(' '.join('%s=%s' % kv for kv in fields.items()) + '\n')   # plain text, as given
    else:
        logfile.write(json.dumps(fields) + '\n')                               # structured and escaped
    logfile.flush()

class App(http.server.BaseHTTPRequestHandler):
    if MODE == 'fixed':
        def version_string(self):
            return 'northstar'                               # no product or version in the banner
    def log_message(self, *args):
        pass
    def reply(self, code, obj):
        data = (json.dumps(obj) + '\n').encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        if MODE == 'fixed':
            for name, value in SECURITY_HEADERS:
                self.send_header(name, value)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def who(self):
        cookie = self.headers.get('Cookie', '').removeprefix('session=')
        shown = cookie if MODE == 'found' else hashlib.sha256(cookie.encode()).hexdigest()[:12]
        return SESSIONS.get(cookie), shown
    def do_GET(self):
        rid = 'ns-%05d' % next(request_ids)                 # correlation ID for this request
        path = urlsplit(self.path).path
        user, session = self.who()
        try:
            if path == '/health':
                return self.reply(200, {'status': 'ok'})
            if path == '/api/export/status':                 # older handler, written before reply()
                data = b'{"queue": 0}\n'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                return self.wfile.write(data)
            if user is None:
                log(event='auth_failure', path=path, request=rid)
                return self.reply(401, {'error': 'sign in'})
            if path.startswith('/api/records/'):
                return self.reply(200, RECORDS[int(path.rsplit('/', 1)[1])])
            return self.reply(404, {'error': 'not found'})
        except Exception as e:
            if MODE == 'found':
                return self.reply(500, {'error': traceback.format_exc()})
            log(event='error', path=path, error=type(e).__name__, user=user, request=rid)
            return self.reply(500, {'error': 'internal error', 'request': rid})
    def do_POST(self):
        rid = 'ns-%05d' % next(request_ids)
        form = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
        user, session = self.who()
        log(event='login_failure', user=form.get('user', [''])[0], session=session, request=rid)
        self.reply(401, {'error': 'sign in failed', 'request': rid})

http.server.HTTPServer(('127.0.0.1', PORT), App).serve_forever()
PY
# Write lab.sh: wait_port, and as_mpatel, which runs curl with mpatel's fake session cookie and any extra options
cat > lab.sh <<'SH'
# Helpers for this lesson: everything on 127.0.0.1.
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
as_mpatel() { curl --noproxy '*' -s -m 5 -H 'Cookie: session=sess-FAKE-mpatel-0002' "$@"; }
SH
# Load the helpers into this shell
. ./lab.sh
# Start the as-found service on port 21901 in the background (FOUND keeps its process ID)
python3 report_app.py found 21901 & FOUND=$!
# Start the fixed service on port 21902 in the background (FIXED keeps its process ID)
python3 report_app.py fixed 21902 & FIXED=$!
# Wait until both answer
wait_port 21901; wait_port 21902
# Print a heading
echo '--- found:'
# Ask the found service for a record ID that isn't a number, pull the error text out of the JSON, keep the traceback's File and Error lines and show your home folder as ~
as_mpatel http://127.0.0.1:21901/api/records/abc | python3 -c "import json, sys; print(json.load(sys.stdin)['error'])" \
  | grep -E '^ *File|Error' | sed "s#$HOME#~#"
# Print a heading
echo '--- fixed:'
# Send the same bad request to the fixed service
as_mpatel http://127.0.0.1:21902/api/records/abc
# Stop both services and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Show what the fixed service logged
echo '--- fixed.log:'; cat fixed.log
```
```text
--- found:
  File "~/m21lab/hardening/report_app.py", line 59, in do_GET
ValueError: invalid literal for int() with base 10: 'abc'
--- fixed:
{"error": "internal error", "request": "ns-00001"}
--- fixed.log:
{"event": "error", "path": "/api/records/abc", "error": "ValueError", "user": "mpatel", "request": "ns-00001"}
```

The found service told the requester the file path, the line, the function and the exception. On a real server, the path includes the install location and often a username. The fixed service said only `internal error` and gave a request ID, `ns-00001`. Its log has the same ID with the path, exception type and user, which is what Joe Doe (`jdoe`) needs to investigate. Real correlation IDs are random or globally unique; the lab numbers them so the output is the same on every run. The counter also restarts at `ns-00001` every time the app starts, and later blocks append to the same log files, so a log that spans two runs can hold the same ID twice. That's another reason real IDs are random.

### Headers

A **Security header** is an HTTP response header that tells the browser to restrict how it handles the response, such as not guessing content types, not allowing framing, not caching, or not sending referrer information. The OWASP HTTP Headers Cheat Sheet recommends, among others: `X-Content-Type-Options: nosniff`; a Content Security Policy, including `frame-ancestors` to control framing; `Cache-Control: no-store` for sensitive responses; an explicit `Referrer-Policy`; and `Strict-Transport-Security` on HTTPS sites. For `Server` and `X-Powered-By`, it says to remove them or give them non-informative values, while noting that attackers can still fingerprint the stack other ways. The fixed service is a JSON API, so its CSP allows nothing to load at all: `default-src 'none'`.

In plain terms: `nosniff` tells the browser to trust the `Content-Type` the server sent instead of guessing the type from the content. `frame-ancestors 'none'` stops any other page from showing this response inside a frame, which blocks tricks that hide your page under a fake one. `Cache-Control: no-store` tells the browser and any shared cache along the way, such as a proxy, not to keep a copy, so a later user of the same computer or cache can't see it. `Referrer-Policy` controls the `Referer` request header, which tells the next site the address of the page a link was followed from; `no-referrer` sends nothing. The cheat sheet's own suggested value is `strict-origin-when-cross-origin`; `no-referrer` is stricter and suits an API whose responses aren't pages.

The lab is plain HTTP on loopback, so it doesn't send `Strict-Transport-Security`; browsers ignore that header over plain HTTP. [Session theft and network interception](../12_Threats_attacks_and_threat_modeling/12-03_session-theft.md) (Lesson 12.3) covered what it does on a real HTTPS site.

### Worked example: compare the headers

`headers.py` fetches one response as `mpatel` and prints the four headers the fixed service should send, plus the `Server` header.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/hardening && . ./lab.sh
# Write headers.py: report four security headers and the Server banner of one response
cat > headers.py <<'PY'
"""Report the security headers and Server banner of one response. Usage: python3 headers.py URL"""
import sys, urllib.request, urllib.error
WANTED = ['X-Content-Type-Options', 'Content-Security-Policy', 'Cache-Control', 'Referrer-Policy']
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
req = urllib.request.Request(sys.argv[1], headers={'Cookie': 'session=sess-FAKE-mpatel-0002'})
try:
    resp = opener.open(req, timeout=3)
except urllib.error.HTTPError as e:
    resp = e
for name in WANTED:
    print('%-24s %s' % (name, resp.headers.get(name, 'MISSING')))
print('%-24s %s' % ('Server', resp.headers.get('Server')))
PY
# Start the as-found service in the background
python3 report_app.py found 21901 & FOUND=$!
# Start the fixed service in the background
python3 report_app.py fixed 21902 & FIXED=$!
# Wait until both answer
wait_port 21901; wait_port 21902
# For each service, print its port and the header report for record 8
for port in 21901 21902; do echo "--- $port"; python3 headers.py http://127.0.0.1:$port/api/records/8; done
# Stop both services and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
```
```text
--- 21901
X-Content-Type-Options   MISSING
Content-Security-Policy  MISSING
Cache-Control            MISSING
Referrer-Policy          MISSING
Server                   BaseHTTP/0.6 Python/3.12.3
--- 21902
X-Content-Type-Options   nosniff
Content-Security-Policy  default-src 'none'; frame-ancestors 'none'
Cache-Control            no-store
Referrer-Policy          no-referrer
Server                   northstar
```

The found service sends none of them and announces `BaseHTTP/0.6 Python/3.12.3`, the exact server software and version, which on your machine shows your own Python version. The fixed service sends all four and a `Server` value that names nothing.

The banner comes from `http.server` itself. `send_response()` adds a `Server` header to every response, built by the handler's `version_string()` method from `server_version` (`BaseHTTP/0.6`) and `sys_version` (`Python/` plus the version). The fixed service overrides `version_string()` to return `northstar`, so every response from that handler class carries the plain name, whichever route sent it. The `log_message()` override that both modes share does something different: it switches off `http.server`'s own access log, which normally prints one line per request to the terminal, so the lab's output stays clean. A real service keeps its access log.

### Logs

Logs are a security control and an attack surface. A **Log injection** is an attack where untrusted input written to a log contains line breaks or field delimiters, so it forges entries or corrupts the log's structure for whoever reads it later. OWASP's Logging Cheat Sheet says to sanitize event data against carriage returns and line feeds (the characters `\r` and `\n` that end a line of text) and delimiters, to prefer structured formats such as JSON, and not to log session identifiers, using a hashed value if session events need tracking. It also says to always log authentication and authorization failures, and A09:2025 lists encoding log data correctly to prevent injections.

### Worked example: a forged log line

Both services log failed sign-ins. The block sends one sign-in attempt to each, as `mpatel`'s session, with a username that contains a line break followed by text shaped like an export event. `printf` turns the `\n` in its argument into a real line break, and `$(...)` stores the result in `NAME`. `--data-urlencode "user=$NAME"` makes curl send a POST with a form body and percent-encodes the value, so the line break travels as `%0A`; the app's `parse_qs` decodes it back into a real line break before logging. The lab's `/login` is a shortcut: `do_POST` never checks a password and logs every POST as a failed sign-in, which is all this example needs.

**Linux**

```bash
# Work in the lab folder, load the helpers and delete the old logs
cd ~/m21lab/hardening && . ./lab.sh && rm -f found.log fixed.log
# Start the as-found service in the background
python3 report_app.py found 21901 & FOUND=$!
# Start the fixed service in the background
python3 report_app.py fixed 21902 & FIXED=$!
# Wait until both answer
wait_port 21901; wait_port 21902
# Build a username with a line break in it, followed by text shaped like a log event
NAME=$(printf 'mallory\nevent=export user=dana rows=48211 result=ok')
# For each service:
for port in 21901 21902; do
  # log in with that username (a POST form field), throwing the answer away
  as_mpatel --data-urlencode "user=$NAME" http://127.0.0.1:$port/login > /dev/null
done
# Stop both services and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Show the found service's log
echo '--- found.log:'; cat found.log
# Show the fixed service's log
echo '--- fixed.log:'; cat fixed.log
```
```text
--- found.log:
event=login_failure user=mallory
event=export user=dana rows=48211 result=ok session=sess-FAKE-mpatel-0002 request=ns-00001
--- fixed.log:
{"event": "login_failure", "user": "mallory\nevent=export user=dana rows=48211 result=ok", "session": "e93f0f21cdf3", "request": "ns-00001"}
```

The found log now holds two lines, and the second reads like Dana (`dana`) exported 48,211 rows successfully. An analyst searching for exports would find an event that never happened, and the real attempt is split across lines. The same line also stores `mpatel`'s session cookie in clear, so anyone who can read the logs can take over her session. The fixed log is one JSON object: the line break is escaped as `\n` inside the `user` value, and the session appears only as the first 12 hex characters of its SHA-256 hash, enough to group a session's events but useless to replay. That holds because a real session ID is long and random, so nobody can work back from the hash. The lab's made-up IDs follow a guessable pattern, and a plain hash of a short or predictable value can be reversed by hashing candidates until one matches; a keyed hash (an HMAC, from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1)) with a key the log readers don't hold avoids that.

### A web application firewall in front of the app

Everything so far changed the app. A **Web application firewall (WAF)** is a control outside it: a filter in front of a web application that inspects each HTTP request, and often each response, against rules, and logs or blocks what looks like an attack. It usually lives in a reverse proxy, as in [Proxies and load balancers](../06_Network_defenses/06-02_proxies.md) (Lesson 6.2), or in the web server itself. Network firewalls decide by addresses and ports; a WAF reads the request line, headers, parameters and body.

This example uses ModSecurity, an open-source WAF engine that runs as an Apache module. The engine has no opinions of its own. The rules come separately, and the usual set is the OWASP **Core Rule Set (CRS)**: generic rules for the attack classes of this module, such as SQL injection, cross-site scripting and path traversal, written to work in front of any application.

CRS doesn't block on the first rule that matches. It uses **Anomaly scoring**: every rule that matches adds points to the request's score according to its severity (critical 5, error 4, warning 3, notice 2), and a separate rule at the end blocks the request if the total reaches a threshold, 5 by default for requests. One critical match is enough. A single low-severity oddity is not. CRS also has four paranoia levels. Level 1, the default, has the rules that rarely fire on normal traffic; each higher level adds stricter rules that catch more and misfire more. A false positive here is a legitimate request that a rule flags, and the CRS answer is a rule exclusion: a small rule of your own that switches a CRS rule off, fully or for one parameter or path.

The engine has two working modes. With `SecRuleEngine DetectionOnly` it evaluates every rule and logs what would have happened, and blocks nothing. With `SecRuleEngine On` it enforces. Ubuntu's recommended configuration file ships in detection-only mode, and its own comment says to use detection only to start with. That is the same habit as the DMARC and firewall changes earlier in the course: watch what a control would do before you let it act.

### Worked example: one attack, three logs

The block starts the as-found service on port 21901 and puts Apache in front of it on port 21903 as a reverse proxy with ModSecurity and CRS loaded. It copies the recommended configuration into the lab folder and changes three paths in it with `sed`, so the audit log and working files land in the lab folder and not in system folders your account can't write to. `SecAuditLogFormat JSON` makes each audit entry one line of JSON. The access log's format ends with `%{UNIQUE_ID}e`, an ID Apache's `mod_unique_id` gives every request, which ModSecurity records too; that shared ID is how you match a line in one log to an entry in the other. Then four requests go to the firewall's port as `mpatel`: a normal one, a SQL injection string, a path traversal, and the forged sign-in from the log injection example.

**Linux**

```bash
# Work in the lab folder, load the helpers, start a fresh found.log and a fresh waf folder
cd ~/m21lab/hardening && . ./lab.sh && rm -rf found.log waf && mkdir -p waf/data waf/tmp
# Copy the recommended ModSecurity configuration, pointing its audit log, temporary files and data at the waf folder
sed -e "s#^SecAuditLog .*#SecAuditLog $PWD/waf/audit.log#" -e "s#^SecTmpDir .*#SecTmpDir $PWD/waf/tmp#" -e "s#^SecDataDir .*#SecDataDir $PWD/waf/data#" /etc/modsecurity/modsecurity.conf-recommended > waf/modsecurity.conf
# Copy the character map that configuration names
cp /etc/modsecurity/unicode.mapping waf/
# Write waf.conf (up to EOF): Apache on 127.0.0.1:21903 as a reverse proxy to the app, with ModSecurity and the Core Rule Set
cat > waf/waf.conf <<EOF
ServerRoot "$PWD/waf"
PidFile "$PWD/waf/httpd.pid"
Listen 127.0.0.1:21903
ServerName waf.lab.test
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule unique_id_module /usr/lib/apache2/modules/mod_unique_id.so
LoadModule proxy_module /usr/lib/apache2/modules/mod_proxy.so
LoadModule proxy_http_module /usr/lib/apache2/modules/mod_proxy_http.so
LoadModule security2_module /usr/lib/apache2/modules/mod_security2.so
ErrorLog "$PWD/waf/error.log"
LogFormat "%h %t \"%r\" %>s %{UNIQUE_ID}e" waf
CustomLog "$PWD/waf/access.log" waf
ProxyPass / http://127.0.0.1:21901/
Include "$PWD/waf/modsecurity.conf"
SecAuditLogFormat JSON
Include /etc/modsecurity/crs/crs-setup.conf
Include /usr/share/modsecurity-crs/rules/*.conf
EOF
# Write waf-test.sh: four requests to the firewall's port as mpatel, printing each status code
cat > waf-test.sh <<'SH'
. ./lab.sh
as_mpatel -o /dev/null -w '%{http_code} normal\n' "http://127.0.0.1:21903/api/records/8"
as_mpatel -o /dev/null -w '%{http_code} sql injection\n' "http://127.0.0.1:21903/api/records/8?sort=1'%20union%20select%20null,null--"
as_mpatel -o /dev/null -w '%{http_code} path traversal\n' "http://127.0.0.1:21903/api/records/8?file=../../../../etc/passwd"
as_mpatel -o /dev/null -w '%{http_code} forged sign-in\n' --data-urlencode "user=$(printf 'mallory\nevent=export user=dana rows=48211 result=ok')" "http://127.0.0.1:21903/login"
SH
# Show which mode the copied configuration is in
grep '^SecRuleEngine' waf/modsecurity.conf
# Start the as-found service in the background
python3 report_app.py found 21901 & FOUND=$!
# Start Apache as your account with that configuration
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k start
# Wait until both answer
wait_port 21901; wait_port 21903
# Send the four requests
bash waf-test.sh
# Stop Apache, then the service, and wait for it to exit
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k stop; kill $FOUND; wait 2>/dev/null
```

```text
SecRuleEngine DetectionOnly
200 normal
200 sql injection
200 path traversal
401 forged sign-in
```

The firewall let every request through. Both attacks got the app's 200, and the sign-in got the app's own 401. In detection-only mode the firewall is a camera and not a gate. Now switch it to `On` and send the same four requests. `waflog.py` then reads the audit log: for each entry it prints the request's ID, the mode the engine was in, the request line and the status, then the ID and message of each rule that matched. The block ends with the access log and the app's own log. In the access log, the lines showing `"\n" 400` are `wait_port` knocking: it sends an empty line to see whether the port answers, which isn't a request.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/hardening && . ./lab.sh
# Switch the engine from detecting to blocking, editing the copied configuration in place
sed -i 's/^SecRuleEngine DetectionOnly$/SecRuleEngine On/' waf/modsecurity.conf
# Write waflog.py: one summary per audit log entry, with the ID and message of every rule that matched
cat > waflog.py <<'PY'
"""Summarize a ModSecurity JSON audit log (teaching tool). Usage: python3 waflog.py AUDIT_LOG"""
import json, re, sys
for line in open(sys.argv[1]):
    e = json.loads(line)
    data = e.get('audit_data', {})
    print('%s  %-13s %s -> %s' % (e['transaction']['transaction_id'][-6:], data.get('engine_mode', '').strip('"'),
                                  e['request']['request_line'][:58], e['response'].get('status')))
    for m in data.get('messages', []):
        found = re.search(r'\[id "(\d+)"\] \[msg "([^"]*)"\]', m)
        print('    %s %s%s' % (found.group(1), found.group(2), '  (denied here)' if m.startswith('Access denied') else ''))
PY
# Start the as-found service in the background
python3 report_app.py found 21901 & FOUND=$!
# Start Apache again, now blocking
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k start
# Wait until both answer
wait_port 21901; wait_port 21903
# Send the same four requests
bash waf-test.sh
# Stop Apache, then the service, and wait for it to exit
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k stop; kill $FOUND; wait 2>/dev/null
# Summarize the firewall's audit log: both runs
echo '--- audit log:'; python3 waflog.py waf/audit.log
# Show the web server's access log, with only the last six characters of each ID
echo '--- access log:'; sed -E 's/ [A-Za-z0-9_@-]+([A-Za-z0-9_@-]{6})$/ \1/' waf/access.log
# Show what the app itself logged
echo '--- found.log:'; cat found.log
# Count the audit log lines that hold mpatel's session cookie
echo "audit log lines holding the session cookie: $(grep -c 'sess-FAKE-mpatel-0002' waf/audit.log)"
```

```text
200 normal
403 sql injection
403 path traversal
401 forged sign-in
--- audit log:
gAAAAE  DETECTION_ONLY GET /api/records/8 HTTP/1.1 -> 200
    920350 Host header is a numeric IP address
gAAAIA  DETECTION_ONLY GET /api/records/8?sort=1'%20union%20select%20null,null--  -> 200
    920350 Host header is a numeric IP address
    942100 SQL Injection Attack Detected via libinjection
    942190 Detects MSSQL code execution and information gathering attempts
    942360 Detects concatenated basic SQL injection and SQLLFI attempts
    949110 Inbound Anomaly Score Exceeded (Total Score: 18)
    980130 Inbound Anomaly Score Exceeded (Total Inbound Score: 18 - SQLI=15,XSS=0,RFI=0,LFI=0,RCE=0,PHPI=0,HTTP=0,SESS=0): individual paranoia level scores: 18, 0, 0, 0
wAAAII  DETECTION_ONLY GET /api/records/8?file=../../../../etc/passwd HTTP/1.1 -> 200
    920350 Host header is a numeric IP address
    930100 Path Traversal Attack (/../)
    930100 Path Traversal Attack (/../)
    930110 Path Traversal Attack (/../)
    930110 Path Traversal Attack (/../)
    930110 Path Traversal Attack (/../)
    930110 Path Traversal Attack (/../)
    930120 OS File Access Attempt
    932160 Remote Command Execution: Unix Shell Code Found
    949110 Inbound Anomaly Score Exceeded (Total Score: 43)
    980130 Inbound Anomaly Score Exceeded (Total Inbound Score: 43 - SQLI=0,XSS=0,RFI=0,LFI=35,RCE=5,PHPI=0,HTTP=0,SESS=0): individual paranoia level scores: 43, 0, 0, 0
wAAAAM  DETECTION_ONLY POST /login HTTP/1.1 -> 401
    920350 Host header is a numeric IP address
wAAAAE  ENABLED       GET /api/records/8 HTTP/1.1 -> 200
    920350 Host header is a numeric IP address
AAAAIA  ENABLED       GET /api/records/8?sort=1'%20union%20select%20null,null--  -> 403
    920350 Host header is a numeric IP address
    942100 SQL Injection Attack Detected via libinjection
    942190 Detects MSSQL code execution and information gathering attempts
    942360 Detects concatenated basic SQL injection and SQLLFI attempts
    949110 Inbound Anomaly Score Exceeded (Total Score: 18)  (denied here)
    980130 Inbound Anomaly Score Exceeded (Total Inbound Score: 18 - SQLI=15,XSS=0,RFI=0,LFI=0,RCE=0,PHPI=0,HTTP=0,SESS=0): individual paranoia level scores: 18, 0, 0, 0
QAAAII  ENABLED       GET /api/records/8?file=../../../../etc/passwd HTTP/1.1 -> 403
    920350 Host header is a numeric IP address
    930100 Path Traversal Attack (/../)
    930100 Path Traversal Attack (/../)
    930110 Path Traversal Attack (/../)
    930110 Path Traversal Attack (/../)
    930110 Path Traversal Attack (/../)
    930110 Path Traversal Attack (/../)
    930120 OS File Access Attempt
    932160 Remote Command Execution: Unix Shell Code Found
    949110 Inbound Anomaly Score Exceeded (Total Score: 43)  (denied here)
    980130 Inbound Anomaly Score Exceeded (Total Inbound Score: 43 - SQLI=0,XSS=0,RFI=0,LFI=35,RCE=5,PHPI=0,HTTP=0,SESS=0): individual paranoia level scores: 43, 0, 0, 0
gAAAIQ  ENABLED       POST /login HTTP/1.1 -> 401
    920350 Host header is a numeric IP address
--- access log:
127.0.0.1 [03/Dec/2026:18:56:21 -0700] "\n" 400 -
127.0.0.1 [03/Dec/2026:18:56:21 -0700] "GET /api/records/8 HTTP/1.1" 200 gAAAAE
127.0.0.1 [03/Dec/2026:18:56:21 -0700] "GET /api/records/8?sort=1'%20union%20select%20null,null-- HTTP/1.1" 200 gAAAIA
127.0.0.1 [03/Dec/2026:18:56:21 -0700] "GET /api/records/8?file=../../../../etc/passwd HTTP/1.1" 200 wAAAII
127.0.0.1 [03/Dec/2026:18:56:21 -0700] "POST /login HTTP/1.1" 401 wAAAAM
127.0.0.1 [03/Dec/2026:18:56:21 -0700] "\n" 400 -
127.0.0.1 [03/Dec/2026:18:56:21 -0700] "GET /api/records/8 HTTP/1.1" 200 wAAAAE
127.0.0.1 [03/Dec/2026:18:56:21 -0700] "GET /api/records/8?sort=1'%20union%20select%20null,null-- HTTP/1.1" 403 AAAAIA
127.0.0.1 [03/Dec/2026:18:56:21 -0700] "GET /api/records/8?file=../../../../etc/passwd HTTP/1.1" 403 QAAAII
127.0.0.1 [03/Dec/2026:18:56:21 -0700] "POST /login HTTP/1.1" 401 gAAAIQ
--- found.log:
event=login_failure user=mallory
event=export user=dana rows=48211 result=ok session=sess-FAKE-mpatel-0002 request=ns-00004
event=login_failure user=mallory
event=export user=dana rows=48211 result=ok session=sess-FAKE-mpatel-0002 request=ns-00002
audit log lines holding the session cookie: 8
```

Your IDs and times will differ; the rule IDs and scores should not, on the same package versions. Read the three logs as three witnesses.

**The audit log says why.** The SQL injection entry lists the rules that matched, among them 942100, and then 949110, "Inbound Anomaly Score Exceeded", with the total. In the first run that rule only warned. In the second it is the line marked as denied, and the status is 403. The same request, the same score, a different mode. The path traversal reads the same way through rule 930110.

**The access log says what happened to every request, matched or not.** It has one line per request with the status and the ID, so the 403 there and the entry in the audit log are provably the same request. It is also the log [Wazuh in depth: detection](../14_Logging_SIEM_and_security_operations/14-07_wazuh-depth.md) (Lesson 14.7) fed to Wazuh: [Wazuh in depth: detection](../14_Logging_SIEM_and_security_operations/14-07_wazuh-depth.md) (Lesson 14.7) raised its web attack alerts from access-log lines like these.

**The app's log says what got through.** Look at the request numbers the app gave the two forged sign-ins. In the first run it was the app's fourth request, `ns-00004`: all four reached it. In the second it was `ns-00002`: the two blocked attacks never arrived. That is the WAF's value, and a limit on your evidence: for a blocked request, the firewall's record is the only one there is.

Now the two results that matter most to an analyst.

A false positive. Rule 920350, "Host header is a numeric IP address", matched every request, including the normal one, because the lab is reached by address and not by name. It is a warning, 3 points, under the threshold of 5, so nothing was blocked for it. But it is in every entry, and it is 3 of the 18 points in the SQL injection's total. On a real site reached by name it would be quiet; on a service that is legitimately reached by address, the fix is a rule exclusion for that rule, not a higher threshold. The CRS documentation warns that raising thresholds above the defaults lets attacks through.

A miss. The forged sign-in passed in both modes with nothing but the address warning, and `found.log` holds the forged export line twice, once per run. No generic rule knows that a line break inside a username corrupts this app's log, because that is a fact about this app. A WAF catches known attack shapes on the way in. It doesn't fix the flaw behind them, and it knows nothing about your business rules, so it sits in front of the fixes in this module and never replaces them.

One last line of the output is a warning about the firewall itself. The audit log recorded request headers, so `mpatel`'s session cookie is in it, in all eight entries. A WAF's audit log is one of the most sensitive files on the server, for the same reason the as-found app's log was: restrict who can read it, and decide which parts of a transaction it keeps.

### Check your understanding

1. The fixed service's error response contained almost nothing. How does Joe find out what went wrong for a user who reports `ns-00001`?
2. Why does the fixed service send `default-src 'none'` as its Content Security Policy, and why would that be wrong for the portal's HTML pages?
3. The forged line in `found.log` was written by the application itself. Why does escaping on the way into the log fix it, and why does JSON help?

## Verification breadth

### The problem

Jordan Lee (`jlee`) tested the fixed service's headers on `/api/records/8`: all present. The change was approved. One test, one route, one pass.

### One example is not coverage

**Verification breadth** is how much of a system a security check actually covers: every route, version, host and environment the control is meant to apply to, rather than one example of each. Depth asks whether a control works; breadth asks whether it works everywhere. Many control failures are breadth failures. Equifax had two: its inspection device covered the traffic except while its certificate was expired, and its scan covered systems except the dispute portal.

Breadth comes from turning each control into a check that runs over a list, and keeping the list complete. In a real service the list comes from the route inventory, as in [API inventory and design](21-08_api-design.md) (Lesson 21.8); in this lab, `ROUTES` in `breadth.py` is typed by hand, which is the weakness the end of this section warns about. The checks come from this module: authorization from 21.3, encoding from 21.4, headers and errors from this lesson. ASVS gives the requirements to check against, and the SAST, DAST and SCA tools from Module 20 run them at scale. A test written for one route proves that route. The same test run against the inventory proves the service.

### Worked example: every check, every route

`breadth.py` runs four checks against each of four routes on the fixed service: are the security headers present, does a request without a session get 401 unless the route is public, does the body avoid tracebacks, and does the `Server` header avoid version numbers. Each check is a simple stand-in: `banner` fails on any digit in `Server`, `errors` looks only for the word `Traceback`, and every request is a GET. A real breadth check also tries other methods, more error paths and signed-in users who hold the wrong role.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/hardening && . ./lab.sh
# Write breadth.py: run every check (headers, auth, errors, banner) against every route and print a matrix
cat > breadth.py <<'PY'
"""Run every check against every route and print a matrix. Usage: python3 breadth.py PORT"""
import sys, urllib.request, urllib.error
PORT = sys.argv[1]
ROUTES = ['/health', '/api/records/8', '/api/records/abc', '/api/export/status']
PUBLIC = {'/health'}
WANTED = ['X-Content-Type-Options', 'Content-Security-Policy', 'Cache-Control', 'Referrer-Policy']
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def get(path, signed_in):
    headers = {'Cookie': 'session=sess-FAKE-mpatel-0002'} if signed_in else {}
    req = urllib.request.Request('http://127.0.0.1:%s%s' % (PORT, path), headers=headers)
    try:
        resp = opener.open(req, timeout=3)
    except urllib.error.HTTPError as e:
        resp = e
    return resp.status, resp.headers, resp.read().decode()

checks = {
    'headers': lambda p: all(h in get(p, True)[1] for h in WANTED),
    'auth':    lambda p: get(p, False)[0] == (200 if p in PUBLIC else 401),
    'errors':  lambda p: 'Traceback' not in get(p, True)[2],
    'banner':  lambda p: not any(c.isdigit() for c in get(p, True)[1].get('Server', '')),
}
print(('%-20s' % 'route' + ''.join('%-9s' % c for c in checks)).rstrip())
fails = 0
for path in ROUTES:
    row = []
    for name, check in checks.items():
        ok = check(path)
        fails += not ok
        row.append('pass' if ok else 'FAIL')
    print(('%-20s' % path + ''.join('%-9s' % r for r in row)).rstrip())
print('failed checks: %d of %d' % (fails, len(ROUTES) * len(checks)))
PY
# Start the fixed service in the background
python3 report_app.py fixed 21902 & FIXED=$!
# Wait until it answers
wait_port 21902
# Print the fixed service's check matrix
python3 breadth.py 21902
# Stop the service and wait for it to exit
kill $FIXED; wait 2>/dev/null
```
```text
route               headers  auth     errors   banner
/health             pass     pass     pass     pass
/api/records/8      pass     pass     pass     pass
/api/records/abc    pass     pass     pass     pass
/api/export/status  FAIL     FAIL     pass     pass
failed checks: 2 of 16
```

Fourteen of sixteen checks pass, including Jordan's route. The two failures are both on `/api/export/status`, an older handler written before the shared `reply()` function existed. It builds its own response, so it skipped the headers that `reply()` adds, and it runs before the session check, so it answers anyone. A fix applied in a helper only covers the code that calls the helper. The only way to know is to check every route. The status route only reports a queue length, but the same pattern on an endpoint that returned data would have been an unauthenticated data leak that passed review.

The fix for this one is to route the old handler through `reply()` and after the session check. The fix for the class of problem is to put the breadth check in the pipeline as a security gate, and to make the route list come from the code or the inventory, so a new route can't be added without being checked. For manual and automated testing as a discipline, see [Manual and automated testing](../22_Authorized_security_testing/22-03_test-methods.md) (Lesson 22.3).

The picture shows where each control lives in the fixed service, and the breadth check's result.

![Inside the fixed service, each GET request gets a correlation ID and then takes one of three paths. /health answers through reply(), which adds the four security headers, and needs no session. The older /api/export/status handler builds its own response before the session check, so it skips both the headers in reply() and the session check. Every other route checks the session, answering 401 without one, and replies through reply(). The breadth check ran four checks on four routes: 14 of 16 passed, and the two failures, headers and auth, were both on /api/export/status](assets/21-09-breadth.svg)

### Check your understanding

4. Jordan's header test on `/api/records/8` passed, and they reported that the service sends security headers. Explain what was wrong with that conclusion.
5. Why did both failures land on the same route, and what does that suggest about where else to look in a real codebase?

## Common mistakes

**Showing stack traces to users.** They map your code for attackers. Return a generic error with a correlation ID and log the details.

**Leaving version banners on.** `Server` and `X-Powered-By` values tell attackers which advisories to try. Remove them or make them uninformative.

**Writing logs by joining strings.** Line breaks in input forge entries. Use structured logs and escape values.

**Logging session IDs and tokens.** Logs are read by more people and kept longer than sessions. Log a hash, never the value.

**Testing a control on one route.** Helpers and middleware miss older handlers. Run every check against every route in the inventory.

## Try it

This exercise takes about 35 minutes. Work in `~/m21lab/hardening` for every part. Parts 1 to 4 need `report_app.py`, `lab.sh`, `headers.py` and `breadth.py` from the worked examples. If `ls report_app.py lab.sh headers.py breadth.py` reports `No such file or directory` for any of them, rerun the worked examples' blocks in order: the first block makes `report_app.py` and `lab.sh`, the headers block makes `headers.py`, and the breadth block makes `breadth.py`. Nothing here needs sudo, an install or the network, and a proxy set in your environment doesn't matter: curl runs with `--noproxy '*'` and the Python tools open URLs with `ProxyHandler({})`, which ignores proxy settings.

Two things apply to every part. If a block prints `port 21902 not ready` (or `21901`), or the app prints `OSError: [Errno 98] Address already in use`, a copy of the app from a block you interrupted is still running: stop your own copies with `pkill -f report_app.py` and run the block again. Every block starts its own app and stops it at the end, so running a block twice is safe; the request counter restarts at `ns-00001` each time the app starts.

**Part 1: Find an error by its correlation ID**

Purpose: practice the support path. The user only sees an ID; you find the detail in the server's log.

Do: run this block. It starts a fresh `fixed.log`, asks the fixed service for record 999 as `mpatel`, keeps the `request` value from the JSON reply, stops the app and searches the log for that ID.

**Linux**

```bash
# Work in the lab folder, load the helpers and start a fresh fixed.log
cd ~/m21lab/hardening && . ./lab.sh && rm -f fixed.log
# Start the fixed service in the background
python3 report_app.py fixed 21902 & FIXED=$!
# Wait until it answers
wait_port 21902
# Ask for record 999 as mpatel and keep the request ID from the JSON reply
ID=$(as_mpatel http://127.0.0.1:21902/api/records/999 | python3 -c "import json, sys; print(json.load(sys.stdin)['request'])")
# Print the ID the user saw
echo "the user was shown: $ID"
# Stop the service and wait for it to exit
kill $FIXED; wait 2>/dev/null
# Find that ID in the server's log
grep "\"$ID\"" fixed.log
```
```text
the user was shown: ns-00001
{"event": "error", "path": "/api/records/999", "error": "KeyError", "user": "mpatel", "request": "ns-00001"}
```

Expected: the first line is `the user was shown: ns-00001`, followed by one JSON log line with the same ID, `"path": "/api/records/999"`, `"error": "KeyError"` and `"user": "mpatel"`. Look at the error type: what does it tell you about how the service treats a record that doesn't exist, and is a 500 the right answer for that?

If it differs: if `grep` prints nothing or `fixed.log: No such file or directory`, the request reached a leftover copy of the app (the ID shown is then higher than `ns-00001`, and its log line went to the file the block had just deleted): stop leftovers as above and rerun. If the `python3 -c` line ends in `KeyError: 'request'`, the reply had no `request` field, so something other than the fixed service answered on port 21902.

**Part 2: Run the breadth check on the service as found**

Purpose: see how many checks a service with no hardening fails, and tell failures that hit every route from failures on one route.

Do: run the breadth check against the found service on port 21901.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/hardening && . ./lab.sh
# Start the as-found service in the background
python3 report_app.py found 21901 & FOUND=$!
# Wait until it answers
wait_port 21901
# Print the as-found service's check matrix
python3 breadth.py 21901
# Stop the service and wait for it to exit
kill $FOUND; wait 2>/dev/null
```
```text
route               headers  auth     errors   banner
/health             FAIL     pass     pass     FAIL
/api/records/8      FAIL     pass     pass     FAIL
/api/records/abc    FAIL     pass     FAIL     FAIL
/api/export/status  FAIL     FAIL     pass     FAIL
failed checks: 10 of 16
```

Expected: the matrix above, ending `failed checks: 10 of 16`. Read it by column: which two columns fail on every row, why does `errors` fail only on `/api/records/abc`, and why does `auth` fail only on `/api/export/status`?

If it differs: a different Python version in your `Server` header doesn't change the result, because `banner` fails on any digit. If `breadth.py` stops with a traceback ending in `ConnectionRefusedError` or `URLError`, nothing is listening on 21901: check for `port 21901 not ready` above it and see the note at the top.

**Part 3: Look at the evidence for the failing route**

Purpose: confirm the fixed service's breadth result by looking at the raw headers of the one route that failed. This is the evidence you'll quote in Part 5.

Do: run `headers.py` against `/api/export/status` on the fixed service.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/hardening && . ./lab.sh
# Start the fixed service in the background
python3 report_app.py fixed 21902 & FIXED=$!
# Wait until it answers
wait_port 21902
# Report the raw security headers of /api/export/status
python3 headers.py http://127.0.0.1:21902/api/export/status
# Stop the service and wait for it to exit
kill $FIXED; wait 2>/dev/null
```
```text
X-Content-Type-Options   MISSING
Content-Security-Policy  MISSING
Cache-Control            MISSING
Referrer-Policy          MISSING
Server                   northstar
```

Expected: all four security headers `MISSING` and `Server` set to `northstar`. Compare it with the fixed service's `/api/records/8` output in the headers worked example: same app, same mode, different route. Why did one control reach this route and the other didn't?

If it differs: if all four headers are present, check that the URL ends in `/api/export/status`. If `Server` shows `BaseHTTP/0.6 Python/...`, you reached the found service: check the port is 21902.

**Part 4: Forge a log line with a different payload**

Purpose: practice the logging outcome with a new input. This time the username carries a carriage return and a line feed (`\r\n`, the line ending Windows uses) and text shaped like an authorization failure, and the request carries a made-up session for Joe. You check two things: does each log keep one event per line, and does the session ID reach the log?

Do: run this block. It deletes both logs first, so it's safe to repeat. It counts lines with `wc -l`, prints the fixed log's single event with Python's `repr()` (which shows control characters as escapes such as `\r`), and counts how often the raw session value appears in each log with `grep -c`.

**Linux**

```bash
# Work in the lab folder, load the helpers and delete both logs so the block is safe to repeat
cd ~/m21lab/hardening && . ./lab.sh && rm -f found.log fixed.log
# Start the as-found service in the background
python3 report_app.py found 21901 & FOUND=$!
# Start the fixed service in the background
python3 report_app.py fixed 21902 & FIXED=$!
# Wait until both answer
wait_port 21901; wait_port 21902
# Build a username with a carriage return and line feed, followed by text shaped like an authorization failure
NAME=$(printf 'jdoe\r\nevent=auth_failure path=/admin request=ns-99999')
# For each service:
for port in 21901 21902; do
  # log in with that username and jdoe's made-up session cookie, throwing the answer away
  curl --noproxy '*' -s -m 5 -H 'Cookie: session=sess-FAKE-jdoe-0009' --data-urlencode "user=$NAME" http://127.0.0.1:$port/login > /dev/null
done
# Stop both services and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Count the lines in each log
echo "found.log lines: $(wc -l < found.log)"; echo "fixed.log lines: $(wc -l < fixed.log)"
# Read fixed.log as JSON lines and print the event count, the user field with repr() (control characters shown as escapes) and the session field
python3 -c "import json; rows = [json.loads(line) for line in open('fixed.log')]; print(len(rows), 'event(s); user:', repr(rows[0]['user']), 'session:', rows[0]['session'])"
# Count how often the raw session value appears in each log
grep -c 'sess-FAKE-jdoe-0009' found.log fixed.log
```
```text
found.log lines: 2
fixed.log lines: 1
1 event(s); user: 'jdoe\r\nevent=auth_failure path=/admin request=ns-99999' session: 11fb8f1ed72b
found.log:1
fixed.log:0
```

Expected: `found.log` has 2 lines and `fixed.log` 1; the Python line shows 1 event, the username with `\r\n` shown as escapes inside one value, and a 12-character hex session; and `grep -c` reports `found.log:1` and `fixed.log:0`.

If it differs: if `fixed.log lines: 0` or the Python line ends in `IndexError`, the fixed app never got the request: see the note at the top. If `fixed.log` shows more than 1 line, a leftover copy of the app also wrote to it: stop leftovers and rerun.

**Part 5: Write the re-test request to Joe**

Purpose: practice the analyst's writing. A breadth failure only gets fixed properly if the developer knows what failed, what evidence shows it, which layer to fix, and how you'll check the fix.

Do: write a short note, 6 to 10 lines, to Joe about `/api/export/status` on the fixed service, in a text file or on paper. It must cover: what failed (the route and the two checks); the evidence (the matrix row from the breadth worked example and your Part 3 output, with the port and the date and time of your run in UTC); why it matters even though the route only returns a queue length; the fix you expect and at which layer; and how you'll re-test it across every route, with the pass condition. Decide one more thing and say it in the note: should this route be public? If you think it should, say what would have to be true and where that decision gets recorded.

Expected: a note Joe could act on without asking you a question, that names the layer to fix and a pass condition you can check with a command. Compare yours with the model under "Try it answers".

If it differs: if your fix says "add the four headers to `/api/export/status`", reread the breadth worked example: that fixes one route and leaves the session check still skipped. If your re-test is "check the route again", it repeats Jordan's one-route mistake.

## Summary

- Errors should tell users little and the log a lot. A correlation ID connects the two.
- Security headers such as `nosniff`, CSP with `frame-ancestors`, `no-store` and an explicit `Referrer-Policy` limit what browsers do with a response; HSTS applies on HTTPS.
- Remove or blank version banners; they point attackers at the right advisories.
- Plain-text logs built from user input can be forged with a line break. Log structured, escaped data, and log session hashes, not session IDs.
- A web application firewall scores each request against rules and logs or blocks it. Run it detecting first, read its audit log beside the access log and the app's log, tune false positives with exclusions, and expect misses.
- Verification breadth means every check against every route, version and host. The lab's fix covered three routes and missed the fourth.
- Put breadth checks in the pipeline, driven by the inventory, so new routes are checked automatically.

### Key terms

- **Correlation ID:** A unique identifier assigned to one request and recorded in every log entry about it, often shown to the user, to connect reports and alerts with detailed server records.
- **Security header:** An HTTP response header that tells the browser to restrict how it handles the response, such as content type guessing, framing, caching or referrer information.
- **Log injection:** An attack where untrusted input written to a log contains line breaks or delimiters that forge entries or corrupt the log's structure.
- **Web application firewall (WAF):** A filter in front of a web application that inspects each HTTP request, and often each response, against rules, and logs or blocks what looks like an attack.
- **Core Rule Set (CRS):** The OWASP project's generic attack detection rules for ModSecurity and compatible web application firewalls.
- **Anomaly scoring:** Blocking by total: each matching rule adds points for its severity, and the request is blocked only if the sum reaches a threshold.
- **Verification breadth:** How much of a system a security check covers: every route, version, host and environment the control applies to, rather than one example.

## Check your answers

1. **By searching the log for the ID.** The response carried `ns-00001`, and the server's log entry with that ID records the path, the exception type and the user. Detail stays on the server, and the ID connects them.
2. **An API response loads nothing.** JSON doesn't need scripts, styles or frames, so allowing nothing costs nothing and stops any content from running if the response is ever rendered. An HTML page needs its own scripts and styles, so it needs a policy that allows exactly those.
3. **The line break stops being a line break.** Escaping turns it into the two characters `\n` inside one field, so it can't start a new entry. JSON gives every value a field and escapes control characters automatically, so a reader parses one event per line no matter what the input contained.
4. **It tested one route.** The headers came from a helper, and only routes that used the helper got them. A single passing route says nothing about routes built differently, as `/api/export/status` showed.
5. **That route bypassed the shared code.** Both the headers and the session check lived in shared paths the old handler didn't use. In a real codebase, look for other handlers that build responses themselves or run before middleware: legacy routes, health and status checks, file downloads and error pages.

**Try it answers.**

1. The real run printed `the user was shown: ns-00001` and the log line with `"error": "KeyError"` and the same ID. **The ID is the bridge.** The user saw nothing useful to an attacker; Joe can still find the exact failure. Notice what the error was, though: a record that doesn't exist produced a 500, not a 404. The correlation ID made it easy to find, and it's still a bug the fixed service should handle, an example of A10:2025 Mishandling of Exceptional Conditions.
2. The real run printed a matrix with `failed checks: 10 of 16`. **Every route fails headers and banner; one fails errors and one fails auth.** The found service never adds headers, always announces its version, shows a traceback for `abc`, and serves the status route without a session.
3. The real run printed all four headers as `MISSING` and `Server                   northstar`. **Half fixed.** The banner change lives in the handler class's `version_string()`, which `send_response()` calls for every response, including the old handler's, so it applies everywhere; the headers live in `reply()`, so this route missed them. Where a control is implemented decides where it applies.
4. The real run printed `found.log lines: 2` and `fixed.log lines: 1`: the plain-text writer copies the `\r\n` straight in, while `json.dumps` escapes both characters inside the `user` value. `found.log` holds the raw `sess-FAKE-jdoe-0009` once, while `fixed.log` holds only the 12-character hash, so `grep -c` reported `found.log:1` and `fixed.log:0`. **One event, one line, no secret.** The cookie didn't even belong to a real session: the found service logs whatever value arrives, which also means a log full of guessed or stolen values.
5. **A model note.**

    "To Joe. Re-test request: `/api/export/status`, portal, fixed build. What failed: `breadth.py` on the fixed service reported `failed checks: 2 of 16`, both on this route: none of the four security headers, and a request with no session got 200 instead of 401.

    Evidence: the matrix row `/api/export/status  FAIL     FAIL     pass     pass` and `headers.py` showing all four headers `MISSING` on 127.0.0.1:21902, run at (date and time, UTC). Impact: today the route only returns a queue length, but it sits outside both the session check and the header helper, so anything added to it later is public and unprotected. Fix expected: move the handler after the session check and build its response with `reply()`. Please don't copy headers into the old handler by hand.

    If the route must stay public for monitoring, tell me and record that decision, and I'll add it to the public list. Re-test: I'll rerun `breadth.py` against every route in the inventory and expect `failed checks: 0 of 16`. Please also tell me of any other handler that builds its own response."

    A good note names the layer (the shared path, not the one route) and a pass condition across every route.

## Sources and further reading

Sources and facts checked as of November 19, 2026.

- U.S. Government Accountability Office, [Data Protection: Actions Taken by Equifax and Federal Agencies in Response to the 2017 Breach (GAO-18-559)](https://www.gao.gov/assets/gao-18-559.pdf) (August 2018): the dispute portal and Apache Struts, about 9,000 queries over about 76 days, the inspection certificate expired about 10 months before the breach, detection after it was replaced, the missed scan, and at least 145.5 million people affected.
- OWASP Cheat Sheet Series, [Error Handling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html): errors as reconnaissance, generic responses, server-side logging and a global handler.
- OWASP Cheat Sheet Series, [HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html): recommended values for `X-Content-Type-Options`, HSTS, CSP `frame-ancestors`, `Referrer-Policy` and `Cache-Control`, and removing `Server` and `X-Powered-By`.
- OWASP Cheat Sheet Series, [Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html): not logging session identifiers, preventing log injection with sanitizing and structured formats, interaction identifiers and events to log.
- OWASP CRS documentation, [Anomaly Scoring](https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/) and [Paranoia Levels](https://coreruleset.org/docs/2-how-crs-works/2-2-paranoia_levels/) (accessed December 3, 2026; the pages describe CRS 3): the points per severity, the default thresholds of 5 inbound and 4 outbound, the warning about raising thresholds, the four paranoia levels, false positives and rule exclusions.
- OWASP ModSecurity, [Reference Manual (v2.x)](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)) (accessed December 3, 2026): `SecAuditEngine`, the audit log parts and `SecAuditLogFormat JSON`.
- Files of the Ubuntu 24.04 packages `libapache2-mod-security2` 2.9.7-1build3 and `modsecurity-crs` 3.3.5-2, read on December 3, 2026: `/etc/modsecurity/modsecurity.conf-recommended` (`SecRuleEngine DetectionOnly` and its comment, `SecAuditEngine RelevantOnly`), and `REQUEST-901-INITIALIZATION.conf` (paranoia level 1, the thresholds and the severity scores as defaults). The run's Apache was 2.4.58.
- Python documentation, [http.server: HTTP servers](https://docs.python.org/3/library/http.server.html): `send_response()` adding the `Server` and `Date` headers, `version_string()`, `server_version`, `sys_version` and `log_message()`.
- OWASP, [A02:2025 Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/), [A09:2025 Security Logging and Alerting Failures](https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/) and [A10:2025 Mishandling of Exceptional Conditions](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/).

---

Previous: [API inventory and design](21-08_api-design.md) (Lesson 21.8)

[Module 21 overview](00_Module_overview.md)

Next: [Template, XML and object injection](21-10_template-and-xml-injection.md) (Lesson 21.10)

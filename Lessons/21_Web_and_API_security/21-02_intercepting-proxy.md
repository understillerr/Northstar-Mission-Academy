# Lesson 21.2: Using an intercepting proxy

Module 21: Web and API security · about 125 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

PortSwigger's write-up of Kettle's CORS research in the previous lesson shows the method behind most web findings: take a request the application sends, change one thing, send it again, and compare what comes back. In the bitcoin exchange case, that one thing was the `Origin` header. In thousands of other reports it's an ID, a price, a role name or a row count. Browsers make this awkward on purpose; the page decides what you send. Testers put a proxy between the browser and the server so they can see every request, stop one, edit it and replay it.

Northstar's export fix, NS-412, limits an export to 1 to 100 rows. The dashboard's form already refuses anything over 100, so it's tempting to call that tested. A form limit is a suggestion to an honest browser. This lesson captures the dashboard's traffic, edits a request past the form, replays a captured request with one change, and compares the answers, on lab copies of portal-export 1.3.0 and 1.4.0.

## Before you start

- Recall forward and reverse proxies from [Proxies and load balancers](../06_Network_defenses/06-02_proxies.md) (Lesson 6.2), and requests, headers and cookies from [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3).
- Recall query strings and APIs from [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4), and Northstar's row-count fix from [The secure development lifecycle](../20_Secure_development_and_supply_chain/20-01_secure-sdlc.md) (Lesson 20.1).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, curl and the `~/m21-venv` from the Before you start of [The browser security model](21-01_browser-security.md) (Lesson 21.1), which includes mitmproxy. mitmproxy's own documentation recommends its standalone binaries on Linux, but this lesson's `show.py` and `body.py` import mitmproxy as a Python library, so it goes in the venv; Ubuntu 24.04's `apt` package is mitmproxy 8.1.1, four major versions older. If you skipped that install, do it there first: the venv and pip lines change only your home folder but need internet. After that, nothing in this lesson needs the network, root or sudo. Tested on Kali Rolling with mitmproxy 12.2.3, curl 8.20.0 and Python 3.13.12, and re-run on Ubuntu 24.04 under WSL2 on November 13, 2026 with mitmproxy 12.3.1, curl 8.5.0 and Python 3.12.3, with the same output; Try it Part 3 was added on that run.

The portal app, its records and the session cookies are made up; the cookies are labeled `FAKE`. The proxy is real: mitmproxy, through `mitmdump`, its command-line form. Try it Parts 6 and 7 make the same moves by hand in ZAP and Burp Suite Community, the two graphical proxies most testers use. Everything listens on `127.0.0.1` only and stops when the block, or Part 7, ends. Work in `~/m21lab/proxy`.

Every block needs `~/m21-venv/bin/mitmdump` or the venv's Python with mitmproxy, and every Try it part does too. The capture block checks first: if `mitmdump` is missing it prints `mitmproxy not found in ~/m21-venv: install it first (see Before you start)` and runs `exit 1`. In a script, that just stops the block. If you pasted the block straight into your terminal, `exit 1` closes that terminal window; open a new one before you go on. The later blocks don't check. Without mitmproxy they print `No such file or directory` for `mitmdump`, then `port 21200 not ready`, and curl prints nothing. If you can't install, don't run the blocks: read each captured output and the text under it. Every question in Check your understanding and every Try it part can be answered from those outputs.

Each block starts the app and `mitmdump` in the background and stops them on its last line. If you interrupt a block with Ctrl+C, they keep running and keep their ports, and the next run prints an `Address already in use` error or talks to the old copy. Run `jobs` to list them and `kill %1 %2` to stop them (or close that terminal), then rerun the block. Rerunning a finished block is safe: it rewrites its files, and `mitmdump -w` replaces an existing capture file.

Try it Parts 6 and 7 need Windows 10 or 11 with WSL2 and two free Windows programs: ZAP, an open-source proxy from the ZAP project that needs a Java runtime, version 17 or later, and Burp Suite Community Edition from PortSwigger. Install them as the PC & lab setup pages "ZAP" and "Burp Suite Community" show; together the downloads are under 1 GB and need no account. Use only Burp's Community Edition, never a Professional trial. Both parts ran on Windows 11 on December 17, 2026, with ZAP 2.17.1 on the Eclipse Temurin 21 Java runtime and Burp Suite Community Edition 2026.12.4, which PortSwigger's downloads page listed that day as its newest Stable release, dated December 16, 2026. Without them, do Parts 6 and 7 from the outputs in each part and in Check your answers.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Capture an application's requests through an intercepting proxy and read them back.
- Change a request on its way to the server, and explain why a client-side limit isn't a control.
- Replay a captured request with one change, and compare the two responses.
- Make the same three moves by hand in ZAP and Burp Suite Community, and handle captured traffic as sensitive.

## Burp Suite Community or ZAP: intercept, repeat, compare

### The problem

Jordan Lee (`jlee`) wants evidence that 1.4.0's row limit holds no matter what a client sends. Clicking through the dashboard only ever sends what the dashboard allows.

### What an intercepting proxy does

An **Intercepting proxy** is a proxy that a tester runs between their own client and an application so they can record, pause, edit and resend each request and response. It's a forward proxy you control, not a security device. Three moves cover most manual web testing:

- **Intercept.** Hold a request before it leaves, edit it, then forward or drop it. Burp's Proxy has an "Intercept on" button; with it on, requests wait for you, and Forward or Drop decides their fate. ZAP calls the same thing a breakpoint, global or custom (set on criteria you choose), and its documentation names bypassing client-side validation as a use.
- **Repeat.** Take a request from history, change it, and send it again as many times as you like. Burp calls this Repeater; ZAP's Requester add-on does the same.
- **Compare.** Put two responses side by side and highlight the differences. Burp's Comparer works on words or bytes; ZAP's Diff add-on compares two requests or two responses.

PortSwigger lists Proxy, Repeater and Comparer in Burp Suite Community Edition, which is free. Burp also runs its own browser preconfigured to use the proxy. This lesson uses mitmproxy, an open-source intercepting proxy whose `mitmdump` command runs without a window, because every step can then be a command with real output you can reproduce. The steps map one to one onto Burp and ZAP, and Try it Parts 6 and 7 make them in both.

**Client-side validation** is a check that runs in the user's browser or app, such as a form field that refuses numbers over 100. It helps honest users and saves a round trip, and it has no security value, because the user controls the client and anything between it and the server.

For HTTPS, the proxy has to decrypt traffic, which means it presents certificates signed by its own certificate authority. mitmproxy creates that authority's keys in `~/.mitmproxy` the first time it starts, and your browser won't trust it until you install it. Burp and ZAP work the same way. Install a testing CA only in a browser profile or VM used for testing, never in your everyday browser. The lab uses plain HTTP on loopback, so no certificate is needed. The capture block still starts `mitmdump`, so it creates `~/.mitmproxy` in your home folder. In that folder, `mitmproxy-ca.pem` holds the CA's certificate and private key, and `mitmproxy-ca-cert.pem` is the certificate alone, the file you'd install in a test profile. Nothing trusts them until you install them, but treat the key like any secret. When you finish this lesson, remove the folder with `rm -r ~/.mitmproxy`; mitmproxy makes a new CA the next time it starts.

### Worked example: capture

The block writes a small lab copy of the portal API (`portal_app.py`), a script that prints a capture file (`show.py`) and two shell helpers. It starts portal-export 1.3.0 on port 21201 and `mitmdump` on 21200, writing every flow to `capture.mitm`. curl, standing in for Maya Patel's (`mpatel`) dashboard, sends two requests through the proxy with Maya's fake session cookie: her own record 8, and an export of 50 rows.

**Linux**

```bash
# Stop early with a message if mitmproxy's mitmdump is not installed in the venv
[ -x ~/m21-venv/bin/mitmdump ] || { echo 'mitmproxy not found in ~/m21-venv: install it first (see Before you start)'; exit 1; }
# Make the lab folder for this lesson and move into it
mkdir -p ~/m21lab/proxy && cd ~/m21lab/proxy
# Write portal_app.py: a made-up slice of the portal API (records and export) that runs as the version and port you give it
cat > portal_app.py <<'PY'
"""Teaching app: a made-up slice of Northstar's portal API. Loopback only, fake sessions.
Usage: python3 portal_app.py VERSION PORT"""
import http.server, json, sys
from urllib.parse import urlsplit, parse_qs
VERSION, PORT = sys.argv[1], int(sys.argv[2])
SESSIONS = {'sess-FAKE-mpatel-0002': 'mpatel', 'sess-FAKE-dana-0001': 'dana'}
RECORDS = {7: {'owner': 'dana', 'title': 'arctic-seq sample plan'},
           8: {'owner': 'mpatel', 'title': 'mpatel field notes'}}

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
    def do_GET(self):
        user = SESSIONS.get(self.headers.get('Cookie', '').removeprefix('session='))
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if user is None:
            return self.reply(401, {'error': 'sign in'})
        if url.path.startswith('/api/records/'):
            rid = int(url.path.rsplit('/', 1)[1])
            if rid not in RECORDS:
                return self.reply(404, {'error': 'no such record'})
            return self.reply(200, dict(RECORDS[rid], id=rid))   # no owner check: see Lesson 21.3
        if url.path == '/api/export':
            rows = int(q['rows'][0])
            if VERSION == '1.4.0' and not 1 <= rows <= 100:
                return self.reply(400, {'error': 'rows must be 1 to 100'})
            return self.reply(200, {'version': VERSION, 'user': user, 'dataset': q['dataset'][0], 'rows': rows})
        self.reply(404, {'error': 'not found'})

http.server.HTTPServer(('127.0.0.1', PORT), App).serve_forever()
PY
# Write show.py: print each flow in a mitmproxy capture file (request line, cookie, status and body)
cat > show.py <<'PY'
"""Print the flows in a mitmproxy capture file: request line, cookie, status and body."""
import sys
from mitmproxy import io
with open(sys.argv[1], 'rb') as f:
    for n, flow in enumerate(io.FlowReader(f).stream(), 1):
        r = flow.request
        print('%d. %s %s:%d%s  cookie=%s%s' % (n, r.method, r.host, r.port, r.path,
              r.headers.get('Cookie', '-'), '  (replayed)' if flow.is_replay else ''))
        print('   %d %s' % (flow.response.status_code, flow.response.text.strip()))
PY
# Write lab.sh with two helpers: wait_port waits until a loopback port accepts connections, via_proxy sends curl through the proxy on 21200 with mpatel's session cookie
cat > lab.sh <<'SH'
# Helpers for this lesson: everything on 127.0.0.1.
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
via_proxy() { curl --noproxy '' -s -m 5 -x http://127.0.0.1:21200 -H 'Cookie: session=sess-FAKE-mpatel-0002' "$@"; }
SH
# Load the two helpers into this shell (. runs the file in the current shell)
. ./lab.sh
# Start portal-export 1.3.0 on port 21201 in the background; APP=$! keeps its process ID
python3 portal_app.py 1.3.0 21201 & APP=$!
# Start the proxy quietly (-q) on loopback port 21200 only, saving every flow to capture.mitm (-w), in the background
~/m21-venv/bin/mitmdump -q --listen-host 127.0.0.1 -p 21200 -w capture.mitm & PROXY=$!
# Wait until the app and the proxy both answer
wait_port 21201; wait_port 21200
# Through the proxy, fetch record 8 (mpatel's own)
via_proxy 'http://127.0.0.1:21201/api/records/8'
# Through the proxy, ask for a 50 row export of the arctic-seq dataset
via_proxy 'http://127.0.0.1:21201/api/export?dataset=arctic-seq&rows=50'
# Stop the proxy and the app, then wait for both to exit
kill $PROXY $APP; wait 2>/dev/null
# Print the two flows the proxy saved
~/m21-venv/bin/python3 show.py capture.mitm
```
```text
{"owner": "mpatel", "title": "mpatel field notes", "id": 8}
{"version": "1.3.0", "user": "mpatel", "dataset": "arctic-seq", "rows": 50}
1. GET 127.0.0.1:21201/api/records/8  cookie=session=sess-FAKE-mpatel-0002
   200 {"owner": "mpatel", "title": "mpatel field notes", "id": 8}
2. GET 127.0.0.1:21201/api/export?dataset=arctic-seq&rows=50  cookie=session=sess-FAKE-mpatel-0002
   200 {"version": "1.3.0", "user": "mpatel", "dataset": "arctic-seq", "rows": 50}
```

The first two lines are what curl received. The rest is `show.py` reading the capture with mitmproxy's own `FlowReader`: each flow keeps the full request, including the cookie, and the full response. That's the proxy's history, the equivalent of Burp's HTTP history tab. It's also a file full of session tokens, which matters later.

The block uses a few shell pieces worth reading once. `lab.sh` holds two shell functions, and `. ./lab.sh` loads them into your current shell. `wait_port` tries to open a TCP connection to the port through bash's `/dev/tcp` up to 50 times, 0.2 seconds apart, and returns as soon as something answers. `via_proxy` runs curl silently (`-s`), gives up after 5 seconds (`-m 5`), sends the request through the proxy named by `-x http://127.0.0.1:21200`, and adds Maya's cookie with `-H`. A trailing `&` starts a program in the background, `$!` holds that program's process ID, and `kill` then `wait` stop the programs and wait for them to exit. On the `mitmdump` line, `-q` keeps it quiet, `--listen-host 127.0.0.1` and `-p 21200` make it listen on loopback port 21200 only (without `--listen-host`, mitmproxy listens on every interface), and `-w capture.mitm` saves each flow to that file.

Other lessons in this module call curl with `--noproxy '*'`; this one uses `--noproxy ''`. `--noproxy` lists the hosts that skip the proxy. Those lessons want curl to go straight to the app, and `'*'` means every host. Here that would send everything past `mitmdump`, and the capture would be empty. An empty list makes curl use the `-x` proxy for every host, even if your environment's `NO_PROXY` variable lists `127.0.0.1` or `localhost`.

### Worked example: intercept and edit

In Burp you would turn interception on, submit the dashboard's form with 50 rows, change 50 to 5000 in the held request, and click Forward. mitmproxy does the same edit with an addon, a Python file with a `request` hook that runs on each request before it's sent. The addon changes the `rows` parameter in the query string to 5000 on every export request. A real form often sends its fields in a POST body instead; an addon would then edit the body, and Burp or ZAP let you edit either by hand. The block sends the same 50-row request through it to 1.3.0 on port 21201 and to 1.4.0 on port 21202.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/proxy && . ./lab.sh
# Write tamper.py, a mitmproxy addon that changes rows to 5000 on every export request on its way to the server
cat > tamper.py <<'PY'
"""mitmproxy addon: change the export row count on its way to the server,
which is what editing an intercepted request by hand does."""
def request(flow):
    if flow.request.path.startswith('/api/export'):
        flow.request.query['rows'] = '5000'
PY
# Start 1.3.0 on port 21201 in the background (OLD keeps its process ID)
python3 portal_app.py 1.3.0 21201 & OLD=$!
# Start 1.4.0 on port 21202 in the background (NEW keeps its process ID)
python3 portal_app.py 1.4.0 21202 & NEW=$!
# Start the proxy on loopback port 21200 with the tamper addon loaded (-s), in the background
~/m21-venv/bin/mitmdump -q --listen-host 127.0.0.1 -p 21200 -s tamper.py & PROXY=$!
# Wait until both apps and the proxy answer
wait_port 21201; wait_port 21202; wait_port 21200
# Send the 50 row export to 1.3.0 through the tampering proxy; tee shows the answer and saves it to old.json
via_proxy 'http://127.0.0.1:21201/api/export?dataset=arctic-seq&rows=50' | tee old.json
# Send the same request to 1.4.0; tee saves its answer to new.json
via_proxy 'http://127.0.0.1:21202/api/export?dataset=arctic-seq&rows=50' | tee new.json
# Stop the proxy and both apps, then wait for them to exit
kill $PROXY $OLD $NEW; wait 2>/dev/null
```
```text
{"version": "1.3.0", "user": "mpatel", "dataset": "arctic-seq", "rows": 5000}
{"error": "rows must be 1 to 100"}
```

curl asked for 50 rows. Version 1.3.0 received 5000 and exported 5000; it trusted the client. Version 1.4.0 refused with `rows must be 1 to 100`, because the check runs on the server. This is the test Jordan needed: no dashboard setting could have sent 5000, and the server's answer is the only one that counts.

### Worked example: repeat with one change

**Request replay** is sending a recorded request to the server again, usually with a deliberate change, to see how the server handles it. Here `mitmdump -C` replays both captured requests against 1.3.0, and the `repeat.py` addon changes the record path from 8 to 7 on the way. The cookie is still Maya's.

In the block, `-C capture.mitm` replays the saved requests, `-n` tells `mitmdump` not to start a proxy listener because nothing needs to connect to it, `-s repeat.py` loads the addon, and `-w replayed.mitm` saves the replayed flows. mitmproxy sets `flow.is_replay` to `request` on a request it replayed, so the addon edits only replayed requests. `FROM`, `TO` and `PORT` are environment variables the addon reads. With none set, it changes `/api/records/8` to `/api/records/7` and leaves the port alone. The Try it sets them for one command at a time.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/proxy && . ./lab.sh
# Write repeat.py, an addon that edits each replayed request: replace FROM with TO in the path (default records/8 to records/7) and, if PORT is set, send it to that port
cat > repeat.py <<'PY'
"""mitmproxy addon for client replay: edit each replayed request before it is sent.
FROM and TO replace text in the path; PORT sends it to another port."""
import os
FROM = os.environ.get('FROM', '/api/records/8')
TO = os.environ.get('TO', '/api/records/7')
PORT = os.environ.get('PORT')
def request(flow):
    if flow.is_replay == 'request':
        flow.request.path = flow.request.path.replace(FROM, TO)
        if PORT:
            flow.request.port = int(PORT)
PY
# Start 1.3.0 on port 21201 in the background
python3 portal_app.py 1.3.0 21201 & APP=$!
# Wait until it answers
wait_port 21201
# Replay the saved requests (-C capture.mitm) without starting a proxy listener (-n), edited by repeat.py (-s), saving the results to replayed.mitm (-w)
~/m21-venv/bin/mitmdump -q -n -C capture.mitm -s repeat.py -w replayed.mitm
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
# Print the replayed flows
~/m21-venv/bin/python3 show.py replayed.mitm
```
```text
1. GET 127.0.0.1:21201/api/records/7  cookie=session=sess-FAKE-mpatel-0002  (replayed)
   200 {"owner": "dana", "title": "arctic-seq sample plan", "id": 7}
2. GET 127.0.0.1:21201/api/export?dataset=arctic-seq&rows=50  cookie=session=sess-FAKE-mpatel-0002  (replayed)
   200 {"version": "1.3.0", "user": "mpatel", "dataset": "arctic-seq", "rows": 50}
```

Both replays succeeded. The second is the same 50-row export, which shows the capture replays faithfully. The first is the interesting one: Maya's session asked for record 7 and got Dana's (`dana`) sample plan. Nothing in the dashboard links to record 7, so a click-through test would never have found this. Note what the replay didn't need: no password, no new sign-in, just a captured cookie. That's also why replay and captured sessions matter in [Session theft and network interception](../12_Threats_attacks_and_threat_modeling/12-03_session-theft.md) (Lesson 12.3). This replay ran against 1.3.0 only. Before you report a finding, check which versions it affects; Try it Part 4 does that for 1.4.0.

### Worked example: compare

Burp's Comparer and ZAP's Diff put two responses side by side. On the command line, `diff` does it. The block extracts the first response body from each capture file and compares them.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/proxy
# Write body.py: print response body number N from a capture file as indented JSON
cat > body.py <<'PY'
"""Print one response body from a capture file: body.py FILE N"""
import json, sys
from mitmproxy import io
with open(sys.argv[1], 'rb') as f:
    flow = list(io.FlowReader(f).stream())[int(sys.argv[2]) - 1]
print(json.dumps(json.loads(flow.response.text), indent=1))
PY
# Save the body of the first original flow (your own record 8) to mine.json
~/m21-venv/bin/python3 body.py capture.mitm 1 > mine.json
# Save the body of the first replayed flow (record 7) to theirs.json
~/m21-venv/bin/python3 body.py replayed.mitm 1 > theirs.json
# two empty files would compare equal, so refuse them
# If both files have content (test -s), show how they differ and diff's exit status; otherwise say a file is empty
if test -s mine.json && test -s theirs.json; then diff mine.json theirs.json; echo "diff exit status: $?"; else echo 'a body file is empty: run the capture and replay blocks first'; fi
```
```text
2,4c2,4
<  "owner": "mpatel",
<  "title": "mpatel field notes",
<  "id": 8
---
>  "owner": "dana",
>  "title": "arctic-seq sample plan",
>  "id": 7
diff exit status: 1
```

`body.py` prints the JSON with one field per line (`indent=1`), so `diff` can compare field by field. `diff` prints only what differs. `2,4c2,4` means lines 2 to 4 of the first file must be changed (`c`) into lines 2 to 4 of the second. Lines starting `<` come from the first file (`mine.json`), lines starting `>` from the second (`theirs.json`). Exit status 0 means the files match, 1 that they differ and 2 that something went wrong, such as a missing file. The `test -s` checks refuse empty files, which would otherwise compare as equal. Here lines 2 to 4 differ: owner, title and ID. The status code was 200 both times, so a test that only checked "did it succeed" would have passed this. Comparing bodies shows the server returned another person's data. With longer responses, comparison is how you spot the one field that changed, such as an error message that differs for valid and invalid usernames, which PortSwigger gives as a Comparer use. Why the API returned record 7, and how to stop it, is the subject of [Broken access control](21-03_broken-access-control.md) (Lesson 21.3).

The picture follows the lesson's requests through the proxy: the capture, the edited export and the replay with one change.

![curl, standing in for mpatel's dashboard, sends its requests through mitmdump on port 21200. The first run saves every flow, request and response with the session cookie, to capture.mitm. In a second run with the tamper.py addon, an export asked for 50 rows reaches the app as 5000: portal-export 1.3.0 on port 21201 exports 5000 rows, and 1.4.0 on port 21202 answers rows must be 1 to 100. Replaying the capture with repeat.py changes records/8 to records/7, and 1.3.0 returns dana's record to mpatel's session](assets/21-02-proxy.svg)

### What to change first

Replaying everything with every possible change wastes time. Start with the values the server must decide for itself: object IDs in paths and parameters, user or role names, quantities and prices, state fields such as `status` or `approved`, and any header the server uses to decide trust, like `Origin` in the previous lesson. Change one at a time, keep the rest of the request identical, and compare against the original. Then repeat the same request with a second user's session and with no session at all. Each of those three runs answers a different question: does the server check the value, does it check who's asking, and does it check that anyone is asking.

### Handling what you capture

A capture file holds whatever crossed the proxy: cookies, bearer tokens, form fields, personal data. Treat it like the credentials and data inside it. Keep it in the test folder, don't attach it to a ticket unredacted, and delete it when the work is done. Test only applications you're authorized to test; a proxy makes it very easy to send things the application's owner never expected. Northstar's lab copies are yours; the real portal needs written authorization first.

### Check your understanding

1. The dashboard's row field refuses values over 100. Why does the intercept-and-edit result show that this isn't a control, and what is?
2. The replayed request for record 7 returned status 200, just like the request for record 8. Why compare the bodies and not just the status codes?
3. Name the Burp Suite Community tool and the ZAP feature that correspond to each of intercept, repeat and compare.

## Common mistakes

**Testing only through the user interface.** The form shapes what an honest browser sends. Send the requests the server could receive, not just the ones the page produces.

**Trusting client-side validation.** It improves usability and does nothing for security. Every limit must be checked on the server.

**Judging a replay by its status code.** A 200 can carry someone else's data. Compare bodies.

**Installing a testing CA in your everyday browser.** It lets the proxy, and anyone with its key, read your HTTPS traffic. Use a separate profile or VM.

**Leaving capture files around.** They hold live sessions and data. Store, share and delete them like secrets.

## Try it

This exercise takes about 75 minutes, in seven parts: 30 for Parts 1 to 5 and 45 for Parts 6 and 7, plus the ZAP and Burp installs. Work in `~/m21lab/proxy`. Parts 1 to 5 need `~/m21-venv` with mitmproxy and the files the worked examples made: `portal_app.py`, `show.py`, `lab.sh`, `repeat.py`, `body.py` and `capture.mitm`. If any is missing, rerun the four worked-example blocks in order first; they rewrite their files, so that's safe. Each part's capture file is replaced when you rerun it, so you can run any part twice. Run Part 1 before Part 2, which reads Part 1's file. Without mitmproxy, read each part's captured output and answer from it. Parts 6 and 7 need only `portal_app.py` and `lab.sh`, plus ZAP and Burp on Windows.

**Part 1: Test the lower edge of the row limit**

Purpose: check that 1.4.0's server-side check refuses a value below the range, not only 5000 above it.

Do: start 1.4.0 on port 21202 and replay the original capture against it, with `repeat.py` changing the export's `rows=50` to `rows=0`. Because they're written before the command, `FROM`, `TO` and `PORT` apply to that one command only. What does each replayed request return?

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/proxy && . ./lab.sh
# Start 1.4.0 on port 21202 in the background
python3 portal_app.py 1.4.0 21202 & APP=$!
# Wait until it answers
wait_port 21202
# Replay the original capture to port 21202 with the export's rows=50 changed to rows=0, saving to try1.mitm
FROM='rows=50' TO='rows=0' PORT=21202 ~/m21-venv/bin/mitmdump -q -n -C capture.mitm -s repeat.py -w try1.mitm
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
# Print the replayed flows with their status codes and bodies
~/m21-venv/bin/python3 show.py try1.mitm
```
```text
1. GET 127.0.0.1:21202/api/records/8  cookie=session=sess-FAKE-mpatel-0002  (replayed)
   200 {"owner": "mpatel", "title": "mpatel field notes", "id": 8}
2. GET 127.0.0.1:21202/api/export?dataset=arctic-seq&rows=0  cookie=session=sess-FAKE-mpatel-0002  (replayed)
   400 {"error": "rows must be 1 to 100"}
```

Expected: two flows marked `(replayed)`, both sent to port 21202, the second with `rows=0` in its path. Read each status code and body, then compare with the answer under Check your answers.

If it differs: if `show.py` ends in a traceback mentioning `NoneType` and `status_code`, a replayed request got no response, usually because the app wasn't listening on 21202. Look above it for `port 21202 not ready`, or an `Address already in use` error from `portal_app.py`, which means an old copy is still running: stop it as Before you start describes and rerun the part. If the path still shows `rows=50`, the `FROM` text didn't match: check the quotes.

**Part 2: Count the session tokens in your captures**

Purpose: see how many copies of one session a short test leaves on disk.

Do: print all three capture files with `show.py`, keep only each `cookie=` field with `grep -o` (`[^ ]*` means everything up to the next space), count identical values with `sort | uniq -c`, and let `awk` tidy the spacing. It needs `try1.mitm` from Part 1.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/proxy
# Print every flow of the three captures, cut out each cookie= field (grep -o), count identical values (sort, uniq -c) and tidy the spacing with awk
for f in capture.mitm replayed.mitm try1.mitm; do ~/m21-venv/bin/python3 show.py $f; done | grep -o 'cookie=[^ ]*' | sort | uniq -c | awk '{print $1, $2}'
```
```text
6 cookie=session=sess-FAKE-mpatel-0002
```

Expected: one line, a count followed by the cookie value. That count is the number of stored copies of Maya's session.

If it differs: a `FileNotFoundError` traceback and a lower count mean one of the three files is missing: rerun the replay block or Part 1, then this part.

**Part 3: Find exactly where the limit sits**

Purpose: test the top edge of the range, the largest allowed value and the one just past it.

Do: replay the original capture against 1.4.0 twice more, changing the export's 50 rows to 100 and then to 101, pull out each export body (flow 2) with `body.py`, and compare the two. Where exactly does the limit sit?

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/proxy && . ./lab.sh
# Start 1.4.0 on port 21202 in the background
python3 portal_app.py 1.4.0 21202 & APP=$!
# Wait until it answers
wait_port 21202
# Replay the capture to 1.4.0 with rows=100, the top of the allowed range, saving to edge100.mitm
FROM='rows=50' TO='rows=100' PORT=21202 ~/m21-venv/bin/mitmdump -q -n -C capture.mitm -s repeat.py -w edge100.mitm
# Replay it again with rows=101, one past the top, saving to edge101.mitm
FROM='rows=50' TO='rows=101' PORT=21202 ~/m21-venv/bin/mitmdump -q -n -C capture.mitm -s repeat.py -w edge101.mitm
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
# Save the export answer (flow 2) for rows=100 to edge100.json
~/m21-venv/bin/python3 body.py edge100.mitm 2 > edge100.json
# Save the export answer for rows=101 to edge101.json
~/m21-venv/bin/python3 body.py edge101.mitm 2 > edge101.json
# If both files have content, show how the two answers differ and diff's exit status; otherwise say a file is empty
if test -s edge100.json && test -s edge101.json; then diff edge100.json edge101.json; echo "diff exit status: $?"; else echo 'a body file is empty: run the capture block first'; fi
```
```text
2,5c2
<  "version": "1.4.0",
<  "user": "mpatel",
<  "dataset": "arctic-seq",
<  "rows": 100
---
>  "error": "rows must be 1 to 100"
diff exit status: 1
```

Expected: `diff` lines from `edge100.json` marked `<`, lines from `edge101.json` marked `>`, then `diff exit status: 1`.

If it differs: `diff exit status: 0` with no lines means both replies were the same: open both JSON files and check which rows value each replay sent. `a body file is empty` means a replay got no answer: see Part 1's If it differs.

**Part 4: Decide which versions the record 7 finding covers**

Purpose: before you write a finding, check which versions it affects. NS-412 changed the export; does 1.4.0 still give Maya record 7?

Do: replay the original capture against 1.4.0 with `repeat.py`'s default change, record 8 to record 7, and print the result.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/proxy && . ./lab.sh
# Start 1.4.0 on port 21202 in the background
python3 portal_app.py 1.4.0 21202 & APP=$!
# Wait until it answers
wait_port 21202
# Replay the capture to 1.4.0 with repeat.py's default edit (record 8 becomes record 7), saving to try4.mitm
PORT=21202 ~/m21-venv/bin/mitmdump -q -n -C capture.mitm -s repeat.py -w try4.mitm
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
# Print the replayed flows
~/m21-venv/bin/python3 show.py try4.mitm
```
```text
1. GET 127.0.0.1:21202/api/records/7  cookie=session=sess-FAKE-mpatel-0002  (replayed)
   200 {"owner": "dana", "title": "arctic-seq sample plan", "id": 7}
2. GET 127.0.0.1:21202/api/export?dataset=arctic-seq&rows=50  cookie=session=sess-FAKE-mpatel-0002  (replayed)
   200 {"version": "1.4.0", "user": "mpatel", "dataset": "arctic-seq", "rows": 50}
```

Expected: two flows marked `(replayed)`, sent to port 21202. Read flow 1's status code and `owner`, then decide: does the finding apply to 1.3.0 only, or to 1.4.0 as well? Check the records handler in `portal_app.py` to see why.

If it differs: if flow 1 still shows `records/8`, you exported `FROM` or `TO` in this shell earlier: run `unset FROM TO PORT` and rerun the part. Otherwise see Part 1's If it differs.

**Part 5: Write the finding and the handling note**

Purpose: turn the evidence into something a developer can act on, and decide what happens to the files the test left behind.

Do: list the capture files and JSON bodies the lesson made.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/proxy
# List the capture files and saved bodies this lesson made
ls *.mitm *.json
```
```text
capture.mitm
edge100.json
edge100.mitm
edge101.json
edge101.mitm
mine.json
new.json
old.json
replayed.mitm
theirs.json
try1.mitm
try4.mitm
```

Then write two short pieces in your notes. First, a finding for record 7 in four labeled lines: Request (method, path, whose session), Evidence (status codes and the diff lines from the compare block, plus your Part 4 result), Impact (what a signed-in user can read) and Fix (where the check belongs and how you'd retest it). Second, a handling note for these files: what they contain, where they may be kept, who may see them, and when and how they're deleted.

Expected: your finding names the versions Part 4 showed are affected, and the fix names a server-side check, not the dashboard. Compare both pieces with the model answers.

If it differs: if the listing shows fewer files, a part didn't run; write the note for the files you have. When you've finished, delete the files you listed with `rm` and remove `~/.mitmproxy` as the concept section describes.

**Part 6: Intercept, repeat and compare in ZAP**

Purpose: make the lesson's three moves by hand in ZAP, a free, open-source intercepting proxy with a window, the way you would on a real test. ZAP calls them a breakpoint, the Requester and Diff.

Do: first install ZAP and the Java runtime it needs, as the PC & lab setup page "ZAP" shows. ZAP runs on Windows; the two portal versions run in WSL2, and Windows reaches them on `127.0.0.1` because WSL2 forwards its loopback ports to Windows. The client is `curl.exe`, the curl that ships with Windows. Type `curl.exe`, not `curl`: in Windows PowerShell, `curl` is another name for `Invoke-WebRequest`, which takes different options. ZAP listens on `127.0.0.1:21210`, not its usual 8080, so it can't clash with another lab or with Burp in Part 7. Then:

1. In WSL2, start both versions, and leave this terminal open until the end of Part 7:

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/proxy && . ./lab.sh
# Start 1.3.0 on port 21201 in the background (OLD keeps its process ID)
python3 portal_app.py 1.3.0 21201 & OLD=$!
# Start 1.4.0 on port 21202 in the background (NEW keeps its process ID)
python3 portal_app.py 1.4.0 21202 & NEW=$!
# Wait until both answer
wait_port 21201; wait_port 21202
```

2. Start ZAP with its proxy on loopback port 21210. ZAP's documentation says command-line options work only through `zap.bat`, not the Start menu shortcut, and `zap.bat` finds ZAP's program file from its own folder, so start it from there. In Windows PowerShell:

**Windows PowerShell**

```powershell
# Go to ZAP's install folder (zap.bat starts ZAP's .jar file from this folder)
cd "C:\Program Files\ZAP\Zed Attack Proxy"
# Start ZAP with its proxy on loopback port 21210 only
.\zap.bat -host 127.0.0.1 -port 21210
```

The first time, ZAP asks **Do you want to persist the ZAP Session?** Choose **No, I do not want to persist this session at this moment in time** and click **Start**. Keep **Remember my choice and do not ask me again** ticked if you don't want the question again. When ZAP is ready, the status bar at the bottom says **Main Proxy: 127.0.0.1:21210**. Leave this PowerShell window open: closing it closes ZAP.

3. Send Maya's two requests through ZAP. In a second Windows PowerShell window:

**Windows PowerShell**

```powershell
# Through ZAP (-x), fetch record 8 from 1.4.0 with mpatel's fake session cookie (-H); -s hides the progress meter, -m 120 gives up after two minutes
curl.exe -s -m 120 -x http://127.0.0.1:21210 -H "Cookie: session=sess-FAKE-mpatel-0002" "http://127.0.0.1:21202/api/records/8"
# Through ZAP, ask 1.3.0 for a 50 row export
curl.exe -s -m 120 -x http://127.0.0.1:21210 -H "Cookie: session=sess-FAKE-mpatel-0002" "http://127.0.0.1:21201/api/export?dataset=arctic-seq&rows=50"
```

```text
{"owner": "mpatel", "title": "mpatel field notes", "id": 8}
{"version": "1.3.0", "user": "mpatel", "dataset": "arctic-seq", "rows": 50}
```

Both requests appear in ZAP's **History** tab at the bottom, with **Source** `Proxy` and **Code** `200`.

4. Intercept: in ZAP's toolbar, click the green circle, **Set break on all requests and responses**. It turns red. Run the export line from step 3 again; curl waits. The first time, ZAP says it stays on top of other windows when a breakpoint is hit: click **OK**. The **Break** tab shows the held request, with `rows=50` on its first line. Change `50` to `5000` there, then click **Submit and Continue to Next Breakpoint**, the blue triangle beside the red circle. If ZAP holds the response as well, click it once more. Read what curl prints, then click the red circle to stop breaking.
5. Repeat: in **History**, right-click the `records/8` request and choose **Open in Requester Tab...**. In the **Requester** tab, change `/api/records/8` to `/api/records/7` on the first line and click **Send**. Read the response body on the right. ZAP adds the request to **History** with **Source** `Manual`.
6. Compare: in **History**, click the `rows=50` export, hold Ctrl and click the `rows=5000` export, then right-click and choose **Compare 2 Responses**. Read the lines the **Diff** window highlights, then click **Close**.
7. Close ZAP with **File**, **Exit**. It asks whether to discard the unsaved session: click **OK**.

Expected: in step 4, curl prints `{"version": "1.3.0", "user": "mpatel", "dataset": "arctic-seq", "rows": 5000}`, the same as the worked example's addon. In step 5, the Requester shows `HTTP/1.0 200 OK` and Dana's record 7 for Maya's session. In step 6, the **Diff** window highlights the lines that differ in yellow: the **Date**, **Content-Length** 76 against 78, and the body's `"rows": 50` against `"rows": 5000`. Write down which worked example each step repeats.

If it differs: if PowerShell prints that `java` isn't recognized, or ZAP says its Java is too old, install the Java runtime as the setup page shows and open a new PowerShell window. If ZAP's status bar shows another port, or curl prints nothing at once, ZAP isn't listening on 21210: close it and start it again with step 2's command. If curl prints nothing after two minutes, the request was held in the **Break** tab and timed out: click the red circle, then repeat step 4 and continue sooner. If curl answers `{"error": "not found"}` or can't connect, the WSL2 terminal from step 1 was closed: run step 1 again.

**Part 7: Repeat, compare and intercept in Burp Suite Community**

Purpose: the same three moves in Burp Suite Community Edition, PortSwigger's free edition, in a different order: Repeater for the edge test from Part 3, Comparer for its two answers, and Intercept for the record 7 check from Part 4.

Do: install Burp Suite Community Edition as the PC & lab setup page "Burp Suite Community" shows. Use only the free Community Edition: never start a Professional trial for this course. Keep the WSL2 terminal from Part 6 open with both versions running; if you closed it, run Part 6's step 1 again. Then:

1. Start **Burp Suite** from the Start menu. On the first screen, **Temporary project in memory** is the only choice in Community Edition (project files are Professional only): click **Next**. Leave **Use Burp defaults** selected and click **Start Burp**. Close any welcome tips.
2. Move Burp's proxy off port 8080: click the gear icon at the top right to open **Settings**, which opens at **Tools**, **Proxy**. Under **Proxy listeners**, select the `127.0.0.1:8080` row and click **Edit**. On the **Binding** tab, set **Bind to port** to `21211`, leave **Bind to address** on **Loopback only**, and click **OK**. The row now reads `127.0.0.1:21211` with **Running** ticked. Close **Settings**.
3. Send the 50 row export to 1.4.0 through Burp. In Windows PowerShell:

**Windows PowerShell**

```powershell
# Through Burp (-x) on port 21211, ask 1.4.0 for a 50 row export with mpatel's fake session cookie
curl.exe -s -m 120 -x http://127.0.0.1:21211 -H "Cookie: session=sess-FAKE-mpatel-0002" "http://127.0.0.1:21202/api/export?dataset=arctic-seq&rows=50"
```

```text
{"version": "1.4.0", "user": "mpatel", "dataset": "arctic-seq", "rows": 50}
```

4. Repeat: in the left sidebar, click **Proxy**, then the **HTTP history** tab. Right-click the export request and choose **Send to Repeater**. Click **Repeater** in the sidebar. In the request, change `rows=50` to `rows=100` and click **Send**. Right-click in the response and choose **Send to Comparer**. Change `rows=100` to `rows=101`, click **Send**, and send that response to Comparer too.
5. Compare: click **Comparer** in the sidebar. The two responses are listed at the top; the left and right radio buttons pick which two to compare, and Burp has already picked both. Read the **Text** tab.
6. Intercept: click **Proxy**, then the **Intercept** tab, and click **Intercept off** so it reads **Intercept on**. In PowerShell, request Maya's record 8 from 1.4.0; curl waits:

**Windows PowerShell**

```powershell
# Through Burp, fetch record 8 from 1.4.0; with Intercept on, Burp holds the request until you forward it
curl.exe -s -m 120 -x http://127.0.0.1:21211 -H "Cookie: session=sess-FAKE-mpatel-0002" "http://127.0.0.1:21202/api/records/8"
```

In Burp, the held request appears in the list with an editor below it. Change `/api/records/8` to `/api/records/7` on its first line, click **Forward**, and read what curl prints. Then click **Intercept on** so it reads **Intercept off** again.

7. Close Burp with the **Burp** menu, **Exit**, and click **Exit** when it warns that the temporary project will be lost.

When you've finished, stop both versions in the WSL2 terminal from Part 6:

**Linux**

```bash
# Stop both versions and wait for them to exit
kill $OLD $NEW; wait 2>/dev/null
```

Expected: in step 4, `rows=100` returns `HTTP/1.0 200 OK` with `"rows": 100`, and `rows=101` returns `HTTP/1.0 400 Bad Request` with `"error": "rows must be 1 to 100"`. In step 5, the **Text** tab marks the first response's lines with `-` in red and the second's with `+` in green, and the footer counts `5 differences`, including the status line, **Date**, **Content-Length** 77 against 35, and the body. In step 6, curl prints `{"owner": "dana", "title": "arctic-seq sample plan", "id": 7}`. Compare each result with Parts 3 and 4.

If it differs: if curl prints nothing at once in step 3, the listener isn't on 21211: open **Settings** again and check the row is `127.0.0.1:21211` with **Running** ticked. If step 3's curl waits, **Intercept** is on: click it off, or forward the request. If curl prints nothing after two minutes in step 6, the held request timed out: forward sooner. Burp's own browser and the **Open browser** button aren't needed here; curl is the client.

## Summary

- An intercepting proxy sits between your client and the application so you can record, hold, edit and resend each request.
- Intercept, repeat and compare cover most manual web testing: Burp's Proxy, Repeater and Comparer, ZAP's breakpoints, Requester and Diff, or mitmproxy's addons, replay and a diff. The results are the same whichever tool makes them.
- Client-side validation has no security value. Version 1.3.0 exported 5000 rows when a proxy edited the request; 1.4.0 refused on the server.
- Replaying a captured request with one change found that Maya's session could read Dana's record.
- Compare response bodies, not just status codes.
- HTTPS interception needs the proxy's CA; install it only in a test profile. Capture files hold live sessions and need the same care as credentials.

### Key terms

- **Intercepting proxy:** A proxy a tester runs between their own client and an application to record, hold, edit and resend each request and response.
- **Client-side validation:** A check that runs in the user's browser or app; useful for usability, worthless as a security control because the user controls the client.
- **Request replay:** Sending a recorded request to the server again, usually with one deliberate change, to see how the server handles it.

## Check your answers

1. **The server decided, not the form.** The proxy changed 50 to 5000 after the form, and 1.3.0 accepted it. The control is 1.4.0's server-side check, which refused the same request.
2. **Success isn't the same as correct.** Both requests succeeded, but the bodies show the second returned Dana's record to Maya. Only the content shows the authorization failure.
3. **Proxy intercept, Repeater, Comparer; breakpoints, Requester, Diff.** Burp's Proxy with Intercept on holds requests, Repeater resends edited requests and Comparer highlights differences. In ZAP, breakpoints intercept, the Requester add-on resends and the Diff add-on compares.

**Try it answers.**

1. The real run printed `200` for record 8 and `400 {"error": "rows must be 1 to 100"}` for the export. **The lower bound holds too.** 1.4.0 refuses 0 as well as 5000, and record 8 is Maya's own, so 200 is correct there.
2. The real run printed `6 cookie=session=sess-FAKE-mpatel-0002`. **Every flow stores the session.** Six flows, six copies of the same cookie. A real capture would hold a live token in each.
3. The real run printed the 100-row export from 1.4.0 against `"error": "rows must be 1 to 100"` for 101, and `diff exit status: 1`. **The limit is exactly 100.** The server accepts the largest allowed value and refuses the next one, which is the edge a developer gets wrong by writing `<` instead of `<=`. Together with 0 in Part 1, that's a boundary test: just past each end of the range, and at the top end itself.
4. The real run printed `200 {"owner": "dana", "title": "arctic-seq sample plan", "id": 7}` for flow 1 and the 50-row export from 1.4.0 for flow 2. **The finding covers both versions.** In `portal_app.py` the version check sits only in the export branch; the records handler has no owner check in either version. A finding that said "fixed in 1.4.0" would be wrong.
5. **Request, evidence, impact, fix; contents, place, people, deletion.**

    A model finding:

    - Request: `GET /api/records/7` with `mpatel`'s session cookie, replayed from her own request for record 8.
    - Evidence: status 200 both times; the diff of the bodies shows owner `dana`, title `arctic-seq sample plan` and ID 7 in place of Maya's record; the same result on 1.3.0 and, from Part 4, on 1.4.0.
    - Impact: any signed-in user can read any record by changing the number in the path.
    - Fix: in the records handler on the server, check that the record belongs to the session's user (or that the user is allowed to read it) and refuse otherwise; retest with Maya's session, Dana's session and no session.

    A model handling note: the `.mitm` files hold `mpatel`'s session cookie in every flow (fake here, a live token in a real test) and record contents, including Dana's; the JSON files hold record contents. Keep them in the test folder on the test machine only, share only quoted lines with the cookie value removed, never attach them to a ticket, chat or email, and delete them with `rm` once the finding is written and retested, together with `~/.mitmproxy`.
6. The real run printed `{"version": "1.3.0", "user": "mpatel", "dataset": "arctic-seq", "rows": 5000}` after the edit in the **Break** tab, `HTTP/1.0 200 OK` with `{"owner": "dana", "title": "arctic-seq sample plan", "id": 7}` in the Requester, and a **Diff** with **Content-Length** 76 and 78 and the body's rows 50 and 5000 highlighted. **The same three results by hand.** Step 4 repeats the intercept-and-edit example, step 5 the replay with one change, and step 6 the compare. A tester usually works this way; the addon and scripts in the worked examples do the same thing in a form you can rerun.
7. The real run printed `HTTP/1.0 200 OK` with `"rows": 100` and `HTTP/1.0 400 Bad Request` with `"error": "rows must be 1 to 100"` in Repeater, `5 differences` in Comparer, and `{"owner": "dana", "title": "arctic-seq sample plan", "id": 7}` from curl after the held request was edited and forwarded. **The limit sits at 100, and record 7 leaks on 1.4.0 too.** Repeater and Comparer gave Part 3's boundary result, and Intercept gave Part 4's: the NS-412 fix holds for the export but does nothing for the records handler.

## Sources and further reading

Sources and facts checked as of November 19, 2026; the ZAP, Burp download, Burp settings and Java runtime sources on December 17, 2026.

- PortSwigger, [Burp Suite Community Edition](https://portswigger.net/burp/communitydownload): Proxy and history, Repeater, Decoder, Sequencer and Comparer included; Intruder as a demo.
- PortSwigger, [Intercepting HTTP traffic](https://portswigger.net/burp/documentation/desktop/tools/proxy/intercept-messages), [Burp Repeater](https://portswigger.net/burp/documentation/desktop/tools/repeater) and [Burp Comparer](https://portswigger.net/burp/documentation/desktop/tools/comparer): Intercept on and off, Forward and Drop, editing held requests; modifying and resending in tabs; word and byte comparison.
- ZAP, [Breakpoints](https://www.zaproxy.org/docs/desktop/start/features/breakpoints/), [Requester](https://www.zaproxy.org/docs/desktop/addons/requester/) and [Diff](https://www.zaproxy.org/docs/desktop/addons/diff/): global and custom breakpoints and bypassing client-side validation; manual editing and sending; comparing two requests or responses.
- mitmproxy, [Client-side replay](https://docs.mitmproxy.org/stable/tutorials/client-replay/), [Addons overview](https://docs.mitmproxy.org/stable/addons/overview/) and [About certificates](https://docs.mitmproxy.org/stable/concepts/certificates/): `-w` and `-C`, addons loaded with `-s` and the `request` hook, and the CA files created in `~/.mitmproxy` on first start (`mitmproxy-ca.pem` with the private key, `mitmproxy-ca-cert.pem` and others).
- mitmproxy, [Options](https://docs.mitmproxy.org/stable/concepts/options/): `listen_host` (empty by default, so every interface), `server`, `client_replay` and `save_stream_file`.
- curl, [CURLOPT_NOPROXY explained](https://curl.se/libcurl/c/CURLOPT_NOPROXY.html): an empty no-proxy list enables the proxy for all host names, even if `NO_PROXY` is set; curl's `--noproxy` option sets it.
- PortSwigger, [Burp Suite releases](https://portswigger.net/burp/releases): Professional and Community release notes, each labeled Stable or Early Adopter.
- PortSwigger, [Download and install](https://portswigger.net/burp/documentation/desktop/getting-started/download-and-install) and [Proxy settings](https://portswigger.net/burp/documentation/desktop/settings/tools/proxy): one installer for both editions; the default listener on loopback port 8080, and **Bind to port** and **Bind to address** when you edit a listener.
- ZAP, [Download](https://www.zaproxy.org/download/), [Command line](https://www.zaproxy.org/docs/desktop/cmdline/) and [Break tab](https://www.zaproxy.org/docs/desktop/ui/tabs/break/): Java 17 or later needed for the Windows installer; `-host` and `-port`, and command-line options used only by `zap.bat`, not `zap.exe`; editing a held message and the step, continue and drop buttons.
- Eclipse Adoptium, [Installation on Windows](https://adoptium.net/installation/windows/): the Temurin MSI installer and its option to add Java to the PATH.

---

Previous: [The browser security model](21-01_browser-security.md) (Lesson 21.1)

[Module 21 overview](00_Module_overview.md)

Next: [Broken access control](21-03_broken-access-control.md) (Lesson 21.3)

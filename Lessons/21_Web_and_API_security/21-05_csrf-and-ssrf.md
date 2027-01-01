# Lesson 21.5: CSRF and SSRF

Module 21: Web and API security · about 85 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

On August 2, 2019, KrebsOnSecurity explained how an intruder had stolen more than 100 million consumer credit applications from Capital One's cloud account. A misconfigured web application firewall (a filter that sits in front of web applications and inspects their HTTP traffic), ModSecurity running with Apache, could be made to send requests on the intruder's behalf. Those requests went to the cloud provider's metadata service, an internal address that hands a server its own temporary credentials. The credentials it returned had far more permissions than the firewall needed, so the intruder could list and read the company's storage buckets, the containers that hold files in Amazon's cloud storage. Amazon's statement put the cause on the firewall's misconfiguration. A Cloudflare security manager quoted in the article said this class of attack, server-side request forgery, had become the most serious vulnerability facing organizations in public clouds.

The request that mattered came from a trusted server, not from the intruder's computer. Its mirror image works in the browser: a request that comes from a trusted user's browser, with their cookies, but that the user never meant to send. Northstar's portal has both shapes: a settings page that changes who a dataset is shared with, and a new import feature that fetches data from a URL. This lesson forges a request of each kind against lab copies, then shows the fixes holding.

## Before you start

- Recall that the same-origin policy blocks reads, not requests, from [The browser security model](21-01_browser-security.md) (Lesson 21.1), and cookies and sessions from [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3).
- Recall forward proxies, which also fetch URLs on someone else's behalf, from [Proxies and load balancers](../06_Network_defenses/06-02_proxies.md) (Lesson 6.2), and network segmentation from [Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and curl. Blocks 1 and 2 also need `~/m21-venv` with Selenium, plus geckodriver and Firefox ESR, set up once with the commands in the Before you start of [The browser security model](21-01_browser-security.md) (Lesson 21.1). The venv and pip steps there change only your home folder but need internet; the Firefox ESR install changes the system and needs sudo, so do it only in WSL2 or the lab guest.

    Blocks 1 and 2 use `~/m21-venv/bin/python3` when it exists and plain `python3` otherwise. If you can't install the tools, still run block 1 (this lesson has four worked examples with one block each, so "block 1" to "block 4" mean them in order): its heredoc creates `csrf_lab.py`, which Part 1 of Try it needs, and the run then prints one line naming what's missing (Selenium, Firefox ESR or geckodriver) instead of a result. Read the captured outputs under blocks 1 and 2 instead.

    Blocks 3 and 4 and every Try it part need only Python and curl, and nothing in this lesson itself needs root.

    Tested on Kali Rolling with Firefox ESR 140.11, Python 3.13.12 and curl 8.20.0, and re-run on Ubuntu 24.04 under WSL2 with Firefox ESR 153.6.0esr, Selenium 4.52.0, geckodriver 0.37.1, Python 3.12.3 and curl 8.5.0 on November 13, 2026.

The settings page, import service, internal service, partner site, session and tokens are made up and labeled `FAKE`. The address `outsider@account-verify.example` reuses the lookalike domain from Northstar's phishing incident. The CSRF runs use a real browser: Firefox ESR headless through Selenium and geckodriver. The SSRF runs use Python's `urllib` and curl. Every server listens on `127.0.0.1` only, the "internal" service is a loopback port in your own lab, and every app stops when its block ends. Work in `~/m21lab/forgery`.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain how a cross-site request forgery uses the victim's own cookies, and show it in a real browser.
- Defend a state-changing request with an anti-CSRF token, with `SameSite` cookies as a second layer.
- Explain how server-side request forgery turns a URL-fetching feature into access to internal services.
- Show why a blocklist of addresses fails, and build an allowlist that also refuses redirects.

## CSRF and SSRF

### The problem

Two features worry Jordan Lee (`jlee`). On the settings page, Dana (`dana`) can share her `arctic-seq` dataset with another researcher by email address. The import feature lets a researcher paste a partner's URL; the portal's server downloads the data. Both act with authority the requester borrows: Dana's session in the first case, the portal server's network position in the second.

### Forging a request from the user's browser

**Cross-site request forgery (CSRF)** is an attack where a page on another site makes the victim's browser send a state-changing request to an application where the victim is signed in, so the browser attaches the victim's cookies and the application treats the request as theirs. [The browser security model](21-01_browser-security.md) (Lesson 21.1) showed why this works: the same-origin policy stops a page reading another origin's response, but the request is still sent and processed. A form that posts to another site is an ordinary cross-origin write, allowed since the web began.

A site, for cookies, isn't the same as an origin. MDN defines a site by its registrable domain: the part of a host name someone can register, a public suffix such as `.com` or `.co.uk` plus the label just before it, so `example.com` in `www.example.com`. Its examples ignore the port. Chrome and Edge also compare the scheme for `SameSite` cookies, so `http://` and `https://` pages on one domain are different sites there; Firefox and Safari don't by default. The lab is all `http`, so that doesn't change its results. An IP address has no registrable domain, so the HTML standard makes the address itself the site. So `127.0.0.1:21501` and `127.0.0.1:21503` are different origins but the same site, while `localhost:21503` is a different site from `127.0.0.1:21501`. The lab uses `localhost` for the other site so the browser treats it as genuinely cross-site. The rule cuts the other way in real deployments: `blog.example.com` and `portal.example.com` are the same site, so `SameSite` does nothing against a forged request from a sibling subdomain.

### Worked example: a forged share in Firefox

`csrf_lab.py` runs the settings page on `127.0.0.1:21501` and another site on `localhost:21503`. That other site's page contains a hidden form that posts `share_with=outsider@account-verify.example` to the settings page and submits itself. Firefox signs Dana in, then opens the other site, as she might open a link in an email. The settings page logs what it received. Mode `none` has no defense.

**Linux**

```bash
# Make the lab folder for this lesson and move into it
mkdir -p ~/m21lab/forgery && cd ~/m21lab/forgery
# Write csrf_lab.py: a made-up settings page and an attacker page, then a headless Firefox that logs in and visits the attacker page, in mode none, samesite or token
cat > csrf_lab.py <<'PY'
"""Teaching lab: cross-site request forgery against a made-up settings page, in a real headless Firefox.
MODE: none, samesite (session cookie SameSite=Lax) or token (anti-CSRF token). Loopback only, fake session."""
import http.server, os, secrets, shutil, sys, threading, time
from urllib.parse import parse_qs

MODE = sys.argv[1]
APP = 'http://127.0.0.1:21501'      # Northstar's settings page
OTHER = 'http://localhost:21503'    # another site: a different host name is a different site
SESSION = 'sess-FAKE-dana-0001'
TOKEN = secrets.token_hex(16)       # this session's anti-CSRF token (never printed)
log = []

class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def page(self, code, body, cookie=None):
        self.send_response(code)
        self.send_header('Content-Type', 'text/html')
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.end_headers()
        self.wfile.write(body.encode())
    def do_GET(self):
        if self.path == '/login':
            extra = '; SameSite=Lax' if MODE == 'samesite' else ''
            return self.page(200, 'signed in', 'session=%s; Path=/; HttpOnly%s' % (SESSION, extra))
        if self.path == '/settings':
            hidden = '<input type="hidden" name="csrf" value="%s">' % TOKEN if MODE == 'token' else ''
            return self.page(200, '<form method="post" action="/settings/share">%s'
                                  '<input name="share_with"><button>Share</button></form>' % hidden)
        self.send_error(404)
    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
        who = form.get('share_with', ['?'])[0]
        if self.headers.get('Cookie') != 'session=' + SESSION:
            log.append('REFUSED share with %s: no session cookie arrived' % who)
            return self.page(401, 'sign in')
        if MODE == 'token' and form.get('csrf', [''])[0] != TOKEN:
            log.append('REFUSED share with %s: missing or wrong anti-CSRF token' % who)
            return self.page(403, 'forbidden')
        log.append('CHANGED dana now shares arctic-seq with %s' % who)
        self.page(200, 'saved')

FORGED = ('<form id="f" method="post" action="%s/settings/share">'
          '<input name="share_with" value="outsider@account-verify.example"></form>'
          '<script>document.getElementById("f").submit()</script>' % APP).encode()

class Other(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(FORGED)

servers = [http.server.ThreadingHTTPServer(('127.0.0.1', port), h) for port, h in ((21501, App), (21503, Other))]
for s in servers:
    threading.Thread(target=s.serve_forever, daemon=True).start()
if sys.argv[2:] == ['serve']:                 # servers only, for curl; stop with kill
    time.sleep(60)
    sys.exit()
try:                                     # imported here, so 'serve' needs only Python
    from selenium import webdriver
    from selenium.webdriver.firefox.service import Service
except ImportError:
    print('mode %s: Selenium not found for this Python; set up ~/m21-venv as in Lesson 21.1, or read the captured output' % MODE)
    sys.exit(1)
# Set FIREFOX or GECKODRIVER to override; otherwise use PATH, then the venv's bin folder.
FIREFOX = os.environ.get('FIREFOX') or shutil.which('firefox-esr') or '/usr/bin/firefox-esr'
GECKO = (os.environ.get('GECKODRIVER') or shutil.which('geckodriver')
         or os.path.join(os.path.dirname(sys.executable), 'geckodriver'))
for name, path in (('Firefox ESR', FIREFOX), ('geckodriver', GECKO)):
    if not os.path.exists(path):
        print('mode %s: %s not found; install it as in Lesson 21.1, or read the captured output' % (MODE, name))
        sys.exit(1)
opts = webdriver.FirefoxOptions()
opts.add_argument('-headless')
opts.binary_location = FIREFOX
browser = webdriver.Firefox(options=opts, service=Service(GECKO, log_output='/dev/null'))
try:
    browser.set_page_load_timeout(15)
    browser.get(APP + '/login')        # dana signs in to the portal
    browser.get(OTHER + '/')           # later, she opens a page on another site
    for _ in range(50):
        if log:
            break
        time.sleep(0.2)
finally:
    browser.quit()
    for s in servers:
        s.shutdown()
print('mode %s:' % MODE)
for line in log or ['no request reached the settings page']:
    print('  ' + line)
PY
# Use the venv's Python if it exists (it has Selenium), otherwise plain python3
RUN=~/m21-venv/bin/python3; [ -x "$RUN" ] || RUN=python3
# Run the forgery with no defense
"$RUN" csrf_lab.py none
```
```text
mode none:
  CHANGED dana now shares arctic-seq with outsider@account-verify.example
```

Dana never saw the settings page. Her browser sent the forged form with her session cookie, and the portal shared her dataset with an outside address. Nothing in the request looked forged: same cookie, valid form fields, a normal POST.

### Two defenses

An **Anti-CSRF token** is an unpredictable value the server ties to the user's session and puts in its own forms, and requires back with every state-changing request; a page on another site can't read it, so it can't include it. This is OWASP's synchronizer token pattern: the server generates the token, checks each state-changing request against it, and doesn't send it in a cookie, since the browser would attach a cookie to forged requests too. In the lab's `token` mode, the settings form carries a hidden `csrf` field, and the server refuses a post whose `csrf` value is missing or wrong. The value comes from `secrets.token_hex(16)`: 16 bytes from a CSPRNG ([Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3)) written as 32 hex characters. The lab cuts two corners you shouldn't copy. It has one fake session, so it makes one token per run; a real app stores a token in each user's server-side session. And it compares with `!=`; real code should use a constant-time comparison such as `hmac.compare_digest` ([Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1)).

The **SameSite attribute** is a cookie attribute that tells the browser whether to send the cookie on requests that come from other sites. `Strict` never sends it. `Lax` sends it only on top-level navigations that use a safe method, one that only reads, such as GET. `None` always sends it and requires `Secure`. A top-level navigation is a request that changes the URL in the address bar, such as following a link or submitting a form; images, scripts, `fetch()` calls and frames don't count.

With `SameSite=Lax`, the forged POST arrives without the session. MDN's compatibility data shows that Chrome and Edge apply `Lax` when no `SameSite` is set, while Firefox does so only behind a preference and Safari doesn't. That default is a more permissive `Lax` that still sends cookies on POST requests for two minutes after they're set. Don't rely on a default you didn't choose; the Firefox ESR in block 1 sent the cookie because the app didn't set the attribute.

OWASP's CSRF cheat sheet calls `SameSite` defense in depth that doesn't replace a proper CSRF defense, and adds a rule that makes both work: never change state with GET, since `Lax` allows cross-site GET navigations. The cheat sheet also lists double-submit cookies for apps that keep no session state on the server, checking the `Sec-Fetch-Site` request header (Fetch Metadata), which modern browsers set to say whether a request came from the same site, and verifying the `Origin` header. The lab shows only the token.

### Worked example: the forged share, defended

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/forgery
# Use the venv's Python if it exists, otherwise plain python3
RUN=~/m21-venv/bin/python3; [ -x "$RUN" ] || RUN=python3
# Run it with the session cookie set to SameSite=Lax
"$RUN" csrf_lab.py samesite
# Run it with an anti-CSRF token on the form
"$RUN" csrf_lab.py token
```
```text
mode samesite:
  REFUSED share with outsider@account-verify.example: no session cookie arrived
mode token:
  REFUSED share with outsider@account-verify.example: missing or wrong anti-CSRF token
```

With `SameSite=Lax`, the request reached the server with no session cookie, so the server refused it as unauthenticated. With the token, the cookie arrived, but the forged form had no valid token, so the server refused it as forged. Either stopped this attack. Use the token as the defense and `SameSite` as the second layer: the token doesn't depend on browser behavior, and an XSS flaw on the same site defeats both, which is one more reason [Cross-site scripting](21-04_xss.md) (Lesson 21.4) matters.

### Forging a request from the server

**Server-side request forgery (SSRF)** is a flaw where an application fetches a URL that a user supplies, so an attacker makes the server send requests to destinations the attacker can't reach directly, such as internal services or a cloud metadata endpoint. The server is the confused party: it has network access the user doesn't, and internal services often trust requests that come from it. OWASP's 2025 list rolled SSRF into A01 Broken Access Control.

The lab's `ssrf_app.py` runs three services in one process: the import service on 21511, an internal admin service on 21512 that returns a fake token, and a stand-in for a partner's data site on 21513, which also has a `/redirect` path that sends the client to the internal service. In real life the partner would be on the internet and the internal service unreachable from it. In the lab, all three are loopback ports, so nothing leaves your computer.

### Worked example: import anything

Mode `open` fetches whatever URL it's given and returns the first 200 bytes. In `fetch`, `ProxyHandler({})` tells `urllib` to ignore any proxy set in your environment, so requests go straight to loopback. `lab.sh` holds two shell functions. `wait_port` tries to open a TCP connection to a port up to 50 times, 0.2 seconds apart, and prints `port N not ready` if it never opens. `import_url` prints the URL padded to 34 characters, then asks the import service to fetch it: `-G --data-urlencode` puts the URL, percent-encoded, in the query string, `-s` hides curl's progress, `-m 5` gives up after 5 seconds and `--noproxy '*'` ignores any proxy. `. ./lab.sh` loads the functions into your current shell. `python3 ssrf_app.py open &` starts the app in the background, `$!` is its process ID, and `kill $APP; wait` stops it and waits for it to exit.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/forgery
# Write ssrf_app.py: an import service that fetches a URL on the server, an internal-only service and a stand-in partner site, in mode open, blocklist or allowlist
cat > ssrf_app.py <<'PY'
"""Teaching lab: Northstar's dataset import fetches a URL on the server. Loopback only, made-up data.
Ports: 21511 import service, 21512 an internal-only service, 21513 a stand-in for a partner's data site.
MODE: open (fetch anything), blocklist (refuse two loopback names) or allowlist (one approved source, no redirects)."""
import http.server, sys, threading, urllib.error, urllib.request
from urllib.parse import urlsplit, parse_qs
MODE = sys.argv[1]
ALLOWED = {('http', '127.0.0.1', 21513)}           # the partner stand-in; real code would list https origins

class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None                                  # a redirect becomes an error instead of a new request

def fetch(url):
    if MODE == 'blocklist' and ('127.0.0.1' in url or 'localhost' in url):
        raise ValueError('blocked address')
    handlers = [urllib.request.ProxyHandler({})]
    if MODE == 'allowlist':
        u = urlsplit(url)
        if (u.scheme, u.hostname, u.port) not in ALLOWED:
            raise ValueError('not an approved source')
        handlers.append(NoRedirects)
    return urllib.request.build_opener(*handlers).open(url, timeout=3).read(200).decode()

def handler(routes):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            code, headers, body = routes(self)
            self.send_response(code)
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body.encode())
    return H

def importer(req):
    url = parse_qs(urlsplit(req.path).query).get('url', [''])[0]
    try:
        return 200, {}, 'imported: %s\n' % fetch(url).strip()
    except ValueError as e:
        return 400, {}, 'refused: %s\n' % e
    except (urllib.error.URLError, OSError) as e:
        return 502, {}, 'fetch failed: %s\n' % e

def internal(req):
    return 200, {}, '{"service": "internal admin (made up)", "token": "FAKE-internal-0001"}'

def partner(req):
    if req.path == '/redirect':
        return 302, {'Location': 'http://127.0.0.1:21512/'}, ''
    return 200, {}, 'sample rows: 3 (made-up partner data)'

for port, routes in ((21511, importer), (21512, internal), (21513, partner)):
    s = http.server.ThreadingHTTPServer(('127.0.0.1', port), handler(routes))
    threading.Thread(target=s.serve_forever, daemon=True).start()
threading.Event().wait(120)                         # stop with kill; ends by itself after two minutes
PY
# Write lab.sh: wait_port, and import_url, which prints the URL and asks the import service on 21511 to fetch it
cat > lab.sh <<'SH'
# Helpers for this lesson: everything on 127.0.0.1.
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
import_url() { printf '%-34s ' "$1"; curl --noproxy '*' -s -m 5 -G --data-urlencode "url=$1" http://127.0.0.1:21511/import; }
SH
# Load the helpers into this shell
. ./lab.sh
# Start the three services in open mode in the background; APP=$! keeps the process ID
python3 ssrf_app.py open & APP=$!
# Wait until the import service and the partner site answer
wait_port 21511; wait_port 21513
# Import the partner's data, the intended use
import_url http://127.0.0.1:21513/data
# Ask the import service to fetch the internal-only service
import_url http://127.0.0.1:21512/
# Import a partner URL that redirects somewhere else
import_url http://127.0.0.1:21513/redirect
# Stop the services and wait for them to exit
kill $APP; wait 2>/dev/null
```
```text
http://127.0.0.1:21513/data        imported: sample rows: 3 (made-up partner data)
http://127.0.0.1:21512/            imported: {"service": "internal admin (made up)", "token": "FAKE-internal-0001"}
http://127.0.0.1:21513/redirect    imported: {"service": "internal admin (made up)", "token": "FAKE-internal-0001"}
```

The partner import works. So does the internal one: the import service handed back the internal service's token, which a researcher outside the server could never have reached. The third line is subtler: the URL pointed at the partner, which redirected to the internal service, and `urllib` followed. Checking the URL a user typed isn't enough if the server follows wherever that URL leads.

### Worked example: blocklist versus allowlist

Mode `blocklist` refuses URLs containing `127.0.0.1` or `localhost`. Mode `allowlist` accepts only one approved scheme, host and port, and turns redirects into errors. The block tries the internal service three ways, then the partner's data and its redirect.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/forgery && . ./lab.sh
# For each of the two defended modes:
for mode in blocklist allowlist; do
  # Print which mode this is
  echo "--- mode $mode"
  # Start the services in that mode in the background
  python3 ssrf_app.py $mode & APP=$!
  # Wait until the import service and the partner site answer
  wait_port 21511; wait_port 21513
  # Try the internal service written three ways (127.0.0.1, 127.1, 2130706433 as one number), the partner data and the redirect:
  for url in http://127.0.0.1:21512/ http://127.1:21512/ http://2130706433:21512/ \
             http://127.0.0.1:21513/data http://127.0.0.1:21513/redirect; do
    # ask the import service to fetch it
    import_url $url
  done
  # Stop the services and wait for them to exit
  kill $APP; wait 2>/dev/null
done
```
```text
--- mode blocklist
http://127.0.0.1:21512/            refused: blocked address
http://127.1:21512/                imported: {"service": "internal admin (made up)", "token": "FAKE-internal-0001"}
http://2130706433:21512/           imported: {"service": "internal admin (made up)", "token": "FAKE-internal-0001"}
http://127.0.0.1:21513/data        refused: blocked address
http://127.0.0.1:21513/redirect    refused: blocked address
--- mode allowlist
http://127.0.0.1:21512/            refused: not an approved source
http://127.1:21512/                refused: not an approved source
http://2130706433:21512/           refused: not an approved source
http://127.0.0.1:21513/data        imported: sample rows: 3 (made-up partner data)
http://127.0.0.1:21513/redirect    fetch failed: HTTP Error 302: Found
```

The blocklist caught the obvious spelling and nothing else. `127.1` and `2130706433` both mean 127.0.0.1 to the C library's address parser, which `urllib` relies on when it connects, and both returned the internal token. In `127.1` the last number fills every byte after the first. `2130706433` is the whole 32-bit address as one decimal number: 127 x 16,777,216 + 1, the form OWASP calls dword. The OWASP SSRF cheat sheet warns about exactly this: it rates IP validators by whether hex, octal, dword and mixed encodings bypass them, and says deny-lists are bypass-prone. The blocklist also blocked the legitimate partner, only because the lab's partner stand-in happens to be on loopback too.

The allowlist refused every internal spelling, because it compares the parsed scheme, host and port with the approved source rather than searching for forbidden text. It imported the partner's data, and turned the partner's redirect into `HTTP Error 302: Found` instead of following it. `urllib`'s default opener follows redirects and also opens `file://` URLs. `NoRedirects` replaces its redirect step: its `redirect_request` returns `None` instead of a new request, so `urllib` raises the 302 as an error, which the importer reports as `fetch failed`. That's the OWASP pattern: allow known destinations, disable redirects.

A production allowlist needs two more things this lab can't show on loopback. When an allowed host name is resolved, check the resulting address against the networks the application may reach, and connect to that checked address, because a second DNS lookup can return a different one, which is the DNS rebinding trick. And put the import service on a network segment that can't reach internal administration services or the metadata endpoint at all, so a missed check isn't fatal. On AWS, OWASP also recommends moving to IMDSv2, the metadata service version that answers only requests carrying a session token the client first gets with a PUT request; Module 23 covers metadata services. When the destinations can't be known in advance, OWASP's fallback is to resolve the name and refuse internal address ranges, never to search the URL text.

The picture sets the two forged request paths side by side, with each defense's result from the worked examples.

![Two forged request paths from the lesson's labs. CSRF: dana signs in to the settings page on 127.0.0.1:21501, then opens a page on localhost:21503 whose hidden form posts share_with=outsider@account-verify.example. Her own browser sends it. With no defense the share changes; with SameSite=Lax the cookie stays home and the server refuses an unauthenticated request; with the anti-CSRF token the cookie arrives but the token doesn't, and the server refuses it as forged. SSRF: the import service on 21511 fetches a URL for the user, reaching the internal service on 21512 directly and through the partner's redirect. The blocklist misses 127.1 and 2130706433; the allowlist refuses both and turns the redirect into an error](assets/21-05-forgery.svg)

### Check your understanding

1. The forged share in block 1 carried a valid session cookie and valid form fields. Explain to a developer what the server could have checked that the attacker's page couldn't supply.
2. Why did `SameSite=Lax` stop the forged POST, and why isn't it enough on its own?
3. The blocklist refused `127.0.0.1` but imported from `2130706433`. Why does the allowlist's comparison not have this weakness, and why must it also refuse redirects?

## Common mistakes

**Changing state with GET.** `SameSite=Lax` allows cross-site GET navigations, and links are easy to forge. State changes need POST and a token.

**Putting the CSRF token in a cookie only.** The browser attaches cookies to forged requests. The server must compare against a value the page sends in the request body or a header.

**Relying on the browser's default SameSite.** Defaults differ by browser and version. Set the attribute yourself, and still use tokens.

**Blocking bad addresses instead of allowing good ones.** Address parsers accept many spellings of the same address. Compare parsed values with an allowlist.

**Following redirects in a server-side fetch.** An approved host can send the fetch anywhere. Disable redirects or check each hop.

## Try it

This exercise takes about 25 minutes. Work in `~/m21lab/forgery` for every part. Parts 1 to 3 reuse files from the worked examples: `csrf_lab.py` from block 1, and `ssrf_app.py` and `lab.sh` from block 3. If `ls` doesn't show all three, rerun blocks 1 and 3; block 1's heredoc creates `csrf_lab.py` even if its Firefox run then stops. Every part needs only Python and curl and talks only to 127.0.0.1. A proxy set in your environment changes nothing: `curl --noproxy '*'` and the app's `ProxyHandler({})` both ignore it.

**Part 1: Send the forged share without a browser**

Purpose: show that the token check refuses any request without the token, even one carrying a valid session cookie.

Do: the `serve` argument starts only the two servers, with plain `python3`, and stops them after 60 seconds; no browser or venv is needed. In the `curl` line, `-H` sends Dana's fake cookie, `--data-urlencode` sends `share_with` as a POST form field, and `-w ' HTTP %{http_code}\n'` prints the status code after the response body.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/forgery && . ./lab.sh
# Start only the two servers in token mode (no browser), in the background
python3 csrf_lab.py token serve & APP=$!
# Wait until the settings page answers
wait_port 21501
# POST a share request with dana's valid cookie but no token (-H sends the cookie, --data-urlencode the form field); -w prints the status
curl --noproxy '*' -s -m 5 -w ' HTTP %{http_code}\n' -H 'Cookie: session=sess-FAKE-dana-0001' \
     --data-urlencode 'share_with=outsider@account-verify.example' http://127.0.0.1:21501/settings/share
# Stop the servers and wait for them to exit
kill $APP; wait 2>/dev/null
```
```text
forbidden HTTP 403
```

Expected: one line, the body `forbidden` and then `HTTP 403`. The cookie matched, so the request got past the session check, and the server refused it for the missing token.

If it differs: `sign in HTTP 401` means the cookie didn't match: the app compares the whole `Cookie` header with `session=sess-FAKE-dana-0001`, so retype it. `port 21501 not ready` with an `Address already in use` traceback means an earlier copy is still running: wait a minute for it to stop by itself, then rerun the block. `No such file or directory` for `csrf_lab.py` means block 1 hasn't run in this folder: run it.

**Part 2: Fetch a local file through the import service**

Purpose: see that an open URL fetcher reads more than web pages, and that the allowlist's scheme check stops it.

Do: the block writes a made-up marker file, then asks the import service in `open` and `allowlist` modes to fetch it with a `file://` URL, the scheme for a file on the computer itself. `sed "s#$HOME#~#"` swaps your home folder's path for `~`, so the output doesn't show your user name. Running the block twice is safe: `>` rewrites the marker file.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/forgery && . ./lab.sh
# Write a made-up marker file to stand for a file on the server
echo 'internal-only marker (made up)' > marker.txt
# For the open mode and the allowlist mode:
for mode in open allowlist; do
  # Start the services in that mode in the background
  python3 ssrf_app.py $mode & APP=$!
  # Wait until the import service answers
  wait_port 21511
  # Print the mode, then ask the service to fetch the marker with a file:// URL; sed shows your home folder as ~
  echo "--- mode $mode"; import_url "file://$HOME/m21lab/forgery/marker.txt" | sed "s#$HOME#~#"
  # Stop the services and wait for them to exit
  kill $APP; wait 2>/dev/null
done
```
```text
--- mode open
file://~/m21lab/forgery/marker.txt imported: internal-only marker (made up)
--- mode allowlist
file://~/m21lab/forgery/marker.txt refused: not an approved source
```

Expected: in `open` mode, `imported:` and the marker file's text; in `allowlist` mode, `refused: not an approved source`. The column after the URL is uneven because `import_url` padded the full path before `sed` shortened it.

If it differs: a `fetch failed` line in `open` mode means the file wasn't found: check that you ran the whole block from `~/m21lab/forgery`. `port 21511 not ready` means an earlier `ssrf_app.py` is still running: it stops by itself within two minutes.

**Part 3: Test how exact the allowlist is**

Purpose: check that the allowlist compares the host exactly, so another name for the same service doesn't pass.

Do: in `allowlist` mode, import the partner's data twice, once by `127.0.0.1` and once by `localhost`.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/forgery && . ./lab.sh
# Start the services in allowlist mode in the background
python3 ssrf_app.py allowlist & APP=$!
# Wait until the import service and the partner site answer
wait_port 21511; wait_port 21513
# Import the partner's data by the approved address
import_url http://127.0.0.1:21513/data
# Import the same data by another name, localhost
import_url http://localhost:21513/data
# Stop the services and wait for them to exit
kill $APP; wait 2>/dev/null
```
```text
http://127.0.0.1:21513/data        imported: sample rows: 3 (made-up partner data)
http://localhost:21513/data        refused: not an approved source
```

Expected: `imported` for `127.0.0.1` and `refused: not an approved source` for `localhost`.

If it differs: if the `localhost` line is imported, your `ssrf_app.py` isn't the one from block 3: rerun block 3 to rewrite it, then this block.

**Part 4: Write the fix recommendation for the import feature**

Purpose: practice the analyst's write-up: turn the lab's evidence into a fix a developer can build, naming each layer and why it's needed.

Do: the block creates a skeleton note, `import-fix.txt`, only if it doesn't exist yet, so rerunning it won't erase your work, and prints it. Open it with `nano import-fix.txt` (save with Ctrl+O and Enter, quit with Ctrl+X) and fill in each heading in a sentence or two. Assume the real partner serves its data at `https://data.partner.example/`. Use lines from blocks 3 and 4 and Parts 2 and 3 as evidence. Under the fix heading, name five layers and, for each, the lab line it would have stopped: the exact allowlist entry, the allowed scheme, redirects, the resolved address and the network. To start over, run `rm import-fix.txt` and rerun the block.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/forgery
# Write the skeleton note import-fix.txt only if it doesn't exist yet, so a rerun keeps your work
[ -e import-fix.txt ] || cat > import-fix.txt <<'TXT'
Finding: the dataset import fetches any URL on the server (SSRF)
Request:
Evidence:
Impact:
Fix, layer by layer:
Re-test:
TXT
# Print the note
cat import-fix.txt
```
```text
Finding: the dataset import fetches any URL on the server (SSRF)
Request:
Evidence:
Impact:
Fix, layer by layer:
Re-test:
```

Expected: the block prints the six headings. Your finished note names one exact allowlist entry, refuses every scheme but `https` and every redirect, checks the resolved address, puts the service on a segment that can't reach internal services, and gives a re-test that reuses the lab's URLs. Compare it with the model note under Check your answers.

If it differs: if your note says to block `127.0.0.1`, rethink it: block 4 showed two other spellings getting through. If a layer has no reason next to it, add the lab line it answers.

## Summary

- CSRF makes a victim's browser send a state-changing request with their cookies. In Firefox, a page on another site shared Dana's dataset with an outsider.
- An anti-CSRF token tied to the session stops forged requests because another site can't read it. `SameSite` cookies are a second layer, and GET must never change state.
- SSRF makes a server fetch URLs for an attacker, reaching internal services and metadata endpoints with the server's network position.
- Blocklists fail: `127.1` and `2130706433` reached the internal service.
- Allow known destinations by comparing parsed values, refuse redirects, check resolved addresses, and segment the network so a missed check isn't fatal.
- A URL fetcher reads more than HTTP: `urllib` also opened a local `file://` URL.

### Key terms

- **Cross-site request forgery (CSRF):** An attack where a page on another site makes the victim's browser send a state-changing request, with the victim's cookies, to an application where they're signed in.
- **Anti-CSRF token:** An unpredictable value tied to the user's session that the server puts in its forms and requires with every state-changing request.
- **SameSite attribute:** A cookie attribute that tells the browser whether to send the cookie on requests from other sites: `Strict`, `Lax` or `None`.
- **Server-side request forgery (SSRF):** A flaw where an application fetches a user-supplied URL, letting an attacker make the server send requests to destinations the attacker can't reach directly.

## Check your answers

1. **An anti-CSRF token from its own form.** The server could require a value it put in its own settings form. The other site's page can't read that form, because the same-origin policy blocks the read, so it can't include the value.
2. **The browser left the cookie out.** A cross-site POST isn't a safe top-level navigation, so a `Lax` cookie wasn't sent and the server saw no session. It isn't enough alone because browser behavior and defaults vary, GET requests still carry `Lax` cookies, and requests from the same site, including from an XSS flaw, aren't cross-site at all.
3. **It compares meaning, not text.** The allowlist parses the URL and compares the scheme, host and port with approved values, so any spelling that isn't the approved host fails. It must refuse redirects because an approved host can redirect the fetch to an internal address after the check, as the partner's `/redirect` did.

**Try it answers.**

1. The real run printed `forbidden HTTP 403`. **The token isn't only for browsers.** Any request without the session's token is refused, whether it comes from a forged page, a script or curl, even with a valid cookie.
2. The real run printed `imported: internal-only marker (made up)` in `open` mode and `refused: not an approved source` in `allowlist` mode. **URL fetchers speak more than HTTP.** `urllib` opens `file://` URLs by default, so an open import feature can read files on the server. The allowlist refused it because the scheme isn't approved.
3. The real run printed `imported` for `127.0.0.1` and `refused: not an approved source` for `localhost`. **Exact means exact.** `localhost` reaches the same service, but it isn't the approved host. Allowlists should be strict and list each real source.
4. **Each layer stops a different line of the lab.**

    A model note.

    - Request: `GET /import?url=http://127.0.0.1:21512/` to the import service.
    - Evidence: in `open` mode the import returned the internal service's `FAKE-internal-0001` token, directly and through the partner's `/redirect`, and read `marker.txt` through `file://`; in `blocklist` mode, `127.1` and `2130706433` still returned the token.
    - Impact: anyone who can use the import can read internal services and local files the server can reach.
    - Fix: (1) allow exactly one source, scheme `https`, host `data.partner.example`, port 443 (treat a missing port as 443), compared on parsed values, because a text blocklist missed two spellings; (2) allow only `https`, which also refuses `file://`; (3) refuse redirects, because `/redirect` sent an approved fetch to the internal service; (4) resolve the host name, refuse loopback, private and link-local addresses, and connect to the address you checked, because DNS can change between the check and the connection; (5) put the import service on a segment that can't reach internal admin services or the metadata endpoint, so a missed check isn't fatal.
    - Re-test: rerun every URL from block 4 and Part 2; all must be refused except the partner's data.

## Sources and further reading

Sources and facts checked as of November 19, 2026.

- Brian Krebs, [What We Can Learn from the Capital One Hack](https://krebsonsecurity.com/2019/08/what-we-can-learn-from-the-capital-one-hack/) (KrebsOnSecurity, August 2, 2019): the misconfigured ModSecurity firewall, the metadata service and its over-permissioned credentials, more than 100 million credit applications, Amazon's statement and the SSRF quote.
- OWASP Cheat Sheet Series, [Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html): the synchronizer token pattern, not sending the token in a cookie, double-submit cookies, Fetch Metadata and `Origin` checks, SameSite as defense in depth, and no state changes with GET.
- MDN Web Docs, [Set-Cookie: SameSite](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#samesitesamesite-value) and [Site](https://developer.mozilla.org/en-US/docs/Glossary/Site): `Strict`, `Lax` and `None`, browsers that default to `Lax` with a two-minute POST allowance, and sites defined by registrable domain with the port ignored, and the scheme compared for `SameSite`.
- MDN, [browser-compat-data: Set-Cookie.json](https://github.com/mdn/browser-compat-data/blob/main/http/headers/Set-Cookie.json): `Lax` by default in Chrome 80 and Edge 86, only behind a preference in Firefox, not in Safari; schemeful same-site likewise.
- WHATWG, [HTML Standard: obtain a site](https://html.spec.whatwg.org/multipage/browsers.html#obtain-a-site): a host with no registrable domain, such as an IP address, is its own site.
- OWASP Cheat Sheet Series, [Server Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html): allowlists over deny-lists, disabling redirects, checking resolved addresses and DNS rebinding, IP encoding bypasses, segmentation, the metadata address and IMDSv2.
- Python documentation, [urllib.request: Extensible library for opening URLs](https://docs.python.org/3/library/urllib.request.html): the default opener's handlers, including redirects and `file://`, `ProxyHandler({})` and `redirect_request`.
- AWS, [Use the Instance Metadata Service to access instance metadata](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html): IMDSv2's session token, requested with PUT.
- OWASP, [Top 10:2025 introduction](https://top10.owasp.org/2025/0x00_2025-Introduction/): SSRF rolled into A01 Broken Access Control.

---

Previous: [Cross-site scripting](21-04_xss.md) (Lesson 21.4)

[Module 21 overview](00_Module_overview.md)

Next: [Uploads, traversal and deserialization](21-06_file-handling-flaws.md) (Lesson 21.6)

# Lesson 21.1: The browser security model

Module 21: Web and API security · about 85 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

In October 2016, James Kettle of PortSwigger published research on cross-origin resource sharing settings he had found on real websites. Many servers built their permission header straight from whatever origin the request claimed, which he called the single most common problem of this kind. One bitcoin exchange did that on an endpoint that returned a signed-in user's private API key, and it also told browsers to send the user's cookies. Any website the user visited could quietly read that key, and with it an attacker could turn off the account's notifications and move the user's bitcoins. The exchange fixed it within 20 minutes of the report. Another exchange trusted the special `null` origin, which any page can produce from a sandboxed frame, and exposed encrypted wallet backups.

Neither site had a bug in its login or its encryption. The browser had a rule that would have kept other websites out, and each site switched that rule off with one response header. Northstar's research portal is about to get a new dashboard that runs on a different address from the record API, and the first draft of the API's configuration does exactly what Kettle described. This lesson shows what the browser protects, what it doesn't, and how to switch on only the access the dashboard needs.

## Before you start

- Recall requests, responses, headers and cookies from [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3), including the `HttpOnly` attribute and why a session ID is as good as a password while it lasts.
- Recall sessions from [Sessions and logout](../10_Identity_and_access/10-03_sessions.md) (Lesson 10.3) and session hijacking from [Session theft and network interception](../12_Threats_attacks_and_threat_modeling/12-03_session-theft.md) (Lesson 12.3).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and curl. The three `sop_lab.py` runs in the first concept section also need Firefox ESR (Mozilla's Extended Support Release), geckodriver and Selenium, and *Using an intercepting proxy* and *API inventory and design* use mitmproxy and graphql-core. Install them once with the commands below. Tested on Kali Rolling with Firefox ESR 140.11 and Python 3.13.12, and re-run on Ubuntu 24.04 under WSL2 on November 13, 2026 with Firefox ESR 153.6.0esr, Selenium 4.52.0, geckodriver 0.37.1 and Python 3.12.3.

A word on the tools. Headless means Firefox runs without a window. Selenium is a Python library that drives a real browser from a script, and geckodriver is the small program that passes Selenium's commands on to Firefox. geckodriver 0.37.1 supports Firefox 115 ESR and later.

The install needs internet and comes in two parts: home-folder steps first, then system steps. Paste each block into a terminal on its own.

The first block changes only your home folder: it makes the venv `~/m21-venv`, installs the pinned Python packages into it, and unpacks geckodriver into the venv's `bin` folder. It needs no sudo. It starts with `cd ~`, so the geckodriver download lands in your home folder, and its last line deletes the download. The `sha256sum -c` line compares the download with the SHA-256 that GitHub's release page lists for it and prints `geckodriver-v0.37.1-linux64.tar.gz: OK` when they match; the `tar` line runs only after that check passes.

**Linux**

```
# Go to your home folder
cd ~
# Make the module's virtual environment
python3 -m venv ~/m21-venv
# Install the three pinned Python packages into it
~/m21-venv/bin/pip install selenium==4.52.0 mitmproxy==12.3.1 graphql-core==3.3.2
# Download geckodriver
curl -fLO https://github.com/mozilla/geckodriver/releases/download/v0.37.1/geckodriver-v0.37.1-linux64.tar.gz
# Check the download, and unpack it only if the checksum matches
echo 'e815130ea95983e162ae91843b48d3a3ce991735635fce83a647afde21e09f7e  geckodriver-v0.37.1-linux64.tar.gz' | sha256sum -c && tar -xzf geckodriver-v0.37.1-linux64.tar.gz -C ~/m21-venv/bin geckodriver
# Delete the download
rm -f geckodriver-v0.37.1-linux64.tar.gz
```

If the check prints `FAILED`, the download isn't the published file and nothing was unpacked: run the block again. If `python3 -m venv` says that `ensurepip` isn't available, Ubuntu's venv module is missing: install it with the next block, then run the first block again.

This changes the system and needs sudo: run it in WSL2 or the lab guest only.

**Linux**

```
# Refresh the package lists, then install Firefox ESR
sudo apt install python3-venv
```

Ubuntu's own `firefox` package only installs the snap version, so Firefox ESR comes from Mozilla's APT repository. The next two blocks add Mozilla's signing key, check it, add the repository and install `firefox-esr`.

This changes the system and needs sudo: run it in WSL2 or the lab guest only.

**Linux**

```
# Make the folder for the repository keys
sudo install -d -m 0755 /etc/apt/keyrings
# Save Mozilla's signing key there
curl -fsS https://packages.mozilla.org/apt/repo-signing-key.gpg | sudo tee /etc/apt/keyrings/packages.mozilla.org.asc > /dev/null
# Show the key's fingerprint, but only if it is the one Mozilla publishes
gpg -n -q --import --import-options import-show /etc/apt/keyrings/packages.mozilla.org.asc | grep 35BAA0B33E9EB396F59CA838C0BA5CE6DC6315A3
```

When the key is Mozilla's, the `grep` line prints one line holding `35BAA0B33E9EB396F59CA838C0BA5CE6DC6315A3`, the fingerprint Mozilla publishes. If it prints nothing, stop: don't run the next block, because the file you downloaded isn't Mozilla's key.

This changes the system and needs sudo: run it in WSL2 or the lab guest only, and only after the fingerprint matched.

**Linux**

```
# Add Mozilla's repository, trusted only with that key
echo 'deb [signed-by=/etc/apt/keyrings/packages.mozilla.org.asc] https://packages.mozilla.org/apt mozilla main' | sudo tee /etc/apt/sources.list.d/mozilla.list
# Refresh the package lists, then install Firefox ESR
sudo apt update && sudo apt install firefox-esr
```

The `tee` line prints the repository line it writes, and `apt install` asks you to confirm.

If you can't install, you can still do most of the lesson. The origins block, the Top 10 map block and every Try it part need only Python 3 and curl. Still run the first `sop_lab.py` block: its `cat` line writes the script that Try it Parts 2 and 3 use, and only its last line needs the browser. Without the venv, that last line makes bash print `No such file or directory` for `~/m21-venv/bin/python3`. With the venv but without Selenium, Firefox ESR or geckodriver, the script prints one line naming what's missing and stops. Either way, read the captured output under each `sop_lab.py` block instead.

The lab script uses the `FIREFOX` and `GECKODRIVER` environment variables when you set them. Otherwise it looks on your `PATH` for `firefox-esr` and `geckodriver`, then falls back to `/usr/bin/firefox-esr` and to the geckodriver next to the venv's Python, so Kali's `/usr/bin/firefox-esr` and `/usr/bin/geckodriver` work too. Because the script always hands Selenium a geckodriver path, Selenium Manager, Selenium's own driver downloader, never runs; it's only a fallback when no driver is given.

The Northstar API, dashboard, record and session cookie in this lesson are made up. The browser is real: Firefox ESR running headless, driven by Selenium with geckodriver. Every server binds to `127.0.0.1` only and stops when the block ends. Work in `~/m21lab/browser`.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Work out whether two URLs share an origin, and say which part differs.
- Explain what the same-origin policy blocks and what it doesn't, using a real browser's behavior.
- Read a CORS response and spot the two dangerous patterns: a reflected origin with credentials, and a wildcard.
- Use the OWASP Top 10:2025 categories to place the flaws in this module, and say what the list is and isn't.

## Same-origin policy and CORS

### The problem

The dashboard lives at one address and the record API at another. A dashboard script has to read records from the API with the researcher's session cookie. Joe Doe's (`jdoe`) first configuration made that work by copying whatever `Origin` the request carried into the response and allowing credentials. It works for the dashboard. The question is who else it works for.

### Origins

An **Origin** is the scheme, host and port of a URL, taken together. Two URLs have the same origin only if all three match; the path, query and fragment don't matter. A URL without a port uses its scheme's default port, 80 for `http` and 443 for `https`, and host names compare without regard to case.

The **Same-origin policy** is the browser rule that lets a page's scripts read responses only from the page's own origin. MDN describes three kinds of cross-origin interaction. Writes, such as links, redirects and form submissions, are typically allowed. Embedding, such as `<img>`, `<script src>` and frames, is typically allowed. Reads are typically disallowed, though embedding leaks some information, such as an image's size. So the policy is about reading, not sending. Keep that in mind; it's why cross-site request forgery exists.

### Worked example: compare origins

The block compares six URLs with the portal's origin and names the part that differs.

**Linux**

```bash
# Make the lab folder for this lesson and move into it
mkdir -p ~/m21lab/browser && cd ~/m21lab/browser
# Write origins.py: it splits each URL into scheme, host and port and says whether it is the portal's origin or which part differs
cat > origins.py <<'PY'
"""Compare URLs with the portal's origin: scheme, host and port."""
from urllib.parse import urlsplit
DEFAULT_PORT = {'http': 80, 'https': 443}

def origin(url):
    u = urlsplit(url)
    return (u.scheme, u.hostname, u.port or DEFAULT_PORT[u.scheme])

if __name__ == '__main__':
    base = 'https://portal.lab.test/records/7'
    print('base origin:', origin(base))
    for url in ['https://portal.lab.test/api/records?id=8',
                'https://PORTAL.lab.test:443/help',
                'http://portal.lab.test/records/7',
                'https://portal.lab.test:8443/records/7',
                'https://api.portal.lab.test/records/7',
                'https://portal.lab.test.account-verify.example/login']:
        a, b = origin(base), origin(url)
        diff = [name for name, x, y in zip(('scheme', 'host', 'port'), a, b) if x != y]
        print('%-50s %s' % (url, 'same origin' if not diff else 'different: ' + ', '.join(diff)))
PY
# Run it: compare each sample URL with the portal's origin
python3 origins.py
```
```text
base origin: ('https', 'portal.lab.test', 443)
https://portal.lab.test/api/records?id=8           same origin
https://PORTAL.lab.test:443/help                   same origin
http://portal.lab.test/records/7                   different: scheme, port
https://portal.lab.test:8443/records/7             different: port
https://api.portal.lab.test/records/7              different: host
https://portal.lab.test.account-verify.example/login different: host
```

The path and query change in the first line and the origin doesn't. The second line is the same origin because 443 is the default for `https` and host names are case-insensitive. Changing `https` to `http` changes two parts at once, since the default port changes too. A subdomain is a different host, and so is the lookalike from Northstar's phishing incident: `portal.lab.test.account-verify.example` merely starts with the portal's name. The browser compares the whole host, which is why the lookalike can't read the portal's data through the browser. Code that checks origins with "starts with" or "ends with" doesn't compare the whole host, and Kettle found both mistakes on real sites.

A note on the code. `urlsplit` from Python's standard library splits a URL into its parts; `hostname` comes back lower-cased, and `port` is `None` when the URL names none, so `or` falls back to the default. The `zip` line pairs scheme with scheme, host with host and port with port, and keeps the names of the parts that differ. It's a teaching shortcut: it knows only `http` and `https`, so a URL without a scheme, or with another scheme, stops with a `KeyError`. It also doesn't model the opaque `null` origin a browser gives sandboxed frames and `data:` URLs.

### What the browser blocks, and what it doesn't

**Cross-origin resource sharing (CORS)** is the HTTP header mechanism a server uses to tell browsers which other origins may read its responses. With no CORS headers, a script on another origin can still send a simple request, but the browser withholds the response. MDN's CORS guide puts it this way: a simple request isn't preflighted, so when the response lacks the right header, the browser ignores it and doesn't return it to the page. By then the request has already reached the server, as the lab below shows. A **Preflight request** is the `OPTIONS` request a browser sends before a cross-origin request that isn't simple, for example one with a custom header or a JSON content type, asking the server whether the real request is allowed. Simple requests, which are GET, HEAD or POST with form-like content types, get no preflight.

Cookies add a second wrinkle. The cookie standard, RFC 10025, says plainly that cookies don't provide isolation by port: a cookie set by `127.0.0.1:21102` is sent to every port on `127.0.0.1`. Two origins can be different and still share cookies.

The lab runs three origins on loopback. Port 21101 stands for the dashboard, 21102 for the record API, and 21103 for another page on the same site, such as a compromised or careless subdomain page. Firefox first signs in to the API, which sets a fake session cookie, then loads each page. Each page's script asks the API for record 7 with `credentials: "include"`, which tells the browser to send cookies. The API records every request it answers.

Read the script before you run it. Three small servers from Python's `http.server` start in background threads, one per port; `do_GET` is the method the server calls for each GET request. The `Api` handler sets the fake cookie on `/login`, notes every `/api/` request in the list `seen`, and adds CORS headers by the policy named on the command line. The `Page` handler returns the same tiny page on 21101 and 21103. Its script calls `fetch` on the API, then writes `READ` and the body into the paragraph if the browser hands over the response, or `BLOCKED` and the error if it doesn't. The rest starts Firefox through Selenium with the `-headless` option, signs in, opens each page, waits up to 10 seconds (50 checks, 0.2 seconds apart) for the paragraph to change from `wait`, and prints it. If Selenium, Firefox ESR or geckodriver is missing, it prints one line saying so and stops.

First, with no CORS headers at all:

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/browser
# Write sop_lab.py: three loopback servers (dashboard, record API, other page) with the CORS policy named on the command line, then a headless Firefox that logs in and tries to read the record from each page
cat > sop_lab.py <<'PY'
"""Teaching lab: a real headless Firefox and three loopback origins.
Made-up record, fake session cookie. Everything binds to 127.0.0.1 only."""
import http.server, os, shutil, sys, threading, time

DASH = 'http://127.0.0.1:21101'   # Northstar's new dashboard
API = 'http://127.0.0.1:21102'    # the record API
OTHER = 'http://127.0.0.1:21103'  # another page on the same site: same host, other port
policy = sys.argv[1]              # none, allowlist, star-credentials, reflect-credentials
seen = []

class Api(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        origin = self.headers.get('Origin')
        if self.path == '/login':
            self.send_response(200)
            self.send_header('Set-Cookie', 'session=sess-FAKE-dana-0001; Path=/; HttpOnly; SameSite=Lax')
            self.end_headers()
            self.wfile.write(b'signed in')
            return
        if not self.path.startswith('/api/'):     # e.g. the browser's favicon request
            self.send_error(404)
            return
        seen.append('API answered %s for Origin %s (cookie sent: %s)'
                    % (self.path, origin, 'yes' if self.headers.get('Cookie') else 'no'))
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        if policy == 'allowlist' and origin == DASH:
            self.send_header('Access-Control-Allow-Origin', DASH)
            self.send_header('Access-Control-Allow-Credentials', 'true')
        elif policy == 'star-credentials':
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('Access-Control-Allow-Credentials', 'true')
        elif policy == 'reflect-credentials' and origin:
            self.send_header('Access-Control-Allow-Origin', origin)
            self.send_header('Access-Control-Allow-Credentials', 'true')
        if policy == 'allowlist':
            self.send_header('Vary', 'Origin')
        self.end_headers()
        self.wfile.write(b'{"record": 7, "owner": "dana", "title": "sample plan (made up)"}')

PAGE = ('<p id="r">wait</p><script>fetch("%s/api/records/7", {credentials: "include"})'
        '.then(r => r.text()).then(t => { document.getElementById("r").textContent = "READ " + t })'
        '.catch(e => { document.getElementById("r").textContent = "BLOCKED " + e })</script>' % API).encode()

class Page(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(PAGE)

servers = [http.server.ThreadingHTTPServer(('127.0.0.1', port), handler)
           for port, handler in ((21101, Page), (21102, Api), (21103, Page))]
for s in servers:
    threading.Thread(target=s.serve_forever, daemon=True).start()
if sys.argv[2:] == ['serve']:          # servers only, for curl; stop with kill
    time.sleep(60)
    sys.exit()
try:                                     # imported here, so 'serve' needs only Python
    from selenium import webdriver
    from selenium.webdriver.firefox.service import Service
except ImportError:
    sys.exit('Selenium not found: run this with ~/m21-venv/bin/python3 (see Before you start)')
# Set FIREFOX or GECKODRIVER to override; otherwise use PATH, then the venv's bin folder.
FIREFOX = os.environ.get('FIREFOX') or shutil.which('firefox-esr') or '/usr/bin/firefox-esr'
GECKO = (os.environ.get('GECKODRIVER') or shutil.which('geckodriver')
         or os.path.join(os.path.dirname(sys.executable), 'geckodriver'))
for name, path in (('Firefox ESR', FIREFOX), ('geckodriver', GECKO)):
    if not os.path.isfile(path):
        sys.exit(name + ' not found: install it (see Before you start) or set FIREFOX or GECKODRIVER')
opts = webdriver.FirefoxOptions()
opts.add_argument('-headless')
opts.binary_location = FIREFOX
browser = webdriver.Firefox(options=opts, service=Service(GECKO, log_output='/dev/null'))
try:
    browser.set_page_load_timeout(15)
    browser.get(API + '/login')
    for page in (DASH, OTHER):
        browser.get(page + '/')
        for _ in range(50):
            text = browser.find_element('id', 'r').text
            if text != 'wait':
                break
            time.sleep(0.2)
        print('policy %-19s page %s  %s' % (policy, page, text))
finally:
    browser.quit()
    for s in servers:
        s.shutdown()
for line in seen:
    print('  ' + line)
PY
# Run the lab with the venv's Python (it has Selenium) and no CORS headers at all
~/m21-venv/bin/python3 sop_lab.py none
```
```text
policy none                page http://127.0.0.1:21101  BLOCKED TypeError: NetworkError when attempting to fetch resource.
policy none                page http://127.0.0.1:21103  BLOCKED TypeError: NetworkError when attempting to fetch resource.
  API answered /api/records/7 for Origin http://127.0.0.1:21101 (cookie sent: yes)
  API answered /api/records/7 for Origin http://127.0.0.1:21103 (cookie sent: yes)
```

Both pages got Firefox's generic `NetworkError`; neither script could read the record. Look at the API's lines, though. The API received both requests, with the cookie, and answered them. The browser blocked the read, not the request. If the request had been "delete record 7" instead of "read record 7", the same-origin policy wouldn't have stopped it. That's the CSRF problem in [CSRF and SSRF](21-05_csrf-and-ssrf.md) (Lesson 21.5).

### Worked example: two dangerous CORS configurations

Now the two misconfigurations. `reflect-credentials` copies the request's `Origin` into `Access-Control-Allow-Origin` and adds `Access-Control-Allow-Credentials: true`, which was Joe's draft. `star-credentials` sends `Access-Control-Allow-Origin: *` with credentials.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/browser
# Run jdoe's draft: the API copies any Origin back and allows credentials
~/m21-venv/bin/python3 sop_lab.py reflect-credentials
# Run the "*" with credentials policy, which browsers refuse to honor
~/m21-venv/bin/python3 sop_lab.py star-credentials
```
```text
policy reflect-credentials page http://127.0.0.1:21101  READ {"record": 7, "owner": "dana", "title": "sample plan (made up)"}
policy reflect-credentials page http://127.0.0.1:21103  READ {"record": 7, "owner": "dana", "title": "sample plan (made up)"}
  API answered /api/records/7 for Origin http://127.0.0.1:21101 (cookie sent: yes)
  API answered /api/records/7 for Origin http://127.0.0.1:21103 (cookie sent: yes)
policy star-credentials    page http://127.0.0.1:21101  BLOCKED TypeError: NetworkError when attempting to fetch resource.
policy star-credentials    page http://127.0.0.1:21103  BLOCKED TypeError: NetworkError when attempting to fetch resource.
  API answered /api/records/7 for Origin http://127.0.0.1:21101 (cookie sent: yes)
  API answered /api/records/7 for Origin http://127.0.0.1:21103 (cookie sent: yes)
```

With the reflected origin, the page on 21103 read Dana's (`dana`) record with her session, exactly like the dashboard. Reflecting the origin means every website on the internet is allowed, and with credentials allowed, every website reads as the signed-in user. This is Kettle's bitcoin exchange.

The wildcard result is the opposite, and the reason matters. MDN states that a response to a credentialed request must not use `*` for `Access-Control-Allow-Origin`; it must name an explicit origin. Firefox refused both reads. That's the browser protecting you from a contradictory setting, and it's why developers who hit this error often "fix" it by reflecting the origin, which is worse. A wildcard without credentials is a different case: it's acceptable for genuinely public data, because no cookies are sent. It isn't safe on an internal API that only the office network can reach, because any website a user there visits could then read it through the user's browser.

One caution about this lab. The three ports are different origins but the same site, so the session cookie, set with `SameSite=Lax`, went with every fetch. A page on a genuinely different site, like the lookalike, reads as the user only if the browser sends the session cookie cross-site: `SameSite=None` (which browsers accept only together with `Secure`, so over HTTPS), or no attribute in a browser that doesn't default to `Lax`. Browsers differ on that default, and *CSRF and SSRF* looks at it. Any page on the same site always gets it. `SameSite` narrows who can exploit a reflected origin; it doesn't fix it.

### Worked example: allow one origin

The fix is an allowlist: the API compares the `Origin` header with an exact list, here just the dashboard, and only then sends the CORS headers. It also sends `Vary: Origin` on every response, allowed or not, so a cache doesn't hand one origin's answer to another. The teaching API skips one thing a real one needs: it has no `OPTIONS` handler, so Python's server answers a preflight with `501`, and a JSON or custom-header request from the dashboard would be blocked. A real framework's CORS settings also list the methods and headers it allows.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/browser
# Run the fix: the API sends CORS headers only to the dashboard origin on its exact list
~/m21-venv/bin/python3 sop_lab.py allowlist
```
```text
policy allowlist           page http://127.0.0.1:21101  READ {"record": 7, "owner": "dana", "title": "sample plan (made up)"}
policy allowlist           page http://127.0.0.1:21103  BLOCKED TypeError: NetworkError when attempting to fetch resource.
  API answered /api/records/7 for Origin http://127.0.0.1:21101 (cookie sent: yes)
  API answered /api/records/7 for Origin http://127.0.0.1:21103 (cookie sent: yes)
```

The dashboard reads; the other page is blocked. Notice the API still answered both requests. CORS controls who reads in a browser; it isn't access control. A script outside a browser, such as `curl`, ignores CORS completely, so the API must still check the session and whether the user may see record 7. That's the subject of [Broken access control](21-03_broken-access-control.md) (Lesson 21.3).

The picture puts the four runs side by side: what each page could read, and what the API did with every request.

![The four sop_lab.py runs in headless Firefox, after signing in to the record API on port 21102. The dashboard on port 21101 and another page on the same site, port 21103, each fetch record 7 with credentials. With no CORS headers both are BLOCKED. With the reflected Origin and credentials both READ dana's record. With the wildcard and credentials Firefox blocks both. With the exact allowlist and Vary: Origin the dashboard reads and the other page is blocked. In every run the API answered both requests with the cookie sent: the browser blocks the read, not the request](assets/21-01-cors.svg)

### Check your understanding

1. `https://portal.lab.test/a` and `https://portal.lab.test:443/b` share an origin, but `http://portal.lab.test/a` doesn't. Why does changing only the scheme change two parts of the origin?
2. With no CORS headers, the API still answered the request from port 21103 with Dana's cookie. What does that tell you about using the same-origin policy as a defense for actions that change data?
3. Explain to a developer why Firefox refused the wildcard CORS response but accepted the reflected one, and which of the two is more dangerous.

## OWASP Top 10 as a map of this module

### The problem

Pat Walsh (`pwalsh`) wants to know whether the portal review covers "the usual web risks". A list of the most common risk categories gives a quick way to see what the review covers and what it leaves to other work, as long as nobody mistakes the list for a complete test plan.

### What the list is

The **OWASP Top 10** is OWASP's awareness list of the ten most significant categories of web application security risk, published every few years. The 2025 edition, its eighth, groups 248 CWE weakness types into ten categories. OWASP describes it as data-informed but not blindly data-driven: eight categories come from contributed testing data, and two were promoted by a community survey, Software Supply Chain Failures and Security Logging and Alerting Failures. It's an awareness document, not a standard; for requirements you can verify, use OWASP ASVS from [The secure development lifecycle](../20_Secure_development_and_supply_chain/20-01_secure-sdlc.md) (Lesson 20.1).

Two details matter for this module. Broken Access Control is first again, and its 2025 page lists CORS misconfiguration and insecure direct object references in its description, while CSRF, SSRF and path traversal are among its mapped CWEs; OWASP states that SSRF has been rolled into this category. Cross-site scripting is part of A05 Injection, and deserialization of untrusted data is part of A08.

### Worked example: map the categories to lessons

The script lists the ten 2025 categories with the lessons of this course that cover them. The mapping is this course's choice, based on the category pages, not something OWASP publishes. The script can also filter by category or lesson.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/browser
# Write top10_map.py: the OWASP Top 10:2025 list with where this course covers each category, filtered by an optional word
cat > top10_map.py <<'PY'
"""OWASP Top 10:2025 categories and where this course covers them (course mapping, not OWASP's)."""
import sys
TOP10 = [
    ('A01', 'Broken Access Control',                    ['21.1 CORS', '21.3', '21.5 CSRF and SSRF', '21.6 traversal']),
    ('A02', 'Security Misconfiguration',                ['21.9 headers and errors']),
    ('A03', 'Software Supply Chain Failures',           ['Module 20']),
    ('A04', 'Cryptographic Failures',                   ['Module 9']),
    ('A05', 'Injection',                                ['8.5', '21.4 XSS']),
    ('A06', 'Insecure Design',                          ['21.7 business logic']),
    ('A07', 'Authentication Failures',                  ['Module 10']),
    ('A08', 'Software or Data Integrity Failures',      ['20.6', '21.6 deserialization']),
    ('A09', 'Security Logging and Alerting Failures',   ['21.9 logs', 'Module 14']),
    ('A10', 'Mishandling of Exceptional Conditions',    ['21.9 errors']),
]
want = sys.argv[1] if len(sys.argv) > 1 else ''
for code, name, where in TOP10:
    if want in code or want.lower() in ' '.join(where).lower():
        print('%s:2025 %-40s %s' % (code, name, '; '.join(where)))
in_21 = sum(any(w.startswith('21.') for w in where) for _, _, where in TOP10)
print('categories touched by Module 21: %d of %d' % (in_21, len(TOP10)))
PY
# Print the whole map and how many categories Module 21 touches
python3 top10_map.py
```
```text
A01:2025 Broken Access Control                    21.1 CORS; 21.3; 21.5 CSRF and SSRF; 21.6 traversal
A02:2025 Security Misconfiguration                21.9 headers and errors
A03:2025 Software Supply Chain Failures           Module 20
A04:2025 Cryptographic Failures                   Module 9
A05:2025 Injection                                8.5; 21.4 XSS
A06:2025 Insecure Design                          21.7 business logic
A07:2025 Authentication Failures                  Module 10
A08:2025 Software or Data Integrity Failures      20.6; 21.6 deserialization
A09:2025 Security Logging and Alerting Failures   21.9 logs; Module 14
A10:2025 Mishandling of Exceptional Conditions    21.9 errors
categories touched by Module 21: 7 of 10
```

Seven of the ten categories appear in this module. Three are covered elsewhere: supply chain in Module 20, cryptography in Module 9 and authentication in Module 10. Several lessons map to more than one category, and one category, A01, spans four lessons. That's the point of using the list as a map: it tells you where to look, not what to test. A web review that ticks off ten categories can still miss a logic flaw specific to Northstar's export rules.

### Check your understanding

4. A manager wants to call the application secure because it passed an OWASP Top 10 checklist. Explain why the Top 10 is a poor checklist for that.
5. Which 2025 category does this lesson's CORS misconfiguration belong to, and which category holds cross-site scripting?

## Common mistakes

**Reflecting the Origin header.** Copying the request's origin into `Access-Control-Allow-Origin` allows every website. Compare with an exact allowlist.

**Treating a CORS error as the bug.** The browser refusing `*` with credentials is the protection working. Fix the allowlist, don't widen it.

**Matching origins by prefix or suffix.** `portal.lab.test.account-verify.example` starts with the portal's name. Compare the full scheme, host and port.

**Using CORS as access control.** CORS only limits what browsers let scripts read. The server must still authorize every request.

**Using the Top 10 as a test plan.** It's an awareness list of categories. Test against your own requirements and ASVS.

## Try it

This exercise takes about 25 minutes. Work in `~/m21lab/browser`. Parts 1 to 4 use the files the worked examples wrote there: `origins.py`, `sop_lab.py` and `top10_map.py`. If one is missing, rerun the block that writes it (the blocks with `cat > ... <<'PY'`); the first `sop_lab.py` block writes the script even when its last line fails for lack of the browser. No part needs Firefox, Selenium or sudo.

**Part 1: Compare the lab's origins**

Purpose: show why the lab's dashboard and "other site" are different origins, and why `localhost` isn't the same origin as `127.0.0.1`.

Do: work in `~/m21lab/browser` and import `origin()` from `origins.py`. `python3 -c` runs the quoted lines as a short program.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/browser
# Import origin() from origins.py and print the origin of three loopback URLs (same host other port, and localhost)
python3 -c "
from origins import origin
for url in ['http://127.0.0.1:21101/', 'http://127.0.0.1:21103/', 'http://localhost:21101/']:
    print(url, origin(url))
"
```
```text
http://127.0.0.1:21101/ ('http', '127.0.0.1', 21101)
http://127.0.0.1:21103/ ('http', '127.0.0.1', 21103)
http://localhost:21101/ ('http', 'localhost', 21101)
```

Expected: three tuples. The first two differ only in the port; the first and third differ only in the host.

If it differs: `ModuleNotFoundError: No module named 'origins'` means you aren't in `~/m21lab/browser` or `origins.py` is missing; rerun the "compare origins" block.

**Part 2: Read the reflecting API's answer**

Purpose: see Joe's draft allow a lookalike origin by name, without a browser. This needs only Python, not Selenium.

Do: start the API with the `reflect-credentials` policy in `serve` mode and send it a request that claims to come from the lookalike. `&` runs the servers in the background so the same terminal can send requests; they stop by themselves after 60 seconds. The `for` loop tries the API up to 50 times, 0.2 seconds apart, and stops (`break`) as soon as `curl` gets an answer. In the second `curl`, `-s` hides progress, `-m 5` gives up after 5 seconds, `-D -` prints the response headers, `-o /dev/null` throws the body away, and `-H` adds the `Origin` header; `grep -i '^access-control'` keeps only the CORS headers, in any letter case. `kill %1` stops background job 1, the servers. Which headers come back?

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/browser
# Start only the servers (serve mode, no browser) with jdoe's draft policy, in the background (&)
python3 sop_lab.py reflect-credentials serve &
# Wait until the API answers: try /login up to 50 times, 0.2 s apart (--noproxy '*' skips any proxy, -s silent, -m 1 one-second limit, -o /dev/null drop the body)
for i in $(seq 50); do curl --noproxy '*' -s -m 1 -o /dev/null http://127.0.0.1:21102/login && break; sleep 0.2; done
# Ask for record 7 claiming the lookalike Origin; -D - prints the response headers, grep -i keeps only the Access-Control lines
curl --noproxy '*' -s -m 5 -D - -o /dev/null -H 'Origin: https://portal.lab.test.account-verify.example' http://127.0.0.1:21102/api/records/7 | grep -i '^access-control'
# Stop the background servers (job 1)
kill %1
```
```text
Access-Control-Allow-Origin: https://portal.lab.test.account-verify.example
Access-Control-Allow-Credentials: true
```

Expected: the two CORS headers shown above. Your shell may also print a job number and process ID when the servers start, and a `Terminated` line afterward.

If it differs: if nothing prints, the servers didn't start. `can't open file` means `sop_lab.py` is missing; rerun the first `sop_lab.py` block. A traceback ending in `Address already in use` means an earlier `serve` run still holds the ports; wait a minute for it to stop by itself and run the part again. If `kill %1` says there's no such job, you ran the lines in another terminal; the servers stop by themselves after 60 seconds. `--noproxy '*'` keeps curl away from any proxy set in your environment.

**Part 3: Check the allowlist's answers**

Purpose: read the fixed API's CORS headers for the dashboard, a prefix lookalike and the `null` origin, and confirm `Vary: Origin` comes back every time.

Do: start the API with the `allowlist` policy and send three requests, one per `Origin`. The inner loop prints which origin it sent, then only the CORS and `Vary` headers. `SRV=$!` keeps the servers' process ID, and `kill $SRV` stops them by that ID, which works in any shell.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/browser
# Start only the servers with the allowlist policy in the background; SRV=$! keeps their process ID
python3 sop_lab.py allowlist serve & SRV=$!
# Wait until the API answers on /login (up to 50 tries, 0.2 s apart)
for i in $(seq 50); do curl --noproxy '*' -s -m 1 -o /dev/null http://127.0.0.1:21102/login && break; sleep 0.2; done
# For each Origin to test: the dashboard, a lookalike that starts with it, and null:
for o in http://127.0.0.1:21101 http://127.0.0.1:21101.account-verify.example null; do
  # Print which Origin this request claims
  echo "Origin: $o"
  # Ask for record 7 with that Origin and keep only the Access-Control and Vary response headers (-e gives grep two patterns)
  curl --noproxy '*' -s -m 5 -D - -o /dev/null -H "Origin: $o" http://127.0.0.1:21102/api/records/7 | grep -i -e '^access-control' -e '^vary'
done
# Stop the servers by the process ID saved earlier
kill $SRV
```
```text
Origin: http://127.0.0.1:21101
Access-Control-Allow-Origin: http://127.0.0.1:21101
Access-Control-Allow-Credentials: true
Vary: Origin
Origin: http://127.0.0.1:21101.account-verify.example
Vary: Origin
Origin: null
Vary: Origin
```

Expected: under the dashboard's origin, `Access-Control-Allow-Origin` naming the dashboard, `Access-Control-Allow-Credentials: true` and `Vary: Origin`; under the lookalike and `null`, only `Vary: Origin`. Write down what you actually see and compare it with the answer below.

If it differs: if the lookalike gets `Access-Control-Allow-Origin`, check that the command says `allowlist`, not `reflect-credentials`. For a missing file or a busy port, see Part 2.

**Part 4: Place a lesson on the Top 10 map**

Purpose: use the map to find which 2025 categories one lesson covers.

Do: give `top10_map.py` a lesson number. It prints every category whose code or lesson list contains that text.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/browser
# Print only the categories whose course mapping mentions 21.6
python3 top10_map.py 21.6
```
```text
A01:2025 Broken Access Control                    21.1 CORS; 21.3; 21.5 CSRF and SSRF; 21.6 traversal
A08:2025 Software or Data Integrity Failures      20.6; 21.6 deserialization
categories touched by Module 21: 7 of 10
```

Expected: the A01 and A08 lines, then the count line, which always prints.

If it differs: if all ten lines print, the argument is missing; if nothing but the count prints, check the spelling of `21.6`.

**Part 5: Write the CORS decision for the dashboard**

Purpose: practice the analyst's decision, not only the tool. Joe needs a short note saying exactly what the record API should allow.

Do: in a text editor, write five to eight lines for Joe. Name the exact origin or origins allowed, written out in full; say whether credentials are allowed and why; say where `Vary: Origin` goes; say why prefix or suffix matching and the `null` origin are refused; and say what the API must still check on every request.

Expected: a note a developer could put into the configuration without asking you a question. Compare it with the model answer under "Check your answers".

If it differs: if your note allows `*`, reflects the request's origin, or lists an origin without a reason, rewrite that line.

## Summary

- An origin is scheme, host and port. Paths don't matter; default ports and host case are normalized.
- The same-origin policy stops scripts reading cross-origin responses. It doesn't stop requests from being sent or processed.
- CORS lets a server allow named origins to read. A reflected origin with credentials lets every website read as the signed-in user.
- Browsers refuse `*` with credentials. The fix is an exact allowlist with `Vary: Origin`, not reflection.
- Cookies aren't isolated by port, and CORS isn't access control: the server must still check who may see each record.
- The OWASP Top 10:2025 is an awareness map of risk categories. Module 21 touches seven of them; it isn't a test plan.

### Key terms

- **Origin:** The scheme, host and port of a URL, taken together; two URLs share an origin only if all three match.
- **Same-origin policy:** The browser rule that lets a page's scripts read responses only from the page's own origin, while still allowing many cross-origin requests to be sent.
- **Cross-origin resource sharing (CORS):** The HTTP header mechanism a server uses to tell browsers which other origins may read its responses, and whether credentials may be included.
- **Preflight request:** The `OPTIONS` request a browser sends before a non-simple cross-origin request to ask whether the real request is allowed.
- **OWASP Top 10:** OWASP's awareness list of the ten most significant categories of web application security risk; the 2025 edition is the eighth.

## Check your answers

1. **The default port follows the scheme.** Without an explicit port, `http` means port 80 and `https` means 443, so changing the scheme changes both the scheme and the port.
2. **The policy protects reads, not actions.** A cross-origin request with the user's cookie still reaches the server and is processed. An action that changes data needs its own protection, such as an anti-forgery token.
3. **Browsers refuse a wildcard with credentials.** The rule forbids `*` on credentialed responses, so Firefox blocked it. The reflected origin is an explicit origin as far as the browser can tell, so it was accepted, and it's far more dangerous because it allows every site to read as the user.
4. **It lists categories, not requirements.** It's an awareness document built from data and a survey. It says nothing about an application's own rules, such as who may export which dataset, and an application can avoid all ten categories and still be broken.
5. **A01 and A05.** CORS misconfiguration is listed under A01:2025 Broken Access Control, and cross-site scripting is mapped to A05:2025 Injection.

**Try it answers.**

1. The real run printed `('http', '127.0.0.1', 21101)`, `('http', '127.0.0.1', 21103)` and `('http', 'localhost', 21101)`. **Port and host are both part of the origin.** The first two differ by port. `localhost` and `127.0.0.1` reach the same server, but the browser compares names, not addresses, so they're different hosts and different origins.
2. The real run printed `Access-Control-Allow-Origin: https://portal.lab.test.account-verify.example` and `Access-Control-Allow-Credentials: true`. **The API trusts whoever asks.** It allowed the lookalike by name, with credentials. Any page that receives the session cookie could read records as the signed-in user, as the page on port 21103 did; with `SameSite=None` (and `Secure`, over HTTPS) that is every website.
3. The real run printed `Access-Control-Allow-Origin: http://127.0.0.1:21101`, `Access-Control-Allow-Credentials: true` and `Vary: Origin` under the dashboard, and only `Vary: Origin` under the lookalike and under `null`. **An exact match refuses lookalikes.** The lookalike starts with the dashboard's origin but isn't equal to it, and `null` isn't on the list. `Vary: Origin` comes back on every response, so a cache keeps the answers apart.
4. The real run printed the A01 and A08 lines. ***Uploads, traversal and deserialization* spans two categories in this map.** Path traversal is mapped to A01 Broken Access Control and deserialization to A08 Software or Data Integrity Failures. The map doesn't place uploads; like the rest of the map, that's the course's choice, not OWASP's.
5. **One exact origin, credentials on, nothing else.** A good note says: the record API allows exactly one origin, the dashboard's, written out in full (`http://127.0.0.1:21101` in the lab; in production the dashboard's own `https` origin and nothing else). Credentials are allowed, because the dashboard reads with the researcher's session cookie, so the API names the origin and never sends `*`. `Vary: Origin` goes on every response, allowed or not. The comparison is the whole string, because a prefix or suffix test accepts lookalikes such as `http://127.0.0.1:21101.account-verify.example`. `null` is refused, because any page can produce it from a sandboxed frame. And the API still checks the session and the user's right to each record, because CORS only limits what browsers let scripts read.

## Sources and further reading

Sources and facts checked as of November 19, 2026.

- James Kettle, PortSwigger Research, [Exploiting CORS misconfigurations for Bitcoins and bounties](https://portswigger.net/research/exploiting-cors-misconfigurations-for-bitcoins-and-bounties) (October 14, 2016): reflected origins as the most common CORS flaw, the exchange's API key endpoint and 20-minute fix, the `null` origin, prefix or suffix matching, and using a victim's browser to reach intranet applications.
- MDN Web Docs, [Same-origin policy](https://developer.mozilla.org/en-US/docs/Web/Security/Same-origin_policy): the definition of an origin, the example table, and cross-origin writes, embeds and reads.
- MDN Web Docs, [Cross-Origin Resource Sharing (CORS)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS): simple and preflighted requests, the browser ignoring a simple request's response that lacks the right header, and the rule against `*` on credentialed responses.
- MDN Web Docs, [Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie): `SameSite=None` requires `Secure`, and some browsers default to `Lax`.
- Selenium, [Selenium Manager](https://www.selenium.dev/documentation/selenium_manager/): Selenium Manager downloads a driver only as a fallback when none is provided.
- Mozilla, [geckodriver supported platforms](https://firefox-source-docs.mozilla.org/testing/geckodriver/Support.html): geckodriver 0.37.1 supports Firefox 115 ESR and later; the [v0.37.1 release](https://github.com/mozilla/geckodriver/releases/tag/v0.37.1) lists the SHA-256 of each download.
- Python, [http.server](https://docs.python.org/3/library/http.server.html): a handler without a `do_` method for a request's method answers `501`.
- IETF, [RFC 10025: Cookies: HTTP State Management Mechanism](https://www.rfc-editor.org/rfc/rfc10025.html#section-8.5) (December 2026, replaces RFC 6265; read January 1, 2027), section 8.5: cookies don't provide isolation by port or by scheme.
- OWASP, [Top 10:2025](https://top10.owasp.org/2025/) and its [introduction](https://top10.owasp.org/2025/0x00_2025-Introduction/): the ten categories, 248 CWEs, data and survey selection, and SSRF rolled into A01; the category pages for [A01](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/), [A05](https://top10.owasp.org/2025/A05_2025-Injection/) and [A08](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/).

---

[Module 21 overview](00_Module_overview.md)

Next: [Using an intercepting proxy](21-02_intercepting-proxy.md) (Lesson 21.2)

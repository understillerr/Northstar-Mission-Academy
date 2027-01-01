# Lesson 21.18: Recon from public sources and exposed files

Module 21: Web and API security · about 80 minutes · status: reviewed · facts checked 2026-12-03

## Why this matters

On August 20, 2026, the security company Intruder published what it found when it went looking for web servers that serve their own `.git` folder. It started from Certificate Transparency data it had stored, picked host names with prefixes such as `app`, `admin` and `dev`, about 40 million candidates, and narrowed them to 3.5 million hosts with a live web service. 28,000 of them handed over a Git repository. Inside were more than 400 AWS access keys, 107 live Stripe secret keys, 123 OpenAI keys and 17 GitHub personal access tokens, and Intruder reports that many of the credentials still worked when it tested them. Its tool asked each server for a handful of well-known files, `HEAD`, `packed-refs`, branch names and the reflog, and followed the history from there.

Nobody broke in. Every step used something the target published: certificates it asked a CA to log, host names that answered, and files its web server was willing to serve. This lesson does the same thing on a scale you're allowed to: what public sources say about an account you own, what a Northstar web app says about itself, how a served `.git` folder gives up a secret the team thought it had deleted, and a small script that records it all in a dated report.

## Before you start

- Recall Certificate Transparency logs and why every publicly trusted certificate ends up in one from [Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4).
- Recall banners, banner grabbing and service fingerprinting from [Monitoring and service identification](../05_Core_network_services/05-07_service-identification.md) (Lesson 5.7). This lesson applies them to a web application's headers and pages.
- Recall that a secret removed in a later commit is still in Git history, and that the fix is rotation, from [Secrets in code and pipelines](../20_Secure_development_and_supply_chain/20-05_secrets-in-code.md) (Lesson 20.5).
- Recall `getopts`, quoting and `set -u` from [Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2); the last section turns this lesson's commands into a script.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, curl and Git. Nothing is installed and nothing needs sudo. The first worked example needs internet and makes five requests to GitHub's and the Internet Archive's public APIs; everything else stays on `127.0.0.1`.
- A GitHub account of your own is useful for the first worked example but not required: the block runs as printed against `octocat`, the demo account GitHub keeps for examples. Apart from that account, every lookup in this lesson targets your own account or your own lab app, never someone else's.

The course ran every block on December 3, 2026 in WSL2 Ubuntu 24.04 with Python 3.12.3, curl 8.5.0 and Git 2.43.0, except the first worked example, which was run again on December 21, 2026 against `octocat`. Its dates, commit IDs and request count can differ for you, because GitHub's answers change. The site, its users and its secrets are made up. Every lab service listens on `127.0.0.1` only and stops at the end of its block.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Collect what public sources say about an organization without touching its systems, and say which sources count as passive.
- Read a web stack's name and version from headers, error pages and page source, and remove the giveaways.
- Rebuild a repository from a served `.git` folder, find a deleted secret in its history, and close the exposure at deploy time and in the server.
- Turn a recon pass into a rate-limited script that writes a dated report you can compare run to run.

## Passive recon from public sources

### The problem

Northstar's web team is about to publish a research news site, and the security team wants to know what an outsider can learn before the outsider sends a single request to it. The answer starts well away from the site: search engines, certificate logs, web archives and code hosting.

### Sources that never touch the target

**Passive reconnaissance** is collecting information about a target from third-party sources, such as search engines, certificate logs, archives and code hosting, without sending anything to the target's own systems. **Active reconnaissance** is collecting it by sending requests to the target's systems, such as scans, fetching pages or guessing paths. The target can log active recon; it usually can't see passive recon at all. Active recon of network hosts, with Nmap and a written list of approved targets, comes in [Reconnaissance and enumeration](../22_Authorized_security_testing/22-02_recon.md) (Lesson 22.2); this lesson stays with web applications. MITRE ATT&CK files the passive kind under Reconnaissance as Search Open Websites/Domains (T1593, with sub-techniques for social media, search engines and code repositories) and Search Open Technical Databases (T1596, with Digital Certificates as T1596.003), and its detection notes for both say the same thing: the activity mostly happens outside the target's visibility. The defense is reducing what you publish.

Four sources do most of the work.

- **Search engines.** A **search operator** is a keyword with a colon that narrows a search engine's results, such as `site:`. Google documents `site:` as limiting results to a domain, URL or URL prefix, so `site:example.com` covers `example.com` and its subdomains. Testers call a query built from operators a dork. Google also says `site:` doesn't necessarily return every URL under a prefix, so an empty result proves nothing. Run dorks by hand, only against domains you're authorized to assess, and only through the search engine's own page; this lesson shows them as text and never runs one.
- **Certificate Transparency.** RFC 6962 (June 2013) describes append-only, publicly auditable logs of TLS certificates, so that domain holders can watch for certificates they didn't expect. The same openness means every certificate a company gets for `dev.` or `vpn.` publishes that name. Intruder's search above started from exactly that. You met the logs in [Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4); reading them for your own domain is how you find names you forgot you had.
- **Web archives.** The Internet Archive's Wayback Machine has a CDX API at `web.archive.org/cdx/search/cdx` that lists captures of a URL. `url=` is required, a trailing `/*` means every URL under that prefix, `output=json` returns rows with a header row first, `fl=` picks fields and `collapse=urlkey` keeps one row per URL. Old captures show pages, scripts and parameters a site has since removed, which may still answer.
- **Code hosting.** GitHub's REST API answers without signing in for public resources, at a primary rate limit of 60 requests an hour per IP address, reported in the `x-ratelimit-remaining` header. A public repository shows its commit history, author names and email addresses, and every file name in its tree.

![Passive reconnaissance uses third-party sources (search engines, Certificate Transparency, web archives, code hosting) that the target usually can't see, so the defense is publishing less; active reconnaissance sends requests the target can log and needs a written list of authorized targets.](assets/21-18-passive-active.svg)

### Worked example: what a GitHub account shows an outsider

The block makes the lab folder and a small helper, `ghjson.py`, that prints the useful fields from GitHub and Wayback answers. Then it asks, without signing in, for an account's public repositories, the newest commits and the file names of one of them, a repository name that an outsider can't see, and the first Wayback capture of the public repository's page. The block uses `octocat`, GitHub's demo account. Run it once as printed, then set `GH_USER`, `GH_REPO` and `GH_PRIVATE` to your own account, one of your public repositories and one of your private ones, and run it again.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m21lab/recon && cd ~/m21lab/recon
# Write ghjson.py: print the fields that matter from GitHub and Wayback API answers
cat > ghjson.py <<'PY'
"""Print the fields a recon pass needs from GitHub and Wayback API answers read on standard input (teaching helper).
Usage: ... | python3 ghjson.py repos|commits|tree|cdx"""
import json, re, sys
kind, data = sys.argv[1], json.load(sys.stdin)
if isinstance(data, dict) and 'message' in data:
    print('API answer:', data['message'])
elif kind == 'repos':
    for r in data:
        print('%-24s pushed %s  %s' % (r['name'], r['pushed_at'][:10], (r['description'] or '-')[:60]))
elif kind == 'commits':
    for c in data:
        print(c['sha'][:7], c['commit']['author']['date'][:10], c['commit']['author']['name'], '|', c['commit']['message'].split('\n')[0][:60])
elif kind == 'tree':
    names = [t['path'] for t in data['tree'] if t['type'] == 'blob']
    hits = [n for n in names if re.search(r'(secret|passw|token|key|\.env|vault|inventory|vars|config|\.ya?ml$)', n, re.I)]
    print('%d files; names worth reading first:' % len(names))
    for n in hits[:12]:
        print('  ' + n)
elif kind == 'cdx':
    print('%d captures' % max(len(data) - 1, 0))
    for row in data[1:11]:
        print('  ' + ' '.join(row))
PY
# GitHub's demo account, one of its public repositories, and a repository name an outsider can't see; swap in your own three
GH_USER=octocat; GH_REPO=Spoon-Knife; GH_PRIVATE=your-private-repo
# Ask GitHub, without signing in, for every public repository of the account, saving the headers too
curl -s -D gh-headers.txt "https://api.github.com/users/$GH_USER/repos?per_page=100" | python3 ghjson.py repos
# Show how many unauthenticated requests are left this hour
grep -i '^x-ratelimit-remaining' gh-headers.txt
# The three newest commits of the public repository, with author names
curl -s "https://api.github.com/repos/$GH_USER/$GH_REPO/commits?per_page=3" | python3 ghjson.py commits
# Every file name in that repository, filtered to names worth reading first
curl -s "https://api.github.com/repos/$GH_USER/$GH_REPO/git/trees/HEAD?recursive=1" | python3 ghjson.py tree
# A repository that is private or doesn't exist, as an outsider sees it
curl -s "https://api.github.com/repos/$GH_USER/$GH_PRIVATE" | python3 ghjson.py repos
# The first archived capture of the public repository's page
curl -s -m 60 "https://web.archive.org/cdx/search/cdx?url=github.com/$GH_USER/$GH_REPO&output=json&fl=timestamp,original,statuscode&collapse=urlkey" | python3 ghjson.py cdx
```

```text
boysenberry-repo-1       pushed 2024-05-26  Testing
git-consortium           pushed 2024-07-12  This repo is for demonstration purposes only.
hello-worId              pushed 2024-05-06  My first repository on GitHub.
Hello-World              pushed 2024-08-20  My first repository on GitHub!
linguist                 pushed 2024-08-14  Language Savant. If your repository's language is being repo
octocat.github.io        pushed 2024-08-11  -
Spoon-Knife              pushed 2024-08-21  This repo is for demonstration purposes only.
test-repo1               pushed 2024-03-07  -
x-ratelimit-remaining: 58
d0dd1f6 2014-02-12 The Octocat | Pointing to the guide for forking
bb4cc8d 2014-02-04 The Octocat | Create styles.css and updated README
a30c19e 2014-02-04 The Octocat | Created index page for future collaborative edits
3 files; names worth reading first:
API answer: Not Found
1 captures
  20131020114256 https://github.com/octocat/Spoon-Knife 200
```

Five requests, none of them to a server the account's owner runs. Each public repository came back with when it was last pushed, and each commit with the author name it was made under; for a person's account that's often a real name. The file filter found nothing to list among the demo's three files. In a company's repository, names such as `inventory.ini` or `settings.env` would appear there, and that's where leaked configuration hides. The private name answered `Not Found`, exactly as a repository that doesn't exist would, so an outsider can't tell which of the two it is. The archive listed one capture of the repository's page, from October 20, 2013, because the query asked for one row per address; for a company's main site the archive usually has years of captures.

### Check your understanding

1. Why does MITRE say passive recon is hard to detect, and what is the defense instead?
2. A `site:` search for a domain returns nothing about `dev.` hosts. What can you conclude?
3. Where did Intruder get its 40 million candidate host names, and why does that source exist?

## Fingerprinting a web stack

### The problem

The news site is ready on a lab port. Jordan Lee (`jlee`), who runs Northstar's web hardening, wants to know which product and version it announces before an attacker matches the version against a vulnerability list.

### Every response describes the server

[Monitoring and service identification](../05_Core_network_services/05-07_service-identification.md) (Lesson 5.7) read banners from mail and SSH servers. A web application gives away more, because every response carries headers and many pages carry the product's own markup. OWASP's Web Security Testing Guide, test WSTG-INFO-02, lists the main techniques: read the `Server` header, compare the order of headers with known servers, send malformed requests or unusual methods and read the error pages, and let scanners compare all of it with databases of known responses. Its remediation is to hide or change the server details in headers, put a hardened reverse proxy in front, and keep patching.

Five places to look on any app:

- **Headers:** `Server`, `X-Powered-By`, and session cookie names, which are often the product's default.
- **Error pages:** a missing page or an unsupported method often gets the framework's stock error page.
- **Page source:** a `generator` meta tag, comments, and version numbers in script URLs used to bust caches.
- **robots.txt:** RFC 9309 says its rules "are not a form of access authorization", and warns that listing paths there makes them discoverable.
- **Known paths:** an old admin page or a default file that only one product ships.

### Worked example: what the found site says about itself

The block writes the site, `site_app.py`, and `mksite.sh`, which builds the site the way Northstar's web team does: a Git repository in the folder the server publishes, with two commits. Then it starts the found site and asks it five things with `curl`.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/recon
# Write site_app.py: the research news site, in found or fixed mode, logging every request as JSON
cat > site_app.py <<'PY'
"""Northstar's research news site (teaching app): serves one folder over HTTP in found or fixed mode, logging every request.
found: names its software in headers and error pages and serves every file in the folder, dot folders included.
fixed: generic headers and errors, and refuses dot files and backup names even if they are in the folder.
Usage: python3 site_app.py found|fixed PORT DOCROOT LOGFILE"""
import json, os, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

mode, port, root, logf = sys.argv[1], int(sys.argv[2]), os.path.realpath(sys.argv[3]), sys.argv[4]
TYPES = {'.html': 'text/html; charset=utf-8', '.txt': 'text/plain; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css'}


class Site(BaseHTTPRequestHandler):
    server_version = 'NorthstarCMS/2.3.1' if mode == 'found' else 'web'
    def version_string(self):
        return BaseHTTPRequestHandler.version_string(self) if mode == 'found' else 'web'

    def log_message(self, *args):
        pass

    def send(self, code, body, ctype='text/html; charset=utf-8'):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        if mode == 'found':
            self.send_header('X-Powered-By', 'NorthstarCMS 2.3.1')
            self.send_header('Set-Cookie', 'nscms_session=guest; Path=/; HttpOnly')
        else:
            self.send_header('Set-Cookie', 'sid=guest; Path=/; HttpOnly')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)
        with open(logf, 'a') as f:
            f.write(json.dumps({'time': time.strftime('%H:%M:%S'), 'ip': self.client_address[0], 'method': self.command,
                                'path': self.path, 'status': code, 'size': len(body),
                                'agent': self.headers.get('User-Agent', '-')}) + '\n')

    def send_error(self, code, message=None, explain=None):
        if mode == 'found':
            return BaseHTTPRequestHandler.send_error(self, code, message, explain)
        self.close_connection = True
        self.send(code, b'<h1>Error</h1>\n')

    def not_found(self):
        if mode == 'found':
            self.send(404, ('<h1>404</h1>\n<p>NorthstarCMS 2.3.1: no route for %s (document root %s)</p>\n' % (self.path, root)).encode())
        else:
            self.send(404, b'<h1>Not found</h1>\n')

    def do_GET(self):
        path = self.path.split('?')[0]
        if path.endswith('/'):
            path += 'index.html'
        parts = [p for p in path.split('/') if p]
        if mode == 'fixed' and any(p.startswith('.') or p.endswith(('.bak', '.old', '~')) for p in parts):
            return self.not_found()
        full = os.path.realpath(os.path.join(root, *parts))
        if not full.startswith(root + os.sep) or not os.path.isfile(full):
            return self.not_found()
        with open(full, 'rb') as f:
            self.send(200, f.read(), TYPES.get(os.path.splitext(full)[1], 'application/octet-stream'))

    do_HEAD = do_GET


ThreadingHTTPServer(('127.0.0.1', port), Site).serve_forever()
PY
# Write mksite.sh: the web team's build, a Git repository in the document root with two commits
cat > mksite.sh <<'SH'
# Build the site the way the web team does: a Git repository cloned straight into the document root, two commits
mkdir -p www/static www/admin-old && cd www && git init -q -b main
# Commit as the web team's deploy account, with a made-up address
git config user.name "web-deploy"; git config user.email "web-deploy@northstar.localhost"
# The remote the team pushes to, with a deploy token in the URL (all made up)
git remote add origin https://web-deploy:nsgit_lab_4f1d2c8e9a@git.northstar.localhost/web/site.git
cat > index.html <<'HTML'
<!DOCTYPE html>
<html><head><meta name="generator" content="NorthstarCMS 2.3.1"><title>Northstar Research News</title>
<script src="/static/app.js?v=2.3.1"></script></head>
<body><h1>Northstar Research News</h1><p>Weekly notes from the lab.</p>
<!-- TODO remove /admin-old/ before launch -->
</body></html>
HTML
echo 'const API = "/api/v1/"; // NorthstarCMS 2.3.1 front end' > static/app.js
printf 'User-agent: *\nDisallow: /admin-old/\nDisallow: /backup/\n' > robots.txt
echo '<h1>Old admin (NorthstarCMS 2.1)</h1>' > admin-old/index.html
printf 'DB_HOST=db.northstar.localhost\nDB_PASSWORD=Winter-lab-2026\nREPORTS_TOKEN=nsr_lab_9b2e71c04d\n' > settings.env
git add -A && git commit -q -m "Site launch"
# A week later the team moves the settings out of the repository, and an editor leaves a backup copy behind
cp settings.env settings.env.bak && git rm -q settings.env && printf 'settings.env\n*.bak\n' > .gitignore
git add .gitignore && git commit -q -m "Move settings out of the repo"
cd ..
SH
# Write gitdump.py, for the next section: rebuild a repository from a served .git folder
cat > gitdump.py <<'PY'
"""Rebuild a Git repository from a web server that serves its .git folder (teaching tool: use it only on your own lab).
It fetches HEAD, the branch it names and the reflog, then follows every commit, tree and blob by its ID, at most about
20 requests a second. Loose objects only: real tools also read objects/info/packs and fetch pack files.
Usage: python3 gitdump.py BASE_URL OUTDIR"""
import os, re, sys, time, urllib.request, zlib

base, out = sys.argv[1].rstrip('/') + '/.git/', sys.argv[2]
open_url = urllib.request.build_opener(urllib.request.ProxyHandler({})).open   # straight to the lab app, never via a proxy
fetched = 0


def fetch(rel):
    global fetched
    time.sleep(0.05)
    try:
        with open_url(base + rel, timeout=10) as r:
            data = r.read()
    except Exception:
        return None
    fetched += 1
    path = os.path.join(out, '.git', rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)
    return data


for rel in ('HEAD', 'config', 'description', 'packed-refs', 'logs/HEAD'):
    fetch(rel)
head = open(os.path.join(out, '.git', 'HEAD')).read().strip()
todo = []
if head.startswith('ref: '):
    tip = fetch(head[5:])
    if tip:
        todo.append(tip.decode().strip())
else:
    todo.append(head)
log = os.path.join(out, '.git', 'logs', 'HEAD')
if os.path.exists(log):
    todo += re.findall(r'\b[0-9a-f]{40}\b', open(log).read())
seen = set()
while todo:
    sha = todo.pop()
    if sha in seen or sha == '0' * 40:
        continue
    seen.add(sha)
    raw = fetch('objects/%s/%s' % (sha[:2], sha[2:]))
    if raw is None:
        continue
    header, body = zlib.decompress(raw).split(b'\0', 1)
    kind = header.split(b' ')[0]
    if kind == b'commit':
        todo += re.findall(r'(?m)^(?:tree|parent) ([0-9a-f]{40})$', body.decode(errors='replace'))
    elif kind == b'tree':
        i = 0
        while i < len(body):
            j = body.index(b'\0', i)
            todo.append(body[j + 1:j + 21].hex())
            i = j + 21
print('files fetched:', fetched, '| objects:', len(seen))
PY
# Write sitelog.py: print the site's request log one line per request
cat > sitelog.py <<'PY'
"""Print the site's request log, one request per line, then a count by client. Usage: python3 sitelog.py LOGFILE"""
import collections, json, sys
lines = [json.loads(x) for x in open(sys.argv[1])]
for e in lines:
    print('%s %-7s %3d %6d %-30s %s' % (e['time'], e['method'], e['status'], e['size'], e['path'][:30], e['agent'][:24]))
print('requests by client:', dict(collections.Counter(e['agent'].split('/')[0] for e in lines)))
PY
# Write lab.sh: wait_port, call, and the found and fixed site addresses
cat > lab.sh <<'SH'
# Helpers for this lesson: every name ending in .localhost means this machine (127.0.0.1).
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
call() { curl --noproxy '*' -s -m 20 "$@"; }
SITE=http://site.northstar.localhost:21181; FIXED=http://site.northstar.localhost:21182
# Python's own resolver doesn't map .localhost names (curl does), so Python tools get the address itself
SITE_IP=http://127.0.0.1:21181
SH
# Load the helpers, start a fresh build folder state, and build the site into www
. ./lab.sh && rm -rf www found.log fixed.log && bash mksite.sh
# Start the found site on 21181 in the background and wait for it
python3 site_app.py found 21181 www found.log & S=$!; wait_port 21181
# 1. The home page's headers
call -I $SITE/ | tr -d '\r' | grep -i -E '^(server|x-powered-by|set-cookie):'
# 2. A page that doesn't exist
call $SITE/no-such-page
# 3. An unsupported method, and the title and message lines of the error page it gets
call -X PROPFIND $SITE/ | grep -E '<title>|Error code|Message:'
# 4. What the page source names: the generator tag, versioned script URLs and comments
call $SITE/ | grep -o -E '<meta name="generator"[^>]*>|src="[^"]*\?v=[^"]*"|<!--.*-->'
# 5. The paths robots.txt asks crawlers to skip, then one of them
call $SITE/robots.txt; call $SITE/admin-old/
# Stop the site and wait for it to exit
kill $S; wait 2>/dev/null
```

```text
Server: NorthstarCMS/2.3.1 Python/3.12.3
X-Powered-By: NorthstarCMS 2.3.1
Set-Cookie: nscms_session=guest; Path=/; HttpOnly
<h1>404</h1>
<p>NorthstarCMS 2.3.1: no route for /no-such-page (document root /home/learner/m21lab/recon/www)</p>
        <title>Error response</title>
        <p>Error code: 501</p>
        <p>Message: Unsupported method ('PROPFIND').</p>
        <p>Error code explanation: 501 - Server does not support this operation.</p>
<meta name="generator" content="NorthstarCMS 2.3.1">
src="/static/app.js?v=2.3.1"
<!-- TODO remove /admin-old/ before launch -->
User-agent: *
Disallow: /admin-old/
Disallow: /backup/
<h1>Old admin (NorthstarCMS 2.1)</h1>
```

The product and its version, `NorthstarCMS 2.3.1`, appear in the `Server` header, in `X-Powered-By`, in the cookie name, in the 404 page, in the generator tag and in the script URL. The `Server` header also names Python and its version, and the `PROPFIND` answer is Python's standard library error page, with its own title and wording, which an attacker recognizes even with the headers stripped. The 404 page adds the document root's path on disk. robots.txt pointed straight at an old admin page that still answers and names an older version, 2.1.

### Worked example: the same questions to the fixed site

The fix has two parts. The deploy copies only the files the site needs: `git archive` writes the committed tree, without the `.git` folder and without untracked leftovers. The fixed server sends generic headers and errors, and refuses dot files and backup names even if one slips into the folder. The page source and the old admin page still need editing by the team; the block deletes them from the release folder to show the result.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/recon && . ./lab.sh
# Make the release folder from the last commit only: no .git folder, no untracked files
rm -rf release && mkdir release && git -C www archive HEAD | tar -x -C release
# The team's edits: drop the generator tag, the version in the script URL, the comment, the old admin page and its robots line
sed -i -e '/generator/s/<meta name="generator"[^>]*>//' -e 's/?v=2.3.1//' -e '/<!--/d' release/index.html && rm -r release/admin-old && sed -i '/admin-old/d' release/robots.txt
# List what will be published
find release -type f | sort
# Start the fixed site on 21182 in the background and wait for it
python3 site_app.py fixed 21182 release fixed.log & S=$!; wait_port 21182
# The same questions, 1 to 3: headers, a missing page and an unsupported method
call -I $FIXED/ | tr -d '\r' | grep -i -E '^(server|x-powered-by|set-cookie):'; call $FIXED/no-such-page; call -X PROPFIND $FIXED/
# Questions 4 and 5: count giveaways left in the page source, then robots.txt and the old admin page's status
call $FIXED/ | grep -c -E 'generator|\?v=|<!--'; call $FIXED/robots.txt; call -o /dev/null -w '%{http_code}\n' $FIXED/admin-old/
# Stop the site and wait for it to exit
kill $S; wait 2>/dev/null
```

```text
release/.gitignore
release/index.html
release/robots.txt
release/static/app.js
Server: web
Set-Cookie: sid=guest; Path=/; HttpOnly
<h1>Not found</h1>
<h1>Error</h1>
0
User-agent: *
Disallow: /backup/
404
```

The headers now say only `web`, the errors are one generic line, and the page source has nothing left to match. One thing stays: `.gitignore` is in the release, because it's a committed file. The fixed server refuses it anyway, as the next section shows. Hiding a version is not the same as not being vulnerable; it only stops the cheapest match between a banner and a vulnerability list, so patching stays first.

### Check your understanding

4. Name three places in the found site's answers that gave away `NorthstarCMS 2.3.1`.
5. The fixed headers no longer name Python. Why did the found site's `PROPFIND` answer still identify it?
6. What does RFC 9309 say robots.txt is not, and what did the found site's robots.txt give an attacker?

## Exposed .git and leftover files

### The problem

The web team builds the site by committing in the document root, so the folder the server publishes contains `.git`. The team moved `settings.env` out of the repository in its second commit and added it to `.gitignore`.

### What a served .git folder contains

Git's repository layout puts everything in `.git`: `HEAD` names the current branch, `refs/heads/NAME` holds each branch's newest commit ID, `logs/` records every change to those refs, and `config` holds settings including remote URLs. Each object, a commit, a tree (a directory listing) or a blob (file content), is stored zlib-compressed in its own file under `objects/`, named by its ID: the first two hex characters are the folder and the other 38 the file name. A commit names its tree and its parents, and a tree names its blobs and subtrees. So anyone who can fetch `HEAD` can walk the whole history one predictable URL at a time, which is what Intruder's tool did.

An **exposed .git directory** is a Git repository's `.git` folder that a web server serves to anyone, letting them download the repository and its full history. MITRE lists it as CWE-527, Exposure of Version-Control Repository to an Unauthorized Control Sphere. Its leftovers come in the same category: editor backups (`.bak`, `~`), old copies and archives that nobody links to but the server will serve. The UK Government Digital Service's guidance on Git exposure gives the fixes: deploy only the files the application needs, explicitly deny `.git` in the web server, remove it from any live server where it's found, and keep secrets out of commits. Sysdig's 2024 EMERALDWHALE report shows the other side: a campaign that scanned lists of hundreds of millions of addresses for `/.git/config` and stole more than 15,000 cloud credentials.

### Worked example: rebuild the repository and read its history

The block checks two well-known files, rebuilds the repository with `gitdump.py`, then uses Git itself to read what it got. `gitdump.py` waits 50 milliseconds between requests and handles loose objects only; real tools also fetch pack files. It gets the address `127.0.0.1` itself: curl maps names ending in `.localhost` to this machine on its own, but in the course's first run Python's resolver didn't, and the script found nothing.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/recon && . ./lab.sh
# Start the found site again in the background and wait for it
python3 site_app.py found 21181 www found.log & S=$!; wait_port 21181
# Is the .git folder served? Ask for HEAD and config
call $SITE/.git/HEAD; call $SITE/.git/config
# Rebuild the repository into loot, following every object from HEAD and the reflog
rm -rf loot && python3 gitdump.py $SITE_IP loot
# Read the history Git can now see
git -C loot log --format='%h %an %s'
# The file the second commit removed, from the first commit
git -C loot show HEAD~1:settings.env
# The leftover backup next to it, which was never committed at all
call $SITE/settings.env.bak
# Stop the site and wait for it to exit
kill $S; wait 2>/dev/null
# What the site's log recorded: the last ten requests, then the count by client
python3 sitelog.py found.log | tail -11
```

```text
ref: refs/heads/main
[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[user]
	name = web-deploy
	email = web-deploy@northstar.localhost
[remote "origin"]
	url = https://web-deploy:nsgit_lab_4f1d2c8e9a@git.northstar.localhost/web/site.git
	fetch = +refs/heads/*:refs/remotes/origin/*
files fetched: 17 | objects: 12
a5bf038 web-deploy Move settings out of the repo
feaa9a3 web-deploy Site launch
DB_HOST=db.northstar.localhost
DB_PASSWORD=Winter-lab-2026
REPORTS_TOKEN=nsr_lab_9b2e71c04d
DB_HOST=db.northstar.localhost
DB_PASSWORD=Winter-lab-2026
REPORTS_TOKEN=nsr_lab_9b2e71c04d
23:28:18 GET     200     51 /.git/objects/27/af6ba858fcd57 Python-urllib/3.12
23:28:18 GET     200     72 /.git/objects/fc/bdd8287a69a73 Python-urllib/3.12
23:28:18 GET     200    105 /.git/objects/31/e174f7b78970b Python-urllib/3.12
23:28:18 GET     200     61 /.git/objects/2c/7a535ae6f999c Python-urllib/3.12
23:28:18 GET     200    226 /.git/objects/c9/3081322f9994a Python-urllib/3.12
23:28:18 GET     200     55 /.git/objects/aa/c82082ad84036 Python-urllib/3.12
23:28:18 GET     200     53 /.git/objects/f2/2c8fd3e205261 Python-urllib/3.12
23:28:18 GET     200    189 /.git/objects/05/9c997b7edfc8b Python-urllib/3.12
23:28:19 GET     200     35 /.git/objects/8e/d8a590de858b0 Python-urllib/3.12
23:28:19 GET     200     92 /settings.env.bak              curl/8.5.0
requests by client: {'curl': 8, 'Python-urllib': 18}
```

From two files anyone could guess, the remote URL in `config` handed over a deploy token, and the walk rebuilt both commits. The password and API token removed in "Move settings out of the repo" were in the first commit all along, and the editor's backup served the current copy directly. The log shows the defender's view: a burst of requests for `/.git/` paths from `Python-urllib`, the default user agent of Python's URL library. [Secrets in code and pipelines](../20_Secure_development_and_supply_chain/20-05_secrets-in-code.md) (Lesson 20.5)'s rule applies: anything that was in history is exposed, so the password and both tokens must be rotated, not just deleted.

### Worked example: the fixed deploy

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/recon && . ./lab.sh
# Start the fixed site on the release folder in the background and wait for it
python3 site_app.py fixed 21182 release fixed.log & S=$!; wait_port 21182
# The same requests, with status codes only
for p in /.git/HEAD /.git/config /settings.env.bak /.gitignore; do call -o /dev/null -w "%{http_code} $p\n" $FIXED$p; done
# Is there a .git folder or a backup in the release at all?
find release -name .git -o -name '*.bak' | wc -l
# Stop the site and wait for it to exit
kill $S; wait 2>/dev/null
```

```text
404 /.git/HEAD
404 /.git/config
404 /settings.env.bak
404 /.gitignore
0
```

All four requests got 404, and the release has no `.git` folder or backup to serve in the first place. Two independent layers: the deploy that never copies them, and the server rule that refuses them if a later deploy does.

### Check your understanding

7. Why could `gitdump.py` fetch the whole history from a few guessable file names?
8. The team removed `settings.env` in a commit and ignored it. Why was the password still exposed, and what must happen to it now?
9. Which two layers stopped the exposure in the fixed deploy, and why have both?

## A recon script with a dated report

### The problem

Jordan wants the same checks every week, on every new site, with a record of what changed. Typing the commands each time loses that record.

### What the script does

`recon.sh` turns the last two sections into one rate-limited pass. It takes options with `getopts`, `-u` for the base URL, `-o` for the output folder and `-d` for the seconds between requests, and refuses to run without a URL. It writes each run into its own folder named by host and time, `reports/HOST/YYYY-MM-DD_HHMMSS/report.md`, so runs never overwrite each other and two reports can be compared with `diff`. It sends its own user agent, `northstar-recon/1.0`, so the target's logs show exactly which requests were the assessment. And it only reads: the home page, robots.txt and its paths, and a short list of leftover files. The next lesson, [Content discovery and fuzzing](21-19_content-discovery-and-fuzzing.md) (Lesson 21.19), replaces that short list with full wordlists.

To run it on a schedule, a crontab line such as `0 6 * * 1 $HOME/m21lab/recon/recon.sh -u http://site.northstar.localhost:21182 -o $HOME/m21lab/recon/reports` would run it every Monday at 06:00; the course didn't install one. A scheduled scan still needs the same authorization as a manual one.

### Worked example: two reports and the difference

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/recon && . ./lab.sh
# Write recon.sh: one rate-limited pass over a web app, written to a dated report
cat > recon.sh <<'SH'
#!/bin/bash
# recon.sh: a light, rate-limited recon pass over one web application you are authorized to test, with a dated report.
# usage: recon.sh -u BASE_URL [-o OUTDIR] [-d SECONDS_BETWEEN_REQUESTS]
set -u
usage() { echo "usage: $0 -u BASE_URL [-o OUTDIR] [-d SECONDS_BETWEEN_REQUESTS]" >&2; exit 2; }
url=; out=reports; delay=0.2
while getopts 'u:o:d:h' opt; do
  case $opt in u) url=${OPTARG%/} ;; o) out=$OPTARG ;; d) delay=$OPTARG ;; *) usage ;; esac
done
[ -n "$url" ] || usage
host=$(printf '%s' "$url" | sed -E 's#^https?://##; s#/.*##; s#:#_#')
dir="$out/$host/$(date +%Y-%m-%d_%H%M%S)"
mkdir -p "$dir"
# get PATH: one request after the delay; saves headers and body, prints "status size"
get() { sleep "$delay"; curl --noproxy '*' -s -m 10 -A "northstar-recon/1.0" -D "$dir/h.tmp" -o "$dir/b.tmp" -w '%{http_code} %{size_download}' "$url$1"; }
{
  echo "# Recon report for $url"
  echo "Run $(date -u +%Y-%m-%dT%H:%M:%SZ) by $(whoami), ${delay}s between requests"
  echo
  echo "## Software named by the home page"
  get / > /dev/null
  grep -i -E '^(server|x-powered-by|set-cookie):' "$dir/h.tmp" | tr -d '\r' | sed 's/^/- /'
  grep -o -i -E '<meta name="generator"[^>]*>|src="[^"]*\?v=[^"]*"' "$dir/b.tmp" | sed 's/^/- /'
  echo
  echo "## Paths robots.txt asks crawlers to skip"
  get /robots.txt > /dev/null
  disallowed=$(grep -i '^Disallow:' "$dir/b.tmp" | awk '{print $2}')
  for p in $disallowed; do echo "- $p $(get "$p")"; done
  echo
  echo "## Leftover files (status and size)"
  for p in /.git/HEAD /.git/config /.env /settings.env /settings.env.bak /index.html.bak /backup.zip; do echo "- $p $(get "$p")"; done
} > "$dir/report.md"
rm -f "$dir/h.tmp" "$dir/b.tmp"
echo "$dir/report.md"
SH
# Make it executable and check the usage message without a URL
chmod +x recon.sh && ./recon.sh; echo "exit $?"
# Start both sites in the background and wait for them
python3 site_app.py found 21181 www found.log & A=$!; python3 site_app.py fixed 21182 release fixed.log & B=$!; wait_port 21181; wait_port 21182
# One pass over each, a quarter second between requests, keeping the report paths
F=$(./recon.sh -u $SITE -d 0.25); X=$(./recon.sh -u $FIXED -d 0.25)
# Stop both sites and wait for them to exit
kill $A $B; wait 2>/dev/null
# Show the found site's report
cat "$F"
# Compare the two reports, skipping the title and run lines; diff exits 1 when they differ
diff <(tail -n +3 "$F") <(tail -n +3 "$X"); echo "diff exit $?"
```

```text
exit 2
# Recon report for http://site.northstar.localhost:21181
Run 2026-12-04T06:28:19Z by learner, 0.25s between requests

## Software named by the home page
- Server: NorthstarCMS/2.3.1 Python/3.12.3
- X-Powered-By: NorthstarCMS 2.3.1
- Set-Cookie: nscms_session=guest; Path=/; HttpOnly
- <meta name="generator" content="NorthstarCMS 2.3.1">
- src="/static/app.js?v=2.3.1"

## Paths robots.txt asks crawlers to skip
- /admin-old/ 200 38
- /backup/ 404 170

## Leftover files (status and size)
- /.git/HEAD 200 21
- /.git/config 200 305
- /.env 404 167
- /settings.env 404 175
- /settings.env.bak 200 92
- /index.html.bak 404 177
- /backup.zip 404 173
3,7c3,4
< - Server: NorthstarCMS/2.3.1 Python/3.12.3
< - X-Powered-By: NorthstarCMS 2.3.1
< - Set-Cookie: nscms_session=guest; Path=/; HttpOnly
< - <meta name="generator" content="NorthstarCMS 2.3.1">
< - src="/static/app.js?v=2.3.1"
---
> - Server: web
> - Set-Cookie: sid=guest; Path=/; HttpOnly
10,11c7
< - /admin-old/ 200 38
< - /backup/ 404 170
---
> - /backup/ 404 19
14,20c10,16
< - /.git/HEAD 200 21
< - /.git/config 200 305
< - /.env 404 167
< - /settings.env 404 175
< - /settings.env.bak 200 92
< - /index.html.bak 404 177
< - /backup.zip 404 173
---
> - /.git/HEAD 404 19
> - /.git/config 404 19
> - /.env 404 19
> - /settings.env 404 19
> - /settings.env.bak 404 19
> - /index.html.bak 404 19
> - /backup.zip 404 19
diff exit 1
```

The found site's report holds every finding of this lesson in one page: the software and version, a disallowed path that answers with 200, and three leftovers that answer with 200, `/.git/HEAD`, `/.git/config` and the settings backup. The fixed site's report differs on exactly those lines. Kept in dated folders, the reports also answer the question a weekly run is for: did anything new start answering since last time?

### Check your understanding

10. Why does the script name each report folder by host and time instead of using one file?
11. What does sending its own user agent give the people who read the target's logs?

## Common mistakes

**Running dorks or archive queries against someone else's domain because the data is public.** Passive sources still record who asked. Recon belongs inside the same written scope as any test.

**Treating an empty search as proof.** Google says `site:` doesn't return every URL, and an archive with no captures only means nobody archived it.

**Hiding the version and calling it fixed.** Removing banners only stops the cheapest matching. Patch first, then stop advertising.

**Deleting a secret from the repository and moving on.** It stays in history, and a served `.git` folder hands over that history. Rotate anything that was ever committed.

**Deploying with `git clone` or a whole-folder copy into the document root.** Deploy a build of the files the site needs, and deny dot files and backup names in the server as a second layer.

## Try it

This exercise takes about 25 minutes. Work in `~/m21lab/recon` for every part. Part 1 needs `found.log`, Part 2 needs `recon.sh`, `www` and `release`, and Part 3 needs `www`; if any is missing, rerun the lesson's blocks in order. Nothing here needs sudo or the network.

**Part 1: What the log shows**

Purpose: find the exposure from the defender's side, in the site's own log.

Do: list each client in the found site's log with how many of its requests went to a dot path or a backup name, and how many of those were answered with 200.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/recon
# Count, per client, the requests for dot paths or backup names, and how many got a 200
python3 -c "import json, re, collections; c = collections.Counter(); ok = collections.Counter(); [(c.update([e['agent']]), ok.update([e['agent']] if e['status'] == 200 else [])) for e in map(json.loads, open('found.log')) if re.search(r'/\.|\.bak$|~$', e['path'])]; [print(a, c[a], ok[a]) for a in c]"
```

```text
curl/8.5.0 3 3
Python-urllib/3.12 18 17
northstar-recon/1.0 5 3
```

Expected: three clients: curl for the lesson's own three checks, Python's URL library with many requests, and the recon script with a few, most answered with 200. If `Python-urllib` were an attacker, what would they change first, and what would still give them away?

**Part 2: A new leftover, caught by the next report**

Purpose: use the dated reports to notice a change.

Do: leave an editor backup of the home page in the found site's folder, run the script again, and compare the newest report with the previous one.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/recon && . ./lab.sh
# An editor leaves a backup of the home page in the document root
cp www/index.html www/index.html.bak
# Start the found site, run one more pass, and stop the site
python3 site_app.py found 21181 www found.log & S=$!; wait_port 21181; ./recon.sh -u $SITE -d 0.25 > /dev/null; kill $S; wait 2>/dev/null
# Compare the two newest reports for the found site, skipping the run line
R=$(ls -d reports/site.northstar.localhost_21181/* | tail -2); diff <(tail -n +3 $(echo $R | cut -d' ' -f1)/report.md) <(tail -n +3 $(echo $R | cut -d' ' -f2)/report.md); echo "diff exit $?"
```

```text
19c19
< - /index.html.bak 404 177
---
> - /index.html.bak 200 307
diff exit 1
```

Expected: one changed line, `/index.html.bak` going from 404 to 200. What would the same pass show against the fixed site, and why?

**Part 3: A check before deploying**

Purpose: stop the exposure before it reaches a server.

Do: write the check a deploy pipeline would run on the folder it's about to publish, and run it on both folders.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/recon
# For each folder, list anything a web server should never publish: dot folders and files, and backup names
for d in www release; do echo "$d: $(find $d \( -name '.*' -o -name '*.bak' -o -name '*~' \) -prune -print | sort | tr '\n' ' ')"; done
```

```text
www: www/.git www/.gitignore www/index.html.bak www/settings.env.bak 
release: release/.gitignore 
```

Expected: `www` lists the `.git` folder, `.gitignore` and the backups; `release` lists only `.gitignore`. Should a pipeline fail on `.gitignore` too, or allow it, and what would you want the server to do either way?

## Summary

- Passive reconnaissance uses search engines, Certificate Transparency logs, web archives and code hosting, and never touches the target, so the defense is reducing what you publish, not detection.
- Search operators narrow results but never prove absence; run them only inside your scope.
- Certificate logs publish every host name you get a public certificate for, which is how Intruder found 40 million candidates.
- A web app names its stack in headers, cookie names, error pages, page source and robots.txt. Generic headers and errors, and a reverse proxy, remove the cheap matches; patching still comes first.
- A served `.git` folder lets anyone rebuild the repository and its full history, deleted secrets included. Deploy a build without it, deny dot files and backup names in the server, and rotate every secret that was ever committed.
- The site's own log shows the walk: bursts of `/.git/` requests from one client.
- A scripted recon pass with options, a rate limit, its own user agent and dated reports turns one-off checks into a record you can compare week to week.

### Key terms

- **Passive reconnaissance:** Collecting information about a target from third-party sources, such as search engines, certificate logs, archives and code hosting, without sending anything to the target's own systems.
- **Active reconnaissance:** Collecting information about a target by sending requests to its systems, such as scans, page fetches or path guessing, which the target can log.
- **Search operator:** A keyword with a colon, such as `site:`, that narrows a search engine's results; a query built from them is often called a dork.
- **Exposed .git directory:** A Git repository's `.git` folder served by a web server to anyone, letting them download the repository and its full history.

## Check your answers

1. **It mostly happens outside the target's visibility, on third-party services.** The target sees nothing to detect, so the defense is publishing less: fewer names in certificates, nothing sensitive in public repositories, and old pages removed.
2. **Nothing.** Google says `site:` doesn't necessarily return every URL under a prefix. The hosts may exist and simply not be indexed.
3. **From Certificate Transparency data, choosing names with prefixes such as `app`, `admin` and `dev`.** The logs exist so that anyone, domain holders included, can audit which certificates CAs issue; that makes every logged name public.
4. **Any three of:** the `Server` header, `X-Powered-By`, the `nscms_session` cookie name, the 404 page, the generator meta tag and the `?v=2.3.1` script URL.
5. **The found site sent Python's standard error page for the unsupported method.** That page has a recognizable layout of its own, the kind of default error page WSTG-INFO-02 uses to identify a server when headers are hidden. The fixed site replaced it with a one-line generic error.
6. **It is not a form of access authorization.** The found robots.txt listed `/admin-old/`, which answered with an old admin page naming version 2.1.
7. **Git stores every object in a file named by its ID, and each commit and tree names the IDs it points to.** Starting from `HEAD`, which always has the same name, every other file's URL can be computed.
8. **The first commit still contained `settings.env`, and the served `.git` folder included that commit.** Removing a file in a later commit doesn't remove it from history. The password and both tokens must be rotated.
9. **A deploy that publishes only the committed files, built with `git archive`, and a server rule that refuses dot files and backup names.** Either alone fails the day someone changes the deploy or the server; together, one mistake isn't enough.
10. **So no run overwrites another, and any two runs can be compared.** The folder name records which host and when, and `diff` between two reports shows what started or stopped answering.
11. **It separates the assessment's requests from everyone else's.** Defenders can confirm which requests were the authorized test, and anything similar from another user agent stands out.

**Try it answers.**

1. The real run printed three clients: `curl` with 3 requests, all answered with 200, `Python-urllib/3.12` with 18, of which 17 got 200 (`packed-refs` doesn't exist in this repository), and `northstar-recon/1.0` with 5, of which 3 got 200. **An attacker would change the user agent first; the burst of `/.git/` paths from one address within a second or two would still give them away.**
2. The real run printed one changed line: `/index.html.bak` from 404 to 200. **Against the fixed site it would stay 404, because the server refuses backup names even if one lands in the release folder.**
3. The real run listed the `.git` folder, `.gitignore`, `index.html.bak` and `settings.env.bak` for `www`, and only `.gitignore` for `release`. **Either choice is reasonable if it's deliberate: allowing `.gitignore` is harmless because the server refuses dot files, and failing on it keeps the rule simple. The server should refuse dot files either way.**

## Sources and further reading

Sources and facts checked as of December 3, 2026.

- Intruder, [We found 28,000 .git repos sitting wide open](https://intruder.io/research/api-keys-bank-details-disciplinary-files-what-28-000-exposed-git-repos-gave-up) (Tom Steer, August 20, 2026): candidates from stored Certificate Transparency data, 3.5 million live hosts, 28,000 exposed repositories, the secret counts, credentials still active, and the files its tool requests.
- Sysdig Threat Research Team, [EMERALDWHALE](https://www.sysdig.com/blog/emeraldwhale) (October 30, 2024): scanning for `/.git/config` from target lists, more than 15,000 cloud credentials stolen.
- MITRE ATT&CK: [T1593 Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593/) and [T1596.003 Search Open Technical Databases: Digital Certificates](https://attack.mitre.org/techniques/T1596/003/), with their detection notes. MITRE, [CWE-527: Exposure of Version-Control Repository to an Unauthorized Control Sphere](https://cwe.mitre.org/data/definitions/527.html).
- Google Search Central, [the site: search operator](https://developers.google.com/search/docs/monitor-debug/search-operators/all-search-site): what it matches and that it doesn't return every URL.
- IETF, [RFC 6962: Certificate Transparency](https://www.rfc-editor.org/rfc/rfc6962.html) (June 2013, Experimental) and [RFC 9309: Robots Exclusion Protocol](https://www.rfc-editor.org/rfc/rfc9309.html) (September 2022): rules "are not a form of access authorization"; listed paths become discoverable.
- Internet Archive, [Wayback CDX Server API](https://github.com/internetarchive/wayback/blob/master/wayback-cdx-server/README.md): `url`, prefix matching, `output=json`, `fl`, `collapse`.
- GitHub REST API documentation: [commits](https://docs.github.com/en/rest/commits/commits?apiVersion=2022-11-28), [trees](https://docs.github.com/en/rest/git/trees?apiVersion=2022-11-28) and [rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api?apiVersion=2022-11-28): unauthenticated access to public resources, 60 requests an hour, `x-ratelimit-remaining`.
- OWASP Web Security Testing Guide, [WSTG-INFO-02 Fingerprint Web Server](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server).
- Git documentation: [gitrepository-layout](https://git-scm.com/docs/gitrepository-layout) and Pro Git, [Git Objects](https://git-scm.com/book/en/v2/Git-Internals-Git-Objects): `HEAD`, refs, logs, config, and loose objects stored zlib-compressed under their ID.
- UK Government Digital Service, [GIT configuration exposure](https://www.security.gov.uk/?p=21918): deny `.git` in the web server, deploy only needed files, remove exposed folders, keep secrets out of commits.
- WSL2 Ubuntu 24.04 runs on December 3, 2026 with Python 3.12.3, curl 8.5.0 and Git 2.43.0: every header, error page, rebuilt commit and log line shown. The GitHub and Wayback answers in the first worked example come from a run on December 21, 2026.

---

Previous: [SAML and JWT signature flaws](21-17_saml-and-jwt-signature-flaws.md) (Lesson 21.17)

[Module 21 overview](00_Module_overview.md)

Next: [Content discovery and fuzzing](21-19_content-discovery-and-fuzzing.md) (Lesson 21.19)

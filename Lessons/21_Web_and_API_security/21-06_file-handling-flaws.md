# Lesson 21.6: Uploads, traversal and deserialization

Module 21: Web and API security · about 90 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

In late January 2023, the Cl0p ransomware group began exploiting a zero-day flaw (one attackers were using before any fix existed) in Fortra's GoAnywhere MFT, a managed file transfer product that organizations use to move files with partners. According to CISA and FBI joint advisory AA23-158A of June 7, 2023, the group claimed to have exfiltrated data affecting about 130 victims over 10 days. The flaw, CVE-2023-0669, was in the product's License Response Servlet (a Java component that handles one kind of web request): it deserialized an object supplied by the requester, before any sign-in, and that object could make the server run commands. NVD published it on February 6, 2023, CISA added it to the Known Exploited Vulnerabilities catalog on February 10, and Fortra fixed it in version 7.1.2.

File features are where web applications touch the server's own disk and the server's own code. A filename becomes a path, an uploaded file becomes something the server stores and later serves, and saved data becomes objects the program rebuilds. Northstar's portal does all three: researchers upload dataset files, download them by name, and save search settings. This lesson breaks each one on a lab copy and shows the fix holding.

## Before you start

- Recall absolute and relative paths from [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1), and file permissions from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2).
- Recall content types and headers from [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3), stored XSS from [Cross-site scripting](21-04_xss.md) (Lesson 21.4), and the KEV catalog from [CVE, CWE and CVSS](../18_Vulnerability_management/18-03_cve-and-cvss.md) (Lesson 18.3).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and curl. Nothing needs root or extra packages. Tested on Kali Rolling with Python 3.13.12 and curl 8.20.0, and re-run on Ubuntu 24.04 under WSL2 on November 13, 2026 with Python 3.12.3 and curl 8.5.0, with the same output.

The file service, settings and token are made up; the token is labeled `FAKE`. The "secret" the traversal reaches is a file in your own lab folder, and the deserialization payload only makes the server print one line. The upload helper uses curl's `--url-query`, which needs curl 7.87 or later. Each app listens on `127.0.0.1` only and stops at the end of its block. Work in `~/m21lab/files`.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Find upload handling that trusts the user's filename or file type, and fix it with generated names, an extension allowlist and safe serving headers.
- Show path traversal with `../` and absolute paths, and contain file access by resolving the path and checking it stays inside the base folder.
- Explain why deserializing untrusted data can run code, and replace it with a data-only format.
- Inspect a pickle without loading it.

## Uploads, traversal and deserialization

### The problem

Version 1 of the portal's file service was written for convenience. Uploads keep whatever name the researcher gives them. Downloads take a filename in the URL. Saved search settings are Python objects sent back and forth with `pickle`, because that was one line of code. Jordan Lee (`jlee`) wants each of those checked before more researchers get access.

### Uploads

An **Unrestricted file upload** is a flaw where an application accepts an uploaded file without enforcing what it may be called, what type it may be, where it's stored or how it's served, so the upload can overwrite files, become active content or run on the server. The dangerous decisions are the user's filename, the user's claimed type, and how the file is served back. If the server serves an uploaded `.html` file as `text/html` from the portal's own origin, it's stored XSS with extra steps. If uploads land in a folder the web server executes, such as one that runs `.php` or `.aspx` files, an upload is a web shell: a script the attacker then runs through the browser to control the server.

The OWASP File Upload Cheat Sheet sets these core rules: allow only the extensions the business needs, don't trust the `Content-Type` header, give stored files names the application generates, store them outside the web root (the folder a web server serves files from directly), limit size, and only let authorized users upload.

### Worked example: upload as found

The block writes the lab files, including a made-up `config/settings.ini` that stands for a configuration file the service must never serve, and `files_app.py`. Version 1 stores three uploads: a CSV, an HTML file and the CSV again under the name `../escaped.txt`. Then it checks the type the HTML file is served with and lists the lab folder.

`lab.sh` holds three shell functions, and `. ./lab.sh` runs it in your current shell so they stay defined. `wait_port PORT` tries to open a TCP connection to the port through bash's `/dev/tcp` feature, up to 50 times 0.2 seconds apart, and prints `port N not ready` if the app never answers. `upload PORT FILE NAME` sends the file's exact bytes as the request body (`--data-binary @FILE`) and adds `name=NAME`, percent-encoded, to the URL (`--url-query`). `download PORT NAME` sends a GET request with `file=NAME` percent-encoded into the query string (`-G --data-urlencode`). In every curl line, `--noproxy '*'` ignores any proxy set in your environment, `-s` hides progress output and `-m 5` gives up after 5 seconds. The app starts in the background with `&`, `$!` saves its process ID in `APP`, and `kill $APP; wait` stops it at the end. In the header check, `-D -` prints the response headers, `-o /dev/null` throws the body away and `grep -i` keeps the matching header whatever its case.

**Linux**

```bash
# Make the lab folder for this lesson and move into it
mkdir -p ~/m21lab/files && cd ~/m21lab/files
# Start clean: remove earlier uploads and escaped.txt, then make the uploads and config folders
rm -rf uploads escaped.txt && mkdir -p uploads config
# Write the made-up settings file holding a FAKE export token, the "secret" outside uploads/
printf '[portal]\nexport_token = FAKE-export-token-0001 (made up)\n' > config/settings.ini
# Write a small CSV to upload
printf 'sample,rows\nA1,12\n' > report.csv
# Write a small HTML page to upload
printf '<b id="marker">uploaded page</b>\n' > notes.html
# Write files_app.py: the made-up dataset file service (upload, download, settings) as found (v1) or fixed (v2)
cat > files_app.py <<'PY'
"""Teaching app: Northstar's dataset file service, v1 (as found) or v2 (fixed).
Made-up data, loopback only. Usage: python3 -u files_app.py v1|v2 PORT"""
import hashlib, http.server, json, os, pickle, sys
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
MODE, PORT = sys.argv[1], int(sys.argv[2])
BASE = Path('uploads').resolve()
TYPES = {'.csv': 'text/csv', '.txt': 'text/plain', '.html': 'text/html'}
ALLOWED = {'.csv', '.txt'}

class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def reply(self, code, body, ctype='text/plain', extra=()):
        data = body if isinstance(body, bytes) else (body + '\n').encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_POST(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        data = self.rfile.read(int(self.headers['Content-Length']))
        if url.path == '/upload':
            name = q['name'][0]
            if MODE == 'v1':
                path = os.path.join('uploads', name)                   # the user's name, as given
            else:
                ext = Path(name).suffix.lower()
                if ext not in ALLOWED:
                    return self.reply(400, 'refused: only .csv and .txt uploads')
                path = BASE / (hashlib.sha256(data).hexdigest()[:12] + ext)   # the app's name
            with open(path, 'wb') as f:
                f.write(data)
            return self.reply(200, 'stored as %s' % os.path.relpath(path))
        if url.path == '/settings':
            if MODE == 'v1':
                settings = pickle.loads(data)                           # saved search settings
            else:
                try:
                    settings = json.loads(data)
                except ValueError:
                    return self.reply(400, 'refused: settings must be JSON')
                if not isinstance(settings, dict) or set(settings) - {'dataset', 'rows'}:
                    return self.reply(400, 'refused: unexpected settings')
            return self.reply(200, 'settings loaded: %r' % (settings,))
        self.reply(404, 'not found')
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != '/download':
            return self.reply(404, 'not found')
        name = parse_qs(url.query)['file'][0]
        if MODE == 'v1':
            path = os.path.join('uploads', name)
        else:
            path = (BASE / name).resolve()
            if not path.is_relative_to(BASE):
                return self.reply(404, 'not found')
        try:
            data = open(path, 'rb').read()
        except OSError:
            return self.reply(404, 'not found')
        if MODE == 'v1':
            return self.reply(200, data, TYPES.get(Path(path).suffix, 'application/octet-stream'))
        return self.reply(200, data, 'text/plain',
                          [('Content-Disposition', 'attachment'), ('X-Content-Type-Options', 'nosniff')])

http.server.HTTPServer(('127.0.0.1', PORT), App).serve_forever()
PY
# Write lab.sh: wait_port, upload PORT FILE NAME (sends the file's bytes with name= in the URL) and download PORT NAME (GET with file= in the query string)
cat > lab.sh <<'SH'
# Helpers for this lesson: everything on 127.0.0.1.
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
upload() { curl --noproxy '*' -s -m 5 --data-binary @$2 --url-query "name=$3" http://127.0.0.1:$1/upload; }
download() { curl --noproxy '*' -s -m 5 -G --data-urlencode "file=$2" http://127.0.0.1:$1/download; }
SH
# Load the three helpers into this shell
. ./lab.sh
# Start v1 on port 21601 in the background, unbuffered (-u) so its log lines reach v1.log at once
python3 -u files_app.py v1 21601 > v1.log & APP=$!
# Wait until it answers
wait_port 21601
# Upload the CSV under its own name
upload 21601 report.csv report.csv
# Upload the HTML page under its own name
upload 21601 notes.html notes.html
# Upload the CSV with a name that climbs out of uploads/
upload 21601 report.csv ../escaped.txt
# Ask for the uploaded HTML page and print only its Content-Type header (-D - prints headers, body thrown away)
curl --noproxy '*' -s -m 5 -D - -o /dev/null 'http://127.0.0.1:21601/download?file=notes.html' | grep -i '^content-type'
# List the lab folder: escaped.txt landed outside uploads/
ls
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
```
```text
stored as uploads/report.csv
stored as uploads/notes.html
stored as escaped.txt
Content-Type: text/html
config
escaped.txt
files_app.py
lab.sh
notes.html
report.csv
uploads
v1.log
```

The CSV went where expected. The HTML file was stored and served back as `text/html`, so a browser would render it, and run any script in it, in the portal's origin. And the third upload was stored as `escaped.txt`, outside the `uploads` folder, because the server built the path from the user's name. A name like `../files_app.py` would have overwritten the application itself.

### Traversal

**Path traversal** is a flaw where user input that names a file is used to build a path without containing it, so `../` sequences or an absolute path reach files outside the intended folder. OWASP's page shows both forms and encoded variants such as `%2e%2e%2f` for `../`. Python adds a trap of its own: `os.path.join` discards everything before an absolute component. Its documentation says so plainly, and `os.path.join('uploads', '/etc/hostname')` is just `/etc/hostname`.

### Worked example: download as found

The download handler joins `uploads` with the `file` parameter. The block asks for the configuration file twice, once with `../` and once with an absolute path.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/files && . ./lab.sh
# Start v1 in the background, logging to v1.log
python3 -u files_app.py v1 21601 > v1.log & APP=$!
# Wait until it answers
wait_port 21601
# Download the settings file by climbing out of uploads/ with ../
download 21601 ../config/settings.ini
# Download it again by its absolute path
download 21601 "$HOME/m21lab/files/config/settings.ini"
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
```
```text
[portal]
export_token = FAKE-export-token-0001 (made up)
[portal]
export_token = FAKE-export-token-0001 (made up)
```

Both returned the fake export token. With a real configuration file, that's a credential; with an absolute path, it's any file the service account can read. Notice that neither request needed a sign-in in this lab, but sign-in wouldn't help: a researcher is allowed to download, and this is still a file she must never see.

### Worked example: the fixed service

Version 2 changes four things. Uploads must end in `.csv` or `.txt`, checked from the name's suffix, and are stored under a name the server builds from the content's SHA-256 hash, so the user's name never reaches the filesystem. Downloads build the path with `BASE / name` (an absolute `name` replaces `BASE`, just as with `os.path.join`) and call `Path.resolve()`, which turns it into a full path, following `..` and symbolic links ([Files and filesystems](../02_How_computers_work/02-05_filesystems.md) (Lesson 2.5)). Then `is_relative_to(BASE)` (Python 3.9 and later) refuses anything that isn't inside `uploads`, so a symbolic link placed inside `uploads` that points elsewhere is refused too. And files are served as `text/plain` with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`, so a browser offers them as a download rather than displaying them, and doesn't sniff the content (guess a type from the bytes, which could turn plain text into HTML).

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/files && . ./lab.sh
# Empty the uploads folder
rm -rf uploads && mkdir uploads
# Start the fixed v2 on port 21602 in the background, logging to v2.log
python3 -u files_app.py v2 21602 > v2.log & APP=$!
# Wait until it answers
wait_port 21602
# Upload the CSV
upload 21602 report.csv report.csv
# Upload the HTML page (v2 refuses it)
upload 21602 notes.html notes.html
# Upload the CSV with a name that tries to climb out of uploads/
upload 21602 report.csv ../escaped2.txt
# Try the ../ download against v2
download 21602 ../config/settings.ini
# Try the absolute path download against v2
download 21602 "$HOME/m21lab/files/config/settings.ini"
# Fetch the stored CSV by its generated name and show only its Content-Type, Content-Disposition and X-Content headers (grep -iE: any case, either pattern)
curl --noproxy '*' -s -m 5 -D - -o /dev/null 'http://127.0.0.1:21602/download?file=37e56d087784.csv' | grep -iE '^(content-type|content-disposition|x-content)'
# List what v2 stored, then check whether escaped2.txt exists (sed trims ls's prefix from the error)
ls uploads; ls escaped2.txt 2>&1 | sed 's/^ls: //'
# Stop the app and wait for it to exit
kill $APP; wait 2>/dev/null
```
```text
stored as uploads/37e56d087784.csv
refused: only .csv and .txt uploads
stored as uploads/37e56d087784.txt
not found
not found
Content-Type: text/plain
Content-Disposition: attachment
X-Content-Type-Options: nosniff
37e56d087784.csv
37e56d087784.txt
cannot access 'escaped2.txt': No such file or directory
```

The CSV was stored under its generated name, `37e56d087784.csv`. The HTML file was refused. The `../escaped2.txt` upload was accepted as text but stored as `37e56d087784.txt` inside `uploads`: the same content, so the same hash, with the `../` thrown away along with the rest of the user's name. Both traversal downloads returned `not found`. The header check asks for `37e56d087784.csv`, the name the first upload printed, and the headers show the safe serving rules. `escaped2.txt` doesn't exist.

The extension check is a business rule, not a content check. A file named `.csv` can contain anything. The cheat sheet treats signature checks, scanning and re-encoding as further layers, and none of them replaces storing files where they can't run and serving them as downloads.

Version 2 is a teaching fix, not a finished one. It names files from a hash of their content, so identical uploads share one stored file and anyone who has a copy of a file can work out its stored name; the cheat sheet asks for a random generated name, such as a UUID (a random 128-bit identifier), with the user's original name kept only as data. It also has no size limit (it reads the whole body into memory), no filename length limit and no sign-in or authorization check on upload or download, all of which the cheat sheet lists. A real service needs all of them.

The picture follows each filename from the request to the disk in both versions.

![How each version of the file service turns a user's filename into a path. Version 1 joins uploads with the name as given: report.csv lands in uploads, but ../escaped.txt lands outside it as escaped.txt, and a download of ../config/settings.ini or of the file's absolute path returns the fake export token. Version 2 keeps only the suffix, checks it against .csv and .txt, and stores the file under the first 12 hex characters of its SHA-256, 37e56d087784.csv, so the user's name never reaches the disk; downloads resolve the path and refuse anything outside uploads with not found, and files are served as text/plain with attachment and nosniff](assets/21-06-paths.svg)

### Worked example: retest the fix by behavior

In [Exceptions, retesting and closure](../18_Vulnerability_management/18-05_remediation-closure.md) (Lesson 18.5), a fix counted as verified only when the same harmless check that showed the flaw stopped showing it, run before and after the change. This example runs that lesson's `fixcheck.py`, copied unchanged, against both versions of this service. It asks `/download` for `../canary.txt`, the same kind of `../` request as the download worked example, aimed at a canary file: a file the block creates next to `uploads`, outside it, holding a made-up marker and nothing else. The check talks only to `127.0.0.1` and prints VULNERABLE (HTTP 200 with the marker), FIXED (a 4xx refusal without it) or INCONCLUSIVE (anything else, including no answer), with exit status 1, 0 or 2.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/files && . ./lab.sh
# Write a made-up canary file just outside uploads/
printf 'CANARY-21-6: made-up marker outside uploads/, not a secret\n' > canary.txt
# Write fixcheck.py (Lesson 18.5's retest, unchanged): ask /download for the canary and print VULNERABLE (exit 1), FIXED (exit 0) or INCONCLUSIVE (exit 2)
cat > fixcheck.py <<'PY'
"""Behavioral retest for one finding: can /download read a file outside its folder?
Asks only 127.0.0.1 for a canary file this lab created; non-destructive.
Usage: python3 fixcheck.py PORT NAME CANARY   Exit: 1 VULNERABLE, 0 FIXED, 2 INCONCLUSIVE"""
import sys, urllib.error, urllib.parse, urllib.request
from pathlib import Path
port, name, canary = int(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
marker = canary.read_text().strip().encode()
url = 'http://127.0.0.1:%d/download?%s' % (port, urllib.parse.urlencode({'file': name}))
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    with opener.open(url, timeout=5) as r:
        status, body = r.status, r.read()
except urllib.error.HTTPError as e:
    status, body = e.code, e.read()
except OSError as e:
    print('INCONCLUSIVE | no answer from 127.0.0.1:%d (%s)' % (port, type(e).__name__))
    sys.exit(2)
seen = marker in body
if status == 200 and seen:
    verdict = 'VULNERABLE'
elif 400 <= status < 500 and not seen:
    verdict = 'FIXED'
else:
    verdict = 'INCONCLUSIVE'
print('%s | GET /download?file=%s | HTTP %d | canary in reply: %s' % (verdict, name, status, 'yes' if seen else 'no'))
print('  reply starts:', (body.decode('utf-8', 'replace').splitlines() or [''])[0][:60])
sys.exit({'VULNERABLE': 1, 'FIXED': 0}.get(verdict, 2))
PY
# For each version:
for v in v1 v2; do
  # Start it on port 21603 in the background, output discarded
  python3 -u files_app.py $v 21603 > /dev/null & APP=$!
  # Wait until it answers
  wait_port 21603
  # Print which version this is
  echo "files_app $v:"
  # Run the retest for ../canary.txt, then print its exit status
  python3 fixcheck.py 21603 ../canary.txt canary.txt; echo "exit $?"
  # Stop the app and wait for it to exit
  kill $APP; wait 2>/dev/null
done
```
```text
files_app v1:
VULNERABLE | GET /download?file=../canary.txt | HTTP 200 | canary in reply: yes
  reply starts: CANARY-21-6: made-up marker outside uploads/, not a secret
exit 1
files_app v2:
FIXED | GET /download?file=../canary.txt | HTTP 404 | canary in reply: no
  reply starts: not found
exit 0
```

Version 1 handed over the canary and version 2 refused the same request, so the check is shown to detect this flaw and then to stop detecting it after the fix. That pair is the retest evidence for the traversal finding, and the closure rules from that lesson apply: keep both outputs with their dates, and treat INCONCLUSIVE as a coverage failure, never as a pass. FIXED covers only this one request. The absolute path and encoded forms from this lesson are separate requests, and a full retest checks each of them the same way.

### After the fix: replace what was read

Version 2 closes the hole, but it doesn't take back what version 1 already handed out. The answer held `export_token`, which the portal uses for exports. A token that left the server is a leaked token, and it works from anywhere until someone revokes it. So the finding isn't finished when the retest says FIXED. Do the rest in this order:

1. **Save the service's log and the log of every service that accepts the token.** Do it first, before a restart or a cleanup removes them. Then switch the download route off: a hole that stays open goes on leaking.
2. **Revoke the old token now**, and check that it's refused. Exports stop for a while, and that's the smaller harm.
3. **End the sessions that were opened with it.** A session can go on after its token is gone.
4. **Put the fixed version live, then put the new token in place.** Keep this order: a new token written to `settings.ini` while version 1 still runs can be read the same way as the old one.
5. **Search for past use.** In the service's log, look for a `file=` value that leaves `uploads`, in every spelling from this lesson. In the export log, look for the old token from the day the hole opened until it was revoked. What you find goes to Pat, the incident lead.

Know what an empty search means. This lab's `files_app.py` keeps no request log at all. A real service like it couldn't tell you who read the file before you did, so the finding must say "not known", never "not used". The token is replaced either way, and so is every other secret the service account could read.

### Deserialization

Serialization turns an object into bytes to store or send; deserialization rebuilds the object. Some formats, like JSON, can only describe data. Others, like Python's `pickle`, Java serialization and PHP's `unserialize`, describe how to rebuild objects, and rebuilding can mean calling functions. **Insecure deserialization** is a flaw where an application deserializes data an attacker controls with a format that can construct arbitrary objects or call functions, so the data can run code or change program state. Python's documentation opens its `pickle` page with a warning: the module is not secure; only unpickle data you trust, because malicious pickle data can execute arbitrary code during unpickling. GoAnywhere's CVE-2023-0669 was this class of flaw, in Java.

### Worked example: a harmless pickle

`make_marker.py` builds a pickle from a class whose `__reduce__` method tells the unpickler to rebuild it by calling `print` with a marker line. That's the whole payload: instead of print, a real attacker names any function they like. The block sends it to both versions as saved settings, then sends real JSON settings to version 2, and shows each server's output.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/files && . ./lab.sh
# Write make_marker.py: build a harmless pickle that only makes the loading program print one line
cat > make_marker.py <<'PY'
"""Build a harmless pickle that shows code runs during loading: it only makes the server print one line."""
import pickle
class Marker:
    def __reduce__(self):
        return (print, ('MARKER: this line was printed by code that ran inside pickle.loads',))
data = pickle.dumps(Marker())
open('marker.pickle', 'wb').write(data)
print('wrote marker.pickle (%d bytes)' % len(data))
PY
# Build marker.pickle
python3 make_marker.py
# Start v1 in the background, logging to v1.log
python3 -u files_app.py v1 21601 > v1.log & V1=$!
# Start v2 in the background, logging to v2.log
python3 -u files_app.py v2 21602 > v2.log & V2=$!
# Wait until both answer
wait_port 21601; wait_port 21602
# For each version's port:
for port in 21601 21602; do
  # Print the port
  printf '%s: ' $port
  # Send the pickle's exact bytes to /settings
  curl --noproxy '*' -s -m 5 --data-binary @marker.pickle http://127.0.0.1:$port/settings
done
# Print a label
printf '21602 JSON: '
# Send v2 the same settings as plain JSON
curl --noproxy '*' -s -m 5 --data-binary '{"dataset": "arctic-seq", "rows": 50}' http://127.0.0.1:21602/settings
# Stop both apps and wait for them to exit
kill $V1 $V2; wait 2>/dev/null
# Show what v1 printed (the marker line means the pickle ran code)
echo '--- v1 server output:'; cat v1.log
# Show what v2 printed
echo '--- v2 server output:'; cat v2.log
```
```text
wrote marker.pickle (106 bytes)
21601: settings loaded: None
21602: refused: settings must be JSON
21602 JSON: settings loaded: {'dataset': 'arctic-seq', 'rows': 50}
--- v1 server output:
MARKER: this line was printed by code that ran inside pickle.loads
--- v2 server output:
```

Version 1 answered `settings loaded: None`, which looks like a harmless failure. Its server output shows otherwise: the marker line was printed by the server process, during `pickle.loads`, before the application looked at the result. Code ran on the server because the data said so. Version 2 parses JSON, which can only produce dictionaries, lists, strings, numbers, booleans and `None` (JSON's `null`). It refused the pickle as invalid JSON, accepted the real settings after checking that they were a dictionary with no field names other than `dataset` and `rows`, and its server printed nothing. That check is deliberately thin: it doesn't look at the values, so `{"rows": "lots"}` would pass. A real handler also checks each value's type and range, for example that `rows` is a whole number below a set limit.

The fix is to never deserialize untrusted data with a format that can build arbitrary objects. Use a data-only format and validate the result. The `pickle` documentation suggests signing data with `hmac` if you must check that data you produced hasn't been changed, and restricting which classes the unpickler may load; both need care, and neither makes untrusted pickles safe.

> **Case from 2025: unsafe deserialization in a framework.** On December 3, 2025 the React team fixed CVE-2025-55182 in the packages that implement React Server Components (versions 19.0.1, 19.1.2 and 19.2.1). The CVE record, from Meta, says the vulnerable code unsafely deserialized payloads from HTTP requests to Server Function endpoints, with no sign-in needed, and scores it CVSS 10.0. A researcher had reported it through Meta's bug bounty four days earlier. CISA added it to the Known Exploited Vulnerabilities catalog two days after publication and marks it as known to be used in ransomware campaigns. Apps whose React code never runs on a server weren't affected. The rule from this section holds at framework scale: an application that never calls `pickle` or Java deserialization itself can inherit the flaw from a framework that decodes requests for it, so the fix is a dependency update, and finding every affected build is the inventory work from Module 20.

### Check your understanding

1. Version 2 accepted `../escaped2.txt` as an upload. Why is that safe, and what would have made it unsafe?
2. `os.path.join('uploads', name)` looks like it keeps files inside `uploads`. Give two values of `name` that escape it, and explain how version 2's check stops both.
3. A tester saw `settings loaded: None` for the marker pickle and concluded nothing happened. Explain why the response is the wrong place to look.

## Common mistakes

**Using the user's filename on disk.** It carries `../`, absolute paths and dangerous extensions. Generate the stored name and keep the original only as data. The extension is a name too, and proves nothing about the content: store and serve files so their content can't run.

**Serving uploads with their own type.** An uploaded `.html` or `.svg` served inline runs in your origin. Serve as downloads with `nosniff`.

**Filtering `../` out of the string.** Encoded forms, absolute paths and other separators get through. Resolve the path and check it's inside the base folder.

**Closing the finding when the retest passes.** The hole is shut and the token that was read still works. Revoke it, replace it and search for its past use.

**Unpickling, or deserializing objects from, anything a user can touch.** Cookies, hidden fields, caches and uploads all count. Use JSON or another data-only format.

## Try it

This exercise takes about 35 minutes. Work in `~/m21lab/files` for every part. Parts 2, 3 and 5 use `files_app.py`, `lab.sh`, `config/settings.ini` and `notes.html`, and Part 4 uses `marker.pickle`, all made by the worked examples. If `ls` doesn't show them, rerun the worked example blocks in order: the first upload block makes the first four, and the harmless-pickle block makes `marker.pickle`. Every part is safe to run twice.

Two problems can hit any part. A Python traceback that mentions `Address already in use` means an earlier copy of the app still holds the port, and your requests went to that copy, which may be the other version: run `pkill -f files_app.py` (it stops every process whose command line contains `files_app.py`) and run the part again. An empty answer from curl means the request failed quietly: run the same curl line without `-s` to see curl's error. A proxy set in your environment doesn't matter here, because every curl line uses `--noproxy '*'`.

**Part 1: Joining versus containing**

Purpose: see why `os.path.join` doesn't keep a name inside a folder, and how version 2's resolve-and-check does.

Do: run this block. It needs no server, only the lab folder.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/files
# For three names, show what os.path.join builds and whether the resolved path stays inside uploads/
python3 -c "
import os
from pathlib import Path
base = Path('uploads').resolve()
for name in ['report.csv', '../config/settings.ini', '/etc/hostname']:
    joined = os.path.join('uploads', name)
    inside = (base / name).resolve().is_relative_to(base)
    print('%-24s join -> %-28s inside uploads: %s' % (name, joined, inside))
"
```
```text
report.csv               join -> uploads/report.csv           inside uploads: True
../config/settings.ini   join -> uploads/../config/settings.ini inside uploads: False
/etc/hostname            join -> /etc/hostname                inside uploads: False
```

Expected: three lines, as shown; only `report.csv` is `True`. Read the `join ->` column and say for each of the other two why it ends outside `uploads`.

If it differs: an `AttributeError` that mentions `is_relative_to` means a Python older than 3.9; check `python3 --version` (the lab uses 3.12). `No such file or directory` from `cd` means the folder is missing: rerun the first worked example block.

**Part 2: An encoded traversal**

Purpose: test whether spelling `../` as `%2e%2e%2f` changes either version's answer.

Do: run this block. It starts both versions and sends the same request to each. The URL is typed out rather than built with `--data-urlencode`, so curl sends `%2e%2e%2f` exactly as written. `head -2` keeps the first two lines of each answer and `tr '\n' ' '` joins them into one line.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/files && . ./lab.sh
# Start v1 in the background, output discarded
python3 -u files_app.py v1 21601 > /dev/null & V1=$!
# Start v2 in the background, output discarded
python3 -u files_app.py v2 21602 > /dev/null & V2=$!
# Wait until both answer
wait_port 21601; wait_port 21602
# For each version's port:
for port in 21601 21602; do
  # Print the port
  printf '%s: ' $port
  # Ask for ../config/settings.ini spelled %2e%2e%2f, sent exactly as typed; head -2 and tr show the first two lines on one line
  curl --noproxy '*' -s -m 5 'http://127.0.0.1:'$port'/download?file=%2e%2e%2fconfig%2fsettings.ini' | head -2 | tr '\n' ' '; echo
done
# Stop both apps and wait for them to exit
kill $V1 $V2; wait 2>/dev/null
```
```text
21601: [portal] export_token = FAKE-export-token-0001 (made up) 
21602: not found 
```

Expected: version 1 (21601) prints the fake export token and version 2 (21602) prints `not found`, as shown.

If it differs: if version 1 also prints `not found`, check that `config/settings.ini` exists with `cat config/settings.ini`; if it's missing, rerun the first worked example block.

**Part 3: An HTML file with a .txt name**

Purpose: see what version 2 does when the extension lies about the content, and whether its serving rules still hold.

Do: run this block. It uploads `notes.html` to version 2 twice, named `notes.txt` and `notes.HTML`, then asks for the stored copy's headers. `reply=$(...)` saves the first upload's answer in a variable, and `sed` cuts `stored as uploads/` off its front to leave the stored name.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/files && . ./lab.sh
# Make sure the uploads folder exists
mkdir -p uploads
# Start v2 in the background, output discarded
python3 -u files_app.py v2 21602 > /dev/null & V2=$!
# Wait until it answers
wait_port 21602
# Upload the HTML page named notes.txt, keep the answer in reply and print it
reply=$(upload 21602 notes.html notes.txt); echo "$reply"
# Upload it again named notes.HTML
upload 21602 notes.html notes.HTML
# Cut "stored as uploads/" off the first answer to keep the stored name
stored=$(echo "$reply" | sed 's|^stored as uploads/||')
# Fetch that stored copy and show only its Content-Type, Content-Disposition and X-Content headers
curl --noproxy '*' -s -m 5 -D - -o /dev/null "http://127.0.0.1:21602/download?file=$stored" | grep -iE '^(content-type|content-disposition|x-content)'
# Stop the app and wait for it to exit
kill $V2; wait 2>/dev/null
```
```text
stored as uploads/741682ffaed3.txt
refused: only .csv and .txt uploads
Content-Type: text/plain
Content-Disposition: attachment
X-Content-Type-Options: nosniff
```

Expected: the first upload is stored as `uploads/` plus 12 hexadecimal characters and `.txt` (the real run printed `stored as uploads/741682ffaed3.txt`), because version 2 only checks the name's suffix. The second is refused with `refused: only .csv and .txt uploads`, because the suffix is lowercased before the allowlist check. The three headers match the fixed-service example: `text/plain`, `attachment` and `nosniff`.

If it differs: if no headers print, run `echo "$stored"`; it should be a name ending in `.txt`. If the first line is empty, `notes.html` is missing: rerun the first worked example block.

**Part 4: Read a pickle without loading it**

Purpose: find the function a pickle would call, without running any of it.

Do: run this block. `pickletools.dis` prints one line per pickle instruction (opcode) with its byte offset, and never runs anything. `grep` keeps only the lines that name a string or a function or make a call, and `sed 's/^ *//'` removes the leading spaces.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/files
# List marker.pickle's instructions with pickletools.dis (it never runs them), keep the GLOBAL, UNICODE and REDUCE lines and strip leading spaces
python3 -c "
import pickletools
pickletools.dis(open('marker.pickle', 'rb').read())
" | grep -E 'GLOBAL|UNICODE|REDUCE' | sed 's/^ *//'
```
```text
11: \x8c SHORT_BINUNICODE 'builtins'
22: \x8c SHORT_BINUNICODE 'print'
30: \x93 STACK_GLOBAL
32: \x8c SHORT_BINUNICODE 'MARKER: this line was printed by code that ran inside pickle.loads'
103: R    REDUCE
```

Expected: the five lines shown. The number before each colon is the instruction's byte offset in the 106-byte file. `STACK_GLOBAL` at 30 combines the two strings above it into the function `builtins.print`, and `REDUCE` at 103 calls that function with the marker string.

If it differs: `No such file or directory: 'marker.pickle'` means you haven't run the harmless-pickle block in this folder: rerun it.

**Part 5: Write the finding for version 1's download endpoint**

Purpose: turn the traversal you showed into a finding a developer can act on, with the request, the evidence, the impact and the fix.

Do: run this block. It captures version 1's whole answer to the traversal request, headers included (`-i`), without the `Date` and `Server` lines (`grep -ivE` drops lines that match either name, ignoring case), so the evidence is the same every time. It then creates `finding-download.txt` with four headings, but only if the file doesn't exist yet, so running the block again won't wipe what you wrote. Open the file in any text editor and fill in each heading in two or three sentences. Under Evidence, paste the status line, the `Content-Type` line and the token line; under Fix, name the layer that fixes it, say how you'd retest, and say what must be replaced and searched for because it was already read.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/files && . ./lab.sh
# Start v1 in the background, output discarded
python3 -u files_app.py v1 21601 > /dev/null & V1=$!
# Wait until it answers
wait_port 21601
# Send the traversal request and print the whole answer, headers included (-i), minus the Date and Server lines (grep -ivE drops them)
curl --noproxy '*' -s -m 5 -i -G --data-urlencode 'file=../config/settings.ini' http://127.0.0.1:21601/download | grep -ivE '^(date|server):'
# Stop the app and wait for it to exit
kill $V1; wait 2>/dev/null
# If the finding note doesn't exist yet:
if [ ! -e finding-download.txt ]; then
  # write it with four empty headings to fill in
  printf 'Request:\n\nEvidence:\n\nImpact:\n\nFix:\n' > finding-download.txt
fi
# Print the note
cat finding-download.txt
```
```text
HTTP/1.0 200 OK
Content-Type: application/octet-stream
Content-Length: 57

[portal]
export_token = FAKE-export-token-0001 (made up)
Request:

Evidence:

Impact:

Fix:
```

Expected: the response starts with the status line `HTTP/1.0 200 OK` and `Content-Type: application/octet-stream`, because version 1 picks the type from the suffix and `.ini` isn't in its table, and ends with the fake token. Then the four headings print. Compare your write-up with the model under Check your answers.

If it differs: a `404` means `config/settings.ini` is missing: rerun the first worked example block. To start the write-up again, run `rm finding-download.txt` and rerun this block.

**Part 6: Reject `pickle.loads` in a code review**

Purpose: write the review comment that stops this flaw before it ships.

Do: suppose version 1's `/settings` handler arrives as a pull request ([Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) covers pull requests and code review). In any text editor, write a comment of five to eight sentences in `review-settings.txt` that quotes the line, says what's wrong, cites the evidence from the harmless-pickle example, gives the replacement (the format, what to check and what to answer when the check fails), and names the tests that should come with the fix. There's no command to run.

Expected: your comment covers all five points. Compare it with the model under Check your answers.

If it differs: if your replacement is "sign the pickle" or "restrict the classes", reread the end of the Deserialization section. Those protect data you produced yourself, and neither makes a request body safe to unpickle.

## Summary

- Uploads are dangerous when the user picks the name, the type or how the file is served. Generate names, allowlist extensions, store outside anything that executes, and serve as downloads with `nosniff`.
- Path traversal turns a filename into a path outside the intended folder. `../`, encoded forms and absolute paths all worked against version 1.
- `os.path.join` discards earlier parts when given an absolute path. Resolve the final path and check it's inside the base folder.
- Closing the hole doesn't take back what was read. Save the logs, switch the route off, revoke the secret, end its sessions, put the fix live, issue a new secret, then search for past use.
- Formats like `pickle` can call functions while rebuilding objects. A harmless pickle made the version 1 server print a line during loading.
- Use data-only formats such as JSON for anything a user can touch, and validate the result.
- Inspect suspicious pickles with `pickletools`, never by loading them.

### Key terms

- **Unrestricted file upload:** Accepting an uploaded file without enforcing its name, type, storage location or how it's served, so it can overwrite files, become active content or run on the server.
- **Path traversal:** Using input that names a file to build a path without containing it, so `../` sequences or absolute paths reach files outside the intended folder.
- **Insecure deserialization:** Deserializing attacker-controlled data with a format that can construct arbitrary objects or call functions, letting the data run code or change program state.

## Check your answers

1. **The user's name was thrown away.** Only the extension was used, to pick `.txt`; the file was stored as a hash-based name inside `uploads`. It would have been unsafe if any part of the user's name had been kept in the path.
2. **`../config/settings.ini` and an absolute path.** The first climbs out of `uploads`; the second makes `os.path.join` discard `uploads` entirely. Version 2 resolves the final path, following `..` and absolute parts, and refuses it unless it's still inside `uploads`.
3. **The damage happened before the response.** The code ran inside `pickle.loads`, on the server, and only the server's own output showed it. The application's reply described the object that came back, not what loading it did.

**Try it answers.**

1. The real run printed `uploads/report.csv` inside, `uploads/../config/settings.ini` not inside, and `/etc/hostname` not inside. **Joining isn't containing.** The first bad name keeps its `..`, and a name that starts with `/` makes `os.path.join` throw `uploads` away. The resolved check catches both escapes.
2. The real run printed the fake token from version 1 and `not found` from version 2. **The query parser decodes before the handler sees it.** `%2e%2e%2f` became `../` by the time either version read the parameter, so string filters on the raw URL would miss it; version 2's check on the resolved path doesn't care how it was spelled.
3. **The extension is a name, not a content check.** The real run stored the first upload as `uploads/741682ffaed3.txt` and refused `notes.HTML` with `refused: only .csv and .txt uploads`, because version 2 lowercases the suffix before checking it. The HTML is now on disk, but it's served as `text/plain` with `attachment` and `nosniff`, so a browser offers it as a download instead of rendering it. The serving rules, not the allowlist, are what stop stored XSS here.
4. The real run printed `'builtins'`, `'print'`, `STACK_GLOBAL`, the marker string and `REDUCE`. **The pickle names the function it will call.** `STACK_GLOBAL` loads `builtins.print` and `REDUCE` calls it with the string. A malicious pickle has the same shape with another module and function name in place of `builtins` and `print`. Pickle records the module a function really lives in, so `os.system` shows up as `posix` and `system` on Linux. That's why you read pickles with `pickletools`, treat any function you don't expect as a finding, and never load them.
5. **A finding someone else can reproduce.** A model: Request: `GET /download?file=..%2Fconfig%2Fsettings.ini` to version 1 on 127.0.0.1:21601, with no sign-in (`--data-urlencode` sent each `/` as `%2F`). Evidence: the server answered `200` with `Content-Type: application/octet-stream` and the contents of `config/settings.ini`, including `export_token = FAKE-export-token-0001 (made up)`; an absolute path to the same file returned the same contents. Impact: anyone who can reach the download endpoint can read any file the service account can read, including configuration files that hold credentials. This is path traversal (CWE-22). Fix: in the download handler, resolve the full path and refuse it unless it's still inside `uploads` (version 2's `resolve()` and `is_relative_to(BASE)`), or look files up by a generated ID, and answer `404` either way. Retest with `../`, an absolute path and `%2e%2e%2f`, and keep those three requests as a regression test. Replace what was read: save the logs, revoke `export_token` and check that it's refused, end sessions opened with it, and issue the new one only after the fix is live. Then search the export log for use of the old token, and the service's log for other downloads from outside `uploads`. This service keeps no request log, so whether someone read the file earlier is not known. Your wording will differ; check that a developer could reproduce, judge and fix it from your text alone, and that nobody could close it with the old token still working.
6. **Request changes, with the replacement.** A model: "`settings = pickle.loads(data)` unpickles the request body, and unpickling can call any function the data names. The harmless marker pickle made this server print a line during loading, before the handler looked at the result (CWE-502). Signing or restricting classes doesn't fix this, because the body comes from the user. Replace it with `json.loads`, answer 400 if that raises `ValueError`, and accept only a dictionary with `dataset` (a string) and `rows` (a whole number below a set limit). Add tests that send the marker pickle and a JSON body with an extra field and expect 400, and one valid body that expects 200. Please also check that nothing else in the service unpickles cookies, hidden fields, caches or uploads."

## Sources and further reading

Sources and facts checked as of November 19, 2026.

- CISA and FBI, [#StopRansomware: CL0P Ransomware Gang Exploits CVE-2023-34362 MOVEit Vulnerability (AA23-158A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a): Cl0p's GoAnywhere campaign from late January 2023 and its claim of about 130 victims in 10 days.
- NIST NVD, [CVE-2023-0669 record (API)](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-0669): pre-authentication command injection in the License Response Servlet through deserialization of an attacker-controlled object, fixed in 7.1.2; published February 6, 2023; added to KEV February 10, 2023.
- OWASP Cheat Sheet Series, [File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html): extension allowlists, not trusting `Content-Type`, generated filenames, storage outside the web root, size limits, content checks as layers, and upload authorization.
- OWASP Community, [Path Traversal](https://community.owasp.org/attacks/Path_Traversal): `../` sequences, encoded variants and absolute paths.
- Python documentation, [os.path.join](https://docs.python.org/3/library/os.path.html) (absolute components discard earlier ones) and [pickle](https://docs.python.org/3/library/pickle.html) (the security warning, `__reduce__`, JSON as the safer format, `hmac` signing and restricting globals).
- Python documentation, [pathlib](https://docs.python.org/3/library/pathlib.html): `Path.resolve` (makes the path absolute and resolves symbolic links and `..`) and `PurePath.is_relative_to` (new in 3.9).
- MDN Web Docs, [X-Content-Type-Options header](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Content-Type-Options): `nosniff` makes the browser use the declared `Content-Type` and not treat a non-HTML response as HTML.
- MDN Web Docs, [Content-Disposition header](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Disposition): `inline` versus `attachment`, which tells the browser to download the response.
- React team, [Critical Security Vulnerability in React Server Components](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components) (December 3, 2025): affected and fixed versions, the report on November 29, 2025, and that apps without server-side React code are not affected.
- CVE Program, [CVE-2025-55182](https://cveawg.mitre.org/api/cve/CVE-2025-55182) record (Meta as CNA, read November 27, 2026): unsafe deserialization of payloads to Server Function endpoints, CVSS 3.1 10.0.
- CISA, [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (JSON feed version 2026.11.27): CVE-2025-55182 added December 5, 2025, known ransomware use.

---

Previous: [CSRF and SSRF](21-05_csrf-and-ssrf.md) (Lesson 21.5)

[Module 21 overview](00_Module_overview.md)

Next: [Business logic and race conditions](21-07_business-logic.md) (Lesson 21.7)

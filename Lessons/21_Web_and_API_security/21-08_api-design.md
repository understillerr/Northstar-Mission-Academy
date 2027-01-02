# Lesson 21.8: API inventory and design

Module 21: Web and API security · about 105 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

On January 19, 2023, T-Mobile told the SEC in a Form 8-K that on January 5 it had found "a bad actor was obtaining data through a single Application Programming Interface" without authorization. The activity had started on or around November 25, 2022, more than five weeks earlier. The filing said the API could provide only a limited set of account data: name, billing address, email, phone number, date of birth, T-Mobile account number, and information such as the number of lines on the account and plan features. It said the data didn't include payment card information, Social Security numbers or tax IDs, driver's license or other government ID numbers, passwords or PINs, or other financial account information. T-Mobile's preliminary count was approximately 37 million current postpaid and prepaid customer accounts. It stopped the activity within a day of finding it. The filing didn't say how the API was abused.

An API that returns 37 million accounts' worth of data over five weeks without anyone noticing is an API someone wasn't watching closely enough. You can't protect, monitor or retire an endpoint you don't know you have, and APIs multiply quietly: old versions kept for one mobile app, debug routes left from development, partners whose data you accept without checking. Northstar's record API has all three. This lesson inventories it, fixes what the inventory finds, and checks how it handles data going out and coming in.

## Before you start

- Recall APIs, endpoints, REST, bearer tokens and rate limits from [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4).
- Recall object and function authorization from [Broken access control](21-03_broken-access-control.md) (Lesson 21.3), and asset inventory from [Asset inventory and exposure](../18_Vulnerability_management/18-01_asset-inventory.md) (Lesson 18.1).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and curl. The depth-limit example (`depth.py`) and Try it Part 2 also use graphql-core from the `~/m21-venv` that the Before you start of [The browser security model](21-01_browser-security.md) (Lesson 21.1) creates; making that venv changes only your home folder, but it needs internet access. Every other block, and Try it Parts 1, 3, 4 and 5, runs with Python and curl alone. Without the venv, the two graphql-core blocks check for it first, print one line saying graphql-core wasn't found, and stop; read the captured output under the worked example and the answer under Check your answers instead. Nothing in this lesson installs software or needs root. Tested on Kali Rolling with Python 3.13.12 and curl 8.20.0, and re-run on Ubuntu 24.04 under WSL2 on November 13, 2026 with Python 3.12.3, curl 8.5.0 and graphql-core 3.3.2, with the same output; the graphql-core version and Try it Part 3 were added on that run.

The API, its documentation, access log, partner service, users and sessions are made up; tokens are labeled `FAKE`. The access log's address `203.0.113.77` reuses the attacker address from Northstar's portal incident. The log is a separate sample, not a record of that incident, but the lesson treats the address as what it is: a known hostile one. Each app listens on `127.0.0.1` only and stops at the end of its block. Work in `~/m21lab/api`.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Build an API inventory from code, documentation and traffic, and classify what doesn't match.
- Retire an old API version so it fails clearly instead of quietly serving data.
- Control which object properties an API returns and accepts, and explain GraphQL's extra risks.
- Consume another organization's API with timeouts, size limits and validation.
- Use the OWASP API Security Top 10 to see what a review covered and what it missed.

## API inventory and versions

### The problem

Northstar's API documentation lists three operations under `/api/v2`. Joe Doe (`jdoe`) suspects the running service answers more than that. A version 1 endpoint was kept "for the old mobile app", and someone remembers a debug route.

### Three views of one API

An **API inventory** is a maintained list of every API endpoint an organization runs, with its version, owner, documentation, environment and the data it handles. You build one by comparing at least three views, because each misses something:

- The code shows what the service can answer, including routes nobody documented.
- The documentation, often an OpenAPI file (a machine-readable description of an API's paths and operations in a standard format), shows what the team intends clients to use.
- Traffic, from access logs or a gateway, shows what clients actually call, including retired paths old clients still try.

A **Shadow API** is an API endpoint that is running and reachable but missing from the organization's documentation and inventory, so nobody reviews, monitors or retires it. OWASP's API9:2023 Improper Inventory Management notes that attackers often get in through old API versions or endpoints left running unpatched, and that a retirement plan is often missing.

### Worked example: compare code, docs and traffic

The block writes `api_app.py`, which lists its own routes in `ROUTES`, a minimal OpenAPI file, a made-up access log from November 18, and `inventory.py`, which compares the three. Paths in the log have their numeric IDs replaced with `{id}` so they match the route patterns.

**Linux**

```bash
# Make the lab folder for this lesson and move into it
mkdir -p ~/m21lab/api && cd ~/m21lab/api
# Write api_app.py: the made-up record API as found or fixed, with its route list (v1 and v2 records, profile, an internal debug route)
cat > api_app.py <<'PY'
"""Teaching app: Northstar's record API as found or fixed. Made-up data, fake sessions, loopback only.
Usage: python3 api_app.py found|fixed PORT"""
import http.server, json, re, sys
ROUTES = [('GET', '/api/v1/records/{id}'), ('GET', '/api/v2/records/{id}'),
          ('GET', '/api/v2/profile'), ('PATCH', '/api/v2/profile'), ('GET', '/api/internal/debug')]
SESSIONS = {'sess-FAKE-dana-0001': 'dana', 'sess-FAKE-mpatel-0002': 'mpatel'}
RECORDS = {7: {'owner': 'dana', 'title': 'arctic-seq sample plan'},
           8: {'owner': 'mpatel', 'title': 'mpatel field notes'}}
PROFILES = {u: {'display_name': u, 'email': u + '@northstar.example', 'role': 'researcher',
                'password_hash': 'FAKE-hash-' + u} for u in ('dana', 'mpatel')}
SHOWN, WRITABLE = ('display_name', 'email'), {'display_name'}
MODE = 'found'

class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def reply(self, code, obj, extra=()):
        data = (json.dumps(obj) + '\n').encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        for k, v in extra:
            self.send_header(k, v)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def profile(self, user):
        p = PROFILES[user]
        return p if MODE == 'found' else {k: p[k] for k in SHOWN}     # fixed: only listed properties
    def do_GET(self):
        user = SESSIONS.get(self.headers.get('Cookie', '').removeprefix('session='))
        if user is None:
            return self.reply(401, {'error': 'sign in'})
        m = re.fullmatch(r'/api/(v1|v2)/records/(\d+)', self.path)
        if m:
            version, rid = m.group(1), int(m.group(2))
            if version == 'v1' and MODE == 'fixed':
                return self.reply(410, {'error': 'v1 is retired; use /api/v2'},
                                  [('Sunset', 'Wed, 18 Nov 2026 00:00:00 GMT')])
            rec = RECORDS.get(rid)
            if rec is None or (version == 'v2' and rec['owner'] != user):   # v1 never checked the owner
                return self.reply(404, {'error': 'not found'})
            return self.reply(200, dict(rec, id=rid))
        if self.path == '/api/v2/profile':
            return self.reply(200, self.profile(user))
        if self.path == '/api/internal/debug' and MODE == 'found':
            return self.reply(200, {'debug': True, 'database': 'db.prod.northstar.example',
                                    'export_token': 'FAKE-export-token-0001'})
        self.reply(404, {'error': 'not found'})
    def do_PATCH(self):
        user = SESSIONS.get(self.headers.get('Cookie', '').removeprefix('session='))
        if user is None or self.path != '/api/v2/profile':
            return self.reply(404, {'error': 'not found'})
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if MODE == 'fixed':
            extra = sorted(set(body) - WRITABLE)
            if extra:
                return self.reply(400, {'error': 'fields not writable: ' + ', '.join(extra)})
        PROFILES[user].update(body)                                     # found: copies every field
        self.reply(200, self.profile(user))

if __name__ == '__main__':
    MODE = sys.argv[1]
    http.server.HTTPServer(('127.0.0.1', int(sys.argv[2])), App).serve_forever()
PY
# Write openapi.json, the API's documentation: only the v2 records and profile paths
cat > openapi.json <<'EOF'
{"openapi": "3.0.3", "info": {"title": "Northstar records API (made up)", "version": "2.0"},
 "paths": {"/api/v2/records/{id}": {"get": {}},
           "/api/v2/profile": {"get": {}, "patch": {}}}}
EOF
# Write access.log, a made-up day of traffic: who called which path and the status
cat > access.log <<'EOF'
2026-11-18T09:00:01Z mpatel GET /api/v2/records/8 200
2026-11-18T09:02:13Z dana GET /api/v2/profile 200
2026-11-18T09:05:40Z mobile-1.2 GET /api/v1/records/8 200
2026-11-18T09:05:41Z mobile-1.2 GET /api/v1/records/7 200
2026-11-18T09:11:09Z 203.0.113.77 GET /api/internal/debug 200
2026-11-18T09:12:30Z mobile-1.0 GET /api/v0/export 404
EOF
# Write inventory.py: compare the routes in the code, the paths in openapi.json and the paths seen in access.log
cat > inventory.py <<'PY'
"""Compare three views of an API: routes in the code, paths in the documentation, and paths seen in traffic."""
import json, re
from api_app import ROUTES
docs = {(method.upper(), path) for path, ops in json.load(open('openapi.json'))['paths'].items() for method in ops}
code = set(ROUTES)
seen = {}
for line in open('access.log'):
    when, who, method, path, status = line.split()
    seen.setdefault((method, re.sub(r'/\d+', '/{id}', path)), set()).add(who)
for key in sorted(code | docs | set(seen), key=lambda k: (k[1], k[0])):
    if key in code and key in docs:
        verdict = 'documented'
    elif key in code:
        verdict = 'UNDOCUMENTED'
    elif key in docs:
        verdict = 'documented, not implemented'
    else:
        verdict = 'traffic only: no handler'
    print('%-5s %-22s code=%-3s docs=%-3s traffic=%-22s %s' % (key[0], key[1], 'yes' if key in code else 'no',
          'yes' if key in docs else 'no', ','.join(sorted(seen.get(key, []))) or '-', verdict))
PY
# Print every route with code, docs and traffic side by side
python3 inventory.py
```
```text
GET   /api/internal/debug    code=yes docs=no  traffic=203.0.113.77           UNDOCUMENTED
GET   /api/v0/export         code=no  docs=no  traffic=mobile-1.0             traffic only: no handler
GET   /api/v1/records/{id}   code=yes docs=no  traffic=mobile-1.2             UNDOCUMENTED
GET   /api/v2/profile        code=yes docs=yes traffic=dana                   documented
PATCH /api/v2/profile        code=yes docs=yes traffic=-                      documented
GET   /api/v2/records/{id}   code=yes docs=yes traffic=mpatel                 documented
```

Three of the six don't match. `/api/v1/records/{id}` is in the code and being called by `mobile-1.2`, but it's not documented. `/api/internal/debug` is in the code, undocumented, and has been called from `203.0.113.77`. `/api/v0/export` is in traffic only: `mobile-1.0` still calls a path the service no longer has. Each line is a different action: document or retire, remove and investigate, contact the owners of the old client. The middle one is more than cleanup: what it takes comes after the next example.

### Worked example: what the shadow routes do

The block runs the API as found on port 21801 and as fixed on 21802, and asks each, as `mpatel`, for Dana's (`dana`) record through both versions and for the debug route. Then it shows the fixed service's headers for version 1.

`lab.sh` holds two shell functions that later blocks load again with `. ./lab.sh`. `wait_port` tries to open a connection to the port up to 50 times, 0.2 seconds apart, through bash's `/dev/tcp` path, and prints `port N not ready` if the app never answers. `as_mpatel` runs curl with Maya Patel's (`mpatel`) fake session cookie, `--noproxy '*'` so a proxy set in your environment is skipped, `-s` to hide the progress meter and `-m 5` to give up after 5 seconds; `"$@"` passes on any extra options and the URL. The `&` after each app starts it in the background, `$!` saves its process ID, and `kill` then `wait` stop both apps at the end. In the last curl line, `-D -` prints the response headers, `-o /dev/null` throws the body away, and `tr -d '\r'` removes the carriage return at the end of each header line.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/api
# Write lab.sh: wait_port, and as_mpatel, which runs curl with mpatel's fake session cookie and any extra options you give it
cat > lab.sh <<'SH'
# Helpers for this lesson: everything on 127.0.0.1.
wait_port() { for i in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.2; done; echo "port $1 not ready"; }
as_mpatel() { curl --noproxy '*' -s -m 5 -H 'Cookie: session=sess-FAKE-mpatel-0002' "$@"; }
SH
# Load the helpers into this shell
. ./lab.sh
# Start the as-found API on port 21801 in the background (FOUND keeps its process ID)
python3 api_app.py found 21801 & FOUND=$!
# Start the fixed API on port 21802 in the background (FIXED keeps its process ID)
python3 api_app.py fixed 21802 & FIXED=$!
# Wait until both answer
wait_port 21801; wait_port 21802
# For each version's port:
for port in 21801 21802; do
  # Print the port as a heading
  echo "--- $port"
  # for the v2 record, the old v1 record and the debug route:
  for path in /api/v2/records/7 /api/v1/records/7 /api/internal/debug; do
    # print the path, then ask for it as mpatel
    printf '%-22s ' $path; as_mpatel http://127.0.0.1:$port$path
  done
done
# Ask the fixed API for a v1 record and show only the status line and Sunset header (tr -d removes carriage returns)
as_mpatel -D - -o /dev/null http://127.0.0.1:21802/api/v1/records/8 | grep -iE '^(HTTP|sunset)' | tr -d '\r'
# Stop both APIs and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
```
```text
--- 21801
/api/v2/records/7      {"error": "not found"}
/api/v1/records/7      {"owner": "dana", "title": "arctic-seq sample plan", "id": 7}
/api/internal/debug    {"debug": true, "database": "db.prod.northstar.example", "export_token": "FAKE-export-token-0001"}
--- 21802
/api/v2/records/7      {"error": "not found"}
/api/v1/records/7      {"error": "v1 is retired; use /api/v2"}
/api/internal/debug    {"error": "not found"}
HTTP/1.0 410 Gone
Sunset: Wed, 18 Nov 2026 00:00:00 GMT
```

Version 2 checks the record's owner and returns `not found`. Version 1 never did, and returns Dana's record: [Broken access control](21-03_broken-access-control.md) (Lesson 21.3)'s IDOR, alive in a version nobody reviewed. The debug route hands out the database name and an export token.

In the fixed service, the debug route is gone and version 1 answers `410 Gone` with a message pointing to version 2 and a `Sunset` header. RFC 8594 defines that header to say a resource is likely to stop responding at a given time.

Sunset does most of its work before that date, on responses that still succeed, so client developers see the warning while they can still act; RFC 8594 notes that requests after the Sunset time may get `410 Gone`, which is what the fixed service shows, with the header recording when version 1 stopped. Announce the change early: RFC 9745 (March 2025) defines a `Deprecation` header for responses from a deprecated resource, and says the `Sunset` time must not be earlier than the `Deprecation` time. The two headers write dates differently: `Sunset` uses the ordinary HTTP date shown above, while `Deprecation` uses `@` followed by seconds since January 1, 1970 UTC, as in the RFC's example `Deprecation: @1688169599`.

A status code of 410 tells clients the resource is intentionally gone, and the message tells their developers what to do. That's a retirement, not a silent deletion that leaves old clients failing in strange ways.

### One line in this log is an incident

Look at the fifth line of `access.log` again. `203.0.113.77` is an address Northstar knows as an intruder's. It asked for the debug route at 09:11:09 and got `200`. You've just seen what that answer holds: the database name and `export_token`. Removing the route stops the next request. The token that was handed out still works.

The same line says something about an account. The API answers `401` without a valid session, so whoever sent the request was signed in as somebody. The log shows the address, not the user.

So this line goes to Pat Walsh (`pwalsh`), the incident lead, and the work has a fixed order:

1. **Save the evidence.** Copy the access log, the session records and the export log before anyone changes the service. Then switch the debug route off, because it goes on leaking while you work.
2. **Revoke and reset.** Revoke `export_token` and check that it's refused. Find the user behind the 09:11:09 request in the session records and reset that password. Until you've read those records, write "user unknown".
3. **End the sessions**, all of that user's and any opened with the token. Do it after the reset, or the intruder signs in again with the old password.
4. **Close the other ways in.** Ship a version without the debug route and retire version 1. Only then put a new token in place, or a route that comes back hands that one out too.
5. **Search for past use.** What was exported with the old token since the route went live? What else did the address ask for? Also check the two `mobile-1.2` lines: one client read records 8 and 7, which belong to two people. That may be a shared device or someone trying out version 1's flaw, and this log can't tell you which.

Keep "nothing found" and "not known" apart. This log covers about 12 minutes of one day. It can't show who used the route the week before.

### Check your understanding

1. A colleague wants to use just one of the three views of the API. Explain what each view catches that the others miss.
2. A manager says version 1 is harmless because it's "only kept for the old mobile app." Explain why that makes it more dangerous.
3. A developer removes the debug route and closes the ticket. Explain what the intruder can still do, and why the new token must wait until the route is gone.

## REST, GraphQL and consumption

### The problem

The profile endpoint returns whatever the profile object holds, and the update endpoint copies whatever JSON it receives into the profile. Northstar is also considering a GraphQL interface for the dashboard, and the import feature from [CSRF and SSRF](21-05_csrf-and-ssrf.md) (Lesson 21.5) now consumes a partner's JSON API.

### Which properties go out and come in

REST APIs, which you met in [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4), usually return objects as JSON. The easy implementation serializes the whole stored object and accepts a whole object back. OWASP's API3:2023 Broken Object Property Level Authorization merges the two resulting problems: exposing properties the user shouldn't see, and letting the user change properties they shouldn't control. **Mass assignment** is a flaw where an API copies client-supplied fields into a stored object without restricting which fields may be set, so a client can change properties such as roles, owners or prices. OWASP's advice is to avoid generic "serialize everything" methods, return only the properties you choose, and accept changes only to properties the client should update.

### Worked example: profile out and in

The block reads Maya's profile from both services, then sends an update that changes her display name and also sets `role` to `admin`.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/api && . ./lab.sh
# Start the as-found API in the background
python3 api_app.py found 21801 & FOUND=$!
# Start the fixed API in the background
python3 api_app.py fixed 21802 & FIXED=$!
# Wait until both answer
wait_port 21801; wait_port 21802
# For each version's port:
for port in 21801 21802; do
  # Print the port as a heading
  echo "--- $port"
  # Read mpatel's profile
  as_mpatel http://127.0.0.1:$port/api/v2/profile
  # Send a PATCH that changes her display name and also tries to set role to admin
  as_mpatel -X PATCH --data '{"display_name": "M. Patel", "role": "admin"}' http://127.0.0.1:$port/api/v2/profile
done
# Stop both APIs and wait for them to exit
kill $FOUND $FIXED; wait 2>/dev/null
```
```text
--- 21801
{"display_name": "mpatel", "email": "mpatel@northstar.example", "role": "researcher", "password_hash": "FAKE-hash-mpatel"}
{"display_name": "M. Patel", "email": "mpatel@northstar.example", "role": "admin", "password_hash": "FAKE-hash-mpatel"}
--- 21802
{"display_name": "mpatel", "email": "mpatel@northstar.example"}
{"error": "fields not writable: role"}
```

The service as found returned the password hash, a fake value here, and accepted the role change: Maya is now an administrator because she asked. The fixed service returned only `display_name` and `email`, and refused the update with the names of the fields that aren't writable. Refusing, rather than silently dropping unknown fields, tells an honest client its request didn't do what it expected, and makes the attempt visible as a 400 in a real server's access log (this teaching app turns its own request logging off). The fix checks only which fields arrive, not their values: it would still store a `display_name` that is a number or a megabyte long, it accepts a body whatever its `Content-Type` says (curl's `--data` labels it as a form), and a body that isn't valid JSON makes the handler fail with a traceback in the app's terminal. A real handler also checks each value's type and length, as the careful consumer later in this lesson does, and refuses a body that isn't labeled `application/json` with `415 Unsupported Media Type`.

The picture lines up every request the two worked examples sent, as found and as fixed.

![The record API as found and as fixed, route by route, as the lesson's worked examples ran them with mpatel's session. GET /api/v2/records/7 is refused with not found in both. GET /api/v1/records/7 returned dana's record when found; fixed, it answers 410 Gone with v1 is retired, use /api/v2, and a Sunset header. GET /api/internal/debug handed out a database name and a fake export token when found; fixed, the route is gone. GET /api/v2/profile returned the password hash and role when found; fixed, it returns only display_name and email. A PATCH that also sets role to admin made mpatel an administrator when found; fixed, it is refused with fields not writable: role](assets/21-08-routes.svg)

### GraphQL

**GraphQL** is a query language for APIs, and a server runtime for it, in which the client sends a query describing exactly which fields and nested objects it wants, usually to a single endpoint. That flexibility moves decisions from the server's design to the client's query. OWASP's GraphQL Cheat Sheet lists what follows from it: limit query depth and amount, because nested queries can multiply work; consider query cost analysis; disable introspection, the built-in schema listing, in production; enforce authorization on every field and object, in resolvers (the server functions that fetch each field's data), not only at the endpoint; and limit batching, where one request carries many operations and can brute-force or enumerate past request-counting rate limits.

### Worked example: a depth limit with a real parser

There's no GraphQL server in this lab, but a server's first steps don't need one. graphql-core, which describes itself as a Python port of GraphQL.js, the JavaScript reference implementation, parses a query and validates it against a schema. `depth.py` defines a small schema for the dashboard, refuses any query that fails validation, including graphql-core's `NoSchemaIntrospectionCustomRule`, and then measures how deeply the parsed query's fields nest, following fragments to where they're used. A fragment is a named set of fields that a query pulls in with `...name`, so one definition can be reused; an inline fragment is the same idea written in place without a name. graphql-core has no general depth rule, so the depth check is the script's own code; the limit is 4. The block's last lines first ask the venv's Python to import graphql; if that fails, they print one line and skip the run.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/api
# Write depth.py: parse a GraphQL query with graphql-core, validate it (introspection refused) and measure how deeply its fields nest
cat > depth.py <<'PY'
"""A GraphQL depth limit with graphql-core: parse the query, validate it against a small schema
(with graphql-core's rule that refuses introspection), then measure how deeply its fields nest.
Usage: depth.py [QUERY]"""
import sys
from graphql import FragmentDefinitionNode, GraphQLSyntaxError, build_schema, parse, specified_rules, validate
from graphql.language import FieldNode, FragmentSpreadNode, InlineFragmentNode
from graphql.validation import NoSchemaIntrospectionCustomRule
LIMIT = 4
SCHEMA = build_schema("""
type Query { me: Researcher, researcher(id: Int!): Researcher }
type Researcher { name: String, records: [Record] }
type Record { id: Int, title: String, owner: Researcher }
""")

def depth(selection_set, fragments, level=1):
    deepest = level
    for sel in selection_set.selections:
        if isinstance(sel, FieldNode) and sel.selection_set:
            deepest = max(deepest, depth(sel.selection_set, fragments, level + 1))
        elif isinstance(sel, InlineFragmentNode):           # fragments add no level of their own
            deepest = max(deepest, depth(sel.selection_set, fragments, level))
        elif isinstance(sel, FragmentSpreadNode):
            deepest = max(deepest, depth(fragments[sel.name.value].selection_set, fragments, level))
    return deepest

def check(query):
    try:
        doc = parse(query)
    except GraphQLSyntaxError as e:
        return 'refused: ' + e.message
    errors = validate(SCHEMA, doc, [*specified_rules, NoSchemaIntrospectionCustomRule])
    if errors:
        return 'refused: ' + errors[0].message
    fragments = {d.name.value: d for d in doc.definitions if isinstance(d, FragmentDefinitionNode)}
    d = max(depth(op.selection_set, fragments) for op in doc.definitions
            if not isinstance(op, FragmentDefinitionNode))
    return 'depth %d: %s' % (d, 'run' if d <= LIMIT else 'refused (limit %d)' % LIMIT)

QUERIES = {'own records': '{ me { records { id title } } }',
           'nested owners': '{ me { records { owner { records { owner { records { id } } } } } } }',
           'via fragment': '{ me { ...deep } } fragment deep on Researcher { records { owner { records { owner { name } } } } }',
           'introspection': '{ __schema { types { name } } }'}
for name, query in (QUERIES.items() if len(sys.argv) < 2 else [('yours', sys.argv[1])]):
    print('%-14s %s' % (name, check(query)))
PY
# If the venv's Python can import graphql-core:
if ~/m21-venv/bin/python3 -c 'import graphql' 2>/dev/null; then
  # run depth.py on its built-in sample queries
  ~/m21-venv/bin/python3 depth.py
else
  # otherwise say so and point to the captured output
  echo 'graphql-core not found in ~/m21-venv: read the captured output below'
fi
```
```text
own records    depth 3: run
nested owners  depth 7: refused (limit 4)
via fragment   depth 6: refused (limit 4)
introspection  refused: GraphQL introspection has been disabled, but the requested query contained the field '__schema'.
```

The dashboard's own query, records with an ID and title, is depth 3: `depth.py` counts the fields along the deepest path, here `me`, `records` and `id`, and a fragment adds no level of its own. The second query walks records to owners to records to owners: depth 7, refused. The third hides the same walk in a fragment; counting braces in the text would see at most 5 levels, but the parsed query is depth 6 where the fragment is used, and it's refused too. The fourth asks for the schema itself and fails validation before any depth is measured.

Each level of nesting could multiply the number of objects loaded, which is how a single small request becomes a denial of service. `depth.py` measures depth only: a query that repeats `me { records { id } }` under 1,000 different aliases (names the client gives to repeated fields, such as `a1: me`) stays at depth 3 and would run, which is why the cheat sheet also lists amount limits and cost analysis.

Depth limits don't replace authorization: a shallow query for someone else's record is still an IDOR, and a GraphQL resolver needs the same object check as a REST handler.

### Consuming other APIs

OWASP's API10:2023, Unsafe Consumption of APIs, starts from an observation: developers tend to trust data from third-party APIs more than user input. A partner's API can be compromised, buggy or slow, and your service inherits all three. The guidance: use encrypted connections, validate and sanitize what comes back, don't follow redirects blindly, and set timeouts and resource limits on third-party calls.

### Worked example: naive and careful consumers

`partner.py` stands in for a partner's data API with four responses: a normal one, one with a negative row count and an unexpected `admin` field, one that takes 4 seconds, and one with a 2-megabyte note. `consume.py` calls each naively, then carefully: a 2-second timeout, a 64-kilobyte read limit, and a check of field names, types and ranges.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/api && . ./lab.sh
# Write partner.py: a stand-in partner API with four answers, /ok, /bad (wrong types and an extra admin field), /slow and /big
cat > partner.py <<'PY'
"""Stand-in for a partner's data API (made up). Loopback only. Usage: python3 partner.py PORT"""
import http.server, json, sys, time
GOOD = {'dataset': 'partner-samples', 'rows': 3, 'note': 'made-up partner data'}
BAD = {'dataset': 'partner-samples', 'rows': -5, 'note': 'see attached', 'admin': True}
class P(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_GET(self):
        if self.path == '/slow':
            time.sleep(4)
        body = {'/ok': GOOD, '/bad': BAD, '/slow': GOOD, '/big': dict(GOOD, note='x' * 2000000)}[self.path]
        data = json.dumps(body).encode()
        try:
            self.send_response(200)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass                                  # the client stopped reading, as a careful client should
http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), P).serve_forever()
PY
# Write consume.py: call the partner API naively (trust whatever comes back) or carefully (time limit, size limit, type checks)
cat > consume.py <<'PY'
"""Consume the partner API naively or carefully. Usage: python3 consume.py naive|careful PATH..."""
import json, sys, time, urllib.request
MODE = sys.argv[1]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
MAX_BYTES = 65536

def careful(url):
    with opener.open(url, timeout=2) as resp:                    # bounded wait
        raw = resp.read(MAX_BYTES + 1)                          # bounded size
    if len(raw) > MAX_BYTES:
        raise ValueError('response larger than %d bytes' % MAX_BYTES)
    data = json.loads(raw)
    if set(data) != {'dataset', 'rows', 'note'}:
        raise ValueError('unexpected fields: %s' % sorted(set(data) - {'dataset', 'rows', 'note'}))
    if not isinstance(data['rows'], int) or not 0 <= data['rows'] <= 100000:
        raise ValueError('rows out of range: %r' % data['rows'])
    if not isinstance(data['note'], str) or len(data['note']) > 200:
        raise ValueError('note too long or not text')
    return data

for path in sys.argv[2:]:
    url, start = 'http://127.0.0.1:21803' + path, time.monotonic()
    try:
        data = careful(url) if MODE == 'careful' else json.loads(opener.open(url).read())
        result = 'accepted rows=%r note=%d chars' % (data['rows'], len(data['note']))
    except Exception as e:
        result = 'refused: %s' % e
    print('%-7s %-6s %-48s (%d s)' % (MODE, path, result, round(time.monotonic() - start)))
PY
# Start the partner stand-in on port 21803 in the background; P keeps its process ID
python3 partner.py 21803 & P=$!
# Wait until it answers
wait_port 21803
# Call all four paths the naive way
python3 consume.py naive /ok /bad /slow /big
# Call them again the careful way
python3 consume.py careful /ok /bad /slow /big
# Stop the partner stand-in and wait for it to exit
kill $P; wait 2>/dev/null
```
```text
naive   /ok    accepted rows=3 note=20 chars                    (0 s)
naive   /bad   accepted rows=-5 note=12 chars                   (0 s)
naive   /slow  accepted rows=3 note=20 chars                    (4 s)
naive   /big   accepted rows=3 note=2000000 chars               (0 s)
careful /ok    accepted rows=3 note=20 chars                    (0 s)
careful /bad   refused: unexpected fields: ['admin']            (0 s)
careful /slow  refused: timed out                               (2 s)
careful /big   refused: response larger than 65536 bytes        (0 s)
```

The naive consumer accepted everything: a negative row count, an `admin` field it would have stored, a 4-second wait that would tie up a server thread, and 2 million characters it would have written to the database. The careful one accepted the normal response and refused the other three with a reason. It stopped at the unexpected field before reaching the bad row count; either check alone would have refused that response.

The checks have one gap you'll test in Try it Part 4: in Python, `True` and `False` count as integers (`isinstance(True, int)` is `True`), so a partner that sends `"rows": true` passes the `rows` check. Writing the test as `type(data['rows']) is not int` closes it; don't copy `careful()` without that change.

This teaching consumer has three more limits. urllib's `timeout` applies to each blocking step, such as connecting or waiting for the next data, not to the whole call, so a partner that sends a few bytes every second could keep it busy far longer than 2 seconds. `build_opener` still adds urllib's redirect handler, so it follows redirects, which API10 says not to do blindly. And the lab uses plain HTTP on loopback, where a real partner call uses HTTPS.

A real consumer adds an overall deadline, refuses or checks redirects, and verifies the partner's certificate. Treat a partner's API like a user: it's input.

### Check your understanding

4. The service as found returned `password_hash` in the profile. Nothing displays it. Why is that still a finding?
5. A developer added a GraphQL depth limit and wants to skip per-field authorization. Explain why the limit can't replace it.
6. The careful consumer read at most 65,537 bytes. Why read one byte more than the limit?

## OWASP API Security Top 10

### The problem

Pat Walsh (`pwalsh`) asks the same question as in [The browser security model](21-01_browser-security.md) (Lesson 21.1), for APIs: what has the review covered, and what's left?

### The API list

The **OWASP API Security Top 10** is OWASP's awareness list of the ten most significant API security risks; the current edition is 2023. It overlaps the web Top 10 but is organized around how APIs fail. The 2023 categories are API1 Broken Object Level Authorization, API2 Broken Authentication, API3 Broken Object Property Level Authorization, API4 Unrestricted Resource Consumption, API5 Broken Function Level Authorization, API6 Unrestricted Access to Sensitive Business Flows, API7 Server Side Request Forgery, API8 Security Misconfiguration, API9 Improper Inventory Management and API10 Unsafe Consumption of APIs. Like the web list, it's a map for awareness and review, not a set of testable requirements.

### Worked example: map Module 21's findings

`api_top10.py` lists the categories with the lab findings from this module that fit each. The mapping is this course's, not OWASP's. Given a code such as `API4`, the script prints only that line; with no argument it prints all ten and a count, where `*_, f` takes the last item of each entry (its findings list) and ignores the rest.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/api
# Write api_top10.py: the OWASP API Security Top 10 (2023) with this module's lab findings for each, or one category named on the command line
cat > api_top10.py <<'PY'
"""OWASP API Security Top 10 (2023) with the findings from Module 21's labs (course mapping, not OWASP's)."""
import sys
TOP10 = [
    ('API1', 'Broken Object Level Authorization', ['21.3 record IDOR', '21.8 v1 records']),
    ('API2', 'Broken Authentication', []),
    ('API3', 'Broken Object Property Level Authorization', ['21.8 profile role and password hash']),
    ('API4', 'Unrestricted Resource Consumption', []),
    ('API5', 'Broken Function Level Authorization', ['21.3 admin users']),
    ('API6', 'Unrestricted Access to Sensitive Business Flows', ['21.7 export allowance']),
    ('API7', 'Server Side Request Forgery', ['21.5 dataset import']),
    ('API8', 'Security Misconfiguration', ['21.1 reflected CORS', '21.8 debug route']),
    ('API9', 'Improper Inventory Management', ['21.8 v1 live', '21.8 undocumented debug']),
    ('API10', 'Unsafe Consumption of APIs', ['21.8 partner data']),
]
want = sys.argv[1] if len(sys.argv) > 1 else ''
for code, name, found in TOP10:
    if not want or want == code:
        print('%-5s %-48s %s' % (code, name, '; '.join(found) or '(no lab finding in Module 21)'))
if not want:
    print('categories with a Module 21 lab finding: %d of 10' % sum(1 for *_, f in TOP10 if f))
PY
# Print the whole map and how many categories have a lab finding
python3 api_top10.py
```
```text
API1  Broken Object Level Authorization                21.3 record IDOR; 21.8 v1 records
API2  Broken Authentication                            (no lab finding in Module 21)
API3  Broken Object Property Level Authorization       21.8 profile role and password hash
API4  Unrestricted Resource Consumption                (no lab finding in Module 21)
API5  Broken Function Level Authorization              21.3 admin users
API6  Unrestricted Access to Sensitive Business Flows  21.7 export allowance
API7  Server Side Request Forgery                      21.5 dataset import
API8  Security Misconfiguration                        21.1 reflected CORS; 21.8 debug route
API9  Improper Inventory Management                    21.8 v1 live; 21.8 undocumented debug
API10 Unsafe Consumption of APIs                       21.8 partner data
categories with a Module 21 lab finding: 8 of 10
```

Eight of ten categories have a finding from this module's labs, and API1 has two. The two gaps are as useful as the hits. API2 Broken Authentication belongs to Module 10's material, and this module's apps used fixed fake sessions, so it didn't test sign-in at all. API4 Unrestricted Resource Consumption is only partly covered, and the map doesn't show it yet: [Using an intercepting proxy](21-02_intercepting-proxy.md) (Lesson 21.2) showed 1.4.0 refusing more than 100 rows per export, which is one of the limits OWASP lists under API4, but no lab tested request rates, upload sizes or the cost of a query. The careful consumer protected Northstar from a partner's large response; little yet protects Northstar's API from a client's large requests. Those go on the review's list of open items rather than being assumed covered.

### Check your understanding

7. Explain to a colleague, using findings from [Broken access control](21-03_broken-access-control.md) (Lesson 21.3), how API1 and API5 differ though both are authorization failures.
8. Why is it useful that the map shows categories with no lab finding?

## Common mistakes

**Inventorying from documentation alone.** Undocumented routes are the ones that hurt. Compare code, documentation and traffic.

**Keeping old versions running "just in case".** They keep old bugs and lose new fixes. Retire them with a date, a clear status and a pointer to the replacement.

**Removing the route and keeping the token.** What the route handed out still works. Revoke it, replace it and search for its use.

**Serializing whole objects.** Return chosen properties, accept chosen properties, and refuse the rest.

**Trusting a partner's API.** Validate types, ranges and size, and set timeouts. Treat it as input.

## Try it

This exercise takes about 35 minutes. Work in `~/m21lab/api`. The parts reuse files the worked examples made: `api_app.py`, `inventory.py`, `openapi.json` and `access.log` (first example), `lab.sh` (second example), `depth.py`, `partner.py`, `consume.py` and `api_top10.py`. If `ls` shows any of them missing, rerun the worked example blocks in order; they overwrite their files, so rerunning is safe. Each part starts its own app and stops it, so every run begins from the same data. If a block prints `port 21802 not ready` (or 21803), or an app prints `Address already in use`, an app from an earlier block is still running: run `pkill -f api_app.py` or `pkill -f partner`, then run the block again.

**Part 1: Updating with the allowlist**

Purpose: see that the writable-fields allowlist accepts a permitted change and refuses a field that is readable but not writable.

Do: start the fixed service and send two updates as `mpatel`, the first changing only her display name, the second also changing her email address.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/api && . ./lab.sh
# Start the fixed API in the background
python3 api_app.py fixed 21802 & FIXED=$!
# Wait until it answers
wait_port 21802
# As mpatel, change only her display name
as_mpatel -X PATCH --data '{"display_name": "Dr. Patel"}' http://127.0.0.1:21802/api/v2/profile
# Change the display name and also try to change her email address
as_mpatel -X PATCH --data '{"display_name": "Dr. Patel", "email": "x@account-verify.example"}' http://127.0.0.1:21802/api/v2/profile
# Stop the API and wait for it to exit
kill $FIXED; wait 2>/dev/null
```
```text
{"display_name": "Dr. Patel", "email": "mpatel@northstar.example"}
{"error": "fields not writable: email"}
```

Expected: the first update returns her profile with the new display name and the old email; the second is refused with `fields not writable: email`, and her profile is unchanged.

If it differs: `as_mpatel: command not found` means `lab.sh` wasn't loaded or is missing; rerun the second worked example's block. `{"error": "not found"}` on both lines means the path or the session cookie is wrong; compare your command with the block.

**Part 2: Measuring your own query's depth**

Purpose: count depth the way `depth.py` does and see what happens exactly at the limit.

Do: before running it, count the fields along the deepest path of the query: `researcher`, `records`, `owner`, `name`. Then run the block.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/api
# If the venv's Python can import graphql-core:
if ~/m21-venv/bin/python3 -c 'import graphql' 2>/dev/null; then
  # measure this four field deep query
  ~/m21-venv/bin/python3 depth.py '{ researcher(id: 8) { records { id title owner { name } } } }'
else
  # otherwise say so and point to Check your answers
  echo 'graphql-core not found in ~/m21-venv: read the answer under Check your answers'
fi
```
```text
yours          depth 4: run
```

Expected: one line, `yours          depth 4: run`. Your count and the script's should agree.

If it differs: without the venv you see the one `graphql-core not found` line; read the answer under Check your answers. A line starting `refused: Cannot query field` means a field name was mistyped; the schema has only `me`, `researcher`, `name`, `records`, `id`, `title` and `owner`. `can't open file` means `depth.py` is missing; rerun the depth worked example's block.

**Part 3: Updating the coverage map**

Purpose: record [Using an intercepting proxy](21-02_intercepting-proxy.md) (Lesson 21.2)'s export row limit as partial API4 coverage, on a labeled copy so the original map stays as it was.

Do: make `api_top10_v2.py` with `sed`, show API4, then count the categories again.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/api
# Make api_top10_v2.py, a copy with Lesson 21.2's export row limit added under API4 (the original is untouched)
sed "s/('API4', 'Unrestricted Resource Consumption', \[\])/('API4', 'Unrestricted Resource Consumption', ['21.2 export row limit (NS-412)'])/" api_top10.py > api_top10_v2.py
# Show only API4 in the copy
python3 api_top10_v2.py API4
# Show only the copy's last line, the category count
python3 api_top10_v2.py | tail -1
```
```text
API4  Unrestricted Resource Consumption                21.2 export row limit (NS-412)
categories with a Module 21 lab finding: 9 of 10
```

Expected: API4 now lists `21.2 export row limit (NS-412)` and the count rises from 8 to 9 of 10. `api_top10.py` itself is unchanged; to undo, delete the copy with `rm api_top10_v2.py`.

If it differs: if API4 still says `(no lab finding in Module 21)` and the count is 8, `sed` matched nothing, usually because `api_top10.py` was edited; rerun the map's worked example block and then this one. Running the block twice is safe, because `>` rewrites the copy each time.

**Part 4: Testing the careful consumer's type check**

Purpose: find the gap in `careful()` that the worked example names, and check a one-line fix, both on labeled copies.

Do: make `partner_bool.py`, whose `/bad` answer has `"rows": true` and no `admin` field, and `consume_v2.py`, whose `rows` check uses `type(...) is not int`. The two `grep -c` lines should each print 1, showing each `sed` matched. Then call `/ok` and `/bad` with both consumers.

**Linux**

```bash
# Work in the lab folder and load the helpers
cd ~/m21lab/api && . ./lab.sh
# Make partner_bool.py, whose /bad answer has "rows": true and no admin field
sed "s/'rows': -5, 'note': 'see attached', 'admin': True/'rows': True, 'note': 'see attached'/" partner.py > partner_bool.py
# Make consume_v2.py, whose rows check uses type(...) is not int
sed "s/not isinstance(data\['rows'\], int)/type(data['rows']) is not int/" consume.py > consume_v2.py
# Count the changed line in each copy (each should print 1, so each sed matched)
grep -c "'rows': True" partner_bool.py; grep -c 'type(data' consume_v2.py
# Start the changed partner on port 21803 in the background
python3 partner_bool.py 21803 & P=$!
# Wait until it answers
wait_port 21803
# Call /ok and /bad with the original careful consumer
python3 consume.py careful /ok /bad
# Call them with the fixed copy
python3 consume_v2.py careful /ok /bad
# Stop the partner and wait for it to exit
kill $P; wait 2>/dev/null
```
```text
1
1
careful /ok    accepted rows=3 note=20 chars                    (0 s)
careful /bad   accepted rows=True note=12 chars                 (0 s)
careful /ok    accepted rows=3 note=20 chars                    (0 s)
careful /bad   refused: rows out of range: True                 (0 s)
```

Expected: two `1` lines from `grep -c`, then `consume.py` accepts `/bad` as `rows=True` and `consume_v2.py` refuses it with `rows out of range: True`; both accept `/ok`.

If it differs: a `grep -c` that prints 0 means that `sed` matched nothing, usually because `partner.py` or `consume.py` was changed; rerun the consumers' worked example block and this one. If every line says `refused: <urlopen error [Errno 111] Connection refused>`, the partner copy didn't start; look for a traceback above the output. To undo, delete the copies with `rm partner_bool.py consume_v2.py`.

**Part 5: Writing the inventory entry for version 1**

Purpose: turn the evidence into the decision an inventory needs: who owns version 1, who still uses it, what it risks, and how and when it retires.

Do: print the version 1 evidence, then create a template file (the `[ -e ... ] ||` test leaves an existing file alone, so a second run won't erase your work) and fill it in with any text editor, for example `nano v1-entry.txt`. Write one or two lines per field, using only what the lab showed.

**Linux**

```bash
# Work in the lab folder
cd ~/m21lab/api
# Show the inventory line for the v1 route
python3 inventory.py | grep '/api/v1/'
# Show every v1 call in the traffic log
grep ' /api/v1/' access.log
# Write the inventory entry template v1-entry.txt only if it doesn't exist yet, so a rerun keeps your work
[ -e v1-entry.txt ] || cat > v1-entry.txt <<'EOF'
API inventory entry: GET /api/v1/records/{id}
Owner:
Consumers seen in traffic:
Data returned:
Risk and evidence:
Deprecation date and header:
Sunset date and header:
Retirement plan:
EOF
# Print the entry
cat v1-entry.txt
```
```text
GET   /api/v1/records/{id}   code=yes docs=no  traffic=mobile-1.2             UNDOCUMENTED
2026-11-18T09:05:40Z mobile-1.2 GET /api/v1/records/8 200
2026-11-18T09:05:41Z mobile-1.2 GET /api/v1/records/7 200
API inventory entry: GET /api/v1/records/{id}
Owner:
Consumers seen in traffic:
Data returned:
Risk and evidence:
Deprecation date and header:
Sunset date and header:
Retirement plan:
```

Expected: the inventory line for version 1, the two `mobile-1.2` calls from the access log, then the empty template. Your finished entry names an owner, the consumer, the risk with its evidence, two dates with the Sunset date not earlier than the Deprecation date, and a plan.

If it differs: if the first two commands print nothing, `inventory.py` or `access.log` is missing; rerun the first worked example's block. To start the entry again, delete it with `rm v1-entry.txt` and rerun the block.

## Summary

- Build an API inventory from three views: code, documentation and traffic. Each catches what the others miss.
- Shadow APIs and old versions keep old flaws. Version 1 still served [Broken access control](21-03_broken-access-control.md) (Lesson 21.3)'s IDOR; the debug route leaked a token, and a leaked token is revoked, replaced and searched for.
- Retire versions clearly, with `410 Gone`, a pointer to the replacement and a `Sunset` date.
- Return and accept only chosen properties. Mass assignment let Maya make herself an administrator.
- GraphQL needs depth and cost limits, field-level authorization, limited batching and no introspection in production.
- Consume other APIs like user input: timeouts, size limits and validation.
- The OWASP API Security Top 10 (2023) maps findings and gaps; it isn't a test plan.

### Key terms

- **API inventory:** A maintained list of every API endpoint an organization runs, with its version, owner, documentation, environment and data.
- **Shadow API:** An API endpoint that is running and reachable but missing from documentation and inventory, so nobody reviews, monitors or retires it.
- **Mass assignment:** Copying client-supplied fields into a stored object without restricting which fields may be set, letting a client change properties such as roles or owners.
- **GraphQL:** A query language and server runtime for APIs in which the client asks for exactly the fields and nested objects it wants, usually at one endpoint.
- **OWASP API Security Top 10:** OWASP's awareness list of the ten most significant API security risks; the current edition is 2023.

## Check your answers

1. **Each sees a different truth.** Code shows what can be answered, including undocumented routes; documentation shows what's intended, including paths not built; traffic shows what's used, including paths that no longer exist. In the lab, only code and traffic revealed the debug route and version 1, and only traffic revealed the `v0` client.
2. **Nobody reviews it.** It wasn't in the documentation, so the fixes made to version 2 never reached it. It still served another user's record, to anyone who knew the path, not just the old app.
3. **The token still works.** The route handed it out before it was removed, and a token works from anywhere until it's revoked. The session behind the request is still open too. A new token must wait, because while the route runs it prints whatever token is current. Order: save the logs, switch the route off, revoke the token and reset the user's password, end the sessions, ship the version without the route, issue the new token, then search for past use.
4. **The response is the exposure.** Anyone calling the API, with a proxy or a script, sees every property returned. A password hash can be attacked offline. The UI hiding it doesn't matter.
5. **Depth isn't permission.** A shallow query for someone else's record is still an IDOR. Depth limits control cost; authorization in each resolver controls access.
6. **To know the limit was exceeded.** Reading exactly 65,536 bytes can't tell a response of that size from a bigger one. If the 65,537th byte arrives, the response is too large.
7. **Object versus function.** API1 is about which objects: Maya reading Dana's record. API5 is about which operations: a researcher calling the admin users function.
8. **It shows what wasn't tested.** A map with only hits suggests full coverage. The gaps, here authentication and most of resource consumption, become the next items to test.

**Try it answers.**

1. The real run printed `{"display_name": "Dr. Patel", "email": "mpatel@northstar.example"}` and then `{"error": "fields not writable: email"}`. **Writable is narrower than readable.** Email is returned but not writable through this endpoint; changing it would need its own checked process.
2. The real run printed `yours          depth 4: run`. **At the limit is allowed.** `depth.py` refuses only depths above 4. A real server's limit would be set from the deepest query its own clients need.
3. The real run printed `API4  Unrestricted Resource Consumption                21.2 export row limit (NS-412)` and `categories with a Module 21 lab finding: 9 of 10`. **One test is partial coverage.** The row limit is one API4 limit; request rates, upload sizes and query cost are still untested, so API4 stays on the open list even with an entry. API2 is still the one category with nothing.
4. **A bool is an int in Python.** The real run showed `consume.py` accepting `/bad` with `rows=True` and `consume_v2.py` refusing it with `rows out of range: True`. A partner sending `true` where a count belongs is exactly the kind of bad data API10 warns about; checking the exact type closes the gap.
5. **A sample entry.** Owner: the records API team, with a named person confirmed with Joe; an entry with no owner is a finding in itself. Consumers: `mobile-1.2`, two calls on November 18; `mobile-1.0` calls `/api/v0/export`, a different path. Data: whole records, including other users' records. Risk and evidence: version 1 never checks the record's owner (API1), and it's undocumented (API9); the found service returned Dana's record to Maya. Dates: a `Deprecation` header from the day it's announced and a `Sunset` date no earlier than that. Retirement plan: because version 1 leaks other users' records, don't wait out a long notice period; add the owner check now or retire it at once, tell the `mobile-1.2` owners, answer `410 Gone` with a pointer to version 2 after the Sunset date, and watch the access log for further version 1 calls.

## Sources and further reading

Sources and facts checked as of November 19, 2026.

- T-Mobile US, Inc., [Form 8-K](https://www.sec.gov/Archives/edgar/data/1283699/000119312523010949/d641142d8k.htm) (January 19, 2023): data obtained through a single API, identified January 5, 2023, starting around November 25, 2022, about 37 million accounts, the data fields and the containment.
- OWASP, [API Security Top 10 2023](https://api-security.owasp.org/editions/2023/en/0x11-t10/): the ten categories; [API3:2023](https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization/) (excessive data exposure and mass assignment merged, choosing properties); [API9:2023](https://api-security.owasp.org/editions/2023/en/0xa9-improper-inventory-management/) (old versions, documentation, retirement plans, inventory); [API10:2023](https://api-security.owasp.org/editions/2023/en/0xaa-unsafe-consumption-of-apis/) (trusting third-party data, validation, redirects, timeouts and limits).
- OWASP Cheat Sheet Series, [GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html): depth and amount limits, cost analysis, introspection, field-level authorization and batching.
- OWASP Cheat Sheet Series, [REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html): validate input length, range, format and type; require a supported `Content-Type` and refuse others with 415.
- Python documentation, [urllib.request](https://docs.python.org/3/library/urllib.request.html): `timeout` applies to blocking operations such as the connection attempt; `build_opener` adds `HTTPRedirectHandler` by default.
- Python documentation, [Built-in Functions: bool](https://docs.python.org/3/library/functions.html#bool): `bool` is a subclass of `int`.
- GraphQL Foundation, [Learn GraphQL](https://graphql.org/learn/): a query language for APIs and a runtime, asking for exactly the data you need.
- IETF, [RFC 8594: The Sunset HTTP Header Field](https://www.rfc-editor.org/rfc/rfc8594) (May 2019).
- IETF, [RFC 9745: The Deprecation HTTP Response Header Field](https://www.rfc-editor.org/rfc/rfc9745) (March 2025, Proposed Standard): the `Deprecation` header and its relation to `Sunset`.
- GraphQL-core, [documentation](https://graphql-core-3.readthedocs.io/): parsing and validation, including `NoSchemaIntrospectionCustomRule` (version 3.3.2 used here).

---

Previous: [Business logic and race conditions](21-07_business-logic.md) (Lesson 21.7)

[Module 21 overview](00_Module_overview.md)

Next: [Errors, headers and verification](21-09_web-hardening.md) (Lesson 21.9)

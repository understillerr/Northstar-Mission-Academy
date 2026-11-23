# Lesson 22.2: Reconnaissance and enumeration

Module 22: Authorized security testing · about 100 minutes · status: published · facts checked 2026-11-06

## Why this matters

In December 2017, UpGuard reported discovering an exposed Alteryx storage bucket containing information about roughly 123 million American households. Its report says the bucket let any AWS "Authenticated Users" download the data, and that meant anyone with any AWS account, a far broader group than the intended recipients. The discovery illustrates why an inventory and an access review belong together: knowing that a resource exists is different from knowing who can read it. This case involved cloud storage, not the Nmap commands used below.

Northstar's next assessment starts with a smaller question: which of three approved ports answers, and what can we actually identify from the response? The lab deliberately leaves one approved port closed. It also leaves unrelated existing services outside the target list. A complete result must distinguish "approved," "reachable," "identified" and "vulnerable." None of those words can stand in for all the others.

## Before you start

- Complete [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1). Keep its authorization and checker in `~/m22lab`.
- Recall packets, ports and application protocols from your networking lessons.
- Recall bounded claims from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, curl and Nmap. Every block was rerun on Ubuntu 24.04.5 under WSL2 on November 13, 2026 (Python 3.12.3, Nmap 7.94SVN, curl 8.5.0), and every output shown matched. The lesson was first run on Kali Rolling with Nmap 7.99, where the scan results were the same and the host-discovery result differed (explained after that block).

Ubuntu 24.04 ships Nmap 7.94 (its package prints `Nmap version 7.94SVN`), and every Nmap output in this lesson comes from that package. It isn't the current release: Nmap's changelog lists 7.993, dated October 23, 2026, as the newest. To see whether Nmap is installed, type `command -v nmap`: it prints the program's path if Nmap is installed and nothing if it isn't. To install it, type the command below once in a terminal, not as part of a block.

Warning: this command changes your system, needs internet and your sudo password, and is for WSL2 or the lab guest only.

```
sudo apt install nmap
```

If you can't install Nmap, you can still follow the lesson. The first worked example (two curl requests) and Try it Part 2 (a scope refusal) don't use Nmap and run normally. The host-discovery block, the scan block and Try it Parts 1, 3 and 4 stop: the Nmap commands print `nmap: command not found`, and Parts 1 and 4 end with a Python traceback because the XML files were never written. For those, read the captured outputs shown under each block. They are real runs.

All services below are original teaching programs with fake content, bound to IPv4 loopback. Only ports 22200, 22201 and 22202 are approved here. No external lookup, subnet scan, operating-system fingerprinting or NSE script is used. Scenario time is the same fixed fictional December 1 timestamp used in 22.1. It is not the actual date of execution.

## What you'll be able to do

- Separate passive information review from active interaction.
- Enumerate only exact approved targets and record what remains unknown.
- Compare TCP connect results with service-detection results.
- Explain why a closed port or service banner is insufficient to establish security.

## Reconnaissance and enumeration

### The problem

jdoe's approved inventory lists a portal catalog, a research status service and a reserved port. A label in a spreadsheet does not establish that the program is running. Equally, a connection response does not establish that the program matches the label. The tester needs to compare expected assets with observed behavior without letting discovery expand the authorization.

### Start with information you already have

**Reconnaissance** is collecting information relevant to a target and its environment. Begin with the owner-provided inventory, architecture, test accounts and prior findings. In this exercise those are local documents, so reading them does not send traffic to a target. Passive work uses information already available through the agreed sources; active work interacts with the target to elicit new information. This distinction concerns the method, not automatic permission. A third-party search service may itself disclose queries or have usage restrictions.

**Enumeration** is systematically listing the specific resources or properties available within a chosen scope. Here that means recording the state and response of each approved port. Elsewhere it might involve approved application routes or authorized roles. Keep the noun in your notes: "enumerated three TCP ports" is more precise than "enumerated the server." The latter can wrongly suggest that every service and protocol was examined.

Build a small worksheet before sending anything. Include target, approved technique, expected purpose, observed state, evidence file and unresolved question. For our reserved port the expected purpose is "no service required." A closed result therefore confirms a local observation without being a failure of the assessment. For a port labeled catalog, an HTTP body containing fake catalog text supports the expected role but does not prove an identity cryptographically.

An unexpected asset belongs on a scope question list. Suppose a catalog response names a database on port 5432. Do not follow the reference. The database is explicitly excluded, even though it is on the same machine. Save only the minimum reference needed to ask for a decision. A scanner's ability to discover additional targets is not a reason to use that capability during a constrained test.

### Identify the responder before trusting the result

The two services below use the same tiny HTTP implementation but return different fake bodies. This is intentional: the body helps a human distinguish their teaching roles while the protocol detector may identify both simply as HTTP. Protocol identification and business purpose are different questions. A port number alone is weaker still, because software can listen on nonstandard ports.

The startup helper runs the exact scope check before launching the programs. It saves the process identifier in a variable and arranges cleanup at shell exit. Its readiness loop attempts only approved loopback ports, waits at most fifty times, and fails if the child exits. This is active traffic too. Readiness checks should be included in the technique review instead of treated as invisible setup activity.

If startup fails, inspect the teaching log and stop. Do not kill an unknown listener or change the approved port to make the example work. A port collision could mean another exercise is running, and silently accepting its response would corrupt your evidence. The normal run below starts its own programs, obtains their responses and stops them before the block ends. The next block starts a fresh pair for scanning.

### Worked example: compare two approved responses

The first IN-SCOPE line checks the proposed port set. The startup helper checks again because it is reused independently. curl bypasses proxy configuration and has a short timeout. Both response bodies are made up. Nothing in this block asks a public DNS resolver about a hostname or contacts a website from the opening case.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Check the three ports against the authorization before anything is sent
python3 scopecheck.py 127.0.0.1 22200,22201,22202 2026-12-01T10:00:00+00:00 connect
# Write services.py: two made-up HTTP services on 22200 (catalog) and 22201 (status), started only after the gate allows it
cat > services.py <<'PY'
"""Two original teaching HTTP services; never use against other programs."""
import http.server, threading
from scopecheck import require
require('127.0.0.1', [22200, 22201, 22202], 'connect')
class App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        body = ('FAKE portal catalog\n' if self.server.server_port == 22200 else 'FAKE research status\n').encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try: self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError): pass
servers = [http.server.HTTPServer(('127.0.0.1', p), App) for p in [22200, 22201]]
for s in servers:
    threading.Thread(target=s.serve_forever, daemon=True).start()
print('READY', flush=True)
threading.Event().wait()
PY
# Write start-recon.sh: check scope, start services.py in the background, stop it when the shell exits (trap) and wait until both ports answer
cat > start-recon.sh <<'SH'
python3 scopecheck.py 127.0.0.1 22200,22201,22202 2026-12-01T10:00:00+00:00 connect
python3 -u services.py > services.log 2>&1 & labpid=$!
trap 'kill "$labpid" 2>/dev/null || true; wait "$labpid" 2>/dev/null || true' EXIT
for port in 22200 22201; do
  ready=0
  for attempt in $(seq 1 50); do
    kill -0 "$labpid" 2>/dev/null || { echo 'Service failed to start'; exit 1; }
    if grep -qx READY services.log 2>/dev/null && (echo > /dev/tcp/127.0.0.1/$port) 2>/dev/null; then ready=1; break; fi
    sleep 0.1
  done
  test "$ready" = 1
done
SH
# Run the startup helper in this subshell, so its cleanup trap fires when the block ends
source ./start-recon.sh
# Fetch the body on 22200 (-f fail on HTTP errors, -sS quiet but show errors, 3 second limit)
curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:22200/
# Fetch the body on 22201 the same way
curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:22201/
)
```
```text
IN-SCOPE
IN-SCOPE
FAKE portal catalog
FAKE research status
```

The different bodies support the two expected roles, while the shared HTTP implementation explains why a service detector may give them the same protocol label. Write both observations rather than choosing one as the entire result. If the owner expected a non-HTTP status protocol, that mismatch would be a question to resolve before adding more probes.

### How the startup helper works

The block above combines several shell pieces. `cat > services.py <<'PY'` writes every line up to the closing `PY` into a file; the quotes around `PY` stop the shell from changing anything inside. `services.py` is an ordinary Python program: `require` is 22.1's scope check, `BaseHTTPRequestHandler` calls `do_GET` for each GET request, `log_message` is replaced so requests aren't printed, each `HTTPServer` runs in a background thread, and `threading.Event().wait()` waits forever so the program stays alive until it is stopped.

`source ./start-recon.sh` runs the helper's lines inside the current shell, which here is the block's subshell, instead of starting a new shell. That matters for three lines:

- `python3 -u services.py > services.log 2>&1 & labpid=$!` starts the services in the background (`&`), sends their output to `services.log` (`-u` stops Python from holding that output back), and stores the background program's PID, which `$!` holds, in `labpid`.
- `trap '...' EXIT` registers a cleanup command that runs when the shell exits. Because the helper was sourced, that shell is the block's subshell, so the services are stopped when the block ends, whether it succeeded or failed.
- `exit 1` in the readiness loop also ends the block's subshell, not your terminal. That's one reason every block is wrapped in `( ... )`.

The readiness loop tries each served port up to 50 times (`seq 1 50` prints the numbers 1 to 50), sleeping 0.1 seconds between tries, so it gives up after roughly five seconds per port. `kill -0 "$labpid"` sends no signal; it only checks that the process still exists, and if it doesn't, the helper prints `Service failed to start` and exits. `grep -qx READY services.log` succeeds quietly (`-q`) when a whole line (`-x`) is exactly `READY`. `(echo > /dev/tcp/127.0.0.1/$port)` uses a bash feature: redirecting to a path of that form makes bash open a real TCP connection to that address and port. A successful attempt is a full handshake with an approved port, which is why readiness traffic counts as active testing. If a port never becomes ready, `ready` stays 0, `test "$ready" = 1` returns exit status 1, and `set -e` stops the block there, so no request or scan runs against a half-started lab.

In the curl lines, `--noproxy '*'` ignores any proxy settings so the request goes straight to loopback, `-f` makes an HTTP error status fail the command, `-sS` hides the progress meter but still shows errors, and `--max-time 3` gives up after three seconds.

### Check your understanding

1. Why does an approved response naming another service not authorize connecting to that service?
2. What can the different fake HTTP bodies establish that a port-number lookup cannot?

## Nmap: host discovery, port and service scans

### The problem

A scan report can look authoritative even when it answers a different question from the one the team asked. A service label might come from a port-number table, an active probe or a weak match. A missing response might mean filtering rather than absence. Read the selected options and evidence before interpreting the table.

### Separate the questions

**Host discovery** determines which candidate hosts appear available for later scanning using selected probes. The next subsection runs discovery once against our single approved target. The scans after it use `-Pn` to skip that stage. This does not mean "prove the host is up" or "be passive." It tells Nmap to proceed as if the target is available. `-n` disables reverse DNS resolution, keeping the operation local and avoiding irrelevant name-service traffic.

The `-sT` option performs TCP connect scanning using the operating system's connection interface. It works without raw-packet privileges. When Nmap runs as root, its default TCP scan is instead the SYN scan, `-sS`, which needs raw-packet access and never completes the handshake. `-sT` asks the operating system to complete the full three-way handshake with each open port, so the service sees a real connection and the target is more likely to log it. It isn't stealthy, and in an authorized test that's fine: the owner should be able to see your traffic. A successful connection indicates an open TCP port at that time and from that vantage point. A refused connection commonly produces closed. A filtered state means the probe could not determine open versus closed under the observed filtering behavior. These terms describe observations, not permission or risk levels.

**Service detection** probes an open service to identify its protocol or implementation from responses. The second command adds `-sV` with `--version-light`, which Nmap documents as version intensity 2 on a scale of 0 to 9 (the default is 7). Lower intensity tries fewer probes: it's faster but slightly less likely to identify a service. That sends more application traffic than the connect scan. It therefore needs its own approved technique, even though the host and port list are unchanged. Reduced intensity is not a guarantee that a probe is harmless to every application.

The exact `-p` list is the important boundary. Both commands use the same three comma-separated ports. We do not use a default scan, a broad range, a subnet, or automatic script selection. Adding a convenient comprehensive option can enable several kinds of activity at once. Before adopting an option, inspect its documented behavior and compare each resulting action with the written agreement.

### Host discovery on your own machine

Without root privileges, Nmap's documented default discovery probes are TCP connections to ports 80 and 443. (Run as root, it would instead send an ICMP echo request, a TCP SYN to port 443, a TCP ACK to port 80 and an ICMP timestamp request.) Neither port is in this authorization, so the default is not run here. `-PS22202` replaces the defaults with one connection probe to an approved port, and `-sn` stops after discovery without a port scan. `--packet-trace` records each probe Nmap sends, and `--reason` reports why the host was judged up. The printed lines are filtered from the saved raw output to drop the start time, the elapsed time and the per-probe timings, which change from run to run. `grep -c` counts matching lines and exits with status 1 when the count is 0, so `|| true` keeps a zero count from stopping the block.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Check port 22202 against the authorization first
python3 scopecheck.py 127.0.0.1 22202 2026-12-01T10:00:00+00:00 connect
# Host discovery only, no port scan (-sn), no reverse DNS (-n), one TCP probe to 22202 (-PS22202), with reasons and every packet listed (--reason --packet-trace), saved to discovery.raw
nmap -sn -n -PS22202 --reason --packet-trace 127.0.0.1 > discovery.raw
# Show the report and Host is lines, with the latency figure cut out
grep -E '^(Nmap scan report|Host is)' discovery.raw | sed -E 's/ \([0-9.]+s latency\)//'
# Count the CONN, SENT and RCVD lines in the packet trace (|| true keeps a zero count from stopping the block)
echo "Probe lines in packet trace: $(grep -cE '^(CONN|SENT|RCVD)' discovery.raw || true)"
# Show those probe lines, with timings cut out
grep -E '^(CONN|SENT|RCVD)' discovery.raw | sed -E 's/ \([0-9.]+s\)//'
)
```
```text
IN-SCOPE
Nmap scan report for 127.0.0.1
Host is up, received conn-refused.
Probe lines in packet trace: 2
CONN TCP localhost > 127.0.0.1:22202 => Operation now in progress
CONN TCP localhost > 127.0.0.1:22202 => Connection refused
```

Read this result closely. Nmap sent the one approved probe and nothing else: both packet-trace lines are the same TCP connection attempt to `127.0.0.1:22202`, first as it starts and then with its result. The port refused the connection, and a refusal is enough to show the host is up, so the reason is `conn-refused`. That is Nmap 7.94 on Ubuntu. On the Kali authoring VM, Nmap 7.99 reported the reason `localhost-response` for the same command and its packet trace had no probe lines at all, a case that neither Nmap's host-discovery page nor its changelog described when checked in November 2026. Without `-PS22202`, the default form would contact ports 80 and 443, which are outside this authorization. That is why a discovery option needs the same scope review as a port scan. Here discovery tells us nothing the authorization did not already state, so the scans below skip it with `-Pn` and keep to the exact approved port list.

### Read the evidence without upgrading it into certainty

The commands retain ordinary output and XML. The printed summary extracts port state, service name and identification method, omitting elapsed time so a repeated classroom run is comparable. This is normalization of real output, not a fabricated scan table. Raw files remain available for reviewing tool version, timestamps and detailed response matches. Keep a note of the command alongside those files.

The first scan sent no service probes at all. Without `-sV`, Nmap only looks up each port's number in its `nmap-services` table of well-known ports, and when the number has a name there it writes a `service` element with `method="table"`: a guess from the number, not an identification. None of 22200, 22201 or 22202 has a named entry: 22200 is listed only with the placeholder name `unknown`, which Nmap treats as no name, so the connect scan wrote no `service` element (its normal output shows `unknown` in the SERVICE column) and the summary prints a dash. The second scan identified HTTP through probing, so its method is `probed`. This distinction is why the parser must handle a missing service element: a report field is optional evidence, not something the author may fill with an expected answer. A protocol label is not a vulnerability finding.

Port 22202 is approved but has no listener. It appears closed in both results. An approved target can be closed, and an excluded target could be open. Those properties are independent. If an expected service is closed, coordinate with the owner rather than scanning neighboring ports to find where it moved. The owner may amend the inventory after checking the deployment, but the tester should not infer that amendment.

An HTTP match does not prove a product is affected by a specific CVE. Banners can be customized, backported fixes can leave version strings unchanged, and proxies can answer on behalf of an application. Use the observation to guide an approved follow-up, then corroborate with configuration and version evidence supplied by the owner. Record uncertainty instead of turning a scanner guess into a categorical report.

### Worked example: connect first, then identify services

Read the two commands before running them. The target and port list stay identical; only the identification work changes. The final scope check refuses a broader range without passing it to Nmap. The terminal table is extracted from actual XML and deliberately omits timing fields. It is not a complete raw Nmap transcript.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Check that service detection is approved on the three ports
python3 scopecheck.py 127.0.0.1 22200,22201,22202 2026-12-01T10:00:00+00:00 service-detection
# Start the teaching services, stopped again when the block ends
source ./start-recon.sh
# TCP connect scan (-sT) of exactly the three ports, skipping discovery (-Pn) and DNS (-n), XML to connect.xml and normal output to connect.raw
nmap -sT -Pn -n -p 22200,22201,22202 127.0.0.1 -oX connect.xml > connect.raw
# The same scan plus service detection (-sV) at light intensity (--version-light), XML to version.xml
nmap -sT -sV --version-light -Pn -n -p 22200,22201,22202 127.0.0.1 -oX version.xml > version.raw
# Print each scan's port, state, service name and how Nmap got the name, from the XML files
python3 - <<'PY'
import xml.etree.ElementTree as E
for name in ['connect', 'version']:
    print(name + ' scan (timing omitted; raw and XML retained)')
    for p in E.parse(name+'.xml').findall('.//port'):
        s=p.find('service')
        print(p.get('portid'), p.find('state').get('state'), s.get('name') if s is not None else '-', s.get('method') if s is not None else '-')
PY
# Ask about a ten port range, expecting a refusal (status 2)
python3 scopecheck.py 127.0.0.1 22200-22209 2026-12-01T10:00:00+00:00 connect || test $? -eq 2
)
```
```text
IN-SCOPE
IN-SCOPE
connect scan (timing omitted; raw and XML retained)
22200 open - -
22201 open - -
22202 closed - -
version scan (timing omitted; raw and XML retained)
22200 open http probed
22201 open http probed
22202 closed - -
OUT-OF-SCOPE
```

How to read this block: the first line checks the technique `service-detection`, which the second scan needs, and the second `IN-SCOPE` comes from the startup helper's own check. `-oX connect.xml` writes Nmap's XML report to that file, and `> connect.raw` keeps the normal screen output. The Python lines parse each XML file with `xml.etree.ElementTree`: `findall('.//port')` returns every `port` element, `p.find('state').get('state')` reads the `state` attribute of its `state` element, and `p.find('service')` returns the `service` element, or `None` when Nmap wrote none, which is when the line prints `-`. The last check proposes the range 22200-22209; the checker refuses it with exit status 2 and prints `OUT-OF-SCOPE`, and `|| test $? -eq 2` accepts exactly that status so `set -e` doesn't stop the block. Python also exits with status 2 when it can't open the script file, so read the printed word, not only the status.

The picture follows the lesson's traffic from the approved port list to the identified services.

![Reconnaissance as the lesson ran it, narrowing at each step. The authorization approves three TCP ports on 127.0.0.1 for this lesson: 22200, 22201 and 22202; 5432 and 8834 stay excluded and are never contacted. Host discovery sent one connection probe to 22202 and the host was up, received conn-refused. The TCP connect scan, -sT -Pn -n -p 22200,22201,22202, found 22200 and 22201 open and 22202 closed. Service detection at light intensity, -sV --version-light, identified 22200 and 22201 as http, method probed, and 22202 stayed closed. The fake bodies, FAKE portal catalog and FAKE research status, support the expected roles; an http label is not a vulnerability finding](assets/22-02-funnel.svg)

### Decide what to do next

Compare the result with your worksheet. The catalog and status ports are open and identify as HTTP; the reserved port is closed. The assessment has answered those narrow questions. It has not tested authentication, authorization, patch state, UDP services, IPv6 behavior, external reachability or service resilience. Write those limits before proposing the next test.

The next lesson uses a controlled authorization matrix and a configuration review. That change in method follows a new question rather than a desire to collect more scan output. In a real assessment, the owner might instead ask for a deployment check or postpone application testing. An efficient test stops collecting when the available evidence answers the agreed question.

Keep the distinction between no result and a negative result. A timeout during service detection can leave the protocol unidentified while the connect scan still established an open port. A tool crash is neither open nor closed evidence. Preserve the error, investigate the local tool or lab setup, and rerun only the approved test when the problem is understood. Do not hide errors by printing the result you expected.

For repeat testing, use the same target list and options and record meaningful environmental changes. Differences in service state may reflect a restart rather than a security fix. Differences in timing can reflect load and are omitted from this lesson's comparison for that reason. A reproducible result requires enough context to explain both matches and differences, not merely the same formatted table.

### Check your understanding

3. Why does adding `-sV` require reviewing the allowed technique even when ports stay the same?
4. Does the closed result for 22202 justify saying the entire host has no exposed services?

## Common mistakes

**Scanning a default set.** The authorization names exact ports. Supply that exact list to every scan.

**Reading a service name as a confirmed vulnerability.** Identification is evidence for a follow-up question, not proof of exploitability.

**Treating readiness traffic as passive.** The startup loop makes real connections and must stay within scope too.

**Following discovered targets automatically.** A reference or redirect needs a separate scope decision before contact.

## Try it

These five parts take about twenty minutes. Run them in `~/m22lab` after both worked examples: Parts 1, 3 and 4 read `connect.xml` and `version.xml`, which the second worked example writes. If a file is missing, rerun the worked examples' blocks in order; if `authorization.json` or `scopecheck.py` is missing, rerun 22.1's first block before them. Every block can be run again safely: it overwrites its own files and appends to nothing. Without Nmap, Parts 2 and 5 still work; Parts 1, 3 and 4 stop with `nmap: command not found` or a Python traceback about a missing XML file, so read the captured outputs instead.

**Part 1: Read the reserved port from the saved scan**

Purpose: practise pulling one fact out of saved evidence instead of scanning again.

Do: run the block. `find(".//port[@portid='22202']")` picks the one `port` element whose `portid` attribute is `22202`. Expected: `IN-SCOPE`, then `Approved but not listening: closed`, as shown.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Check the three ports against the authorization
python3 scopecheck.py 127.0.0.1 22200,22201,22202 2026-12-01T10:00:00+00:00 connect
# Read port 22202's state from the saved connect.xml, sending no traffic
python3 - <<'PY'
import xml.etree.ElementTree as E
p=E.parse('connect.xml').find(".//port[@portid='22202']")
print('Approved but not listening:', p.find('state').get('state'))
PY
)
```
```text
IN-SCOPE
Approved but not listening: closed
```

If it differs: a `FileNotFoundError` traceback means `connect.xml` doesn't exist yet. Rerun the second worked example, or without Nmap read the output above. `AttributeError: 'NoneType' object has no attribute 'find'` means the file has no port 22202, so it came from a different command: rerun the second worked example to replace it.

**Part 2: Refuse a proposal that mixes in an excluded port**

Purpose: practise checking a proposed target list before any traffic is sent. Port 8834 is excluded. On the Kali VM where this lesson was first written, an unrelated web service listened there; in WSL2 nothing listens on 8834, and no block in this lesson connects to it.

Do: run the block. Expected: `OUT-OF-SCOPE` only. The checker refuses the whole proposal because one port isn't approved, and `|| test $? -eq 2` lets the block finish.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Ask about approved 22200 plus excluded 8834, expecting a refusal (status 2)
python3 scopecheck.py 127.0.0.1 22200,8834 2026-12-01T10:00:00+00:00 connect || test $? -eq 2
)
```
```text
OUT-OF-SCOPE
```

If it differs: `IN-SCOPE` means your `authorization.json` isn't 22.1's file. Rerun 22.1's first block to restore it, and scan nothing until this proposal is refused. An error message instead of either word means `scopecheck.py` is missing or changed: rerun 22.1's first block.

**Part 3: Rescan with the services stopped**

Purpose: see that a port state is an observation at one time, not a property of the authorization.

Do: run the block. It runs the same connect scan as the worked example, but nothing starts the teaching services first. The authorization hasn't changed. The Python lines print both scans' states for comparison. Expected: the three lines shown, with every port `closed` in `later`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Check the three ports against the authorization
python3 scopecheck.py 127.0.0.1 22200,22201,22202 2026-12-01T10:00:00+00:00 connect
# Run the same connect scan again with no services started, XML to later.xml
nmap -sT -Pn -n -p 22200,22201,22202 127.0.0.1 -oX later.xml > later.raw
# Print both scans' port states side by side
python3 - <<'PY'
import xml.etree.ElementTree as E
for name in ['connect', 'later']:
    print(name + ':', ', '.join(p.get('portid') + ' ' + p.find('state').get('state') for p in E.parse(name + '.xml').findall('.//port')))
PY
)
```
```text
IN-SCOPE
connect: 22200 open, 22201 open, 22202 closed
later: 22200 closed, 22201 closed, 22202 closed
```

If it differs: if 22200 or 22201 reads `open` in `later`, some program is listening there, perhaps an earlier block still running in another terminal. Don't kill a program you can't identify. Close any terminal still running a lesson block, wait a few seconds and rerun; if the port is still open, record it as an unexplained observation and stop scanning. `nmap: command not found` means Nmap isn't installed: read the output above.

**Part 4: Fill the worksheet and write a coverage statement**

Purpose: practise the tester's writing: turn the two saved scans into worksheet rows, then tell jdoe what was and wasn't shown.

Do: run the block. It reads `connect.xml` and `version.xml` only and sends no traffic. Each row lists target, technique, observed state, service label with the method Nmap gave, and evidence file.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the lab folder
cd ~/m22lab
# Turn connect.xml and version.xml into CSV worksheet rows (target, technique, state, service label, evidence file), sending no traffic
python3 - <<'PY'
import xml.etree.ElementTree as E
print('target,technique,observed state,service label,evidence file')
for name, technique in [('connect', 'connect'), ('version', 'service-detection')]:
    for p in E.parse(name + '.xml').findall('.//port'):
        s = p.find('service')
        label = s.get('name') + ' (' + s.get('method') + ')' if s is not None else 'none'
        print('127.0.0.1:' + p.get('portid'), technique, p.find('state').get('state'), label, name + '.xml', sep=',')
PY
)
```
```text
target,technique,observed state,service label,evidence file
127.0.0.1:22200,connect,open,none,connect.xml
127.0.0.1:22201,connect,open,none,connect.xml
127.0.0.1:22202,connect,closed,none,connect.xml
127.0.0.1:22200,service-detection,open,http (probed),version.xml
127.0.0.1:22201,service-detection,open,http (probed),version.xml
127.0.0.1:22202,service-detection,closed,none,version.xml
```

Expected: a header line and six rows, one per port from each scan, agreeing with the two tables in the second worked example. Then write a coverage statement of three or four sentences in your notes: what was tested (techniques, target, ports, scenario time), what was observed, and what wasn't tested. Compare it with the model answer under Check your answers.

If it differs: a traceback about a missing file means the second worked example hasn't run in this folder, or Nmap isn't installed. Rerun it, or write the statement from the tables shown in the worked example.

**Part 5: Decide what to do about a reference you weren't approved to follow**

Purpose: practise a scope decision and who is told, with no tool involved.

Do: suppose the catalog body on 22200 had included the line `db: 127.0.0.1:5432`. Decide whether you may connect to 5432. Then write the scope question you'd send to the owner who signed your authorization: what you saw, where and when (scenario time), what you have not done, and the decision you need. Expected: no command and no connection, just a short note. Compare it with the model answer.

If it differs: if your plan includes any connection to 5432, even one curl request or one readiness check, start again. The reference doesn't amend scope.

## Summary

- Review existing information before generating target traffic.
- Enumerate a specific resource set and state what you omitted.
- Keep readiness checks, scans and follow-ups inside the same boundary.
- TCP state and authorization are independent properties.
- Active service detection adds traffic and needs approval.
- Preserve raw results alongside any normalized summary.

### Key terms

- **Reconnaissance:** collection of information relevant to a target and its environment.
- **Enumeration:** systematic listing of resources or properties within a chosen scope.
- **Host discovery:** determining which candidate hosts appear available for further scanning.
- **Service detection:** probing a service to identify its protocol or implementation.

## Check your answers

1. **References do not amend scope.** Record the reference and request a decision before contacting it.
2. **They support the expected application roles.** A port number alone does not show the content returned by a running service.
3. **It adds application probes.** The same destination can be subject to a different, more intrusive technique.
4. **No.** Only that approved TCP port was observed closed; two other approved ports were open.

**Try it answers.**

1. **`closed`.** The saved XML reported `closed` for 22202: approved, with no listener.
2. **Refused before any connection.** The checker printed `OUT-OF-SCOPE` for the mixed proposal, so nothing was sent to either port.
3. The later scan read all three ports `closed`, including the two that were open before. A port state is an observation at one time and depends on whether a program is running; the authorization stayed the same throughout.
4. **A model statement.** "At 10:00 UTC on 2026-12-01 (scenario time) I ran a TCP connect scan and a light service-detection scan against 127.0.0.1, TCP ports 22200, 22201 and 22202 only, as approved. 22200 and 22201 were open and both answered as HTTP; 22202 was closed. I didn't test authentication, authorization, patch state, UDP, IPv6, external reachability or resilience, and an HTTP label is not a vulnerability finding." Your connect rows should show no service label, because that scan sent no service probes.
5. **Don't connect; ask.** A model note: "While enumerating 127.0.0.1:22200 at 10:00 UTC on 2026-12-01 (scenario time), the catalog response named a database at 127.0.0.1:5432. Port 5432 is excluded from our authorization and I have not contacted it. Do you want it added, and if so with which techniques and window? Until you reply in writing, it stays out of scope."

## Sources and further reading

Sources checked as of November 19, 2026 (Phoenix). The inventory, service bodies and scope decisions are fictional course examples.

- UpGuard, [Home Economics: How Life in 123 Million American Households Was Exposed Online](https://www.upguard.com/breaches/cloud-leak-alteryx): the researchers' own account of the Alteryx storage discovery, not an Nmap case study.
- Nmap, [Host Discovery](https://nmap.org/book/man-host-discovery.html), [Port Scanning Techniques](https://nmap.org/book/man-port-scanning-techniques.html), and [Service and Version Detection](https://nmap.org/book/man-version-detection.html): option behavior and interpretation; Nmap's own source, [services.cc](https://github.com/nmap/nmap/blob/master/services.cc), treats the name `unknown` as no name.
- Nmap, [Nmap Changelog](https://nmap.org/changelog.html): release dates, from 7.95 (April 23, 2024) to 7.993 (October 23, 2026).
- NIST, [SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final): the broader assessment-planning context. The exact workflow here is a local teaching design.

---

Previous: [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1)

[Module 22 overview](00_Module_overview.md)

Next: [Manual and automated testing](22-03_test-methods.md) (Lesson 22.3)

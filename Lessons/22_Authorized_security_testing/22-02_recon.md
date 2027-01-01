# Lesson 22.2: Reconnaissance and enumeration

Module 22: Authorized security testing · about 135 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

In December 2017, UpGuard reported discovering an exposed Alteryx storage bucket containing information about roughly 123 million American households. Its report says the bucket let any AWS "Authenticated Users" download the data, and that meant anyone with any AWS account, a far broader group than the intended recipients. The discovery illustrates why an inventory and an access review belong together: knowing that a resource exists is different from knowing who can read it. This case involved cloud storage, not the Nmap commands used below.

Northstar's next assessment starts with a smaller question: which of three approved ports answers, and what can we actually identify from the response? The lab deliberately leaves one approved port closed. It also leaves unrelated existing services outside the target list. A complete result must distinguish "approved," "reachable," "identified" and "vulnerable." None of those words can stand in for all the others.

## Before you start

- Complete [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1). Keep its authorization and checker in `~/m22lab`.
- Recall ports and packets from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- Recall bounded claims from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, curl and Nmap. Every block was rerun on Ubuntu 24.04.5 under WSL2 on November 13, 2026 (Python 3.12.3, Nmap 7.94SVN, curl 8.5.0), and every output shown matched; the blocks in Passive recon at scale, which also use OpenSSL 3.0.13, were run the same way on December 10, 2026. The lesson was first run on Kali Rolling with Nmap 7.99, where the scan results were the same and the host-discovery result differed (explained after that block).

Ubuntu 24.04 ships Nmap 7.94 (its package prints `Nmap version 7.94SVN`), and every Nmap output in this lesson comes from that package. It isn't the current release: Nmap's changelog lists 7.993, dated October 23, 2026, as the newest. First see whether Nmap is installed. The command prints the program's path if it is, and nothing if it isn't:

**Linux**

```bash
# Print the path of the nmap program, if it is installed
command -v nmap
```

If it printed nothing, install Nmap once. This command changes your system, needs internet and your sudo password, and is for WSL2 or the lab guest only.

**Linux**

```bash
# Install Nmap from Ubuntu's packages
sudo apt install nmap
```

If you can't install Nmap, you can still follow the lesson. The first worked example (two curl requests) and Try it Part 2 (a scope refusal) don't use Nmap and run normally. The host-discovery block, the scan block and Try it Parts 1, 3 and 4 stop: the Nmap commands print `nmap: command not found`, and Parts 1 and 4 end with a Python traceback because the XML files were never written. For those, read the captured outputs shown under each block. They are real runs.

All services below are original teaching programs with fake content, bound to IPv4 loopback. Only ports 22200, 22201 and 22202 are approved here. No external lookup, subnet scan, operating-system fingerprinting or NSE script is used. Scenario time is the same fixed fictional December 1 timestamp used in 22.1. It is not the actual date of execution.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Separate passive information review from active interaction.
- Enumerate only exact approved targets and record what remains unknown.
- Compare TCP connect results with service-detection results.
- Explain why a closed port or service banner is insufficient to establish security.
- Use internet-wide scan data, search operators, certificate logs and breach-check services to see your own organization's exposure without sending it traffic.

## Reconnaissance and enumeration

### The problem

Joe Doe's (`jdoe`) approved inventory lists a portal catalog, a research status service and a reserved port. A label in a spreadsheet does not establish that the program is running. Equally, a connection response does not establish that the program matches the label. The tester needs to compare expected assets with observed behavior without letting discovery expand the authorization.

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
2. A colleague identifies services from port numbers alone. Explain what the different fake HTTP bodies establish that a port lookup can't.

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

Read this result closely. Nmap sent the one approved probe and nothing else: both packet-trace lines are the same TCP connection attempt to `127.0.0.1:22202`, first as it starts and then with its result. The port refused the connection, and a refusal is enough to show the host is up, so the reason is `conn-refused`. That is Nmap 7.94 on Ubuntu. On the course's Kali VM, Nmap 7.99 reported the reason `localhost-response` for the same command and its packet trace had no probe lines at all, a case that neither Nmap's host-discovery page nor its changelog described when checked in November 2026. Without `-PS22202`, the default form would contact ports 80 and 443, which are outside this authorization. That is why a discovery option needs the same scope review as a port scan. Here discovery tells us nothing the authorization did not already state, so the scans below skip it with `-Pn` and keep to the exact approved port list.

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
4. A colleague writes that the host has no exposed services because 22202 came back closed. Explain why that's too strong.

## Passive recon at scale

### The problem

The authorization above covers three loopback ports. Outside the course, other people have already looked at every public address on the internet, and anyone can read what they found without sending your systems a single packet. The defender's version of passive recon asks one question: what can a stranger learn about us without touching us? The answer comes from the same sources an attacker reads, so learn them, and point them only at your own organization, under the same written approval as any other test.

### Scanners that cover the whole internet

Two services scan the public internet continuously and let anyone search what they collected.

- **Shodan.** Its help center calls the record of one service a **banner**: "the fundamental unit of data that Shodan gathers". A banner holds the service's own response in a `data` property plus properties such as `ip_str`, `port`, `org` and `location.country_code`. A plain search looks in `data` only; to search the other properties you use filters written `filtername:value` with no space, quotes around a value with spaces, and several filters combined, such as `org:"SingTel Mobile" city:Singapore` from its own page.
- **Censys.** Its query language, CenQL, searches host, web property and certificate records, either as full text or as field and value pairs such as `host.location.city="Ann Arbor"`, with operators for a tokenized match (`:`), an exact match (`=`), a regular expression (`=~`) and ranges.

The tool behind such scans is a different kind of scanner from Nmap. masscan's README calls it an "Internet-scale port scanner" that can scan the entire internet "in under 5 minutes, transmitting 10 million packets per second, from a single machine", using asynchronous transmission and its own TCP/IP stack, separate from the operating system's. Its default rate is 100 packets per second, and the README itself warns that fast scanning can melt the scanner's own network, that parts of the internet react badly to being scanned, and that you need an exclude list. This course doesn't install or run it: it exists to scan far more than any authorization you hold, and for an approved target Nmap with an exact port list, as above, is the right tool.

For a defender these services are a mirror. Search them regularly for your own address ranges and names and compare the results with your inventory: a service they list that your inventory doesn't is the finding. Reading results about your own network is passive for you, though someone else's active scan produced them, and it authorizes nothing: confirming one of those services yourself is active testing again. This lesson sends no query to either service.

### Search engines, certificate logs and links

**Search operators.** Google's Search Central documents `site:`, which limits results to a domain, URL or URL prefix, and `filetype:`, which matches the Content-Type header or file extension, and notes that operators are bound by indexing and retrieval limits, so they show some of what is indexed, not all of it. Combining operators to find exposed documents is called dorking. The defender's version is `site:` with your own domains plus a file type you never meant to publish, such as a spreadsheet or a backup, and then fixing the server, not just the search result.

**Certificate Transparency (CT)** is the system of public, append-only logs of TLS server certificates defined in RFC 9162 (December 2021, Experimental, replacing RFC 6962). Anyone can submit a certificate chain, public certificate authorities are expected to log every certificate they issue, and anyone can read the logs; Merkle trees let anyone prove a log has only grown. The RFC's intended readers are monitors: owners who watch the logs for certificates issued for their domains that they didn't expect. Its security section adds the other side: anyone can use the logs to learn domain names that are otherwise hard to find, and some labels reveal the service and software behind them. Every name in a publicly trusted certificate is public, so `vpn-test` and `jira-old` are as visible as `www`.

**Link analysis** is connecting the things found (names, addresses, certificates, people) by their relationships and reading the groups that form. Maltego is one tool built for it; its documentation defines a Transform as "a small piece of code that fetches related information for a given input" and returns the results as Entities, and asks each transform to return the smallest piece of information possible, so the graph can link them.

**Breach data.** Have I Been Pwned's Pwned Passwords API checks a password against passwords seen in breaches without receiving it. The API documentation says:

- You send the first 5 characters of the password's SHA-1 (or NTLM) hash to `https://api.pwnedpasswords.com/range/{first 5 SHA-1 chars}` and get back the rest of every hash with that prefix, and a count.
- A range typically holds about 800 suffixes, and there are 1,048,576 prefixes (16 to the power 5).
- The `Add-Padding: true` header pads each answer to between 800 and 1,000 lines with count-0 entries.
- The Pwned Passwords API needs no key. Email searches need one, and domain searches need proof that you control the domain.

This is **k-anonymity**: your request is one of many that send the same prefix, so the service can't tell which password you checked. Its acceptable-use rules forbid querying the data to harm breach victims. In this course the line is simple: check your own passwords and your own verified domains through a service like this; never download, buy or open a leaked dump, which is other people's stolen data.

### Worked example: a Shodan of your own lab

`footprint.py` is a tiny version of the same idea, for the lab only: it collects one banner from each approved port into a SQLite database, then searches it with two Shodan-style filters, `port:` and `product:`, and treats any other word as a search of the response itself, as Shodan does by default. Its scan calls the same scope check as everything else in this lesson.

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
# Start the teaching services, stopped again when the block ends
source ./start-recon.sh
# Write footprint.py: collects one banner per approved port into footprint.db (SQLite) and searches them with Shodan-style filters
cat > footprint.py <<'PY'
"""A tiny Shodan for your own lab: index banners from approved ports, then search them. Never point it at other systems."""
import re, socket, sqlite3, sys
from scopecheck import require
PORTS = [22200, 22201, 22202]
db = sqlite3.connect('footprint.db')
db.execute('CREATE TABLE IF NOT EXISTS banner (ip TEXT, port INTEGER, state TEXT, product TEXT, data TEXT)')

def grab(port):
    try:
        s = socket.create_connection(('127.0.0.1', port), timeout=3)
    except ConnectionRefusedError:
        return 'closed', '', ''
    s.sendall(b'GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n')
    raw = b''
    while chunk := s.recv(4096):
        raw += chunk
    s.close()
    text = raw.decode(errors='replace').replace('\r\n', '\n')
    text = re.sub(r'(?m)^Date: .*\n', '', text)      # a changing header would make every scan look different
    m = re.search(r'(?m)^Server: (.*)$', text)
    return 'open', m.group(1) if m else '', text

def scan():
    require('127.0.0.1', PORTS, 'connect')
    db.execute('DELETE FROM banner')
    for p in PORTS:
        state, product, data = grab(p)
        db.execute('INSERT INTO banner VALUES (?,?,?,?,?)', ('127.0.0.1', p, state, product, data))
    db.commit()
    print('indexed', len(PORTS), 'ports')

def search(query):
    sql, args = 'SELECT ip, port, product, data FROM banner WHERE state = ?', ['open']
    for term in query.split():
        name, sep, value = term.partition(':')
        if sep and name == 'port':
            sql += ' AND port = ?'; args.append(int(value))
        elif sep and name == 'product':
            sql += ' AND product LIKE ?'; args.append('%' + value + '%')
        else:                                       # no filter: search the data, as Shodan does by default
            sql += ' AND data LIKE ?'; args.append('%' + term + '%')
    rows = db.execute(sql, args).fetchall()
    print('%s: %d result(s)' % (query, len(rows)))
    for ip, port, product, data in rows:
        print('  %s:%d  %s  | %s' % (ip, port, product, data.strip().split('\n')[-1]))

if sys.argv[1] == 'scan':
    scan()
else:
    search(sys.argv[2])
PY
# Collect the banners (one GET per approved port, the closed port recorded as closed)
python3 footprint.py scan
# Search the data for a word, as Shodan's default search does
python3 footprint.py search catalog
# Search with filters only
python3 footprint.py search 'product:Python port:22201'
# Combine a filter and a word that matches nothing
python3 footprint.py search 'port:22200 status'
)
```
```text
IN-SCOPE
IN-SCOPE
indexed 3 ports
catalog: 1 result(s)
  127.0.0.1:22200  BaseHTTP/0.6 Python/3.12.3  | FAKE portal catalog
product:Python port:22201: 1 result(s)
  127.0.0.1:22201  BaseHTTP/0.6 Python/3.12.3  | FAKE research status
port:22200 status: 0 result(s)
```

22202 is closed, so it holds no banner and never appears in a search. `catalog` matches only the response on 22200, while `product:Python port:22201` matches the `Server:` header, which reveals the program and Python version behind the port. The last search finds nothing: 22200's response doesn't contain `status`. A real search service works the same way at a vastly larger scale, and its record of your network is only as fresh as its last scan.

How the block works: `socket.create_connection` opens the TCP connection with a 3-second limit, and a refused connection is recorded as `closed`. `while chunk := s.recv(4096)` reads until the server closes the connection. The `Date:` header is removed before storing, because a value that changes on every request would make every scan look different. Each search adds one `AND` condition per term to the SQL query, with `?` placeholders so the terms are passed as data, never pasted into the SQL.

### Worked example: certificate names and a link graph

Three FAKE certificates stand in for what a CT search for lab.test would return, and `hosts.json` for what DNS would say about each name, using addresses from the ranges RFC 5737 reserves for documentation (198.51.100.0/24 and 203.0.113.0/24). `links.py` applies two transforms, certificate to names and name to address, then follows every link to print the groups.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Make the folder for this example inside the lab folder and work in it
mkdir -p ~/m22lab/passive && cd ~/m22lab/passive
# Make three FAKE self-signed certificates standing in for entries a CT log would show for lab.test (EC P-256 keys, names in the subjectAltName), hiding openssl's progress messages
for c in portal:portal.lab.test,www.lab.test vpn:vpn.lab.test,vpn-test.lab.test jira:jira-old.lab.test; do
  # Split the pair into a file name and a comma-separated name list, then make DNS:name entries from the list
  n=${c%%:*}; names=${c#*:}; san=$(echo "$names" | sed 's/[^,]*/DNS:&/g')
  # Make the certificate; its key is thrown away (-keyout /dev/null), since only the names matter here
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /dev/null -out $n.pem -days 30 -subj /CN=${names%%,*} -addext "subjectAltName=$san" 2>/dev/null
done
# Write hosts.json: the FAKE addresses each name resolves to (documentation ranges from RFC 5737)
cat > hosts.json <<'JSON'
{"portal.lab.test": "198.51.100.10", "www.lab.test": "198.51.100.10",
 "vpn.lab.test": "198.51.100.11", "vpn-test.lab.test": "198.51.100.10",
 "jira-old.lab.test": "203.0.113.40"}
JSON
# Write links.py: two small transforms (certificate to names, name to address) and a link graph of what they find
cat > links.py <<'PY'
"""Link analysis on FAKE lab data: certificates -> names -> addresses, then the groups those links form."""
import glob, json, subprocess
hosts = json.load(open('hosts.json'))

def cert_to_names(pem):                       # transform 1: the names a public certificate (and so a CT log) reveals
    out = subprocess.run(['openssl', 'x509', '-in', pem, '-noout', '-ext', 'subjectAltName'],
                         capture_output=True, text=True, check=True).stdout
    return sorted(x.strip()[4:] for x in out.split('\n')[1].split(','))

def name_to_ip(name):                         # transform 2: what each name resolves to (here a file, not DNS)
    return hosts.get(name)

edges = {}
def link(a, b):
    edges.setdefault(a, set()).add(b); edges.setdefault(b, set()).add(a)

for pem in sorted(glob.glob('*.pem')):
    for name in cert_to_names(pem):
        print('%-9s -> %s' % (pem, name))
        link('cert:' + pem, 'name:' + name)
        if name_to_ip(name):
            link('name:' + name, 'ip:' + name_to_ip(name))

seen, groups = set(), []
for start in sorted(edges):
    if start in seen:
        continue
    group, todo = set(), [start]
    while todo:
        node = todo.pop()
        if node not in group:
            group.add(node); todo += edges[node]
    seen |= group; groups.append(sorted(group))
for i, g in enumerate(groups, 1):
    print('group %d: %s' % (i, ', '.join(g)))
PY
# Run the transforms and print the groups
python3 links.py
)
```
```text
jira.pem  -> jira-old.lab.test
portal.pem -> portal.lab.test
portal.pem -> www.lab.test
vpn.pem   -> vpn-test.lab.test
vpn.pem   -> vpn.lab.test
group 1: cert:jira.pem, ip:203.0.113.40, name:jira-old.lab.test
group 2: cert:portal.pem, cert:vpn.pem, ip:198.51.100.10, ip:198.51.100.11, name:portal.lab.test, name:vpn-test.lab.test, name:vpn.lab.test, name:www.lab.test
```

A defender acts on two findings. `vpn-test.lab.test`, a test name nobody meant to publish, sits on a public certificate and shares 198.51.100.10 with the production portal, so the test VPN and the portal are one group: whoever finds one finds the other. `jira-old.lab.test` stands alone in group 1, an old host that is still on a certificate and still resolves, and is missing from every inventory; that is the asset to retire or claim. Neither fact came from touching a lab.test host.

How the block works: `${c%%:*}` keeps the text before the first colon and `${c#*:}` the text after it; the `sed` turns each comma-separated name into `DNS:name`. `openssl x509 -ext subjectAltName` prints the certificate's names. The grouping loop is a plain graph search: start from a node, add every node linked to it, and repeat until nothing new is added.

### Worked example: a breach check that keeps the password

`kanon.py` builds a FAKE range file for one prefix (790 made-up suffixes, one suffix for a made-up breached password with the count 3, and 40 padding lines with the count 0), then checks two made-up passwords the way a client of the range API would. Nothing is sent over the network.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the folder of the last example
mkdir -p ~/m22lab/passive && cd ~/m22lab/passive
# Write kanon.py: what a k-anonymity range search sends, and how the answer is checked on your own machine
cat > kanon.py <<'PY'
"""k-anonymity range search, as the Pwned Passwords API uses it, against a FAKE local range file. No network."""
import hashlib, os

def sha1(text):
    return hashlib.sha1(text.encode()).hexdigest().upper()

# Build a FAKE range file for one prefix: about 800 made-up suffixes with counts, plus padding lines with count 0
breached = 'FAKE-Winter2026!'                         # a made-up password we pretend appears in a breach
prefix = sha1(breached)[:5]
lines = ['%s:%d' % (sha1('filler%d' % i)[5:], i % 7 + 1) for i in range(790)]
lines += ['%s:%d' % (sha1(breached)[5:], 3)]
lines += ['%s:0' % sha1('pad%d' % i)[5:] for i in range(40)]
with open('range-' + prefix + '.txt', 'w') as f:
    f.write('\n'.join(sorted(lines)) + '\n')

def check(password):
    h = sha1(password)
    sent, kept = h[:5], h[5:]
    path = 'range-' + sent + '.txt'
    if not os.path.exists(path):
        print('%-17s sends %s (keeps %s...), no FAKE range file for that prefix' % (password, sent, kept[:8]))
        return
    answer = open(path).read().split()
    counts = dict(x.split(':') for x in answer)
    print('%-17s sends %s (keeps %s...), %d lines back, count %d' % (password, sent, kept[:8], len(answer), int(counts.get(kept, 0))))

check('FAKE-Winter2026!')
check('FAKE-Winter2027!')
print('prefixes possible:', 16 ** 5)
PY
# Check two made-up passwords
python3 kanon.py
)
```
```text
FAKE-Winter2026!  sends 55EBA (keeps 3E102C27...), 831 lines back, count 3
FAKE-Winter2027!  sends C62FB (keeps C657F65A...), no FAKE range file for that prefix
prefixes possible: 1048576
```

For each password only the 5-character prefix would leave the machine; the remaining 35 characters of the hash stay local and are compared with the answer there. The first password's suffix is in the range with the count 3, so it has appeared in a breach and must not be used. The second password's prefix has no FAKE range file here; the real service always answers, with about 800 lines, and the client finds no match. A service that sees `55EBA` learns only that you checked one of the passwords whose hashes start that way.

### Check your understanding

5. Shodan's results about your company came from someone else's active scan. Why is reading them still passive for you, and what don't they authorize?
6. A public certificate authority issued a certificate for `vpn-test.lab.test` last year. How can a stranger learn that name, and what should its owner do?
7. When `kanon.py` checks a password against the range API, what does the service learn, and what doesn't it learn?

## Common mistakes

**Scanning a default set.** The authorization names exact ports. Supply that exact list to every scan.

**Reading a service name as a confirmed vulnerability.** Identification is evidence for a follow-up question, not proof of exploitability.

**Treating readiness traffic as passive.** The startup loop makes real connections and must stay within scope too.

**Following discovered targets automatically.** A reference or redirect needs a separate scope decision before contact.

**Searching someone else's footprint.** Reading public data is passive, but a search about an organization you don't work for is still recon on it. Point internet-wide scan databases (Shodan, Censys), CT searches and breach checks only at your own names, ranges and verified domains.

## Try it

These six parts take about thirty minutes. Run Parts 1 to 5 in `~/m22lab` after the worked examples of the first two sections, and Part 6 after the certificate example in Passive recon at scale: Parts 1, 3 and 4 read `connect.xml` and `version.xml`, which the second worked example writes. If a file is missing, rerun the worked examples' blocks in order; if `authorization.json` or `scopecheck.py` is missing, rerun 22.1's first block before them. Every block can be run again safely: it overwrites its own files and appends to nothing. Without Nmap, Parts 2, 5 and 6 still work; Parts 1, 3 and 4 stop with `nmap: command not found` or a Python traceback about a missing XML file, so read the captured outputs instead.

**Part 1: Read the reserved port from the saved scan**

Purpose: practice pulling one fact out of saved evidence instead of scanning again.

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

Purpose: practice checking a proposed target list before any traffic is sent. Port 8834 is excluded. On the Kali VM where this lesson was first written, an unrelated web service listened there; in WSL2 nothing listens on 8834, and no block in this lesson connects to it.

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

Purpose: practice the tester's writing: turn the two saved scans into worksheet rows, then tell Joe what was and wasn't shown.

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

Purpose: practice a scope decision and who is told, with no tool involved.

Do: suppose the catalog body on 22200 had included the line `db: 127.0.0.1:5432`. Decide whether you may connect to 5432. Then write the scope question you'd send to the owner who signed your authorization: what you saw, where and when (scenario time), what you have not done, and the decision you need. Expected: no command and no connection, just a short note. Compare it with the model answer.

If it differs: if your plan includes any connection to 5432, even one curl request or one readiness check, start again. The reference doesn't amend scope.

**Part 6: Move a host and watch the groups merge**

Purpose: see how one shared address ties a forgotten host to the rest of an estate.

Do: run the block. It copies `hosts.json` with `jira-old.lab.test` moved to 198.51.100.10 and runs a copy of `links.py` that reads the copy. Before you run it, predict how many groups it prints.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Show every time in UTC
export TZ=UTC
# Work in the folder of the link analysis example
cd ~/m22lab/passive
# Move jira-old.lab.test onto the portal's address in a copy of the FAKE address file
sed 's/203\.0\.113\.40/198.51.100.10/' hosts.json > hosts-moved.json
# Make links-moved.py: a copy of links.py that reads hosts-moved.json instead
sed 's/hosts\.json/hosts-moved.json/' links.py > links-moved.py
# Run the copy and print only its groups
python3 links-moved.py | grep '^group'
)
```
```text
group 1: cert:jira.pem, cert:portal.pem, cert:vpn.pem, ip:198.51.100.10, ip:198.51.100.11, name:jira-old.lab.test, name:portal.lab.test, name:vpn-test.lab.test, name:vpn.lab.test, name:www.lab.test
```

Expected: a single `group 1` line holding all three certificates, five names and both addresses. Then say, in one sentence, what that shared address means for the old host.

If it differs: if two groups still print, the `sed` pattern didn't match; rerun the certificate example to rebuild `hosts.json` and `links.py`, then this part.

## Summary

- Review existing information before generating target traffic.
- Enumerate a specific resource set and state what you omitted.
- Keep readiness checks, scans and follow-ups inside the same boundary.
- TCP state and authorization are independent properties.
- Active service detection adds traffic and needs approval.
- Preserve raw results alongside any normalized summary.
- Internet-wide scan databases, search operators and CT logs already show your exposure: search them for your own names and ranges, compare with the inventory, and check passwords with a k-anonymity range search, never a leaked dump.

### Key terms

- **Reconnaissance:** collection of information relevant to a target and its environment.
- **Enumeration:** systematic listing of resources or properties within a chosen scope.
- **Host discovery:** determining which candidate hosts appear available for further scanning.
- **Service detection:** probing a service to identify its protocol or implementation.
- **Certificate Transparency (CT):** public, append-only logs of TLS server certificates that anyone can read, so every name in a publicly trusted certificate is public.
- **Link analysis:** connecting found items (names, addresses, certificates, people) by their relationships and reading the groups they form.

## Check your answers

1. **References do not amend scope.** Record the reference and request a decision before contacting it.
2. **They support the expected application roles.** A port number alone does not show the content returned by a running service.
3. **It adds application probes.** The same destination can be subject to a different, more intrusive technique.
4. **It covers one port.** Only that approved TCP port was observed closed; two other approved ports were open.
5. **You sent nothing; someone else's scan made the data.** It authorizes nothing: confirming a listed service yourself is active testing that needs approval like any other, and the record may be out of date.
6. **From the Certificate Transparency logs.** Public certificate authorities log the certificates they issue and anyone can read the logs, so the name is public. The owner should watch the logs for their domains, inventory or retire the host, and stop putting test or internal names on publicly trusted certificates.
7. **Only a 5-character hash prefix.** A range holds about 800 hashes with that prefix, so the service can't tell which password you checked, and it never sees the password or the full hash. It does learn that a password with that prefix was checked, when, and from which address.

**Try it answers.**

1. **`closed`.** The saved XML reported `closed` for 22202: approved, with no listener.
2. **Refused before any connection.** The checker printed `OUT-OF-SCOPE` for the mixed proposal, so nothing was sent to either port.
3. The later scan read all three ports `closed`, including the two that were open before. A port state is an observation at one time and depends on whether a program is running; the authorization stayed the same throughout.
4. **A model statement.** "At 10:00 UTC on 2026-12-01 (scenario time) I ran a TCP connect scan and a light service-detection scan against 127.0.0.1, TCP ports 22200, 22201 and 22202 only, as approved. 22200 and 22201 were open and both answered as HTTP; 22202 was closed. I didn't test authentication, authorization, patch state, UDP, IPv6, external reachability or resilience, and an HTTP label is not a vulnerability finding." Your connect rows should show no service label, because that scan sent no service probes.
5. **Don't connect; ask.** A model note: "While enumerating 127.0.0.1:22200 at 10:00 UTC on 2026-12-01 (scenario time), the catalog response named a database at 127.0.0.1:5432. Port 5432 is excluded from our authorization and I have not contacted it. Do you want it added, and if so with which techniques and window? Until you reply in writing, it stays out of scope."
6. **One group.** The run printed a single `group 1` with all three certificates, five names and both addresses. The shared 198.51.100.10 now ties `jira-old.lab.test` to the portal and the VPN names: whoever finds the portal's address finds the old host too, so it can't be treated as separate. Retire it, or bring it into the inventory and patch it.

## Sources and further reading

Sources checked as of November 19, 2026 (Phoenix). The inventory, service bodies and scope decisions are fictional course examples.

- UpGuard, [Home Economics: How Life in 123 Million American Households Was Exposed Online](https://www.upguard.com/breaches/cloud-leak-alteryx): the researchers' own account of the Alteryx storage discovery, not an Nmap case study.
- Nmap, [Host Discovery](https://nmap.org/book/man-host-discovery.html), [Port Scanning Techniques](https://nmap.org/book/man-port-scanning-techniques.html), and [Service and Version Detection](https://nmap.org/book/man-version-detection.html): option behavior and interpretation; Nmap's own source, [services.cc](https://github.com/nmap/nmap/blob/master/services.cc), treats the name `unknown` as no name.
- Nmap, [Nmap Changelog](https://nmap.org/changelog.html): release dates, from 7.95 (April 23, 2024) to 7.993 (October 23, 2026).
- NIST, [SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final): the broader assessment-planning context. The exact workflow here is a local teaching design.
- Shodan Help Center, [Search Query Fundamentals](https://help.shodan.io/the-basics/search-query-fundamentals) (read December 10, 2026): the banner, its `data`, `ip_str`, `port`, `org` and `location.country_code` properties, default search of `data` only, and `filtername:value` filters.
- Censys, [Censys Query Language](https://docs.censys.com/docs/censys-query-language) (read December 10, 2026): full-text and field-value queries over host, web property and certificate records, and the `:`, `=`, `=~` and range operators.
- masscan, [README](https://github.com/robertdavidgraham/masscan/blob/master/README.md) (read December 10, 2026): Internet-scale scanning, 10 million packets per second, asynchronous transmission, its own TCP/IP stack, the default rate of 100 packets per second, exclude lists and the rate warning.
- Google Search Central, [Overview of Google search operators](https://developers.google.com/search/docs/monitor-debug/search-operators) (read December 10, 2026): `site:` and `filetype:`, and the indexing and retrieval limits.
- IETF, [RFC 9162, Certificate Transparency Version 2.0](https://www.rfc-editor.org/rfc/rfc9162.html) (December 2021, Experimental, obsoletes RFC 6962): append-only logs, submission by anyone, monitors, Merkle trees, and section 11.5 on leakage of DNS names.
- Maltego, [What is a Transform?](https://docs.maltego.com/support/solutions/articles/15000034010-what-is-a-transform-) (read December 10, 2026): transforms, entities and returning the smallest piece of information for link analysis.
- Have I Been Pwned, [API v3](https://haveibeenpwned.com/API/v3) (read December 10, 2026): the Pwned Passwords range search by 5 hash characters, about 800 suffixes per range, 1,048,576 prefixes, the `Add-Padding` header, which searches need a key or domain verification, and acceptable use.
- IETF, [RFC 5737, IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737.html): 198.51.100.0/24 and 203.0.113.0/24, used for the FAKE addresses.

---

Previous: [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1)

[Module 22 overview](00_Module_overview.md)

Next: [Manual and automated testing](22-03_test-methods.md) (Lesson 22.3)

# Lesson 6.6: Intrusion detection and prevention

Module 6: Network defenses · about 160 minutes · status: reviewed · facts checked 2026-11-15

## Why this matters

Northstar's firewall now allows staff to reach the research portal on port 80 and blocks almost everything else. That's a good rule. It also means the firewall waves through every request on port 80, whatever is inside it. A password-guessing run against the portal's login page, sent from the guest Wi-Fi, uses exactly the port the rule allows.

A firewall decides on addresses and ports. It doesn't read the conversation. To notice that someone on the guest network is posting usernames and passwords to `/login` over and over, something has to look inside the traffic and compare it with what attacks look like. That is the job of an intrusion detection system, and, when it's allowed to act, an intrusion prevention system.

These systems produce many of the alerts a security operations center works through every day. Knowing what one can and can't see, and how to read its alerts, is the difference between triaging an alert in five minutes and chasing it for an afternoon. The examples use Suricata, a widely used free engine.

## Before you start

This lesson builds on earlier ones:

- Detective controls notice that something happened and preventive controls stop it, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3).
- A capture shows every byte of unencrypted traffic, and a switch can copy a port's traffic to a monitoring port (port mirroring), from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- An HTTP request starts with a method and a path, such as `POST /login`, and over HTTPS that line is encrypted, from [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3).
- A firewall allows or blocks traffic by address, port and connection state, from [Firewalls](06-01_firewalls.md) (Lesson 6.1).
- The lab uses network namespaces as virtual hosts, from [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The lab uses `ip`, `curl` and `python3`, which it already has, and `tcpdump`, which you installed in [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5). No Linux block before Try it part 8 needs `sudo`, and until then nothing outside the lesson folder changes, so you don't need a snapshot. Suricata itself isn't used in the worked example. Try it parts 8 and 9 install Suricata, the free ET Open rules and Zeek with `sudo`, and read the capture you recorded in part 9 of [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6). The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026.
- How to read a script you didn't write: start at its usage line and entry point, find its inputs, outputs and the one line that decides what it does, then change one value and predict the result, from [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9). Use it on `portal.py`, `minimatch.py` and the lab scripts in this lesson before you run them.

**If you have not read one of these, this is enough to start:**

- [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5): `tcpdump` records network traffic. Run `tcpdump --version` to see if you have it. If the command isn't found, install it once with `sudo apt install tcpdump`.

## What you'll be able to do

- Explain the difference between an IDS and an IPS, and between network-based and host-based systems.
- Classify detection results as true or false positives and negatives, and explain why tuning matters.
- Explain what an inline sensor's failure mode means for availability and security.
- Read a Suricata rule part by part and say what traffic it matches.
- Triage an alert by reading each field of an eve.json-style record and checking it against a capture.

## IDS and IPS

### The problem

Firewall rules answer "may this address talk to this port?" Most attacks arrive through ports that are supposed to be open: a web exploit on 443, a password-guessing run against a login page on 80, malware calling home over ordinary web traffic. Something has to look at what the allowed traffic actually contains, and either raise a flag or stop it.

### Detection and prevention

NIST defines an **intrusion detection and prevention system (IDPS)** as software that automates monitoring events on a system or network, analyzing them for signs of possible incidents, and attempting to stop the ones it detects. The two halves are often separated:

- An **intrusion detection system (IDS)** watches and alerts. It's a detective control: it tells people something happened, and people decide what to do.
- An **intrusion prevention system (IPS)** sits in the traffic's path and can block what it detects. It's a preventive control as well as a detective one.

Many products, including Suricata, can run in either role. The difference is mostly where you put them and what you let them do.

### Where they watch: network and host

A **network IDS (NIDS)** examines packets on a network link. One sensor can watch every host on a segment, but it sees only what crosses that link, and only what isn't encrypted.

A **host IDS (HIDS)** runs on one computer and watches that computer's own activity: log files, file changes, processes and its own network traffic after decryption. It sees far more about one machine and nothing about the others.

The two complement each other. A network sensor between Northstar's guest network and its servers sees every guest connection to the portal. Only a host sensor on the portal itself could see what happened on the server after a login succeeded.

### How they get the traffic: passive or inline

A **sensor** is the machine or program that collects and inspects traffic. A network sensor gets traffic in one of two ways.

**Passive**, from a copy: a switch's port mirroring feature, or a **network tap**, a hardware device placed on a cable that copies everything passing through it to a monitoring port. The sensor sees the traffic but isn't in its path, so it can only alert. If the sensor crashes, traffic keeps flowing and nobody notices except the security team.

**Inline**: traffic passes *through* the sensor, which forwards or drops each packet. Only an inline sensor can be a true IPS. On Linux, a common way to run Suricata inline is to have the firewall send packets to it through a netfilter queue (NFQUEUE), and Suricata hands back a verdict on each one. It can also sit between two network interfaces and pass packets across itself, with no firewall rule involved.

Being inline creates a design decision. If the sensor stops, what happens to the traffic?

- **Fail-closed**: traffic stops. Nothing uninspected gets through, but a crashed sensor takes the portal offline. That's an availability failure.
- **Fail-open**: traffic flows uninspected. The portal stays up, but protection silently disappears.

Suricata's documentation describes exactly this choice for its Linux inline mode. By default, if no program is listening on the queue, every packet sent to it is dropped. Adding the `bypass` option to the firewall rule that sends packets to the queue (in nftables, `queue ... bypass`) makes the kernel let them pass instead. It's a setting on the firewall rule, not on Suricata. It avoids downtime but leaves blocking inactive. There's no right answer for every network: it's the confidentiality and availability trade-off from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1), made concrete.

The picture compares the two placements between the guest network and the portal, and what each one means when the sensor crashes.

![Two ways to place a network sensor between the guest network and the portal. Passive: the switch mirrors a copy of the traffic, or a tap copies it, to the sensor, which can only alert; if it crashes, traffic keeps flowing and nobody notices but the security team. Inline: traffic passes through the sensor, which can drop packets; if it crashes, a fail-closed design stops all traffic, and a fail-open design, such as an nftables queue rule with bypass, lets it pass uninspected.](assets/06-06-ids-ips-placement.svg)

### How they decide: signatures and anomalies

**Signature-based detection** compares traffic with descriptions of known bad patterns, called **signature**s or rules: "an HTTP POST to `/login` from outside the staff network," or "these bytes appear in this malware's traffic." Signatures are precise and easy to explain, but they can't catch an attack nobody has written a rule for.

**Anomaly-based detection** learns what normal looks like and flags what's unusual: a workstation that suddenly sends 2 GB to an address it's never contacted. It can catch new attacks, but "unusual" isn't "malicious," so it raises more alarms that turn out to be harmless. You'll build baselines yourself in the detection engineering module.

One anomaly worth knowing by name is beaconing: malware checking in with its operator at regular intervals, such as a small connection to the same outside address every five minutes, day and night. Each check-in looks harmless on its own; the steady rhythm gives it away. A network sensor can spot it even over HTTPS, because timing, sizes and addresses aren't encrypted. This is a different "beacon" from the Wi-Fi beacon frames in [Wireless security](06-04_wireless-security.md) (Lesson 6.4), which access points broadcast to announce a network.

### Four kinds of result

Every time a detection runs, it's either right or wrong in one of four ways:

| | Attack really happened | No attack |
| --- | --- | --- |
| **Alert raised** | **True positive** | **False positive** |
| **No alert** | **False negative** | **True negative** |

- A **true positive** is an alert on real malicious activity.
- A **false positive** is an alert on harmless activity.
- A **false negative** is a real attack that raised no alert. It's the dangerous one, because nobody knows it happened.
- A **true negative** is harmless activity correctly left alone.

The list asks one question: was it an attack? A second question is whether the rule matched what it looks for. Both answers can differ. A rule that looks for the text `uid=0(root)` is right when it finds that text in your own practice file, and still nothing bad happened. Analysts write that as "true positive for the rule, benign". In the list above it counts as a false positive. The difference tells you what to do: if the rule matched the wrong thing, repair the rule; if it matched the right thing and the activity is harmless, leave the rule alone and note why. [Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4) gives the second kind its own name, benign true positive.

False positives cost time. When analysts see the same harmless alert hundreds of times a day, they start dismissing it without looking. That's **alert fatigue**, and it's how real alerts get missed. **Tuning** is the ongoing work of adjusting rules and settings to reduce false positives without creating false negatives.

### What a network sensor can't see

A network sensor reads payloads only when they aren't encrypted. Over HTTPS, it sees addresses, ports, timing, sizes and the server name the client sends during the TLS handshake, but not the method, the path or the body. A newer TLS extension, Encrypted Client Hello (RFC 9849, March 2026), encrypts that server name too when both the browser and the server support it, which leaves the sensor only addresses, ports, timing and sizes. Module 9 covers TLS in depth. A rule for `POST /login` can't fire on HTTPS traffic unless the sensor is given the decrypted traffic, for example by placing it behind the server that terminates TLS. That's why host sensors and server logs matter: they see the request after decryption.

### Worked example: a week of alerts

Northstar runs a passive sensor on a mirror of the link between the router and the server network. It has one custom rule: alert on any HTTP `POST /login` to the portal from outside the staff network. After a week, the analyst reviews everything.

**Step 1: count the alerts.** The rule fired 40 times.

**Step 2: check each one.** 37 came from a single address on the guest Wi-Fi, a visiting researcher's laptop that kept trying a saved, outdated portal login every morning. Harmless: those are false positives. The other 3 came from an unfamiliar guest-network laptop on Thursday night, trying `admin`, `root` and `test` as usernames. That's password guessing: 3 true positives.

**Step 3: look for what was missed.** The portal's own access log shows 12 more login attempts from that Thursday laptop. The rule never fired on them because the attacker had typed the path as `/Login`, with a capital L, and the rule matches only lowercase. Those are 12 false negatives. The sensor raised 3 alerts out of 15 attacks.

**Step 4: decide the tuning.**

- Make the path match ignore case, which fixes the 12 misses.
- Deal with the visiting researcher by fixing the laptop's saved login, not by excluding the address from the rule. An exclusion would blind the sensor to anything else that laptop ever does.

**Step 5: record what the sensor can't see.** The portal also accepts HTTPS on port 443. The sensor sees none of those logins. Any conclusion like "no guessing on port 443" would be unsupported, and the report must say so.

Forty alerts sounds busy, but 37 were noise; the dangerous result was the false negatives only another source revealed.

### Check your understanding

1. Northstar wants the sensor to block password guessing, not just report it. What has to change about how the sensor gets traffic, and what new decision does that force?
2. An attacker's traffic matches no rule, so no alert fires. Which of the four results is this, and why is it harder to find than a false positive?
3. A colleague says the boundary network IDS means you'd see any attack on the portal. Explain two reasons that isn't true.

## Reading a Suricata alert

### The problem

An alert is a claim: "this traffic looked like X." Before anyone acts on it, an analyst has to read exactly what the rule matched, which connection it fired on and whether the evidence backs it up. That means reading two things fluently: the rule that fired, and the alert record it produced.

### What Suricata is

**Suricata** is a free, open-source engine for network intrusion detection, intrusion prevention and network security monitoring. The Open Information Security Foundation, a non-profit, develops it under the GNU GPL version 2. It reads traffic from an interface or a capture file, compares it with rules, and writes what it finds to logs. Its main log is **EVE JSON**, usually a file named `eve.json`, with one JSON record per line for each event: alerts, but also records of every HTTP request, DNS query and flow it saw.

Versions matter. Ubuntu 24.04 packages Suricata 7.0.3, while upstream declared the 7 series end of life in September 2026 (last release 7.0.17) and moved on to 8.0. Distribution packages often lag like this, so this lesson's links point at the 7.0 documentation. For this lesson little changes in 8.0: the actions and the keywords used here (`flow`, `http.method`, `http.uri`, `content`, `nocase`, `startswith`) keep their names, and 8.0 adds a `=>` direction for rules that match both a request and its response. If you install a newer Suricata, read the documentation for that version.

### Anatomy of a rule

Every Suricata rule has three parts: an action, a header and options. Here's a rule written for Northstar:

```text
alert http !10.20.30.0/24 any -> 10.20.40.10 80 (msg:"NORTHSTAR POLICY Plaintext login POST to portal from outside staff network"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/login"; classtype:policy-violation; sid:1000001; rev:1;)
```

Read it left to right.

**The action** is `alert`: raise an alert and let the traffic continue. Other actions include `pass` (stop inspecting), `drop` (drop the packet and alert, which only means something inline) and `reject` (send a reset or ICMP error to the sender).

**The header** says which traffic the rule applies to:

- `http` is the protocol: the rule applies only to traffic Suricata has identified as HTTP.
- `!10.20.30.0/24 any` is the source address and port: any address *except* the staff network, from any port. The `!` means "not."
- `->` is the direction: only traffic from the source side to the destination side. `<>` would match both directions.
- `10.20.40.10 80` is the destination: the portal, port 80.

**The options**, in parentheses and separated by semicolons, say what must be inside the traffic and describe the alert. Their order matters.

- `msg` is the human-readable description that appears in the alert. Suricata's guidance is to start it in capitals with the rule's class, hence `NORTHSTAR POLICY`.
- `flow:established,to_server` matches only on established connections, after the TCP handshake, in the client-to-server direction.
- `http.method; content:"POST"` looks only at the request method and requires `POST`.
- `http.uri; content:"/login"` looks only at the requested URI and requires `/login` somewhere in it. A `content` match searches the whole buffer, so `/portal/login` or `/feedback?page=/login` match too; adding `startswith;` after the content anchors it to the start. Matching is case sensitive by default; `nocase;` makes it ignore case.
- `classtype:policy-violation` files the alert under a category. Suricata's classification file maps `policy-violation` to the label "Potential Corporate Privacy Violation" with priority 1, the highest.
- `sid:1000001` is the **signature ID**, the rule's unique number. Every alert carries it, which is how you find the rule that fired. The range 1000000 to 1999999 is reserved for local rules like this one, so they never clash with published rule sets.
- `rev:1` is the rule's revision. You increase it each time you change the rule.

### Anatomy of an alert record

JSON (JavaScript Object Notation) is a plain-text way to write structured data, and you'll meet it in almost every security tool. A record is an object in curly braces `{ }` holding `"key": value` pairs separated by commas. The key is always a name in double quotes. The value is a string in double quotes, such as `"TCP"`, a number, such as `80`, or another object in its own braces. So in `"alert": { "severity": 1 }`, the key `alert` holds an object, and inside it the key `severity` has the value 1. Analysts often write that as `alert.severity`.

When the rule matches, Suricata writes an EVE record with `"event_type": "alert"`. Suricata's documentation lists the alert object's fields:

- `action`: `allowed` or `blocked`. It's `allowed` unless a `drop` rule matched while Suricata was running inline (IPS mode), or a `reject` rule matched. The documentation warns it isn't necessarily the final verdict for the packet: one packet can match several rules, and a separate `verdict` object records what finally happened to it.
- `gid`: the generator ID, a group number for rules. Suricata uses 1 unless a rule sets another, so you'll nearly always see 1.
- `signature_id` and `rev`: the rule's `sid` and `rev`.
- `signature`: the rule's `msg`.
- `category`: the long name of the rule's classtype.
- `severity`: the priority, where 1 is most severe.

Around the alert object, the record carries the connection details: `timestamp`, `flow_id` (a number shared by every record from the same connection, which Suricata calls a flow, so you can find the HTTP and flow records that go with an alert), `in_iface` (the interface the sensor saw it on), `src_ip`, `src_port`, `dest_ip`, `dest_port` and `proto`. Suricata usually adds protocol details too, such as an `http` object with the method and URL.

### Worked example: building an alert and triaging it

This lesson uses a small **teaching matcher** so you can read every line; Suricata itself is shown at the end. The matcher is a short Python script that applies the Northstar rule above to a capture file and prints its result in the same shape as an EVE alert. It isn't Suricata: it doesn't reassemble streams, decode HTTP properly or read the rule language. It shows real alert fields from real packets, and you can break it.

**Step 1: build the lab.** Five hosts: the staff workstation `ws` (10.20.30.70), a guest-network laptop `guest` (10.20.50.80), a lab instrument `instr` (10.20.60.15, used in Try it), the router `rtr` and the portal (10.20.40.10). This block makes the lesson folder and creates `ids-lab.sh`, which builds the hosts and links and prints nothing:

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m6lab/ids-ips && cd ~/m6lab/ids-ips
# Write ids-lab.sh (up to SH): staff, guest and instrument networks and the portal, joined by a router
cat > ids-lab.sh <<'SH'
#!/usr/bin/env bash
# IDS lesson lab: staff, guest and instrument networks and the portal, joined by a router.
# Builds the hosts and links only. Run it inside unshare -rnm, as the lesson shows.
for ns in ws guest instr rtr portal; do ip netns add $ns; ip -n $ns link set lo up; done
ip link add ws0 netns ws type veth peer name r30 netns rtr
ip link add g0 netns guest type veth peer name r50 netns rtr
ip link add i0 netns instr type veth peer name r60 netns rtr
ip link add r40 netns rtr type veth peer name p0 netns portal
ip -n rtr addr add 10.20.30.1/24 dev r30
ip -n rtr addr add 10.20.50.1/24 dev r50
ip -n rtr addr add 10.20.60.1/24 dev r60
ip -n rtr addr add 10.20.40.1/24 dev r40
for i in r30 r50 r60 r40; do ip -n rtr link set $i up; done
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip -n ws addr add 10.20.30.70/24 dev ws0; ip -n ws link set ws0 up
ip -n ws route add default via 10.20.30.1
ip -n guest addr add 10.20.50.80/24 dev g0; ip -n guest link set g0 up
ip -n guest route add default via 10.20.50.1
ip -n instr addr add 10.20.60.15/24 dev i0; ip -n instr link set i0 up
ip -n instr route add default via 10.20.60.1
ip -n portal addr add 10.20.40.10/24 dev p0; ip -n portal link set p0 up
ip -n portal route add default via 10.20.40.1
SH
```

The portal runs a tiny test web server that accepts a login form. This block creates it as `portal.py`:

**Linux**

```bash
# Write portal.py (up to PY): a tiny test web server on the portal that accepts a login form
cat > portal.py <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    server_version = "NorthstarPortal/1.0"; sys_version = ""
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"portal home\n")
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); self.rfile.read(n)
        self.send_response(200); self.end_headers(); self.wfile.write(b"login received\n")
    def address_string(self): return self.client_address[0]
HTTPServer(("10.20.40.10", 80), H).serve_forever()
PY
```

**Step 2: capture at the server boundary and make traffic.** This block creates `traffic.sh` (start the portal, capture on the router's link to the servers, where a real sensor would sit, send four requests, stop both) and runs it in a fresh lab:

**Linux**

```bash
# Write traffic.sh: start the portal, capture on the router's link to the servers, send four requests (-d sends a form as a POST)
cat > traffic.sh <<'SH'
# Step 2: start the portal, capture on the router's link to the servers, send four requests.
ip netns exec portal python3 portal.py >/dev/null 2>&1 &
ip netns exec rtr tcpdump -Z root -i r40 -nn -w portal-link.pcap 2>/dev/null &
sleep 1
ip netns exec ws curl -s http://10.20.40.10/
ip netns exec ws curl -s -d 'user=dana&pass=Spring2026' http://10.20.40.10/login
ip netns exec guest curl -s -d 'user=admin&pass=admin' http://10.20.40.10/login
ip netns exec guest curl -s -d 'user=admin&pass=letmein' http://10.20.40.10/Login
sleep 1
kill $(jobs -p); wait 2>/dev/null
SH
# In a throwaway user, network and mount namespace with an empty /run, build the lab and make the traffic
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash ids-lab.sh && bash traffic.sh'
```

```text
portal home
login received
login received
login received
```

The here-document, `&` and `$( )` are from [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9). The rest: `sleep 1` waits a second so the server and the capture are ready. `curl -s` hides progress messages, and `-d` sends the text after it as a form body, which makes the request a `POST`. At the end, `kill $(jobs -p)` stops the background commands, and `wait` pauses until they've stopped, so the capture file is complete.

Network namespaces normally need root. `unshare -r` starts a private user namespace where you're "root", but only inside it; outside, the commands still run as you, with no extra rights. `-n` and `-m` give the lab its own network and mounts, and the empty tmpfs on `/run` gives `ip netns` a throwaway place to keep the host names without touching your real `/run`. When the command ends, the hosts, links and servers all disappear, so there's nothing to tear down and you can rerun it; rebuilding takes well under a second. Inside the namespace `tcpdump` needs `-Z root` to write its file, and `portal-link.pcap` still ends up in the lesson folder, owned by you. (On the Ubuntu lab guest, Ubuntu 24.04 Desktop blocks unprivileged user namespaces for ordinary users, so the line fails with "Operation not permitted" until you turn that restriction off for the session, as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) shows. WSL2 doesn't need it.)

**Step 3: run the teaching matcher.** This block creates `minimatch.py`:

**Linux**

```bash
# Write minimatch.py (up to PY): a teaching matcher, not Suricata, that checks each HTTP request in a capture against one rule and prints alerts like Suricata's
cat > minimatch.py <<'PY'
# minimatch.py: a teaching matcher, NOT Suricata. It checks each captured
# TCP packet that starts an HTTP request against one hard-coded rule and
# prints an alert in the same shape as a Suricata eve.json alert record.
import datetime, ipaddress, json, struct, sys, zlib

STAFF = ipaddress.ip_network("10.20.30.0/24")
RULE = {"action": "allowed", "gid": 1, "signature_id": 1000001, "rev": 1,
        "signature": "NORTHSTAR POLICY Plaintext login POST to portal from outside staff network",
        "category": "Potential Corporate Privacy Violation", "severity": 1}

def packets(path):
    f = open(path, "rb"); f.read(24)                      # skip the pcap file header
    while (h := f.read(16)):
        sec, usec, caplen, _ = struct.unpack("<IIII", h)
        yield sec + usec / 1e6, f.read(caplen)

for ts, frame in packets(sys.argv[1]):
    if frame[12:14] != b"\x08\x00": continue              # IPv4 only
    ip = frame[14:]; ihl = (ip[0] & 15) * 4
    if ip[9] != 6: continue                               # TCP only
    src, dst = str(ipaddress.ip_address(ip[12:16])), str(ipaddress.ip_address(ip[16:20]))
    tcp = ip[ihl:]; sport, dport = struct.unpack(">HH", tcp[:4])
    payload = tcp[(tcp[12] >> 4) * 4:]
    if not payload: continue
    parts = payload.split(b"\r\n", 1)[0].split(b" ")
    if len(parts) != 3 or not parts[2].startswith(b"HTTP/"): continue
    method, uri = parts[0].decode(), parts[1].decode()
    # Like the rule's content:"/login", look for /login anywhere in the URI.
    match = (ipaddress.ip_address(src) not in STAFF and dst == "10.20.40.10" and dport == 80
             and method == "POST" and "/login" in uri)
    if not match: continue
    when = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)
    print(json.dumps({"timestamp": when.isoformat(timespec="microseconds"),
        "flow_id": zlib.crc32(f"{src}:{sport}-{dst}:{dport}".encode()),
        "event_type": "alert", "src_ip": src, "src_port": sport, "dest_ip": dst,
        "dest_port": dport, "proto": "TCP",
        "alert": RULE,
        "http": {"http_method": method, "url": uri}}, indent=2))
PY
```

Here is what each part does:

- `packets()` reads the pcap file. It skips the file's 24-byte header, then repeats: read a 16-byte record header, take the capture time (seconds and microseconds) and the packet's length from it, then read that many bytes of packet. `"<IIII"` means four 4-byte numbers in little-endian order, the byte order tcpdump used when it wrote the file on your PC.
- The main loop peels off the layers from [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) at fixed offsets. Bytes 12 and 13 of the frame are the EtherType, and `08 00` means IPv4. The IP header starts at byte 14; the low four bits of its first byte give its length in 4-byte units. Byte 9 of the IP header is the protocol, and 6 means TCP. The source and destination addresses are bytes 12 to 19. The first four bytes of the TCP header are the two ports (`">HH"`, two 2-byte numbers in network byte order), and the top four bits of its byte 12 give the TCP header's length, so everything after that is the payload.
- Packets with no payload, such as the handshake and bare acknowledgments, are skipped. For the rest, it takes the payload's first line and splits it at spaces. A request line has exactly three parts, such as `POST /login HTTP/1.1`, so anything else is skipped. That's why only packets that start a request are checked.
- The `match` line applies the rule.
- The last lines build the EVE-shaped record: the capture time converted to UTC, a made-up `flow_id` computed from the addresses and ports (real Suricata assigns its own), the connection fields, the fixed `alert` object copied from the rule, and the method and URI. `json.dumps(..., indent=2)` prints it as JSON spread over several lines; a real `eve.json` keeps each record on one line.

The `match` line is the rule: source not in the staff network, destination the portal on port 80, method `POST`, and `/login` anywhere in the URI, just as the rule's `content` searches the whole URI. Like the rule, it's case sensitive. Run it:

**Linux**

```bash
# Run the matcher on the capture
python3 minimatch.py portal-link.pcap
```

```text
{
  "timestamp": "2026-11-09T08:12:28.316338+00:00",
  "flow_id": 3057303748,
  "event_type": "alert",
  "src_ip": "10.20.50.80",
  "src_port": 33864,
  "dest_ip": "10.20.40.10",
  "dest_port": 80,
  "proto": "TCP",
  "alert": {
    "action": "allowed",
    "gid": 1,
    "signature_id": 1000001,
    "rev": 1,
    "signature": "NORTHSTAR POLICY Plaintext login POST to portal from outside staff network",
    "category": "Potential Corporate Privacy Violation",
    "severity": 1
  },
  "http": {
    "http_method": "POST",
    "url": "/login"
  }
}
```

The `timestamp`, `src_port` and `flow_id` change every run; the rest doesn't.

**Step 4: read the alert as a claim.** Start with `timestamp`, the time the packet was captured, written as an RFC 3339 timestamp: the date, `T`, the time to the microsecond, then the offset from UTC. UTC (Coordinated Universal Time) is the reference time that logs use so records from different time zones line up, and `+00:00` means the time is UTC itself. Real Suricata writes the offset of the sensor's own time zone, such as `+0100`, so read the offset before you compare times. In one sentence: at the time in `timestamp` (UTC), a client at 10.20.50.80 (the guest network) sent a plaintext `POST /login` to the portal, matching rule 1000001 revision 1; the traffic was allowed. The workstation's login from 10.20.30.70 produced no alert, because the rule excludes the staff network, and its plain `GET /` didn't match either. Both are correct true negatives.

**Step 5: confirm it in the capture.** An alert is only a pointer. Check the packets it points to. The first command lists the packets carrying data from the alert's source address; the second pulls the form bodies out of the same packets. The filter has two parts joined by `and`. `src host 10.20.50.80` keeps packets sent by the guest laptop. `tcp[tcpflags] & tcp-push != 0` looks at the TCP flags byte and keeps packets with the PSH (push) flag set, which a sender sets on segments carrying data for the receiving program; here that picks out the request packets and skips the handshake and bare acknowledgments. In the output, `Flags [P.]` means PSH and ACK. In the second command, `-A` prints each packet's contents as text and `grep` filters them: `-a` treats the binary capture as text, `-o` prints only the matching part instead of the whole line, and `-E` allows the pattern `user=[a-z]+&pass=[A-Za-z0-9]+`, which means `user=`, one or more lowercase letters, `&pass=`, then one or more letters or digits:

**Linux**

```bash
# The guest's packets that carry data (push flag set)
tcpdump -nn -r portal-link.pcap 'src host 10.20.50.80 and tcp[tcpflags] & tcp-push != 0' 2>/dev/null
# Same packets as text, pulling out the user and password fields
tcpdump -nn -A -r portal-link.pcap 'src host 10.20.50.80 and tcp[tcpflags] & tcp-push != 0' 2>/dev/null | grep -aoE 'user=[a-z]+&pass=[A-Za-z0-9]+'
```

```text
08:12:28.316338 IP 10.20.50.80.33864 > 10.20.40.10.80: Flags [P.], seq 3414638878:3414639048, ack 3731986191, win 63, options [nop,nop,TS val 398419305 ecr 524224704], length 170: HTTP: POST /login HTTP/1.1
08:12:28.322062 IP 10.20.50.80.33872 > 10.20.40.10.80: Flags [P.], seq 1299790875:1299791047, ack 2438357648, win 63, options [nop,nop,TS val 2734228554 ecr 1271265254], length 172: HTTP: POST /Login HTTP/1.1
user=admin&pass=admin
user=admin&pass=letmein
```

The first packet is the alert: its time and source port match the alert's `timestamp` and `src_port`, and the first body shows a guessed `admin`/`admin` login. That's a true positive. tcpdump prints only the time of day, in your system's time zone, and this run used UTC, so the hours match the alert. If your terminal isn't set to UTC, the hours differ by its offset, while the minutes, seconds and microseconds still match. In a terminal set to Arizona time (UTC-7), for example, the same check printed `20:28:12.893425` for an alert stamped `03:28:12.893425+00:00`. The capture also shows something the alert doesn't: a few milliseconds later, the same laptop tried again with `/Login`. No alert fired for it. That's a false negative, caused by case-sensitive matching, exactly as in the week-of-alerts example.

**Step 6: test the fix and write the triage note.** The teaching matcher's equivalent of `nocase` is lowercasing the URI before the search. This block makes a fixed copy and runs it, keeping only the source port and URL of each alert. `sed` edits text as it streams through, and its `s` command substitutes: `s#old#new#` replaces the first `old` on each line with `new`. The separator is usually `/`, but the text here contains `/login`, so `#` is used instead. `sed` doesn't change `minimatch.py`; `>` writes the edited copy to `minimatch_nocase.py`, whose `match` line now ends `"/login" in uri.lower()`. In the `grep -E` pattern, `|` means "or", so lines with either key are kept:

**Linux**

```bash
# Make minimatch_nocase.py, a copy that ignores upper and lower case in the URI (# is sed's separator here)
sed 's#"/login" in uri#"/login" in uri.lower()#' minimatch.py > minimatch_nocase.py
# Run it and keep each alert's source port and URL
python3 minimatch_nocase.py portal-link.pcap | grep -E '"src_port"|"url"'
```

```text
  "src_port": 33864,
    "url": "/login"
  "src_port": 33872,
    "url": "/Login"
```

Two alerts now, one per guessing attempt. The triage note: claim confirmed, two login attempts from 10.20.50.80 using guessable credentials, one alerted and one missed. The portal answered `200` to both, so the next question is whether either login succeeded; that's in the portal's application log, not the capture. Recommended changes: add `nocase` to the rule's URI match and raise `rev` to 2, and find who owns 10.20.50.80 from the guest network's DHCP leases.

**Real Suricata, optional.** To run the actual engine on the same capture, this block saves the rule as `local.rules`:

**Linux**

```bash
# Write local.rules (up to EOF): the same policy as a real Suricata rule
cat > local.rules <<'EOF'
alert http !10.20.30.0/24 any -> 10.20.40.10 80 (msg:"NORTHSTAR POLICY Plaintext login POST to portal from outside staff network"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/login"; classtype:policy-violation; sid:1000001; rev:1;)
EOF
```

Installing Suricata needs `sudo` and adds packages; it's the only step in the worked examples that changes your system. Try it parts 8 and 9 add more:

**Linux**
```
# Install Suricata and jq
sudo apt install suricata jq
```

`jq`, a reader for JSON files, is already on the Ubuntu Desktop guest; naming it does no harm. On the lab guest the install added 37 packages, and the package also set Suricata up as a service and tried to start it at once; the service then showed `failed`, which doesn't matter for reading files. Check with `systemctl status suricata`, and if it is running, stop it with `sudo systemctl stop suricata`. Then, in `~/m6lab/ids-ips`:

**Linux**
```
# Make a folder for the output
mkdir -p out
# Read the capture with your rules only and write the logs to that folder
suricata -r portal-link.pcap -S local.rules -l out/ -k none
# Show only the alerts
jq 'select(.event_type=="alert")' out/eve.json
```

On the lab guest (Suricata 7.0.3, timestamps in Arizona time) the block printed:

```text
i: suricata: This is Suricata version 7.0.3 RELEASE running in USER mode
W: unix-manager: Unix socket: UNIX socket bind(/var/run/suricata-command.socket) error: Address already in use
W: unix-manager: Unable to create unix command socket
i: threads: Threads created -> RX: 1 W: 1 FM: 1 FR: 1   Engine started.
i: suricata: Signal Received.  Stopping engine.
i: pcap: read 1 file, 54 packets, 4659 bytes
{
  "timestamp": "2026-11-12T20:41:58.223031-0700",
  "flow_id": 1801110806462579,
  "pcap_cnt": 37,
  "event_type": "alert",
  "src_ip": "10.20.50.80",
  "src_port": 46744,
  "dest_ip": "10.20.40.10",
  "dest_port": 80,
  "proto": "TCP",
  "pkt_src": "wire/pcap",
  "tx_id": 0,
  "alert": {
    "action": "allowed",
    "gid": 1,
    "signature_id": 1000001,
    "rev": 1,
    "signature": "NORTHSTAR POLICY Plaintext login POST to portal from outside staff network",
    "category": "Potential Corporate Privacy Violation",
    "severity": 1
  },
  "http": {
    "hostname": "10.20.40.10",
    "url": "/login",
    "http_user_agent": "curl/8.5.0",
    "http_method": "POST",
    "protocol": "HTTP/1.1",
    "status": 200,
    "length": 0
  },
  "files": [
    {
      "filename": "/login",
      "gaps": false,
      "state": "CLOSED",
      "stored": false,
      "size": 21,
      "tx_id": 0
    }
  ],
  "app_proto": "http",
  "direction": "to_server",
  "flow": {
    "pkts_toserver": 4,
    "pkts_toclient": 3,
    "bytes_toserver": 442,
    "bytes_toclient": 292,
    "start": "2026-11-12T20:41:58.222745-0700",
    "src_ip": "10.20.50.80",
    "dest_ip": "10.20.40.10",
    "src_port": 46744,
    "dest_port": 80
  }
}
```

Reading a file with `-r` needs no `sudo`, `-S local.rules` loads only the rules in that file, `-l out/` sets the folder for the logs (it must exist first), and `-k none` turns off checksum checks, which packets captured on virtual interfaces often fail: without it, this capture gave no alert at all, only a warning that packets had an invalid checksum. `jq` is a JSON reader, and `select(.event_type=="alert")` keeps only the alert records.

Compare the record with the teaching matcher's. The alert fields are the same, and the timestamp carries the sensor's own offset from UTC. Suricata adds more: the packet's number in the file (`pcap_cnt`), the HTTP details it decoded, a `files` entry for the form body, and a `flow` summary of the whole connection. There's no `in_iface`, because the packets came from a file, not a live interface. The same `eve.json` also holds separate `http`, `fileinfo` and `flow` records that carry this alert's `flow_id`.

The two `W: unix-manager` warnings only mean the service left its control socket behind; reading a file doesn't need it. You'll turn alerts like this into tested detections in [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4).

### Check your understanding

4. In the Northstar rule, what would change if `->` were replaced with `<>`, and why does that add nothing here?
5. A colleague reads an alert with `"action": "allowed"` and `"severity": 1` as "a minor attack that failed." Explain what each field really says.
6. The teaching matcher printed one alert. Name the evidence that showed a second attempt, and explain why the matcher missed it.

## Common mistakes

**Treating an alert as proof.** An alert says traffic *matched a pattern*. It doesn't say the attack worked or even that it was an attack. Always confirm in a second source: the capture, the server's log, or the host itself.

**Treating silence as safety.** No alerts can mean no attacks, or a missing rule, a case-sensitive match, encrypted traffic or a sensor that stopped receiving traffic. Check that the sensor is seeing traffic before you trust what it isn't saying.

**Tuning by exclusion.** Silencing a noisy alert by excluding an address or a whole subnet removes the false positives and every future true positive from that source. Fix the cause of the noise, or narrow the rule, instead.

**Putting a sensor inline without deciding its failure mode.** A fail-closed IPS that crashes takes the service down; a fail-open one silently stops protecting. Decide which you want, write it down, and monitor the sensor's health either way.

**Expecting a network sensor to read HTTPS.** Payload rules see nothing in encrypted traffic. Put the sensor where traffic is decrypted, or rely on host sensors and server logs for those services.

## Try it

Parts 1 to 7 take about 35 minutes, and parts 8 and 9 about an hour more, in the WSL2 Ubuntu 24.04 terminal from Module 1 (or the Ubuntu lab guest). Work in `~/m6lab/ids-ips`, where the worked example created `ids-lab.sh`, `portal.py` and `minimatch.py`. Parts 1 to 4 run commands with no `sudo`. Parts 5 to 7 are written work; part 5 has an optional check for the lab guest. If you can't run the lab, read the outputs shown and do parts 2, 5, 6 and 7 from the four requests listed in part 1.

**Part 1: capture new traffic.**

Purpose: make four requests that test the edges of the Northstar rule, and capture them where a sensor would sit.

Do: this block creates `try.sh`, which captures four new requests into `try.pcap`: the guest laptop posts a login to `/portal/login`, the lab instrument at 10.20.60.15 posts a login to `/login`, the guest laptop loads `/login` with a plain `GET`, and the guest laptop posts a feedback form to `/feedback?page=/login`. Then it runs them in a fresh lab:

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/ids-ips
# Write try.sh: start the portal, capture as in Step 2, send four new requests
cat > try.sh <<'SH'
# Try it traffic: four new requests, captured the same way as Step 2.
ip netns exec portal python3 portal.py >/dev/null 2>&1 &
ip netns exec rtr tcpdump -Z root -i r40 -nn -w try.pcap 2>/dev/null &
sleep 1
ip netns exec guest curl -s -d 'user=admin&pass=123456' http://10.20.40.10/portal/login
ip netns exec instr curl -s -d 'user=svc-instr&pass=calib15' http://10.20.40.10/login
ip netns exec guest curl -s http://10.20.40.10/login
ip netns exec guest curl -s -d 'msg=the+login+page+is+slow' 'http://10.20.40.10/feedback?page=/login'
sleep 1
kill $(jobs -p); wait 2>/dev/null
SH
# Build the lab and make the Try it traffic
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash ids-lab.sh && bash try.sh'
```

Expected: four lines, one per request, in this order:

```text
login received
login received
portal home
login received
```

The test portal answers every `POST` with `login received`, whatever the path, which is why the feedback form gets it too. The `GET` gets `portal home`.

If it differs: if fewer than four lines appear, the portal may not have started within the one-second wait, so run the `unshare` line again. If it says "No such file or directory", check that you're in `~/m6lab/ids-ips` and that `ls` shows `ids-lab.sh` and `portal.py`. If it says "Operation not permitted", see the note after Step 2.

**Part 2: predict, then match.**

Purpose: read the rule against traffic before a tool tells you the answer.

Do: for each of the four requests, write down whether the Northstar rule (revision 1) alerts, and which part of the rule decides it. Then run the teaching matcher:

**Linux**

```bash
# Run the matcher on it, keeping each alert's source address and URL
python3 minimatch.py try.pcap | grep -E '"src_ip"|"url"'
```

Expected: three alerts, shown as a source address and a URL each:

```text
  "src_ip": "10.20.50.80",
    "url": "/portal/login"
  "src_ip": "10.20.60.15",
    "url": "/login"
  "src_ip": "10.20.50.80",
    "url": "/feedback?page=/login"
```

If it differs: if nothing prints, check that `ls -l try.pcap` shows a size above zero; if it's empty, rerun part 1. If your prediction differs from the output, go back through the rule option by option for that request.

**Part 3: anchor the match.**

Purpose: see a tuning change remove a false positive, and test whether it also removes something you wanted.

Do: this block makes a copy of the matcher that requires the URI to *start* with `/login`, the teaching matcher's equivalent of `startswith`, and runs it on the same capture:

**Linux**

```bash
# Make minimatch_start.py, a copy that matches only URIs that start with /login
sed 's#"/login" in uri#uri.startswith("/login")#' minimatch.py > minimatch_start.py
# Run it, keeping source address and URL
python3 minimatch_start.py try.pcap | grep -E '"src_ip"|"url"'
```

Expected: one alert:

```text
  "src_ip": "10.20.60.15",
    "url": "/login"
```

Then answer: which alert did anchoring remove that you wanted gone, and which did it remove that you wanted to keep?

If it differs: if you still see three alerts, the `sed` pattern didn't match, so the copy is unchanged. Run `grep -n startswith minimatch_start.py`: it should print the `match` line. If it prints nothing, retype the `sed` line exactly, quotes included.

**Part 4: confirm an alert in the capture.**

Purpose: triage one alert by tying its fields to the packet it came from.

Do: this block prints the time, source address, source port and URL of each alert, then lists the data packets the instrument sent:

**Linux**

```bash
# Run the matcher, keeping timestamp, source address, source port and URL
python3 minimatch.py try.pcap | grep -E '"timestamp"|"src_ip"|"src_port"|"url"'
# The instrument's packets that carry data
tcpdump -nn -r try.pcap 'src host 10.20.60.15 and tcp[tcpflags] & tcp-push != 0' 2>/dev/null
```

```text
  "timestamp": "2026-11-13T03:35:06.098635+00:00",
  "src_ip": "10.20.50.80",
  "src_port": 59730,
    "url": "/portal/login"
  "timestamp": "2026-11-13T03:35:06.104478+00:00",
  "src_ip": "10.20.60.15",
  "src_port": 36914,
    "url": "/login"
  "timestamp": "2026-11-13T03:35:06.116060+00:00",
  "src_ip": "10.20.50.80",
  "src_port": 59756,
    "url": "/feedback?page=/login"
03:35:06.104478 IP 10.20.60.15.36914 > 10.20.40.10.80: Flags [P.], seq 1827286569:1827286745, ack 2660914225, win 63, options [nop,nop,TS val 3207509670 ecr 3673975652], length 176: HTTP: POST /login HTTP/1.1
```

Expected: the matcher's four fields for each of the three alerts, then a tcpdump line from 10.20.60.15 to 10.20.40.10.80 ending `HTTP: POST /login HTTP/1.1`. Find the alert whose `src_ip` is 10.20.60.15 and check that its `src_port` and the time of day in its `timestamp` match that tcpdump line. Then write a two-line triage note for it in the style of Step 6: what the alert claims, whether the capture confirms it, and what to check next.

If it differs: if tcpdump prints nothing, check the address and the single quotes around the filter. If only the hours differ, that's your time zone (see Step 5). If the source ports differ, you're comparing with a different alert: match on `src_ip` first.

**Part 5: write the real rules.**

Purpose: turn what parts 2 and 3 showed into rules that do what Northstar wants.

Do: the portal has two login pages, `/login` and `/portal/login`. Starting from the revision 2 rule recommended in Step 6 (with `nocase`), write Suricata rules that alert on a plaintext `POST` to either login page from outside the staff network, in any case, but not on the feedback form. A single `content` match can't say "this or that". Decide which `sid` and `rev` each rule gets.

Expected: two rules, each on one line. Check them by hand: for each of the four requests in part 1, walk through your rule in order (source address, destination and port, `flow`, method, URI) and note the first part that fails. A rule alerts only if nothing fails. Between them, your rules should alert on the first two requests and on neither of the last two. Also check that each would still match `/Login` and `/Portal/Login`.

Optional, on the lab guest only, if you installed Suricata in the worked example (WSL2-only learners do the hand check above instead): save your two rules in `try.rules` with a here-document, as the worked example did for `local.rules`, then run:

**Linux**
```
# Make a folder for the output
mkdir -p out-try
# Read the capture with your rules only and write the logs to that folder
suricata -r try.pcap -S try.rules -l out-try/ -k none
# Show only the alerts
jq -c 'select(.event_type=="alert") | [.src_ip, .alert.signature_id, .http.url]' out-try/eve.json
```

On the lab guest (Suricata 7.0.3), the two rules in answer 5 gave exactly two alerts:

```text
["10.20.50.80",1000002,"/portal/login"]
["10.20.60.15",1000001,"/login"]
```

If it differs: if Suricata reports an error loading a rule, check that every option ends with `;`, the quotes are plain double quotes and each rule is on one line. If the feedback form alerts, the URI match isn't anchored. If `/Login` wouldn't match, `nocase` is missing.

**Part 6: classify.**

Purpose: practice the four kinds of result on real requests.

Do: for each of the four requests, say whether the revision 1 rule produces a true positive, false positive, true negative or false negative, then do the same for your part 5 rules, with one sentence each.

Expected: eight short answers. Judge each one by the rule's purpose, a plaintext login to the portal from outside the staff network, not by whether the sender meant harm.

If it differs: reread "Four kinds of result" and compare with the answers below.

**Part 7: choose placement and failure mode.**

Purpose: practice the difference between an IDS and an IPS, network and host sensors, and an inline sensor's failure mode.

Do: Northstar now wants to *block* password guessing from the guest network against the portal, and also wants to see logins sent over HTTPS on port 443. In three or four sentences, say where the sensor must sit and how it gets traffic, whether it should fail open or fail closed and what that choice costs, and what would see the HTTPS logins.

Expected: an answer that puts an inline sensor in the path between the guest network and the portal, picks a failure mode and names its cost, and names a source that sees HTTPS logins after decryption.

If it differs: reread "How they get the traffic: passive or inline" and "What a network sensor can't see".

**Part 8: real rules on real traffic.**

Purpose: run Suricata with a public ruleset against traffic you recorded, and triage every alert it raises.

Do: you need `home.pcap` from part 9 of [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6) in `~/m4lab/own-capture`. Install Suricata and its rule updater from Ubuntu's archive, with `jq` (the WSL2 Ubuntu 24.04 image doesn't include it; if you installed it in the worked example, naming it again does no harm):

**Linux**

```bash
# Install Suricata, its rule updater and jq, the JSON reader the steps below use (-y: don't ask)
sudo apt install -y suricata suricata-update jq
```

Then download the rules. `suricata-update` fetches the free Emerging Threats Open ruleset (ET Open) by default, merges it into one file, `/var/lib/suricata/rules/suricata.rules`, which Ubuntu's Suricata configuration already reads, and tests it:

**Linux**

```bash
# Download and merge the ET Open ruleset; keep only the summary lines
sudo suricata-update 2>&1 | grep -E 'Writing rules|Done'
```

```text
15/11/2026 -- 10:50:30 - <Info> -- Writing rules to /var/lib/suricata/rules/suricata.rules: total: 69402; enabled: 53432; added: 0; removed 0; modified: 0
```

On November 15, 2026 that was 69,402 rules, 53,432 of them switched on; your numbers will be whatever the ruleset holds on your day. Rules that are off sit in the file behind a `#`. Now run Suricata on your capture, check its log for errors, and count the alerts by rule:

**Linux**

```bash
# Make a folder for this run and move into it
mkdir -p ~/m6lab/et-open && cd ~/m6lab/et-open
# Run Suricata on your Lesson 4.6 capture (-r reads a file), logs here (-l .), checksum checks off (-k none), its screen output thrown away
suricata -r ~/m4lab/own-capture/home.pcap -l . -k none >/dev/null 2>&1
# Count error lines in Suricata's own log (expect 0)
grep -c Error suricata.log
# From eve.json, list each alert's rule ID, name, source and destination, then count identical lines, most first
jq -r 'select(.event_type == "alert") | [.alert.signature_id, .alert.signature, .src_ip, .dest_ip] | @tsv' eve.json | sort | uniq -c | sort -rn
```

```text
0
     12 2200075	SURICATA UDPv4 invalid checksum	10.255.255.254	10.255.255.254
      1 2100498	GPL ATTACK_RESPONSE id check returned root	127.0.0.1	127.0.0.1
      1 2042936	ET DYN_DNS DYNAMIC_DNS Query to a *.duckdns .org Domain	10.255.255.254	10.255.255.254
      1 2022918	ET DYN_DNS DYNAMIC_DNS Query to *.duckdns. Domain	10.255.255.254	10.255.255.254
```

The `0` is the number of lines containing `Error` in `suricata.log`. Check it every time, because Suricata reading a file it can't use still exits quietly. In this course's first try, the capture was recorded without `-y LINUX_SLL`, and Suricata 7.0.3 wrote this to its log and produced no events at all:

```text
[1566 - RX#01] 2026-11-15 10:47:09 Error: pcap: datalink type 276 not (yet) supported in module PcapFile.
[1566 - RX#01] 2026-11-15 10:47:09 Warning: pcap: Failed to init pcap file /home/learner/m4lab/own-capture/home.pcap, skipping
```

Then count every kind of record in `eve.json`, not only the alerts:

**Linux**

```bash
# Go to the Suricata run's folder
cd ~/m6lab/et-open
# Count the records in eve.json by event type, most first
jq -r '.event_type' eve.json | sort | uniq -c | sort -rn
```

```text
     15 alert
     12 dns
      7 flow
      2 http
      2 fileinfo
      1 tls
      1 stats
```

Triage each of the four signatures as the worked example did: what the rule claims, the second source that confirms or contradicts it (the `tshark` follow from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6), the `dig` output, or Zeek in part 9 below), whether the rule matched what it looks for, whether it was an attack, and whether it matters. 

Expected: four short verdicts, one per signature. You made every packet in this file, so you know the truth; the exercise is to show it from the evidence, as you would for traffic you didn't make.

If it differs: if `grep -c Error` prints more than `0`, read the lines with `grep Error suricata.log`. "datalink type 276" means your capture is in the newer format: record it again with [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6)'s part 9 block. If you see no `ET DYN_DNS` alert, your DNS traffic may not have come from an address in Suricata's `HOME_NET` (the rule only looks at queries leaving it); `jq -r 'select(.event_type == "dns") | .src_ip' eve.json | sort -u` shows where yours came from. A different total of checksum alerts is normal.

**Part 9: the same capture in Zeek.**

Purpose: read traffic as connection and protocol logs instead of alerts, the way most network teams keep it.

Do: Zeek isn't in Ubuntu's archive. Its project publishes packages through the openSUSE Build Service. Zeek's installation page for the 8.0 long-term-support line saves the repository's signing key in `/etc/apt/trusted.gpg.d`. That's the global keyring, where a key can vouch for every repository without Signed-By, and [Software and package trust](../03_Linux_fundamentals/03-03_linux-packages.md) (Lesson 3.3) taught you to flag it. This block follows the same steps but keeps the key in `/etc/apt/keyrings` and names it with `signed-by`, so it can sign only Zeek's packages:

**Linux**

```bash
# Add Zeek's package source to apt's list; signed-by names the only key file allowed to sign it
echo 'deb [signed-by=/etc/apt/keyrings/security_zeek.gpg] https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' | sudo tee /etc/apt/sources.list.d/security:zeek.list
# Download that source's signing key, convert it to the binary form apt reads (gpg --dearmor), and save it in /etc/apt/keyrings, the folder for keys an administrator adds
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key | gpg --dearmor | sudo tee /etc/apt/keyrings/security_zeek.gpg > /dev/null
# Refresh the package lists, now including Zeek's
sudo apt update
# Install Zeek 8.0
sudo apt install -y zeek-8.0
```

Then run Zeek on your capture. It writes one log per protocol into the current folder. `-C` tells it not to check checksums; part 8 showed that this capture has bad ones.

**Linux**

```bash
# Make a folder for Zeek's logs and move into it
mkdir -p ~/m6lab/zeek && cd ~/m6lab/zeek
# Print Zeek's version
/opt/zeek/bin/zeek --version
# Run Zeek on your capture (-r), without checking checksums (-C); it writes one log per protocol here
/opt/zeek/bin/zeek -C -r ~/m4lab/own-capture/home.pcap
# List the logs it wrote
ls *.log
```

```text
/opt/zeek/bin/zeek version 8.0.11
conn.log
dns.log
files.log
http.log
packet_filter.log
ssl.log
```

`conn.log` has one line per connection, the same idea as NetFlow records from a router: who talked to whom, on which port, how long and how many bytes. `zeek-cut` picks columns by name:

**Linux**

```bash
# Go to Zeek's folder
cd ~/m6lab/zeek
# Pick these columns by name from conn.log, one line per connection, sorted
/opt/zeek/bin/zeek-cut id.orig_h id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state < conn.log | sort
```

```text
10.255.255.254	10.255.255.254	53	udp	dns	0.004772	52	72	SF
10.255.255.254	10.255.255.254	53	udp	dns	0.005498	58	146	SF
10.255.255.254	10.255.255.254	53	udp	dns	0.006029	58	146	SF
10.255.255.254	10.255.255.254	53	udp	dns	0.079656	67	106	SF
127.0.0.1	127.0.0.1	8080	tcp	http	0.003285	83	225	SF
172.24.27.254	104.20.23.154	443	tcp	ssl	0.041216	797	5378	SF
172.24.27.254	104.20.23.154	80	tcp	http	0.017775	74	936	SF
```

And `dns.log`, one line per question and answer:

**Linux**

```bash
# Go to Zeek's folder
cd ~/m6lab/zeek
# Pick the query, type, result and answers from dns.log
/opt/zeek/bin/zeek-cut query qtype_name rcode_name answers < dns.log
```

```text
example.com	A	NOERROR	172.66.147.243,104.20.23.154
nslab-lab-test.duckdns.org	A	NXDOMAIN	-
example.com	A	NOERROR	104.20.23.154,172.66.147.243
example.com	AAAA	NOERROR	2606:4700:10::ac42:93f3,2606:4700:10::6814:179a
example.com	AAAA	NOERROR	2606:4700:10::ac42:93f3,2606:4700:10::6814:179a
example.com	A	NOERROR	104.20.23.154,172.66.147.243
```

Answer from these logs: (a) which `conn.log` line is the connection behind the `GPL ATTACK_RESPONSE` alert, and how Zeek knew it was HTTP when it wasn't on port 80; (b) what `dns.log` says about the name in the two `ET DYN_DNS` alerts, and what that changes in your triage; (c) why there are six DNS answers but only four DNS lines in `conn.log`.

Expected: three short answers, each pointing at a line.

If it differs: if `zeek` isn't found, use the full path `/opt/zeek/bin/zeek`, or add `/opt/zeek/bin` to your `PATH`. If `conn.log` is missing, Zeek read nothing: check the capture with `tcpdump -r ~/m4lab/own-capture/home.pcap -c 3`.

## Summary

- An IDS watches and alerts; an IPS sits in the traffic's path and can block. Network sensors see a link; host sensors see one machine in depth.
- Passive sensors get a copy of traffic from port mirroring or a tap and can only alert. Inline sensors can block, and must be designed to fail open or fail closed.
- Signature-based detection matches known patterns precisely; anomaly-based detection flags the unusual, such as regular beaconing, and raises more false alarms.
- Every detection result is a true or false positive or negative. False negatives are the dangerous ones because nobody sees them.
- A network sensor can't read encrypted payloads, so silence on HTTPS proves nothing.
- A Suricata rule is an action, a header (protocol, addresses, ports, direction) and options (`msg`, content matches, `classtype`, `sid`, `rev`). A `content` match searches the whole buffer unless `startswith` anchors it.
- An EVE alert record ties a rule (`signature_id`, `signature`) to a connection (`flow_id`, addresses, ports). Triage means confirming that claim in a second source.

### Key terms

- **Intrusion detection and prevention system (IDPS):** Software that monitors a system or network for signs of possible incidents and tries to stop the ones it detects.
- **Intrusion detection system (IDS):** A system that watches for signs of attacks and raises alerts.
- **Intrusion prevention system (IPS):** A system in the traffic's path that can block what it detects.
- **Network IDS (NIDS):** An IDS that examines packets on a network link.
- **Host IDS (HIDS):** An IDS that runs on one computer and watches its logs, files, processes and traffic.
- **Sensor:** The machine or program that collects and inspects traffic.
- **Network tap:** A hardware device on a cable that copies all traffic passing through it to a monitoring port.
- **Inline:** Placed in the traffic's path, so every packet passes through and can be dropped.
- **Fail-closed:** An inline device that stops all traffic when it fails.
- **Fail-open:** An inline device that lets traffic pass uninspected when it fails.
- **Signature-based detection:** Detection that compares traffic with descriptions of known bad patterns.
- **Signature:** A description of a known bad pattern that a detection system compares traffic with; in Suricata, a rule.
- **Anomaly-based detection:** Detection that flags activity that differs from a learned normal.
- **True positive:** An alert on real malicious activity.
- **False positive:** An alert on harmless activity, also when the rule matched exactly what it looks for.
- **False negative:** A real attack that raised no alert.
- **True negative:** Harmless activity correctly left without an alert.
- **Alert fatigue:** Analysts dismissing alerts without checking because they see too many harmless ones.
- **Tuning:** Adjusting rules and settings to reduce false positives without creating false negatives.
- **Suricata:** A free, open-source engine for network intrusion detection, prevention and security monitoring.
- **EVE JSON:** Suricata's main log format, one JSON record per event, usually in `eve.json`.
- **Signature ID:** A rule's unique number (`sid`), carried by every alert the rule produces.
- **Teaching matcher:** This lesson's small Python script that imitates one rule and the EVE alert format; it is not Suricata.

## Check your answers

1. **The sensor has to be inline**, so traffic passes through it and it can drop packets; a mirror port or tap only delivers a copy. That forces the failure-mode decision: fail closed (a crashed sensor takes the portal offline) or fail open (the portal stays up but blocking silently stops).
2. **A false negative.** A false positive produces an alert that someone sees and can check. A false negative produces nothing at all, so it's found only if another source, such as a server log, shows the attack.
3. **Any two of these:** it sees only traffic on the link it watches, not traffic that never crosses that boundary; it can't read encrypted HTTPS payloads; it only alerts on what its rules describe, so new or slightly different attacks are missed; and if it stops receiving traffic, it goes silent without anyone noticing.
4. **The rule would be checked in both directions.** Suricata duplicates a `<>` rule so it also applies to traffic from the portal back toward outside addresses. That adds work and nothing useful: a login `POST` only ever travels from client to server, which `flow:to_server` already requires. With looser options, the reverse copy could even fire on the portal's responses, which is noise.
5. **Neither field says the attack failed.** `allowed` means no `drop` rule matched in IPS mode and no `reject` rule matched, so the traffic was let through: the sensor didn't stop it, and it says nothing about whether the attack succeeded. `severity` 1 is the priority from the rule's classtype, the highest, so it tells you how urgently to look, not what happened.
6. **The capture.** Reading packets from the alert's source address showed a second `POST`, to `/Login` with a capital L, moments later. The matcher, like the rule, compares the path case-sensitively, so `/Login` didn't contain `/login`.

**Try it answers.**

1. **Four lines**, and `try.pcap` now exists. The test portal answers every `POST` the same way, so `login received` tells you nothing about whether a login was valid.
2. **Three alerts:** the guest's `POST /portal/login`, the instrument's `POST /login` from 10.20.60.15, and the guest's `POST /feedback?page=/login`. The plain `GET /login` doesn't alert, because the rule requires `POST`. The rule's `content:"/login"` finds the text anywhere in the URI, including inside `/portal/login` and the query string.
3. **One alert**, for the instrument's `POST /login`. Anchoring removed the feedback form alert, which you wanted gone, and the guest's `POST /portal/login`, which you wanted to keep: a fix for one false positive created a new false negative. That's why every tuning change needs testing against traffic that should still alert.
4. **The instrument's alert matches one tcpdump line:** the same source port, the same time of day to the microsecond (allowing for your time zone), and `POST /login`. A triage note: claim confirmed, a plaintext login to the portal from the instrument at 10.20.60.15 using the account name `svc-instr`; next, ask the instrument's owner why it logs in to the portal at all, and check the portal's log for whether the login succeeded.
5. Change rule 1000001 again (so its `rev` goes to 3) and add a second rule with a new local `sid`, because it's a new rule, not a change:

    ```text
    alert http !10.20.30.0/24 any -> 10.20.40.10 80 (msg:"NORTHSTAR POLICY Plaintext login POST to portal from outside staff network"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/login"; nocase; startswith; classtype:policy-violation; sid:1000001; rev:3;)
    alert http !10.20.30.0/24 any -> 10.20.40.10 80 (msg:"NORTHSTAR POLICY Plaintext login POST to portal login page from outside staff network"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/portal/login"; nocase; startswith; classtype:policy-violation; sid:1000002; rev:1;)
    ```

    `startswith` keeps the feedback form's query string from matching, `nocase` keeps catching `/Login`, and the second rule covers the second page. Any sid from 1000000 to 1999999 that isn't already used is fine.
6. **Revision 1:** guest `POST /portal/login` with admin/123456 is a true positive (password guessing). The instrument's `POST /login` is a true positive for this policy rule: a plaintext login from outside the staff network, and an instrument shouldn't be logging in to the portal at all, so find out why. The guest `GET /login` is a true negative: loading a page isn't a login. The feedback `POST` is a false positive: harmless text that happens to contain `/login`. **Your part 5 rules:** the first two are true positives (rule 1000002 and rule 1000001), the `GET` stays a true negative, and the feedback form becomes a true negative.
7. **The sensor has to be inline**, in the path between the guest network and the portal, for example on the router's link to the servers, because a mirror or tap only gets a copy and can't block. Either failure mode can be right if you name its cost: fail closed means a crashed sensor takes the portal offline; fail open keeps the portal up but silently stops blocking, so the sensor's health must be monitored. A network sensor sees only addresses, ports, timing, sizes and the server name of HTTPS traffic, so the logins on port 443 need the portal's own logs, a host sensor on the portal, or a sensor placed behind the server that terminates TLS.
8. **Four signatures, none of them an attack.** `2200075 SURICATA UDPv4 invalid checksum`, 12 times on DNS to WSL2's own resolver address: true to its rule (the checksums in the file are wrong) but not a security event: the packets never left your machine, and the most likely reason is that a capture taken on the sending machine sees packets before their checksums are filled in. `2100498 GPL ATTACK_RESPONSE id check returned root`: the rule saw `uid=0(root)` in a reply, which is what it looks for, so the rule is right ("true positive for the rule"); the `tshark` follow from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6) shows it's your own text file served from 127.0.0.1, so it's benign, and in the list of four kinds it counts as a false positive. The two `ET DYN_DNS` alerts are one lookup matched by two rules. They get the same verdict, true positive for the rule and benign, and Zeek's `dns.log` in part 9 shows the name doesn't exist. The other records matter too: the 12 `dns`, 7 `flow`, 2 `http`, 2 `fileinfo` and 1 `tls` records are Suricata's own record of the traffic, useful when there's no alert at all.
9. (a) **The `127.0.0.1 127.0.0.1 8080 tcp http` line.** Zeek's `service` column comes from recognizing the protocol in the bytes, not from the port number. (b) **`NXDOMAIN`**: the name doesn't exist, so nothing could have connected to it; the rule still matched what it looks for, and the triage becomes "benign, no connection followed". (c) **`conn.log` counts connections, `dns.log` counts questions:** `curl` asks for an A and an AAAA record over the same socket, so two questions share one connection line.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.

- SID Allocation, [sidallocation.org](https://sidallocation.org/): 1000000 to 1999999 reserved for local use, accessed October 30, 2026.
- NIST CSRC Glossary, [intrusion detection and prevention system (IDPS)](https://csrc.nist.gov/glossary/term/intrusion_detection_and_prevention_system) (from NIST SP 800-137 and NISTIR 7621 Rev. 1), accessed October 30, 2026.
- NIST, [SP 800-94: Guide to Intrusion Detection and Prevention Systems (IDPS)](https://csrc.nist.gov/pubs/sp/800/94/final) (February 2007).
- Ubuntu Packages, [suricata in noble](https://packages.ubuntu.com/noble/suricata): Ubuntu 24.04 ships Suricata 7.0.3 (universe), accessed November 8, 2026.
- oss-security mailing list, [Suricata release announcement of September 19, 2026](https://www.openwall.com/lists/oss-security/2026/09/19/3): Suricata 7 has reached end of life with 7.0.17, accessed November 8, 2026.
- Suricata 7.0 documentation, [What is Suricata](https://docs.suricata.io/en/suricata-7.0.3/what-is-suricata.html): purpose, OISF and license.
- Suricata 7.0 documentation, [Rules format](https://docs.suricata.io/en/suricata-7.0.3/rules/intro.html): action, header, options, direction operators and actions.
- Suricata 7.0 documentation, [Meta keywords](https://docs.suricata.io/en/suricata-7.0.3/rules/meta.html): `msg`, `sid`, `rev`, `classtype`.
- Suricata 7.0 documentation, [Flow keywords](https://docs.suricata.io/en/suricata-7.0.3/rules/flow-keywords.html), [HTTP keywords](https://docs.suricata.io/en/suricata-7.0.3/rules/http-keywords.html) and [Payload keywords](https://docs.suricata.io/en/suricata-7.0.3/rules/payload-keywords.html): `flow`, `http.method`, `http.uri`, `content` (searches the whole buffer), `startswith` and `nocase`.
- Suricata 7.0 documentation, [EVE JSON format](https://docs.suricata.io/en/suricata-7.0.3/output/eve/eve-json-format.html): the alert record, its fields and the meaning of `action`.
- Suricata 7.0 documentation, [Setting up IPS/inline for Linux](https://docs.suricata.io/en/suricata-7.0.3/setting-up-ipsinline-for-linux.html): NFQUEUE and the `bypass` option.
- OISF, [classification.config](https://github.com/OISF/suricata/blob/master/etc/classification.config): `policy-violation` maps to "Potential Corporate Privacy Violation", priority 1.
- RFC Editor, [RFC 9849: TLS Encrypted Client Hello](https://www.rfc-editor.org/info/rfc9849) (March 2026, Proposed Standard): encrypting the server name in the TLS handshake, accessed November 12, 2026.
- OISF Suricata source, [doc/userguide/rules/intro.rst on the main-8.0.x branch](https://raw.githubusercontent.com/OISF/suricata/main-8.0.x/doc/userguide/rules/intro.rst): Suricata 8.0 keeps the same actions, adds the `=>` transactional direction, and duplicates a `<>` rule for both directions, accessed November 12, 2026.
- Ubuntu Manpages, [tcpdump(8) in noble](https://manpages.ubuntu.com/manpages/noble/man8/tcpdump.8.html): `-A`, `-Z` and the `tcp[tcpflags] & tcp-push != 0` filter, accessed November 12, 2026.
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html): `-r`, `-n` and `-m`, the lesson's rootless lab route.

---

Previous: [Segmentation and zero trust](06-05_zero-trust.md) (Lesson 6.5)

[Module 6 overview](00_Module_overview.md)

Next: [Anonymity networks for defenders](06-07_anonymity-networks.md) (Lesson 6.7)

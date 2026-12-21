# Lesson 5.6: Email protocols

Module 5: Core network services · about 95 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

On a Tuesday morning, Northstar's IT lead forwards you a message that three researchers received overnight. It says it's from "IT Help Desk" and asks them to confirm their portal password on a linked page. One researcher replied. The IT lead's question is short: "Did this really come from our help desk?"

You can't answer that by looking at the name in the From line, because that line is just text the sender typed. The protocol that moves email across the internet was designed in an era when every mail server trusted every other one, and it still accepts whatever sender address a client claims. That's why email is one of the most common ways attackers get their first foothold, and why defenders need to read the parts of a message that most people never see.

This lesson takes email apart: how a message travels from one person's mail program to another's mailbox, what the servers actually say to each other, which ports and encryption options exist, and which parts of a message are evidence you can trust. You'll send a message to a test mail server in your lab and watch it cross the wire in plain text.

## Before you start

This lesson uses ideas from earlier lessons:

- Your terminal is the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The lab in this lesson runs without `sudo`, and nothing outside the lesson folder changes. The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026. On the Ubuntu lab guest, first turn off Ubuntu's user namespace restriction for the session, as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this.
- A port identifies which program on a host a connection is for, and `ss -tln` lists listening TCP sockets, from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- A capture file records every packet, and `tcpdump -r` reads it back, from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- Network namespaces let one machine act as several hosts, from [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1).
- DNS answers questions such as "which server handles mail for this domain?" with MX records, from [DNS](05-01_dns.md) (Lesson 5.1). This lesson creates its own copy of that lesson's teaching DNS server, `dnsd.py`.
- How to read a script you didn't write: start at its usage line and entry point, find its inputs, outputs and the one line that decides what it does, then change one value and predict the result, from [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9). Use it on `dnsd.py`, `smtp_talk.py` and the lab script in this lesson before you run them.
- The lab's test mail server comes from the `python3-aiosmtpd` package, and WSL2 Ubuntu 24.04 doesn't include it. If `python3 -c 'import aiosmtpd'` prints an error, install it once with the command below (this one step needs `sudo`). It adds a Python library and its documentation files, starts nothing at boot, and this lesson runs the server only inside the lab.

```
sudo apt install python3-aiosmtpd
```

## What you'll be able to do

- Describe the path an email takes from the sender's mail program to the recipient's mailbox, naming each kind of server.
- Read an SMTP conversation and explain each command and reply code.
- Explain the difference between the envelope sender and the header From, and why that difference makes spoofing possible.
- Choose the right port and encryption for mail submission, relay and retrieval, and spot unsafe settings.
- Read Received headers from the bottom up and say which ones you can trust.

## Sending mail: SMTP

### The problem

When Dana at Northstar sends a message to a colleague at another organization, her laptop doesn't talk to her colleague's laptop. The message passes through several servers, owned by different organizations, often in different countries. Each one has to know where to send it next, and each one has to agree on how to hand it over. Without a shared protocol, none of that would work.

### The path of a message

The **Simple Mail Transfer Protocol (SMTP)** is the protocol mail servers use to hand messages to each other, defined in RFC 5321. A message usually passes through these pieces:

1. Dana writes the message in a **mail user agent (MUA)**: the mail program she reads and writes with, such as Thunderbird, Outlook or a webmail page.
2. Her MUA hands the message to Northstar's **message submission agent (MSA)**, the server that accepts new mail from Northstar's own users. RFC 6409 reserves port 587 for this and says the server must, by default, refuse mail from a session that hasn't logged in, unless it already trusts the client another way, such as being on a protected internal network.
3. The MSA passes the message to a **mail transfer agent (MTA)**, a server that relays mail toward its destination. To find the destination, the MTA looks up the recipient domain's MX record in DNS, which names the server that accepts that domain's mail.
4. The MTA connects to the receiving organization's MTA, usually on port 25, and hands the message over with SMTP. A message can cross several MTAs.
5. The receiving server stores the message in the recipient's **mailbox**, the server-side store of a user's messages. The part of the receiving system that does this last step is often called the mail delivery agent (MDA).
6. The recipient's MUA fetches it from the mailbox with IMAP or POP3, which the next section covers.

The picture follows the same path, with the port each hop uses.

![The path of one message. Dana's mail program submits it with a login on port 587 to Northstar's submission server. A transfer agent looks up the recipient domain's MX record in DNS, then relays the message on port 25 to the receiving organization's server, which stores it in the recipient's mailbox. The recipient's mail program reads it with IMAP on port 993. Each server that accepts the message adds a Received header at the top.](assets/05-06-mail-path.svg)

SMTP only covers the sending and relaying steps. Reading mail is a different protocol.

### An SMTP conversation

SMTP is a text protocol. The client sends a command, and the server answers with a three-digit **reply code** followed by text. The first digit tells you the outcome: 2 means success, 3 means "go on, I need more," 4 means a temporary failure and 5 means a permanent failure. These are the commands and codes you'll see most:

| Step | Client sends | Typical reply | Meaning |
| --- | --- | --- | --- |
| Connect | (nothing) | `220` | Server greeting: ready |
| Introduce | `EHLO <client name>` | `250` | Hello, plus a list of supported extensions |
| Envelope sender | `MAIL FROM:<address>` | `250` | Sender accepted |
| Envelope recipient | `RCPT TO:<address>` | `250` or `550` | Recipient accepted, or refused (for example, no such user, or relaying denied) |
| Message | `DATA` | `354` | Send the message; end it with a line holding only a period |
| End of message | `.` | `250` | Message accepted |
| Leave | `QUIT` | `221` | Closing the connection |

### The envelope and the header are different

This is the most important idea in the lesson. A message in SMTP has two parts. The **envelope** is the sender and recipient addresses given in the `MAIL FROM` and `RCPT TO` commands; servers use it to route the message and to send bounce reports. The content is the message itself: a block of header lines such as `From:`, `To:` and `Subject:`, then a blank line, then the body.

The **header From** is the `From:` line inside the content, and it's what your mail program displays as the sender. RFC 5321 treats the envelope and the content as separate things, and nothing in SMTP itself requires them to match. RFC 5321 also says the specification doesn't deal with verifying return paths. So a client can put one address in the envelope and a completely different one in the header From, and a basic SMTP server accepts both. That is the gap that spoofed mail walks through. Organizations narrow it with three checks that use DNS, taught in Module 25. SPF (Sender Policy Framework, RFC 7208) lists the servers allowed to send for a domain, and receivers check it against the envelope sender's domain. DKIM (DomainKeys Identified Mail, RFC 6376) adds a signature to the message that receivers check with a key the domain publishes in DNS. DMARC (Domain-based Message Authentication, Reporting, and Conformance) ties those results to the domain in the header From and tells receivers what to do when they don't line up; it was first published as RFC 7489 and has been RFC 9989 since May 2026.

### Ports and encryption

Plain SMTP sends everything, including the message body, as readable text. Two ways of adding TLS encryption exist:

- STARTTLS is the same upgrade you saw for LDAP in [File sharing and directory protocols](05-05_smb-and-ldap.md) (Lesson 5.5): the client starts in plain text, then asks to switch to encryption before going further. Mail uses it on port 25 between servers and on port 587 for submission.
- **Implicit TLS** means the connection is encrypted from the first byte, on a port set aside for it. RFC 8314 registers port 465 for submission with implicit TLS. It recommends that mail programs connect to both submission servers and mail access servers (IMAP and POP3, next section) with implicit TLS, in preference to connecting to the plain-text port and upgrading with STARTTLS. For submission it also says clients and servers should implement both STARTTLS on 587 and implicit TLS on 465 for a transition period, and that there is no significant difference in security between them when both sides are configured to require TLS before any mail is submitted.

How TLS itself works is taught in Module 9. For now, remember the port roles: 25 is server-to-server relay, 587 and 465 are where your own users submit mail after logging in.

### Open relays

A relay should only carry mail for its own users or for its own domains. An **open relay** is a mail server that accepts mail from anyone, for any destination, and passes it on. RFC 5321 says servers may decline to relay, and that a server refusing to relay for policy reasons should answer `550`. An open relay lets spammers and phishers send mail that appears to come from your organization's servers, and it can get your organization's mail blocked everywhere. When you check a mail server, one of the first questions is: will it accept mail from a stranger for a domain it doesn't own?

### Worked example: sending a message by hand

You'll build a small lab and act as a mail client yourself. The lab has four virtual hosts: the workstation `ws` (10.20.30.70), Northstar's DNS server `ns1` (10.20.30.65), a router, and a test mail server `mail` (10.20.40.25).

The mail server is the debugging server from the `aiosmtpd` package: it accepts any message and prints it instead of delivering it. It's a test tool, not a real mail server. Python's old built-in `smtpd`, which earlier versions of this lab used, was removed in Python 3.12 (PEP 594), the version the course platform runs. Install aiosmtpd first if you haven't (see Before you start); without it, steps 1 and 2 still work but steps 3 to 6 don't.

**Step 1: build the lab.** This block makes the lesson folder and creates two files: `dnsd.py`, the teaching DNS server from [DNS](05-01_dns.md) (Lesson 5.1), unchanged, which answers only for the names in its zone file and must never run outside a lab; and `email-zone.json`, a zone with an MX record for `lab.test`. Each `cat > FILE <<'PY'` line starts a here-document: the shell writes every following line into FILE until it reaches a line holding only the end word (`PY`, `EOF` or `SH`), and the quotes around the end word stop the shell changing anything inside, such as `$` signs. `mkdir -p` makes the folder and doesn't complain if it exists, and `&&` runs `cd` only if `mkdir` succeeded:

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m5lab/email-protocols && cd ~/m5lab/email-protocols
# Write dnsd.py (up to PY), the same tiny lab DNS server as Lesson 5.1
cat > dnsd.py <<'PY'
# dnsd.py: a tiny authoritative DNS server for the course lab (UDP only).
# Teaching tool, not for production. Usage:
#   python3 dnsd.py BIND_ADDRESS ZONE.json [--log FILE]
import ipaddress, json, socket, struct, sys, time
T = {'A': 1, 'NS': 2, 'CNAME': 5, 'PTR': 12, 'MX': 15, 'TXT': 16, 'AAAA': 28}
TN = {v: k for k, v in T.items()}
bind, zf = sys.argv[1], sys.argv[2]
log = open(sys.argv[sys.argv.index('--log') + 1], 'a') if '--log' in sys.argv else None
Z = json.load(open(zf)); TTL = Z.get('ttl', 300)
R = {k.lower(): v for k, v in Z['records'].items()}

def name(n):
    out = b''
    for p in n.rstrip('.').split('.'):
        if p: out += bytes([len(p)]) + p.encode()
    return out + b'\0'

def rdata(t, v):
    if t == 'A': return socket.inet_aton(v)
    if t == 'AAAA': return ipaddress.IPv6Address(v).packed
    if t in ('NS', 'CNAME', 'PTR'): return name(v)
    if t == 'MX': return struct.pack('>H', v[0]) + name(v[1])
    if t == 'TXT':
        b = v.encode(); return bytes([len(b)]) + b

def parse_q(d):
    i, labels = 12, []
    while d[i]:
        l = d[i]; labels.append(d[i + 1:i + 1 + l].decode()); i += 1 + l
    qt, qc = struct.unpack('>HH', d[i + 1:i + 5])
    return '.'.join(labels).lower() + '.', qt, d[12:i + 5]

def answer(d):
    tid, flags = struct.unpack('>HH', d[:4])
    q, qt, qraw = parse_q(d)
    ans, rcode, cur = [], 0, q
    for _ in range(8):
        recs = R.get(cur)
        if recs is None: break
        if TN.get(qt) in recs:
            ans += [(cur, TN[qt], v) for v in recs[TN[qt]]]; break
        if 'CNAME' in recs and qt != T['CNAME']:
            ans.append((cur, 'CNAME', recs['CNAME'][0])); cur = recs['CNAME'][0].lower(); continue
        break
    if not ans and q not in R: rcode = 3
    rd = flags & 0x0100
    hdr = struct.pack('>HHHHHH', tid, 0x8400 | rd | rcode, 1, len(ans), 0, 0)
    body = b''
    for n, t, v in ans:
        r = rdata(t, v); body += name(n) + struct.pack('>HHIH', T[t], 1, TTL, len(r)) + r
    return hdr + qraw + body, q, TN.get(qt, str(qt)), rcode

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((bind, 53))
while True:
    d, a = s.recvfrom(512)
    try:
        resp, q, qt, rc = answer(d); s.sendto(resp, a)
        if log: log.write('%s query %s %s from %s rcode=%d\n' % (time.strftime('%Y-%m-%dT%H:%M:%S%z'), q, qt, a[0], rc)); log.flush()
    except Exception as e:
        if log: log.write('error %r\n' % e); log.flush()
PY
# Write the zone file (up to EOF): lab.test's name server, its MX record, and mail.lab.test's address
cat > email-zone.json <<'EOF'
{"ttl": 300, "records": {
 "lab.test.": {"NS": ["ns1.lab.test."], "MX": [[10, "mail.lab.test."]]},
 "ns1.lab.test.": {"A": ["10.20.30.65"]},
 "mail.lab.test.": {"A": ["10.20.40.25"]}}}
EOF
```

The next block creates the lab script, `email-lab.sh`. It builds the four hosts, with the router joining Northstar's network (10.20.30.0/24) to the server network (10.20.40.0/24), starts the DNS server, starts the mail server if aiosmtpd is installed, runs the command you give it inside the lab, then stops both servers. None of its commands use `sudo`. The empty `resolv.lab` file replaces the system's DNS settings, only inside the lab's private mount namespace. The reason is a lookup you never asked for: aiosmtpd builds a new server object for each connection, and that object works out the machine's full name for its greeting with Python's `socket.getfqdn()`, which asks DNS. With the system's normal settings no DNS server is reachable from the lab, so every lookup would hold up the greeting for about five seconds, the resolver's default timeout. A resolver file with no `nameserver` line tells the system to ask a DNS server on the local machine instead; nothing in the mail server's namespace answers there, so the lookup fails at once and the greeting goes out straight away. The same block creates three small helpers: `find-mx.sh`, the two DNS lookups for step 2; `smtp_talk.py`, a client that sends one SMTP line at a time, waits for each reply and prints both sides; and `talk.sh`, which runs that client while capturing the traffic. Read them before you run them.

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/email-protocols
# Write email-lab.sh (up to SH): ws, ns1, rtr and mail, the DNS server, and the test mail server on port 25; runs the command you give it, then stops the servers
cat > email-lab.sh <<'SH'
#!/bin/bash
# Email lab (teaching lab): a workstation, Northstar's DNS server, a router and
# a test mail server. Builds the lab, runs the command given as arguments inside
# it, then stops the servers. Run it inside unshare -rnm, as the lesson shows:
# the lab disappears when that command ends.
# no DNS in the lab: an empty resolver file makes name lookups fail at once
: > resolv.lab; mount --bind resolv.lab /etc/resolv.conf
for ns in ws ns1 rtr mail; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip link add ws0 netns ws type veth peer name r30 netns rtr
ip link add n0 netns ns1 type veth peer name r30b netns rtr
ip link add m0 netns mail type veth peer name r40 netns rtr
ip -n rtr link add br30 type bridge
ip -n rtr link set r30 master br30
ip -n rtr link set r30b master br30
ip -n rtr addr add 10.20.30.1/24 dev br30
ip -n rtr addr add 10.20.40.1/24 dev r40
for i in br30 r30 r30b r40; do ip -n rtr link set "$i" up; done
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip -n ws addr add 10.20.30.70/24 dev ws0; ip -n ws link set ws0 up
ip -n ws route add default via 10.20.30.1
ip -n ns1 addr add 10.20.30.65/24 dev n0; ip -n ns1 link set n0 up
ip -n ns1 route add default via 10.20.30.1
ip -n mail addr add 10.20.40.25/24 dev m0; ip -n mail link set m0 up
ip -n mail route add default via 10.20.40.1
ip netns exec ns1 python3 dnsd.py 10.20.30.65 email-zone.json > /dev/null 2>&1 &
# The test mail server needs the python3-aiosmtpd package; without it the lab
# has no mail server. Its own UTS namespace (unshare -u) lets it be called "mail".
if python3 -c 'import aiosmtpd' 2>/dev/null; then
  ip netns exec mail unshare -u sh -c 'hostname mail; exec python3 -u -m aiosmtpd -n -l 10.20.40.25:25' > smtpd.log 2>&1 &
fi
sleep 2
"$@"
kill $(jobs -p) 2>/dev/null
wait
SH
# Write find-mx.sh: the MX lookup a mail server makes for lab.test, then the address of the server it names
cat > find-mx.sh <<'SH'
# Step 2: the MX lookup an MTA makes, then the address lookup.
ip netns exec ws dig @10.20.30.65 lab.test MX +noall +answer
ip netns exec ws dig @10.20.30.65 mail.lab.test A +short
SH
# Write smtp_talk.py (up to PY): sends a short SMTP conversation line by line and prints both sides
cat > smtp_talk.py <<'PY'
# smtp_talk.py: send a short SMTP conversation one line at a time, wait for
# each reply, and print both sides (C: client, S: server). Teaching tool.
# Usage: python3 smtp_talk.py HOST PORT
import socket, sys

host, port = sys.argv[1], int(sys.argv[2])
message = ['From: "IT Help Desk" <helpdesk@lab.test>',
           'To: <it-lead@lab.test>',
           'Subject: Portal maintenance tonight',
           '',
           'The research portal will be down from 22:00 to 23:00.',
           '.']
commands = ['EHLO ws.lab.test', 'MAIL FROM:<dana@lab.test>',
            'RCPT TO:<it-lead@lab.test>', 'DATA', message, 'QUIT']

s = socket.create_connection((host, port), timeout=5)
replies = s.makefile('rb')

def reply():
    # A reply line with "-" after the code means more lines follow.
    while True:
        line = replies.readline().decode().rstrip('\r\n')
        print('S: ' + line)
        if len(line) < 4 or line[3] != '-':
            return

def send(line):
    print('C: ' + line)
    s.sendall(line.encode() + b'\r\n')

reply()
for item in commands:
    for line in (item if isinstance(item, list) else [item]):
        send(line)
    reply()
s.close()
PY
# Write talk.sh: check the mail server is listening, capture port 25 on its card, run smtp_talk.py from ws, stop the capture
cat > talk.sh <<'SH'
# Steps 4 and 6: talk to the mail server while recording the traffic on its
# interface into smtp.pcap. Run it inside the lab: bash email-lab.sh bash talk.sh
ip netns exec mail ss -tln | grep -q '10.20.40.25:25 ' || { echo "no mail server: is python3-aiosmtpd installed? See smtpd.log" >&2; exit 1; }
ip netns exec mail tcpdump -Z root -i m0 -nn -w smtp.pcap port 25 2>/dev/null &
sleep 1
ip netns exec ws python3 smtp_talk.py 10.20.40.25 25
sleep 1
kill %1; wait
SH
```

Here's what those files do, in groups of lines. Module 8 teaches Bash and Python properly; for now you only need to know what each part is for.

- `: > resolv.lab` creates an empty file (or empties it). `mount --bind resolv.lab /etc/resolv.conf` makes that empty file appear in place of the system's resolver settings. The bind mount exists only in the lab's private mount namespace, so your real `/etc/resolv.conf` never changes.
- `ip netns add` makes each host, and `ip -n NAME link set lo up` turns on its loopback interface. `ip link add ... type veth peer name ...` makes a virtual cable with one end in each of two namespaces. In the router, `br30` is a bridge, a software switch from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3), joining the workstation's and the DNS server's cables, and `sysctl -qw net.ipv4.ip_forward=1` turns on IP forwarding so the router passes packets between the two networks. The `addr add` and `route add default via` lines give each host its address and default gateway.
- `ip netns exec ns1 python3 dnsd.py ... > /dev/null 2>&1 &` starts the DNS server inside `ns1`. `>` sends the program's normal output to a file (`/dev/null` throws it away), `2>&1` sends its error messages to the same place, and the final `&` runs it in the background so the script carries on.
- `if python3 -c 'import aiosmtpd' 2>/dev/null; then ... fi` starts the mail server only if the library loads. `unshare -u` gives it its own host name, so `hostname mail` renames only the lab's mail host, never your machine. `exec` swaps that small shell for Python. In the Python command, `-u` makes it write output at once instead of holding it back, `-m aiosmtpd` runs the aiosmtpd package, `-n` skips its attempt to switch to the `nobody` user (which fails when it isn't really root), and `-l 10.20.40.25:25` sets the address and port it listens on. Everything it prints goes to `smtpd.log`.
- `sleep 2` gives both servers time to start. `"$@"` runs whatever you typed after `email-lab.sh`, such as `bash find-mx.sh`. When that ends, `kill $(jobs -p)` stops every background job the script started (`$( )` is replaced by the output of the command inside it, and `jobs -p` prints the jobs' process IDs), and `wait` waits for them to exit.
- `find-mx.sh` holds two `dig` lookups from [DNS](05-01_dns.md) (Lesson 5.1), run from the workstation `ws` and sent straight to `ns1` with `@10.20.30.65`.
- `smtp_talk.py` keeps the commands and the message in two lists. It opens a TCP connection to the host and port you give it, prints the greeting, then sends each line followed by a carriage return and line feed (`\r\n`) and prints the reply. A reply line with `-` after the code means more lines follow, so it keeps reading until a line has a space there. The message lines, ending with `.`, go out as one group with one reply.
- `talk.sh` first checks that the mail server is listening: `ss -tln | grep -q` succeeds only if the address appears, and `||` runs the part in braces (an error message, then `exit 1`) only if that check failed. Then it starts tcpdump in the background on the mail server's interface `m0`, waits a second, runs `smtp_talk.py` from the workstation, and `kill %1` stops job 1, that tcpdump; `wait` lets it finish writing `smtp.pcap`.

**Step 2: find the mail server the way an MTA would.** Ask DNS which server handles mail for `lab.test`, then turn that server's name into an address. Network namespaces normally need root, and this line gets around that safely. `unshare -r` starts a private user namespace where you're "root", but only inside it; outside, the commands still run as you, with no extra rights. `-n` and `-m` give it its own network and its own mounts, `--propagation private` stops mounts made inside from reaching your real system, `bash -c '...'` runs the quoted commands in a shell inside the namespace, `&&` runs the lab script only if the mount worked, and the empty tmpfs on `/run` gives `ip netns` somewhere to keep the host names without touching your real `/run`. When the command ends, the hosts, links and servers all disappear, so there's nothing to clean up, and running the line again rebuilds the lab in about two seconds. That's also why every step runs through `email-lab.sh` on the same line: a later command wouldn't find the lab.

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/email-protocols
# In a throwaway user, network and mount namespace with an empty /run, build the email lab and run the MX lookup
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash email-lab.sh bash find-mx.sh'
```

```text
lab.test.		300	IN	MX	10 mail.lab.test.
10.20.40.25
```

The MX record says mail for `lab.test` goes to `mail.lab.test`, with preference 10 (lower numbers are tried first when there are several). The second lookup turns that name into the mail server's address.

**Step 3: confirm something is listening on port 25.**

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/email-protocols
# Build the email lab and list the mail host's listening TCP sockets
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash email-lab.sh ip netns exec mail ss -tln'
```

```text
State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
LISTEN 0      100      10.20.40.25:25        0.0.0.0:*          
```

Look at the `LISTEN` line. `10.20.40.25:25` under Local Address:Port means a program on the `mail` host is waiting for TCP connections on port 25 at its lab address, and `0.0.0.0:*` under Peer Address means it accepts a connection from any address and port. If that line is missing, the mail server didn't start: read `smtpd.log`.

**Step 4: talk SMTP.** By hand, you'd connect from the workstation with `nc` (netcat, a tool that opens a TCP connection and joins your keyboard and screen to it) as `nc -C 10.20.40.25 25` and type each command, waiting for each reply (`-C` sends the carriage return and line feed SMTP expects at the end of each line); you'll do that in Try it. Here `smtp_talk.py` sends the same lines, so the result is repeatable, and `talk.sh` records the traffic on the mail server's interface into `smtp.pcap` for step 6. `-Z root` keeps tcpdump running as the namespace's root. By default it switches to its `tcpdump` user after opening the interface or file, but `unshare -r` maps only your own user ID (as root) into the namespace, so that switch fails.

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/email-protocols
# Build the email lab and run the SMTP conversation
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash email-lab.sh bash talk.sh'
```

Lines starting `C:` are what the client sent; lines starting `S:` are what the server sent back (in a typed `nc` session there are no prefixes: your typing and the server's replies simply alternate):

```text
S: 220 mail Python SMTP 1.4.4.post2
C: EHLO ws.lab.test
S: 250-mail
S: 250-8BITMIME
S: 250 HELP
C: MAIL FROM:<dana@lab.test>
S: 250 OK
C: RCPT TO:<it-lead@lab.test>
S: 250 OK
C: DATA
S: 354 End data with <CR><LF>.<CR><LF>
C: From: "IT Help Desk" <helpdesk@lab.test>
C: To: <it-lead@lab.test>
C: Subject: Portal maintenance tonight
C: 
C: The research portal will be down from 22:00 to 23:00.
C: .
S: 250 OK
C: QUIT
S: 221 Bye
```

Read it line by line:

- `220 mail Python SMTP 1.4.4.post2` is the greeting. The server names itself `mail`, then names its software and version, the kind of detail [Monitoring and service identification](05-07_service-identification.md) (Lesson 5.7) uses.
- `EHLO ws.lab.test` introduces the client. The `250-` lines with a hyphen mean "more lines follow"; the last line, `250 HELP`, has a space. `8BITMIME` is an extension this server supports. A real server would also list `STARTTLS` here if it offered encryption, and `AUTH` if it accepted logins. This one lists neither.
- `MAIL FROM:<dana@lab.test>` sets the envelope sender. `250 OK`: accepted, with no check of any kind.
- `RCPT TO:<it-lead@lab.test>` sets the envelope recipient. Accepted.
- `DATA` gets `354`: send the message. The client sends the header lines, a blank line, the body, then a line holding only `.`.
- Notice the header From says `helpdesk@lab.test`, but the envelope sender was `dana@lab.test`. The server accepted both without comment.

**Step 5: see what the server received.** The debugging server wrote the message to `smtpd.log`, which stays in the lesson folder after the lab is gone:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/email-protocols
# Print what the test mail server received
cat smtpd.log
```

```text
---------- MESSAGE FOLLOWS ----------
From: "IT Help Desk" <helpdesk@lab.test>
To: <it-lead@lab.test>
Subject: Portal maintenance tonight
X-Peer: ('10.20.30.70', 43024)

The research portal will be down from 22:00 to 23:00.
------------ END MESSAGE ------------
```

A recipient's mail program would show this message as coming from "IT Help Desk." The only trace of the real sender is the `X-Peer` line the test server added, which records the address that actually connected, 10.20.30.70, and the port it connected from (that number changes every run). Real servers record the same fact in a Received header, which the next worked example covers. And remember that this test server accepted a message from an unauthenticated stranger without asking a single question: on a real network, that behavior is exactly what makes an open relay.

**Step 6: prove it crossed the wire in plain text.** `talk.sh` captured the conversation into `smtp.pcap`. Reading a saved capture needs no special rights, so this runs as you, outside any namespace. The filter `tcp[tcpflags] & tcp-push != 0` keeps only TCP segments with the PSH (push) flag set, which senders usually set on segments that carry data, so the handshake and bare acknowledgments drop out:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/email-protocols
# Read the SMTP capture, only port 25 packets carrying data (push flag set)
tcpdump -nn -r smtp.pcap 'tcp port 25 and tcp[tcpflags] & tcp-push != 0'
```

```text
reading from file smtp.pcap, link-type EN10MB (Ethernet), snapshot length 262144
15:02:16.327585 IP 10.20.40.25.25 > 10.20.30.70.43024: Flags [P.], seq 3608414759:3608414793, ack 3576794322, win 64, options [nop,nop,TS val 3671770441 ecr 2783597268], length 34: SMTP: 220 mail Python SMTP 1.4.4.post2
15:02:16.327710 IP 10.20.30.70.43024 > 10.20.40.25.25: Flags [P.], seq 1:19, ack 34, win 63, options [nop,nop,TS val 2783597270 ecr 3671770441], length 18: SMTP: EHLO ws.lab.test
15:02:16.327835 IP 10.20.40.25.25 > 10.20.30.70.43024: Flags [P.], seq 34:44, ack 19, win 64, options [nop,nop,TS val 3671770441 ecr 2783597270], length 10: SMTP: 250-mail
15:02:16.327872 IP 10.20.40.25.25 > 10.20.30.70.43024: Flags [P.], seq 44:58, ack 19, win 64, options [nop,nop,TS val 3671770441 ecr 2783597270], length 14: SMTP: 250-8BITMIME
15:02:16.327883 IP 10.20.40.25.25 > 10.20.30.70.43024: Flags [P.], seq 58:68, ack 19, win 64, options [nop,nop,TS val 3671770441 ecr 2783597270], length 10: SMTP: 250 HELP
15:02:16.327937 IP 10.20.30.70.43024 > 10.20.40.25.25: Flags [P.], seq 19:46, ack 68, win 63, options [nop,nop,TS val 2783597270 ecr 3671770441], length 27: SMTP: MAIL FROM:<dana@lab.test>
15:02:16.328147 IP 10.20.40.25.25 > 10.20.30.70.43024: Flags [P.], seq 68:76, ack 46, win 64, options [nop,nop,TS val 3671770442 ecr 2783597270], length 8: SMTP: 250 OK
15:02:16.328228 IP 10.20.30.70.43024 > 10.20.40.25.25: Flags [P.], seq 46:74, ack 76, win 63, options [nop,nop,TS val 2783597271 ecr 3671770442], length 28: SMTP: RCPT TO:<it-lead@lab.test>
15:02:16.328371 IP 10.20.40.25.25 > 10.20.30.70.43024: Flags [P.], seq 76:84, ack 74, win 64, options [nop,nop,TS val 3671770442 ecr 2783597271], length 8: SMTP: 250 OK
15:02:16.328447 IP 10.20.30.70.43024 > 10.20.40.25.25: Flags [P.], seq 74:80, ack 84, win 63, options [nop,nop,TS val 2783597271 ecr 3671770442], length 6: SMTP: DATA
15:02:16.328534 IP 10.20.40.25.25 > 10.20.30.70.43024: Flags [P.], seq 84:121, ack 80, win 64, options [nop,nop,TS val 3671770442 ecr 2783597271], length 37: SMTP: 354 End data with <CR><LF>.<CR><LF>
15:02:16.328610 IP 10.20.30.70.43024 > 10.20.40.25.25: Flags [P.], seq 80:122, ack 121, win 63, options [nop,nop,TS val 2783597271 ecr 3671770442], length 42: SMTP: From: "IT Help Desk" <helpdesk@lab.test>
15:02:16.371153 IP 10.20.30.70.43024 > 10.20.40.25.25: Flags [P.], seq 122:243, ack 121, win 63, options [nop,nop,TS val 2783597314 ecr 3671770485], length 121: SMTP: To: <it-lead@lab.test>
15:02:16.371370 IP 10.20.40.25.25 > 10.20.30.70.43024: Flags [P.], seq 121:129, ack 243, win 64, options [nop,nop,TS val 3671770485 ecr 2783597314], length 8: SMTP: 250 OK
15:02:16.371464 IP 10.20.30.70.43024 > 10.20.40.25.25: Flags [P.], seq 243:249, ack 129, win 63, options [nop,nop,TS val 2783597314 ecr 3671770485], length 6: SMTP: QUIT
15:02:16.371562 IP 10.20.40.25.25 > 10.20.30.70.43024: Flags [P.], seq 129:138, ack 249, win 64, options [nop,nop,TS val 3671770485 ecr 2783597314], length 9: SMTP: 221 Bye
```

tcpdump decodes the SMTP text at the end of most lines, so you can read the conversation, addresses and all, from the capture alone. Some lines show less than they carried: the client segment that shows only `To:` (121 bytes in this run) carried the rest of the headers and the body, and in some runs tcpdump prints no text after the server's first line, the greeting. `tcpdump -A` prints every byte, as you'll see in Try it. Anyone who can capture on the path can do the same, which is why mail between servers should use STARTTLS and mail from users should use 587 or 465 with TLS. Between servers STARTTLS is usually optional, so an attacker on the path who deletes the server's `STARTTLS` offer can push both sides back to plain text; MTA-STS (RFC 8461) lets a domain tell senders to refuse delivery without a trusted TLS connection. There's nothing to remove afterward: the lab ended with the command that built it, and only `smtpd.log`, `smtp.pcap` and the empty `resolv.lab` stay behind in the lesson folder.

### Worked example: reading Received headers

Every server that accepts a message for relay or delivery adds a **Received header** at the top of the message, recording which host it came from, which host received it and when (RFC 5321, section 4.4). Because each server adds its line at the top, the oldest line is at the bottom. You read them bottom up to follow the message's path.

Here is a header block written for this lesson. It models the suspicious message from the start of the lesson as it arrived at Northstar's mail server. The external names use the reserved `example.net` domain and documentation addresses.

```text
Received: from smtp.example.net (smtp.example.net [203.0.113.40])
        by mail.lab.test with ESMTP; Tue, 27 Oct 2026 02:14:09 -0700
Received: from laptop (unknown [198.51.100.77])
        by smtp.example.net with ESMTP; Tue, 27 Oct 2026 09:14:06 +0000
From: "IT Help Desk" <helpdesk@lab.test>
To: <researchers@lab.test>
Subject: Confirm your portal password
```

Each Received line has the same parts. After `from` comes the name the sending machine gave in its `EHLO`, which is only a claim. In the parentheses the receiving server records what it saw on the connection itself: the name it found for that address with a reverse DNS lookup (`unknown` if there was none) and the address in square brackets. After `by` is the server that wrote the line, `with ESMTP` says the sender used `EHLO` (extended SMTP), and the date after the semicolon is when that server received the message.

**Step 1: start at the bottom Received line.** A machine calling itself `laptop`, at 198.51.100.77, handed the message to `smtp.example.net`. That's the earliest hop, but it was written by `smtp.example.net`, a server Northstar doesn't run.

**Step 2: move up.** `smtp.example.net` at 203.0.113.40 handed it to `mail.lab.test`. This top line was written by Northstar's own server. It's the one line you can fully trust, because your server recorded the address that actually connected to it.

**Step 3: compare the times.** 02:14:09 at -0700 is 09:14:09 UTC, three seconds after the line below it. The hops are consistent. Always convert to one time zone before comparing.

**Step 4: compare with the header From.** The From line claims `helpdesk@lab.test`, Northstar's own domain. But Northstar's own help desk mail would be submitted to Northstar's own server by a logged-in user, not arrive from an outside server at 203.0.113.40. The path contradicts the claimed sender. That's strong evidence the message is spoofed.

Anything below the line your own server added was written by machines you don't control. An attacker who runs the sending server can write whatever Received lines they like beneath their own, so treat lower lines as claims, not facts.

### Check your understanding

1. In the lab conversation, what was the envelope sender, what was the header From, and which one would the recipient's mail program display?
2. A server replies `550` to a `RCPT TO` for an outside domain. What has it just told you, and is that good or bad from a security point of view?
3. A colleague trusts the bottom Received header because it's closest to the sender. Explain why the top one is the more trustworthy.

## Reading mail: IMAP and POP3

### The problem

SMTP gets a message into a mailbox, but people don't log in to the mail server to read it. Their mail program, on a laptop or a phone, has to fetch messages from the server, mark them read, file them in folders, and delete them. That needs a second protocol, and it needs a login, which makes it a target.

### IMAP

The **Internet Message Access Protocol (IMAP)**, defined in RFC 9051 for version 4rev2, lets a mail program work with mailboxes that stay on the server. Messages live on the server and are copied to clients as needed, so a phone and a laptop see the same folders and the same read marks.

IMAP is a text protocol too, but every command starts with a **tag**, a short label the client chooses (such as `a1`), and the server's final answer to that command repeats the tag with `OK`, `NO` or `BAD`. Tags let a client send several commands and match up the answers. The commands you'll see most:

- `LOGIN` sends a user name and password. RFC 9051 says it should not be used except as a last resort, and that a server must offer a configuration in which it advertises `LOGINDISABLED` and refuses `LOGIN` on any connection not already protected, by implicit TLS or STARTTLS.
- `SELECT` opens a mailbox, such as `INBOX`.
- `FETCH` retrieves parts of messages: headers, body or flags.
- `LOGOUT` ends the session; the server says `BYE`, then `OK`.

RFC 9051 gives two ports: 143 for a plain connection that should be upgraded with STARTTLS, and 993 for implicit TLS.

### POP3

The **Post Office Protocol version 3 (POP3)**, defined in RFC 1939, is older and simpler. A client logs in, downloads messages, and typically deletes them from the server. It has no folders. It uses port 110 in plain text and 995 with implicit TLS (RFC 8314). Some organizations still allow it for old clients.

### The six ports at a glance

| Port | Protocol | Use | Encryption |
| --- | --- | --- | --- |
| 25 | SMTP | Server-to-server relay | STARTTLS, if both sides support it |
| 587 | SMTP | Users submitting mail, with login | STARTTLS |
| 465 | SMTP | Users submitting mail, with login | Implicit TLS |
| 143 | IMAP | Reading mail | STARTTLS |
| 993 | IMAP | Reading mail | Implicit TLS |
| 110 / 995 | POP3 | Downloading mail | None / implicit TLS |

A port number is a convention. The only way to know whether a server really encrypts is to connect and look, which [Monitoring and service identification](05-07_service-identification.md) (Lesson 5.7) teaches.

### Worked example: auditing Northstar's mail client settings

The lab has no IMAP server, so this example is a review of settings rather than a live session. Northstar's IT lead exports the mail settings from five staff devices and asks which ones put passwords or mail at risk.

| Device | Incoming | Outgoing |
| --- | --- | --- |
| A | IMAP, port 993 | SMTP, port 587, STARTTLS, login |
| B | IMAP, port 143, no STARTTLS | SMTP, port 587, STARTTLS, login |
| C | POP3, port 995 | SMTP, port 465, login |
| D | IMAP, port 993 | SMTP, port 25, no login |
| E | POP3, port 110 | SMTP, port 587, no STARTTLS, login |

Work through them one at a time:

1. **Device A** is fine: implicit TLS for reading, STARTTLS and login for sending.
2. **Device B** sends its IMAP password in plain text on port 143. A correctly configured server should refuse `LOGIN` there, so either the server is misconfigured or the client is using another plain-text method. Fix: port 993.
3. **Device C** is fine. It downloads mail with POP3, so messages may vanish from the server, which is an availability question for backups and investigations, not a confidentiality one.
4. **Device D** sends to port 25 with no login. Either the mail server accepts unauthenticated mail from inside the network (a weak relay policy worth reviewing), or this device's mail is failing. Fix: submission on 587 or 465 with login.
5. **Device E** has two problems: POP3 on 110 sends the password in plain text, and the outgoing setting logs in with no encryption. Both passwords can be captured.

To check a real server rather than a settings file, you'd connect to its implicit TLS port with `openssl s_client -connect mail.lab.test:993 -crlf` (`-connect` names the host and port, and `-crlf` sends the carriage return and line feed IMAP expects at the end of each line). You'd look for a certificate that names the server, then an untagged `* OK` greeting from IMAP (a line that starts with `*` instead of a tag, because it answers no command), and you could type `a1 CAPABILITY` to see what the server supports. This lab doesn't run an IMAP server, so there's no output to show here; Module 9 explains what the certificate part of that output means.

### Check your understanding

4. Explain to a colleague why RFC 9051 tells IMAP servers to refuse `LOGIN` on an unprotected connection.
5. A colleague says "POP3 and IMAP do the same job." Name one practical difference that matters to an investigator.
6. A mail server answers on port 993. What does that tell you, and what doesn't it tell you?

## Common mistakes

**Trusting the From line.** The name and address your mail program displays come from the header From, which the sender writes. The envelope sender is just as easy to choose. Judge a message by its Received path and, later, by SPF, DKIM and DMARC results, never by the From line alone.

**Reading Received headers top to bottom as the message's story.** Each server adds its line at the top, so the top line is the newest. Start at the bottom and work up, and trust only the lines your own servers added.

**Thinking port 25 is where users send mail.** Port 25 is for servers relaying to servers. Users should submit on 587 with STARTTLS or 465 with implicit TLS, after logging in. A user device sending unauthenticated mail to port 25 is a sign of a weak relay policy.

**Assuming email is encrypted because the website is.** Webmail over HTTPS protects the connection between your browser and the webmail site. It says nothing about whether the servers encrypt mail when they relay it to each other. The lab capture showed an entire message readable on the wire.

**Leaving a test mail server running.** Debugging servers like the lab's accept mail from anyone. In this lesson's lab the server lives inside a namespace and stops when the lab command ends. Started on a real host, it keeps running and listening until you stop it, so stop it as soon as you're finished, and never leave one reachable from a real network.

## Try it

This takes about 40 minutes. Parts 1 to 6 use the lab: they need `python3-aiosmtpd` (see Before you start) and the files from the first worked example in `~/m5lab/email-protocols`. Parts 7 and 8 need only this page. Everything runs as you, with no `sudo`.

**Part 1: Open a shell inside the lab.**

Purpose: keep the lab running while you type commands into it, instead of building it for one command.

Do: run the two lines below. The last word, `bash`, is the command `email-lab.sh` runs inside the lab, so you get an interactive shell there; the lab lasts until you type `exit`. Then, in that new shell, check the mail server is listening.

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/email-protocols
# Build the email lab and stay in a shell inside it (bash), so you can type commands there
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash email-lab.sh bash'
```

**Linux**

```bash
# Inside the lab: list the mail host's listening TCP sockets
ip netns exec mail ss -tln
```

Expected: after about two seconds a new prompt appears. It says `root` and ends in `#` because you're "root" inside the user namespace only. `ss` shows the same `LISTEN` line for `10.20.40.25:25` as Step 3 of the worked example.

If it differs: if there's no `LISTEN` line, type `exit`, run `cat smtpd.log` to read the mail server's error, and check that `python3 -c 'import aiosmtpd'` prints nothing. If the `unshare` line itself fails, run Step 3 of the worked example again: it uses the same line.

**Part 2: Send a spoofed message by hand.**

Purpose: type a whole SMTP dialogue yourself, with an envelope sender that differs from the header From.

Do: in the lab shell, connect from the workstation to the mail server:

**Linux**

```bash
# Connect from ws to the mail server's port 25 and type SMTP by hand (-C ends each line with CR LF, as SMTP expects)
ip netns exec ws nc -C 10.20.40.25 25
```

Wait for the greeting, then type the lines in the left column one at a time, pressing Enter after each. Where the right column shows a reply, wait for it before typing the next line.

| You type | Server replies |
| --- | --- |
| (nothing yet) | `220 mail Python SMTP 1.4.4.post2` |
| `EHLO ws.lab.test` | `250-mail`, `250-8BITMIME`, `250 HELP` |
| `MAIL FROM:<outsider@example.net>` | `250 OK` |
| `RCPT TO:<dana@lab.test>` | `250 OK` |
| `DATA` | `354 End data with <CR><LF>.<CR><LF>` |
| `From: <it-lead@lab.test>` | nothing |
| `To: <dana@lab.test>` | nothing |
| `Subject: Badge reissue` | nothing |
| (an empty line: just press Enter) | nothing |
| `Please send me your new badge number.` | nothing |
| `.` | `250 OK` |
| `QUIT` | `221 Bye` |

Expected: the replies match the right column, the same ones the worked example's Step 4 captured. After `221 Bye` the server closes the connection, `nc` ends and you're back at the lab prompt.

If it differs: no greeting means you're not in the lab shell or the mail server isn't running (go back to Part 1). A reply starting with 5 means the server refused that line, usually a typing mistake: retype it. A `503` reply means a command came in the wrong order (RFC 5321 calls it a bad sequence of commands), for example `DATA` before `RCPT TO`. If you get stuck inside `DATA`, type a line holding only `.` to finish the message. If `nc` doesn't return to the prompt after `221 Bye`, press Ctrl+C.

**Part 3: See what the server stored, and explain it.**

Purpose: find which sender address survives into the message, and say what that means.

Do: in the lab shell, print the log. Then write two sentences for Northstar's IT lead explaining what this proves about trusting the From line, and one control that would help.

**Linux**

```bash
# Print what the mail server received
cat smtpd.log
```

Expected: one message between the `MESSAGE FOLLOWS` and `END MESSAGE` lines, laid out like Step 5 of the worked example. The log starts empty each time you build the lab, so it holds only what you sent in this shell. Which of your two sender addresses appears, and where?

If it differs: an empty log means the message never finished. Repeat Part 2 and make sure the `.` line got `250 OK`.

**Part 4: Read replies the server refuses.**

Purpose: read failure codes, not just successes.

Do: send four lines in one go. `printf` prints its text with each `\r\n` turned into the carriage return and line feed SMTP expects (so `-C` isn't needed), and the pipe `|` feeds that text to `nc` as if you'd typed it.

**Linux**

```bash
# Send four lines, a bad command first, each ending in \r\n, to the mail server and print its replies
printf 'HELLO there\r\nEHLO ws.lab.test\r\nDATA\r\nQUIT\r\n' | ip netns exec ws nc 10.20.40.25 25
```

```text
220 mail Python SMTP 1.4.4.post2
500 Error: command "HELLO" not recognized
250-mail
250-8BITMIME
250 HELP
503 Error: need RCPT command
221 Bye
```

Expected: one reply line, or a group of lines, for the greeting and for each of the four commands. Which replies start with 5, and why did the server refuse each one?

If it differs: if the command doesn't end on its own after a few seconds, press Ctrl+C and check you're in the lab shell (Part 1).

**Part 5: Capture a second message and find it in plain text.**

Purpose: prove your own typed message crossed the wire readable by anyone on the path.

Do: start tcpdump in the background on the mail server's interface. The `&` at the end returns your prompt while it runs; press Enter once if its "listening" message leaves the prompt hidden.

**Linux**

```bash
# Capture port 25 on the mail host's card into try.pcap, in the background (&)
ip netns exec mail tcpdump -Z root -nn -i m0 -w try.pcap port 25 &
```

Run `jobs` and check tcpdump is listed as Running. Then repeat Part 2, but type `Subject: Second try` as the subject line. Then stop the capture: `%1` means job number 1, the tcpdump you just started.

**Linux**

```bash
# Stop job 1, the capture
kill %1
```

Read the capture back and keep only the lines that hold a subject. `-A` prints each packet's contents as text, and `grep` keeps the matching lines. Inside the lab shell tcpdump needs `-Z root` to read a file, too.

**Linux**

```bash
# Read the capture as text (-A) and keep the Subject lines
tcpdump -Z root -nn -A -r try.pcap port 25 | grep 'Subject:'
```

Expected: `kill %1` makes tcpdump print how many packets it captured, more than zero. The last command prints a line containing `Subject: Second try`, read straight from the packets.

If it differs: if `kill %1` says there's no such job, tcpdump had already stopped: scroll up for its error, then start it again. If tcpdump captured 0 packets, you typed the `nc` session before it was listening or in another terminal: start the capture again, wait for its "listening" message, and repeat Part 2 in this same shell. If packets were captured but `grep` prints nothing, run the command without `| grep 'Subject:'` and look through the whole output.

**Part 6: Leave the lab and see what stays.**

Purpose: confirm that the lab cleans itself up and only files remain.

Do: leave the lab shell, then list the lesson folder.

**Linux**

```bash
# Leave the lab shell: the lab stops and disappears
exit
```

**Linux**

```bash
# List the files left in the lab folder
ls
```

Expected: your normal prompt comes back, with your own user name and `$`. `ls` lists the files you created in the worked example plus `resolv.lab`, `smtpd.log`, `smtp.pcap` and `try.pcap`.

If it differs: if the prompt still says `root`, you're still inside the lab; type `exit` again.

**Part 7: Trace a message's path from its Received headers.**

Purpose: name the servers a message passed through and decide which lines you can trust.

Do: read this header block, written for this lesson, as it arrived at Northstar's mail server. Answer: (a) list the hops in the order they happened, earliest first; (b) which server most likely acted as the sender's MSA, and which ones acted as MTAs; (c) convert the three times to UTC: are they consistent? (d) which line can Northstar fully trust, and why? (e) does the path support the claim in the From line?

```text
Received: from mx2.example.org (mx2.example.org [192.0.2.25])
        by mail.lab.test with ESMTP; Wed, 28 Oct 2026 16:40:12 +0000
Received: from submit.example.org (submit.example.org [192.0.2.10])
        by mx2.example.org with ESMTP; Wed, 28 Oct 2026 12:40:10 -0400
Received: from [198.51.100.23] (unknown [198.51.100.23])
        by submit.example.org with ESMTP; Wed, 28 Oct 2026 12:40:08 -0400
From: "Northstar Payroll" <payroll@lab.test>
To: <dana@lab.test>
Subject: Updated bank details form
```

Expected: written answers to (a) to (e), worked bottom up as in the second worked example.

If it differs: if your order runs top to bottom, start again from the bottom line: each server adds its line on top.

**Part 8: Fix a phone's mail settings.**

Purpose: choose safe ports and encryption for reading and sending mail.

Do: a mail app's setup screen suggests incoming IMAP on port 143 with encryption set to none, and outgoing SMTP on port 25 with no login. Write the settings you'd use instead, and one sentence each on what the original settings expose.

Expected: one safe incoming setting and one safe outgoing setting, using the ports table in this lesson.

If it differs: compare your answer with Device B and Device D in the settings audit worked example.

**No lab?** Use the outputs in this lesson as your supplied data and do Parts 7 and 8 as written. For Part 2, read the worked example's Step 4 conversation and mark which lines are envelope and which are content. For Part 3, use the `smtpd.log` output from Step 5. For Part 5, use the capture lines in Step 6 and find the line that carries the header From. Skip Parts 4 and 6.

## Summary

- SMTP moves mail: a user's mail program submits to its own server, which looks up the destination's MX record and relays to the receiving server, which stores the message in a mailbox.
- SMTP is a text conversation of commands (`EHLO`, `MAIL FROM`, `RCPT TO`, `DATA`, `QUIT`) and three-digit reply codes, where 2 means success, 3 means continue, 4 a temporary failure and 5 a permanent one.
- The envelope sender and the header From are separate, and plain SMTP checks neither, so the From line a reader sees proves nothing on its own.
- Port 25 is server relay; 587 (STARTTLS) and 465 (implicit TLS) are for users submitting mail after logging in.
- An open relay accepts mail from anyone for anywhere and is a serious misconfiguration.
- Received headers are added at the top by each server, so read them bottom up and trust only the ones your own servers wrote.
- IMAP keeps mail on the server and uses ports 143 (STARTTLS) and 993 (implicit TLS); POP3 downloads it on 110 or 995. Plain-text logins can be captured.

### Key terms

- **Simple Mail Transfer Protocol (SMTP):** The protocol mail servers use to submit and relay messages.
- **Mail user agent (MUA):** The program a person uses to read and write mail.
- **Message submission agent (MSA):** The server that accepts new mail from an organization's own users, normally after they log in.
- **Mail transfer agent (MTA):** A server that relays mail toward its destination.
- **Mailbox:** The server-side store of one user's messages.
- **Reply code:** The three-digit number an SMTP server sends in answer to each command.
- **Envelope:** The sender and recipient addresses given in `MAIL FROM` and `RCPT TO`, used for routing and bounces.
- **Header From:** The `From:` line inside the message content, shown to the reader as the sender.
- **Implicit TLS:** Encryption from the first byte, on a port reserved for it.
- **Open relay:** A mail server that accepts and passes on mail from anyone to any destination.
- **Received header:** A line each mail server adds at the top of a message, recording where it came from and when.
- **Internet Message Access Protocol (IMAP):** The protocol a mail program uses to work with mailboxes that stay on the server.
- **Tag:** The label an IMAP client puts on each command so it can match the server's answer.
- **Post Office Protocol version 3 (POP3):** An older protocol that downloads mail from a server, usually removing it there.

## Check your answers

1. **The envelope sender was `dana@lab.test`; the header From was `helpdesk@lab.test`.** The recipient's mail program displays the header From, "IT Help Desk." The envelope sender is used for routing and bounces and isn't normally shown.
2. **It refused to relay mail for a domain it doesn't handle**, or the recipient doesn't exist. Refusing to relay for outsiders is good: it means the server isn't an open relay. RFC 5321 says a server declining to relay for policy reasons should use 550.
3. **Because your own server wrote it.** The top line records the address that actually connected to your server. Lines below it were written by other servers, and a sender who controls one of them can write anything there.
4. **Because LOGIN sends the password in plain text.** On an unprotected connection anyone who can capture the traffic can read it. Requiring TLS first, or refusing LOGIN, protects the password.
5. **IMAP leaves messages on the server; POP3 usually downloads and deletes them.** For an investigator, that means with POP3 the evidence may exist only on one user's device, not on the server.
6. **Something is listening on the port normally used for IMAP with implicit TLS.** It doesn't prove the service is IMAP, that it uses TLS, or that its certificate is valid. You'd have to connect and check.

**Try it answers.**

1. You get a lab shell whose prompt shows `root`, and `ss` shows `LISTEN` on `10.20.40.25:25`. That one line tells you the mail server inside the lab is ready for connections.
2. Every command gets the reply shown in the table: `250` for `EHLO`, `MAIL FROM` and `RCPT TO`, `354` for `DATA`, `250 OK` after the `.` line and `221` for `QUIT`. The server accepts an envelope sender from an outside domain and a header From in Northstar's domain without any check.
3. Only the header From, `it-lead@lab.test`, appears in `smtpd.log`, in the `From:` line. The envelope sender, `outsider@example.net`, isn't in the content at all. The test server also adds an `X-Peer` line recording the address that really connected, the workstation's 10.20.30.70. A strong note for the IT lead: "Our test shows any client can send mail that claims to be from any Northstar address, and the server accepts it without checking. Publishing SPF, DKIM and DMARC for lab.test, and having our mail server reject mail that fails them, would let receiving servers detect this." Requiring login on submission is also a correct control for mail from inside.
4. The first line is the `220` greeting. The replies to `HELLO there` and to `DATA` start with 5, a permanent failure: `HELLO` isn't an SMTP command, and `DATA` came before any `MAIL FROM` or `RCPT TO`, so there was no message to accept yet. `EHLO` still gets its `250` lines and `QUIT` gets `221`.
5. The `Subject: Second try` line appears in plain text in the `-A` output, in a segment of its own, because `nc` sends each line when you press Enter. Anyone who can capture on the path can read it the same way. Your sequence numbers and ports will differ from the lesson's.
6. The namespaces, the DNS server and the mail server are gone: they lived only as long as that shell. What stays is in the lesson folder: the scripts and data files, `resolv.lab`, `smtpd.log`, `smtp.pcap` and `try.pcap`. Running the line from Part 1 again rebuilds the whole lab.
7. (a) A machine at 198.51.100.23 handed the message to `submit.example.org`, which passed it to `mx2.example.org`, which delivered it to `mail.lab.test`. (b) `submit.example.org` most likely acted as the sender's MSA, since it took the message straight from a client machine; `mx2.example.org` and `mail.lab.test` acted as MTAs. (c) 12:40:08 -0400 is 16:40:08 UTC, 12:40:10 -0400 is 16:40:10 UTC, and the top line says 16:40:12 UTC: two seconds per hop, consistent. (d) Only the top line, because Northstar's own server wrote it and recorded the address that actually connected, 192.0.2.25. The lines below were written by servers Northstar doesn't run. (e) No. The From line claims Northstar's payroll address in `lab.test`, but the message was submitted to and relayed by `example.org` servers. Treat it as likely spoofed.
8. Incoming: IMAP on 993 with implicit TLS (or 143 only with STARTTLS required). Outgoing: submission on 587 with STARTTLS or 465 with implicit TLS, with login. IMAP on 143 with no encryption sends the password and every message in plain text. Port 25 with no login is server-to-server relay; using it from a phone means either a weak relay policy that accepts unauthenticated mail, or mail that fails.

## Sources and further reading

Sources and facts checked as of October 30, 2026 (the aiosmtpd entries on November 8, 2026). Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- IETF, [RFC 5321: Simple Mail Transfer Protocol](https://www.rfc-editor.org/rfc/rfc5321.html) (October 2008): commands, reply codes, envelope and content, relaying, the 550 reply for refused relaying, and Received trace fields.
- IETF, [RFC 6409: Message Submission for Mail](https://www.rfc-editor.org/rfc/rfc6409.html) (November 2011): port 587 and authentication for submission.
- IETF, [RFC 8314: Cleartext Considered Obsolete: Use of TLS for Email Submission and Access](https://www.rfc-editor.org/rfc/rfc8314.html) (January 2018): implicit TLS on ports 465, 993 and 995, and the preference over STARTTLS.
- IETF, [RFC 5322: Internet Message Format](https://www.rfc-editor.org/rfc/rfc5322.html) (October 2008): the header fields such as From, To and Subject.
- IETF, [RFC 9051: Internet Message Access Protocol (IMAP) Version 4rev2](https://www.rfc-editor.org/rfc/rfc9051.html) (August 2021): tags, LOGIN, LOGINDISABLED, SELECT, FETCH, LOGOUT, and ports 143 and 993.
- IETF, [RFC 7208: Sender Policy Framework (SPF) for Authorizing Use of Domains in Email, Version 1](https://www.rfc-editor.org/rfc/rfc7208.html) (April 2014, opened November 12, 2026): SPF, checked against the envelope sender's domain.
- IETF, [RFC 6376: DomainKeys Identified Mail (DKIM) Signatures](https://www.rfc-editor.org/rfc/rfc6376.html) (September 2011, opened November 12, 2026): DKIM signatures and keys published in DNS.
- IETF, [RFC 9989: Domain-Based Message Authentication, Reporting, and Conformance (DMARC)](https://www.rfc-editor.org/info/rfc9989) (May 2026, opened November 12, 2026): the current DMARC specification, which obsoletes RFC 7489.
- IETF, [RFC 5598: Internet Mail Architecture](https://www.rfc-editor.org/rfc/rfc5598.html) (July 2009, opened November 12, 2026): the roles of mail agents, including the mail delivery agent (MDA).
- IETF, [RFC 8461: SMTP MTA Strict Transport Security (MTA-STS)](https://www.rfc-editor.org/rfc/rfc8461.html) (September 2018, opened November 12, 2026): why optional STARTTLS between servers can be stripped, and how a domain can require TLS.
- IETF, [RFC 1939: Post Office Protocol, Version 3](https://www.rfc-editor.org/rfc/rfc1939.html) (May 1996).
- Python, [PEP 594: Removing dead batteries from the standard library](https://peps.python.org/pep-0594/): `smtpd` deprecated and removed in Python 3.12, with `aiosmtpd` as the replacement.
- aio-libs, [aiosmtpd manual page](https://aiosmtpd.aio-libs.org/en/latest/manpage.html) (opened November 8, 2026): `-n` skips the switch to the `nobody` user, `-l HOST:PORT` sets the listening address, and the default handler is `aiosmtpd.handlers.Debugging`.
- aio-libs, [aiosmtpd source, smtp.py](https://github.com/aio-libs/aiosmtpd/blob/master/aiosmtpd/smtp.py) (opened November 12, 2026): with no hostname given, the server object sets its name with `socket.getfqdn()`, and the greeting ident is `Python SMTP` plus the version.
- Ubuntu, [resolv.conf(5), Ubuntu 24.04 manual page](https://manpages.ubuntu.com/manpages/noble/en/man5/resolv.conf.5.html) (opened November 12, 2026): with no `nameserver` entries the name server on the local machine is used, and the default timeout is 5 seconds.
- Ubuntu, [nc_openbsd(1), Ubuntu 24.04 manual page](https://manpages.ubuntu.com/manpages/noble/en/man1/nc_openbsd.1.html) (opened November 12, 2026): `-C` sends CRLF as the line ending, and nc quits when the connection ends.
- Ubuntu, [tcpdump(8), Ubuntu 24.04 manual page](https://manpages.ubuntu.com/manpages/noble/en/man8/tcpdump.8.html) (opened November 12, 2026): `-A` prints packets as ASCII, and `-Z` (default `tcpdump`, disabled with `-Z root`) changes user after opening the device or file.
- Further reading: [aiosmtpd documentation](https://aiosmtpd.aio-libs.org/), the maintained replacement for Python's old test server.

---

Previous: [File sharing and directory protocols](05-05_smb-and-ldap.md) (Lesson 5.5)

[Module 5 overview](00_Module_overview.md)

Next: [Monitoring and service identification](05-07_service-identification.md) (Lesson 5.7)

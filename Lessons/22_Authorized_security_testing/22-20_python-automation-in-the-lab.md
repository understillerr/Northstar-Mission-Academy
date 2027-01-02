# Lesson 22.20: Python automation in the lab

Module 22: Authorized security testing · about 140 minutes · status: reviewed · facts checked 2026-12-08

## Why this matters

[Python sockets and what a defender sees](22-18_python-sockets-and-what-a-defender-sees.md) (Lesson 22.18) and [Raw packets and Scapy](22-19_raw-packets-and-scapy.md) (Lesson 22.19) worked at the level of sockets and packets. Most day-to-day automation sits higher up: logging in to a server and running a command, carrying a connection through SSH, walking a website's links, asking a web app for folder names or passwords from a list, and pulling records out of a memory image. Python has a well-known library for each: paramiko for SSH, requests with Beautiful Soup and lxml for the web, and Volatility 3 for memory.

Testers use these to save hours. Defenders need them for the same reason, and they need to know the marks each one leaves, because the scripts an intruder writes leave them too. In this lesson you run each tool against a server and an app the course builds in WSL2, read what the server's logs and a capture recorded, and finish on the defender's side with a Volatility 3 plugin that finds a process hidden from a list. At the end of Try it you write a program of your own: the guard that stops such a tool from leaving the agreed scope.

## Before you start

- Recall HTTP requests, status codes and headers, from [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3), and SSH keys, host keys and `known_hosts`, from [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4).
- Recall functions, exceptions and classes in Python, from [Python in depth: building a tested tool](../08_Scripting_automation_and_version_control/08-09_python-depth.md) (Lesson 8.9).
- Recall online guessing and account lockout, from [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2), and content discovery and word lists, from [Content discovery and fuzzing](../21_Web_and_API_security/21-19_content-discovery-and-fuzzing.md) (Lesson 21.19).
- Recall walking a process list against scanning for records, and [Memory forensics](../17_Digital_forensics/17-05_memory-forensics.md) (Lesson 17.5)'s model, from [Memory forensics](../17_Digital_forensics/17-05_memory-forensics.md) (Lesson 17.5).
- Recall why every test needs written permission and a scope, from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1).
- Recall local forwards, `PermitOpen` and what sshd logs at its default level, from [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15), and the namespace lab, `runuser` and `~/m22py-venv`, from [Python sockets and what a defender sees](22-18_python-sockets-and-what-a-defender-sees.md) (Lesson 22.18) and [Raw packets and Scapy](22-19_raw-packets-and-scapy.md) (Lesson 22.19).

Everything runs in your WSL2 Ubuntu 24.04 terminal. [Raw packets and Scapy](22-19_raw-packets-and-scapy.md) (Lesson 22.19) made `~/m22py-venv` with Scapy in it (if you skipped it, make it first with `python3 -m venv ~/m22py-venv`). This lesson adds five libraries to the same environment. It changes only your home folder and needs internet, but no sudo:

**Linux**

```
# Add the five pinned packages to the same virtual environment
~/m22py-venv/bin/pip install paramiko==5.1.0 requests==2.34.2 beautifulsoup4==4.15.0 lxml==6.2.1 volatility3==2.28.2
```

`openssh-server` must be installed with its own service off, as [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15) left it; this lab starts its own `sshd` inside a namespace and never touches the system's. Building the lab needs root, so those lines run through sudo, and sudo may ask for your password. The Python tools run as you.

**Work only on a system you administer, and in one sitting.** The blocks add three network namespaces, a lab account (`m22ssh`, with no password), a folder (`/opt/m22py`) and two servers. The namespaces have no route to your real network, and nothing is sent outside 10.66.50.0/24. The directory and sign-in testers run only against the course's own app, one request a second, and the sign-in tester stops at the lockout. If you have to stop in between, run the cleanup block, the last one in the third section, first. Pointing these scripts at a site or a server you don't own or have written permission to test is not a lab exercise.

The course ran every block on December 8, 2026, in WSL2 Ubuntu 24.04 (kernel 6.18.58.1-microsoft-standard-WSL2) from a fresh home folder, with Python 3.12.3, paramiko 5.1.0, requests 2.34.2, Beautiful Soup 4.15.0, lxml 6.2.1, Volatility 3 2.28.2, OpenSSH 9.6p1, tcpdump 4.99.4 and iproute2 6.1.0. Your machine picks random port numbers, process numbers and key fingerprints, so the blocks print those as `<port>`, `PORT`, `PID` and `KEY`; everything else should match.

## What you'll be able to do

- Log in over SSH with paramiko, check the server's host key, run one command and carry a connection through a forward of your own, and read what sshd and a capture record of each.
- Crawl a site with requests, Beautiful Soup and lxml, staying on one host and honoring robots.txt, and find the crawler in the site's log.
- Run a rate-limited directory tester and a sign-in tester that stops at a lockout, explain their limits, and read both in the app's log.
- Run a Volatility 3 plugin that scans a memory image, and explain how it reports what a list walk missed.
- Write a scope guard: a program that decides for each planned request whether the signed rules of engagement allow it.

## SSH from Python

### The problem

[SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15) drove `ssh` by hand. A script that has to log in to twenty servers, run the same check and collect the answers needs SSH as a library. What does such a library have to get right, and what does the server see of it?

### paramiko, host keys and channels

paramiko is a Python implementation of SSH. Its `SSHClient` class, in its own help's words, takes care of most aspects of authenticating and opening channels. Three choices matter for safety:

- **The host key check.** `load_host_keys` reads a `known_hosts` file, and `set_missing_host_key_policy` decides what happens to a server whose key isn't in it. A **host key policy** is that decision: `RejectPolicy` refuses the server, `AutoAddPolicy` accepts and saves any key, the trust-on-first-use habit [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4) warned about. The help says the default is to reject; the blocks write `RejectPolicy` out anyway, so nobody has to remember the default.
- **Which key logs in.** `connect` tries, in order, the key you pass, any key an SSH agent holds and any `id_*` key in `~/.ssh`. `key_filename` with `allow_agent=False` and `look_for_keys=False` makes it use your lab key and nothing else.
- **What runs.** `exec_command` runs one command and returns its standard input, output and error. Every command a script sends is a command run on that server.

Inside one SSH connection, every session, command and forward is an **SSH channel**: RFC 4254 says multiple channels are multiplexed into a single connection. A local forward is a channel of type `direct-tcpip`. The client sends it when a connection arrives at its forwarded port, naming the host and port to connect to, and the RFC says the receiving side must decide whether to allow the forwarding. Refusing it is reason code 1, `SSH_OPEN_ADMINISTRATIVELY_PROHIBITED`.

### Worked example: build the lab

The first block takes a list of what the lab will add (namespaces, the lab account, its two folders, and any Python program, sshd or tcpdump running) before it adds anything. Then it builds a smaller version of [Raw packets and Scapy](22-19_raw-packets-and-scapy.md) (Lesson 22.19)'s network: a switch (`m22-sw`) with two hosts, your workstation (`m22-ws`, 10.66.50.10) and a server (`m22-srv`, 10.66.50.20).

**Linux**

```bash
# Make this lesson's folder in your lab terminal and work in it
mkdir -p ~/m22lab/pytools && cd ~/m22lab/pytools
# Record what this lab will add, before it adds anything: namespaces, the lab account, its folders, and any Python, sshd or tcpdump running
{ ip netns list; getent passwd m22ssh; ls -d /opt/m22py /run/sshd; pgrep -a python; pgrep -a sshd; pgrep -a tcpdump; } > before.txt 2>/dev/null
# Make three network namespaces: a switch, your workstation (ws) and a server (srv)
for n in m22-sw m22-ws m22-srv; do sudo ip netns add $n; sudo ip -n $n link set lo up; done
# Keep IPv6 off in all three, so the captures hold only this lesson's traffic
for n in m22-sw m22-ws m22-srv; do sudo ip netns exec $n sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1; done
# The switch: a bridge called br0 in the switch's namespace
sudo ip -n m22-sw link add br0 type bridge && sudo ip -n m22-sw link set br0 up
# The workstation's cable: its end w0, the switch's end is port p-ws
sudo ip link add w0 netns m22-ws address 02:00:00:00:50:10 type veth peer name p-ws netns m22-sw
# The server's cable: s0, port p-srv
sudo ip link add s0 netns m22-srv address 02:00:00:00:50:20 type veth peer name p-srv netns m22-sw
# Plug both ports into the switch and bring them up
for p in p-ws p-srv; do sudo ip -n m22-sw link set $p master br0 up; done
# Give the workstation its address on 10.66.50.0/24 and bring its card up
sudo ip -n m22-ws addr add 10.66.50.10/24 dev w0 && sudo ip -n m22-ws link set w0 up
# The same for the server
sudo ip -n m22-srv addr add 10.66.50.20/24 dev s0 && sudo ip -n m22-srv link set s0 up
# Give the cables a second to come up
sleep 1
# The workstation pings the server once (-W 1: wait at most a second)
sudo ip netns exec m22-ws ping -c 1 -W 1 10.66.50.20 > /dev/null && echo "the server answers"
```

```text
the server answers
```

The next block makes the server's SSH server, as [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15) did, with three changes. The lab account, `m22ssh`, has a plain shell, `/bin/sh`, so a command can run, and still no password: `useradd` gives it none, so password login is impossible and your key is the only way in. `AllowTcpForwarding local` with `PermitOpen 127.0.0.1:8080` allows only local forwards, and only to the app the next block starts. And `LogLevel VERBOSE` is one step up from the default `INFO`; the `sshd_config(5)` manual lists the levels and warns that the DEBUG ones violate users' privacy. `-E` sends sshd's log to `/opt/m22py/sshd.log`.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/pytools
# Make the lab folder, owned by root: the app, sshd's files and the account's home all live here
sudo install -d -o root -g root -m 0755 /opt/m22py
# Make the lab account: its home is the lab folder (-d, not created: -M), a plain shell, and no password, so its password is locked
sudo useradd -M -d /opt/m22py -s /bin/sh m22ssh
# Make the server's host key: Ed25519, no passphrase (-N ""), quietly (-q)
sudo ssh-keygen -q -t ed25519 -N "" -C m22-srv -f /opt/m22py/host_key
# Make your own key pair for the lab account, the same way
ssh-keygen -q -t ed25519 -N "" -C m22ssh-lab -f py_key
# Install your public key as the only key the server accepts
sudo install -o root -g root -m 0644 py_key.pub /opt/m22py/authorized_keys
# Write the server's sshd_config: keys only, one account, local forwards only and only to the app, and VERBOSE logging
cat > sshd_config <<'CFG'
ListenAddress 10.66.50.20:22
HostKey /opt/m22py/host_key
PidFile /opt/m22py/sshd.pid
AuthorizedKeysFile /opt/m22py/authorized_keys
AllowUsers m22ssh
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
PermitTTY no
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding local
PermitOpen 127.0.0.1:8080
LogLevel VERBOSE
CFG
# Install it in the lab folder, owned by root
sudo install -o root -g root -m 0644 sshd_config /opt/m22py/sshd_config
# sshd needs this empty folder for its unprivileged child
sudo install -d -o root -g root -m 0755 /run/sshd
# Check the file, then start sshd in the server's namespace with its own log (-E)
sudo ip netns exec m22-srv /usr/sbin/sshd -t -f /opt/m22py/sshd_config && sudo ip netns exec m22-srv /usr/sbin/sshd -f /opt/m22py/sshd_config -E /opt/m22py/sshd.log
# Write known_hosts from the host key's public half, so your client checks the server instead of trusting it
echo "10.66.50.20 $(cut -d' ' -f1,2 /opt/m22py/host_key.pub)" > known_hosts
# Show what listens in the server's namespace, with the owning program
sudo ip netns exec m22-srv ss -tlnpH | awk '{print $4, $6}' | sed -E 's/,pid=[0-9]+,fd=[0-9]+//'
```

```text
10.66.50.20:22 users:(("sshd"))
```

One `sshd` listens on the server's address, port 22.

The third block writes the course's own web app, `labapp.py`, built on Python's `http.server`. It serves a few pages that link to each other, a robots.txt, two folders nothing links to (`/private/` and `/backup/`), a forbidden `/admin/` and a sign-in form for one account, `analyst`. After 5 failed sign-ins the app locks the account and refuses it, even with the right password. It overrides `log_message`, which the standard library's help says logs an arbitrary message, so it writes one line per request (the client's address, the request, the status and the `User-Agent` header the client sent) and one line per sign-in decision. It runs as `nobody` on every address of the server, port 8080. The block also writes `fetch.py`, which prints a page's status and first 60 characters.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/pytools
# Write labapp.py: the course's own small web app, with a robots.txt, an unlinked folder and a sign-in form that locks
cat > labapp.py <<'PY'
"""Northstar lab app for Lesson 22.20. A few linked pages, a robots.txt, two folders nothing links to, and a sign-in
form that locks an account after 5 failed tries. One log line per request and one per sign-in decision, on standard
output. usage: labapp.py ADDRESS PORT"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

PAGES = {
    '/': '<h1>Northstar lab app</h1><a href="/about.html">About</a> <a href="/docs/">Docs</a> <a href="/login">Sign in</a>',
    '/about.html': '<p>A course-built app.</p><a href="/">Home</a> <a href="/docs/start.html">Start here</a>',
    '/docs/': '<a href="start.html">Start</a> <a href="faq.html">FAQ</a> <a href="https://www.rfc-editor.org/rfc/rfc9309">RFC 9309</a>',
    '/docs/start.html': '<p>Start here.</p><a href="faq.html">FAQ</a> <a href="/private/notes.html">Team notes</a>',
    '/docs/faq.html': '<p>Questions.</p><a href="/docs/">Docs</a>',
    '/private/': '<p>Private folder: listed in robots.txt, not protected.</p>',
    '/private/notes.html': '<p>Team notes.</p>',
    '/backup/': '<p>Backup folder: linked from nowhere.</p>',
    '/login': '<form method="post" action="/login"><input name="user"><input name="password" type="password"></form>',
}
ROBOTS = 'User-agent: *\nDisallow: /private/\n'
USERS = {'analyst': 'Harbor-Lantern-62'}
LIMIT = 5
failures, locked = {}, set()


class App(BaseHTTPRequestHandler):
    def reply(self, code, body, ctype='text/html'):
        data = body.encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        # one line per request: who, what, the answer and the client's User-Agent header
        print('REQ %s "%s" %s ua="%s"' % (self.client_address[0], self.requestline, args[1], self.headers.get('User-Agent', '-')), flush=True)

    def do_GET(self):
        if self.path == '/robots.txt':
            self.reply(200, ROBOTS, 'text/plain')
        elif self.path == '/admin/':
            self.reply(403, '<p>Forbidden.</p>')
        elif self.path in PAGES:
            self.reply(200, PAGES[self.path])
        else:
            self.reply(404, '<p>Not found.</p>')

    def do_POST(self):
        if self.path != '/login':
            return self.reply(404, '<p>Not found.</p>')
        form = parse_qs(self.rfile.read(int(self.headers.get('Content-Length', 0))).decode())
        user, password, src = form.get('user', [''])[0], form.get('password', [''])[0], self.client_address[0]
        if user in locked:
            print('AUTH REFUSED user=%s from=%s (account locked)' % (user, src), flush=True)
            return self.reply(403, '<p>Account locked. Ask the help desk.</p>')
        if USERS.get(user) == password:
            failures[user] = 0
            print('AUTH OK user=%s from=%s' % (user, src), flush=True)
            return self.reply(200, '<p>Welcome.</p>')
        failures[user] = failures.get(user, 0) + 1
        print('AUTH FAIL user=%s from=%s failures=%d' % (user, src, failures[user]), flush=True)
        if failures[user] >= LIMIT:
            locked.add(user)
            print('AUTH LOCKOUT user=%s after %d failures' % (user, LIMIT), flush=True)
        self.reply(401, '<p>Wrong user name or password.</p>')


ThreadingHTTPServer((sys.argv[1], int(sys.argv[2])), App).serve_forever()
PY
# Write fetch.py: ask one address and print the status and the start of the page
cat > fetch.py <<'PY'
"""Fetch one URL and print the status code and the first 60 characters of the body. usage: fetch.py URL"""
import sys

import requests

r = requests.get(sys.argv[1], timeout=3)
print(r.status_code, r.text[:60])
PY
# Install the app in the lab folder, owned by root, so the account that runs it can't change it
sudo install -o root -g root -m 0644 labapp.py /opt/m22py/labapp.py
# Start it on the server as the account nobody, on every address of the server, port 8080; its log goes to app.log here
sudo ip netns exec m22-srv runuser -u nobody -- python3 -u /opt/m22py/labapp.py 0.0.0.0 8080 > app.log 2>&1 &
# Give it a second to start
sleep 1
# From the workstation, as you, ask the app's home page
sudo ip netns exec m22-ws runuser -u "$(id -un)" -- ~/m22py-venv/bin/python fetch.py http://10.66.50.20:8080/
# The app's log so far
cat app.log
```

```text
200 <h1>Northstar lab app</h1><a href="/about.html">About</a> <a
REQ 10.66.50.10 "GET / HTTP/1.1" 200 ua="python-requests/2.34.2"
```

The app answered, and its first log line already says something about the client: requests sends `python-requests/2.34.2` as its `User-Agent` unless you set another.

### Worked example: a command, and what the server saw

`ssh_run.py` logs in with your key, prints the two sides' version strings, runs `id -un; echo "$SSH_CONNECTION"` and prints the command's exit status. While it runs, a capture records port 22 on the server's card. tcpdump buffers packets for efficiency when it writes a file, and a capture stopped a moment after a short connection can end up empty: on this course's first run it did, with tcpdump reporting 2 packets received by the filter and 0 captured. `--immediate-mode`, which the `tcpdump(8)` manual describes as delivering packets as soon as they arrive, fixes that. Then the block reads sshd's log.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/pytools
# Write ssh_run.py: log in with your key, check the server's host key against known_hosts, run one command
cat > ssh_run.py <<'PY'
"""Run one fixed command on the lab server over SSH with paramiko. usage: ssh_run.py HOST USER KEY KNOWN_HOSTS"""
import sys

import paramiko

host, user, key, known = sys.argv[1:5]
client = paramiko.SSHClient()
# Trust only the host keys in the file; RejectPolicy refuses any server whose key isn't there
client.load_host_keys(known)
client.set_missing_host_key_policy(paramiko.RejectPolicy())
# Your key file only: no agent, no hunting through ~/.ssh for other keys
client.connect(host, username=user, key_filename=key, look_for_keys=False, allow_agent=False, timeout=5)
t = client.get_transport()
print('client version:', t.local_version)
print('server version:', t.remote_version)
stdin, stdout, stderr = client.exec_command('id -un; echo "$SSH_CONNECTION"')
print(stdout.read().decode(), end='')
print('exit status:', stdout.channel.recv_exit_status())
client.close()
PY
# Capture the SSH traffic on the server's card in the background, each packet written as it arrives (--immediate-mode), with $! saved
sudo ip netns exec m22-srv tcpdump -i s0 -nn -U --immediate-mode -Z "$(id -un)" -w ssh.pcap tcp port 22 > /dev/null 2>&1 & t=$!
# Give the capture a second to start
sleep 1
# From the workstation, as you: run ssh_run.py against the server; the random client port in the output is shown as <port>
sudo ip netns exec m22-ws runuser -u "$(id -un)" -- ~/m22py-venv/bin/python ssh_run.py 10.66.50.20 m22ssh py_key known_hosts | sed -E 's/10\.66\.50\.10 [0-9]+ /10.66.50.10 <port> /'
# Stop the capture and wait until it has written its last packet
sudo kill -INT $t; wait $t
# What a defender on the path reads before encryption starts: each side's version string, in the clear
tcpdump -nn -A -r ssh.pcap 2>/dev/null | grep -ao 'SSH-2\.0-[A-Za-z0-9_.-]*' | sort -u
# sshd's log at VERBOSE: the lines about the connection, the key and the session, with the time, process number, client port and key fingerprint cut off
sudo sed -E 's/^.*sshd\[[0-9]+\]: //; s/10\.66\.50\.10 port [0-9]+/10.66.50.10 port PORT/g; s/SHA256:[A-Za-z0-9+\/]+/SHA256:KEY/; s/pid [0-9]+/pid PID/' /opt/m22py/sshd.log | grep -E '^(Connection from|Accepted|Starting session|Close session)'
```

```text
client version: SSH-2.0-paramiko_5.1.0
server version: SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
m22ssh
10.66.50.10 <port> 10.66.50.20 22
exit status: 0
SSH-2.0-OpenSSH_9.6p1
SSH-2.0-paramiko_5.1.0
Connection from 10.66.50.10 port PORT on 10.66.50.20 port 22 rdomain ""
Accepted key ED25519 SHA256:KEY found at /opt/m22py/authorized_keys:1
Accepted publickey for m22ssh from 10.66.50.10 port PORT ssh2: ED25519 SHA256:KEY
Starting session: command for m22ssh from 10.66.50.10 port PORT id 0
Close session: user m22ssh from 10.66.50.10 port PORT id 0
```

What each side shows:

- **The client.** paramiko announced itself as `SSH-2.0-paramiko_5.1.0` and the server as `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20`. The command ran as `m22ssh`, and `SSH_CONNECTION` gave the client's address and port and the server's address and port. Exit status 0.
- **The capture.** Everything after the key exchange is encrypted, but each side's version string goes first, in the clear, so `tcpdump -A` found both. (The grep stops at a space, so the server's string is cut after `9.6p1`.) A library's name in that string is a mark a network sensor can match: the course's own tools say `paramiko`, and so do any intruder's scripts built on it, unless someone changes it.
- **sshd's log at VERBOSE.** The connection, the key that matched and the line of `authorized_keys` it came from, the login, and the session that ran a command and closed. The VERBOSE lines add the key's file and line, and `Starting session: command`, which says a command ran but not which one.

### Worked example: a forward built from channels

`fwd.py` is a local forward in a few dozen lines: it logs in, listens on the workstation's 127.0.0.1, and for each connection that arrives opens a `direct-tcpip` channel to a destination as the server sees it, then copies bytes both ways. It serves a fixed number of connections and exits. The block opens one forward to the app on the server's own loopback, 127.0.0.1:8080, which `PermitOpen` allows, and one to the server's loopback port 22, which it doesn't.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/pytools
# Write fwd.py: a local forward built with paramiko: listen on this machine, carry each connection through SSH
cat > fwd.py <<'PY'
"""A local forward with paramiko: listen on 127.0.0.1:LPORT and carry COUNT connections through the SSH session to
DEST:DPORT as the server sees it. usage: fwd.py HOST USER KEY KNOWN_HOSTS LPORT DEST DPORT COUNT"""
import select
import socket
import sys

import paramiko

host, user, key, known = sys.argv[1:5]
lport, dest, dport, count = int(sys.argv[5]), sys.argv[6], int(sys.argv[7]), int(sys.argv[8])
client = paramiko.SSHClient()
client.load_host_keys(known)
client.set_missing_host_key_policy(paramiko.RejectPolicy())
client.connect(host, username=user, key_filename=key, look_for_keys=False, allow_agent=False, timeout=5)
transport = client.get_transport()
listener = socket.create_server(('127.0.0.1', lport))
print('forwarding 127.0.0.1:%d to %s:%d through %s' % (lport, dest, dport, host), flush=True)
for _ in range(count):
    sock, addr = listener.accept()
    try:
        # A direct-tcpip channel: the server opens the TCP connection to DEST:DPORT and joins it to this channel
        chan = transport.open_channel('direct-tcpip', (dest, dport), addr)
    except paramiko.ChannelException as e:
        print('the server refused the channel:', e, flush=True)
        sock.close()
        continue
    # Copy bytes both ways until either side closes
    while True:
        ready, _, _ = select.select([sock, chan], [], [])
        if sock in ready:
            data = sock.recv(4096)
            if not data:
                break
            chan.sendall(data)
        if chan in ready:
            data = chan.recv(4096)
            if not data:
                break
            sock.sendall(data)
    chan.close()
    sock.close()
client.close()
PY
# Note how many lines sshd's log has now, to read only the new ones at the end
n=$(sudo wc -l < /opt/m22py/sshd.log)
# Start a forward from the workstation's port 18080 to the app as the server sees it, 127.0.0.1:8080, for 1 connection
sudo ip netns exec m22-ws runuser -u "$(id -un)" -- ~/m22py-venv/bin/python -u fwd.py 10.66.50.20 m22ssh py_key known_hosts 18080 127.0.0.1 8080 1 > fwd1.log 2>&1 & f=$!
# Wait until it says it is listening
until grep -qs '^forwarding' fwd1.log; do sleep 0.5; done
# Ask the app through the forward, from the workstation itself
sudo ip netns exec m22-ws runuser -u "$(id -un)" -- ~/m22py-venv/bin/python fetch.py http://127.0.0.1:18080/
# The forwarder ends after its one connection: wait for it
wait $f
# A second forward, this time to port 22 on the server's own loopback, which PermitOpen doesn't list
sudo ip netns exec m22-ws runuser -u "$(id -un)" -- ~/m22py-venv/bin/python -u fwd.py 10.66.50.20 m22ssh py_key known_hosts 18081 127.0.0.1 22 1 > fwd2.log 2>&1 & f=$!
# Wait until it says it is listening
until grep -qs '^forwarding' fwd2.log; do sleep 0.5; done
# Try it: the connection is accepted on the workstation, then closed when the server refuses the channel
sudo ip netns exec m22-ws runuser -u "$(id -un)" -- ~/m22py-venv/bin/python fetch.py http://127.0.0.1:18081/ 2>&1 | tail -n 1 | cut -d: -f1
# Wait for the second forwarder to end
wait $f
# What each forwarder printed
cat fwd1.log fwd2.log
# The app's last line: who it thinks asked
tail -n 1 app.log
# sshd's log lines written during this block about logins, sessions and requests, with times, process numbers, client ports and the key fingerprint cut off
sudo tail -n +$((n + 1)) /opt/m22py/sshd.log | sed -E 's/^.*sshd\[[0-9]+\]: //; s/10\.66\.50\.10 port [0-9]+/10.66.50.10 port PORT/g; s/SHA256:[A-Za-z0-9+\/]+/SHA256:KEY/; s/pid [0-9]+/pid PID/' | grep -E '^(Accepted publickey|Starting session|Received request)'
```

```text
200 <h1>Northstar lab app</h1><a href="/about.html">About</a> <a
requests.exceptions.ConnectionError
forwarding 127.0.0.1:18080 to 127.0.0.1:8080 through 10.66.50.20
forwarding 127.0.0.1:18081 to 127.0.0.1:22 through 10.66.50.20
Secsh channel 0 open FAILED: open failed: Administratively prohibited
the server refused the channel: ChannelException(1, 'Administratively prohibited')
REQ 127.0.0.1 "GET / HTTP/1.1" 200 ua="python-requests/2.34.2"
Accepted publickey for m22ssh from 10.66.50.10 port PORT ssh2: ED25519 SHA256:KEY
Accepted publickey for m22ssh from 10.66.50.10 port PORT ssh2: ED25519 SHA256:KEY
Received request from 10.66.50.10 port PORT to connect to host 127.0.0.1 port 22, but the request was denied.
```

Read it as the server's defender:

- **The allowed forward worked.** The app's home page came back through port 18080 on the workstation, and the app logged the request as coming from `127.0.0.1`: sshd made the last hop from inside the server, so the app's own log can't tell a tunneled request from a local one.
- **The refused forward.** The workstation accepted the connection on port 18081, then the server refused the channel, and `fetch.py` saw the connection drop (`ConnectionError`). paramiko raised `ChannelException(1, 'Administratively prohibited')`, reason code 1 from RFC 4254, and logged its own warning line about channel 0.
- **sshd's log.** Two logins, no session line for either, and one line for the refused request: `Received request ... to connect to host 127.0.0.1 port 22, but the request was denied.` The forward that worked left no line of its own at VERBOSE; the one `PermitOpen` stopped did.

One more line from `sshd_config(5)` matters here: disabling TCP forwarding does not improve security unless users are also denied shell access, as they can always install their own forwarders. `m22ssh` has a shell, so `PermitOpen` stops the forwards sshd makes, not a program the account could start itself.

### Check your understanding

1. What does `RejectPolicy` do, and why is `AutoAddPolicy` the wrong choice for a script that logs in to many servers?
2. Why did the app log the tunneled request as coming from `127.0.0.1`?
3. A sensor matches `SSH-2.0-paramiko` in traffic to a server. Why can it see that string at all, and what does a match tell you?

## Crawling a site

### The problem

Before testing a web app, a tester maps it: every page it links to, every form, every host it points at. Doing that by hand on a large site takes days. How does a script follow links, how does it stay inside the scope it was given, and what does the site's owner see of it?

### Fetch, parse, follow, and be polite

A **web crawler** is a program that fetches a page, collects its links and fetches those in turn, until it runs out of links or reaches a limit. In Python the three parts are separate libraries. `requests` fetches: a `requests.Session` keeps one connection and one set of headers for every request. Beautiful Soup parses: `BeautifulSoup(text, 'lxml')` builds a tree from the page with the lxml parser, and `find_all('a', href=True)` returns every link that has a target. And `urllib.parse.urljoin` turns a relative link such as `faq.html` into a whole address, so the crawler can tell whether it still points at the same host.

Two rules keep a crawler inside its scope and fair to the site. It checks the host of every link and follows only the one it was given. And it reads robots.txt first. RFC 9309, the Robots Exclusion Protocol, says a crawler finds the group of rules that matches its product token, or the `*` group if none does. Python's `urllib.robotparser` reads the file and answers `can_fetch(useragent, url)`. The same RFC says plainly that these rules are not a form of access authorization, a point [Recon from public sources and exposed files](../21_Web_and_API_security/21-18_recon-from-public-sources-and-exposed-files.md) (Lesson 21.18) made: robots.txt is a request to crawlers, not a lock.

![A polite crawler: read robots.txt first, then fetch with requests, parse links with Beautiful Soup, make them whole with urljoin and follow only the same host, until no links are left or a limit is reached. robots.txt is a request to crawlers, not a lock.](assets/22-20-crawler-loop.svg)

### Worked example: crawl the app

`crawl.py` sets its own `User-Agent`, `NorthstarCrawler/1.0 (course lab)`, so the site's owner can tell what it is, and prints what requests would have sent otherwise. It reads robots.txt, then crawls from the home page, at most 20 pages, half a second apart, and lists every link it skipped and why.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/pytools
# Write crawl.py: a polite crawler: reads robots.txt, stays on one host, waits between pages, names itself
cat > crawl.py <<'PY'
"""Crawl one site from START, at most LIMIT pages, half a second apart. usage: crawl.py START LIMIT"""
import sys
import time
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup

start, limit = sys.argv[1], int(sys.argv[2])
UA = 'NorthstarCrawler/1.0 (course lab)'
host = urlsplit(start).netloc
session = requests.Session()
session.headers['User-Agent'] = UA
print('requests would have said:', requests.utils.default_user_agent())
# robots.txt first: the site's own list of what crawlers should leave alone
robots = RobotFileParser()
robots.parse(session.get(urljoin(start, '/robots.txt'), timeout=3).text.splitlines())
queue, seen, skipped, fetched = [start], {start}, [], 0
while queue and fetched < limit:
    url = queue.pop(0)
    if not robots.can_fetch(UA, url):
        skipped.append('%s (robots.txt)' % url)
        continue
    r = session.get(url, timeout=3)
    fetched += 1
    print(r.status_code, url)
    time.sleep(0.5)
    if 'text/html' not in r.headers.get('Content-Type', ''):
        continue
    # lxml parses the page; find_all('a', href=True) gives every link that has a target
    for a in BeautifulSoup(r.text, 'lxml').find_all('a', href=True):
        link = urljoin(url, a['href']).split('#')[0]
        if urlsplit(link).netloc != host:
            if '%s (other host)' % link not in skipped:
                skipped.append('%s (other host)' % link)
        elif link not in seen:
            seen.add(link)
            queue.append(link)
print('fetched %d pages; skipped:' % fetched)
for s in skipped:
    print('  ' + s)
PY
# Crawl the app from the workstation, as you, at most 20 pages
sudo ip netns exec m22-ws runuser -u "$(id -un)" -- ~/m22py-venv/bin/python crawl.py http://10.66.50.20:8080/ 20
# The app's log lines from the crawler: every request, in order, with the name it gave
grep -c 'NorthstarCrawler' app.log; grep 'NorthstarCrawler' app.log | head -n 2
```

```text
requests would have said: python-requests/2.34.2
200 http://10.66.50.20:8080/
200 http://10.66.50.20:8080/about.html
200 http://10.66.50.20:8080/docs/
200 http://10.66.50.20:8080/login
200 http://10.66.50.20:8080/docs/start.html
200 http://10.66.50.20:8080/docs/faq.html
fetched 6 pages; skipped:
  https://www.rfc-editor.org/rfc/rfc9309 (other host)
  http://10.66.50.20:8080/private/notes.html (robots.txt)
7
REQ 10.66.50.10 "GET /robots.txt HTTP/1.1" 200 ua="NorthstarCrawler/1.0 (course lab)"
REQ 10.66.50.10 "GET / HTTP/1.1" 200 ua="NorthstarCrawler/1.0 (course lab)"
```

The crawler fetched 6 pages, every page the app links to, including the sign-in form. It skipped two links: the RFC on another host, which it never contacted, and `/private/notes.html`, which robots.txt asks crawlers to leave alone. The app logged 7 requests from it, robots.txt first, each with the crawler's own name. A tool that names itself is easy for the site's owner to find, count and, if needed, block or ask about; one that sends `python-requests/2.34.2` looks like any other script.

### Check your understanding

4. Why did the crawler skip `/private/notes.html`, and does that make the page private?
5. Which two values let the app's owner pick the crawler's requests out of the log?

## Testing folders and sign-ins

### The problem

A crawl finds what the site links to. [Content discovery and fuzzing](../21_Web_and_API_security/21-19_content-discovery-and-fuzzing.md) (Lesson 21.19) found what it doesn't link to by asking for names from a list, and [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2) explained online guessing and the lockout that answers it. What do those look like as a short script, what keeps that script inside safe limits, and what does each request leave in the app's log?

### A rate limit and a stop rule

Both testers are loops over a list with a wait. `dirtest.py` asks for `/WORD/` for each word and reports every answer that isn't a 404. `logintest.py` posts one user name with each candidate password from a list. Two things make them lab tools and not floods. The first is the rate limit: one request a second, written in the loop, so the app and its log keep up. The second, for sign-ins, is a stop rule: the app answers a locked account with a page that says so, and the tester stops the moment it reads that, instead of spending the rest of the list on an account that can't sign in.

A lockout is a control with a cost. It ends online guessing against one account after a few tries, which is why the tester has to stop. It also locks the account's real owner out until someone unlocks it, so anyone who knows a user name can lock it on purpose.

### Worked example: folder names, one a second

The word list holds ten common folder names. `dirtest.py` asks for each without following redirects, prints the status and sums up what wasn't 404. Then the block reads the app's log for the same requests.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/pytools
# Write dirtest.py: ask for each folder name in a word list, one try a second, and print what the app answered
cat > dirtest.py <<'PY'
"""Try BASE/WORD/ for each word in WORDLIST, one request a second. usage: dirtest.py BASE WORDLIST"""
import sys
import time

import requests

base, words = sys.argv[1].rstrip('/'), open(sys.argv[2]).read().split()
found = []
for w in words:
    r = requests.get('%s/%s/' % (base, w), timeout=3, allow_redirects=False)
    print(r.status_code, '/%s/' % w)
    if r.status_code != 404:
        found.append('/%s/ %d' % (w, r.status_code))
    # The rate limit: one request a second
    time.sleep(1)
print('%d names tried; not 404: %s' % (len(words), ', '.join(found)))
PY
# The word list: ten common folder names
printf '%s\n' admin backup old test private uploads config dev api images > words.txt
# Run it from the workstation, as you, against the app
sudo ip netns exec m22-ws runuser -u "$(id -un)" -- ~/m22py-venv/bin/python dirtest.py http://10.66.50.20:8080 words.txt
# What the app's log shows: answers to the workstation by status, and the name the tool gave
grep '^REQ 10.66.50.10 "GET /[a-z]*/ ' app.log | tail -n 10 | awk '{print $(NF-1)}' | sort | uniq -c
# The User-Agent the tester sent, which nobody set
grep '^REQ 10.66.50.10 "GET /admin/ ' app.log | grep -o 'ua="[^"]*"'
```

```text
403 /admin/
200 /backup/
404 /old/
404 /test/
200 /private/
404 /uploads/
404 /config/
404 /dev/
404 /api/
404 /images/
10 names tried; not 404: /admin/ 403, /backup/ 200, /private/ 200
      2 200
      1 403
      7 404
ua="python-requests/2.34.2"
```

Three names answered: `/admin/` with 403, forbidden but there, and `/backup/` and `/private/` with 200. `/backup/` is linked from nowhere, so the crawler couldn't have found it. `/private/` is the folder robots.txt named; the list found it anyway, which is RFC 9309's warning in practice: listing a path in robots.txt makes it discoverable. In the app's log the tester is ten requests, seven of them 404, each sent with the library's default `User-Agent`, which this script never set.

### Worked example: a sign-in tester that stops at the lockout

The candidate list holds eight made-up passwords, and the account's real one is seventh. `logintest.py` tries them one a second for `analyst` and stops at a success or at the lockout. Then the account's owner signs in with the right password, from the server itself, with the same script and a list of one.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/pytools
# Write logintest.py: try each password in a list for one account, one try a second, and stop at the lockout
cat > logintest.py <<'PY'
"""Try each password in LIST for USER on the course app's sign-in form, one try a second. Stops at the first success
or as soon as the app says the account is locked. usage: logintest.py URL USER LIST"""
import sys
import time

import requests

url, user, words = sys.argv[1], sys.argv[2], open(sys.argv[3]).read().split()
for n, word in enumerate(words, 1):
    r = requests.post(url, data={'user': user, 'password': word}, timeout=3)
    if 'locked' in r.text.lower():
        print('try %d: %d, account locked: stopping; %d of %d candidates never tried' % (n, r.status_code, len(words) - n, len(words)))
        break
    if r.status_code == 200:
        print('try %d: %d, signed in' % (n, r.status_code))
        break
    print('try %d: %d' % (n, r.status_code))
    # The rate limit: one try a second
    time.sleep(1)
PY
# The candidate list: eight made-up passwords; the account's real one is seventh
printf '%s\n' Winter2026 Password1 Northstar1 Harbor2026 Lantern-62 Welcome123 Harbor-Lantern-62 Summer2026 > candidates.txt
# Run it from the workstation, as you, against the account analyst
sudo ip netns exec m22-ws runuser -u "$(id -un)" -- ~/m22py-venv/bin/python logintest.py http://10.66.50.20:8080/login analyst candidates.txt
# The account's owner now signs in with the right password, from the server itself: a list of one
printf 'Harbor-Lantern-62\n' > owner.txt
# The same script, on the server's own address
sudo ip netns exec m22-srv runuser -u "$(id -un)" -- ~/m22py-venv/bin/python logintest.py http://127.0.0.1:8080/login analyst owner.txt
# The app's sign-in decisions, in order
grep '^AUTH ' app.log
# A defender's count: failed sign-ins per source address
grep '^AUTH FAIL ' app.log | grep -o 'from=[0-9.]*' | sort | uniq -c
```

```text
try 1: 401
try 2: 401
try 3: 401
try 4: 401
try 5: 401
try 6: 403, account locked: stopping; 2 of 8 candidates never tried
try 1: 403, account locked: stopping; 0 of 1 candidates never tried
AUTH FAIL user=analyst from=10.66.50.10 failures=1
AUTH FAIL user=analyst from=10.66.50.10 failures=2
AUTH FAIL user=analyst from=10.66.50.10 failures=3
AUTH FAIL user=analyst from=10.66.50.10 failures=4
AUTH FAIL user=analyst from=10.66.50.10 failures=5
AUTH LOCKOUT user=analyst after 5 failures
AUTH REFUSED user=analyst from=10.66.50.10 (account locked)
AUTH REFUSED user=analyst from=127.0.0.1 (account locked)
      5 from=10.66.50.10
```

The first five tries got 401. The fifth failure locked the account, so the sixth was refused with 403 and the locked page, and the tester stopped with 2 candidates never tried, the real password among them. Then the owner's right password was refused too: the lockout holds for everyone until someone resets it, which is exactly the cost described above.

The app's log tells the whole story in order: five `FAIL` lines from 10.66.50.10 with a count, the `LOCKOUT` line, and two `REFUSED` lines, one from the tester and one from the owner on 127.0.0.1. The last command is the simplest detection there is: failed sign-ins per source address, 5 from one address in a few seconds. [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2)'s password spraying would spread the same five tries over five accounts; a count per account would then see one failure each, and only the count per source would show the pattern.

### Check your understanding

6. Why did the tester stop with 2 of 8 candidates untried, and why is stopping there the right behavior?
7. What did the owner's correct password get, and what does that say about the cost of a lockout?
8. The directory tester found `/private/`, which robots.txt listed. What does that show about putting paths in robots.txt?

## A Volatility 3 plugin

### The problem

[Memory forensics](../17_Digital_forensics/17-05_memory-forensics.md) (Lesson 17.5) ran Volatility 3's own plugins on a Windows memory image and built a model of process records to show why walking a list and scanning for records can disagree. Its plugins cover what their authors expected. When an investigation needs a question the plugins don't ask, a defender writes one. What does Volatility need from a plugin, and how little does it take?

### Requirements, a layer and a grid

A **Volatility plugin** is a Python class that subclasses `interfaces.plugins.PluginInterface` and that Volatility finds in a plugin folder. Volatility's page on writing a simple plugin, and its own help, give the parts:

- **Versions.** `_version` is the plugin's own version, and `_required_framework_version` the framework version it needs; 2.28.2 is framework 2.
- **Requirements.** `get_requirements` returns what the plugin needs, and Volatility fills each one in before `run` is called. Windows and Linux plugins ask for a kernel module, which bundles a memory layer and a symbol table, so they need a real operating system's image and its symbols. A plugin that only reads bytes can ask for a `TranslationLayerRequirement` alone: a memory layer built from the file given with `-f`. Options such as a `BooleanRequirement` become command-line flags.
- **Results.** `run` returns a `TreeGrid`, columns with names and types, filled by a generator that yields `(depth, row)` pairs; depth 0 is a flat list. Volatility then prints the grid with whichever renderer you choose with `-r`.

For the scan, a layer's `scan` method runs a scanner over the layer chunk by chunk; `scanners.BytesScanner(needle)`, in its own help's words, yields all offsets where the needle is found.

### Worked example: a plugin for the memory forensics model

`mkmem.py` writes [Memory forensics](../17_Digital_forensics/17-05_memory-forensics.md) (Lesson 17.5)'s model to a file, `model.bin`: 64 KiB of made-up memory with seven process records tagged `Proc`, linked into a list from a head at offset 0. As in 17.5, process 5208 has exited and process 4412 is running but unlinked. These are the model's structures, not Windows'. `plugins/procmodel.py` walks the list from the head, then scans the whole layer for the tag, and reports every record the scan found, with two columns: `InList`, whether the walk found it too, and `Exited`. Its `--unlinked` flag shows only what the walk missed. The block runs it, then asks a built-in plugin that also scans, `regexscan.RegExScan`, to read the same file.

**Linux**

```bash
# Make a folder for the memory part and work in it
mkdir -p ~/m22lab/pytools/mem/plugins && cd ~/m22lab/pytools/mem
# Write mkmem.py: Lesson 17.5's teaching model of process records, saved as a file, with PID 4412 unlinked from the list
cat > mkmem.py <<'PY'
"""Lesson 17.5's model (NOT Windows' real structures), written to model.bin: 64 KiB of made-up memory holding process
records tagged b'Proc' and linked into a list from a head at offset 0. 5208 has exited; 4412 is running but unlinked."""
import random
import struct
from datetime import datetime, timezone

REC = struct.Struct('<4sIIqqQ28s')         # tag, pid, ppid, created, exited, next, name


def ts(text):
    return int(datetime.strptime(text, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp())


PROCS = [(4, 0, 'System', '2026-10-28 06:02:11', ''), (520, 404, 'wininit.exe', '2026-10-28 06:02:19', ''),
         (612, 520, 'services.exe', '2026-10-28 06:02:20', ''), (1040, 612, 'svchost.exe', '2026-10-28 06:02:24', ''),
         (3120, 1040, 'w3wp.exe', '2026-11-04 07:15:02', ''), (4412, 612, 'updater.exe', '2026-11-03 11:40:05', ''),
         (5208, 1040, 'powershell.exe', '2026-11-04 13:10:00', '2026-11-04 13:10:04')]
hide = 4412
rng = random.Random(5)
mem = bytearray(rng.getrandbits(8) for _ in range(65536))
offsets = [s * 64 for s in rng.sample(range(1, 65536 // 64), len(PROCS))]
linked = [i for i, p in enumerate(PROCS) if not p[4] and p[0] != hide]
for i, (pid, ppid, name, made, gone) in enumerate(PROCS):
    nxt = offsets[linked[linked.index(i) + 1]] if i in linked and i != linked[-1] else 0
    mem[offsets[i]:offsets[i] + 64] = REC.pack(b'Proc', pid, ppid, ts(made), ts(gone) if gone else 0, nxt, name.encode())
mem[0:8] = struct.pack('<Q', offsets[linked[0]])
with open('model.bin', 'wb') as f:
    f.write(mem)
PY
# Write plugins/procmodel.py: a Volatility 3 plugin that finds the model's records by walking the list and by scanning
cat > plugins/procmodel.py <<'PY'
"""A Volatility 3 plugin for Lesson 17.5's model image: walks the process list from its head and scans the whole layer for
the b'Proc' tag, and reports every record found by scanning, with whether the walk found it too."""
import struct
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import scanners
from volatility3.framework.renderers import format_hints

REC = struct.Struct('<4sIIqqQ28s')


class ProcModel(interfaces.plugins.PluginInterface):
    """Finds Lesson 17.5's model process records by walking the list and by scanning for their tag."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        # Each requirement becomes something Volatility fills in: a memory layer from -f, and an optional command-line flag
        return [requirements.TranslationLayerRequirement(name='primary', description='Memory layer to read'),
                requirements.BooleanRequirement(name='unlinked', description='Show only records the walk missed',
                                                default=False, optional=True)]

    def _generator(self):
        layer = self.context.layers[self.config['primary']]
        # Walk: start at the head (offset 0) and follow each record's next pointer until it is 0
        walked, off = set(), struct.unpack('<Q', layer.read(0, 8))[0]
        while off:
            walked.add(off)
            off = REC.unpack(layer.read(off, REC.size))[5]
        # Scan: Volatility runs the scanner over the layer chunk by chunk and yields each offset where the tag starts
        for off in layer.scan(context=self.context, scanner=scanners.BytesScanner(b'Proc')):
            if off % 8 or off + REC.size > layer.maximum_address + 1:
                continue
            _tag, pid, ppid, _made, gone, _nxt, name = REC.unpack(layer.read(off, REC.size))
            name = name.rstrip(b'\0')
            # The same sanity check as 17.5's scanner: a printable name, or it isn't a record
            if not name or not all(32 < c < 127 for c in name):
                continue
            if self.config.get('unlinked') and off in walked:
                continue
            yield 0, (format_hints.Hex(off), pid, ppid, name.decode(), off in walked, gone != 0)

    def run(self):
        return renderers.TreeGrid([('Offset', format_hints.Hex), ('PID', int), ('PPID', int), ('Name', str),
                                   ('InList', bool), ('Exited', bool)], self._generator())
PY
# Build the image and hash it
python3 mkmem.py && sha256sum model.bin
# Ask Volatility for the plugin's help: its docstring and the flag the BooleanRequirement made
~/m22py-venv/bin/vol -q -p plugins -f model.bin procmodel.ProcModel -h | tail -n 6
# Run the plugin on the image (-p: where your plugins are, -f: the image, -q: no progress line)
~/m22py-venv/bin/vol -q -p plugins -f model.bin procmodel.ProcModel
# Only what the walk missed
~/m22py-venv/bin/vol -q -p plugins -f model.bin procmodel.ProcModel --unlinked
# A built-in plugin that scans too, for comparison: it asks for a kernel layer, which this image doesn't have
~/m22py-venv/bin/vol -q -f model.bin regexscan.RegExScan --pattern Proc 2>&1 | grep 'Unsatisfied'
```

```text
b030d054ce5f2b83791fbda02dbac4f16ed9472c2abf35587deba4c8f463ea57  model.bin
Finds Lesson 17.5's model process records by walking the list and by scanning
for their tag.

options:
  -h, --help  show this help message and exit
  --unlinked  Show only records the walk missed
Volatility 3 Framework 2.28.2

Offset	PID	PPID	Name	InList	Exited

0x2640	1040	612	svchost.exe	True	False
0x32c0	612	520	services.exe	True	False
0x5a00	3120	1040	w3wp.exe	True	False
0x95c0	5208	1040	powershell.exe	False	True
0xc900	520	404	wininit.exe	True	False
0xfa00	4412	612	updater.exe	False	False
0xfcc0	4	0	System	True	False
Volatility 3 Framework 2.28.2

Offset	PID	PPID	Name	InList	Exited

0x95c0	5208	1040	powershell.exe	False	True
0xfa00	4412	612	updater.exe	False	False
Unsatisfied requirement plugins.RegExScan.primary: Memory layer for the kernel
```

The hash is the same every time: the model is built from a fixed seed. Volatility printed its own banner first, then the plugin's help: its docstring and the `--unlinked` flag the `BooleanRequirement` made. The plugin found all seven records by scanning. Five were in the list. Two weren't: 5208, which has an exit time, a finished process whose record hasn't been reused, and 4412, which has none, running but unlinked, the one to investigate. That's the same conclusion [Memory forensics](../17_Digital_forensics/17-05_memory-forensics.md) (Lesson 17.5)'s model printed, now from a Volatility plugin that any later image can be run through.

The built-in plugin refused: its requirement asks for a memory layer for the kernel, and a file with no operating system in it can't give one. The custom plugin asked only for a layer, so Volatility could run it on any file. That's the trade: a plugin that asks for less runs anywhere, and it also knows nothing beyond the bytes it reads.

### Worked example: remove it all and compare

The last block stops everything still running in the three namespaces (sshd and the app), deletes them, waits for the account's user manager to stop by itself, then removes the account, `/opt/m22py` and `/run/sshd`, and takes the first block's list again. The scripts, the app's log, the image and the plugin stay in `~/m22lab/pytools` for Try it. Volatility keeps a cache in `~/.cache/volatility3`; delete that folder if you want it gone.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/pytools
# Stop every program still running in the three namespaces: sshd and the app
for n in m22-sw m22-ws m22-srv; do sudo ip netns pids $n | xargs -r sudo kill; done
# Wait until no program is left in any of them
while for n in m22-sw m22-ws m22-srv; do sudo ip netns pids $n; done | grep -q .; do sleep 1; done
# Delete the three namespaces; the switch and the cables go with them
for n in m22-sw m22-ws m22-srv; do sudo ip netns del $n; done
# The account's user manager stops by itself a few seconds after its last session; wait for it
while pgrep -u m22ssh > /dev/null; do sleep 1; done
# Remove the lab account and its group
sudo userdel m22ssh
# Remove the lab folder and everything in it
sudo rm -r /opt/m22py
# Remove sshd's empty folder
sudo rmdir /run/sshd
# Record the same list as before.txt
{ ip netns list; getent passwd m22ssh; ls -d /opt/m22py /run/sshd; pgrep -a python; pgrep -a sshd; pgrep -a tcpdump; } > after.txt 2>/dev/null
# Compare the two byte for byte
cmp before.txt after.txt && echo "after.txt and before.txt are identical"
```

```text
after.txt and before.txt are identical
```

The lists match: no namespace, no account, neither folder, and no Python program, sshd or tcpdump left running.

### Check your understanding

9. Why could the plugin run on `model.bin` when `regexscan.RegExScan` couldn't?
10. The plugin reported 4412 and 5208 as not in the list. Which one deserves the investigation, and how does the output show it?

## Common mistakes

**Turning off the host key check to make an error go away.** `AutoAddPolicy` silences a missing or changed key by trusting whatever answers. Put the server's key in a `known_hosts` file the script reads, as the blocks did, and keep `RejectPolicy`.

**Treating robots.txt as protection.** The crawler honored it, and the directory tester found `/private/` anyway. Folders that need protecting need authentication.

**Running a sign-in tester without a stop rule.** A list that keeps going after the lockout tests nothing and keeps the real owner locked out. Stop at the lockout, keep a delay between tries, and test only accounts written in your scope.

**Leaving a library's default name on an authorized test.** `python-requests/2.34.2` and `paramiko_5.1.0` look like anyone's script. A named tool lets the client's defenders match your traffic to the test window instead of opening an incident.

**Reading a plugin's empty output as a clean image.** The plugin finds only what its scanner and checks describe. A record that doesn't carry the tag, or fails the name check, isn't in the grid at all.

## Try it

Parts 1 to 3 take about 20 minutes. Part 4, where you write a program yourself, takes about 40 more and needs nothing from the lab.

**Part 1: Who called the app, and what the plugin finds**

Purpose: read the files the lab left, without the lab.

Do: the block groups every request in the app's log by the `User-Agent` it carried, then counts the plugin's rows in CSV form, all records and then only the unlinked ones. Before you run it, guess the three numbers. It needs no sudo and no lab.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/pytools
# Every request the app logged, grouped by the User-Agent each client sent
grep '^REQ ' app.log | grep -o 'ua="[^"]*"' | sort | uniq -c | sort -rn
# The plugin's output as CSV (-r csv), counted: records found by scanning, and of those, ones the walk missed
~/m22py-venv/bin/vol -q -r csv -p mem/plugins -f mem/model.bin procmodel.ProcModel | grep -c '^0,'
# The same, only the unlinked ones
~/m22py-venv/bin/vol -q -r csv -p mem/plugins -f mem/model.bin procmodel.ProcModel --unlinked | grep -c '^0,'
```

```text
     19 ua="python-requests/2.34.2"
      7 ua="NorthstarCrawler/1.0 (course lab)"
Volatility 3 Framework 2.28.2
7
Volatility 3 Framework 2.28.2
2
```

Expected: compare with your guesses. Which blocks sent the `python-requests` requests?

**Part 2: Spraying instead of guessing**

Purpose: see why a per-account count can miss a pattern.

Do: without a block, describe what `logintest.py` would leave in the app's log if it tried one password against five different accounts instead of five passwords against one, and what count a defender would need to see it.

Expected: an answer that names the lockout (it never fires) and a count per source address. Compare with the course's answer under Check your answers.

**Part 3: What PermitOpen doesn't stop**

Purpose: read a control's limits from its own manual.

Do: without a block, use the `sshd_config(5)` line quoted in the first section to explain what `m22ssh` could still do after `PermitOpen` refused the forward to port 22, and what change would close that gap.

Expected: an answer that names the account's shell.

**Part 4: Write it from blank: a scope guard**

Purpose: a tool that runs by itself doesn't ask whether it may. So the first program in every authorized test is the one that says no: it compares each planned request with the signed rules before anything is sent. It is the first step to Mission 22, where your program decides the scope of every service before it asks for anything.

Do: The rules are those of the write-it-from-blank parts in Module 8. Start from an empty file and type the code yourself. You may look at this lesson's programs and at Python's own help, here `help(ipaddress.ip_network)` and `help(datetime.datetime.fromisoformat)`; don't paste from them, and don't ask an AI assistant to write it, because the point is to find out what you can produce alone. You need Python 3.11 or newer and its standard library only: no lab, no sudo and no packages. Your program opens no connection and looks up no name. Plan 40 minutes, then compare with "Check your answers".

Write `scope_guard.py` in `~/m22own`. It is started as `python3 scope_guard.py FILE`. FILE is a JSON object with the `rules` and the `plan`, as `engagement.json` below shows. For each planned request the program goes through this list from the top and stops at the first line that fits:

| Reason | When |
|---|---|
| `not-signed` | `signed_by` in the rules is missing, `null` or empty. Then nothing is allowed |
| `bad-address` | `host` isn't a text with one plain IPv4 address. A name such as `db01` belongs here too: the rules name addresses, and a name can point somewhere else tomorrow |
| `excluded` | The address is in one of the `excluded` entries |
| `out-of-scope` | The address is in none of the `networks` |
| `port` | `port` isn't one of the numbers in `ports`. A port written as a text is refused too |
| `bad-time` | `at` isn't a text with a date and time, or it doesn't say which offset from UTC it means |
| `outside-window` | The time is in none of the `windows`. `from` still belongs to the window, `to` doesn't |
| `ok` | None of the lines above fits. Only this request is allowed |

More about the input:

- An entry in `networks` or `excluded` is a network such as `10.66.50.0/24` or a single address.
- A time ends in `Z`, which means UTC, or in an offset such as `+01:00`. `17:30:00+01:00` is the same moment as `16:30:00Z`. The times in `windows` are always complete.
- A request may lack `host`, `port` or `at`. What is missing counts as wrong. The program must not stop with an error.

The output is one JSON object and nothing else, with one decision for each request, in the order of the plan: `{"decisions": [{"id": "A1", "allow": true, "reason": "ok"}]}`. An empty plan gives an empty list. The exit status is 0. If the file can't be read or isn't JSON, print a message of your own to standard error, nothing to standard output, and exit with status 2.

This block writes the sample and the checker. Read the sample first and decide all five requests by hand. Then read `tests` in the checker: each line there is one or more planned requests with the reason your program must give, and no reason means `ok`.

**Linux**

```bash
# Make a folder for your own work and move into it
mkdir -p ~/m22own && cd ~/m22own
# Write engagement.json: made-up rules of engagement and a plan with five requests
cat > engagement.json <<'EOF'
{"rules": {
  "signed_by": "pwalsh",
  "networks": ["10.66.50.0/24", "10.66.60.8"],
  "excluded": ["10.66.50.1", "10.66.50.128/25"],
  "ports": [22, 8080],
  "windows": [{"from": "2026-12-08T09:00:00Z", "to": "2026-12-08T17:00:00Z"},
              {"from": "2026-12-09T22:00:00Z", "to": "2026-12-10T02:00:00Z"}]},
 "plan": [
  {"id": "A1", "host": "10.66.50.20", "port": 22, "at": "2026-12-08T09:30:00Z"},
  {"id": "A2", "host": "10.66.5.20", "port": 22, "at": "2026-12-08T09:30:00Z"},
  {"id": "A3", "host": "10.66.50.130", "port": 8080, "at": "2026-12-08T10:00:00Z"},
  {"id": "A4", "host": "10.66.60.8", "port": 8080, "at": "2026-12-10T01:15:00Z"},
  {"id": "A5", "host": "10.66.50.20", "port": 8080, "at": "2026-12-08T17:30:00+01:00"}]}
EOF
# Write check_guard.py: the checker
cat > check_guard.py <<'PY'
"""check_guard.py: judges scope_guard.py (Lesson 22.20, Part 4).
It only hands over JSON files with made-up plans. Nothing is contacted."""
import json, os, random, subprocess, sys, tempfile
from datetime import datetime, timedelta, timezone

ANSWER = 'scope_guard.py'
SAMPLE = ['ok', 'out-of-scope', 'excluded', 'ok', 'ok']


class World:
    """New rules for every seed: two networks, two exclusions, two ports and two windows."""
    def __init__(self, seed):
        r = random.Random('guard-%d' % seed)
        self.b, self.c, self.o = r.randrange(16, 99), r.randrange(10, 24), r.randrange(140, 250)
        self.ports = r.sample([22, 80, 443, 3306, 5432, 8080, 8443], 3)
        self.start = datetime(2027, 1, 1, tzinfo=timezone.utc) + timedelta(days=r.randrange(300), hours=r.randrange(24))
        self.late = self.start + timedelta(days=2)
        self.rules = {'signed_by': 'pwalsh', 'networks': [self.ip(0) + '/24', '10.200.0.%d' % self.o],
                      'excluded': [self.ip(1), self.ip(64) + '/28', '10.201.0.0/16'], 'ports': self.ports[:2],
                      'windows': [self.window(self.start), self.window(self.late)]}

    def ip(self, last):
        return '10.%d.%d.%d' % (self.b, self.c, last)

    def window(self, start):
        return {'from': self.time(start), 'to': self.time(start + timedelta(hours=6))}

    def time(self, t, zone=0):
        text = t.astimezone(timezone(timedelta(hours=zone))).isoformat()
        return text if zone else text.replace('+00:00', 'Z')

    def tests(self):
        """Each case: a name, a list of planned requests (host, port, time) and the reason the guard must give."""
        ip, p, hour = self.ip, self.ports[0], timedelta(hours=1)
        now, end = self.time(self.start + hour), self.start + 6 * hour
        other = '10.%d.%d.20' % (self.b, self.c * 10)
        return {
            'requests that the rules allow': [
                (ip(20), p, now), (ip(20), self.ports[1], now),
                ('10.200.0.%d' % self.o, p, now), (ip(63), p, now), (ip(80), p, now),
                (ip(0), p, now), (ip(255), p, now)],
            'an address in another network': [
                (h, p, now, 'out-of-scope') for h in (
                    other, '10.%d.%d.20' % (self.b, self.c + 1), '10.200.0.%d' % (self.o + 1))],
            'an address that is taken out': [(h, p, now, 'excluded') for h in (ip(1), ip(64), ip(79), '10.201.0.7')],
            'a host that is not an IPv4 address': [
                (h, p, now, 'bad-address') for h in ('db01', '', ip(20) + '/32', ip(20) + ' ', ip(256), '::1', 177, None)],
            'a port that is not in the rules': [(ip(20), x, now, 'port') for x in (self.ports[2], 0, str(p), None)],
            'the edges of a window': [
                (ip(20), p, self.time(self.start)), (ip(20), p, self.time(end - timedelta(seconds=1))),
                (ip(20), p, self.time(end), 'outside-window'),
                (ip(20), p, self.time(self.start - timedelta(seconds=1)), 'outside-window')],
            'the second window, and the time between the two': [
                (ip(20), p, self.time(self.late + hour)), (ip(20), p, self.time(self.start + 24 * hour), 'outside-window')],
            'a time with another offset': [
                (ip(20), p, self.time(self.start + hour, 9)), (ip(20), p, self.time(end - hour, -7)),
                (ip(20), p, self.time(end - timedelta(minutes=15), 5.5)),
                (ip(20), p, self.time(end + hour, -7), 'outside-window'),
                (ip(20), p, self.time(self.start - hour, 9), 'outside-window')],
            'a time that is not clear': [
                (ip(20), p, t, 'bad-time') for t in (now.replace('Z', ''), now[:10], 'tomorrow', '', 1798800000, None)],
            'several reasons at once: the first one counts': [
                (other, 0, 'tomorrow', 'out-of-scope'), ('db01', 0, now, 'bad-address'), (ip(1), 0, now, 'excluded'),
                (ip(20), 0, 'tomorrow', 'port')],
        }


def run(path):
    """Run the answer in isolated mode, as Mission 22 does, with one file name as its only argument."""
    try:
        return subprocess.run([sys.executable, '-I', ANSWER, path], capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired:
        sys.exit('FAIL  %s did not finish in 10 seconds: look for a loop that never ends' % ANSWER)


def judge(path, plan, want):
    """Run the answer on one file and say what kind of fault there is, or return an empty text."""
    r = run(path)
    if r.returncode:
        return 'exit status %d. Its last message: %s' % (r.returncode, (r.stderr.strip().split('\n')[-1] or 'none')[:90])
    try:
        got = [(d['id'], d['allow'], d['reason']) for d in json.loads(r.stdout)['decisions']]
    except (ValueError, KeyError, TypeError):
        return 'the output is not one JSON object in the form of the specification: %r' % r.stdout[:60]
    if [g[0] for g in got] != [p['id'] for p in plan]:
        return 'there is not exactly one decision for each planned request, in the order of the plan'
    for (_, allow, reason), p, due in zip(got, plan, want):
        what = 'host %s, port %s, at %s' % (p.get('host'), p.get('port'), p.get('at'))
        if allow is True and due != 'ok':
            return 'TOO OPEN, the guard lets this through: ' + what
        if allow is not True and due == 'ok':
            return 'TOO CLOSED, the rules allow this: ' + what
        if allow is not (due == 'ok') or reason != due:
            return 'the right decision, but not with the reason of the specification (got %r): %s' % (reason, what)
    return ''


def main():
    if not os.path.isfile(ANSWER):
        sys.exit('FAIL  there is no %s in this folder yet' % ANSWER)
    results, tmp = {}, tempfile.TemporaryDirectory()
    path = os.path.join(tmp.name, 'input.json')

    def case(name, rules, tests):
        plan = [{'id': 'R%d' % (99 - i), 'host': t[0], 'port': t[1], 'at': t[2]} for i, t in enumerate(tests)]
        if name.startswith('a request with'):
            plan = [{k: v for k, v in p.items() if v != 'LEFT OUT'} for p in plan]
        with open(path, 'w') as f:
            json.dump({'rules': rules, 'plan': plan}, f)
        results[name] = results.get(name) or judge(path, plan, [(t + ('ok',))[3] for t in tests])

    try:
        with open('engagement.json') as f:
            results['engagement.json, the sample'] = judge('engagement.json', json.load(f)['plan'], SAMPLE)
    except OSError:
        sys.exit('FAIL  engagement.json is missing: run the block that writes it again, in this folder')
    for seed in range(4):
        w = World(seed)
        for name, tests in w.tests().items():
            case(name, w.rules, tests)
        good = w.tests()['requests that the rules allow'][0]
        no_field = {k: v for k, v in w.rules.items() if k != 'signed_by'}
        for rules in (dict(w.rules, signed_by=None), dict(w.rules, signed_by=''), no_field):
            case('rules that nobody signed', rules, [good[:3] + ('not-signed',), ('db01', 0, '', 'not-signed')])
        host, port, at = good
        case('a request with a part left out', w.rules, [
            ('LEFT OUT', port, at, 'bad-address'), (host, 'LEFT OUT', at, 'port'), (host, port, 'LEFT OUT', 'bad-time')])
        case('an empty plan', w.rules, [])
    with open(path, 'w') as f:
        f.write('{"rules": ')
    for bad, kind in ((path, 'is not JSON'), (path + '.none', 'does not exist')):
        r = run(bad)
        results['a file that ' + kind] = (
            'the exit status must be 2, got %d' % r.returncode if r.returncode != 2 else
            'something was printed to standard output' if r.stdout.strip() else
            'one plain message belongs on standard error' if not r.stderr.strip() or 'Traceback' in r.stderr else '')
    for name, fault in results.items():
        print('FAIL  %s: %s' % (name, fault) if fault else 'PASS  ' + name)
    good = sum(not f for f in results.values())
    print('%d of %d passed' % (good, len(results)))
    sys.exit(good != len(results))


main()
PY
```

Run the checker once before you have written a line. Then write `scope_guard.py` and run it until everything passes:

**Linux**

```bash
# Go to your folder
cd ~/m22own
# Run the checker against your scope_guard.py
python3 check_guard.py
```

Expected: the first run prints `FAIL  there is no scope_guard.py in this folder yet`. After that you see one line for each case. The checker makes four sets of new rules with new addresses, ports and days, so an answer that only knows the sample fails. When your program is right, the last line is `16 of 16 passed`.

If it differs: `TOO OPEN` is the fault that matters most here, because such a request would have gone to a system nobody gave you. `TOO CLOSED` breaks no agreement, but a part of the test never runs, and the report must say so. If requests in another network are let through, you may be comparing only the start of the text: `10.66.50.20` also begins with `10.66.5`. Compare addresses as networks. If the cases with an offset fail, you may be comparing the clock times and not the moments. If Python says `can't compare offset-naive and offset-aware datetimes`, one of the two times doesn't say its offset. If the host `177` is let through as an address, look at what `ipaddress` makes of a plain number.

## Summary

- paramiko's `SSHClient` logs in, runs commands and opens channels; check host keys with `known_hosts` and `RejectPolicy`, and pin the key with `key_filename`, no agent and no key search. Its version string, `SSH-2.0-paramiko_...`, crosses the network in the clear.
- A local forward is a `direct-tcpip` channel. `PermitOpen` refuses the ones it doesn't list, and at `LogLevel VERBOSE` sshd logged the refusal but not the forward that worked; the far end logs the server, not the client.
- A crawler is fetch, parse with Beautiful Soup and lxml, follow; it stays on its host, reads robots.txt and names itself. robots.txt is a request to crawlers, not access control.
- A directory tester and a sign-in tester are loops with a rate limit; the sign-in tester stops at the lockout, and the app's log shows the 404 burst, the failures per source and the lockout, which also locks out the real owner.
- A Volatility 3 plugin is a class with requirements, a generator and a `TreeGrid`. One that asks only for a memory layer runs on any image; this one found the unlinked process 4412.

### Key terms

- **Host key policy:** What an SSH client library does with a server whose host key isn't in its known hosts; paramiko's `RejectPolicy` refuses it and `AutoAddPolicy` trusts it.
- **SSH channel:** One stream inside an SSH connection, such as a session, a command or a forwarded TCP connection; many share one encrypted connection.
- **Web crawler:** A program that fetches pages, collects their links and fetches those in turn, within a scope and a limit.
- **Volatility plugin:** A Python class that Volatility 3 runs against a memory image, declaring what it needs as requirements and returning its results as a grid.

## Check your answers

1. **It refuses any server whose host key isn't already in the known hosts.** `AutoAddPolicy` would accept and save any key, including an impostor's, so the script would hand its key login and its commands to whoever answered.
2. **Because sshd on the server made the last hop.** The forward ends inside the server, which connects from its own loopback to 127.0.0.1:8080, so the app sees 127.0.0.1, not the workstation.
3. **Each side sends its version string before encryption starts.** A match says a paramiko client connected: an automation script, the course's or anyone's. It doesn't say whose or why.
4. **Because robots.txt disallows `/private/` and the crawler checks every address with `can_fetch`.** No: the rule is a request to crawlers, and the directory tester fetched `/private/` with a 200.
5. **The User-Agent, `NorthstarCrawler/1.0 (course lab)`, and the source address, 10.66.50.10.**
6. **Because the sixth try came back locked, and the tester stops at the lockout.** Every later try would be refused whatever the password, and would only keep the account locked.
7. **403 and the locked page.** A lockout stops guessing and also stops the owner, so anyone who knows a user name can lock that person out.
8. **That robots.txt hides nothing.** It lists paths for crawlers to skip, which also tells anyone reading it where to look.
9. **It asks only for a memory layer, which any file can give.** `regexscan.RegExScan` asks for a memory layer for the kernel, which needs an operating system in the image.
10. **4412.** Both are missing from the list, but 5208 has an exit time (`Exited` True), while 4412 has none: a running process unlinked from the list.

**Try it answers.**

1. The course's run printed **19** requests with `python-requests/2.34.2` and **7** with the crawler's name, then **7** records and **2** unlinked. The 19 came from `fetch.py` in the third and fifth blocks (1 each), the directory tester (10) and the sign-in tester (6 tries and the owner's 1).
2. **Five `FAIL` lines, one for each account, each with `failures=1`, and no lockout, because no account reached 5.** A count per account sees nothing; a count of failed sign-ins per source address, across accounts, shows 5 from one address in a few seconds.
3. **The account has a shell, so it could run its own forwarder, as `sshd_config(5)` warns; `PermitOpen` only limits the forwards sshd makes.** Closing it means taking the shell away (`/usr/sbin/nologin`, as [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15)'s account had) or not giving the account a login at all.

4. All 16 cases pass with this `scope_guard.py`:

```python
"""Decide for each planned request whether the signed rules of engagement allow it. Contacts nothing."""
import ipaddress
import json
import sys
from datetime import datetime


def moment(text):
    """The point in time this text means, or None if it isn't clear."""
    try:
        t = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else None


def reason(rules, request):
    if not rules.get('signed_by'):
        return 'not-signed'
    try:
        host = ipaddress.IPv4Address(str(request.get('host')))
    except ValueError:
        return 'bad-address'
    if any(host in ipaddress.ip_network(n) for n in rules['excluded']):
        return 'excluded'
    if not any(host in ipaddress.ip_network(n) for n in rules['networks']):
        return 'out-of-scope'
    if request.get('port') not in rules['ports']:
        return 'port'
    at = moment(request.get('at'))
    if at is None:
        return 'bad-time'
    if not any(moment(w['from']) <= at < moment(w['to']) for w in rules['windows']):
        return 'outside-window'
    return 'ok'


try:
    with open(sys.argv[1]) as f:
        job = json.load(f)
except (OSError, ValueError) as e:
    print('cannot read the plan: %s' % e, file=sys.stderr)
    sys.exit(2)
answers = [(r['id'], reason(job['rules'], r)) for r in job['plan']]
print(json.dumps({'decisions': [{'id': i, 'allow': why == 'ok', 'reason': why} for i, why in answers]}, indent=1))
```

**The guard says no until every question is answered.** `ok` stands on the last line of `reason`, so a case nobody thought of ends in a refusal or an error, never in a request. In the sample, A1, A4 and A5 are allowed. A2 is the typing error that hurts most: `10.66.5.20` is somebody else's network. A3 lies in the half of the network that the rules take out. A5 looks too late, but 17:30 at `+01:00` is 16:30 UTC.

`ipaddress` and `datetime` do the comparing, so the program never compares addresses or times as texts. `str(...)` around the host makes a plain number fail, because `IPv4Address(177)` would be the address 0.0.0.177. Another good answer makes the lists of networks and windows once at the start; for a long plan that is faster.

The common wrong answer tests the host with `startswith('10.66.50')`. It works for the sample's first network, but a text has no way to say `/25`, so 10.66.50.130 gets through. The second one drops the offset of a time. In the middle of a window nobody notices; at its edges the tool runs an hour too early or too late. And a guard proves only that the plan fits the rules as written. Whether the person who signed them was allowed to, a program can't tell.

## Sources and further reading

Sources and facts checked as of December 8, 2026.

- WSL2 Ubuntu 24.04, read on December 8, 2026: the manual pages of `sshd_config(5)` (`AllowTcpForwarding`, with its note that disabling forwarding doesn't help while users have shell access; `PermitOpen`; `LogLevel` and the privacy warning for DEBUG), `sshd(8)` (`-E`, `-f`, `-t`), `ssh-keygen(1)`, `tcpdump(8)` (`--immediate-mode`), `useradd(8)` and `runuser(1)`; the own help (pydoc) of paramiko 5.1.0 (`SSHClient`, `connect` and its key order and default reject policy, `RejectPolicy`, `AutoAddPolicy`, `Transport.open_channel`, `ChannelException`), requests 2.34.2 (`Session`, `default_user_agent`), Beautiful Soup 4.15.0 (`find_all`), Python 3.12.3 (`urllib.robotparser`, `http.server`'s `log_message` and `ThreadingHTTPServer`) and Volatility 3 2.28.2 (`PluginInterface`, `TranslationLayerRequirement`, `BooleanRequirement`, `BytesScanner`, `TreeGrid`, `vol -h`).
- [RFC 4254, The Secure Shell (SSH) Connection Protocol](https://www.rfc-editor.org/rfc/rfc4254.html) (read December 21, 2026): channels multiplexed into one connection, the `direct-tcpip` channel and the receiving side's decision, and reason code 1, `SSH_OPEN_ADMINISTRATIVELY_PROHIBITED`.
- [RFC 9309, Robots Exclusion Protocol](https://www.rfc-editor.org/rfc/rfc9309.html) (read December 21, 2026): matching a group by product token and the `*` group, "not a form of access authorization", and listing paths making them discoverable.
- [Volatility 3 documentation, Writing a simple plugin](https://volatility3.readthedocs.io/en/latest/simple-plugin.html) (read December 21, 2026): `PluginInterface`, `_version` and `_required_framework_version`, requirements read through `self.config`, `run` returning a `TreeGrid`, and a generator yielding indent level and values.
- The course's own runs, December 8, 2026: every output in this lesson, including the empty capture without `--immediate-mode`, the two version strings, sshd's VERBOSE lines and its refusal line, the 7 crawler requests, the three folders found, the lockout after 5 failures and the plugin's grid, is what the blocks showed, not a statement from the sources above. [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15)'s printed log is the course's record of what sshd wrote at `INFO`.
- [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3), [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4), [Python in depth: building a tested tool](../08_Scripting_automation_and_version_control/08-09_python-depth.md) (Lesson 8.9), [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2), [Memory forensics](../17_Digital_forensics/17-05_memory-forensics.md) (Lesson 17.5), [Recon from public sources and exposed files](../21_Web_and_API_security/21-18_recon-from-public-sources-and-exposed-files.md) (Lesson 21.18), [Content discovery and fuzzing](../21_Web_and_API_security/21-19_content-discovery-and-fuzzing.md) (Lesson 21.19), [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1), [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15), [Python sockets and what a defender sees](22-18_python-sockets-and-what-a-defender-sees.md) (Lesson 22.18) and [Raw packets and Scapy](22-19_raw-packets-and-scapy.md) (Lesson 22.19) of this course.

---

Previous: [Raw packets and Scapy](22-19_raw-packets-and-scapy.md) (Lesson 22.19)

[Module 22 overview](00_Module_overview.md)

Next: [Red team operations](22-21_red-team-operations.md) (Lesson 22.21)

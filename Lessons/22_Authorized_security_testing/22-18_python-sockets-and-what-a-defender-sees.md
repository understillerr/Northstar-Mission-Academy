# Lesson 22.18: Python sockets and what a defender sees

Module 22: Authorized security testing · about 90 minutes · status: reviewed · facts checked 2026-12-08

## Why this matters

Testers write small network tools all the time: a client that sends one odd message, a listener that catches a file, a relay that shows every byte between two programs, a scanner shaped to one job. Python's `socket` and `ssl` modules are enough for all of them, and the tools are short enough to read in a minute. Defenders need the same skill from the other side. Every one of these tools leaves something behind: a listening socket with a program's name on it, a packet in a capture, a line in a service's log, a counter in a firewall. If you have written the tool yourself, you know exactly which marks to look for, and you can tell an approved admin script from something that shouldn't be there.

In this lesson you write six small tools in Python and run each against a server in a lab network inside your WSL2: TCP and UDP clients and servers, a netcat replacement that moves a file, a logging proxy, a TLS client and server, and a rate-limited port scanner. After each one you look at what it set off from the defender's chair, and in the last section you turn those marks into a detector and a firewall control, then prove both with the same scanner.

## Before you start

- Recall the TCP handshake, resets, UDP, ports, listening sockets and `ss`, from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- Recall `tcpdump -w`, `-r`, `-A` and filters, from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6), and nftables tables, chains, sets and counters, from [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1).
- Recall functions, exceptions and `with` blocks in Python, from [Python in depth: building a tested tool](../08_Scripting_automation_and_version_control/08-09_python-depth.md) (Lesson 8.9).
- Recall certificates and trust, from [Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4), and the TLS handshake, certificate validation and the server name a client sends, from [TLS](../09_Cryptography_and_PKI/09-05_tls.md) (Lesson 9.5).
- Recall Nmap's connect scan and port states, from [Reconnaissance and enumeration](22-02_recon.md) (Lesson 22.2), and why every test needs written permission, from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1).
- Recall network namespaces on a Linux bridge as a lab network, the list taken before and after a lab, and stopping the programs in each namespace, from [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15) and [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17).

Everything runs in your WSL2 Ubuntu 24.04 terminal, and nothing needs installing: Python, OpenSSL, tcpdump, nftables and iproute2 are already there. Most blocks use sudo, because making namespaces, capturing and changing a namespace's firewall need root. The Python tools themselves run as you, through `runuser`, because a tool that listens on a port above 1023 doesn't need root. sudo may ask for your password.

**Work only on a system you administer, and in one sitting.** The blocks add four network namespaces and run servers, proxies and tcpdump in them. The namespaces have no route to your real network, and no block sends anything outside 10.66.50.0/24; if you have to stop in between, run the cleanup block, the last one in the third section, first. Every tool here is pointed only at the lab's own server. Scanning or relaying anything you don't own or have written permission to test is not a lab exercise.

The course ran every block on December 8, 2026, in WSL2 Ubuntu 24.04 (kernel 6.18.58.1-microsoft-standard-WSL2) from a fresh home folder, with Python 3.12.3, OpenSSL 3.0.13, tcpdump 4.99.4, nftables 1.0.9 and iproute2 6.1.0. Your machine picks random port numbers and process numbers, so the blocks print those as `<port>`, `<pid>` and `<fd>`; everything else should match.

## What you'll be able to do

- Write a TCP and a UDP client and server with Python's `socket` module, and find each listener with `ss` and in a capture.
- Write a netcat replacement and a logging TCP proxy, and say what a capture and a server's log show for each.
- Wrap a connection in TLS with the `ssl` module, and say what a relay in the middle can and can't read.
- Write a rate-limited connect scanner, read its trail in a capture and in service logs, catch it with a detector and an nftables dynamic set, and prove the control by scanning again.

## Sockets from Python

### The problem

`ss` showed you sockets that other people's programs had opened. This time the program is yours. Which calls make a server, which make a client, and what does each leave on the server for a defender to find?

### Four calls for a server, one for a client

Python's `socket` module wraps the operating system's socket calls almost one to one. A TCP server makes a socket with `socket.socket(AF_INET, SOCK_STREAM)` (`AF_INET` means IPv4, `SOCK_STREAM` means TCP), then makes four calls:

- `bind((address, port))` claims an address and port on this host.
- `listen(n)` turns it into a listening socket; `n` is how many connections not yet accepted the system will hold before it refuses new ones.
- `accept()` waits for a client and returns a new socket for that one conversation, plus the client's address. The listening socket keeps listening.
- `recv(size)` and `sendall(data)` read and write bytes on the conversation's socket. TCP carries a stream of bytes, not messages. When the other side closes its half, `recv` returns an empty result, and the tools in this lesson stop reading there.

A client needs one call: `socket.create_connection((address, port), timeout)` makes the socket and connects it, which is the three-way handshake. The operating system picks the client's own port, an ephemeral port, unless you ask for one. `socket.create_server(address)` is the same kind of shortcut for the server side: it makes the socket, binds it and listens.

The server in the next block also sets `SO_REUSEADDR` before `bind`. The `socket(7)` manual says it lets a socket bind to an address again unless a socket is already listening there; without it, a server you stop and restart at once can be refused its port for a while.

### Worked example: build the lab

The first block takes a list of what the lab will add (network namespaces, and any python3 or tcpdump already running) before it adds anything. Then it builds a switch, a Linux bridge called `br0` in its own namespace, and plugs three hosts into it with veth cables: your workstation (`m22-ws`, 10.66.50.10), a machine in the middle (`m22-mid`, 10.66.50.30) and a server (`m22-srv`, 10.66.50.20). IPv6 stays off, so the captures hold only this lesson's traffic.

**Linux**

```bash
# Make this lesson's folder in your lab terminal and stand in it
mkdir -p ~/m22lab/sockets && cd ~/m22lab/sockets
# Record what this lab will add, before it adds anything: network namespaces and any python3 or tcpdump running
{ ip netns list; pgrep -a python3; pgrep -a tcpdump; } > before.txt 2>/dev/null
# Make four network namespaces: a switch, your workstation (ws), a machine in the middle (mid) and a server (srv)
for n in m22-sw m22-ws m22-mid m22-srv; do sudo ip netns add $n; sudo ip -n $n link set lo up; done
# Keep IPv6 off in all four, so the captures hold only this lesson's traffic
for n in m22-sw m22-ws m22-mid m22-srv; do sudo ip netns exec $n sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1; done
# The switch: a bridge called br0 in the switch's namespace
sudo ip -n m22-sw link add br0 type bridge && sudo ip -n m22-sw link set br0 up
# The workstation's cable: its end w0, the switch's end is port p-ws
sudo ip link add w0 netns m22-ws address 02:00:00:00:50:10 type veth peer name p-ws netns m22-sw
# The middle machine's cable: m0, port p-mid
sudo ip link add m0 netns m22-mid address 02:00:00:00:50:30 type veth peer name p-mid netns m22-sw
# The server's cable: s0, port p-srv
sudo ip link add s0 netns m22-srv address 02:00:00:00:50:20 type veth peer name p-srv netns m22-sw
# Plug the three ports into the switch and bring them up
for p in p-ws p-mid p-srv; do sudo ip -n m22-sw link set $p master br0 up; done
# Give each host its address on 10.66.50.0/24 and bring its card up: the workstation
sudo ip -n m22-ws addr add 10.66.50.10/24 dev w0 && sudo ip -n m22-ws link set w0 up
# The middle machine
sudo ip -n m22-mid addr add 10.66.50.30/24 dev m0 && sudo ip -n m22-mid link set m0 up
# The server
sudo ip -n m22-srv addr add 10.66.50.20/24 dev s0 && sudo ip -n m22-srv link set s0 up
# Give the cables a second to come up
sleep 1
# The workstation pings the server and the middle machine once each (-W 1: wait at most a second)
sudo ip netns exec m22-ws ping -c 1 -W 1 10.66.50.20 > /dev/null && sudo ip netns exec m22-ws ping -c 1 -W 1 10.66.50.30 > /dev/null && echo "both answer"
```

```text
both answer
```

Both hosts answer, so the network works.

### Worked example: a TCP echo server and its client

The next block writes `tcp_echo.py`, which answers each message with `echo: ` and the message and logs who sent it, and `tcp_client.py`, which sends one message and prints the answer. It starts the server on the server, as you, in the background. Then it does what a defender does first on a host: it lists every listening TCP socket with the program that owns it (`ss -Htlnp`: no header, TCP, listening, numeric, process).

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/sockets
# Write tcp_echo.py: a TCP server that answers each message with "echo: " and the message, and logs who sent it
cat > tcp_echo.py <<'PY'
"""A TCP echo server. usage: tcp_echo.py ADDRESS PORT"""
import socket
import sys

host, port = sys.argv[1], int(sys.argv[2])
# AF_INET: IPv4 addresses. SOCK_STREAM: TCP.
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
# Let a restarted server take the same port at once
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
# Claim the address and port, then start accepting (5: how many may wait)
srv.bind((host, port))
srv.listen(5)
print('listening on %s:%d' % (host, port), flush=True)
while True:
    # accept() waits for a client and returns a new socket for that one conversation
    conn, (peer, peer_port) = srv.accept()
    with conn:
        data = conn.recv(4096)
        print('connection from %s, %d bytes' % (peer, len(data)), flush=True)
        # a client that sent nothing gets nothing back
        if data:
            conn.sendall(b'echo: ' + data)
PY
# Write tcp_client.py: connect, send one message, print the answer and the port this side used
cat > tcp_client.py <<'PY'
"""A TCP client. usage: tcp_client.py ADDRESS PORT MESSAGE"""
import socket
import sys

host, port, message = sys.argv[1], int(sys.argv[2]), sys.argv[3]
# create_connection() makes the socket and connects it (the three-way handshake) in one call
with socket.create_connection((host, port), timeout=5) as s:
    local_port = s.getsockname()[1]
    s.sendall(message.encode() + b'\n')
    print(s.recv(4096).decode().rstrip())
    print('this side used port', 'above 1023' if local_port > 1023 else local_port)
PY
# Start the server on the server, as you (not root), in the background; its log goes to echo.log
sudo ip netns exec m22-srv runuser -u "$(id -un)" -- python3 -u tcp_echo.py 10.66.50.20 9000 > echo.log 2>&1 &
# Give it a second to start
sleep 1
# What a defender sees on the server: every listening TCP socket, with the program that owns it (pid and fd hidden)
sudo ip netns exec m22-srv ss -Htlnp | sed -E 's/pid=[0-9]+,fd=[0-9]+/pid=<pid>,fd=<fd>/'
# The workstation sends a message
sudo ip netns exec m22-ws python3 tcp_client.py 10.66.50.20 9000 "hello from ws"
# The server's log
cat echo.log
```

```text
LISTEN 0      5      10.66.50.20:9000 0.0.0.0:* users:(("python3",pid=<pid>,fd=<fd>))
echo: hello from ws
this side used port above 1023
listening on 10.66.50.20:9000
connection from 10.66.50.10, 14 bytes
```

`ss` named the program, `python3`, and the exact address and port it bound, `10.66.50.20:9000`. That one line is how most unexpected listeners are found: a port nobody can explain, owned by an interpreter. The process number that `ss` hides here is the next step on a real host: `ps` or `/proc/PID/cmdline` shows the script's name and who started it. The client's own port was above 1023, chosen by the operating system, and the server's log named the client's address and the 14 bytes it sent, the 13 characters and a newline.

### Worked example: UDP, where nothing is connected

UDP has no handshake and no connection. A UDP server binds and then calls `recvfrom`, which returns each datagram with its sender's address, and answers with `sendto` to that address. The next block writes such a server and a client, and sends one datagram to the server's port and one to a port where nothing listens. A capture on the server's card records both, with any ICMP messages.

The client calls `connect()` on its UDP socket. On UDP that sends nothing: it fixes the peer, so the kernel can hand an error about that peer back to the socket. The `udp(7)` manual lists `ECONNREFUSED`, "No receiver was associated with the destination address", which Python raises as `ConnectionRefusedError`.

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/sockets
# Write udp_echo.py: a UDP server; there is no connection, each datagram arrives with its sender's address
cat > udp_echo.py <<'PY'
"""A UDP echo server. usage: udp_echo.py ADDRESS PORT"""
import socket
import sys

host, port = sys.argv[1], int(sys.argv[2])
# SOCK_DGRAM: UDP
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
srv.bind((host, port))
while True:
    data, (peer, peer_port) = srv.recvfrom(4096)
    print('datagram from %s, %d bytes' % (peer, len(data)), flush=True)
    srv.sendto(b'echo: ' + data, (peer, peer_port))
PY
# Write udp_client.py: send one datagram and wait at most a second for an answer
cat > udp_client.py <<'PY'
"""A UDP client. usage: udp_client.py ADDRESS PORT MESSAGE"""
import socket
import sys

host, port, message = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
# connect() on UDP sends nothing: it fixes the peer, so the kernel can report an ICMP error back to this socket
s.connect((host, port))
s.send(message.encode() + b'\n')
try:
    print(s.recv(4096).decode().rstrip())
except ConnectionRefusedError:
    print('port %d: refused (an ICMP port unreachable came back)' % port)
except TimeoutError:
    print('port %d: no answer in a second' % port)
PY
# Capture UDP and ICMP on the server's card in the background; -Z: the file is yours; $! is its process number
sudo ip netns exec m22-srv tcpdump -i s0 -nn -U -Z "$(id -un)" -w udp.pcap udp or icmp > /dev/null 2>&1 & t=$!
# Start the UDP server on port 9001, as you
sudo ip netns exec m22-srv runuser -u "$(id -un)" -- python3 -u udp_echo.py 10.66.50.20 9001 > udp.log 2>&1 &
# Give both a second to start
sleep 1
# One datagram to the server's port, one to a port nothing listens on
sudo ip netns exec m22-ws python3 udp_client.py 10.66.50.20 9001 "hello over udp"; sudo ip netns exec m22-ws python3 udp_client.py 10.66.50.20 9002 "anyone there"
# What a defender sees on the server: listening UDP sockets
sudo ip netns exec m22-srv ss -Hulnp | sed -E 's/pid=[0-9]+,fd=[0-9]+/pid=<pid>,fd=<fd>/'
# Stop the capture and wait until it has written its last packet
sleep 1; sudo kill -INT $t; wait $t
# Read it back without times (-t); your random source port is shown as <port>
tcpdump -t -nn -r udp.pcap 2>/dev/null | sed -E 's/10\.66\.50\.10\.[0-9]+/10.66.50.10.<port>/'
```

```text
echo: hello over udp
port 9002: refused (an ICMP port unreachable came back)
UNCONN 0      0      10.66.50.20:9001 0.0.0.0:* users:(("python3",pid=<pid>,fd=<fd>))
IP 10.66.50.10.<port> > 10.66.50.20.9001: UDP, length 15
IP 10.66.50.20.9001 > 10.66.50.10.<port>: UDP, length 21
IP 10.66.50.10.<port> > 10.66.50.20.9002: UDP, length 13
IP 10.66.50.20 > 10.66.50.10: ICMP 10.66.50.20 udp port 9002 unreachable, length 49
```

The datagram to port 9001 got its echo. The one to port 9002 got an ICMP message back from the server's kernel, `udp port 9002 unreachable`, which is how the client knew to say refused. The same rule decides how scanners read UDP: an ICMP port unreachable means closed, and silence could mean an open service that didn't answer or a firewall that dropped the datagram. `ss -Hulnp` lists UDP sockets in state `UNCONN`, because a UDP socket has no connection to be in.

### Check your understanding

1. Which socket call returns a new socket for one client, and what happens to the listening socket after it?
2. What told the UDP client that port 9002 was closed, and why did its socket need `connect()` to hear it?
3. On a host you are checking, `ss` shows `python3` listening on a port nobody can explain. What do you look at next?

## Relaying and encrypting bytes

### The problem

A tester often needs to move a file between two lab machines, or to see exactly what a client and a server say to each other. The classic tool for the first is netcat; for the second, a proxy that sits between them. Both are a few lines of Python. What does each look like on the wire, and in the logs of the machines they touch? And what changes when the conversation is wrapped in TLS?

### Moving bytes, and closing one half

A netcat replacement has two modes: listen for one connection and write whatever arrives, or connect and send what you give it. The course's `pycat.py` does exactly that and nothing more. A tool like this could also be written to run a command for whoever connects. That would be a remote shell, the core of an implant, and this course doesn't write one. The defender's half of the lesson doesn't need it: a listener, a connection and bytes on the wire are what you look for either way.

The sender needs one more call. When it has sent the whole file, it calls `shutdown(SHUT_WR)`. The pydoc page says it shuts down the writing side of the socket. TCP sends a FIN, the listener's next `recv` comes back empty, and the listener knows the file is complete, while the reading side stays open. That is a **half-close**: one direction of a TCP connection closed, the other still open.

### Worked example: a netcat replacement moves a file

The block writes `pycat.py`, makes a 200-line file in which every line holds the word `CONFIDENTIAL`, starts pycat listening on the server and sends the file from the workstation, while a capture on the server's card records the port.

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/sockets
# Write pycat.py: a small netcat replacement that moves bytes and nothing else (it never runs a command)
cat > pycat.py <<'PY'
"""pycat: move bytes over TCP.
  pycat.py -l PORT      listen for one connection, write what arrives to standard output
  pycat.py HOST PORT    connect, send standard input, then close"""
import socket
import sys

if sys.argv[1] == '-l':
    # create_server() makes the socket, binds it to every address and listens, in one call
    srv = socket.create_server(('0.0.0.0', int(sys.argv[2])))
    conn, (peer, peer_port) = srv.accept()
    print('pycat: connection from %s' % peer, file=sys.stderr, flush=True)
    with conn:
        while True:
            chunk = conn.recv(65536)
            # an empty read means the sender closed its side: the transfer is complete
            if not chunk:
                break
            sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()
else:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5) as conn:
        conn.sendall(sys.stdin.buffer.read())
        # tell the other end nothing more is coming
        conn.shutdown(socket.SHUT_WR)
PY
# A file to move: 200 numbered lines, each marked CONFIDENTIAL
seq -f "line %g CONFIDENTIAL lab data" 1 200 > report.txt
# Capture the transfer's port on the server's card in the background, with $! saved
sudo ip netns exec m22-srv tcpdump -i s0 -nn -U -Z "$(id -un)" -w pycat.pcap tcp port 9100 > /dev/null 2>&1 & t=$!
# Start pycat listening on the server, as you; what arrives goes to received.txt
sudo ip netns exec m22-srv runuser -u "$(id -un)" -- python3 pycat.py -l 9100 > received.txt 2> pycat.log &
# Give both a second to start
sleep 1
# The workstation sends the file
sudo ip netns exec m22-ws python3 pycat.py 10.66.50.20 9100 < report.txt
# Stop the capture and wait until it has written its last packet
sleep 1; sudo kill -INT $t; wait $t
# Who connected, by pycat's own log
cat pycat.log
# Did the file arrive whole? Two SHA-256 sums, one per file
sha256sum report.txt received.txt | cut -c1-16,65-
# What anyone on the path could read: lines in the capture that hold the word CONFIDENTIAL (-A prints payloads as text)
tcpdump -nn -A -r pycat.pcap 2>/dev/null | grep -c CONFIDENTIAL
```

```text
pycat: connection from 10.66.50.10
749c45680009a272  report.txt
749c45680009a272  received.txt
200
```

The two SHA-256 sums match, so the file arrived whole. And the capture holds all 200 lines in readable text: `tcpdump -A` printed the payload and `grep -c` found 200 lines with the word. Anyone who can capture on the path can read a file sent this way. For a defender the transfer left three marks: a listener on the server while it waited, the connection from 10.66.50.10 in its log, and a capture full of plain text.

### A relay in the middle

A TCP proxy accepts a connection, opens its own connection to a target, and copies bytes between the two in both directions. `proxy.py` runs two threads per client, one for each direction, so either side may speak first, and prints a hex dump of every chunk it carries: the offset, the bytes in hex, and the same bytes as text with a dot for anything unprintable. When one side closes, the thread for that direction passes the close on with a half-close.

A relay changes what the server sees. The server's conversation is with the proxy, so its log names the proxy's address, not the client's.

### Worked example: the proxy and the server's log

The block starts the proxy on the middle machine: its port 8080 leads to the echo server on 10.66.50.20:9000. The workstation sends a message to the proxy.

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/sockets
# Write proxy.py: a logging TCP proxy that relays both ways and prints a hex dump of every chunk it carries
cat > proxy.py <<'PY'
"""A logging TCP proxy. usage: proxy.py LISTEN_PORT TARGET_ADDRESS TARGET_PORT"""
import socket
import sys
import threading

lport, thost, tport = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
# one lock, so two threads never print in the middle of each other's dump
lock = threading.Lock()


def hexdump(data, width=16):
    for i in range(0, len(data), width):
        row = data[i:i + width]
        text = ''.join(chr(b) if 32 <= b < 127 else '.' for b in row)
        print('  %04x  %-47s  %s' % (i, row.hex(' '), text), flush=True)


def relay(src, dst, label):
    while True:
        chunk = src.recv(4096)
        if not chunk:
            break
        with lock:
            print('%s %d bytes' % (label, len(chunk)), flush=True)
            hexdump(chunk)
        dst.sendall(chunk)
    # pass the close on to the other side
    dst.shutdown(socket.SHUT_WR)


srv = socket.create_server(('0.0.0.0', lport))
print('proxy: port %d to %s:%d' % (lport, thost, tport), flush=True)
while True:
    client, (peer, peer_port) = srv.accept()
    target = socket.create_connection((thost, tport), timeout=5)
    print('client %s connected; proxy opened %s:%d' % (peer, thost, tport), flush=True)
    # one thread per direction, so either side may talk first
    threading.Thread(target=relay, args=(client, target, 'client->server'), daemon=True).start()
    threading.Thread(target=relay, args=(target, client, 'server->client'), daemon=True).start()
PY
# Start the proxy on the middle machine, as you: port 8080 there leads to the echo server
sudo ip netns exec m22-mid runuser -u "$(id -un)" -- python3 -u proxy.py 8080 10.66.50.20 9000 > proxy.log 2>&1 &
# Give it a second to start
sleep 1
# The workstation talks to the proxy, not to the server
sudo ip netns exec m22-ws python3 tcp_client.py 10.66.50.30 8080 "hello via mid"
# Give the proxy a second to log the close
sleep 1
# The proxy's log: who came in, where it went, and every byte both ways
cat proxy.log
# The server's log: the last connection it saw came from the middle machine
tail -n 1 echo.log
# What a defender on the middle machine sees: its two connections for this conversation are gone; its listener stays
sudo ip netns exec m22-mid ss -Htlnp | sed -E 's/pid=[0-9]+,fd=[0-9]+/pid=<pid>,fd=<fd>/'
```

```text
echo: hello via mid
this side used port above 1023
proxy: port 8080 to 10.66.50.20:9000
client 10.66.50.10 connected; proxy opened 10.66.50.20:9000
client->server 14 bytes
  0000  68 65 6c 6c 6f 20 76 69 61 20 6d 69 64 0a        hello via mid.
server->client 20 bytes
  0000  65 63 68 6f 3a 20 68 65 6c 6c 6f 20 76 69 61 20  echo: hello via
  0010  6d 69 64 0a                                      mid.
connection from 10.66.50.30, 14 bytes
LISTEN 0      128    0.0.0.0:8080 0.0.0.0:* users:(("python3",pid=<pid>,fd=<fd>))
```

The proxy logged both sides of the conversation, byte for byte, with the message readable in the text column. The server's log line for the same message says `connection from 10.66.50.30`: the middle machine, not your workstation. That is why a server's own log can't say who is really behind a connection, and why investigations join logs from each hop: the proxy's log ties 10.66.50.10 to the connection it opened. After the conversation only the proxy's listener is left on the middle machine, `python3` on `0.0.0.0:8080`, every address on the host.

### TLS around a socket

The `ssl` module wraps a connected socket in TLS. A server makes a context with `ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)`, which is the setting for the server side, loads its certificate and key, and wraps each accepted socket with `server_side=True`; the handshake happens inside the wrap. A client makes a context with `create_default_context()`, optionally naming the one CA file it trusts with `cafile`, and wraps its socket with `server_hostname`, the name it means to reach. In this Python, that client context checks the chain (`verify_mode` is `CERT_REQUIRED`) and the name (`check_hostname` is true); the course printed both. If either check fails, `wrap_socket` raises `ssl.SSLCertVerificationError`, whose `verify_message` the Python documentation calls a human readable string of the verification error.

The name the client asks for also travels in the ClientHello as the server name indication, in the clear. RFC 8446 says that in TLS 1.3 every handshake message after the ServerHello is encrypted, the server's certificate included.

When one side refuses the other, it says so with a **TLS alert**: a short TLS record whose content type is 21, carrying a level (1 warning, 2 fatal) and a description number, as RFC 8446 lays them out. Python's server logs the name of an alert it receives.

### Worked example: TLS through the same kind of relay

The block makes a key and a self-signed certificate for the name `srv.lab` with `openssl req` (`-x509`: a certificate, not a request; `-noenc`: the key has no passphrase; `-addext`: the name in the subject alternative name), writes a TLS echo server and a TLS client, and starts a second proxy on the middle machine, port 8443 to the TLS server. Then the workstation connects through the proxy three times with the message `SECRET-7731`: trusting `srv.crt` and asking for `srv.lab`; asking for `other.lab`; and trusting only the system's CAs. A capture on the middle machine's card records all three.

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/sockets
# Make a key and a self-signed certificate for the name srv.lab, valid one day (-noenc: the key has no passphrase)
openssl req -x509 -newkey rsa:2048 -noenc -keyout srv.key -out srv.crt -days 1 -subj /CN=srv.lab -addext subjectAltName=DNS:srv.lab 2> /dev/null
# Show who the certificate names
openssl x509 -in srv.crt -noout -subject -ext subjectAltName
# Write tls_echo.py: the echo server again, with TLS wrapped around each accepted connection
cat > tls_echo.py <<'PY'
"""A TLS echo server. usage: tls_echo.py ADDRESS PORT CERT KEY"""
import socket
import ssl
import sys

host, port, cert, key = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
# Purpose.CLIENT_AUTH: settings for the server side (it will check clients only if told to)
ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
ctx.load_cert_chain(cert, key)
srv = socket.create_server((host, port))
while True:
    raw, (peer, peer_port) = srv.accept()
    try:
        # the handshake happens here; after it, recv and send are encrypted
        with ctx.wrap_socket(raw, server_side=True) as conn:
            data = conn.recv(4096)
            print('TLS from %s, %s, %d bytes' % (peer, conn.version(), len(data)), flush=True)
            conn.sendall(b'echo: ' + data)
    except OSError as e:
        # ssl.SSLError carries a short reason; other socket errors only their class name
        print('TLS failed from %s: %s' % (peer, getattr(e, 'reason', None) or type(e).__name__), flush=True)
PY
# Write tls_client.py: connect, check the certificate against a CA file and a name, then send one message
cat > tls_client.py <<'PY'
"""A TLS client. usage: tls_client.py ADDRESS PORT NAME CAFILE MESSAGE (CAFILE - : the system's CAs)"""
import socket
import ssl
import sys

host, port, name, cafile, message = sys.argv[1:6]
# the default client context checks the certificate chain and the name; cafile says which CA to trust
ctx = ssl.create_default_context(cafile=None if cafile == '-' else cafile)
try:
    with socket.create_connection((host, int(port)), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=name) as s:
            s.sendall(message.encode() + b'\n')
            print(s.version(), s.recv(4096).decode().rstrip())
except ssl.SSLCertVerificationError as e:
    print('refused:', e.verify_message)
PY
# Start the TLS server on the server, as you, on port 8443
sudo ip netns exec m22-srv runuser -u "$(id -un)" -- python3 -u tls_echo.py 10.66.50.20 8443 srv.crt srv.key > tls.log 2>&1 &
# Start a second proxy on the middle machine: its port 8443 leads to the TLS server
sudo ip netns exec m22-mid runuser -u "$(id -un)" -- python3 -u proxy.py 8443 10.66.50.20 8443 > proxy-tls.log 2>&1 &
# Capture port 8443 on the middle machine's card, with $! saved
sudo ip netns exec m22-mid tcpdump -i m0 -nn -U -Z "$(id -un)" -w tls.pcap tcp port 8443 > /dev/null 2>&1 & t=$!
# Give all three a second to start
sleep 1
# Through the proxy, trusting srv.crt and asking for srv.lab: the message is SECRET-7731
sudo ip netns exec m22-ws python3 tls_client.py 10.66.50.30 8443 srv.lab srv.crt "SECRET-7731"
# The same, asking for a name the certificate doesn't hold
sudo ip netns exec m22-ws python3 tls_client.py 10.66.50.30 8443 other.lab srv.crt "SECRET-7731"
# The same, trusting only the system's CAs
sudo ip netns exec m22-ws python3 tls_client.py 10.66.50.30 8443 srv.lab - "SECRET-7731"
# Stop the capture and wait until it has written its last packet
sleep 1; sudo kill -INT $t; wait $t
# The server's log
cat tls.log
# How many times the proxy carried the message in readable form, and the bytes it relayed in all
grep -c SECRET proxy-tls.log; grep -o '^client->server [0-9]*' proxy-tls.log | awk '{s += $2} END {print "client->server bytes:", s}'
# The name each client asked for travels in the clear (the server name indication); the message doesn't
tcpdump -nn -A -r tls.pcap 2>/dev/null | grep -o -E 'srv\.lab|other\.lab|SECRET' | sort | uniq -c
```

```text
subject=CN = srv.lab
X509v3 Subject Alternative Name:
    DNS:srv.lab
TLSv1.3 echo: SECRET-7731
refused: Hostname mismatch, certificate is not valid for 'other.lab'.
refused: self-signed certificate
TLS from 10.66.50.30, TLSv1.3, 12 bytes
TLS failed from 10.66.50.30: SSLV3_ALERT_BAD_CERTIFICATE
TLS failed from 10.66.50.30: TLSV1_ALERT_UNKNOWN_CA
0
client->server bytes: 1679
      2 other.lab
      4 srv.lab
```

The first connection worked, over TLS 1.3. The other two were refused by the client before it sent anything: `Hostname mismatch` for `other.lab`, and `self-signed certificate` with no CA file that trusts it. The server's log shows the same three from its side: one message of 12 bytes, then a `SSLV3_ALERT_BAD_CERTIFICATE` and a `TLSV1_ALERT_UNKNOWN_CA`, the alerts the refusing client sent. A defender watching a server's TLS errors can learn that clients are rejecting its certificate, a sign of a wrong name, an expired certificate or something in the path presenting another certificate.

The proxy relayed 1679 bytes from the clients and printed none of them as `SECRET`: it carried the conversation without being able to read it. The capture on the middle machine shows what does travel in the clear: the names. `srv.lab` appeared 4 times and `other.lab` twice, because each of the three ClientHellos crossed the middle machine's card twice, once arriving from the workstation and once leaving for the server. `SECRET` appeared nowhere, so `uniq -c` printed no line for it. To read the message, a relay would have to end the TLS itself with a certificate for `srv.lab` that the client trusts; the client's two checks are what stop that.

### Check your understanding

4. What does `shutdown(SHUT_WR)` tell the other end, and what can still happen on the connection afterward?
5. The echo server's log named 10.66.50.30 for the proxied message. How would an investigator find the real client?
6. A relay carried a TLS 1.3 conversation without its key. Name one thing it could read, and one it couldn't.

## A port scanner and its trail

### The problem

[Reconnaissance and enumeration](22-02_recon.md) (Lesson 22.2) ran Nmap's connect scan. Underneath, a connect scanner is the TCP client from the first section in a loop. What does a scan look like on the target, in a capture and in the logs of the services it touches, and what can the target do about it?

### Open, closed and filtered

A **connect scan** tries a full TCP connection to each port with the operating system's own `connect` call, the way any client does, so it needs no root. `scan.py` reads each try's result with `connect_ex`, which pydoc describes as `connect` returning an error number instead of raising an exception:

- 0: the handshake finished, so something listens. The port is open, and the scanner closes the connection at once.
- `ECONNREFUSED`: the host answered the SYN with a reset. RFC 9293 says a TCP sends a reset in reply to any segment for a connection that doesn't exist, except another reset. The port is closed.
- Anything else within the timeout of half a second: no answer came. That is a **filtered port**: the scanner can't tell whether a firewall dropped the SYN or the host is gone.

`scan.py` waits a fixed time between tries. That is its rate limit: it keeps the load on the target small, and, as you'll see, it changes which detections fire.

![A connect scan reads each port's result with connect_ex: 0 means open, ECONNREFUSED means the host answered with a reset and the port is closed, and no answer within half a second means filtered. A fixed wait between tries is the scanner's rate limit.](assets/22-18-open-closed-filtered.svg)

### Worked example: scan the server and read the trail

The block writes `scan.py` and `detect.py`. The detector reads tcpdump's text and, for each source, counts the different ports its bare SYNs (flags exactly `[S]`, the first packet of a handshake) reached, then says `SCAN` at or above a limit you give it. A capture on the server's card records the scan of ports 1 to 1024, 8443 and 9000, 0.01 seconds apart.

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/sockets
# Write scan.py: a TCP connect scanner, one try at a time with a pause between tries (the rate limit)
cat > scan.py <<'PY'
"""A rate-limited TCP connect scanner. usage: scan.py ADDRESS PORTS DELAY  (PORTS like 1-1024,8443)"""
import errno
import socket
import sys
import time

host, spec, delay = sys.argv[1], sys.argv[2], float(sys.argv[3])
ports = []
for part in spec.split(','):
    first, _, last = part.partition('-')
    ports += range(int(first), int(last or first) + 1)
counts = {'open': 0, 'closed': 0, 'filtered': 0}
for port in ports:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    # connect_ex returns 0 when the handshake finished, an error number when it didn't
    code = s.connect_ex((host, port))
    s.close()
    if code == 0:
        state = 'open'
    elif code == errno.ECONNREFUSED:
        # the host answered the SYN with a reset: nothing listens there
        state = 'closed'
    else:
        # no answer before the timeout
        state = 'filtered'
    counts[state] += 1
    if state != 'closed':
        print('%d/tcp %s' % (port, state))
    time.sleep(delay)
print('%d ports: %d open, %d closed, %d filtered' % (len(ports), counts['open'], counts['closed'], counts['filtered']))
PY
# Write detect.py: read tcpdump's text from standard input and name every source that sent SYNs to many ports
cat > detect.py <<'PY'
"""Read tcpdump -nn text; report each source whose bare SYNs reached at least LIMIT different ports.
usage: tcpdump -nn -r FILE | detect.py LIMIT"""
import re
import sys

limit = int(sys.argv[1])
seen = {}
for line in sys.stdin:
    # a bare SYN: flags exactly [S], the first packet of a TCP handshake
    m = re.search(r'IP (\d+\.\d+\.\d+\.\d+)\.\d+ > (\d+\.\d+\.\d+\.\d+)\.(\d+): Flags \[S\],', line)
    if m:
        seen.setdefault((m.group(1), m.group(2)), set()).add(int(m.group(3)))
for (src, dst), ports in sorted(seen.items()):
    verdict = 'SCAN' if len(ports) >= limit else 'ok'
    print('%s -> %s: %d ports %s' % (src, dst, len(ports), verdict))
PY
# Capture every TCP packet on the server's card in the background, with $! saved
sudo ip netns exec m22-srv tcpdump -i s0 -nn -U -Z "$(id -un)" -w scan.pcap tcp > /dev/null 2>&1 & t=$!
# Give it a second to start
sleep 1
# Scan the server from the workstation: ports 1 to 1024, then 8443 and 9000, 0.01 seconds between tries
sudo ip netns exec m22-ws python3 scan.py 10.66.50.20 1-1024,8443,9000 0.01
# Stop the capture and wait until it has written its last packet
sleep 1; sudo kill -INT $t; wait $t
# What the server's card saw: bare SYNs from the workstation, and resets the server sent back
echo "SYNs in: $(tcpdump -nn -r scan.pcap 'src host 10.66.50.10 and tcp[tcpflags] == tcp-syn' 2>/dev/null | wc -l)"; echo "resets from the server: $(tcpdump -nn -r scan.pcap 'src host 10.66.50.20 and tcp[tcpflags] & tcp-rst != 0' 2>/dev/null | wc -l)"
# Every packet of the scanner's touch of port 8443, without times; the random port is shown as <port>
tcpdump -t -nn -r scan.pcap 'port 8443' 2>/dev/null | sed -E 's/10\.66\.50\.10\.[0-9]+/10.66.50.10.<port>/' | cut -d, -f1
# The server's one packet with data in that conversation, its last 7 bytes in hex (-x: print each packet's bytes)
tcpdump -nn -x -r scan.pcap 'src host 10.66.50.20 and port 8443 and tcp[tcpflags] & tcp-push != 0' 2>/dev/null | tail -n 1 | awk '{print $(NF-3), $(NF-2), $(NF-1), $NF}'
# The detector, with a limit of 20 ports
tcpdump -nn -r scan.pcap 2>/dev/null | python3 detect.py 20
# The two servers' logs after the scan: each logged the scanner's touch of its port
tail -n 1 echo.log; tail -n 1 tls.log
```

```text
8443/tcp open
9000/tcp open
1026 ports: 2 open, 1024 closed, 0 filtered
SYNs in: 1026
resets from the server: 1024
IP 10.66.50.10.<port> > 10.66.50.20.8443: Flags [S]
IP 10.66.50.20.8443 > 10.66.50.10.<port>: Flags [S.]
IP 10.66.50.10.<port> > 10.66.50.20.8443: Flags [.]
IP 10.66.50.10.<port> > 10.66.50.20.8443: Flags [F.]
IP 10.66.50.20.8443 > 10.66.50.10.<port>: Flags [P.]
IP 10.66.50.10.<port> > 10.66.50.20.8443: Flags [R]
1503 0300 0202 32
10.66.50.10 -> 10.66.50.20: 1026 ports SCAN
connection from 10.66.50.10, 0 bytes
TLS failed from 10.66.50.10: UNEXPECTED_EOF_WHILE_READING
```

The scanner found the two services and 1,024 closed ports. On the server's card that was 1,026 bare SYNs from one address and 1,024 resets back, one per closed port: the pattern a detector looks for, and `detect.py` called it a scan at a limit of 20 ports. The services saw the scan too. The echo server logged a connection that sent `0 bytes`, and the TLS server logged `UNEXPECTED_EOF_WHILE_READING`, a handshake that ended before it began. Connections that open and close without a word are a common mark of a scan in service logs.

The packets on port 8443 show the end of a connect scan's touch. After the handshake the scanner closed at once (`[F.]`, its FIN). The TLS server answered with one packet of data, and the scanner's kernel replied with a reset, `[R]`, because the scanner's socket no longer existed. The line after them printed that packet's 7 bytes of data, `1503 0300 0202 32`. Read against RFC 8446: content type `15` hex, which is 21, an alert; `0303`, the record's legacy version field; `0002`, a length of 2; then level `02`, fatal, and description `32` hex, which is 50, `decode_error`. The server sent a fatal TLS alert to a client that never sent a ClientHello.

### A firewall that records who knocks

nftables can do more than drop. A **dynamic set** is a set that rules may add elements to from the packet path, with the `add @set` statement. The `nft(8)` manual says such a set needs the `dynamic` or `timeout` flag, and should have a size limit and a timeout on its elements, so it can't grow without bound. One rule can then record every address that does something, as it happens.

The next block gives the server one table. It accepts packets of connections already under way, accepts new connections to the two services, and for any other SYN adds the sender to a dynamic set called `knockers`, counts the packet and drops it without an answer. Dropping changes what a scanner sees: closed ports become filtered, and each one now costs the scanner its full timeout.

### Worked example: record the knockers and scan again

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/sockets
# On the server: one nftables table that lets in only the two services and records every source that knocks elsewhere
sudo ip netns exec m22-srv nft -f - <<'NFT'
table inet m22watch {
    # the addresses that sent a SYN to a port that isn't served; the packet path itself adds them,
    # each kept for an hour, at most 65536 of them
    set knockers {
        type ipv4_addr
        flags dynamic, timeout
        timeout 1h
        size 65536
    }
    chain input {
        type filter hook input priority 0; policy accept;
        # replies to conversations already under way
        ct state established,related accept
        # the two services
        tcp dport { 8443, 9000 } accept
        # any other new TCP connection: remember who sent it, count it, and drop it without an answer
        tcp flags syn add @knockers { ip saddr } counter drop
    }
}
NFT
# Capture every TCP packet on the server's card again, with $! saved
sudo ip netns exec m22-srv tcpdump -i s0 -nn -U -Z "$(id -un)" -w scan2.pcap tcp > /dev/null 2>&1 & t=$!
# Give it a second to start
sleep 1
# The same scanner, a smaller range: ports 8440 to 8450 and 9000
sudo ip netns exec m22-ws python3 scan.py 10.66.50.20 8440-8450,9000 0.01
# Stop the capture and wait until it has written its last packet
sleep 1; sudo kill -INT $t; wait $t
# What the server recorded: the set's addresses (each also shows its timeout) and the drop rule's counter
sudo ip netns exec m22-srv nft list set inet m22watch knockers | grep -o -E 'elements = \{ [0-9.]+'; sudo ip netns exec m22-srv nft list chain inet m22watch input | grep -o 'counter packets [0-9]*'
# Resets the server sent this time
echo "resets from the server: $(tcpdump -nn -r scan2.pcap 'src host 10.66.50.20 and tcp[tcpflags] & tcp-rst != 0' 2>/dev/null | wc -l)"
# The detector on the second capture, limit 20, then limit 5
tcpdump -nn -r scan2.pcap 2>/dev/null | python3 detect.py 20; tcpdump -nn -r scan2.pcap 2>/dev/null | python3 detect.py 5
```

```text
8440/tcp filtered
8441/tcp filtered
8442/tcp filtered
8443/tcp open
8444/tcp filtered
8445/tcp filtered
8446/tcp filtered
8447/tcp filtered
8448/tcp filtered
8449/tcp filtered
8450/tcp filtered
9000/tcp open
12 ports: 2 open, 0 closed, 10 filtered
elements = { 10.66.50.10
counter packets 10
resets from the server: 0
10.66.50.10 -> 10.66.50.20: 12 ports ok
10.66.50.10 -> 10.66.50.20: 12 ports SCAN
```

The same scanner now saw the two services open and the other 10 ports filtered, and the server sent no resets at all. The table recorded the workstation's address in `knockers` and counted 10 dropped SYNs, one per port that isn't served. The set needed no threshold: one knock on an unserved port is enough to be listed, which also lists a misconfigured client, so treat the set as a list to review, not as proof of a scan.

`detect.py` with its limit of 20 called this scan `ok`: 12 ports is under 20. With a limit of 5 it said `SCAN`. A smaller, slower scan slips under a threshold that a large, fast one trips, which is why the count and the time window of such a rule are choices you make and record, not facts.

### Worked example: remove it all and compare

The last block stops every program in the four namespaces, deletes them, and with them the switch, the cables and the server's firewall table, deletes the lab's private key, and compares a fresh list with the one taken at the start.

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/sockets
# Stop every program still running in the four namespaces: the servers and the proxies
for n in m22-sw m22-ws m22-mid m22-srv; do sudo ip netns pids $n | xargs -r sudo kill; done
# Wait until no program is left in any of them
while for n in m22-sw m22-ws m22-mid m22-srv; do sudo ip netns pids $n; done | grep -q .; do sleep 1; done
# Delete the four namespaces; the switch, the cables and the server's nftables table go with them
for n in m22-sw m22-ws m22-mid m22-srv; do sudo ip netns del $n; done
# Delete the private key: it was made for this lab only
rm srv.key
# Record the same list as before.txt
{ ip netns list; pgrep -a python3; pgrep -a tcpdump; } > after.txt 2>/dev/null
# Compare the two byte for byte
cmp before.txt after.txt && echo "after.txt and before.txt are identical"
```

```text
after.txt and before.txt are identical
```

Nothing the lab added is left.

### Check your understanding

7. What did the scanner count as closed, and what does RFC 9293 say the host sends for a SYN to a port nothing listens on?
8. After the nftables table, why did the scanner see filtered ports, and why did the scan take longer per port?
9. `detect.py` called the second scan `ok` at a limit of 20. What caught it anyway?

## Common mistakes

**Running the tools as root.** A tool that listens above port 1023 or connects out needs no root. In the lab only the namespace steps used sudo; the tools ran as you through `runuser`, so a bug in one can't touch the whole system.

**Taking a server's log as the client's address.** The echo server named the proxy, 10.66.50.30, for a message your workstation sent. Join the logs of every hop before you name a source.

**Turning off certificate checks to make a TLS tool work.** A client that skips the chain or the name check would have accepted a relay that ends TLS with its own certificate. For a lab certificate, pass its file as `cafile`, as `tls_client.py` does.

**Reading filtered as closed.** Closed means the host answered with a reset; filtered means nothing answered. After the table, the same ports went from closed to filtered: the service didn't change, the firewall did.

**Scanning without a pause, or past the scope.** A scanner without a delay floods the target and every log on the way. Point it only at addresses written in your scope, as [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1) requires.

## Try it

**Part 1: Two scans, two speeds**

Purpose: see why a rule built on speed misses a scan that a rule built on ports catches.

Do: the block reads the two scan captures from the lesson folder: the busiest second of the first scan, and how many SYNs the second scan sent over how many seconds. Before you run it, guess both numbers. It needs no sudo and no lab.

**Linux**

```bash
# Stand in this lesson's folder
cd ~/m22lab/sockets
# The busiest second of the first scan: each SYN's second (-tt: seconds since 1970), counted, the largest count
tcpdump -tt -nn -r scan.pcap 'tcp[tcpflags] == tcp-syn' 2>/dev/null | cut -d. -f1 | uniq -c | sort -rn | head -n 1 | awk '{print $1, "SYNs in the busiest second"}'
# How long the second scan took, first SYN to last, in whole seconds
tcpdump -tt -nn -r scan2.pcap 'tcp[tcpflags] == tcp-syn' 2>/dev/null | awk 'NR == 1 {a = $1} {b = $1} END {printf "%d SYNs over %.0f seconds\n", NR, b - a}'
```

```text
98 SYNs in the busiest second
12 SYNs over 5 seconds
```

Expected: compare with your guesses. Which scan would a rule "more than 20 SYNs from one address in one second" catch, and which would the `knockers` set catch?

**Part 2: What a relay would need**

Purpose: say exactly what stands between a relay and the message `SECRET-7731`.

Do: without a block, write what `proxy.py` would have to do and hold to read the message from the first TLS connection, and which of the client's checks would stop it at each step.

Expected: an answer that names a certificate for `srv.lab`, the CA that signs it, and the client's trust store. Compare with the course's answer under Check your answers.

**Part 3: An unexplained listener**

Purpose: turn `ss` output into a triage someone can act on.

Do: on a server you manage, `ss -Htlnp` shows `python3` listening on `0.0.0.0:9100`, the line pycat left while it waited. Write the steps you would take, in order, and what each one tells you.

Expected: steps that find the script and its owner, what it is talking to, and whether anyone approved it, before anything is stopped.

## Summary

- A TCP server is `bind`, `listen`, `accept`, then `recv` and `sendall` on each accepted socket; a client is one `create_connection`. UDP has no connection: `recvfrom` and `sendto`, and an ICMP port unreachable reported to a connected socket as refused.
- `ss -Htlnp` and `ss -Hulnp` list listeners with the program that owns them; that line is the first mark any listening tool leaves.
- Plain TCP carries everything readable to anyone who can capture on the path; a relay in the middle also changes the address a server logs.
- TLS keeps a relay from reading the conversation, but the server name travels in the clear, and refused handshakes show up as TLS alerts in the other side's log.
- A connect scan leaves bare SYNs and resets in a capture and empty connections in service logs; a detector counts ports per source, and an nftables dynamic set records knockers as they come.
- Thresholds are choices: the small, slow scan passed a limit of 20 ports and failed a limit of 5. Prove a control by running the same tool again.

### Key terms

- **Half-close:** Closing one direction of a TCP connection with `shutdown(SHUT_WR)`, so the other side reads the end of the data while the connection stays open the other way.
- **TLS alert:** A short TLS record (content type 21) with a level and a description, sent when one side refuses or ends a TLS connection.
- **Connect scan:** A port scan that tries a full TCP connection to each port with the operating system's connect call, so it needs no root.
- **Filtered port:** A port that answered a scan with nothing at all within the timeout, so the scanner can't tell a firewall's drop from a missing host.
- **Dynamic set:** An nftables set that rules can add elements to from the packet path, such as the address of every host that knocks on an unserved port.

## Check your answers

1. **`accept()`.** It returns a new socket for that one client and the client's address; the listening socket goes on listening for the next.
2. **An ICMP port unreachable from the server's kernel.** `connect()` fixed the peer on the UDP socket, so the kernel could report the error back to it as refused (`ECONNREFUSED`).
3. **The process behind it: its script, its owner and how it was started.** `ss` shows the process number; `ps` or `/proc/PID/cmdline` shows the command line, and a change record shows whether anyone approved it.
4. **That this side has sent everything.** The other end's `recv` returns empty, and data can still flow the other way until both sides close.
5. **From the proxy's own log, or other hops' records.** The proxy logged `client 10.66.50.10 connected` with the connection it opened to the server.
6. **It could read the names in the ClientHellos, `srv.lab` and `other.lab`, and the sizes of what it relayed; it couldn't read the message.** `SECRET` appeared nowhere in the proxy's log or the capture.
7. **Every port that answered its SYN with a reset.** RFC 9293: a host sends a reset in reply to a segment for a connection that doesn't exist, which is why 1,024 resets came back.
8. **The table dropped the SYNs without an answer.** No reset came back, so the scanner waited its full half-second timeout on each of the 10 ports.
9. **The `knockers` set and the drop rule's counter.** Any SYN to an unserved port listed the workstation's address, at any speed; `detect.py` with a limit of 5 also called it a scan.

**Try it answers.**

1. The course's run printed `98 SYNs in the busiest second` for the first scan and `12 SYNs over 5 seconds` for the second. **The per-second rule catches only the first scan; the `knockers` set caught the second, because it lists any address that knocks on an unserved port, whatever the speed.**
2. **For example: end the TLS itself, by presenting a certificate for `srv.lab` to the client and opening its own TLS connection to the server. The client checks that the certificate names `srv.lab` (the name check that refused `other.lab`) and that a CA it trusts signed it (the chain check that refused the self-signed certificate without `cafile`). So the relay also needs a CA in the client's trust store: one an administrator added, which is how inspection proxies work, or one it got some other way, which is the attack the checks exist to stop.**
3. **For example: take the process number from `ss` and read its command line and owner (`ps -o user,args -p PID` or `/proc/PID/cmdline`); see what it is connected to (`ss -tnp` and a short capture on its port); check whether a change record or a colleague accounts for it; and only then stop it, keeping the script and the capture as evidence.**

## Sources and further reading

Sources and facts checked as of December 8, 2026.

- WSL2 Ubuntu 24.04, read on December 8, 2026: the manual pages of `socket(7)` (`SO_REUSEADDR`), `udp(7)` (`ECONNREFUSED`), `tcp(7)`, `connect(2)`, `ss(8)` (`-H`, `-l`, `-n`, `-p`, `-t`, `-u`), `nft(8)` (sets, the `dynamic` and `timeout` flags, the set statement and its advice on size and timeout, counters), `tcpdump(8)` (`-A`, `-n`, `-r`, `-t`, `-tt`, `-U`, `-w`, `-x`, `-Z`), `openssl-req(1ssl)` (`-x509`, `-noenc`, `-nodes` deprecated since OpenSSL 3.0, `-addext`), `runuser(1)` and `ip-netns(8)`; and Python 3.12.3's own help (pydoc) for `socket.bind`, `listen`, `accept`, `connect_ex`, `shutdown`, `recvfrom`, `create_connection`, `create_server`, `ssl.create_default_context` and `SSLContext.wrap_socket`.
- The Python documentation, [ssl: TLS/SSL wrapper for socket objects](https://docs.python.org/3/library/ssl.html) (read December 21, 2026): `create_default_context`, `Purpose`, `server_hostname`, `SSLCertVerificationError.verify_message` and `SSLSocket.version`.
- [RFC 8446, TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) (read December 21, 2026): the record layout, content type 21 for alerts, alert levels, `decode_error` (50), `bad_certificate` and `unknown_ca`, and that handshake messages after the ServerHello are encrypted.
- [RFC 6066, TLS extensions](https://www.rfc-editor.org/rfc/rfc6066.html) (read December 21, 2026): the `server_name` extension in the ClientHello.
- [RFC 9293, TCP](https://www.rfc-editor.org/rfc/rfc9293.html) (read December 21, 2026): a reset in reply to a segment for a connection that doesn't exist.
- The course's own runs, December 8, 2026: every output in this lesson, including the TLS server's alert to the scanner, the 1,024 resets, the knockers set and the two detector limits, is what the blocks showed, not a statement from the sources above.
- [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4), [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6), [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1), [Python in depth: building a tested tool](../08_Scripting_automation_and_version_control/08-09_python-depth.md) (Lesson 8.9), [Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4), [TLS](../09_Cryptography_and_PKI/09-05_tls.md) (Lesson 9.5), [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1), [Reconnaissance and enumeration](22-02_recon.md) (Lesson 22.2), [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15) and [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17) of this course.

---

Previous: [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17)

[Module 22 overview](00_Module_overview.md)

Next: [Raw packets and Scapy](22-19_raw-packets-and-scapy.md) (Lesson 22.19)

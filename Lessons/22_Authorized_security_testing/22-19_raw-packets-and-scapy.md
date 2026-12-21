# Lesson 22.19: Raw packets and Scapy

Module 22: Authorized security testing · about 90 minutes · status: reviewed · facts checked 2026-12-08

## Why this matters

The tools in [Python sockets and what a defender sees](22-18_python-sockets-and-what-a-defender-sees.md) (Lesson 22.18) let the operating system build every header: you handed `sendall` some bytes and the kernel wrapped them in TCP and IP. Some jobs need the headers themselves. A sniffer has to read them, a discovery tool has to recognize an answer by what it quotes, and a test of a firewall rule may need a packet no normal program would send. Python can do all of that, first with raw sockets and the `struct` and `ctypes` modules, then with Scapy, a library that builds, sends, sniffs and reads packets one field at a time.

Defenders need the same skill for two reasons. The tools leave marks of their own: a raw socket on a host, a burst of ARP requests for addresses nobody has, packets that carry a library's default values. And the same libraries are how a defender reads captures in bulk. In this lesson you decode IPv4 and ICMP by hand, discover the lab's hosts with UDP, craft and sniff packets with Scapy, and finish by building an ARP conflict detector that reads a capture like the one [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17) made, without sending anything.

## Before you start

- Recall bytes, hexadecimal and network byte order, from [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1), and headers and encapsulation, from [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1).
- Recall ARP requests and replies and the neighbor table, from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3), and ports, ICMP port unreachable and `ss`, from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- Recall `tcpdump -w`, `-r`, `-A` and filters, and what a pcap file is, from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6), and the marks of scans and spoofing in a capture, from [Security in captures](../17_Digital_forensics/17-08_capture-security.md) (Lesson 17.8).
- Recall functions, exceptions and classes in Python, from [Python in depth: building a tested tool](../08_Scripting_automation_and_version_control/08-09_python-depth.md) (Lesson 8.9).
- Recall host discovery and why every test needs written permission, from [Reconnaissance and enumeration](22-02_recon.md) (Lesson 22.2) and [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1).
- Recall the namespace lab, `runuser`, `connect_ex` and the list taken before and after, from [Python sockets and what a defender sees](22-18_python-sockets-and-what-a-defender-sees.md) (Lesson 22.18), and the gateway's new card and the claimed address, from [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17).

Everything runs in your WSL2 Ubuntu 24.04 terminal. Python, tcpdump and iproute2 are already there; Scapy isn't. Install it once into its own virtual environment, `~/m22py-venv`, which the next lesson uses too. This changes only your home folder and needs internet, but no sudo:

**Linux**

```
# Make a virtual environment for the Python lessons
python3 -m venv ~/m22py-venv
# Install the pinned Scapy version into it
~/m22py-venv/bin/pip install scapy==2.8.0
```

The blocks call Scapy as `~/m22py-venv/bin/python`. Building, sending and sniffing packets need root, so those lines run through sudo; reading a pcap file doesn't, so those lines run as you. sudo may ask for your password.

**Work only on a system you administer, and in one sitting.** The blocks add four network namespaces and run sniffers in them. The namespaces have no route to your real network, and no block sends anything outside 10.66.50.0/24. Nothing in this lesson builds an ARP or Ethernet frame by hand: the ARP conflict at the end is made the way [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17) made it, with `ip` commands, and Scapy only reads the capture. If you have to stop in between, run the cleanup block, the last one in the third section, first. Sweeping or crafting packets toward anything you don't own or have written permission to test is not a lab exercise.

The course ran every block on December 8, 2026, in WSL2 Ubuntu 24.04 (kernel 6.18.58.1-microsoft-standard-WSL2) from a fresh home folder, with Python 3.12.3, Scapy 2.8.0, tcpdump 4.99.4 and iproute2 6.1.0. Your machine picks random port numbers, sequence numbers and process numbers, so the blocks print those as `<port>`, `<seq>`, `<ts>`, `<pid>` and `<fd>`; everything else should match.

## What you'll be able to do

- Open a raw socket in Python, decode IPv4 and ICMP headers with `struct` and with `ctypes`, and find a raw socket on a host with `ss`.
- Discover hosts with UDP datagrams and the ICMP port unreachable answers they draw, and read the sweep's ARP trail from another host's capture.
- Craft, send and sniff packets with Scapy, and tell a crafted packet from the kernel's own by its default values.
- Read pcap files with Scapy and build an ARP conflict detector that reports an address claimed by more than one MAC.

## A raw-socket sniffer

### The problem

Every capture so far was read by tcpdump or Wireshark, which decoded the headers for you. What is actually in those bytes, how does a program get them, and what does a sniffer leave on the host that runs it?

### A socket that keeps the headers

A **raw socket** is a socket that hands a program whole IP packets, headers included, instead of the data inside one connection. In Python it is `socket.socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)`. The `raw(7)` manual page says three things that matter here: on receiving, the IP header is always included; every packet matching the socket's protocol number is passed to it, so this socket gets every ICMP packet the host receives; and opening one needs the `CAP_NET_RAW` capability, which in practice means root. Without it, the call fails with `EPERM`, which Python shows as `Operation not permitted`.

Decoding is then a matter of knowing the layout. RFC 791 draws the IPv4 header as fields of fixed width: version (4 bits), header length (4 bits, counted in 4-byte words, at least 5), type of service (8), total length (16, the whole packet in bytes), identification (16), flags and fragment offset (16 together), time to live (8), protocol (8), checksum (16), then the source and destination addresses (32 each). That's 20 bytes when there are no options. ICMP starts right after it: type (1 byte), code (1), checksum (2), and for an echo, an identifier (2) and a sequence number (2).

Python's `struct.unpack` turns bytes into numbers from a format string. The first character sets the byte order: `!` is network byte order, which `struct`'s own help lists as the same as `>`, big-endian. Then `B` is one unsigned byte, `H` an unsigned 2-byte number and `4s` four raw bytes. The two 4-bit fields share one byte, so the code splits it: the high 4 bits with `>> 4`, the low 4 with `& 0x0F`.

### Worked example: build the lab

The first block takes a list of what the lab will add (network namespaces, and any Python program or tcpdump already running) before it adds anything. Then it builds the same network as [Python sockets and what a defender sees](22-18_python-sockets-and-what-a-defender-sees.md) (Lesson 22.18): a switch, a Linux bridge called `br0` in its own namespace, with three hosts plugged in by veth cables: your workstation (`m22-ws`, 10.66.50.10), a middle machine (`m22-mid`, 10.66.50.30) and a server (`m22-srv`, 10.66.50.20). Each card's MAC is set by the block and ends in the host's address. IPv6 stays off, so the captures hold only this lesson's traffic.

**Linux**

```bash
# Make this lesson's folder in your lab terminal and work in it
mkdir -p ~/m22lab/raw && cd ~/m22lab/raw
# Record what this lab will add, before it adds anything: network namespaces and any Python program or tcpdump running
{ ip netns list; pgrep -a python; pgrep -a tcpdump; } > before.txt 2>/dev/null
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

### Worked example: decode a ping with struct

The next block writes `sniff_struct.py`, which reads a number of ICMP packets from a raw socket and prints each one's decoded headers. First it tries the script as `nobody`, an account with no privileges, feeding the script on standard input. Then it starts the sniffer on the server as root, in the background, and looks at the server the way a defender would, with `ss -Hwanp`: `-w` lists raw sockets, the rest are the same options as in [Python sockets and what a defender sees](22-18_python-sockets-and-what-a-defender-sees.md) (Lesson 22.18). Then the workstation pings the server twice.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/raw
# Write sniff_struct.py: a raw-socket sniffer that decodes each packet's IPv4 and ICMP headers with struct
cat > sniff_struct.py <<'PY'
"""Read COUNT ICMP packets from a raw socket and decode the IPv4 and ICMP headers with struct. usage: sniff_struct.py COUNT"""
import socket
import struct
import sys

count = int(sys.argv[1])
# SOCK_RAW with IPPROTO_ICMP: the kernel hands over every ICMP packet this host receives, IP header included
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
for _ in range(count):
    data, _addr = s.recvfrom(65535)
    # The IPv4 header's first 20 bytes in network byte order (!): B is 1 byte, H is 2, 4s is 4 raw bytes
    ver_ihl, tos, total, ident, frag, ttl, proto, csum, src, dst = struct.unpack('!BBHHHBBH4s4s', data[:20])
    # The version is the first byte's high 4 bits; the header length, in 4-byte words, its low 4 bits
    version, ihl = ver_ihl >> 4, ver_ihl & 0x0F
    # ICMP starts right after the IP header: type, code, checksum, then (for an echo) identifier and sequence
    icmp_type, code, _sum, _ident, seq = struct.unpack('!BBHHH', data[ihl * 4:ihl * 4 + 8])
    print('IPv%d, header %d bytes, total %d, ttl %d, protocol %d, %s > %s | ICMP type %d code %d seq %d' % (
        version, ihl * 4, total, ttl, proto, socket.inet_ntoa(src), socket.inet_ntoa(dst), icmp_type, code, seq), flush=True)
PY
# As an account without root (nobody, the script on its standard input), the kernel refuses the raw socket
sudo ip netns exec m22-srv runuser -u nobody -- python3 - 1 < sniff_struct.py 2>&1 | tail -n 1
# As root, on the server, in the background: read 2 packets into struct.log; $! is its process number
sudo ip netns exec m22-srv python3 -u sniff_struct.py 2 > struct.log 2>&1 & t=$!
# Give it a second to start
sleep 1
# What a defender sees on the server: every raw socket, with the program that owns it (pid and fd hidden)
sudo ip netns exec m22-srv ss -Hwanp | sed -E 's/pid=[0-9]+,fd=[0-9]+/pid=<pid>,fd=<fd>/'
# The workstation pings the server twice, 0.3 seconds apart
sudo ip netns exec m22-ws ping -c 2 -i 0.3 -W 1 10.66.50.20 > /dev/null
# Wait until the sniffer has read its two packets and stopped
wait $t
# What it decoded
cat struct.log
```

```text
PermissionError: [Errno 1] Operation not permitted
UNCONN 0      0      0.0.0.0:1 0.0.0.0:* users:(("python3",pid=<pid>,fd=<fd>))
IPv4, header 20 bytes, total 84, ttl 64, protocol 1, 10.66.50.10 > 10.66.50.20 | ICMP type 8 code 0 seq 1
IPv4, header 20 bytes, total 84, ttl 64, protocol 1, 10.66.50.10 > 10.66.50.20 | ICMP type 8 code 0 seq 2
```

Read it from the top:

- **The refusal.** As `nobody`, opening the raw socket failed with `Operation not permitted`. That's the capability check in `raw(7)`; a sniffer that works is running as root or holds `CAP_NET_RAW`.
- **The defender's line.** `ss -w` listed one raw socket, owned by `python3`. Where a TCP listener shows a port, a raw socket shows `1`, the same number as the protocol field the sniffer decoded: ICMP is protocol 1. An unexplained `python3` holding a raw socket is worth a question, because ordinary programs don't open one.
- **The decode.** Each echo request is version 4, a 20-byte header (header length 5 words), a total length of 84 bytes and a time to live of 64, from 10.66.50.10 to 10.66.50.20; ICMP type 8, code 0, which RFC 792 defines as an echo request, with sequence numbers 1 and 2. The 84 bytes are the 20-byte IP header plus 64 bytes of ICMP: its 8-byte header and 56 bytes of data. The sniffer read the two requests that arrived; the server's own replies weren't handed to it.

### Worked example: the same headers with ctypes

`struct` reads fields by position in a format string. `ctypes` lets you describe a header once, as a class with named fields, and lay it over the bytes. Python's help calls `ctypes.BigEndianStructure` a structure with big-endian byte order, so its multi-byte fields come out in network byte order; a field can also carry a width in bits, which is how the 4-bit version and header length are written. `from_buffer_copy` builds an instance from a copy of the bytes, and every field is then an attribute: `ip.ttl`, `ip.src`.

The block writes `sniff_ctypes.py`, runs it and the `struct` sniffer side by side on the server, and lets the middle machine ping this time. Then it compares the two decoders' packet lines.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/raw
# Write sniff_ctypes.py: the same sniffer, with the two headers described as ctypes structures
cat > sniff_ctypes.py <<'PY'
"""Read COUNT ICMP packets from a raw socket and decode them with ctypes structures. usage: sniff_ctypes.py COUNT"""
import ctypes
import socket
import sys


class IP(ctypes.BigEndianStructure):
    # The IPv4 header's fields in the order RFC 791 draws them, with their types and (for the first two) widths in bits;
    # BigEndianStructure reads them in network byte order
    _fields_ = [('version', ctypes.c_uint8, 4), ('ihl', ctypes.c_uint8, 4), ('tos', ctypes.c_uint8),
                ('total', ctypes.c_uint16), ('ident', ctypes.c_uint16), ('frag', ctypes.c_uint16),
                ('ttl', ctypes.c_uint8), ('proto', ctypes.c_uint8), ('csum', ctypes.c_uint16),
                ('src', ctypes.c_uint8 * 4), ('dst', ctypes.c_uint8 * 4)]


class ICMP(ctypes.BigEndianStructure):
    # An ICMP echo's first 8 bytes
    _fields_ = [('type', ctypes.c_uint8), ('code', ctypes.c_uint8), ('csum', ctypes.c_uint16),
                ('ident', ctypes.c_uint16), ('seq', ctypes.c_uint16)]


count = int(sys.argv[1])
print('structure sizes: IP %d bytes, ICMP %d bytes' % (ctypes.sizeof(IP), ctypes.sizeof(ICMP)), flush=True)
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
for _ in range(count):
    data, _addr = s.recvfrom(65535)
    # from_buffer_copy lays the structure over a copy of the bytes: each field is then an attribute
    ip = IP.from_buffer_copy(data[:20])
    icmp = ICMP.from_buffer_copy(data[ip.ihl * 4:ip.ihl * 4 + 8])
    print('IPv%d, header %d bytes, total %d, ttl %d, protocol %d, %s > %s | ICMP type %d code %d seq %d' % (
        ip.version, ip.ihl * 4, ip.total, ip.ttl, ip.proto, socket.inet_ntoa(bytes(ip.src)), socket.inet_ntoa(bytes(ip.dst)),
        icmp.type, icmp.code, icmp.seq), flush=True)
PY
# Both sniffers on the server at once, 2 packets each; $! saved for each
sudo ip netns exec m22-srv python3 -u sniff_struct.py 2 > struct2.log 2>&1 & t=$!
# The ctypes one, $! saved as c
sudo ip netns exec m22-srv python3 -u sniff_ctypes.py 2 > ctypes.log 2>&1 & c=$!
# Give both a second to start
sleep 1
# This time the middle machine pings the server twice
sudo ip netns exec m22-mid ping -c 2 -i 0.3 -W 1 10.66.50.20 > /dev/null
# Wait for both sniffers
wait $t $c
# What the ctypes sniffer printed
cat ctypes.log
# Its two packet lines against the struct sniffer's two: diff prints nothing when they match
tail -n 2 ctypes.log | diff - struct2.log && echo "both decoders agree"
```

```text
structure sizes: IP 20 bytes, ICMP 8 bytes
IPv4, header 20 bytes, total 84, ttl 64, protocol 1, 10.66.50.30 > 10.66.50.20 | ICMP type 8 code 0 seq 1
IPv4, header 20 bytes, total 84, ttl 64, protocol 1, 10.66.50.30 > 10.66.50.20 | ICMP type 8 code 0 seq 2
both decoders agree
```

The two structures are 20 and 8 bytes, the sizes RFC 791 and RFC 792 give. Both sniffers got their own copy of each packet, and the decoders printed the same lines: the middle machine, 10.66.50.30, sent two echo requests. Use whichever reads better to you. `struct` is shorter for a few fields, and `ctypes` keeps a long header readable.

### Check your understanding

1. What did the sniffer need that `nobody` didn't have, and what error did its absence give?
2. The workstation's echo requests had a total length of 84 and a header length of 5. How many bytes of the packet were ICMP?
3. A defender runs `ss -Hwanp` on a server and sees `python3` holding a raw socket on `0.0.0.0:1`. What does the `1` stand for?

## UDP host discovery

### The problem

[Reconnaissance and enumeration](22-02_recon.md) (Lesson 22.2) found live hosts with Nmap. A discovery tool you write yourself makes the idea plain: send something every live host must answer, and listen for the answers. Which answer does UDP draw, how does the tool know an answer is to its own probe, and what does the network see while it runs?

### Asking with a closed port

A host that gets a UDP datagram for a port nothing listens on answers with ICMP destination unreachable, type 3, code 3, port unreachable. RFC 792 says the message carries the original datagram's IP header and at least its first 64 bits of data, which is the UDP header. So the tool sends each address a datagram to an unlikely port, here 65212, with a marker in its data, `NORTHSTAR-M22`, and reads ICMP from a raw socket. An answer of type 3 code 3 that ends with the marker came back for one of its own datagrams, and its source address is a live host. The sender needs no root: it's an ordinary UDP socket. The raw socket that reads the answers does.

Before any datagram leaves, the workstation needs each target's MAC, so the first thing on the wire for every address is an ARP request, sent to every machine on the segment. The `arp(7)` manual page says how hard the kernel tries: `mcast_solicit`, the number of broadcast attempts before an entry is marked unreachable, defaults to 3, and WSL2's value is 3. An address nobody holds gets three requests and no reply, so the datagram for it has nowhere to go.

![UDP host discovery: after an ARP request to the segment, the tool sends a UDP datagram with a marker to the closed port 65212, and a raw socket reads the ICMP port unreachable answers; one that ends with the marker comes from a live host, while an address nobody holds gets three ARP requests and no reply.](assets/22-19-udp-discovery.svg)

### Worked example: discover the lab and read its trail

The block writes `discover.py`, which sends the marker to 10.66.50.1 through 10.66.50.40, 0.02 seconds apart, then reads answers for 5 seconds and prints the live hosts and the ICMP messages it read, by code. Before it runs, a capture starts on the server's card, and the workstation and the server forget the MACs they learned. After it, the block reads the server's capture the way a defender would.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/raw
# Write discover.py: UDP host discovery, one datagram to a closed port per address, answers read from a raw socket
cat > discover.py <<'PY'
"""UDP host discovery. Send one datagram to a closed high port on each address and collect the ICMP port unreachable
answers from a raw socket. usage: discover.py PREFIX FIRST LAST (for example 10.66.50 1 40)"""
import socket
import sys
import time

prefix, first, last = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
MAGIC = b'NORTHSTAR-M22'
PORT = 65212
# The raw socket for the answers is opened first, so no answer is missed; the timeout lets the reading loop end
raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
raw.settimeout(0.2)
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for host in range(first, last + 1):
    udp.sendto(MAGIC, ('%s.%d' % (prefix, host), PORT))
    # The rate limit: 0.02 seconds between datagrams
    time.sleep(0.02)
up, codes = set(), {}
end = time.time() + 5
# Read answers for 5 seconds: an address nobody has never answers, and its ARP gives up after about 3
while time.time() < end:
    try:
        data, _addr = raw.recvfrom(65535)
    except socket.timeout:
        continue
    ihl = (data[0] & 0x0F) * 4
    icmp_type, code = data[ihl], data[ihl + 1]
    if icmp_type != 3:
        continue
    codes[code] = codes.get(code, 0) + 1
    # Type 3 code 3, port unreachable, quoting our datagram (it ends with the marker): the sender is up
    if code == 3 and data.endswith(MAGIC):
        up.add(socket.inet_ntoa(data[12:16]))
for a in sorted(up, key=socket.inet_aton):
    print(a, 'is up')
print('%d addresses tried, %d up' % (last - first + 1, len(up)))
print('ICMP unreachable messages read, by code:', dict(sorted(codes.items())))
PY
# Capture ARP, UDP and ICMP on the server's card in the background, with $! saved
sudo ip netns exec m22-srv tcpdump -i s0 -nn -U -Z "$(id -un)" -w sweep.pcap arp or udp or icmp > /dev/null 2>&1 & t=$!
# Make the workstation forget the MACs it learned, so every address needs an ARP request
sudo ip -n m22-ws neigh flush dev w0
# Make the server forget too, so the capture holds no ARP of its own from earlier pings
sudo ip -n m22-srv neigh flush dev s0
# Give the capture a second to start
sleep 1
# Discover 10.66.50.1 to 10.66.50.40 from the workstation, as root (the raw socket needs it)
sudo ip netns exec m22-ws python3 discover.py 10.66.50 1 40
# Stop the capture and wait until it has written its last packet
sudo kill -INT $t; wait $t
# What the server's card saw: ARP requests the workstation broadcast, and how many addresses they asked for
tcpdump -nn -t -r sweep.pcap arp 2>/dev/null | grep 'tell 10.66.50.10,' | awk '{print $4}' > asked.txt
# The two counts
echo "ARP requests from 10.66.50.10: $(wc -l < asked.txt), for $(sort -u asked.txt | wc -l) addresses"
# The datagram the server got and its kernel's answer; your random source port is shown as <port>
tcpdump -nn -t -r sweep.pcap udp or icmp 2>/dev/null | sed -E 's/10\.66\.50\.10\.[0-9]+ /10.66.50.10.<port> /'
# Packets that hold the marker in readable form (-A prints payloads as text)
tcpdump -nn -A -r sweep.pcap 2>/dev/null | grep -c NORTHSTAR-M22
```

```text
10.66.50.10 is up
10.66.50.20 is up
10.66.50.30 is up
40 addresses tried, 3 up
ICMP unreachable messages read, by code: {1: 37, 3: 3}
ARP requests from 10.66.50.10: 113, for 39 addresses
IP 10.66.50.10.<port> > 10.66.50.20.65212: UDP, length 13
IP 10.66.50.20 > 10.66.50.10: ICMP 10.66.50.20 udp port 65212 unreachable, length 49
2
```

The tool's side first. Three hosts are up: the server, the middle machine and the workstation itself, whose own kernel answered the datagram it sent to its own address. The answers by code show 3 port unreachables and 37 host unreachables, code 1. The 37 are the 40 addresses minus the 3 that exist. No other machine could have sent them: they came from the workstation's own kernel, one for each address whose ARP requests went unanswered.

Now the server's side, which is what any machine on the segment could see:

- **The ARP sweep.** 113 ARP requests from 10.66.50.10 for 39 different addresses, every address in the range but the workstation's own. 37 addresses got 3 requests each, the `mcast_solicit` default, and the 2 that answered needed one each: 111 + 2 = 113. Requests are broadcast, so every host on the segment sees them, whether or not it is a target. One host asking for dozens of neighbors in a few seconds is an **ARP sweep**, and it's the loudest mark this tool leaves.
- **The datagram and the answer.** The server got one 13-byte UDP datagram on port 65212 and its kernel answered with a port unreachable. The ICMP message is 49 bytes: its own 8-byte header, then the 20-byte IP header, the 8-byte UDP header and all 13 bytes of data of the datagram it refused. Linux quoted the whole datagram, more than RFC 792's minimum.
- **The marker.** `tcpdump -A` found `NORTHSTAR-M22` in 2 packets: the datagram, and the answer that quotes it. Anything a probe carries, the answers carry back, readable to anyone capturing on the path.

### Check your understanding

4. Why does `discover.py` check that an ICMP answer ends with its marker before it counts the sender as up?
5. The server's capture held 113 ARP requests from the workstation for 39 addresses. Where does the number of requests per missing address come from?
6. The server was only one of 40 targets. Why could it still see the whole sweep?

## Scapy and pcap files

### The problem

Raw sockets and `struct` work, but every new header means a new format string. Scapy describes hundreds of protocols as layers you stack and fill in by name. What does a packet built that way look like on the wire, how can a defender tell it from one the kernel built, and how do you turn the same library on a capture file?

### Layers, defaults and three functions

In Scapy a packet is a stack of layers joined with `/`: `IP(dst='10.66.50.20') / ICMP()` is an echo request. Scapy's usage page calls `/` a composition operator: the lower layer's fields can be set from the upper one, so `IP()/TCP()` gets protocol 6 without being told. Every field you leave unset takes a default. That's convenient, and it is also a fingerprint, because a library's defaults are not the kernel's.

Three functions do most of the work, and their own help says what each does. `sr1` sends a packet at layer 3, choosing the interface from the routing table, and returns only the first answer, or nothing when the timeout runs out. `sniff` captures from an interface (`iface`), with a BPF `filter` in the same language tcpdump takes, stops after `count` packets or `timeout` seconds, and calls `prn` on each packet; `started_callback` is called as soon as it starts sniffing. `rdpcap` reads a pcap file into a list of packets and `wrpcap` writes one. Sending and sniffing need root, as the usage page says; reading a file doesn't.

**Packet crafting** means building a packet field by field, as Scapy does, instead of letting the operating system's network stack build it.

### Worked example: craft, send and sniff

The block writes three scripts. `sniffit.py` sniffs packets that aren't ARP on one card, prints each one's summary and saves them all with `wrpcap`. `craft.py` prints Scapy's defaults for a few fields, then builds three packets and sends each to the server with `sr1`: an echo request, a TCP SYN to port 9 and a UDP datagram to port 65212 with the marker. `knock.py` makes one ordinary TCP connection attempt through the kernel, to compare. The sniffer runs on the server; the block waits until it prints `sniffing`, because loading Scapy takes a few seconds. Then a defender reads the sniffer's file with tcpdump.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/raw
# Write sniffit.py: a Scapy sniffer that prints a one-line summary of each packet and saves them all as a pcap
cat > sniffit.py <<'PY'
"""Sniff COUNT packets that aren't ARP on one card, print each one's summary, save them. usage: sniffit.py CARD COUNT FILE"""
import sys

from scapy.all import sniff, wrpcap

card, count, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
# filter is a BPF filter, the same language tcpdump takes; started_callback says when it is listening; 20 seconds at most
pkts = sniff(iface=card, filter='not arp', count=count, timeout=20, prn=lambda p: print(p.summary(), flush=True),
             started_callback=lambda: print('sniffing', flush=True))
wrpcap(out, pkts)
print('saved %d packets to %s' % (len(pkts), out), flush=True)
PY
# Write craft.py: three packets built by hand with Scapy, each sent to the server with sr1, which waits for one answer
cat > craft.py <<'PY'
"""Craft three IP packets, send each to ADDRESS and print the answer. usage: craft.py ADDRESS"""
import sys

from scapy.all import ICMP, IP, TCP, UDP, conf, sr1

conf.verb = 0
dst = sys.argv[1]
# What Scapy puts in a field you leave unset
print('Scapy defaults: IP ttl %d, id %d | TCP sport %d, dport %d, window %d, options %s | UDP sport %d, dport %d' % (
    IP().ttl, IP().id, TCP().sport, TCP().dport, TCP().window, TCP().options, UDP().sport, UDP().dport))
# The / operator stacks layers: an ICMP echo request, a TCP SYN to port 9, a UDP datagram to port 65212
for p in (IP(dst=dst) / ICMP(), IP(dst=dst) / TCP(dport=9, flags='S'), IP(dst=dst) / UDP(dport=65212) / b'NORTHSTAR-M22'):
    a = sr1(p, timeout=2)
    print('sent:', p.summary(), '| answer:', a.summary() if a else 'none')
PY
# Write knock.py: an ordinary connect from the operating system, to compare with Scapy's SYN
cat > knock.py <<'PY'
"""Try one TCP connection and print the error number (0 means it connected). usage: knock.py ADDRESS PORT"""
import socket
import sys

with socket.socket() as s:
    s.settimeout(2)
    print('connect_ex:', s.connect_ex((sys.argv[1], int(sys.argv[2]))))
PY
# The Scapy sniffer on the server's card, as root, in the background: 8 packets into scapy.pcap; $! saved
sudo ip netns exec m22-srv ~/m22py-venv/bin/python -u sniffit.py s0 8 scapy.pcap > sniff.log 2>&1 & t=$!
# Wait until it says it is listening (loading Scapy takes a few seconds)
until grep -q '^sniffing' sniff.log; do sleep 0.5; done
# Scapy on the workstation, as root: craft and send the three packets
sudo ip netns exec m22-ws ~/m22py-venv/bin/python craft.py 10.66.50.20
# The operating system's own SYN to port 9, from a normal socket, as you
sudo ip netns exec m22-ws runuser -u "$(id -un)" -- python3 knock.py 10.66.50.20 9
# Wait for the sniffer to save its file
wait $t
# What the Scapy sniffer printed; the random port of the kernel's SYN is shown as <port>
sed -E 's/10\.66\.50\.10:[0-9]{4,5} /10.66.50.10:<port> /' sniff.log
# The two SYNs the server's card saw, read from Scapy's file with tcpdump; random ports, sequence numbers and times hidden
tcpdump -nn -t -r scapy.pcap 'tcp[tcpflags] == tcp-syn' 2>/dev/null | sed -E 's/10\.66\.50\.10\.[0-9]{4,5} /10.66.50.10.<port> /; s/seq [0-9]+/seq <seq>/; s/TS val [0-9]+/TS val <ts>/'
# A filter for SYNs with no TCP options: the data offset (byte 12's top 4 bits) is 5 words, so the header is 20 bytes
tcpdump -nn -r scapy.pcap 'tcp[tcpflags] == tcp-syn and tcp[12] & 0xf0 == 0x50' 2>/dev/null | wc -l
```

```text
Scapy defaults: IP ttl 64, id 1 | TCP sport 20, dport 80, window 8192, options [] | UDP sport 53, dport 53
sent: IP / ICMP 10.66.50.10 > 10.66.50.20 echo-request 0 | answer: IP / ICMP 10.66.50.20 > 10.66.50.10 echo-reply 0
sent: IP / TCP 10.66.50.10:ftp_data > 10.66.50.20:discard S | answer: IP / TCP 10.66.50.20:discard > 10.66.50.10:ftp_data RA
sent: IP / UDP 10.66.50.10:domain > 10.66.50.20:65212 / Raw | answer: IP / ICMP / IPerror / UDPerror / DNS Qry
connect_ex: 111
sniffing
Ether / IP / ICMP 10.66.50.10 > 10.66.50.20 echo-request 0
Ether / IP / ICMP 10.66.50.20 > 10.66.50.10 echo-reply 0
Ether / IP / TCP 10.66.50.10:ftp_data > 10.66.50.20:discard S
Ether / IP / TCP 10.66.50.20:discard > 10.66.50.10:ftp_data RA
Ether / IP / UDP / DNS Qry
Ether / IP / ICMP / IPerror / UDPerror / DNS Qry
Ether / IP / TCP 10.66.50.10:<port> > 10.66.50.20:discard S
Ether / IP / TCP 10.66.50.20:discard > 10.66.50.10:<port> RA
saved 8 packets to scapy.pcap
IP 10.66.50.10.20 > 10.66.50.20.9: Flags [S], seq <seq>, win 8192, length 0
IP 10.66.50.10.<port> > 10.66.50.20.9: Flags [S], seq <seq>, win 64240, options [mss 1460,sackOK,TS val <ts> ecr 0,nop,wscale 10], length 0
1
```

What Scapy did:

- **Its defaults.** IP time to live 64 and identification 1; TCP source port 20, destination port 80, window 8192 and no options; UDP source and destination port 53. The block set only the destination address, the TCP port and flag, and the UDP port, so everything else in the three packets came from these defaults.
- **The answers.** An echo reply; a reset, `RA`, because nothing listens on port 9; and an ICMP port unreachable quoting the datagram. Scapy prints ports by service name: 20 is `ftp_data`, 9 `discard` and 53 `domain`. It also decided what the UDP data was from the port: a datagram from port 53 was read as a DNS query, `DNS Qry`, although it held the marker. Probe 1 in this lesson's record built the same datagram from port 40000, and Scapy showed it as plain `Raw` data. A tool's reading of a packet is a guess from the ports, not a fact about the bytes.
- **The kernel's attempt.** `connect_ex` returned 111, refused, the same reset as in [Python sockets and what a defender sees](22-18_python-sockets-and-what-a-defender-sees.md) (Lesson 22.18).
- **The sniffer.** Eight packets, the three exchanges and the kernel's SYN and reset, saved to `scapy.pcap`.

Now the defender's reading, from the same file. The two SYNs to port 9 look nothing alike. Scapy's came from port 20 with a window of 8192 and no options, 0 bytes after a 20-byte header. The kernel's came from a random high port with a window of 64240 and four kinds of TCP options: the maximum segment size, permission for selective acknowledgment, a timestamp and a window scale. A normal operating system's SYN carries options; a SYN with none, or a fixed odd source port such as 20, points at a hand-made packet. The last filter catches it: byte 12 of the TCP header holds the data offset, the header length in 4-byte words, in its top 4 bits, so `tcp[12] & 0xf0 == 0x50` means a 20-byte header with no options. It matched 1 SYN, Scapy's.

### Reading captures in bulk

A pcap file is a list of packets, and `rdpcap` gives you that list as Scapy layers you can test and count: `ARP in p`, `p[ARP].op`, `p[TCP].options`. A few lines of Python then answer questions that would take several tcpdump filters, and the same script runs on any capture. The next block's `pcapstats.py` reports three marks from this lesson: ARP requests per sender, with how many of their targets answered and a `SWEEP` flag at 10 or more targets; packets holding the marker; and SYNs with no TCP options.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/raw
# Write pcapstats.py: read pcap files with Scapy and report three marks a defender can count
cat > pcapstats.py <<'PY'
"""Read pcap files and report ARP requests per sender, packets holding a marker, and SYNs without TCP options.
usage: pcapstats.py FILE..."""
import sys

from scapy.all import ARP, IP, TCP, rdpcap

MARK = b'NORTHSTAR-M22'
for f in sys.argv[1:]:
    pkts = rdpcap(f)
    asked, answered, marked, bare = {}, set(), 0, []
    for p in pkts:
        if ARP in p:
            # op 1 is a request (who-has), op 2 a reply (is-at)
            if p[ARP].op == 1:
                asked.setdefault(p[ARP].psrc, set()).add(p[ARP].pdst)
            elif p[ARP].op == 2:
                answered.add(p[ARP].psrc)
        # bytes(p) is the whole frame as it was captured
        if MARK in bytes(p):
            marked += 1
        if TCP in p and p[TCP].flags == 'S' and not p[TCP].options:
            bare.append('%s port %d' % (p[IP].src, p[TCP].sport))
    print('%s: %d packets' % (f, len(pkts)))
    for sender, targets in sorted(asked.items()):
        flag = ' SWEEP' if len(targets) >= 10 else ''
        print('  ARP requests from %s for %d addresses, %d answered here%s' % (sender, len(targets), len(targets & answered), flag))
    print('  packets holding %s: %d' % (MARK.decode(), marked))
    print('  SYNs with no TCP options: %s' % (', '.join(bare) or 'none'))
PY
# Read both captures as you: reading a file needs no root; the packet totals depend on timing, so they are hidden
~/m22py-venv/bin/python pcapstats.py sweep.pcap scapy.pcap | sed -E 's/: [0-9]+ packets$/: <n> packets/'
```

```text
sweep.pcap: <n> packets
  ARP requests from 10.66.50.10 for 39 addresses, 1 answered here SWEEP
  packets holding NORTHSTAR-M22: 2
  SYNs with no TCP options: none
scapy.pcap: <n> packets
  packets holding NORTHSTAR-M22: 2
  SYNs with no TCP options: 10.66.50.10 port 20
```

The sweep's capture shows the workstation asking for 39 addresses, flagged as a sweep, with 1 answered on that card: ARP replies go to one MAC, so the only reply that crossed the server's card was the server's own. Both captures hold the marker twice, in the probe and in the answer that quotes it. And only `scapy.pcap` holds a SYN with no options, from 10.66.50.10 port 20. Reading a file needed no sudo.

### An ARP conflict detector

[ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17) found a claimed gateway address with arpwatch and by reading tcpdump's lines by eye. Scapy can do the reading. Every ARP message, request or reply, states its sender's pair: `psrc`, the address, and `hwsrc`, the MAC. An **address conflict** is one address stated by more than one MAC. The detector collects every pair in a capture, in the order it first saw them, and reports any address with more than one MAC and any MAC with more than one address. It also counts frames whose Ethernet source differs from the MAC their ARP message states. In this lab the kernels sent their own messages, so the two always match; a hand-built message can state anything in both places, so a mismatch is worth a look, but a match proves nothing.

The detector only reads files. To give it something to find, the block makes a fresh capture the way [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17) made its conflict, with nothing but `ip` commands: the server gets a new card, then the middle machine takes the server's address as a second address and its kernel announces it. No frame is built by hand. If you still have [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17)'s own capture, `~/m22lab/arp/arp.pcap`, the detector reads that too; Try it Part 3 asks what it would print.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/raw
# Write arpconflict.py: read ARP from pcap files with Scapy and report addresses claimed by more than one MAC
cat > arpconflict.py <<'PY'
"""Report ARP conflicts in pcap files: an address claimed by more than one MAC, and a MAC claiming more than one
address. It only reads files; it never sends. usage: arpconflict.py FILE..."""
import sys

from scapy.all import ARP, Ether, rdpcap

claims, held, mismatch = {}, {}, 0
for f in sys.argv[1:]:
    for p in rdpcap(f):
        if ARP not in p:
            continue
        a = p[ARP]
        # Every ARP message, request or reply, states its sender's pair: psrc (the address) and hwsrc (the MAC)
        if a.psrc == '0.0.0.0':
            continue
        # Each list keeps the order in which the pairs were first seen
        if a.hwsrc not in claims.setdefault(a.psrc, []):
            claims[a.psrc].append(a.hwsrc)
        if a.psrc not in held.setdefault(a.hwsrc, []):
            held[a.hwsrc].append(a.psrc)
        # A frame whose Ethernet source differs from the MAC its ARP message states
        if Ether in p and p[Ether].src != a.hwsrc:
            mismatch += 1
found = 0
for ip, macs in claims.items():
    if len(macs) > 1:
        found += 1
        print('CONFLICT %s claimed by %d MACs, in order: %s' % (ip, len(macs), ', '.join(macs)))
for mac, ips in held.items():
    if len(ips) > 1:
        print('MAC %s claimed %d addresses: %s' % (mac, len(ips), ', '.join(ips)))
print('conflicts: %d; frames whose Ethernet source differs from the ARP sender: %d' % (found, mismatch))
PY
# Record every ARP frame the workstation's card sees, in the background, with $! saved
sudo ip netns exec m22-ws tcpdump -i w0 -nn -U -Z "$(id -un)" -w arp.pcap arp > /dev/null 2>&1 & t=$!
# Give it a second to start
sleep 1
# Ordinary traffic first: the workstation forgets its neighbors, then pings the server and the middle machine once each
sudo ip -n m22-ws neigh flush dev w0
# The two pings
sudo ip netns exec m22-ws ping -c 1 -W 1 10.66.50.20 > /dev/null; sudo ip netns exec m22-ws ping -c 1 -W 1 10.66.50.30 > /dev/null
# As in Lesson 22.17, the server gets a new card: arp_notify on, so its kernel announces the new MAC
sudo ip netns exec m22-srv sysctl -q -w net.ipv4.conf.s0.arp_notify=1
# The new card's MAC
sudo ip -n m22-srv link set s0 address 02:00:00:00:50:21
# Give the announcement a second to arrive
sleep 2
# As in Lesson 22.17, the middle machine takes the server's address as a second address on its card
sudo ip -n m22-mid addr add 10.66.50.20/24 dev m0
# arp_notify on for its card
sudo ip netns exec m22-mid sysctl -q -w net.ipv4.conf.m0.arp_notify=1
# Set its MAC to the one it already has: the kernel announces both its addresses
sudo ip -n m22-mid link set m0 address 02:00:00:00:50:30
# Give the announcement a second to arrive
sleep 2
# The middle machine's owner removes the address
sudo ip -n m22-mid addr del 10.66.50.20/24 dev m0
# Stop the capture and wait until it has written its last packet
sudo kill -INT $t; wait $t
# The detector on the new capture, as you
~/m22py-venv/bin/python arpconflict.py arp.pcap
# And on the sweep's capture, where nothing changed hands
~/m22py-venv/bin/python arpconflict.py sweep.pcap
```

```text
CONFLICT 10.66.50.20 claimed by 3 MACs, in order: 02:00:00:00:50:20, 02:00:00:00:50:21, 02:00:00:00:50:30
MAC 02:00:00:00:50:30 claimed 2 addresses: 10.66.50.30, 10.66.50.20
conflicts: 1; frames whose Ethernet source differs from the ARP sender: 0
conflicts: 0; frames whose Ethernet source differs from the ARP sender: 0
```

One conflict: 10.66.50.20 was claimed by three MACs, in order the server's old card (`...50:20`), its new card (`...50:21`) and the middle machine (`...50:30`). And one MAC claimed two addresses: the middle machine's, which stated its own 10.66.50.30 and then the server's 10.66.50.20. As in [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17), the first change was innocent and the second wasn't, and the detector can't tell them apart: it tells you which addresses to look at, not why they changed. No frame's Ethernet source differed from its ARP sender. The sweep's capture, where nothing changed hands, held no conflict.

### Worked example: remove it all and compare

The last block stops anything still running in the four namespaces (every sniffer stopped on its own after its count), waits until nothing is left, deletes the namespaces with the switch and the cables, and takes the same list as at the start. The scripts and captures stay in `~/m22lab/raw` for Try it; the venv stays for the next lesson.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/raw
# Stop any program still running in the four namespaces (every sniffer should have stopped on its own)
for n in m22-sw m22-ws m22-mid m22-srv; do sudo ip netns pids $n | xargs -r sudo kill; done
# Wait until no program is left in any of them
while for n in m22-sw m22-ws m22-mid m22-srv; do sudo ip netns pids $n; done | grep -q .; do sleep 1; done
# Delete the four namespaces; the switch and the cables go with them
for n in m22-sw m22-ws m22-mid m22-srv; do sudo ip netns del $n; done
# Record the same list as before.txt
{ ip netns list; pgrep -a python; pgrep -a tcpdump; } > after.txt 2>/dev/null
# Compare the two byte for byte
cmp before.txt after.txt && echo "after.txt and before.txt are identical"
```

```text
after.txt and before.txt are identical
```

The lists match: the lab left no namespace, no Python program and no tcpdump behind.

### Check your understanding

7. Name two fields in which Scapy's SYN differed from the kernel's, and say which one the last tcpdump filter tested.
8. A classmate asks why Scapy decoded the marker datagram as a DNS query. Explain what Scapy went by.
9. The detector reported 10.66.50.20 claimed by three MACs. Which of the three changes was harmless, and what would you check to tell them apart on a real network?

## Common mistakes

**Running everything as root because the sniffer needs it.** Only opening a raw socket, sending a crafted packet and sniffing need root. Writing the scripts and reading pcap files don't: `pcapstats.py` and `arpconflict.py` ran as you.

**Trusting a decoder's label.** Scapy called the marker datagram a DNS query because it came from port 53. Decoders guess from ports; check the bytes before you report what a packet was.

**Sweeping a whole network without a pause or a scope.** Every address in a sweep costs up to three broadcast ARP requests that every host on the segment sees. Keep a delay between probes, and sweep only ranges written in your scope, as [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1) requires.

**Reading a conflict report as an attack.** The new card and the claimed address looked the same to the detector. A conflict says which address to check against your records of approved changes, not who is to blame.

## Try it

**Part 1: Which capture holds what**

Purpose: use the two readers on files, without the lab.

Do: the block runs the conflict detector on the sweep's capture and the conflict's capture together, and counts how many of the lesson's three captures hold no SYN without options. Before you run it, guess both answers. It needs no sudo and no lab.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/raw
# The detector on both captures at once: the sweep's and the conflict's
~/m22py-venv/bin/python arpconflict.py sweep.pcap arp.pcap | head -n 1
# The SYN check on every capture this lesson made
~/m22py-venv/bin/python pcapstats.py sweep.pcap scapy.pcap arp.pcap | grep -c 'SYNs with no TCP options: none'
```

```text
CONFLICT 10.66.50.20 claimed by 3 MACs, in order: 02:00:00:00:50:20, 02:00:00:00:50:21, 02:00:00:00:50:30
2
```

Expected: compare with your guesses. Which capture did the conflict come from, and which capture is the third one in the count?

**Part 2: Make a crafted packet look ordinary**

Purpose: see a fingerprint from the side of a tester who has to explain it.

Do: without a block, list the fields you would have to set in `craft.py`'s SYN so that the last tcpdump filter and a check for source port 20 would both miss it, and say what a defender could still look at.

Expected: an answer that names the source port and the TCP options at least. Compare with the course's answer under Check your answers.

**Part 3: the ARP lesson's own capture**

Purpose: read another lesson's capture with this lesson's tool, on paper first.

Do: [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17)'s capture held the gateway's first reply from `02:00:00:00:40:01`, then announcements and requests stating 10.66.40.1 from `02:00:00:00:40:02` and then from `02:00:00:00:40:66`, plus the other machine's own pair. Write what `arpconflict.py` would print for it. If you still have `~/m22lab/arp/arp.pcap`, run `~/m22py-venv/bin/python arpconflict.py ~/m22lab/arp/arp.pcap` in `~/m22lab/raw` and compare.

Expected: a conflict line for 10.66.40.1 with three MACs in order, and a line for the MAC that claimed two addresses.

## Summary

- A raw socket hands a program whole IP packets, headers included, and opening one needs root or `CAP_NET_RAW`; `ss -w` shows who holds one.
- `struct.unpack('!...')` and a `ctypes.BigEndianStructure` both decode headers in network byte order; the IPv4 header length is counted in 4-byte words.
- UDP host discovery counts ICMP port unreachable answers that quote the probe; its loudest mark is the ARP sweep that every host on the segment sees, up to three requests for each missing address.
- Scapy stacks layers with `/`, sends with `sr1`, sniffs with `sniff` and reads and writes captures with `rdpcap` and `wrpcap`; its defaults (TCP source port 20, window 8192, no options) set its packets apart from the kernel's.
- A few lines of Scapy turn a capture into counts: ARP requests per sender, a marker, SYNs without options, and every address claimed by more than one MAC. A conflict points at an address to check, not at a culprit.

### Key terms

- **Raw socket:** A socket that hands a program whole IP packets, headers included, for one protocol number; opening one needs root or `CAP_NET_RAW`.
- **ARP sweep:** One host sending ARP requests for many addresses on its segment in a short time, as any host discovery on a local network does.
- **Packet crafting:** Building a packet field by field with a tool such as Scapy, instead of letting the operating system's network stack build it.
- **Address conflict:** One IP address stated by more than one MAC address in a network's ARP traffic.

## Check your answers

1. **The `CAP_NET_RAW` capability, which root has.** Without it, opening the raw socket failed with `EPERM`, shown as `Operation not permitted`.
2. **64 bytes.** The header length of 5 words is 20 bytes, and 84 - 20 = 64: an 8-byte ICMP header and 56 bytes of data.
3. **The protocol number, 1, ICMP.** A raw socket has no port; `ss` shows the protocol it receives, the same 1 the sniffer decoded.
4. **Because a raw ICMP socket gets every ICMP packet the host receives, from any program's traffic.** Only a port unreachable that quotes the tool's own datagram, marker included, proves that address answered this probe. The code matters too: the 37 host unreachables also quoted the marker, but their code was 1, so they counted as no host.
5. **From the kernel's `mcast_solicit`, 3 by default.** Each of the 37 missing addresses got 3 broadcast requests and each of the 2 neighbors one: 111 + 2 = 113.
6. **ARP requests are broadcast.** Every host on the segment receives them, so the server saw the requests for all 39 addresses, not only its own.
7. **The source port (20 against a random high port), the window (8192 against 64240) and the TCP options (none against four kinds).** The filter `tcp[12] & 0xf0 == 0x50` tested the options, through the header length.
8. **Because Scapy's UDP source port defaults to 53, DNS's port.** Scapy chose the layer above UDP from the port; probe 1 showed the same bytes from port 40000 read as plain data.
9. **The server's new card was harmless; the middle machine's claim wasn't.** On a real network, compare each new MAC with your records: an approved hardware change, the switch port the MAC is behind, and whether the same MAC already holds another address, as `...50:30` did.

**Try it answers.**

1. The course's run printed the conflict line for 10.66.50.20 with its three MACs, so the conflict came from `arp.pcap`, and **2**: `sweep.pcap` and `arp.pcap` hold no SYN without options; the third capture, `scapy.pcap`, held Scapy's.
2. **For example: a random high source port, a window and the four kinds of options the kernel sends, in the same order, and a time to live and identification like the kernel's. Even then, a defender can still see a raw socket on the sending host with `ss -w`, and the context: one host sending to ports or addresses it has no business with.**
3. **For example: `CONFLICT 10.66.40.1 claimed by 3 MACs, in order: 02:00:00:00:40:01, 02:00:00:00:40:02, 02:00:00:00:40:66`, then `MAC 02:00:00:00:40:66 claimed 2 addresses: 10.66.40.66, 10.66.40.1` (its own address first, from its reply to the workstation's ping), and a last line with 1 conflict and 0 mismatched frames.** This answer is worked out from the lines [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17) printed; the course ran the detector on this lesson's capture, not on that one.

## Sources and further reading

Sources and facts checked as of December 8, 2026.

- WSL2 Ubuntu 24.04, read on December 8, 2026: the manual pages of `raw(7)` (the IP header always included on receiving, every packet matching the protocol passed to the socket, `CAP_NET_RAW`, `EPERM`), `arp(7)` (`mcast_solicit`, default 3), `capabilities(7)`, `ss(8)` (`-w`), `tcpdump(8)` and `pcap-filter(7)` (`tcp[tcpflags]`, `tcp-syn`, byte offsets such as `tcp[12]`), `ip-neighbour(8)` and `runuser(1)`; WSL2's own `/proc/sys/net/ipv4/neigh/default/mcast_solicit` (3); Python 3.12.3's own help (pydoc) for `struct` (`!` the same as `>`, big-endian; `B`, `H`, `s`), `ctypes.BigEndianStructure`, `from_buffer_copy` and `socket.inet_ntoa`; Scapy 2.8.0's own help for `sr1`, `sniff` (`iface`, `filter`, `count`, `timeout`, `prn`, `started_callback`), `rdpcap` and `wrpcap`, and `ls()` of `TCP`, `UDP` and `ARP` for their default values.
- [RFC 791, Internet Protocol](https://www.rfc-editor.org/rfc/rfc791.html) (read December 21, 2026): the IPv4 header's fields and widths, the header length in 32-bit words with a minimum of 5, and the total length including the header.
- [RFC 792, Internet Control Message Protocol](https://www.rfc-editor.org/rfc/rfc792.html) (read December 21, 2026): destination unreachable (type 3) with codes 1 and 3, the internet header and first 64 bits of data it carries, and echo (8) and echo reply (0).
- [Scapy documentation, Usage](https://scapy.readthedocs.io/en/latest/usage.html) (read December 21, 2026): `/` as a composition operator, `sr1`, `sniff` with BPF filters, `rdpcap` and `wrpcap`, and root privileges to send.
- The course's own runs, December 8, 2026: every output in this lesson, including the 37 host unreachables, the 113 ARP requests, Scapy's DNS reading of port 53 and probe 1's plain reading of port 40000, the two SYNs and the conflict report, is what the blocks showed, not a statement from the sources above.
- [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1), [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1), [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3), [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4), [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6), [Python in depth: building a tested tool](../08_Scripting_automation_and_version_control/08-09_python-depth.md) (Lesson 8.9), [Security in captures](../17_Digital_forensics/17-08_capture-security.md) (Lesson 17.8), [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1), [Reconnaissance and enumeration](22-02_recon.md) (Lesson 22.2), [ARP conflicts and what a defender sees](22-17_arp-conflicts-and-what-a-defender-sees.md) (Lesson 22.17) and [Python sockets and what a defender sees](22-18_python-sockets-and-what-a-defender-sees.md) (Lesson 22.18) of this course.

---

Previous: [Python sockets and what a defender sees](22-18_python-sockets-and-what-a-defender-sees.md) (Lesson 22.18)

[Module 22 overview](00_Module_overview.md)

Next: [Python automation in the lab](22-20_python-automation-in-the-lab.md) (Lesson 22.20)

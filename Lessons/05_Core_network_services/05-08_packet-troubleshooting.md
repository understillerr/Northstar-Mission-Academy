# Lesson 5.8: Reading protocols and troubleshooting with packets

Module 5: Core network services · about 150 minutes · status: reviewed · facts checked 2026-12-02

## Why this matters

Three tickets reach the Northstar service desk before lunch. A new laptop on the third floor "has no internet." The research team says the reporting app is "slow, but only sometimes." And an outside scan report claims anyone can download Northstar's whole DNS zone.

Each ticket can be argued about for hours, or settled in minutes with a capture taken in the right place. The laptop's capture shows whether DHCP ever answered. The reporting app's captures, taken at both ends, show whether the time is spent on the wire, in the client or in the server. And one zone transfer request shows whether the DNS server hands its zone to anyone who asks.

The earlier lessons taught each protocol and the tools that read captures. This lesson puts them together: you read IPv4 and IPv6 headers field by field, follow DHCP, DHCPv6, DNS and SMTP on the wire, and use a method for locating delay and failure that works on any TCP service.

## Before you start

This lesson uses ideas from earlier lessons:

- Sequence and acknowledgment numbers, the receive window and the three-way handshake, from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- `tshark -r`, `-Y`, `-T fields`, `-O`, `-q -z` statistics, expert information and the duplicate ACK and retransmission flags, from [Wireshark and tshark in depth](../04_How_data_moves/04-07_wireshark-depth.md) (Lesson 4.7). That lesson also builds a namespace lab like this one; this lesson doesn't re-explain the `unshare` line, the here-documents or `gso_max_size`.
- DNS messages, record types, response codes and `dig`, from [DNS](05-01_dns.md) (Lesson 5.1).
- The DHCP lease exchange and BusyBox's `udhcpd` and `udhcpc`, and ICMP and ICMPv6 errors such as Packet Too Big, from [DHCP, ICMP and NTP](05-02_dhcp-icmp-ntp.md) (Lesson 5.2).
- An SMTP conversation, the envelope and the header, and the `python3-aiosmtpd` test server, from [Email protocols](05-06_email-protocols.md) (Lesson 5.6).
- MTU and fragmentation, from [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5).
- How to read a script you didn't write: start at its usage line and entry point, find its inputs, outputs and the one line that decides what it does, then change one value and predict the result, from [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9). Use it on the lab's servers and clients (`zoned.py`, `appd.py`, `sink.py`, `client.py`, `mail.py`) and its step scripts before you run them.

You need the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest (turn off its user namespace restriction for the session, as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) explains). Every tool here was installed by an earlier lesson: `tshark`, `tcpdump`, `busybox` and `python3-aiosmtpd`; `dig` and `nc` come with Ubuntu 24.04, and `curl` was used in Module 4. Nothing in this lesson needs `sudo`, and nothing outside the lesson folder changes. The outputs shown here were captured in WSL2 Ubuntu 24.04 on December 2, 2026, with tshark 4.2.2, BusyBox 1.36.1 and dig 9.18.39.

## What you'll be able to do

- Read every field of an IPv4 and an IPv6 header in a capture, and explain which fields a router changes and why fragments look the way they do.
- Follow DHCP, DHCPv6, DNS (including a zone transfer) and SMTP in a capture, and pull the evidence each one carries: leases, answers, refusals, mail and attachments.
- Read the TCP window: flow control, zero windows, window scaling, and what a capture without the handshake can't tell you.
- Locate delay with captures at both ends as wire, client or server time, and tell a refused connection from one nobody answers.
- Record a baseline and compare a bad day against it.

## IP headers in captured packets

### The problem

Every packet in a capture starts with an IP header, and most investigations read it without looking: source, destination, done. But the header also says how far the packet traveled, whether it was cut into pieces, what it carries next and whether a device along the way changed it. When two captures of the same traffic disagree, the header usually explains why.

### Worked example: building the lab

The lab is three hosts in a line, as in [Wireshark and tshark in depth](../04_How_data_moves/04-07_wireshark-depth.md) (Lesson 4.7), plus one more:

- `ws`, the workstation, at 10.20.30.70 and fd00:30::70.
- `rtr`, the router. It delays every packet it sends toward `ws` by 40 milliseconds, so the wire has a delay you can measure. Its link to the server has an MTU of 1280 bytes, smaller than the workstation's 1500, so large packets need fragmenting.
- `srv`, the server, at 10.20.40.10 and fd00:40::10. It runs a small DNS server, a web app, a slow upload service and a test mail server.
- `lap`, a laptop with no address yet, on a third router port, where the router runs a DHCP server.

This first block makes the folder and the server's programs. `zoned.py` is a teaching DNS server, like the one from [DNS](05-01_dns.md) (Lesson 5.1) but with two additions: it answers over TCP as well as UDP, and it does full zone transfers, but only for the addresses listed after `--allow-axfr`. Everyone else gets the response code REFUSED. `appd.py` is a web app whose `/report` page waits 0.3 seconds, standing in for a slow database query. `sink.py` accepts uploads but reads them slowly into a small buffer, like a server with a busy disk. `client.py` makes one web request and can pause after connecting, standing in for a slow client. `mail.py` writes a message with a small attachment. Read them before you run them:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m5lab/packet-troubleshooting && cd ~/m5lab/packet-troubleshooting
# Write zone.json: the northstar.test zone the lab's DNS server answers for
cat > zone.json <<'JSON'
{"origin": "northstar.test", "ttl": 300,
 "soa": ["ns1.northstar.test", "hostmaster.northstar.test", 2026120201, 3600, 600, 86400, 300],
 "records": [["northstar.test", "NS", "ns1.northstar.test"],
             ["northstar.test", "MX", [10, "mail.northstar.test"]],
             ["ns1.northstar.test", "A", "10.20.40.10"],
             ["mail.northstar.test", "A", "10.20.40.10"],
             ["portal.northstar.test", "A", "10.20.40.10"],
             ["vpn.northstar.test", "A", "10.20.40.20"],
             ["payroll-db.northstar.test", "A", "10.20.40.55"],
             ["backup-nas.northstar.test", "A", "10.20.40.60"]]}
JSON
# Write zoned.py: a tiny DNS server for the lab, over UDP and TCP, with zone transfers only for listed addresses
cat > zoned.py <<'PY'
# zoned.py: a tiny authoritative DNS server for the course lab (UDP and TCP).
# Answers A, NS, SOA and MX from ZONE.json, and AXFR (a full zone transfer)
# only to the addresses after --allow-axfr; everyone else gets REFUSED.
# Teaching tool, not for production. Usage:
#   python3 zoned.py BIND_ADDRESS ZONE.json [--allow-axfr ADDRESS ...]
import json, socket, struct, sys, threading
bind, zf = sys.argv[1], sys.argv[2]
allow = sys.argv[sys.argv.index('--allow-axfr') + 1:] if '--allow-axfr' in sys.argv else []
z = json.load(open(zf))
T = {'A': 1, 'NS': 2, 'SOA': 6, 'MX': 15}
recs = [[z['origin'], 'SOA', z['soa']]] + z['records']
def name(n):
    return b''.join(bytes([len(p)]) + p.encode() for p in n.split('.')) + b'\0'
def rr(n, t, v):
    if t == 'A': d = socket.inet_aton(v)
    elif t == 'NS': d = name(v)
    elif t == 'MX': d = struct.pack('!H', v[0]) + name(v[1])
    else: d = name(v[0]) + name(v[1]) + struct.pack('!5I', *v[2:])
    return name(n) + struct.pack('!HHIH', T[t], 1, z['ttl'], len(d)) + d
def answer(q, client):
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode().lower()); i += 1 + q[i]
    qname, qtype, question = '.'.join(labels), struct.unpack('!H', q[i + 1:i + 3])[0], q[12:i + 5]
    flags = 0x8400 | (struct.unpack('!H', q[2:4])[0] & 0x0100)   # QR, AA, and the query's RD
    if qtype == 252:                                                # AXFR
        if client not in allow:
            flags |= 5; ans = []                                   # RCODE 5, REFUSED
        else:
            ans = [rr(*recs[0])] + [rr(*r) for r in recs[1:]] + [rr(*recs[0])]
    else:
        ans = [rr(*r) for r in recs if r[0] == qname and T[r[1]] == qtype]
        if not any(r[0] == qname for r in recs):
            flags |= 3                                              # RCODE 3, NXDOMAIN
    return q[:2] + struct.pack('!HHHHH', flags, 1, len(ans), 0, 0) + question + b''.join(ans)
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((bind, 53))
    while True:
        q, a = s.recvfrom(512); s.sendto(answer(q, a[0]), a)
def tcp_client(c, a):
    with c:
        n = struct.unpack('!H', c.recv(2))[0]; q = c.recv(n)
        r = answer(q, a[0]); c.sendall(struct.pack('!H', len(r)) + r)
threading.Thread(target=udp, daemon=True).start()
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind((bind, 53)); t.listen()
while True:
    threading.Thread(target=tcp_client, args=t.accept(), daemon=True).start()
PY
# Write appd.py: a web app on port 8080 whose /report page takes 0.3 seconds to build
cat > appd.py <<'PY'
import http.server, time
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/report':
            time.sleep(0.3)                     # the slow database query
        body = b'Northstar app: ' + self.path.encode() + b'\n'
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer(('10.20.40.10', 8080), H).serve_forever()
PY
# Write sink.py: an upload service on port 9000 that reads slowly from a small receive buffer
cat > sink.py <<'PY'
import socket, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
s.bind(('10.20.40.10', 9000)); s.listen()
while True:
    c, a = s.accept()
    while c.recv(1024):
        time.sleep(0.05)                        # a busy disk: 1 KB every 50 ms
    c.close()
PY
# Write client.py: one HTTP request; an optional pause after connecting stands in for a slow client
cat > client.py <<'PY'
import socket, sys, time
path, pause = sys.argv[1], float(sys.argv[2]) if len(sys.argv) > 2 else 0
s = socket.create_connection(('10.20.40.10', 8080))
time.sleep(pause)
s.sendall(b'GET ' + path.encode() + b' HTTP/1.1\r\nHost: app.northstar.test\r\nConnection: close\r\n\r\n')
print(s.recv(4096).decode().splitlines()[-1]); s.close()
PY
# Write mail.py: build mail.eml, a short message with a small text file attached
cat > mail.py <<'PY'
from email import policy
from email.message import EmailMessage
m = EmailMessage()
m['From'], m['To'], m['Subject'] = 'ops@northstar.test', 'research@northstar.test', 'Q4 access list'
m.set_content('Attached: the Q4 access list.\n')
m.add_attachment(b'user,group\nrchen,research\njdiaz,finance\n', maintype='text', subtype='csv', filename='access-q4.csv')
open('mail.eml', 'wb').write(m.as_bytes(policy=policy.SMTP))
PY
# Run mail.py once to write mail.eml
python3 mail.py
```

It prints nothing when it works. The next block writes the DHCP server's settings and the lab script. The `hostname lab` line gives the lab its own host name, so the mail server's greeting doesn't show your computer's name; that's why the lab runs inside `unshare -rnmu`, where `u` adds a private host name.

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Write udhcpd.conf: BusyBox's DHCP server hands out 10.20.50.100 to .150 on the router's lap side
cat > udhcpd.conf <<'EOF'
start 10.20.50.100
end 10.20.50.150
interface r50
lease_file leases
pidfile udhcpd.pid
option subnet 255.255.255.0
option router 10.20.50.1
option dns 10.20.40.10
option domain northstar.test
option lease 3600
EOF
# Create the empty lease file the DHCP server writes to
touch leases
# Write m5-pkt-lab.sh (up to SH): build the lab, start the services, run the command given as arguments, stop the services
cat > m5-pkt-lab.sh <<'SH'
#!/usr/bin/env bash
# ws (10.20.30.70) -- rtr -- srv (10.20.40.10), with IPv6 on both links, and
# lap, a laptop with no address yet, on a third router port (10.20.50.0/24).
# The router delays every packet it sends toward ws by 40 ms, and the
# rtr-srv link has an MTU of 1280. Run it inside unshare -rnmu.
hostname lab
for n in ws rtr srv lap; do ip netns add $n; ip -n $n link set lo up; done
ip link add ws0 netns ws type veth peer name r30 netns rtr
ip link add srv0 netns srv type veth peer name r40 netns rtr
ip link add lap0 netns lap type veth peer name r50 netns rtr
ip -n ws addr add 10.20.30.70/24 dev ws0; ip -n ws addr add fd00:30::70/64 dev ws0 nodad
ip -n rtr addr add 10.20.30.1/24 dev r30; ip -n rtr addr add fd00:30::1/64 dev r30 nodad
ip -n rtr addr add 10.20.40.1/24 dev r40; ip -n rtr addr add fd00:40::1/64 dev r40 nodad
ip -n srv addr add 10.20.40.10/24 dev srv0; ip -n srv addr add fd00:40::10/64 dev srv0 nodad
ip -n rtr addr add 10.20.50.1/24 dev r50
ip -n rtr link set r40 mtu 1280; ip -n srv link set srv0 mtu 1280
ip -n ws link set ws0 up; ip -n srv link set srv0 up; ip -n lap link set lap0 up
for i in r30 r40 r50; do ip -n rtr link set $i up; done
ip -n ws link set ws0 gso_max_size 1500; ip -n srv link set srv0 gso_max_size 1500
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip -n ws route add default via 10.20.30.1; ip -n ws -6 route add default via fd00:30::1
ip -n srv route add default via 10.20.40.1; ip -n srv -6 route add default via fd00:40::1
ip netns exec rtr tc qdisc add dev r30 root netem delay 40ms
ip netns exec srv python3 zoned.py 10.20.40.10 zone.json --allow-axfr 10.20.40.1 >/dev/null 2>&1 &
ip netns exec srv python3 appd.py >/dev/null 2>&1 &
ip netns exec srv python3 sink.py >/dev/null 2>&1 &
ip netns exec srv python3 -m aiosmtpd -n -l 10.20.40.10:25 >smtpd.log 2>&1 &
ip netns exec rtr busybox udhcpd -f udhcpd.conf >/dev/null 2>&1 &
for p in 53 8080 9000 25; do until ip netns exec srv ss -tln | grep -q ":$p "; do sleep 0.2; done; done
"$@"
kill $(jobs -p) 2>/dev/null
wait
SH
```

It prints nothing either. Now run the first capture. `ip.sh` captures at both ends of the path at once, `ws0` on the workstation and `srv0` on the server, while the workstation sends four pings: a small one over IPv4, a small one over IPv6, and a large one over each. `-M dont` tells `ping` not to set the Don't Fragment bit, so the router may cut the large IPv4 packet:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Write ip.sh: capture on both ends of the path while ws pings srv over IPv4 and IPv6, small and large
cat > ip.sh <<'SH'
ip netns exec ws tcpdump -Z root -i ws0 -w ip-ws.pcap 2>/dev/null &
ip netns exec srv tcpdump -Z root -i srv0 -w ip-srv.pcap 2>/dev/null &
sleep 2
ip netns exec ws ping -c 1 -q 10.20.40.10 >/dev/null
ip netns exec ws ping -6 -c 1 -q fd00:40::10 >/dev/null
ip netns exec ws ping -c 1 -q -M dont -s 1400 10.20.40.10 >/dev/null
ip netns exec ws ping -6 -c 2 -i 0.5 -q -s 1400 fd00:40::10 >/dev/null
sleep 1
kill %1 %2; wait
SH
# Remove an earlier run's captures, if any
rm -f ip-ws.pcap ip-srv.pcap
# In a throwaway namespace with an empty /run, build the lab and run ip.sh inside it
unshare -rnmu --propagation private bash -c 'mount -t tmpfs none /run && bash m5-pkt-lab.sh bash ip.sh'
```

It prints nothing; the evidence is in `ip-ws.pcap` and `ip-srv.pcap`. Values such as identification numbers, checksums and link-local addresses change every run, so yours won't match the ones below. Read for the shape.

### The IPv4 header, field by field

RFC 791 defines the IPv4 header. `-O ip` prints Wireshark's tree for the IP layer only, here for the small ping request:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# The IPv4 layer of the small ping request, as a tree (-O ip), from its first line to the ICMP line
tshark -r ip-ws.pcap -Y 'icmp.type == 8 && ip.len == 84' -O ip | sed -n '/^Internet Protocol/,/^Internet Control/p'
```

```text
Internet Protocol Version 4, Src: 10.20.30.70, Dst: 10.20.40.10
    0100 .... = Version: 4
    .... 0101 = Header Length: 20 bytes (5)
    Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)
        0000 00.. = Differentiated Services Codepoint: Default (0)
        .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)
    Total Length: 84
    Identification: 0x9ef1 (40689)
    010. .... = Flags: 0x2, Don't fragment
        0... .... = Reserved bit: Not set
        .1.. .... = Don't fragment: Set
        ..0. .... = More fragments: Not set
    ...0 0000 0000 0000 = Fragment Offset: 0
    Time to Live: 64
    Protocol: ICMP (1)
    Header Checksum: 0x4140 [validation disabled]
    [Header checksum status: Unverified]
    Source Address: 10.20.30.70
    Destination Address: 10.20.40.10
Internet Control Message Protocol
```

Top to bottom:

- **Version** 4, and **Header Length** 5. The length counts 32-bit words, so 5 means 20 bytes, the minimum; up to 60 bytes is possible when options are present.
- **Differentiated Services**: the byte RFC 791 called Type of Service. tshark splits it into a 6-bit Differentiated Services Code Point and 2 bits of Explicit Congestion Notification. All 0 here: default handling.
- **Total Length** 84: the whole datagram, header plus data, in bytes. 20 of IP, 8 of ICMP header and 56 of ping data.
- **Identification**: a number the sender picks so that the pieces of one datagram can be matched if it's fragmented.
- **Flags**: Don't Fragment (DF) and More Fragments (MF). This ping has DF set; the large ping below turned it off with `-M dont`.
- **Fragment Offset**: where this piece starts in the original datagram, in units of 8 bytes.
- **Time to Live** (TTL): RFC 791 calls it a lifetime in seconds, but every device that forwards the datagram must lower it by at least one, so in practice it counts hops. At zero the datagram is destroyed.
- **Protocol** 1: what the data is. Ubuntu's `/etc/protocols` lists the common values: 1 is ICMP, 6 TCP and 17 UDP.
- **Header Checksum**: covers the header only, not the data. "Validation disabled" means tshark doesn't check IPv4 checksums unless asked.

### Worked example: the same packet at both ends

The router sits between the two capture points. Compare the small ping request and its reply as each end saw them:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Small IPv4 ping and reply as ws saw them: source, ID, DF, TTL, checksum
tshark -r ip-ws.pcap -Y 'icmp && ip.len == 84' -T fields -e ip.src -e ip.id -e ip.flags.df -e ip.ttl -e ip.checksum
# The same two packets as srv saw them
tshark -r ip-srv.pcap -Y 'icmp && ip.len == 84' -T fields -e ip.src -e ip.id -e ip.flags.df -e ip.ttl -e ip.checksum
```

```text
10.20.30.70	0x9ef1	True	64	0x4140
10.20.40.10	0x1757	False	63	0x09db
10.20.30.70	0x9ef1	True	63	0x4240
10.20.40.10	0x1757	False	64	0x08db
```

The request left `ws` with TTL 64 and arrived at `srv` with 63: one router. The reply left `srv` with 64 and arrived at `ws` with 63. The identification numbers match end to end, so these are the same datagrams. The checksums differ by exactly the TTL change: RFC 791 says the checksum is recomputed wherever the header changes, and the router changed the TTL. A TTL that arrives lower than you expect is a hop count; a TTL that drops sharply between two captures of the same flow means a path you didn't know about.

Now the large IPv4 ping. It left `ws` as one 1,428-byte datagram, which fits the workstation's 1,500-byte link but not the router's 1,280-byte link to the server. DF was off, so the router cut it. Here's what reached the server:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# The large request as srv received it: ID, DF, MF, offset (8-byte units), total length, TTL
tshark -r ip-srv.pcap -Y 'ip.src == 10.20.30.70 && ip.len > 100' -T fields -e ip.id -e ip.flags.df -e ip.flags.mf -e ip.frag_offset -e ip.len -e ip.ttl
```

```text
0x9efb	False	True	0	1276	63
0x9efb	False	False	157	172	63
```

Two fragments with the same identification. The first has MF set ("more follow") and offset 0, and is 1,276 bytes: 20 of header and 1,256 of data, the largest multiple of 8 that fits in 1,280. The second has MF clear, so it's the last, and offset 157: 157 times 8 is 1,256, exactly where the first ended. Its 152 bytes of data plus 1,256 make the original 1,408. The server reassembled them before ICMP ever saw the request. tshark does the same: it shows the first fragment as "Fragmented IP protocol" and the reassembled ICMP message on the last one.

### The IPv6 header and its fragments

RFC 8200 defines a simpler fixed header of 40 bytes: **Version** 6, **Traffic Class** (the same priority and congestion bits as IPv4's DS byte), a 20-bit **Flow Label**, **Payload Length** (everything after the 40-byte header, extension headers included), **Next Header** and **Hop Limit**, which is TTL renamed and counted the same way. There's no header checksum and no identification or flags. Two rules matter for captures: optional information goes in an **extension header**, and extension headers are chained by Next Header values between the IPv6 header and the TCP, UDP or ICMPv6 header; and only the source fragments, never a router.

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# IPv6 to srv, and any Packet Too Big: source, payload length, next header, hop limit, fragment offset and M flag, ICMPv6 type, MTU
tshark -r ip-ws.pcap -Y 'ipv6.dst == fd00:40::10 || icmpv6.type == 2' -T fields -e ipv6.src -e ipv6.plen -e ipv6.nxt -e ipv6.hlim -e ipv6.fraghdr.offset -e ipv6.fraghdr.more -e icmpv6.type -e icmpv6.mtu
```

```text
fd00:30::70	64	58	64			128	
fd00:30::70	1408	58	64			128	
fd00:30::1,fd00:30::70	1240,1408	58,58	64,64			2,128	1280
fd00:30::70	1240	44	64	0	True		
fd00:30::70	184	44	64	154	False	128	
```

Row by row:

1. The small request: Next Header 58 (ICMPv6), Hop Limit 64, ICMPv6 type 128 (Echo Request).
2. The first large request: 1,408 bytes of payload, sent whole.
3. The router's answer, from `fd00:30::1`: ICMPv6 type 2, Packet Too Big, with MTU 1280. It quotes the start of the packet it couldn't forward, so tshark prints that packet's fields too, which is why most columns hold two values.
4. and 5. The second large request, now cut by the workstation itself: Next Header 44, the Fragment extension header, with fragment offsets 0 and 154 (in 8-byte units, as in IPv4) and the M flag showing more to come on the first.

The router didn't fragment; it refused and told the source, and the source fragmented. That's the IPv6 rule you can see on the wire.

### Check your understanding

1. A packet from a Linux server arrives at a workstation with TTL 57, but the same server's packets arrived with TTL 63 yesterday. What changed, at the most likely?
2. An IPv4 fragment has MF clear and offset 185. What do those two values tell you?
3. A capture on an IPv6 router shows a host's packets with Next Header 44. Did the router fragment them? How do you know?

## Service protocols on the wire: DHCP, DNS and SMTP

### The problem

Logs say what a service decided; packets say what was asked and answered. When the DHCP server's log is on a box you can't reach, when a DNS server answers differently than its configuration suggests, or when you need the mail that actually crossed the network, the capture is the record. Reading it fast means knowing which fields carry the answer.

### Worked example: one capture of four services

`svc.sh` captures at the server (`srv0`) and at the laptop (`lap0`) while the lab uses each service once: three DNS lookups, a zone transfer request from the workstation and one from the router, a mail with an attachment, a DHCP lease for the laptop, and a DHCPv6 attempt with no DHCPv6 server on the link. The router stands in for a secondary DNS server, the one address `zoned.py` lets transfer the zone:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Write svc.sh: capture at srv and at the laptop while the lab uses DNS, a zone transfer, SMTP, DHCP and DHCPv6
cat > svc.sh <<'SH'
ip netns exec srv tcpdump -Z root -i srv0 -w svc.pcap 2>/dev/null &
ip netns exec lap tcpdump -Z root -i lap0 -w dhcp.pcap 2>/dev/null &
sleep 2
ip netns exec ws dig +short @10.20.40.10 portal.northstar.test
ip netns exec ws dig +short @10.20.40.10 northstar.test MX
ip netns exec ws dig @10.20.40.10 intranet.northstar.test | grep -o 'status: [A-Z]*'
ip netns exec ws dig @10.20.40.10 northstar.test AXFR | grep -c 'IN'
ip netns exec rtr dig @10.20.40.10 northstar.test AXFR | grep -c 'IN'
ip netns exec ws curl -s --mail-from ops@northstar.test --mail-rcpt research@northstar.test --upload-file mail.eml smtp://10.20.40.10/ws.northstar.test && echo "mail sent"
ip netns exec lap busybox udhcpc -i lap0 -n -q -s /bin/true 2>&1 | grep -i lease
ip netns exec lap busybox udhcpc6 -i lap0 -n -q -t 3 -T 1 -s /bin/true 2>&1 | tail -1
sleep 1
kill %1 %2; wait
SH
# Remove an earlier run's captures and mail log, if any
rm -f svc.pcap dhcp.pcap smtpd.log
# In a throwaway namespace with an empty /run, build the lab and run svc.sh inside it
unshare -rnmu --propagation private bash -c 'mount -t tmpfs none /run && bash m5-pkt-lab.sh bash svc.sh'
```

```text
10.20.40.10
10 mail.northstar.test.
status: NXDOMAIN
0
10
mail sent
udhcpc: lease of 10.20.50.111 obtained from 10.20.50.1, lease time 3600
udhcpc6: no lease, failing
```

In order: the portal's address, the domain's mail server, NXDOMAIN for a name that doesn't exist, 0 lines from the workstation's zone transfer, 10 from the router's, the mail, the laptop's DHCP lease, and the DHCPv6 client giving up. The lease address may differ on your run.

### DHCP and DHCPv6

RFC 2131 defines DHCP. A client without an address sends from 0.0.0.0 to the broadcast address 255.255.255.255, to UDP port 67; servers answer to port 68. Each message carries a 4-byte **transaction ID** (xid), chosen by the client and copied into every reply, so the client can tell its answers from anyone else's. The message type travels as an option, which tshark shows as option 53 with values 1 Discover, 2 Offer, 3 Request and 5 ACK:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Each DHCP message: source, destination, type (option 53), xid, offered address, requested address, server ID, lease time
tshark -r dhcp.pcap -Y dhcp -T fields -e ip.src -e ip.dst -e dhcp.option.dhcp -e dhcp.id -e dhcp.ip.your -e dhcp.option.requested_ip_address -e dhcp.option.dhcp_server_id -e dhcp.option.ip_address_lease_time
```

```text
0.0.0.0	255.255.255.255	1	0x064fe335	0.0.0.0			
10.20.50.1	255.255.255.255	2	0x064fe335	10.20.50.111		10.20.50.1	3600
0.0.0.0	255.255.255.255	3	0x064fe335	0.0.0.0	10.20.50.111	10.20.50.1	
10.20.50.1	255.255.255.255	5	0x064fe335	10.20.50.111		10.20.50.1	3600
```

One xid across all four messages: one exchange. The Offer puts the address in the "your address" field (`yiaddr`) and names the server and the 3,600-second lease. The Request repeats the address as "requested IP address" and names the chosen server, which RFC 2131 says the servers that weren't picked take as notice that their offers were declined. When a laptop "has no internet," this is the first filter to run on a capture from its port: Discovers with no Offer mean no server answered (no server or relay agent for that network, or the port in the wrong VLAN); an Offer with no Request means the client didn't like it; a NAK means the server refused the address the client asked for.

DHCPv6, in RFC 8415, looks different on the wire. The client sends from its link-local address, from UDP port 546 to port 547 on the multicast address ff02::1:2, which reaches all DHCPv6 servers and relays on the link. The four messages are Solicit, Advertise, Request and Reply, with a 3-byte transaction ID, and the client identifies itself with a **DUID** (DHCP unique identifier) instead of its MAC address field:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Each DHCPv6 message: time, source, destination, destination port, message type, transaction ID
tshark -r dhcp.pcap -Y dhcpv6 -T fields -e frame.time_relative -e ipv6.src -e ipv6.dst -e udp.dstport -e dhcpv6.msgtype -e dhcpv6.xid
```

```text
9.552085000	fe80::f09b:35ff:fed7:3bea	ff02::1:2	547	1	0xf28e2d
10.588064000	fe80::f09b:35ff:fed7:3bea	ff02::1:2	547	1	0xf28e2d
11.620085000	fe80::f09b:35ff:fed7:3bea	ff02::1:2	547	1	0xf28e2d
```

Three Solicits (type 1), about a second apart, the same transaction ID, and nothing back, because nothing on this link serves DHCPv6. That's `udhcpc6 -t 3 -T 1` doing what it was told: three tries, one second apart, then "no lease, failing." It's the IPv6 shape of "no internet": the question goes out and nobody answers. On a real network, check whether the router's Router Advertisements set the M flag, which RFC 4861 defines as meaning addresses are available through DHCPv6; if it's clear, hosts aren't told to look for a DHCPv6 address at all.

### DNS packets and zone transfers

[DNS](05-01_dns.md) (Lesson 5.1) taught the message format from RFC 1035. In a capture, four fields answer most questions: the **ID** that pairs a response with its query, the QR flag (query or response), the query type, and the response code (RCODE):

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Every DNS message for northstar.test: source, TCP stream (blank for UDP), ID, response?, query type, RCODE, answer count
tshark -r svc.pcap -Y 'dns.qry.name contains "northstar"' -T fields -e ip.src -e tcp.stream -e dns.id -e dns.flags.response -e dns.qry.type -e dns.flags.rcode -e dns.count.answers
```

```text
10.20.30.70		0x415c	False	1		0
10.20.40.10		0x415c	True	1	0	1
10.20.30.70		0x0bc7	False	15		0
10.20.40.10		0x0bc7	True	15	0	1
10.20.30.70		0xde64	False	1		0
10.20.40.10		0xde64	True	1	3	0
10.20.30.70	0	0x793c	False	252		0
10.20.40.10	0	0x793c	True	252	5	0
10.20.40.1	1	0xd0b5	False	252		0
10.20.40.10	1	0xd0b5	True	252	0	10
```

The first three pairs went over UDP (no stream number): an A query (type 1) with one answer, an MX query (type 15) with one, and an A query with RCODE 3, NXDOMAIN, and none. The last two pairs are zone transfers: query type 252, AXFR, and both over TCP, because RFC 1034 and RFC 5936 require TCP for zone transfers. The workstation's got RCODE 5, REFUSED. The router's got RCODE 0 and 10 answers.

A **zone transfer** copies a whole zone. RFC 1034 describes the reason it exists: secondary servers check the serial number in the zone's SOA record and, when it has changed, request the full zone with AXFR. RFC 5936 says the answer starts and ends with the SOA record. Here's what the router received:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# The names in the successful zone transfer, one per line (tshark joins repeated fields with commas)
tshark -r svc.pcap -Y 'dns.flags.response == 1 && dns.qry.type == 252 && dns.count.answers > 0' -T fields -e dns.resp.name | tr ',' '\n'
```

```text
northstar.test
northstar.test
northstar.test
ns1.northstar.test
mail.northstar.test
portal.northstar.test
vpn.northstar.test
payroll-db.northstar.test
backup-nas.northstar.test
northstar.test
```

The zone name opens and closes the list (the SOA record), and in between is every host the zone holds, including `payroll-db` and `backup-nas`, names nobody outside should be able to list. That's why RFC 5936 says servers should be able to restrict AXFR to specific clients and shouldn't allow it from anyone by default. In real DNS servers, the setting is an allow list of secondary addresses, ideally with TSIG keys (transaction signatures, RFC 8945: a secret both servers share and use to sign each message, so an address alone isn't enough). The scan report in the ticket is checked with exactly this request from an outside address: REFUSED is the right answer.

### SMTP in a capture

Port 25 SMTP without TLS crosses the network as plain text, so a capture holds both the conversation and the message. The commands and reply codes first:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Each SMTP command and reply code, with who sent it
tshark -r svc.pcap -Y 'smtp.req || smtp.response' -T fields -e ip.src -e smtp.req.command -e smtp.req.parameter -e smtp.response.code
```

```text
10.20.40.10			220
10.20.30.70	EHLO	ws.northstar.test	
10.20.40.10			250
10.20.40.10			250
10.20.40.10			250
10.20.30.70	MAIL	FROM:<ops@northstar.test>	
10.20.40.10			250
10.20.30.70	RCPT	TO:<research@northstar.test>	
10.20.40.10			250
10.20.30.70	DATA		
10.20.40.10			354
10.20.40.10			250
10.20.30.70	QUIT		
10.20.40.10			221
```

The RFC 5321 dialogue from [Email protocols](05-06_email-protocols.md) (Lesson 5.6): 220 greeting, EHLO and a three-line 250 reply (each line is its own packet here), MAIL FROM and RCPT TO (the envelope), DATA and 354, the message, 250, QUIT and 221. The first digit of each code says the outcome: 2 done, 3 send more, 4 failed for now, 5 failed for good. A message that "never arrived" often shows its fate here, as a 4xx or 5xx after RCPT TO or after the data.

The message itself can be carried off the wire. tshark's Internet Message Format export writes each mail as an `.eml` file, and Python's `email` module opens the attachment inside it:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Remove an earlier export, then save every mail in the capture to the mailout folder
rm -rf mailout && tshark -r svc.pcap -q --export-objects imf,mailout && ls mailout
# Print each attachment's file name, type and decoded content
python3 -c 'import email, glob
m = email.message_from_binary_file(open(glob.glob("mailout/*")[0], "rb"))
for p in m.walk():
    if p.get_filename(): print(p.get_filename(), p.get_content_type()); print(p.get_payload(decode=True).decode(), end="")'
```

```text
Q4 access list.eml
access-q4.csv text/csv
user,group
rchen,research
jdiaz,finance
```

The attachment crossed the network as base64 text inside the message; any capture of unencrypted SMTP holds every attachment, readable by anyone with the file. That's the case for STARTTLS between servers, and the case for treating a mail capture as sensitive as the mailbox it came from.

### Check your understanding

4. A capture on a laptop's switch port shows five DHCP Discovers with the same xid over 30 seconds and nothing else. Name two likely causes and where you'd look next.
5. Your DNS server's log is gone. A capture shows a query from 203.0.113.9 with query type 252 and a response with RCODE 0 and 400 answers. What happened, and what do you change?
6. A user says a mail to a partner "bounced." A capture of your mail server's outbound SMTP shows `RCPT TO:<x@partner.example>` answered with 550. Where was the mail refused, and should your server try again?

## Slow and failing connections

### The problem

"It's slow" is the hardest ticket, because everyone involved can blame someone else: the network team says the servers are slow, the server team says the network is, and the vendor says it's the client. A capture can end the argument, but only if you know what the TCP window means, where to capture, and what normal looks like.

### Worked example: three requests and an upload

`slow.sh` captures at both ends again while the workstation makes three requests to the web app and one upload to the slow sink: a normal page, the slow `/report` page, a normal page from a client that pauses 0.25 seconds after connecting, and 200,000 bytes to `sink.py`. A ping first warms up the address tables, so the first request doesn't also pay for ARP:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Write slow.sh: capture at both ends while ws makes three web requests and one upload to the slow sink
cat > slow.sh <<'SH'
ip netns exec ws tcpdump -Z root -i ws0 -w slow-ws.pcap 2>/dev/null &
ip netns exec srv tcpdump -Z root -i srv0 -w slow-srv.pcap 2>/dev/null &
sleep 2
ip netns exec ws ping -c 1 -q 10.20.40.10 >/dev/null
ip netns exec ws python3 client.py /
ip netns exec ws python3 client.py /report
ip netns exec ws python3 client.py / 0.25
head -c 200000 /dev/zero | ip netns exec ws nc -N 10.20.40.10 9000 && echo "upload done"
sleep 1
kill %1 %2; wait
SH
# Remove an earlier run's captures, if any
rm -f slow-ws.pcap slow-srv.pcap
# In a throwaway namespace with an empty /run, build the lab and run slow.sh inside it
unshare -rnmu --propagation private bash -c 'mount -t tmpfs none /run && bash m5-pkt-lab.sh bash slow.sh'
```

```text
Northstar app: /
Northstar app: /report
Northstar app: /
upload done
```

All four finished. Nothing failed, and yet two of them were slow. The next sections find out why.

### The window: flow control on the wire

Every TCP segment carries a **window**: how many more bytes, starting at the acknowledgment number, its sender is willing to receive (RFC 9293). It's how a receiver says "slow down" without dropping anything. The field is only 16 bits, so RFC 7323 adds **window scaling**: each side may send a shift count in its SYN, and if both do, every later window field is shifted left by the sender's count. The shift is only in the handshake.

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# The upload's SYN and SYN-ACK: who, window field, scale shift count, maximum segment size
tshark -r slow-ws.pcap -Y 'tcp.port == 9000 && tcp.flags.syn == 1' -T fields -e ip.src -e tcp.window_size_value -e tcp.options.wscale.shift -e tcp.options.mss_val
```

```text
10.20.30.70	64240	10	1460
10.20.40.10	3684	0	1240
```

The workstation offered shift 10 (multiply by 1,024). The sink, with its 4,096-byte buffer, offered a window of 3,684 and shift 0: its windows are what they say. Now see what that small window did to the upload:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Warnings only (-z expert,warn)
tshark -r slow-ws.pcap -q -z expert,warn
# The first zero windows: every upload packet with an expert message about the window
tshark -r slow-ws.pcap -Y 'tcp.port == 9000 && (tcp.analysis.zero_window || tcp.analysis.window_update || tcp.analysis.window_full)' | head -6
```

```text

Warns (130)
=============
   Frequency      Group           Protocol  Summary
          98   Sequence                TCP  TCP window specified by the receiver is now completely full
          32   Sequence                TCP  TCP Zero Window segment
   49   2.777692  10.20.30.70 → 10.20.40.10  TCP 1294 [TCP Window Full] 52536 → 9000 [ACK] Seq=2457 Ack=1 Win=64512 Len=1228 TSval=1501909952 TSecr=3489479845
   52   2.817889  10.20.30.70 → 10.20.40.10  TCP 1294 [TCP Window Full] 52536 → 9000 [ACK] Seq=3685 Ack=1 Win=64512 Len=1228 TSval=1501909993 TSecr=3489479885
   54   2.858105  10.20.30.70 → 10.20.40.10  TCP 1294 [TCP Window Full] 52536 → 9000 [ACK] Seq=4913 Ack=1 Win=64512 Len=1228 TSval=1501910033 TSecr=3489479926
   55   2.940101  10.20.40.10 → 10.20.30.70  TCP 66 [TCP ZeroWindow] 9000 → 52536 [ACK] Seq=1 Ack=6141 Win=0 Len=0 TSval=3489480008 TSecr=1501910033
   56   3.068998  10.20.40.10 → 10.20.30.70  TCP 66 [TCP Window Update] 9000 → 52536 [ACK] Seq=1 Ack=6141 Win=2456 Len=0 TSval=3489480137 TSecr=1501910033
   58   3.069019  10.20.30.70 → 10.20.40.10  TCP 1294 [TCP Window Full] 52536 → 9000 [PSH, ACK] Seq=7369 Ack=1 Win=64512 Len=1228 TSval=1501910244 TSecr=3489480137
```

Two flags from Wireshark's TCP analysis, whose rules the User's Guide gives. **Window Full**: the workstation sent a segment that filled everything the sink's last window allowed. **Zero Window**: the sink advertised a window of 0, "send nothing." Then a window update reopened it by 2,456 bytes, two segments' worth, and the cycle repeated: 32 zero windows in one upload. The User's Guide notes that a zero window usually points at the receiver's performance or capacity. That's the finding: the network is fine, and the receiving application isn't reading fast enough. No amount of bandwidth fixes it.

RFC 9293 says a sender facing a zero window must keep probing it, and should send the first probe after one retransmission timeout and space later ones further and further apart; Wireshark flags those as ZeroWindowProbe. This capture has none, because the sink reopened its window within about 0.1 seconds every time. A capture full of probes stretching seconds apart means a receiver that stopped reading altogether.

The shift count only travels in the handshake, so a capture that starts mid-connection can't know it. Cut the handshake off and look again:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Keep only packets 60 to 80, the middle of the upload (-r keeps the range instead of dropping it)
editcap -r slow-ws.pcap mid.pcap 60-80
# Window field, scale factor and calculated window for the first four upload packets
tshark -r mid.pcap -Y 'tcp.port == 9000' -T fields -e ip.src -e tcp.window_size_value -e tcp.window_size_scalefactor -e tcp.window_size | head -4
```

```text
10.20.30.70	63	-1	63
10.20.40.10	2456	-1	2456
10.20.30.70	63	-1	63
10.20.40.10	1228	-1	1228
```

A scale factor of -1 is tshark's "unknown" (`tshark -G fields` describes the field that way, and -2 as "no scaling"). The workstation's real window was 63 times 1,024, about 64,500 bytes, but without the handshake tshark can only show 63. Any window-based judgment, including Window Full, is off for connections whose handshake you didn't capture. When you plan a capture for a slow-transfer ticket, start it before the connection opens.

### Worked example: wire, client or server

A request's total time has three parts: time on the wire, time the client spends before or between sending, and time the server spends before answering. A capture at one end mixes them. Captures at both ends pull them apart. These lines show, for each web connection, the SYN, the SYN-ACK and every packet that carried data, at each end (`frame.time_relative` counts from each file's first packet, and the two captures started at slightly different moments, so compare gaps, not times):

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# For each file: time, stream, sender, TCP flags, data length, for SYNs and data packets on port 8080
for f in slow-ws.pcap slow-srv.pcap; do echo "== $f"; tshark -r $f -Y 'tcp.port == 8080 && (tcp.flags.syn == 1 || tcp.len > 0)' -T fields -e frame.time_relative -e tcp.stream -e ip.src -e tcp.flags.str -e tcp.len; done
```

```text
== slow-ws.pcap
1.891525000	0	10.20.30.70	··········S·	0
1.931722000	0	10.20.40.10	·······A··S·	0
1.931942000	0	10.20.30.70	·······AP···	63
1.972208000	0	10.20.40.10	·······AP···	112
1.972227000	0	10.20.40.10	·······AP··F	17
1.994491000	1	10.20.30.70	··········S·	0
2.034595000	1	10.20.40.10	·······A··S·	0
2.034801000	1	10.20.30.70	·······AP···	69
2.375399000	1	10.20.40.10	·······AP···	112
2.375436000	1	10.20.40.10	·······AP··F	23
2.398040000	2	10.20.30.70	··········S·	0
2.438134000	2	10.20.40.10	·······A··S·	0
2.688738000	2	10.20.30.70	·······AP···	63
2.729000000	2	10.20.40.10	·······AP···	112
2.729012000	2	10.20.40.10	·······AP··F	17
== slow-srv.pcap
2.007626000	0	10.20.30.70	··········S·	0
2.007637000	0	10.20.40.10	·······A··S·	0
2.048035000	0	10.20.30.70	·······AP···	63
2.048258000	0	10.20.40.10	·······AP···	112
2.048283000	0	10.20.40.10	·······AP··F	17
2.110590000	1	10.20.30.70	··········S·	0
2.110599000	1	10.20.40.10	·······A··S·	0
2.150896000	1	10.20.30.70	·······AP···	69
2.451411000	1	10.20.40.10	·······AP···	112
2.451449000	1	10.20.40.10	·······AP··F	23
2.514138000	2	10.20.30.70	··········S·	0
2.514148000	2	10.20.40.10	·······A··S·	0
2.804839000	2	10.20.30.70	·······AP···	63
2.805035000	2	10.20.40.10	·······AP···	112
2.805059000	2	10.20.40.10	·······AP··F	17
```

Read the gaps, stream by stream:

- **Wire.** At the workstation, every SYN-ACK arrives about 0.040 seconds after its SYN. At the server, the SYN-ACK leaves 0.00001 seconds after the SYN arrives. So the server answers at once, and the 40 milliseconds are the path. The handshake measures the wire, because the operating system answers it without the application.
- **Server.** Stream 1, `/report`: at the server, the answer leaves about 0.30 seconds after the request arrives. At the workstation the same gap is about 0.34: the server's 0.30 plus the 0.04 of wire. The time is in the server.
- **Client.** Stream 2: the handshake finished, then nothing for 0.25 seconds before the request, at both ends. The server waited for the client; the client was slow to ask.

tshark computes the two numbers you'd otherwise subtract by hand. `tcp.analysis.initial_rtt` is the handshake's round trip, and `http.time` is the time from a request to its response:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# At ws: stream, handshake round trip, request-to-response time, page (only lines with a response time)
tshark -r slow-ws.pcap -Y 'http.response' -T fields -e tcp.stream -e tcp.analysis.initial_rtt -e http.time -e http.response_for.uri
# The same at srv
tshark -r slow-srv.pcap -Y 'http.response' -T fields -e tcp.stream -e tcp.analysis.initial_rtt -e http.time -e http.response_for.uri
```

```text
0	0.040221000	0.040285000	http://app.northstar.test/
1	0.040155000	0.340635000	http://app.northstar.test/report
2	0.040135000	0.040274000	http://app.northstar.test/
0	0.040216000	0.000248000	http://app.northstar.test/
1	0.040156000	0.300553000	http://app.northstar.test/report
2	0.040134000	0.000220000	http://app.northstar.test/
```

The same initial round trip at both ends, about 40 ms, because the handshake involves both. The response times differ by that 40 ms, and only `/report` has server time to spare. A client-side capture alone would show `/report` at 0.34 seconds and leave you guessing; the server-side one proves where the 0.30 went.

![Captures at the workstation and the server side by side: the handshake shows about 0.040 seconds of wire time, the server spends about 0.30 seconds on /report, and a 0.25 second pause before the request at both ends is client time](assets/05-08-wire-client-server.svg)

### Baselines: knowing what normal looks like

A number means little without the number from a normal day. A **baseline** is a recorded set of measurements taken when things work, kept so a bad day has something to be compared with. Keep three kinds: site (how much traffic, which protocols, at which hours; protocol hierarchy and I/O statistics from [Wireshark and tshark in depth](../04_How_data_moves/04-07_wireshark-depth.md) (Lesson 4.7)), host (what a key server or workstation normally talks to), and application (handshake round trip, response time, retransmissions and zero windows for each important service). The application line for this lab fits in one command:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Over the whole file (interval 0): average handshake round trip, slowest response, retransmissions, zero windows
tshark -r slow-ws.pcap -q -z io,stat,0,'AVG(tcp.analysis.ack_rtt)tcp.analysis.ack_rtt && tcp.flags.syn==1 && tcp.flags.ack==1','MAX(http.time)http.time','COUNT(tcp.analysis.retransmission)tcp.analysis.retransmission','COUNT(tcp.analysis.zero_window)tcp.analysis.zero_window' | tee baseline-app.txt
```

```text

================================================================================================
| IO Statistics                                                                                |
|                                                                                              |
| Duration: 12.7 secs                                                                          |
| Interval: 12.7 secs                                                                          |
|                                                                                              |
| Col 1: AVG(tcp.analysis.ack_rtt)tcp.analysis.ack_rtt && tcp.flags.syn==1 && tcp.flags.ack==1 |
|     2: MAX(http.time)http.time                                                               |
|     3: COUNT(tcp.analysis.retransmission)tcp.analysis.retransmission                         |
|     4: COUNT(tcp.analysis.zero_window)tcp.analysis.zero_window                               |
|----------------------------------------------------------------------------------------------|
|              |1         |2         |3      |4      |                                         |
| Interval     |    AVG   |    MAX   | COUNT | COUNT |                                         |
|----------------------------------------------------|                                         |
|  0.0 <> 12.7 | 0.040138 | 0.340635 |     0 |    32 |                                         |
================================================================================================
```

`tee` shows the table and saves it to `baseline-app.txt`. Measure the same way, from the same capture point, at a similar hour: a baseline taken at the server can't be compared with a capture taken at a laptop on Wi-Fi.

### Refused, silent or unknown

Not every failure is slow. `fail.sh` tries a port where nothing listens, an address where no host exists, and a name that isn't in the zone:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Write fail.sh: capture on ws while it tries a closed port, a host that isn't there, and a name that doesn't exist
cat > fail.sh <<'SH'
ip netns exec ws tcpdump -Z root -i ws0 -w fail.pcap 2>/dev/null &
sleep 2
ip netns exec ws curl -s -m 5 http://10.20.40.10:8081/ || echo "curl exit $? (closed port)"
ip netns exec ws curl -s -m 5 http://10.20.40.99/ || echo "curl exit $? (no such host)"
ip netns exec ws dig +tries=1 @10.20.40.10 wiki.northstar.test | grep -o 'status: [A-Z]*'
sleep 1
kill %1; wait
SH
# Remove an earlier run's capture, if any
rm -f fail.pcap
# In a throwaway namespace with an empty /run, build the lab and run fail.sh inside it
unshare -rnmu --propagation private bash -c 'mount -t tmpfs none /run && bash m5-pkt-lab.sh bash fail.sh'
```

```text
curl exit 7 (closed port)
curl exit 7 (no such host)
status: NXDOMAIN
```

curl's exit code 7 means it couldn't connect, both times, and `dig` reports NXDOMAIN. The capture tells the three apart:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# TCP, ICMP and DNS packets only (no IPv6 housekeeping or ARP)
tshark -r fail.pcap -Y 'tcp || icmp || dns'
```

```text
   11   1.905949  10.20.30.70 → 10.20.40.10  TCP 74 43370 → 8081 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2981285085 TSecr=0 WS=1024
   12   1.946119  10.20.40.10 → 10.20.30.70  TCP 54 8081 → 43370 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13   1.951393  10.20.30.70 → 10.20.40.99  TCP 74 45848 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2611551858 TSecr=0 WS=1024
   14   2.976098  10.20.30.70 → 10.20.40.99  TCP 74 [TCP Retransmission] 45848 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2611552883 TSecr=0 WS=1024
   15   3.999975  10.20.30.70 → 10.20.40.99  TCP 74 [TCP Retransmission] 45848 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2611553907 TSecr=0 WS=1024
   16   5.024103  10.20.30.70 → 10.20.40.99  TCP 74 [TCP Retransmission] 45848 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2611554931 TSecr=0 WS=1024
   17   5.064147   10.20.30.1 → 10.20.30.70  ICMP 102 Destination unreachable (Host unreachable)
   18   5.064185   10.20.30.1 → 10.20.30.70  ICMP 102 Destination unreachable (Host unreachable)
   19   5.064186   10.20.30.1 → 10.20.30.70  ICMP 102 Destination unreachable (Host unreachable)
   20   5.071768  10.20.30.70 → 10.20.40.10  DNS 102 Standard query 0x86e2 A wiki.northstar.test OPT
   21   5.111975  10.20.40.10 → 10.20.30.70  DNS 79 Standard query response 0x86e2 No such name A wiki.northstar.test
```

- **Refused**: one SYN to port 8081, one RST back, 40 ms later. The host is up and reachable, and nothing listens on that port. A fast, definite no.
- **Silent**: SYNs to 10.20.40.99, resent about once a second, then ICMP Host Unreachable from the router, which had no host to deliver them to. Without the router's message, as with a firewall that drops quietly, you'd see only the resent SYNs until the client gave up. Silence means "find what's dropping it."
- **Unknown name**: one query, one answer, RCODE 3. The network and the server are fine; the name doesn't exist. Check the spelling and the zone, not the cables.

### Check your understanding

7. A file transfer from a backup server to a NAS crawls. The capture shows dozens of Zero Window segments from the NAS. Which side do you investigate first, and why won't a faster link help?
8. Captures at a client and a server show a 2 ms handshake round trip and a 1.8-second gap between the request reaching the server and the response leaving it. Where's the delay?
9. You're asked to judge whether a connection's windows were too small, from a capture that starts ten minutes into the transfer. What can't you know, and what do you do?

## Common mistakes

**Capturing at one end and blaming the other.** A client-side capture shows the total time, not where it went. Before you name the server or the network, capture at both ends, or at least compare the handshake round trip with the request-to-response time.

**Starting the capture after the connection.** The handshake carries the window scale, the maximum segment size and the round trip measurement. A capture that misses it shows wrong windows and no initial RTT. Start capturing, then reproduce the problem.

**Reading every Zero Window as a network fault.** A zero window is the receiver protecting itself; it says the receiving application is behind. Fix the receiver (disk, CPU, the application's read loop), not the link.

**Trusting a header field that a device rewrites.** TTL, hop limit and the IPv4 checksum change at every router, and NAT changes addresses and ports. Compare those fields across capture points to find the devices in between, and match packets with fields that don't change, such as the IPv4 identification or TCP sequence numbers.

**Forgetting what a capture of plain-text protocols holds.** DHCP reveals hosts and MAC addresses, a zone transfer lists every host, and unencrypted SMTP carries whole messages and attachments. Store and share such captures as you would the data inside them.

## Try it

This takes about 40 minutes. Work in `~/m5lab/packet-troubleshooting` as your ordinary user, with the captures from the worked examples. Nothing needs `sudo`. Your addresses, IDs and times will differ from the ones shown; the answers say what should match. Each part gives its purpose, what to do, what you should see and what to do if you don't. Write your answers down, then compare them with Check your answers.

**Part A: read the captures you have.** Parts 1 to 4 read files you already made.

1. Purpose: see the IPv6 rule from the server's side. Do: run the block. What hop limit did the workstation's packets have when they reached the server, how many large IPv6 requests reached the server, and which Next Header value did they carry?

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# IPv6 packets from ws as srv received them: payload length, next header, hop limit, fragment offset, ICMPv6 type
tshark -r ip-srv.pcap -Y 'ipv6.src == fd00:30::70' -T fields -e ipv6.plen -e ipv6.nxt -e ipv6.hlim -e ipv6.fraghdr.offset -e icmpv6.type
```

```text
64	58	63		128
1240	44	63	0	
184	44	63	154	128
```

Expected: three lines, all with hop limit 63; the small request, then two fragments with Next Header 44. If it differs: no lines means `ip-srv.pcap` is missing; run the `ip.sh` block again.

2. Purpose: pull a lease from the wire. Do: from the DHCP table in "DHCP and DHCPv6," how many seconds was the laptop's lease, and which address did the server identify itself with? Expected: one number and one address. If it differs: rerun that block and read the ACK line (type 5).

3. Purpose: measure what a zone transfer leaks. Do: run the block. How many different IPv4 addresses did the transfer reveal?

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Every address in the successful zone transfer, one per line, duplicates removed
tshark -r svc.pcap -Y 'dns.flags.response == 1 && dns.qry.type == 252 && dns.count.answers > 0' -T fields -e dns.a | tr ',' '\n' | sort -u
```

```text
10.20.40.10
10.20.40.20
10.20.40.55
10.20.40.60
```

Expected: four addresses. If it differs: no lines means the router's transfer didn't succeed; check that the lab script passes `--allow-axfr 10.20.40.1`.

4. Purpose: compare the envelope with the header. Do: run the block, then compare its output with the MAIL FROM and RCPT TO lines in the SMTP table. Which values come from the envelope, which from the message header, and do they agree here?

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# From, To and Subject header fields of the mail in the capture
tshark -r svc.pcap -Y imf -T fields -e imf.from -e imf.to -e imf.subject
```

```text
ops@northstar.test	research@northstar.test	Q4 access list
```

Expected: one line with the sender, the recipient and the subject. If it differs: no line means tshark didn't find a complete message; check that `mail.py` wrote `mail.eml` and that curl printed "mail sent."

**Part B: a new slow request.** Parts 5 and 6 make and read one more capture.

5. Purpose: split one request's time into its three parts. Do: run the block, which captures at both ends while a client that pauses 0.25 seconds asks for `/report`. Using the four lines, how much of the time was wire, client and server?

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# Write try.sh: capture at both ends while a slow client asks for the slow page
cat > try.sh <<'SH'
ip netns exec ws tcpdump -Z root -i ws0 -w try-ws.pcap 2>/dev/null &
ip netns exec srv tcpdump -Z root -i srv0 -w try-srv.pcap 2>/dev/null &
sleep 2
ip netns exec ws ping -c 1 -q 10.20.40.10 >/dev/null
ip netns exec ws python3 client.py /report 0.25
sleep 1
kill %1 %2; wait
SH
# Remove an earlier run's captures, if any
rm -f try-ws.pcap try-srv.pcap
# Build the lab and run try.sh inside it
unshare -rnmu --propagation private bash -c 'mount -t tmpfs none /run && bash m5-pkt-lab.sh bash try.sh'
# At each end: time, sender, flags and data length of the SYNs and data packets
for f in try-ws.pcap try-srv.pcap; do echo "== $f"; tshark -r $f -Y 'tcp.port == 8080 && (tcp.flags.syn == 1 || tcp.len > 0)' -T fields -e frame.time_relative -e ip.src -e tcp.flags.str -e tcp.len; done
```

```text
Northstar app: /report
== try-ws.pcap
1.924547000	10.20.30.70	··········S·	0
1.964673000	10.20.40.10	·······A··S·	0
2.215288000	10.20.30.70	·······AP···	69
2.556238000	10.20.40.10	·······AP···	112
2.556274000	10.20.40.10	·······AP··F	23
== try-srv.pcap
1.572563000	10.20.30.70	··········S·	0
1.572573000	10.20.40.10	·······A··S·	0
1.863305000	10.20.30.70	·······AP···	69
2.164169000	10.20.40.10	·······AP···	112
2.164211000	10.20.40.10	·······AP··F	23
```

Expected: the page line, then five lines per file. If it differs: if a file has no lines, check that both tcpdump lines are in `try.sh`.

6. Purpose: compare against the baseline. Do: run the block and compare it with `baseline-app.txt`. Which numbers changed, and what does that tell you about the extra quarter second this client waited?

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/packet-troubleshooting
# The same application measurements for the new capture
tshark -r try-ws.pcap -q -z io,stat,0,'AVG(tcp.analysis.ack_rtt)tcp.analysis.ack_rtt && tcp.flags.syn==1 && tcp.flags.ack==1','MAX(http.time)http.time','COUNT(tcp.analysis.retransmission)tcp.analysis.retransmission','COUNT(tcp.analysis.zero_window)tcp.analysis.zero_window' | tail -3
# The baseline's line, for comparison
tail -3 baseline-app.txt
```

```text
|------------------------------------------------------|                                       |
| 0.000 <> 2.596 | 0.040126 | 0.340986 |     0 |     0 |                                       |
================================================================================================
|----------------------------------------------------|                                         |
|  0.0 <> 12.7 | 0.040138 | 0.340635 |     0 |    32 |                                         |
================================================================================================
```

Expected: about the same handshake round trip and maximum response time as the baseline. If it differs: if the files are missing, run the Part 5 block and the baseline block again.

**Part C: read without a lab.** Part 7 is reasoning only.

7. Purpose: pick the failure from its shape. Do: name the most likely cause for each capture taken at a client. (a) SYN, then RST and ACK 1 ms later, from the server's address. (b) SYN, the same SYN resent several times, nothing back. (c) A DNS query and a response with RCODE 3. (d) A DHCP Discover, an Offer, then the same Discover again 4 seconds later and no Request. Expected: four causes. If it differs: reread "Refused, silent or unknown" and "DHCP and DHCPv6."

## Summary

- IPv4's header carries version, length, DS byte, total length, identification, DF and MF, fragment offset in 8-byte units, TTL, protocol and a header checksum; routers lower TTL and recompute the checksum, and may fragment unless DF is set.
- IPv6's 40-byte header has no checksum or fragment fields; options and fragments go in extension headers chained by Next Header, and only the source fragments, after a Packet Too Big.
- DHCP's transaction ID ties Discover, Offer, Request and ACK together; DHCPv6 uses ports 546 and 547, ff02::1:2 and a DUID. Discovers or Solicits with no answer mean no server reached the client.
- DNS queries pair with responses by ID; the RCODE tells NXDOMAIN (3) from REFUSED (5). A zone transfer (AXFR, type 252) runs over TCP, starts and ends with the SOA, and should be allowed only to known secondaries.
- Unencrypted SMTP shows the envelope, the reply codes and the whole message, attachments included; tshark can export each mail.
- The TCP window is flow control: a zero window means the receiver is behind. Window scaling is set in the handshake, so capture from the start.
- Captures at both ends split delay into wire (handshake round trip), server (request in to response out) and client (gaps before the client sends); a baseline makes the numbers mean something.

### Key terms

- **Identification:** An IPv4 header field the sender sets so the fragments of one datagram can be matched and reassembled.
- **Time to Live:** The IPv4 hop counter; each router lowers it by at least one and discards the datagram at zero. IPv6 calls it Hop Limit.
- **Extension header:** An optional IPv6 header between the fixed header and the upper-layer header, found by following Next Header values.
- **Transaction ID:** The number a DHCP or DHCPv6 client picks and the server copies, so replies can be matched to requests.
- **DUID:** The DHCP unique identifier with which a DHCPv6 client or server identifies itself.
- **Zone transfer:** Copying a whole DNS zone from a primary to a secondary server, with AXFR over TCP.
- **Window:** The number of bytes a TCP receiver will accept beyond the acknowledgment number; its flow control.
- **Window scaling:** A TCP option, set only in the handshake, that multiplies every later window field by a power of two.
- **Zero Window:** A TCP segment advertising a window of 0, telling the sender to stop until the receiver catches up.
- **Baseline:** Measurements of normal traffic and response times, recorded so later problems can be compared against them.

## Check your answers

1. **The path got longer.** Linux starts at TTL 64, so 63 meant one router and 57 means seven. Traffic is taking a different route, through more devices; find out which with a traceroute and the network team's change log. (Different operating systems start at different values, so compare against the same server's own history, as here.)
2. **It's the last piece, and it starts 1,480 bytes into the original.** MF clear means no more fragments follow; 185 times 8 is 1,480. Its own total length minus its header gives the rest of the size.
3. **No.** In IPv6 only the source fragments; routers never do. A Fragment header (Next Header 44) on a host's packets means the host cut them, usually after a Packet Too Big from a router on the path.
4. **No DHCP server is answering that port.** Likely causes: no DHCP server or relay agent serves that network, or the port is in the wrong VLAN, so the broadcasts never reach one. Look next at the switch port's VLAN and the router's relay setting for that network, then at the DHCP server's own log.
5. **Someone outside copied the whole zone.** Type 252 is AXFR, and RCODE 0 with 400 answers means the server handed it over. Restrict zone transfers to your secondary servers' addresses (with TSIG keys where the software supports them), confirm a test from an outside address gets REFUSED, and treat the host list as disclosed.
6. **At the partner's server, permanently.** 550 is a 5xx reply to RCPT TO: the receiving server refused that recipient, and 5xx means don't retry unchanged. The bounce is correct; check the address with the user.
7. **The NAS, the receiver.** Zero Window means the NAS's application isn't reading its buffer fast enough (disk, CPU, or the backup software). The link isn't the limit, so more bandwidth changes nothing.
8. **In the server.** A 2 ms handshake means the wire is fast; 1.8 seconds between the request arriving and the response leaving is the server's own time (application, database or storage).
9. **The window scale, so the true windows.** The shift count travels only in the SYN and SYN-ACK. Without it, tshark shows scale factor -1 and the raw field values. Capture again from before the connection opens, or find the shift in a capture of an earlier connection between the same hosts with the same settings, and say in your notes which you did.

**Try it answers.**

1. **Hop limit 63 on every line; only one large request arrived, as two fragments with Next Header 44.** The first large request never reached the server: the router dropped it and sent Packet Too Big back to the workstation instead.
2. **3,600 seconds (one hour), from 10.20.50.1.** Both come from the ACK's lease time and server identifier.
3. **Four: 10.20.40.10, .20, .55 and .60.** Each line is a host an outsider could now target, including the payroll database and the backup NAS.
4. **The SMTP table shows the envelope (MAIL FROM and RCPT TO); this output shows the header (From and To).** Here they agree: `ops@northstar.test` to `research@northstar.test`. They don't have to: the header is part of the message and can say anything, which is how spoofed mail looks legitimate in a mail client.
5. **Wire about 0.04 seconds, client about 0.25, server about 0.30.** The handshake's SYN to SYN-ACK at the workstation is the wire's round trip. The gap after the handshake before the request is the client. The gap between the request arriving at the server and the response leaving it is the server.
6. **Neither changed much: about 0.040 seconds of handshake and about 0.34 of maximum response time in both.** The wire and the server behaved as on the baseline day. The extra 0.25 seconds is the client's pause, which `http.time` doesn't count, because it runs from the request to the response. A baseline only covers what it measures: if client delay matters, measure the gap between the handshake and the request too.
7. (a) **Closed port**: the host is up, nothing listens. (b) **Silent drop**: a firewall, a routing problem or a host that's down; find what drops it. (c) **The name doesn't exist** in the zone. (d) **The client didn't accept the Offer**, so it started over; check the Offer's settings, and whether a second, rogue DHCP server is on the link.

## Sources and further reading

Sources and facts checked as of December 2, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it. The RFC and Wireshark pages below were read again on December 21, 2026.

- IETF, [RFC 791: Internet Protocol](https://www.rfc-editor.org/rfc/rfc791.html) (1981): section 3.1, the header fields, header length in 32-bit words, fragment offset in 8-octet units, TTL decremented by every module that processes a datagram, checksum over the header only and recomputed where the header changes. Accessed December 2, 2026.
- IETF, [RFC 8200: Internet Protocol, Version 6 (IPv6) Specification](https://www.rfc-editor.org/rfc/rfc8200.html) (2017): sections 3 (header fields), 4 (extension headers and Next Header chaining) and 4.5 (Fragment header, Next Header 44, fragmentation only by source nodes); no header checksum; 1,280-byte minimum link MTU. Accessed December 2, 2026.
- IETF, [RFC 2131: Dynamic Host Configuration Protocol](https://www.rfc-editor.org/rfc/rfc2131.html) (1997): message fields, xid, ports 67 and 68, the Discover broadcast from 0.0.0.0, message types and client retransmission. Accessed December 2, 2026.
- IETF, [RFC 8415: Dynamic Host Configuration Protocol for IPv6 (DHCPv6)](https://www.rfc-editor.org/rfc/rfc8415.html) (2018): ports 546 and 547, ff02::1:2, link-local source, message types and the four-message exchange, 3-octet transaction ID, DUID, option codes and Solicit timing. Accessed December 2, 2026.
- IETF, [RFC 1034: Domain Names, Concepts and Facilities](https://www.rfc-editor.org/rfc/rfc1034.html) (1987): section 4.3.5, secondaries check the SOA serial and use AXFR over TCP. Accessed December 2, 2026.
- IETF, [RFC 1035: Domain Names, Implementation and Specification](https://www.rfc-editor.org/rfc/rfc1035.html) (1987): header fields and RCODE values, AXFR type 252, port 53 over UDP and TCP. Accessed December 2, 2026.
- IETF, [RFC 5936: DNS Zone Transfer Protocol (AXFR)](https://www.rfc-editor.org/rfc/rfc5936.html) (2010): TCP only, the response starts and ends with the SOA, and access control (restrict to listed clients, TSIG, not open to all by default). Accessed December 2, 2026.
- IETF, [RFC 8945: Secret Key Transaction Authentication for DNS (TSIG)](https://www.rfc-editor.org/rfc/rfc8945.html) (2020): authenticating DNS messages with a shared secret. Accessed December 21, 2026.
- IETF, [RFC 5321: Simple Mail Transfer Protocol](https://www.rfc-editor.org/rfc/rfc5321.html) (2008): the session (220, EHLO, MAIL, RCPT, DATA and 354, the final period, QUIT and 221), envelope and content, reply code classes, multiline replies, port 25. Accessed December 2, 2026.
- IETF, [RFC 9293: Transmission Control Protocol](https://www.rfc-editor.org/rfc/rfc9293.html) (2022): section 3.1 (the Window field), 3.4 (zero receive window) and 3.8.6 (managing the window and zero-window probing). Accessed December 2, 2026.
- IETF, [RFC 7323: TCP Extensions for High Performance](https://www.rfc-editor.org/rfc/rfc7323.html) (2014): the Window Scale option, sent only in SYN segments, used only when both sides send it, shift capped at 14. Accessed December 2, 2026.
- Wireshark Foundation, Wireshark User's Guide: [TCP analysis](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html) (the rules for Window Full, Window Update, ZeroWindow, ZeroWindowProbe and the other flags). Accessed December 2, 2026. Field names and the scale factor values -1 and -2 are from `tshark -G fields`, tshark 4.2.2 on Ubuntu 24.04; `--export-objects` from `tshark --help`.
- Local manual pages and help on WSL2 Ubuntu 24.04: `man ping` (`-M dont`), `man dig` (`+tries`), `man curl` (`--mail-from`, `--mail-rcpt`, `--upload-file`), `nc -h` (`-N`), `busybox udhcpc6 --help` (`-t`, `-T`, `-n`, `-q`), `apt-cache show` (priorities of netcat-openbsd and bind9-dnsutils). Python's `email` module writes the message with CRLF line ends through `policy.SMTP`.
- IETF, [RFC 4861: Neighbor Discovery for IP version 6](https://www.rfc-editor.org/rfc/rfc4861.html) (2007): section 4.2, the M and O flags in Router Advertisements. Accessed December 2, 2026. RFC 2131 section 3.1 also gives the server identifier in the Request and the Discover retransmission.
- Further reading: [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html_chunked/), and the RFCs above, which are shorter to read in the parts this lesson names than their length suggests.

---

Previous: [Monitoring and service identification](05-07_service-identification.md) (Lesson 5.7)

[Module 5 overview](00_Module_overview.md)

Next: [Mission 5](99_Mission.md)

# Lesson 4.7: Wireshark and tshark in depth

Module 4: How data moves · about 130 minutes · status: reviewed · facts checked 2026-12-02

## Why this matters

Two Northstar tickets land on the same afternoon. The research team says downloads from the portal "stall for a moment, then catch up." The security team has a sensor alert: a workstation talked to the portal on TCP port 53, the DNS port, and the sensor couldn't make sense of what it saw.

Someone captured the workstation's traffic for a few seconds. The file holds about a thousand packets. Scrolling through a thousand lines isn't analysis; it's hoping you notice something. Wireshark and its terminal form, `tshark`, can answer both tickets in minutes, if you know how to ask: how the time column can show gaps instead of clock times, how the statistics turn a thousand packets into four conversations, how expert information points at the stall, how Decode As shows what's really on port 53, and how a key log file opens up the encrypted part.

The previous lesson taught you to capture packets and read them one at a time. This lesson teaches you to work a capture as a whole.

## Before you start

This lesson uses ideas from earlier lessons:

- Capturing with `tcpdump` in a throwaway namespace lab, capture filters and display filters, `tshark -r`, `-Y`, `-T fields`, following a TCP stream and exporting HTTP objects, from [Capturing and reading packets](04-06_packet-capture.md) (Lesson 4.6). This lesson builds a similar lab and doesn't re-explain its `unshare` line or the here-documents.
- The TCP handshake, sequence and acknowledgment numbers and the receive window, from [TCP, UDP and ports](04-04_tcp-udp.md) (Lesson 4.4).
- Ethernet, IP and TCP headers wrapped around each other, from [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1).
- Hexadecimal, from [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1).
- A Linux terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). On the lab guest, turn off Ubuntu's user namespace restriction for the session first, as [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this.
- `tshark`, installed in [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1). Installing it also brought in the `wireshark-common` package, which holds `dumpcap`, `editcap`, `mergecap` and `capinfos`, so there's nothing new to install. `openssl`, used once to make a test certificate, is part of Ubuntu 24.04's standard install (`openssl version` prints its version).

Nothing in this lesson needs `sudo`, and nothing outside the lesson folder changes. The outputs shown here were captured in WSL2 Ubuntu 24.04 on December 2, 2026, with tshark 4.2.2 and tcpdump 4.99.4.

## What you'll be able to do

- Change how time is shown (clock time, time since the previous packet, UTC) and explain what a time reference does.
- Control name resolution and Decode As on purpose, and explain why a name or a port label can mislead an investigation.
- Summarize a capture with protocol hierarchy, conversations, endpoints and I/O statistics, and read expert information as a hint, not a verdict.
- Decrypt your own TLS traffic with a key log file, and handle that file as a secret.
- Cut, split, shift, merge and de-duplicate capture files with `editcap` and `mergecap`, check them with `capinfos`, and record with a ring buffer.

## Shaping the view: time, names, decoding and profiles

### The problem

The same packets can look very different depending on how they're shown. A time column in clock time hides a half-second stall that jumps out when the column shows the gap since the previous packet. A port shown as `http` instead of `80` looks friendlier, but the name came from a lookup table, not from the packet. And a protocol label like "DNS" is the dissector's guess from the port number. Before you trust a view, you need to know which parts are the packets and which parts are the tool's choices.

### Worked example: a capture worth analyzing

The lab is the one from [Capturing and reading packets](04-06_packet-capture.md) (Lesson 4.6) with three changes. The router now delays every packet it sends toward the workstation by 20 milliseconds and drops about 2 in 100 of them at random, using `netem`, the Linux network emulator that `tc` attaches to an interface, so the capture holds real loss. The portal runs three services: HTTP on port 80, HTTPS on port 443 with a self-signed certificate, and plain HTTP on port 53, the DNS port, the way a misplaced or disguised service would. And the HTTPS request saves its session keys to a file, so you can decrypt it later.

`gso_max_size 1500` on the two end interfaces stops Linux from handing the capture one 64 KB block where the wire would carry 1,500-byte packets. Without it, the capture shows a few giant frames, which only happens when you capture on the sending host. The wait loop near the end of the script holds the lab until all three services are listening; Python's web server can take a few seconds to start.

This block makes the folder, the portal's two files, the certificate, the TLS server, the lab script and the traffic script, then runs the lab once. Read the scripts before you run them:

**Linux**

```bash
# Make the lab folder and its portal subfolder and move into it
mkdir -p ~/m4lab/wireshark-depth/portal && cd ~/m4lab/wireshark-depth
# Write the portal's home page
echo "Northstar research portal: OK" > portal/index.html
# Write 1 MiB of random bytes (1048576) as a file to download
head -c 1048576 /dev/urandom > portal/dataset.bin
# Make a self-signed certificate and key for portal.northstar.test, valid 30 days, key not encrypted (-noenc)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -days 30 -subj /CN=portal.northstar.test -addext subjectAltName=DNS:portal.northstar.test -keyout portal.key -out portal.crt 2>/dev/null
# Write portal-tls.py: Python's web server wrapped in TLS on port 443
cat > portal-tls.py <<'PY'
import http.server, ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('portal.crt', 'portal.key')
handler = lambda *a: http.server.SimpleHTTPRequestHandler(*a, directory='portal')
srv = http.server.HTTPServer(('10.20.40.10', 443), handler)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
# Write m4-depth-lab.sh (up to SH): build the lab, start three portal services, run the command given as arguments, stop the services
cat > m4-depth-lab.sh <<'SH'
#!/usr/bin/env bash
# Builds ws -- rtr -- portal as network namespaces. The router delays every
# packet it sends toward ws by 20 ms and drops about 2 in 100 of them.
# The portal serves HTTP on 80, HTTPS on 443, and plain HTTP on 53, the DNS
# port, as a misplaced service would. Run it inside unshare -rnm.
for n in ws rtr portal; do ip netns add $n; ip -n $n link set lo up; done
ip link add ws0 netns ws type veth peer name rtr-ws netns rtr
ip link add portal0 netns portal type veth peer name rtr-srv netns rtr
ip -n ws addr add 10.20.30.70/24 dev ws0
ip -n rtr addr add 10.20.30.1/24 dev rtr-ws
ip -n portal addr add 10.20.40.10/24 dev portal0
ip -n rtr addr add 10.20.40.1/24 dev rtr-srv
ip -n ws link set ws0 up; ip -n rtr link set rtr-ws up
ip -n rtr link set rtr-srv up; ip -n portal link set portal0 up
ip -n ws link set ws0 gso_max_size 1500; ip -n portal link set portal0 gso_max_size 1500
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip -n ws route add default via 10.20.30.1
ip -n portal route add default via 10.20.40.1
ip netns exec rtr tc qdisc add dev rtr-ws root netem delay 20ms loss 2%
ip netns exec portal python3 -m http.server 80 --bind 10.20.40.10 --directory portal >/dev/null 2>&1 &
ip netns exec portal python3 -m http.server 53 --bind 10.20.40.10 --directory portal >/dev/null 2>&1 &
ip netns exec portal python3 portal-tls.py >/dev/null 2>&1 &
for p in 80 443 53; do until ip netns exec portal ss -tln | grep -q ":$p "; do sleep 0.2; done; done
"$@"
kill $(jobs -p) 2>/dev/null
wait
SH
# Write traffic.sh: capture on ws into depth.pcap while ws makes four requests, saving the TLS session keys to keys.log
cat > traffic.sh <<'SH'
ip netns exec ws tcpdump -Z root -i ws0 -w depth.pcap 2>tcpdump.log &
sleep 2
ip netns exec ws curl -s http://10.20.40.10/
ip netns exec ws curl -s -o /dev/null -w '%{size_download} bytes\n' http://10.20.40.10/dataset.bin
ip netns exec ws env SSLKEYLOGFILE=keys.log curl -s --cacert portal.crt --resolve portal.northstar.test:443:10.20.40.10 https://portal.northstar.test/
ip netns exec ws curl -s http://10.20.40.10:53/
sleep 1
kill %1; wait
SH
# Remove an earlier run's capture and keys, if there are any (-f: no error if not)
rm -f depth.pcap keys.log
# In a throwaway namespace with an empty /run, build the lab and run traffic.sh inside it
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash m4-depth-lab.sh bash traffic.sh'
```

```text
Northstar research portal: OK
1048576 bytes
Northstar research portal: OK
Northstar research portal: OK
```

Four answers: the home page over HTTP, the 1,048,576-byte download, the home page over HTTPS, and the home page from the service on port 53. Two lines in `traffic.sh` are new:

- `--cacert portal.crt` tells curl to trust the lab's own certificate, and `--resolve portal.northstar.test:443:10.20.40.10` gives curl the name's address without any DNS lookup, so the TLS handshake carries the real server name.
- `env SSLKEYLOGFILE=keys.log` sets one environment variable for that one curl command. curl, Firefox and Chrome write the session secrets of every TLS connection they make to the file named in `SSLKEYLOGFILE`. You'll use it in the last part of the lesson.

Every run differs: the random loss hits different packets, so packet counts, frame numbers and times in your outputs won't match the ones below. Read for the shape. The rest of the lesson reads `depth.pcap` without changing it, so you can run each block as often as you like.

### Time: what's stored and what's shown

Every packet in a capture file carries one timestamp, taken when the capture tool received it. That stored value never changes. What changes is how the tool shows it. The Wireshark User's Guide lists the display formats under the View menu: date and time of day, time of day, seconds since the first captured packet, seconds since the previous captured packet, seconds since the previous displayed packet, and seconds since the epoch (January 1, 1970, UTC). `tshark` picks the same formats with `-t`:

| `-t` value | Time column shows |
| --- | --- |
| `r` | Seconds since the first packet (the default) |
| `a` and `ad` | Clock time, without and with the date, in your time zone |
| `u` and `ud` | Clock time, without and with the date, in UTC |
| `d` | Seconds since the previous captured packet |
| `dd` | Seconds since the previous displayed packet |
| `e` | Seconds since the epoch |

The last two delta formats answer different questions. `d` measures the gap to the packet just before in the file. `dd` measures the gap to the packet just before among the ones your filter kept, which is how you time one event against the next while ignoring everything in between:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# HTTP requests only, time shown as date and clock time (-t ad)
tshark -r depth.pcap -Y http.request -t ad
# Same requests, time shown as the gap since the previous displayed packet (-t dd)
tshark -r depth.pcap -Y http.request -t dd
```

```text
    8 2026-12-02 00:39:21.060499  10.20.30.70 → 10.20.40.10  HTTP 140 GET / HTTP/1.1 
   18 2026-12-02 00:39:21.110178  10.20.30.70 → 10.20.40.10  HTTP 151 GET /dataset.bin HTTP/1.1 
    8   0.000000  10.20.30.70 → 10.20.40.10  HTTP 140 GET / HTTP/1.1 
   18   0.049679  10.20.30.70 → 10.20.40.10  HTTP 151 GET /dataset.bin HTTP/1.1 
```

Only two requests show, not three: the request on port 53 isn't recognized as HTTP yet (Decode As, below, fixes that), and the HTTPS request is encrypted. The second request left 0.049679 seconds, about 50 milliseconds, after the first. Nine frames lie between them; `dd` skips them.

`-t ad` printed the clock in the machine's own time zone (Phoenix, UTC-7, on the run shown) without naming it. When you write times into a ticket or a timeline, use `-t ud` or put `TZ=UTC` in front, and say "UTC". Mixed time zones are one of the easiest ways to wreck an incident timeline.

In the Wireshark window, two more time tools help. A **time reference** is a packet you mark (Edit, Set/Unset Time Reference, or Ctrl+T) so that the relative time column counts from it instead of from the first packet; it shows as `*REF*`. The User's Guide notes that time references aren't kept: they're lost when you close the file. **Time Shift** (Edit, Time Shift, Ctrl+Shift+T) adjusts the timestamps of some or all packets, for example when a sensor's clock was known to be wrong. You'll do the same from the command line with `editcap -t` later in this lesson.

### Names: resolution is a lookup, not evidence

**Name resolution** is the tool replacing numbers with names: hardware addresses with manufacturer names or entries from an `ethers` file, IP addresses with host names from DNS or a `hosts` file, and port numbers with service names such as `http`. The User's Guide lists the costs plainly: lookups can fail, DNS lookups can add packets to the very capture you're reading, resolved names may not be there when the file is opened later or on another machine, and cached names can be out of date.

`tshark --help` and the tshark manual give the defaults: `-n` turns all name resolution off, and `-N` turns on only the kinds you list. With neither, tshark uses the preferences, which turn on three kinds by default:

- `d`: names learned from DNS packets inside the capture
- `m`: hardware address names
- `N`: permission to use external resolvers such as DNS

The manual adds that `N` has no effect without `n`, network address resolution, which isn't in the default, so tshark doesn't look up IP addresses unless you ask. Port names (`t`) are off unless you ask too:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# First three packets of TCP stream 0, ports as numbers
tshark -r depth.pcap -Y 'tcp.stream==0' | head -3
# Same packets with transport names turned on (-N t)
tshark -r depth.pcap -N t -Y 'tcp.stream==0' | head -3
```

```text
    5   1.878590  10.20.30.70 → 10.20.40.10  TCP 74 60808 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=4294246460 TSecr=0 WS=1024
    6   1.898693  10.20.40.10 → 10.20.30.70  TCP 74 80 → 60808 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4080492926 TSecr=4294246460 WS=1024
    7   1.898714  10.20.30.70 → 10.20.40.10  TCP 66 60808 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=4294246500 TSecr=4080492926
    5   1.878590  10.20.30.70 → 10.20.40.10  TCP 74 60808 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=4294246460 TSecr=0 WS=1024
    6   1.898693  10.20.40.10 → 10.20.30.70  TCP 74 http(80) → 60808 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4080492926 TSecr=4294246460 WS=1024
    7   1.898714  10.20.30.70 → 10.20.40.10  TCP 66 60808 → http(80) [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=4294246500 TSecr=4080492926
```

The first line of the second list still says plain `80`: this version of tshark printed the first packet of the connection that way each time it was run. `http(80)` only means "port 80 is listed as http in the services file." It says nothing about what the packets carry; the next section shows a case where the port and the content disagree. `| head -3` is used instead of tshark's `-c 3` because `-c` counts packets read from the file, before the display filter, and the first three packets in this file aren't TCP at all.

The habit investigators keep: work with numbers (`-n` in tshark and tcpdump, resolution off in Wireshark's View menu), and resolve a name yourself only when you need it, writing down where the name came from.

### Decode As: when the port lies

Wireshark picks a dissector for each layer from what the layer below says. For TCP and UDP that usually means the port number: port 53 is assumed to be DNS. Some protocols also have a **heuristic dissector**, which looks at the bytes themselves and claims the data if it fits; that's why tshark recognized plain HTTP and TLS on other ports in this lab's test runs. A port that's registered to another protocol wins over the heuristics, though. Look at the port 53 service:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Packets on port 53 that carry data (tcp.len > 0)
tshark -r depth.pcap -Y 'tcp.port==53 && tcp.len>0'
# Same packets, telling tshark to decode TCP port 53 as HTTP (-d)
tshark -r depth.pcap -d tcp.port==53,http -Y 'tcp.port==53 && tcp.len>0'
```

```text
 1035   3.303465  10.20.30.70 → 10.20.40.10  TCP 143 34868 → 53 [PSH, ACK] Seq=1 Ack=1 Win=64512 Len=77 TSval=3656215909 TSecr=359426122 [TCP segment of a reassembled PDU]
 1037   3.326858  10.20.40.10 → 10.20.30.70  TCP 251 53 → 34868 [PSH, ACK] Seq=1 Ack=78 Win=65536 Len=185 TSval=359426145 TSecr=3656215909 [TCP segment of a reassembled PDU]
 1039   3.326902  10.20.40.10 → 10.20.30.70  TCP 96 53 → 34868 [FIN, PSH, ACK] Seq=186 Ack=78 Win=65536 Len=30 TSval=359426145 TSecr=3656215909 [TCP segment of a reassembled PDU]
 1035   3.303465  10.20.30.70 → 10.20.40.10  HTTP 143 GET / HTTP/1.1 
 1037   3.326858  10.20.40.10 → 10.20.30.70  TCP 251 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
 1039   3.326902  10.20.40.10 → 10.20.30.70  HTTP 96 HTTP/1.0 200 OK  (text/html)
```

Without help, tshark handed the bytes to the DNS-over-TCP dissector, which waited for a DNS message that never came, so you see only "TCP segment of a reassembled PDU". With `-d tcp.port==53,http`, the same three packets are a web request and its answer. **Decode As** is that override: you tell the tool which dissector to use for a given port or other selector. In Wireshark it's Analyze, Decode As, or the right-click menu on a packet; the User's Guide notes that the entries are lost when you quit or change profile unless you save them. `tshark -d` lasts for one command.

This is the sensor alert from the start of the lesson. Tools that classify traffic by port alone label this "DNS". Attackers use exactly that: command-and-control traffic on ports 53, 80 or 443, because those are allowed out of almost every network. When a protocol label and the bytes disagree, believe the bytes, and treat the mismatch itself as a finding.

### Profiles and coloring rules

A **configuration profile** in Wireshark is a named set of settings you can switch between. The User's Guide lists what each profile keeps for itself: preferences, capture filters, display filters and macros, coloring rules, disabled protocols, Decode As entries and window layout such as column widths. You switch profile from the Profile part of the status bar at the bottom of the window, and manage them under Edit, Configuration Profiles (Ctrl+Shift+A). You might keep one profile per kind of work, for example one with UTC time, name resolution off and a column for `tcp.stream` for incident work, and another for troubleshooting with TCP analysis columns.

A **coloring rule** is a display filter plus a color: Wireshark paints every packet that matches. Rules are checked in order and the first match wins, so the guide advises putting specific rules before general ones; a general `udp` rule above a `dns` rule would color DNS as UDP. The default set includes a "Bad TCP" rule, and the packet details show which rule colored a packet. Colors are a view, not a fact: a packet painted by the Bad TCP rule matched a filter, nothing more.

`tshark` has no colors, but it reads the same preferences. `-C name` runs it with a named profile, and `-o name:value` overrides one preference for one command, as the tshark manual puts it: tshark doesn't save preferences. You'll use `-o` twice in this lesson.

### Reading the bytes: `-x`

Every decoded field came from bytes. `-x` prints them as a hex and ASCII dump below each packet:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# The GET / request on port 80, with its bytes as hex and text (-x)
tshark -r depth.pcap -Y 'http.request.uri == "/" && tcp.port==80' -x
```

```text
0000  22 91 b7 77 70 44 36 0a 9f 1f 06 8b 08 00 45 00   "..wpD6.......E.
0010  00 7e aa 17 40 00 40 06 35 eb 0a 14 1e 46 0a 14   .~..@.@.5....F..
0020  28 0a ed 88 00 50 d0 a4 8d 23 13 94 e8 2b 80 18   (....P...#...+..
0030  00 3f 5a e8 00 00 01 01 08 0a ff f5 00 64 f3 37   .?Z..........d.7
0040  61 7e 47 45 54 20 2f 20 48 54 54 50 2f 31 2e 31   a~GET / HTTP/1.1
0050  0d 0a 48 6f 73 74 3a 20 31 30 2e 32 30 2e 34 30   ..Host: 10.20.40
0060  2e 31 30 0d 0a 55 73 65 72 2d 41 67 65 6e 74 3a   .10..User-Agent:
0070  20 63 75 72 6c 2f 38 2e 35 2e 30 0d 0a 41 63 63    curl/8.5.0..Acc
0080  65 70 74 3a 20 2a 2f 2a 0d 0a 0d 0a               ept: */*....
```

The left column is the offset of each row in hex (0x10 is 16), then 16 bytes, then the same bytes as text, with a dot for anything unprintable. Walk it with the header layouts from [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1):

- Bytes 0 to 13 are Ethernet: the destination hardware address (`22 91 b7 77 70 44`), the source (`36 0a 9f 1f 06 8b`), and the type `08 00`, which means IPv4. Your hardware addresses will differ.
- Byte 14 is `45`: IP version 4, and a header length of 5 words of 4 bytes, so 20 bytes. Byte 23 (row 0x10, eighth byte) is `06`, TCP. Bytes 26 to 29, `0a 14 1e 46`, are 10.20.30.70 (0x0a is 10, 0x14 is 20, 0x1e is 30, 0x46 is 70), and the next four are 10.20.40.10.
- TCP starts at byte 34 (14 + 20). Its first two bytes, `ed 88`, are the source port: 0xed88 is 60808. The next two, `00 50`, are 80. Byte 46 holds `80`: its first digit, 8, is the TCP header length in 4-byte words, so 32 bytes (20 plus 12 bytes of options).
- The data starts at byte 66 (14 + 20 + 32), which is 0x42: `47 45 54` is "GET".

That walk is what a dissector does for every packet. When a tool's decode looks wrong, the bytes are where you settle it. `-V` prints the full decoded tree for comparison, and `-O http` limits the tree to the protocols you name.

### Check your understanding

1. You need the gap between each failed login packet and the next one, ignoring all other traffic in between. Which `-t` value do you use with a display filter for the logins, and why not `d`?
2. A colleague's notes say "host printer-3 sent 4 MB to the outside." What do you ask before trusting the host name?
3. A sensor reports "DNS over TCP, malformed" between a laptop and an outside server on port 53. What would you try in tshark, and what would it tell you if the packets then decode as TLS?

## Statistics and expert information

### The problem

The capture from the worked example has 1,041 packets on the run shown. You can't read them one at a time, and you shouldn't need to. Wireshark's Statistics menu summarizes a whole file in a few tables; `tshark -z` prints the same tables in the terminal. Add `-q` when you want only the table: the tshark manual says to use it when reading a file and only the statistics are wanted, not the per-packet lines.

### Protocol hierarchy: what's in the file

**Protocol hierarchy statistics** show a tree of every protocol in the capture, with how many frames and bytes contain each one:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Protocol hierarchy for the whole file, statistics only (-q)
tshark -r depth.pcap -q -z io,phs
```

```text

===================================================================
Protocol Hierarchy Statistics
Filter: 

eth                                      frames:1041 bytes:1121719
  ipv6                                   frames:2 bytes:140
    icmpv6                               frames:2 bytes:140
  arp                                    frames:2 bytes:84
  ip                                     frames:1037 bytes:1121495
    tcp                                  frames:1037 bytes:1121495
      http                               frames:4 bytes:677
        data-text-lines                  frames:1 bytes:96
          tcp.segments                   frames:1 bytes:96
        data                             frames:1 bytes:290
          tcp.segments                   frames:1 bytes:290
      tls                                frames:7 bytes:2772
===================================================================
```

Each frame counts under every protocol it contains, so the counts nest: all 1,037 IP frames are also TCP. The User's Guide points out the same thing in the Wireshark window, where percentages for different levels add up to more than 100. Three things stand out. Almost every frame is TCP that tshark labels with no protocol above it: those are the download's data segments, counted as TCP because the HTTP response is reassembled and labeled only on its last segment. Only four frames are HTTP, which matches two requests and two responses. And nothing is labeled DNS, so the port 53 traffic hides in the plain TCP count until you decode it.

### Worked example: conversations and endpoints

A **conversation**, in Wireshark's sense, is all the traffic between two endpoints; an **endpoint** is one party at one layer: a hardware address, an IP address, or an IP address plus port for TCP and UDP. The conversation table answers "which connection carried the bytes?":

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# One row per TCP connection, largest first
tshark -r depth.pcap -q -z conv,tcp
# One row per IP address and port
tshark -r depth.pcap -q -z endpoints,tcp
```

```text
================================================================================
TCP Conversations
Filter:<No Filter>
                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.20.30.70:60824          <-> 10.20.40.10:80                 729 1096 kB       272 19 kB        1001 1116 kB       1.928182000         1.2964
10.20.30.70:37714          <-> 10.20.40.10:443                  7 2029 bytes       9 1329 bytes      16 3358 bytes     3.210691000         0.0867
10.20.30.70:60808          <-> 10.20.40.10:80                   5 553 bytes       5 412 bytes      10 965 bytes     1.878590000         0.0641
10.20.30.70:34868          <-> 10.20.40.10:53                   5 553 bytes       5 415 bytes      10 968 bytes     3.283281000         0.0638
================================================================================
================================================================================
TCP Endpoints
Filter:<No Filter>
                       |  Port  ||  Packets  | |  Bytes  | | Tx Packets | | Tx Bytes | | Rx Packets | | Rx Bytes |
10.20.40.10                  80       1011       1117169        734         1097456         277           19713   
10.20.30.70               60824       1001       1116204        272           19301         729         1096903   
10.20.30.70               37714         16          3358          9            1329           7            2029   
10.20.40.10                 443         16          3358          7            2029           9            1329   
10.20.30.70               60808         10           965          5             412           5             553   
10.20.30.70               34868         10           968          5             415           5             553   
10.20.40.10                 53         10           968          5             553           5             415   
================================================================================
```

Read the conversation table's arrows from the left-hand address: `<-` is traffic toward it, `->` is traffic from it. The first row is the download: 729 frames and about 1,096 kB came to the workstation, 272 frames and 19 kB went back as acknowledgments, over 1.2964 seconds. That's the top talker by far. The four rows are the four curl commands; the table puts a thousand packets in four lines. The endpoint table shows the same traffic from each side: the portal's port 80 sent 1,097,456 bytes.

Change `tcp` to `ip`, `udp` or `eth` for the other layers, and add a display filter after a comma to count only matching traffic, for example `-z conv,tcp,'tcp.port==80'`. In Wireshark these are Statistics, Conversations and Statistics, Endpoints; the guide notes the conversation window shows rates in bits per second, not bytes.

### Expert information: the tool's hints

While dissecting, Wireshark and tshark record **expert information**: notes about packets that look unusual. Each entry has a severity. The User's Guide lists four, from lowest to highest: Chat (normal workflow, such as a SYN), Note (notable events, such as an HTTP 404), Warn (unusual events, such as a connection problem) and Error (serious problems, such as malformed packets). Here's the summary for the warnings and notes:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Expert information, every severity, grouped
tshark -r depth.pcap -q -z expert
```

```text

Warns (21)
=============
   Frequency      Group           Protocol  Summary
          14   Sequence                TCP  Previous segment(s) not captured (common at capture start)
           5   Sequence                TCP  This frame is a (suspected) out-of-order segment
           2   Sequence                TCP  Connection reset (RST)

Notes (56)
=============
   Frequency      Group           Protocol  Summary
           4   Sequence                TCP  This frame initiates the connection closing
           4   Sequence                TCP  This frame undergoes the connection closing
           9   Sequence                TCP  Duplicate ACK (#1)
           9   Sequence                TCP  Duplicate ACK (#2)
           9   Sequence                TCP  This frame is a (suspected) fast retransmission
           9   Sequence                TCP  This frame is a (suspected) retransmission
           5   Sequence                TCP  Duplicate ACK (#3)
           4   Sequence                TCP  Duplicate ACK (#4)
           3   Sequence                TCP  Duplicate ACK (#5)

Chats (63)
=============
   Frequency      Group           Protocol  Summary
```

The Chats list continues for about 20 more lines (SYNs, FINs, the HTTP request lines and window updates); it's cut here. Add `,warn` after `expert` to see only Warn and above.

These TCP entries come from Wireshark's TCP analysis, not from anything written in the packets. The User's Guide gives the rules. A few that matter here:

- **Previous segment(s) not captured**: a packet's sequence number is beyond the next one expected, so there's a gap. In this lab the router dropped those packets before they reached `ws0`, so the capture point never saw them. On a real network the same entry can also mean the capture tool missed packets. The entry can't tell you which; where you captured can.
- **Duplicate ACK**: an empty acknowledgment that repeats the last acknowledgment number with an unchanged window. RFC 5681 says a receiver should send one immediately when a segment arrives out of order, which tells the sender what's missing.
- **Retransmission** and **fast retransmission**: the sender sent data again. RFC 5681 describes fast retransmit: after three duplicate ACKs, a sender resends the missing segment without waiting for its retransmission timer. Wireshark's own rule for the label is broader (two or more duplicate ACKs, among other conditions), so read it as "resent soon after duplicate ACKs."
- **Connection reset (RST)**: a reset was seen. It's a Warn, so it looks alarming.

Follow one loss through the frames. The display filter below picks eight frames by number; your frame numbers will differ, so pick a range around your first retransmission (`tshark -r depth.pcap -Y tcp.analysis.retransmission` lists them):

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Frames 75 to 82: sender, sequence, acknowledgment, data length and any expert message
tshark -r depth.pcap -Y 'frame.number >= 75 && frame.number <= 82' -T fields -e frame.number -e ip.src -e tcp.seq -e tcp.ack -e tcp.len -e _ws.expert.message
```

```text
75	10.20.30.70	86	34958	0	TCP window update
76	10.20.40.10	45094	86	1448	
77	10.20.30.70	86	34958	0	TCP window update
78	10.20.40.10	46542	86	1448	
79	10.20.30.70	86	34958	0	TCP window update
80	10.20.40.10	34958	86	1448	This frame is a (suspected) fast retransmission,This frame is a (suspected) retransmission
81	10.20.30.70	86	47990	0	
82	10.20.40.10	47990	86	1448	
```

The workstation keeps acknowledging 34958: "I still need the byte at 34958." Meanwhile the portal keeps sending later data (45094, 46542). Frame 80 is the portal sending 34958 again. In frame 81 the acknowledgment jumps to 47990, because the workstation already held everything after the gap and only needed the missing piece. That's the stall the research team felt: a short wait for one resent segment, then a jump. (These ACKs are labeled "window update" rather than duplicate ACK because the window value changed; Wireshark's duplicate ACK rule requires an unchanged window.)

Now the two resets. Filter on them and look at where they fall:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Every packet with the RST flag set
tshark -r depth.pcap -Y 'tcp.flags.reset==1'
```

```text
 1031   3.297376  10.20.40.10 → 10.20.30.70  TCP 54 443 → 37714 [RST] Seq=1585 Win=0 Len=0
 1032   3.297405  10.20.40.10 → 10.20.30.70  TCP 54 443 → 37714 [RST] Seq=1585 Win=0 Len=0
```

Both come from the portal's TLS service, on connection 37714, about 20 milliseconds after its reply (the conversation table shows that connection's 16 frames, and curl printed the page). The page arrived; the Python TLS server then ended the connection with a reset instead of a clean close. It's a Warn that changes nothing for the user. The User's Guide says it outright: expert information is the starting point for an investigation, not the stopping point, and its presence doesn't necessarily mean a problem.

To see that the TCP entries are the tool's interpretation, turn the analysis off for one command. The User's Guide says the "Analyze TCP sequence numbers" preference controls these flags:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Expert summary with TCP sequence analysis turned off for this command (-o)
tshark -r depth.pcap -o tcp.analyze_sequence_numbers:FALSE -q -z expert
```

```text

Warns (2)
=============
   Frequency      Group           Protocol  Summary
           2   Sequence                TCP  Connection reset (RST)

Notes (8)
=============
   Frequency      Group           Protocol  Summary
           4   Sequence                TCP  This frame initiates the connection closing
           4   Sequence                TCP  This frame undergoes the connection closing

Chats (20)
=============
   Frequency      Group           Protocol  Summary
           2   Sequence                TCP  Connection establish request (SYN): server port 80
           2   Sequence                TCP  Connection establish acknowledge (SYN+ACK): server port 80
           1   Sequence               HTTP  GET / HTTP/1.1\r\n
           8   Sequence                TCP  Connection finish (FIN)
           2   Sequence               HTTP  HTTP/1.0 200 OK\r\n
           1   Sequence               HTTP  GET /dataset.bin HTTP/1.1\r\n
           1   Sequence                TCP  Connection establish request (SYN): server port 443
           1   Sequence                TCP  Connection establish acknowledge (SYN+ACK): server port 443
           1   Sequence                TCP  Connection establish request (SYN): server port 53
           1   Sequence                TCP  Connection establish acknowledge (SYN+ACK): server port 53
```

Every retransmission, duplicate ACK and gap entry is gone; the packets haven't changed. The resets stay, because a reset is a flag in the packet itself.

### Over time: I/O statistics, round trips and flows

A count for the whole file hides when things happened. **I/O statistics** split the capture into time intervals and count or measure per interval. Wireshark draws them as Statistics, I/O Graphs, where the User's Guide lists the Y axis choices: packets, bytes or bits per interval, or the SUM, MAX, MIN or AVG of a field. tshark prints the same as a table; each column is a function, its field, and an optional display filter:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Count retransmissions in each half second of the capture
tshark -r depth.pcap -q -z io,stat,0.5,'COUNT(tcp.analysis.retransmission)tcp.analysis.retransmission'
```

```text

========================================================================
| IO Statistics                                                        |
|                                                                      |
| Duration: 3.3 secs                                                   |
| Interval: 0.5 secs                                                   |
|                                                                      |
| Col 1: COUNT(tcp.analysis.retransmission)tcp.analysis.retransmission |
|----------------------------------------------------------------------|
|            |1      |                                                 |
| Interval   | COUNT |                                                 |
|--------------------|                                                 |
| 0.0 <> 0.5 |     0 |                                                 |
| 0.5 <> 1.0 |     0 |                                                 |
| 1.0 <> 1.5 |     0 |                                                 |
| 1.5 <> 2.0 |     0 |                                                 |
| 2.0 <> 2.5 |     4 |                                                 |
| 2.5 <> 3.0 |     4 |                                                 |
| 3.0 <> 3.3 |     1 |                                                 |
========================================================================
```

The first intervals are empty because `traffic.sh` waits two seconds after starting tcpdump, and only interface noise arrives in that time. All nine retransmissions fall in the download, from 2.0 to 3.3 seconds on the run shown. With interval `0`, tshark computes over the whole file instead.

TCP analysis also measures **round-trip time**: for each acknowledgment, how long after the data it acknowledges it arrived, stored in the field `tcp.analysis.ack_rtt`. Measured at the client, the SYN-ACK's value is the full trip from client to server and back:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# For each SYN-ACK: stream number, server port and the time since the SYN it answers
tshark -r depth.pcap -Y 'tcp.flags.syn==1 && tcp.flags.ack==1' -T fields -e tcp.stream -e tcp.srcport -e tcp.analysis.ack_rtt
```

```text
0	80	0.020103000
1	80	0.020161000
2	443	0.020095000
3	53	0.020060000
```

About 0.020 seconds every time: the router's 20 ms delay, plus a fraction of a millisecond. Values measured at a client mean the whole path; to split network time from server time, you'd capture at the server too and compare.

A **flow graph** draws a connection as arrows between the two sides, one per packet, which reads well in a ticket. tshark prints it as text:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Flow graph of TCP packets on port 53, network addresses as columns
tshark -r depth.pcap -q -z flow,tcp,network,'tcp.port==53'
```

```text
|Time     | 10.20.30.70                           |
|         |                   | 10.20.40.10       |                   
|3.283281 |         SYN       |                   |Seq = 0
|         |(34868)  ------------------>  (53)     |
|3.303341 |         SYN, ACK  |                   |Seq = 0 Ack = 1
|         |(34868)  <------------------  (53)     |
|3.303382 |         ACK       |                   |Seq = 1 Ack = 1
|         |(34868)  ------------------>  (53)     |
|3.303465 |         PSH, ACK - Len: 77            |Seq = 1 Ack = 1
|         |(34868)  ------------------>  (53)     |
|3.323535 |         ACK       |                   |Seq = 1 Ack = 78
|         |(34868)  <------------------  (53)     |
|3.326858 |         PSH, ACK - Len: 185           |Seq = 1 Ack = 78
|         |(34868)  <------------------  (53)     |
|3.326897 |         ACK       |                   |Seq = 78 Ack = 186
|         |(34868)  ------------------>  (53)     |
|3.326902 |         FIN, PSH, ACK - Len:          |Seq = 186 Ack = 78
|         |(34868)  <------------------  (53)     |
|3.327039 |         FIN, ACK  |                   |Seq = 78 Ack = 217
|         |(34868)  ------------------>  (53)     |
|3.347099 |         ACK       |                   |Seq = 217 Ack = 79
|         |(34868)  <------------------  (53)     |
```

A handshake, 77 bytes up, 185 and then 30 bytes down, a close: the shape of one small request and one small page. With Decode As you already know what it is.

`tshark -z help` lists every statistic this tshark offers (several hundred lines, from `afp,srt` onward): DNS, DHCP, HTTP and many more protocol-specific tables. The ones above are the general tools.

### Check your understanding

4. Protocol hierarchy shows `ip frames:1037` and `tcp frames:1037`. Your colleague adds them and says the file has 2,074 IP and TCP frames. What's wrong?
5. Expert information shows 14 "Previous segment(s) not captured" warnings. List two different things that could cause them, and say what you'd check to tell them apart.
6. You need to know whether a slow web request was slow on the network or slow at the server, and you have only a capture taken at the client. What can that capture tell you, and what can't it?

## Decrypting, cutting and combining captures

### The problem

Two things get in the way once you know what you're looking for. Most traffic is encrypted, so the interesting part is often unreadable. And capture files are awkward to share: too big, too long, from several sensors, or full of traffic that isn't part of the case. This section covers decrypting your own TLS traffic and the small command-line tools that come with Wireshark for cutting and combining files.

### Decrypting TLS with a key log file

TLS encrypts everything after the first part of its handshake. Without keys you can still see the server name a client asked for, because the client sends it in plain text in its Client Hello, in the Server Name Indication (SNI) extension:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Server name from every Client Hello (TLS handshake type 1)
tshark -r depth.pcap -Y 'tls.handshake.type==1' -T fields -e tls.handshake.extensions_server_name
# Follow TLS stream 2 as text, without keys
tshark -r depth.pcap -q -z follow,tls,ascii,2
```

```text
portal.northstar.test

===================================================================
Follow: tls,ascii
Filter: tcp.stream eq 2
Node 0: :0
Node 1: :0
===================================================================
```

The server name shows; the content doesn't: following stream 2 as TLS gives nothing, because nothing in it could be decrypted.

Older guides decrypt with the server's RSA private key. The Wireshark wiki's TLS page says that method works only in a limited set of cases, never when the server chose an (EC)DHE key exchange and never with TLS 1.3, and recommends a key log file because it works in all cases. A **TLS key log file** is a text file in which a client writes the secrets of each session as it negotiates them; curl, Firefox and Chrome write it when the `SSLKEYLOGFILE` environment variable names a file. `traffic.sh` did that for the HTTPS request. Point tshark at it with the `tls.keylog_file` preference:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Follow TLS stream 2 again, this time with the key log file (-o tls.keylog_file)
tshark -r depth.pcap -o tls.keylog_file:keys.log -q -z follow,tls,ascii,2
# Every HTTP packet, now including the one inside TLS
tshark -r depth.pcap -o tls.keylog_file:keys.log -Y http
```

```text

===================================================================
Follow: tls,ascii
Filter: tcp.stream eq 2
Node 0: 10.20.40.10:443
Node 1: 10.20.30.70:37714
	84
GET / HTTP/1.1
Host: portal.northstar.test
User-Agent: curl/8.5.0
Accept: */*


185
HTTP/1.0 200 OK
Server: SimpleHTTP/0.6 Python/3.12.3
Date: Wed, 02 Dec 2026 07:39:22 GMT
Content-type: text/html
Content-Length: 30
Last-Modified: Wed, 02 Dec 2026 07:39:13 GMT


30
Northstar research portal: OK

===================================================================
    8   1.898790  10.20.30.70 → 10.20.40.10  HTTP 140 GET / HTTP/1.1 
   12   1.922581  10.20.40.10 → 10.20.30.70  HTTP 96 HTTP/1.0 200 OK  (text/html)
   18   1.948469  10.20.30.70 → 10.20.40.10  HTTP 151 GET /dataset.bin HTTP/1.1 
 1012   3.204426  10.20.40.10 → 10.20.30.70  HTTP 290 HTTP/1.0 200 OK 
 1024   3.253554  10.20.30.70 → 10.20.40.10  HTTP 172 GET / HTTP/1.1 
 1026   3.277120  10.20.40.10 → 10.20.30.70  HTTP 580 HTTP/1.0 200 OK  (text/html)
```

The request and the page, in plain text. In this follow output tshark printed the server as Node 0 and indented the client's chunk instead; check the addresses rather than assuming which node is which. The HTTP list now has a third request, frame 1024, which is the HTTPS one. In Wireshark, the same setting is under the TLS protocol preferences as the "(Pre)-Master-Secret log filename"; Analyze, Follow, TLS Stream then shows decrypted text.

Handle a key log file like the private key it effectively is. Anyone with the capture and the key log can read every session in it. Only record keys for your own traffic on your own machines; a key log written on someone else's machine without their permission is the same interception problem as an unauthorized capture, from [Capturing and reading packets](04-06_packet-capture.md) (Lesson 4.6). Delete it when you're done.

![curl writes TLS session secrets to keys.log while tcpdump records an encrypted capture that shows only the server name; tshark given the capture and keys.log shows the GET request and the 200 reply](assets/04-07-tls-keylog.svg)

### capinfos: know your file before you share it

**capinfos** reports a capture file's properties without decoding a single packet. With no options it prints everything it knows; the manual lists flags to pick fields, such as `-c` for the packet count, `-u` for the duration, `-a` and `-e` for the earliest and latest packet times, and `-H` for the file's SHA-256 and SHA-1 hashes:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Packet count, duration, first and last packet time, in UTC
TZ=UTC capinfos -c -u -a -e depth.pcap
```

```text
File name:           depth.pcap
Number of packets:   1041
Capture duration:    3.347099 seconds
First packet time:   2026-12-02 07:39:19.161709
Last packet time:    2026-12-02 07:39:22.508808
```

`capinfos` prints times in the local time zone, so `TZ=UTC` matters here as it did for tcpdump. Recording the count, the time span and a hash when you receive or hand over a capture lets anyone confirm later that it's the same file.

### Exporting only what matters

To share only part of a capture, write the packets that match a display filter to a new file. Wireshark calls this File, Export Specified Packets; tshark does it with `-w` after `-Y`. The next block also makes a folder, `cut`, for this section's output files:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Remove an earlier cut folder, if any, and make a new one
rm -rf cut && mkdir cut
# Write only the port 53 connection to a new file
tshark -r depth.pcap -Y 'tcp.port==53' -w cut/port53.pcapng
# Count its packets
capinfos -c cut/port53.pcapng
```

```text
File name:           cut/port53.pcapng
Number of packets:   10
```

Ten packets: the whole port 53 connection, ready to attach to the sensor ticket instead of the full file.

### editcap: select, split, shift and de-duplicate

**editcap** copies a capture file to a new one, changing it on the way. It doesn't understand protocols; it works by packet number, time and file format. The editcap manual describes the options used here:

| Option | What it does |
| --- | --- |
| (packet numbers) | Packets named after the file names are dropped; ranges are written `start-end` |
| `-r` | Reverses that: keep only the packets named |
| `-c 300` | Split the output into files of at most 300 packets each |
| `-i 60` | Split the output into files of 60 seconds each |
| `-A` and `-B` | Keep packets on or after, or before, a given time |
| `-t 3600` | Shift timestamps by 3,600 seconds |
| `-d` | Remove duplicate packets, comparing each with the previous four |
| `-F` | Choose the output format; the default is pcapng |

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Keep only packets 1 to 100 (-r reverses the default, which drops the packets named)
editcap -r depth.pcap cut/first-100.pcapng 1-100
# Count them and show the new file's type (-t)
capinfos -t -c cut/first-100.pcapng
# Split the whole capture into files of at most 300 packets
editcap -c 300 depth.pcap cut/part.pcapng
# List what was made
ls cut
```

```text
File name:           cut/first-100.pcapng
File type:           Wireshark/... - pcapng
Number of packets:   100
first-100.pcapng
part_00000_20261202003919.pcapng
part_00001_20261202003921.pcapng
part_00002_20261202003921.pcapng
part_00003_20261202003922.pcapng
port53.pcapng
```

The input was pcap; the output is pcapng, editcap's default. The split names each piece with a number and the local date and time of its first packet: 1,041 packets make three files of 300 and one of 141.

Shifting time fixes a sensor whose clock was wrong. Here the shift is a made-up hour:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Copy first-100 with every timestamp moved one hour later (-t 3600)
editcap -t 3600 cut/first-100.pcapng cut/shifted.pcapng
# Compare the first packet time of the two files, in UTC
TZ=UTC capinfos -a cut/first-100.pcapng cut/shifted.pcapng
```

```text
File name:           cut/first-100.pcapng
First packet time:   2026-12-02 07:39:19.161709

File name:           cut/shifted.pcapng
First packet time:   2026-12-02 08:39:19.161709
```

If you shift evidence, keep the original and write down the shift, its reason and how you know the right offset. A shifted file on its own is a different file.

### Worked example: merging and de-duplicating

**mergecap** combines captures into one file. The mergecap manual says that by default it merges packets in time order by their timestamps, and with `-a` it concatenates instead: all of the first file, then all of the second. Its output, like editcap's, is pcapng by default. Merging captures from two sensors on the same path is where duplicates come from, because each packet is recorded twice. Simulate that by merging the capture with itself, then let `editcap -d` clean it up:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Merge depth.pcap with itself, in time order, into doubled.pcapng
mergecap -w cut/doubled.pcapng depth.pcap depth.pcap
# Count the merged file
capinfos -c cut/doubled.pcapng
# Remove duplicate packets (-d) into dedup.pcapng
editcap -d cut/doubled.pcapng cut/dedup.pcapng
# Count what's left
capinfos -c cut/dedup.pcapng
```

```text
File name:           cut/doubled.pcapng
Number of packets:   2082
2082 packets seen, 1042 packets skipped with duplicate window of 5 packets.
File name:           cut/dedup.pcapng
Number of packets:   1040
```

Look at the numbers. 2,082 is 1,041 twice. But editcap skipped 1,042, one more than the copies, and left 1,040, one fewer than the original. The extra duplicate was already in `depth.pcap`: frames 1031 and 1032, the two identical resets you saw in the expert information. `-d` can't tell a sensor's double copy from a real packet that was sent twice. Before you de-duplicate evidence, know which kind you have, and keep the original.

`mergecap -a` puts files back together end to end, for example the pieces of a split:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Join the first two split pieces end to end (-a)
mergecap -a -w cut/joined.pcapng cut/part_00000_*.pcapng cut/part_00001_*.pcapng
# Count the result
capinfos -c cut/joined.pcapng
```

```text
File name:           cut/joined.pcapng
Number of packets:   600
```

### Ring buffers: capturing for a long time without filling the disk

A sensor that captures for days can't write one ever-growing file. A **ring buffer** is a set of a fixed number of capture files: the tool writes to one until a size or time limit, moves to the next, and once it has written them all, replaces the oldest. The Wireshark User's Guide describes the mode in the Capture Options dialog: multiple files, a condition for the next file, and a ring buffer that limits the disk used however much traffic arrives. From the command line, `dumpcap` and `tshark` take the same settings with `-b`: `duration:` seconds or `filesize:` kB per file, and `files:` to turn the set into a ring. `-a duration:` stops the capture after that many seconds.

This block records a ring of three one-second files on the workstation for six seconds while it pings the portal five times a second:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Write ring.sh: a ring of 3 one-second files on ws0, stopped after 6 seconds, while ws pings the portal 5 times a second
cat > ring.sh <<'SH'
mkdir -p ring
ip netns exec ws dumpcap -q -i ws0 -b duration:1 -b files:3 -a duration:6 -w ring/ws.pcapng &
ip netns exec ws ping -q -i 0.2 -w 7 10.20.40.10 >/dev/null
wait
SH
# Remove an earlier ring, if any, then build the lab and run ring.sh inside it
rm -rf ring && unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash m4-depth-lab.sh bash ring.sh'
# List the files the ring kept
ls ring
# Count the packets in each one (-c), as a table (-T) without a header (-r)
capinfos -T -r -c ring/*.pcapng
```

```text
Capturing on 'ws0'
File: ring/ws_00001_20261202004103.pcapng
File: ring/ws_00002_20261202004104.pcapng
File: ring/ws_00003_20261202004105.pcapng
File: ring/ws_00004_20261202004106.pcapng
File: ring/ws_00005_20261202004108.pcapng
Packets captured: 64
Packets received/dropped on interface 'ws0': 64/0 (pcap:0/dumpcap:0/flushed:0/ps_ifdrop:0) (100.0%)
ws_00003_20261202004105.pcapng
ws_00004_20261202004106.pcapng
ws_00005_20261202004108.pcapng
ring/ws_00003_20261202004105.pcapng	12
ring/ws_00004_20261202004106.pcapng	12
ring/ws_00005_20261202004108.pcapng	14
```

`dumpcap`, from the `wireshark-common` package, is Wireshark's capture program; its manual says it writes pcapng by default. It worked in the namespace lab without `-Z`. It wrote five files and, because the ring holds three, deleted the first two as it went: 64 packets were captured, but only the last 38 are still on disk. That's the trade a ring buffer makes. It keeps the most recent traffic and forgets the oldest, so an alert has to be answered before its packets roll off.

### Check your understanding

7. Your manager asks for "the capture" of an incident, which is 4 GB and covers a whole day. You need to send the two minutes around 14:05 UTC on one host. Which tools from this section would you use, in what order?
8. You merge captures from two taps on the same link and `editcap -d` reports removing 30,000 packets. Why might that number not be the exact count of tap duplicates?
9. A vendor support engineer asks you to send a capture of a failing HTTPS application and "the SSLKEYLOGFILE too." What do you check, and what do you send?

## Common mistakes

**Trusting the protocol column.** It's the dissector's best guess, chosen mostly from port numbers. Traffic on port 53 or 443 isn't DNS or TLS until the bytes say so. When the label and the bytes disagree, use Decode As and treat the mismatch as a finding.

**Reading expert information as a verdict.** A Warn is a hint. The resets in this lab were harmless; "previous segment not captured" can mean network loss or a capture problem. Check the packets around each entry before you write anything in a ticket.

**Mixing time zones and trusting names.** `-t ad`, `capinfos` and tcpdump print local time without naming the zone, and resolved names can change or add DNS packets of their own. Put `TZ=UTC` in front or use `-t ud`, write "UTC" next to every time you record, and work with addresses rather than names.

**Changing the only copy.** editcap, mergecap and tshark `-w` always write a new file. Keep the original untouched, hash it with `capinfos -H`, and record every cut, shift and de-duplication you made.

**Treating a key log file as harmless text.** It decrypts every session it covers. Keep it with the capture's protections, share it only when the person is entitled to the decrypted content, and delete it when the job is done.

## Try it

This takes about 40 minutes. Work in `~/m4lab/wireshark-depth`, the folder from the worked examples, as your ordinary user, with `depth.pcap` and `keys.log` from the first block. Nothing needs `sudo`. Your packet counts, frame numbers and times will differ from the ones shown here; the answers say what should match. Each part gives its purpose, what to do, what you should see and what to do if you don't. Write your answers down, then compare them with Check your answers.

**Part A: your capture.** Parts 1 to 6 read `depth.pcap`.

1. Purpose: time one event against another. Do: run the block, which shows the two HTTP requests and the TLS Client Hello with the gap since the previous displayed packet. How long after the download request did the HTTPS connection start, and why is that gap so much longer than the 50 milliseconds between the first two requests?

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# HTTP requests and TLS Client Hellos, time since the previous displayed packet (-t dd)
tshark -r depth.pcap -Y 'http.request || tls.handshake.type == 1' -t dd
```

```text
    8   0.000000  10.20.30.70 → 10.20.40.10  HTTP 140 GET / HTTP/1.1 
   18   0.049679  10.20.30.70 → 10.20.40.10  HTTP 151 GET /dataset.bin HTTP/1.1 
 1019   1.283844  10.20.30.70 → 10.20.40.10  TLSv1 583 Client Hello (SNI=portal.northstar.test)
```

Expected: three lines; the third gap is much longer than the second (1.28 seconds on the run shown, 0.42 on a second test run with less loss). If it differs: two lines means the TLS request failed; check that the first block printed four answers and that `keys.log` exists.

2. Purpose: count the loss. Do: run the block. How many retransmissions and how many gaps did your capture record, and in which conversation are they?

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Count packets Wireshark flags as retransmissions (wc -l counts lines)
tshark -r depth.pcap -Y tcp.analysis.retransmission | wc -l
# Count packets that follow a gap ("previous segment not captured")
tshark -r depth.pcap -Y 'tcp.analysis.lost_segment' | wc -l
# Conversations on port 80 only
tshark -r depth.pcap -q -z conv,tcp,'tcp.port==80'
```

```text
9
14
================================================================================
TCP Conversations
Filter:tcp.port==80
                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.20.30.70:60824          <-> 10.20.40.10:80                 729 1096 kB       272 19 kB        1001 1116 kB       1.928182000         1.2964
10.20.30.70:60808          <-> 10.20.40.10:80                   5 553 bytes       5 412 bytes      10 965 bytes     1.878590000         0.0641
================================================================================
```

Expected: two small numbers that depend on your run (either can be 0 on a lucky run; run the first block again for a new capture) and two port 80 conversations. If it differs: if both counts are 0 every time, check that the lab script's `netem` line is there with `loss 2%`.

3. Purpose: settle what's on port 53 from the bytes. Do: run the block. Which two bytes of the dump hold the destination port, what are they in hex, and what does the text column show the client sent?

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# The port 53 request decoded as HTTP, with its bytes (-x)
tshark -r depth.pcap -d tcp.port==53,http -Y 'tcp.port == 53 && http.request' -x
```

```text
0000  22 91 b7 77 70 44 36 0a 9f 1f 06 8b 08 00 45 00   "..wpD6.......E.
0010  00 81 d6 e1 40 00 40 06 09 1e 0a 14 1e 46 0a 14   ....@.@......F..
0020  28 0a 88 34 00 35 94 a0 46 c7 ab 1b 26 c4 80 18   (..4.5..F...&...
0030  00 3f 5a eb 00 00 01 01 08 0a d9 ed 6d 65 15 6c   .?Z.........me.l
0040  68 4a 47 45 54 20 2f 20 48 54 54 50 2f 31 2e 31   hJGET / HTTP/1.1
0050  0d 0a 48 6f 73 74 3a 20 31 30 2e 32 30 2e 34 30   ..Host: 10.20.40
0060  2e 31 30 3a 35 33 0d 0a 55 73 65 72 2d 41 67 65   .10:53..User-Age
0070  6e 74 3a 20 63 75 72 6c 2f 38 2e 35 2e 30 0d 0a   nt: curl/8.5.0..
0080  41 63 63 65 70 74 3a 20 2a 2f 2a 0d 0a 0d 0a      Accept: */*....
```

Expected: one packet's dump. If it differs: nothing printed means the `-d` part is missing or mistyped; it must read `tcp.port==53,http` with no spaces.

4. Purpose: read encrypted traffic you're entitled to. Do: run the block, which writes TLS stream 2 to its own file and reads the request inside it with the key log. What `Host` did the client ask for, and why does the last command print 0?

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Write TLS stream 2 to its own file
tshark -r depth.pcap -Y 'tcp.stream == 2' -w https.pcapng
# Count its packets and its duration
capinfos -c -u https.pcapng
# Host and path of the request inside it, decrypted with the key log
tshark -r https.pcapng -o tls.keylog_file:keys.log -Y http.request -T fields -e http.host -e http.request.uri
# The same request filter without the key log, counted
tshark -r https.pcapng -Y http.request | wc -l
```

```text
File name:           https.pcapng
Number of packets:   16
Capture duration:    0.086714 seconds
portal.northstar.test	/
0
```

Expected: about 16 packets (a few more if a packet was lost and resent), the host and `/`, then 0. If it differs: if the stream number of your HTTPS connection isn't 2, find it with `tshark -r depth.pcap -Y 'tcp.port==443' -T fields -e tcp.stream | sort -u` and use yours.

5. Purpose: explain an expert entry. Do: in your own words, using your answer to part 2 and the frames walk in "Expert information: the tool's hints," explain to the research team what the "stall" in their download is. Expected: a few sentences that name the router's loss, the duplicate ACKs and the resend. If it differs: reread the frames 75 to 82 example.

6. Purpose: choose the right tool. Do: for each job, name the command: (a) keep only packets 200 to 400; (b) send only the port 53 connection; (c) put two sensors' captures into one time-ordered file. Expected: three commands, one each from editcap, tshark and mergecap. If it differs: reread the editcap and mergecap sections.

**Part B: the ring.** Parts 7 and 8 use the `ring` folder from the ring buffer example; if it's missing, run that block again.

7. Purpose: see what a ring keeps. Do: run the block, which merges the files the ring kept. How many packets are on disk compared with the number dumpcap reported capturing, and how much time do they cover?

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/wireshark-depth
# Merge the ring's files in time order into ring-all.pcapng
mergecap -w ring-all.pcapng ring/*.pcapng
# Count the packets and the time they cover
capinfos -c -u ring-all.pcapng
```

```text
File name:           ring-all.pcapng
Number of packets:   38
Capture duration:    3.590719408 seconds
```

Expected: fewer packets than dumpcap's "Packets captured" line, covering about three to four seconds. If it differs: if the counts are equal, the ring didn't wrap; check the `-b files:3` and `-a duration:6` options in `ring.sh`.

8. Purpose: size a real ring. Do: a sensor link averages 200 Mbit/s and you can give the ring 2 TB of disk. About how many hours of traffic will the ring hold? Show the arithmetic. Expected: a number of hours and the steps. If it differs: 200 Mbit/s is 25 MB/s; work in MB.

## Summary

- A capture stores one timestamp per packet; `-t` and Wireshark's View menu only change how it's shown. `dd` measures from the previous displayed packet, and `ud` or `TZ=UTC` keeps notes in UTC.
- Name resolution is a lookup, not evidence, and the protocol label is a guess, mostly from the port. Work with numbers, use Decode As (`-d`) when a label and the bytes disagree, and treat the mismatch as a finding.
- Profiles keep separate sets of settings, coloring rules paint packets by display filter with the first match winning, and `-o` changes a preference for one tshark command.
- `-x` shows the bytes behind every field; walking Ethernet, IP and TCP by offset settles any doubt about a decode.
- Protocol hierarchy, conversations, endpoints, I/O statistics and flow graphs summarize a whole capture; `-q -z` prints them in the terminal.
- Expert information is Wireshark's interpretation, graded Chat, Note, Warn and Error. It's a starting point: check the packets around each entry.
- A key log file decrypts TLS sessions, including TLS 1.3, and must be handled as a secret.
- `capinfos` describes a file, `editcap` selects, splits, shifts and de-duplicates, `mergecap` merges, `tshark -Y -w` exports what matches, and a ring buffer caps disk use by dropping the oldest files. Keep originals untouched.

### Key terms

- **Time reference:** A packet marked in Wireshark so that the relative time column counts from it; not saved in the file.
- **Name resolution:** Replacing hardware addresses, IP addresses and port numbers with names from lookups or tables.
- **Heuristic dissector:** A dissector that examines a packet's bytes and claims them if they fit its protocol, whatever the port.
- **Decode As:** A Wireshark and tshark override that tells the tool which dissector to use for a port or other selector.
- **Coloring rule:** A display filter with a color; Wireshark paints matching packets, and the first matching rule wins.
- **Protocol hierarchy statistics:** A tree of every protocol in a capture, with the frames and bytes that contain each.
- **Conversation:** In Wireshark, all the traffic between two endpoints at one layer, such as two IP addresses or two address and port pairs.
- **Expert information:** Notes Wireshark adds while dissecting, graded Chat, Note, Warn and Error, that point at unusual packets.
- **Duplicate ACK:** A TCP acknowledgment that repeats the previous acknowledgment number with no data, sent when a segment arrives out of order.
- **Fast retransmission:** Resending a missing TCP segment after duplicate ACKs, without waiting for the retransmission timer.
- **TLS key log file:** A file of TLS session secrets written by a client when SSLKEYLOGFILE is set; it lets an analyzer decrypt those sessions.
- **Ring buffer:** A fixed number of capture files reused in turn, so the oldest is replaced and disk use stays capped.
- **editcap:** A Wireshark command-line tool that copies a capture while selecting, splitting, time-shifting or de-duplicating packets.
- **mergecap:** A Wireshark command-line tool that combines captures, in time order by default or end to end with `-a`.
- **capinfos:** A Wireshark command-line tool that reports a capture file's packet count, times, duration, format and hashes.

## Check your answers

1. **`-t dd`.** It measures each shown packet from the previous shown packet, so with a filter for the logins it gives login-to-login gaps. `d` measures from the previous packet in the file, which would usually be some unrelated packet in between.
2. **Where the name came from.** A name in a capture view is a lookup: DNS at analysis time, a hosts file, or DNS packets inside the capture. Ask for the IP address and when and how it was resolved; the address is the evidence, the name is a claim about it that may be stale or wrong.
3. **Decode the port as TLS:** `tshark -r file -d tcp.port==53,tls`. If the packets then decode cleanly as TLS, port 53 is carrying encrypted traffic, not DNS: a policy violation at best and a classic command-and-control or tunneling pattern at worst. The Client Hello's server name is then worth checking.
4. **The counts nest.** Every TCP frame here is also an IP frame, so the 1,037 are the same frames counted at two levels. The file has 1,041 frames in total, 1,037 of them IP and TCP.
5. **Loss before the capture point, or packets the capture tool missed.** In this lab the router dropped them before they reached `ws0`. On a real network the sensor or capture tool may have dropped them under load. Check the capture tool's own drop counters (tcpdump and dumpcap print "dropped" lines), whether the sender retransmitted that data (a retransmission means the receiver really didn't get it), and whether a capture taken nearer the sender shows the packets.
6. **It shows the whole round trip, not where the time went.** The client capture shows when the request left and the answer arrived, and the handshake RTT shows the network's share for an empty packet. If the handshake RTT is small but the server's first data packet comes much later, the delay is probably at the server. To split them for certain, capture at the server too and compare.
7. **capinfos, then editcap, then tshark.** `capinfos` gives the file's time range and a hash of the original. `editcap -A` and `-B` cut the two minutes around 14:05 UTC into a small file. `tshark -r` on that file with `-Y 'ip.addr == <host>' -w` keeps only the host. Record the hash of what you send and the commands that made it.
8. **`-d` removes any packet identical to one of the previous four, whatever the reason.** Real retransmissions or repeated packets, like the two identical resets in the lab, are removed too. And duplicates further apart than the window stay. Compare packet counts per tap, and keep the merged original.
9. **Whether the key log covers only the application's own sessions, and whether the vendor may see the decrypted content.** A key log from a browser may hold secrets for every site visited while it ran. Make a fresh one for a short test session with only the failing application, capture just that, and share both under the same agreement that covers the data inside. Delete them afterward.

**Try it answers.**

1. **About 1.28 seconds on the run shown (frame 1019, `1.283844`).** The second request was the 1 MiB download; the HTTPS connection could only start after curl finished it, so the gap is the download's time, including the waits for resent segments. Your number differs with your loss: a second test run took 0.42 seconds.
2. **Your two counts, in the large port 80 conversation.** Every retransmission and gap belongs to the download, the conversation with about 1,000 frames and 1 MB toward the workstation. The small conversations are too short for a 2% loss to hit often.
3. **Bytes 36 and 37, `00 35`.** TCP starts at byte 34 (14 Ethernet plus 20 IP); its first two bytes are the source port (`88 34` on the run shown, your port will differ) and the next two the destination, 0x0035, which is 53. The text column shows an HTTP request: `GET / HTTP/1.1`, `Host: 10.20.40.10:53`, curl's `User-Agent`. Web traffic on the DNS port.
4. **`portal.northstar.test`, path `/`.** Without the key log, nothing inside the TLS records can be decoded, so no packet matches `http.request` and the count is 0. The packets are the same; only the key changed what tshark could read.
5. **A strong answer:** the network between the portal and the workstation dropped a few packets of the download (in this lab, the router dropped about 2 in 100 on purpose). Each time, the workstation kept acknowledging the last byte it had in order (the duplicate ACKs), the portal resent the missing segment, and the download jumped ahead because the later data had already arrived. Each resend costs a short wait, which is the stall. The fix is at the network, not in curl or the web server.
6. (a) **`editcap -r depth.pcap out.pcapng 200-400`.** Without `-r`, editcap drops the named packets instead. (b) **`tshark -r depth.pcap -Y 'tcp.port==53' -w port53.pcapng`**, because editcap doesn't understand protocols. (c) **`mergecap -w both.pcapng a.pcapng b.pcapng`**; time order is mergecap's default.
7. **Fewer on disk than captured: 38 of 64 on the run shown, over about 3.6 seconds.** The ring held three one-second files, so the first two were deleted while the capture ran. Only the most recent traffic survives.
8. **About 22 hours.** 200 Mbit/s is 25 MB/s. 25 MB/s times 3,600 seconds is 90,000 MB, about 90 GB per hour. 2 TB is about 2,000,000 MB; 2,000,000 divided by 90,000 is about 22.2 hours. Real links aren't flat, so size for the busiest hours, not the average.

## Sources and further reading

Sources and facts checked as of December 2, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it. The web pages below were read again on December 21, 2026.

- Wireshark Foundation, [tshark(1) manual page](https://www.wireshark.org/docs/man-pages/tshark.html): `-z conv`, `endpoints`, `io,phs`, `io,stat`, `expert` and `follow`; `-q`; `-d`; `-o` (not saved); `-b` ring buffer and `-a` autostop; `-x`; `-V`; `-2`. Accessed December 2, 2026. The `-t`, `-n`, `-N` (with its letters and the `dmN` default) and `-C` were read from `tshark --help` and `man tshark`, tshark 4.2.2 on Ubuntu 24.04.
- Wireshark Foundation, [editcap(1)](https://www.wireshark.org/docs/man-pages/editcap.html), [mergecap(1)](https://www.wireshark.org/docs/man-pages/mergecap.html) and [capinfos(1)](https://www.wireshark.org/docs/man-pages/capinfos.html) manual pages: selection and `-r`, `-c`, `-i`, `-A`, `-B`, `-t`, `-d` (previous four packets), pcapng default; time-order merge and `-a`; capinfos fields and `-H`. Accessed December 2, 2026.
- Wireshark Foundation, Wireshark User's Guide: [Time display formats](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkTimeFormatsSection.html), [The Edit menu](https://www.wireshark.org/docs/wsug_html_chunked/ChUseEditMenuSection.html) (time reference, time shift, profiles), [Name resolution](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvNameResolutionSection.html), [Control protocol dissection](https://www.wireshark.org/docs/wsug_html_chunked/ChCustProtocolDissectionSection.html) (Decode As, heuristic dissectors), [Configuration profiles](https://www.wireshark.org/docs/wsug_html_chunked/ChCustConfigProfilesSection.html) and [Packet colorization](https://www.wireshark.org/docs/wsug_html_chunked/ChCustColorizationSection.html). Accessed December 2, 2026.
- Wireshark Foundation, Wireshark User's Guide: [Protocol hierarchy](https://www.wireshark.org/docs/wsug_html_chunked/ChStatHierarchy.html), [Conversations](https://www.wireshark.org/docs/wsug_html_chunked/ChStatConversations.html), [Endpoints](https://www.wireshark.org/docs/wsug_html_chunked/ChStatEndpoints.html), [I/O graphs](https://www.wireshark.org/docs/wsug_html_chunked/ChStatIOGraphs.html), [Expert information](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvExpert.html) and [TCP analysis](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html) (the rule for each flag and the "Analyze TCP sequence numbers" preference). Accessed December 2, 2026.
- Wireshark Foundation, Wireshark User's Guide: [Following protocol streams](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvFollowStreamSection.html), [Exporting data](https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection.html) and [Capture files and file modes](https://www.wireshark.org/docs/wsug_html_chunked/ChCapCaptureFiles.html) (multiple files and ring buffer). Accessed December 2, 2026.
- Wireshark Wiki, [TLS](https://wiki.wireshark.org/TLS): key log files written by Firefox, Chrome and curl with SSLKEYLOGFILE, the `tls.keylog_file` preference, and the limits of RSA private key decryption. Accessed December 2, 2026.
- IETF, [RFC 9293: Transmission Control Protocol](https://www.rfc-editor.org/rfc/rfc9293.html) (2022): sections 3.4 (cumulative acknowledgment), 3.5.2 (resets) and 3.8 (retransmission).
- IETF, [RFC 5681: TCP Congestion Control](https://www.rfc-editor.org/rfc/rfc5681.html) (2009): section 2 (duplicate acknowledgment) and section 3.2 (fast retransmit after three duplicate ACKs). Accessed December 2, 2026.
- man7.org, [tc-netem(8)](https://man7.org/linux/man-pages/man8/tc-netem.8.html): netem, the network emulator, and its `delay` and `loss random` options. Accessed December 2, 2026.
- Wireshark Foundation, dumpcap(1) manual page as installed with Ubuntu 24.04's wireshark-common 4.2.2 (`man dumpcap`): pcapng by default. `apt-cache depends tshark` shows tshark depends on wireshark-common; `apt-cache show openssl` gives its priority as important.
- Further reading: the [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html_chunked/), chapters 6 to 8, and `tshark -z help` for every statistic your version offers.

---

Previous: [Capturing and reading packets](04-06_packet-capture.md) (Lesson 4.6)

[Module 4 overview](00_Module_overview.md)

Next: [Mission 4](99_Mission.md)

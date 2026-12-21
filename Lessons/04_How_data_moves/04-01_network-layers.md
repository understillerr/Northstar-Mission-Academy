# Lesson 4.1: Layers and encapsulation

Module 4: How data moves · about 130 minutes · status: reviewed · facts checked 2026-12-17

## Why this matters

At 09:05 on Monday, a ticket lands in Northstar's queue: "The research portal is broken. Is it the network?" The network administrator replies that the network is fine, because she can ping the portal server. The portal team replies that their application is fine, so it must be the network. Both are partly right, and the ticket sits for a day.

The problem is that "the network" isn't one thing. Getting a web page from the portal to a scientist's screen involves several separate jobs: moving bits over a cable, delivering a message to the right machine, handing it to the right program, and making sense of the request. Each job can fail on its own. A ping succeeding proves some of those jobs work and says nothing about the others.

Security work has the same shape. A firewall rule that blocks a port acts on one job; it can't see that a web page is a phishing page. An attacker who poisons a local network's address table works on a different job from one who sends a malicious web request. And the evidence differs too: a packet capture shows addresses and ports, while a web server log shows which page was asked for. When you know which job, or **layer**, a problem lives at, you know which tool can see it, which control can stop it, and where the evidence will be.

This lesson gives you that map. Every other lesson in this module fills in one part of it.

## Before you start

This is the first lesson of the networking module, and it uses no earlier lesson's concepts, but you need these:

- Reading hexadecimal bytes, from [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1). You'll read a real packet in hex below.
- A Linux terminal: the WSL2 Ubuntu 24.04 terminal from Module 1 (set up in [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7)), or the Ubuntu lab guest. It already has `ip`, `curl` and `python3`. Apart from the one-time installs below, none of this lesson's Linux blocks needs `sudo`, and nothing outside the lesson folder changes, so you don't need a snapshot. The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026.
- `tcpdump`, the capture program every lesson in this module uses. The WSL2 Ubuntu 24.04 image doesn't include it. If `tcpdump --version` says the command isn't found, install it once with the command below; it needs `sudo` because it installs software:

**Linux**
```
# Install tcpdump
sudo apt install tcpdump
```

- On the Ubuntu lab guest only: this module's labs build their networks inside `unshare -r`, and Ubuntu 24.04 Desktop blocks that for ordinary users with an AppArmor restriction on unprivileged user namespaces, which [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6) describes. On the guest every lab line fails with `unshare: write failed /proc/self/uid_map: Operation not permitted`. Take a snapshot, then turn the restriction off until the next reboot with the command below. Don't put the setting in a file under `/etc/sysctl.d`: the restriction protects the guest from kernel exploits that abuse user namespaces, so leave it off only while you do the labs, and turn it back on with `=1` or a reboot when you finish. WSL2 doesn't apply this restriction, so skip this step there.

**Linux**
```
# Turn the user namespace restriction off (lab guest only)
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

- `tshark`, for one step that decodes the capture, is Wireshark's terminal program. If `tshark -v` says the command isn't found, install it once. If the installer asks whether non-superusers should be able to capture packets, answer No: this course only reads saved files with it. If you'd rather not install anything, skip the one `tshark` step; its output is shown in full, and your hand reading covers the same fields. The command below needs `sudo` and installs software, so run it in the lab guest, or in WSL2 if you're happy to add a package there:

**Linux**
```
# Install tshark
sudo apt install tshark
```

## What you'll be able to do

- Explain why network software is divided into layers and what each layer is responsible for.
- Name the seven OSI layers and the four TCP/IP layers, and match them to each other.
- Describe encapsulation and decapsulation, and name the unit of data at each layer.
- Identify the Ethernet, IP and TCP headers and the application data in a real captured frame.
- Place a common device, tool or attack at the layer where it works.

## Why networks use layers

### The problem

Sending a web page across a network means solving many problems at once. Something has to turn bits into electrical signals or light. Something has to decide which machine on a shared cable should receive them. Something has to find a path across several networks, put data back in order if it arrives scrambled, and tell a web browser apart from an email program on the same computer.

If one program did all of that, every new kind of cable would mean rewriting every web browser. The internet works because nobody has to: the jobs are split up, and each part only talks to the parts directly above and below it.

### What a protocol and a layer are

A **protocol** is an agreed set of rules for how two parties exchange data: what the messages look like, in what order they're sent and what each side does when one arrives. The Hypertext Transfer Protocol (HTTP), which carries web pages, is a protocol. So is the Internet Protocol (IP), which carries data between machines.

A **layer** is a group of protocols that solve one part of the communication problem and offer a service to the layer above. A layer uses the layer below without knowing how it works. A web browser asks for a page and doesn't care whether the data travels over Wi-Fi or fiber; the lower layers handle that.

The Internet's own requirements document for hosts, RFC 1122, calls this "protocol layering" and says it is "generally used as an organizing principle in implementing network software." It also warns that "strict layering is an imperfect model": real protocols do peek at each other's information. Treat layers as a map, not a law.

### Two maps: OSI and TCP/IP

You'll meet two layer models. Both are worth knowing, because people use the names of one while working with the other.

The **OSI model** (Open Systems Interconnection) is a seven-layer reference model published jointly by the International Organization for Standardization (ISO) and the International Electrotechnical Commission (IEC) as ISO/IEC 7498-1 and, identically, as ITU-T Recommendation X.200. It describes networking in general and is the source of phrases like "a layer 2 problem." From the bottom up:

| OSI layer | Name | Its job |
| --- | --- | --- |
| 7 | Application | Services the user's program uses, such as fetching a web page |
| 6 | Presentation | How data is represented: encoding, compression, encryption |
| 5 | Session | Setting up and managing a conversation between programs |
| 4 | Transport | End-to-end delivery between programs on two hosts |
| 3 | Network | Addressing hosts and moving data between networks |
| 2 | Data link | Moving data between machines on the same local link |
| 1 | Physical | Bits as signals on a cable, fiber or radio |

The **TCP/IP model** is the four-layer model the Internet's protocols were actually built on, described in RFC 1122 (1989). Its layers are, from the bottom: link, internet, transport and application.

| TCP/IP layer | Covers OSI layers | Example protocols |
| --- | --- | --- |
| Application | 5, 6 and 7 | HTTP, the Domain Name System (DNS), the Secure Shell (SSH) |
| Transport | 4 | Transmission Control Protocol (TCP), User Datagram Protocol (UDP) |
| Internet | 3 | IP |
| Link | 1 and 2 | Ethernet, Wi-Fi |

Notice the mismatch. TCP/IP folds OSI's top three layers into one, and its link layer covers both the physical signal and the local delivery. When someone says "layer 7," they mean the application, and when they say "layer 2," they mean local delivery such as Ethernet, whichever model is in front of them. The numbers come from OSI; the protocols you'll use come from TCP/IP.

### Where devices, tools and attacks sit

Placing things by layer is the practical payoff. This is an orientation only; each item has its own lesson later.

| Layer | Devices and tools that work here | Attacks that work here |
| --- | --- | --- |
| 7 Application | Web servers, web proxies, email filters | Phishing pages, injection into web forms |
| 4 Transport | Firewall rules on ports | Floods of half-open TCP connections |
| 3 Network (internet) | Routers | Forged source addresses |
| 2 Data link | Switches, Wi-Fi access points | Poisoning a local network's address table |
| 1 Physical | Cables, radios | Cutting a cable, jamming a radio |

The lesson for defenders: a control only sees the layers it works at. A router can drop traffic from a forged address range but can't read the phishing page inside an allowed connection. That's one reason defense in depth, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3), stacks controls at different layers.

### Worked example: placing Northstar's portal ticket

Go back to the ticket from the start of the lesson. Here are the facts the team collected, and how layer thinking sorts them.

1. **The scientist's laptop shows "connected" to Wi-Fi.** The link layer works between the laptop and the access point. It says nothing about anything beyond it.
2. **Ping to the portal server succeeds.** Ping uses a message carried directly by IP, so the internet layer works all the way to the server. It doesn't touch the transport or application layers.
3. **A browser shows "connection refused."** The browser asked to open a TCP connection to the web server program, and the server's machine answered "nothing is listening here." The transport layer reached the server, but no program accepted the connection.
4. **The web server log has no entries for the scientist's requests.** The application never saw them, which fits fact 3.

Conclusion: layers 1 to 3 work. The failure is at the transport layer on the server: the web server program isn't listening. The fix is on the portal team's side, and the evidence (facts 2 to 4 together) says so. Without the layer map, both teams could truthfully say "my part works" forever.

Notice the method: test from the bottom up, and let each result rule layers in or out. You'll use exactly this approach in this module's Mission.

### Check your understanding

1. Why does splitting network software into layers mean a new kind of cable doesn't require a new web browser?
2. A colleague calls a problem with a switch "a layer 2 issue." Which OSI layer is that, and which TCP/IP layer contains it?
3. A manager believes the firewall rule allowing the portal's web port will block phishing pages. Explain, using layers, why it won't and what would.

## Encapsulation and decapsulation

### The problem

If each layer only talks to its neighbors, how does information meant for one layer on the sender reach the same layer on the receiver? The web browser's request has to arrive at the web server, but in between it passes through every lower layer, twice, and through devices like routers that don't care about web pages at all.

### Wrapping and unwrapping

The answer is to wrap the data. Each layer on the sender takes what the layer above handed it, treats it as an opaque **payload** (the data being carried), and puts its own **header** in front: a small block of fields that the same layer on the receiver needs, such as addresses or a type code. This wrapping is called **encapsulation**.

On the receiver, each layer reads and removes its own header, then passes the remaining payload up. That unwrapping is **decapsulation**. Each layer only reads its own header, so the IP layer never has to understand HTTP, and the web server never has to understand Ethernet.

An analogy helps here. A letter goes into an envelope addressed to a person. The mailroom puts that envelope into a bag addressed to an office building. The truck carries bags between cities. At each stage, someone adds a wrapper with only the address they need, and at the other end each wrapper comes off in reverse order. The analogy breaks in one place: on a network, some wrappers are replaced on the way. A router strips the old link-layer header and adds a new one for the next link, as you're about to see.

The picture shows the lesson's own web request being wrapped, layer by layer, and what a router changes on the way.

![The 74-byte HTTP request gets a 32-byte TCP header to make a 106-byte segment, a 20-byte IP header to make a 126-byte packet, and a 14-byte Ethernet header to make a 140-byte frame. Below, the router takes the frame from link 1 (02:00:00:00:30:70 to 02:00:00:00:30:01, ttl 64), removes it, lowers the time-to-live and builds a new frame for link 2 (02:00:00:00:40:01 to 02:00:00:00:40:10, ttl 63).](assets/04-01-encapsulation.svg)

### Names for each unit

The block of data at each layer has a general name, the **protocol data unit (PDU)**, and a specific name per layer. RFC 1122 defines segment, packet, IP datagram and frame; "user datagram" comes from RFC 768, and "message" is common usage for application data (RFC 1122 itself uses message for any transport-layer unit):

| Layer | PDU name | What it is |
| --- | --- | --- |
| Application | Message (or data) | The application's own data, such as an HTTP request |
| Transport, TCP | **Segment** | A TCP header followed by application data |
| Transport, UDP | **Datagram** (a "user datagram") | A UDP header followed by application data |
| Internet | **Packet** | An IP header followed by a transport PDU; RFC 1122 also calls a whole one an IP datagram |
| Link | **Frame** | A link-layer header (and, for Ethernet, a trailer) around a packet |

People are often loose with these words and call everything a "packet." That's usually fine in conversation. In writing and in evidence notes, use the precise word: "the frame's destination address" and "the packet's destination address" are different fields.

### Worked example: one real request, layer by layer

To see encapsulation for real, you'll build a tiny version of Northstar's network in your terminal. **Network namespaces** are a Linux feature that gives a group of programs its own separate network stack, so one Linux machine can act as several hosts. Here you'll make three: a staff workstation `ws`, a router `rtr`, and the portal server `portal`, connected by virtual cables. You'll learn how namespaces isolate programs, and their security limits, in Module 24; here they're just lab equipment.

This block makes the lesson folder and a small folder holding the portal's one web page. The lab's web server serves only that folder, never your notes or captures:

**Linux**

```bash
# Make the lab folder (-p: no error if it exists, and create parents) and move into it
mkdir -p ~/m4lab/network-layers && cd ~/m4lab/network-layers
# Make the folder the portal's web server will serve
mkdir -p portal-www
# Write a one-line web page into portal-www/index.html (> creates or overwrites the file)
echo '<h1>Northstar research portal (lab copy)</h1>' > portal-www/index.html
```

This block creates the lab script `layers-lab.sh`. Paste it as one block: every line up to the closing `SH` is written into the file, not run yet. None of its commands use `sudo`, and it prints nothing when it works:

**Linux**

```bash
# Write every line up to SH into layers-lab.sh (quoted 'SH' = nothing inside is expanded); it builds the three namespaces ws, rtr, portal and wires them with two virtual cables
cat > layers-lab.sh <<'SH'
set -e
for n in ws rtr portal; do ip netns add $n; ip -n $n link set lo up; done
ip link add eth0 netns ws type veth peer name r30 netns rtr
ip link add r40 netns rtr type veth peer name eth0 netns portal
ip -n ws link set dev eth0 address 02:00:00:00:30:70
ip -n rtr link set dev r30 address 02:00:00:00:30:01
ip -n rtr link set dev r40 address 02:00:00:00:40:01
ip -n portal link set dev eth0 address 02:00:00:00:40:10
ip -n ws addr add 10.20.30.70/24 dev eth0
ip -n rtr addr add 10.20.30.1/24 dev r30
ip -n rtr addr add 10.20.40.1/24 dev r40
ip -n portal addr add 10.20.40.10/24 dev eth0
for l in "ws eth0" "rtr r30" "rtr r40" "portal eth0"; do set -- $l; ip -n $1 link set $2 up; done
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip -n ws route add default via 10.20.30.1
ip -n portal route add default via 10.20.40.1
SH
```

You met most of this syntax in [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9): the here-document that writes the file, the `for` loop, and `$n` standing for the current name. Two things are new.

- `set -e` makes the script stop at the first command that fails, so a typo can't leave you with half a network; and the quotes around `'SH'` stop the shell from filling in `$n` while it writes the file.
- `ip netns add` creates a namespace, and `ip -n NAME` runs one `ip` command inside namespace NAME; `link set lo up` switches on the namespace's loopback interface, its connection to itself.
- A veth pair is a virtual cable with a network card at each end: the first `ip link add` line makes the card `eth0` inside `ws` and puts its other end, `r30`, inside `rtr`.
- In the second loop each item holds two words, and `set -- $l` splits them into `$1` (the namespace) and `$2` (the card), so one line switches on all four cards.
- Last, `ip netns exec rtr` runs a command inside `rtr`, and `sysctl -qw net.ipv4.ip_forward=1` quietly (`-q`) writes (`-w`) a kernel setting that lets `rtr` pass packets between its two cards. That one setting is what makes it a router.

Don't worry about the address and route lines yet; [IP addressing and subnets](04-02_ip-addressing.md) (Lesson 4.2) and [Routing and translation](04-05_routing-and-nat.md) (Lesson 4.5) explain them. What matters is the shape: `ws` connects to `rtr` on one link, and `rtr` connects to `portal` on another. The four `address` lines give each virtual network card a fixed hardware address, such as `02:00:00:00:30:70` for the workstation. A hardware address is a number that identifies one network card on its local link; you'll often hear it called a MAC address, and *Local networks and switching* covers them. Virtual cards normally get random ones; fixing them means the hex you read below matches this page.

Next, the step itself. This block creates `fetch.sh`, which starts a small web server on `portal`, starts a capture on each end, fetches the page from `ws`, then stops the captures and the server:

**Linux**

```bash
# Write every line up to SH into fetch.sh: start a web server on portal, a capture on each end, fetch the page from ws, then stop everything
cat > fetch.sh <<'SH'
ip netns exec portal python3 -m http.server 80 --bind 10.20.40.10 --directory portal-www >server.log 2>&1 &
SRV=$!
ip netns exec ws tcpdump -Z root -i eth0 -w ws.pcap 2>tcpdump-ws.log &
CAP1=$!
ip netns exec portal tcpdump -Z root -i eth0 -w portal.pcap 2>tcpdump-portal.log &
CAP2=$!
sleep 1
ip netns exec ws curl -s --local-port 50000 http://10.20.40.10/
sleep 1
kill $CAP1 $CAP2 $SRV
wait
SH
```

Paste this block whole too; it only writes `fetch.sh`. `ip netns exec portal` runs the command after it inside `portal`, and the same goes for `ws`. `python3 -m http.server 80` starts Python's built-in web server on port 80; `--bind 10.20.40.10` makes it answer only on the portal's address, and `--directory portal-www` serves only that folder. The process IDs of the three background programs are saved in `SRV`, `CAP1` and `CAP2`. In the tcpdump lines, `-i eth0` picks the network card to listen on and `-w ws.pcap` writes the raw frames to a file instead of printing them. `sleep 1` waits a second so the server and captures are ready, `curl -s` fetches the page without a progress meter, `kill` sends each saved process ID a signal to stop ([Processes and services](../03_Linux_fundamentals/03-04_linux-services.md) (Lesson 3.4)), and `wait` pauses until all three have finished, so the capture files are complete when the script ends. `>server.log 2>&1` sends both normal output and error messages to `server.log`.

Two options need a word. `-Z root` stops tcpdump from switching to its own `tcpdump` user before it writes the file. That account exists, but its user ID has no mapping inside the lab's user namespace (only yours is mapped), so without `-Z root` the switch fails and so does the capture. `--local-port 50000` pins the workstation's source port so your hex matches the walk-through; normally the system picks a random one. The server's and the captures' status messages go to `.log` files, so the only thing printed is the page.

Now run both scripts inside a throwaway set of namespaces:

**Linux**

```bash
# Go back to the lab folder, where both scripts are
cd ~/m4lab/network-layers
# In a throwaway user (-r), network (-n) and mount (-m) namespace, cover /run with an empty tmpfs, build the lab, then run the fetch; it all disappears when it ends
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash layers-lab.sh && bash fetch.sh'
```

```text
<h1>Northstar research portal (lab copy)</h1>
```

That's the portal's page, fetched across the router.

Network namespaces normally need root, and this line gets around that safely. `unshare -r` starts a private user namespace where you're "root", but only inside it; outside, the commands still run as you, with no extra rights. `-n` and `-m` give it its own network and its own mounts, and `--propagation private` keeps any mount made inside from reaching your real system. `bash -c '...'` runs the quoted commands in a shell inside all that, and `&&` runs each command only if the one before it succeeded. `mount -t tmpfs none /run` lays an empty in-memory folder over `/run`, which gives `ip netns` somewhere to keep the names `ws`, `rtr` and `portal` without touching your real `/run`.

When the command ends, the namespaces, the virtual cables and the web server all disappear, so there's nothing to clean up, and you can run the block again; rebuilding takes well under a second. The captures, `ws.pcap` and `portal.pcap`, stay in the lesson folder, owned by you.

(On the Ubuntu lab guest this line fails with "Operation not permitted" until you turn off the user namespace restriction with the `sysctl` step in Before you start. On any other native Ubuntu 24.04 install, use the WSL2 terminal rather than switching that protection off.)

Now read the frame that carried the web request, as captured on the workstation's link. Reading a saved capture needs no special rights, so this runs as you, outside any namespace. In the command, `-r ws.pcap` reads the saved file, `-nn` shows addresses and ports as numbers rather than names, `-c 1` stops after the first frame that matches the filter, `-e` prints link-layer addresses, `-XX` prints the whole frame in hexadecimal, and `2>/dev/null` hides tcpdump's "reading from file" note:

**Linux**

```bash
# Read the saved capture (-r): first frame (-c 1) with the push flag set; -nn numbers not names, -e link addresses, -XX whole frame in hex; hide the "reading from file" note
tcpdump -nn -e -XX -r ws.pcap -c 1 'tcp[tcpflags] & tcp-push != 0' 2>/dev/null
```

```text
05:40:22.004996 02:00:00:00:30:70 > 02:00:00:00:30:01, ethertype IPv4 (0x0800), length 140: 10.20.30.70.50000 > 10.20.40.10.80: Flags [P.], seq 1747639906:1747639980, ack 928199107, win 63, options [nop,nop,TS val 1038019878 ecr 887517084], length 74: HTTP: GET / HTTP/1.1
	0x0000:  0200 0000 3001 0200 0000 3070 0800 4500  ....0.....0p..E.
	0x0010:  007e b07a 4000 4006 2f88 0a14 1e46 0a14  .~.z@.@./....F..
	0x0020:  280a c350 0050 682a de62 3753 31c3 8018  (..P.Ph*.b7S1...
	0x0030:  003f 5ae8 0000 0101 080a 3dde ed26 34e6  .?Z.......=..&4.
	0x0040:  6f9c 4745 5420 2f20 4854 5450 2f31 2e31  o.GET./.HTTP/1.1
	0x0050:  0d0a 486f 7374 3a20 3130 2e32 302e 3430  ..Host:.10.20.40
	0x0060:  2e31 300d 0a55 7365 722d 4167 656e 743a  .10..User-Agent:
	0x0070:  2063 7572 6c2f 382e 352e 300d 0a41 6363  .curl/8.5.0..Acc
	0x0080:  6570 743a 202a 2f2a 0d0a 0d0a            ept:.*/*....
```

The filter `'tcp[tcpflags] & tcp-push != 0'` keeps only TCP frames with the push flag set, a flag a sender sets on segments carrying data it wants handed to the receiving program straight away; here the first such frame is the web request. *TCP, UDP and ports* covers flags and *Capturing and reading packets* covers filters. Your timestamps, sequence numbers and a few header bytes (the IP identification and the checksums) change from run to run; the addresses, ports and lengths should match the walk-through. Read the frame from the outside in, the order decapsulation works:

1. **Link layer: the Ethernet header (14 bytes).** The first six bytes, `0200 0000 3001`, are the destination hardware address: the router's port on this link. The next six, `0200 0000 3070`, are the source: the workstation. The summary line shows the same two as `02:00:00:00:30:70 > 02:00:00:00:30:01`. Then `0800` is the type field, a code that tells the receiver which protocol the payload belongs to: `0800` means an IPv4 packet. The frame is 140 bytes long. (On a real network the Ethernet trailer, a 4-byte checksum, is checked and removed by the network card, so captures don't show it; a virtual cable doesn't add one at all.)
2. **Internet layer: the IP header (20 bytes).** It starts at `4500`. The `4` means IP version 4 and the `5` means a header of five 4-byte words, so 20 bytes. Next, `007e` is the packet's total length: 126 bytes, which is the 140-byte frame minus the 14-byte Ethernet header. Skip the next four bytes, `b07a 4000` (an identification number, then flags and a fragment offset).

    In `4006`, `40` is the time-to-live (hex 40 is 64) and `06` says the payload is TCP. The time-to-live is a counter that each router lowers by one; a packet is thrown away when it reaches zero, so a packet caught in a loop can't circle forever. *Routing and translation* covers it.

    After `2f88`, the header checksum (a number worked out from the header so the receiver can detect damage), the last eight header bytes are the addresses. An IPv4 address is four bytes written as four decimal numbers with dots between them, so convert each byte on its own: `0a 14 1e 46` is 10, 20, 30 and 70, so `0a14 1e46` is 10.20.30.70, and `0a14 280a` is 10.20.40.10. *IP addressing and subnets* covers addresses properly.
3. **Transport layer: the TCP header (32 bytes here).** It starts at `c350`, the source port 50000, then `0050`, destination port 80, the usual web port. A port is a number that tells the receiving host which program should get the data; *TCP, UDP and ports* covers ports. Next come two 4-byte numbers, `682a de62` and `3753 31c3`, the sequence and acknowledgment numbers (also *TCP, UDP and ports*). In `8018`, the first hex digit, `8`, is the data offset: the header is eight 4-byte words, so 32 bytes. The rest of `8018` holds reserved bits and the flags.
4. **Application layer: the HTTP message (74 bytes).** At `4745 5420` the bytes become readable text: `GET / HTTP/1.1`, then a `Host:` line and more. Check the arithmetic: 126 bytes of packet minus 20 of IP header minus 32 of TCP header leaves 74, and tcpdump agrees: `length 74: HTTP: GET / HTTP/1.1`.

Now compare the same request as it arrived at the portal, captured on the other link:

**Linux**

```bash
# Same request as the portal's link caught it: summary line only, with link-layer addresses (-e)
tcpdump -nn -e -r portal.pcap -c 1 'tcp[tcpflags] & tcp-push != 0' 2>/dev/null
```

```text
05:40:22.004999 02:00:00:00:40:01 > 02:00:00:00:40:10, ethertype IPv4 (0x0800), length 140: 10.20.30.70.50000 > 10.20.40.10.80: Flags [P.], seq 1747639906:1747639980, ack 928199107, win 63, options [nop,nop,TS val 1038019878 ecr 887517084], length 74: HTTP: GET / HTTP/1.1
```

The IP addresses, ports and HTTP request are identical. The Ethernet addresses are completely different: `02:00:00:00:40:01 > 02:00:00:00:40:10`, the router's portal-side port sending to the portal. The router decapsulated the frame up to the internet layer, decided where the packet should go, and encapsulated it in a fresh frame for the next link. It also counted the time-to-live down by one, which `-v` shows:

**Linux**

```bash
# Request on the workstation's link, -v adds the IP header details (time-to-live 64 here)
tcpdump -nn -v -r ws.pcap -c 1 'tcp[tcpflags] & tcp-push != 0' 2>/dev/null
# Same request on the portal's link (time-to-live one lower, after the router)
tcpdump -nn -v -r portal.pcap -c 1 'tcp[tcpflags] & tcp-push != 0' 2>/dev/null
```

```text
05:40:22.004996 IP (tos 0x0, ttl 64, id 45178, offset 0, flags [DF], proto TCP (6), length 126)
    10.20.30.70.50000 > 10.20.40.10.80: Flags [P.], cksum 0x5ae8 (incorrect -> 0x9430), seq 1747639906:1747639980, ack 928199107, win 63, options [nop,nop,TS val 1038019878 ecr 887517084], length 74: HTTP, length: 74
	GET / HTTP/1.1
	Host: 10.20.40.10
	User-Agent: curl/8.5.0
	Accept: */*
	
05:40:22.004999 IP (tos 0x0, ttl 63, id 45178, offset 0, flags [DF], proto TCP (6), length 126)
    10.20.30.70.50000 > 10.20.40.10.80: Flags [P.], cksum 0x5ae8 (incorrect -> 0x9430), seq 1747639906:1747639980, ack 928199107, win 63, options [nop,nop,TS val 1038019878 ecr 887517084], length 74: HTTP, length: 74
	GET / HTTP/1.1
	Host: 10.20.40.10
	User-Agent: curl/8.5.0
	Accept: */*
	
```

The first line of each result is the IP header: the time-to-live is 64 as the packet leaves the workstation and 63 when it reaches the portal. (The "cksum incorrect" note is expected here. Linux leaves the TCP checksum to be finished by network hardware, and a virtual cable passes the packet on with it unfinished; the tcpdump manual warns that checksums are flagged as bad in this situation, under its `-K` option. It does not mean the data was damaged.) This one observation explains a lot of security practice. Link-layer addresses only mean something on one link, so they're evidence about the local network only. IP addresses survive the whole trip, so they're what remote logs record. And a router never needed to read the HTTP request to deliver it, which is exactly why a device that works at the internet layer can't judge the content.

A protocol analyzer does this reading for you. `tshark` decodes every header it recognizes. `-Y` picks frames with a display filter (here, the HTTP request), `-V` prints the full decode, and `grep -E '^[A-Z]'` keeps only lines that start with a capital letter, which are the summary line each layer starts with. `sed 's/^Frame [0-9]*/Frame N/'` swaps (`s/old/new/`) the frame number for `N`. The second command is a `for` loop that runs once with `$f` set to `ws.pcap` and once with `portal.pcap`; `-T fields` prints only the fields named by each `-e`, and `-E separator=/s` puts a single space between them:

**Linux**

```bash
# Full decode (-V) of the HTTP request frame (-Y display filter); keep only lines starting with a capital (one summary per layer) and replace the frame number with N
tshark -r ws.pcap -Y 'http.request' -V | grep -E '^[A-Z]' | sed 's/^Frame [0-9]*/Frame N/'
# For each capture, print only the named fields (-T fields, each -e) of the request frame, space-separated (-E separator=/s)
for f in ws.pcap portal.pcap; do tshark -r $f -Y 'http.request' -T fields -E separator=/s -e frame.protocols -e eth.src -e eth.dst -e ip.src -e ip.dst -e ip.ttl; done
```

```text
Frame N: 140 bytes on wire (1120 bits), 140 bytes captured (1120 bits)
Ethernet II, Src: 02:00:00:00:30:70 (02:00:00:00:30:70), Dst: 02:00:00:00:30:01 (02:00:00:00:30:01)
Internet Protocol Version 4, Src: 10.20.30.70, Dst: 10.20.40.10
Transmission Control Protocol, Src Port: 50000, Dst Port: 80, Seq: 1, Ack: 1, Len: 74
Hypertext Transfer Protocol
eth:ethertype:ip:tcp:http 02:00:00:00:30:70 02:00:00:00:30:01 10.20.30.70 10.20.40.10 64
eth:ethertype:ip:tcp:http 02:00:00:00:40:01 02:00:00:00:40:10 10.20.30.70 10.20.40.10 63
```

The first five lines are the four layers you just read by hand, outermost first, under a line for the frame as a whole (`N` is the frame's position in the file, which changes with background traffic). `Seq: 1, Ack: 1` are relative numbers, counted from the start of the connection. The last two lines put the whole example in one view: `eth:ethertype:ip:tcp:http` is the encapsulation order, the hardware addresses differ on each link, the IP addresses don't, and the time-to-live dropped from 64 to 63 at the router. Reading the hex once shows there is nothing hidden in the tool; after that, let the tool do the reading.

### Check your understanding

4. On the receiving host, in what order are the Ethernet, IP and TCP headers removed, and why that order?
5. Explain to a classmate which addresses in a packet change as it crosses two routers and which stay the same, and why.
6. In the worked example, the frame was 140 bytes and the HTTP request was 74 bytes. Where did the other 66 bytes go?

## Common mistakes

**Treating "the network" as one thing.** "Ping works, so the network is fine" checks the internet layer only. Test layer by layer from the bottom up and say which layers your evidence covers.

**Mixing up the two models' layer counts.** TCP/IP has four layers and OSI has seven. "Layer 3" always means the OSI network layer, which is TCP/IP's internet layer, even in a conversation about TCP/IP. Say the name ("the network layer") when there's any doubt.

**Calling every unit a packet in evidence notes.** In a report, "the source address of the packet" and "the source address of the frame" point to different fields with different meanings. Use frame, packet, segment and datagram precisely when it matters.

**Expecting a device to see layers above its own.** A router works with IP headers; it doesn't read web pages. Choose controls that work at the layer of the threat, and stack them, rather than assuming one device sees everything.

**Treating the models as strict rules.** RFC 1122 itself calls strict layering imperfect, and real protocols cross layers. Use the models to organize your thinking, not to win arguments about where a protocol "really" belongs.

## Try it

This takes about 30 minutes, in the WSL2 Ubuntu 24.04 terminal from Module 1 (or the Ubuntu lab guest), with no `sudo` and no installs. It reads `ws.pcap` and `portal.pcap`, the two captures you made in the worked example "One real request, layer by layer", so do that example first.

**Part 1: Check that the captures are there.**

Purpose: every later part reads these two files.

Do:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/network-layers
# Check both capture files exist
ls ws.pcap portal.pcap
```

```text
portal.pcap  ws.pcap
```

Expected: both file names print, with no error.

If it differs: if `ls` says "No such file or directory", go back to the worked example and run its blocks again in order, from `mkdir` to the `unshare` line. That rebuilds the lab and makes fresh captures. Your timestamps, sequence numbers, identification and checksums will then differ from this page, but every field this Try it asks for stays the same.

**Part 2: Print a frame you haven't read.**

Purpose: get the portal server's reply to the request, as `portal.pcap` caught it on the portal's link.

Do: run the block below. The filter adds `tcp src port 80 and`, which keeps only frames sent from port 80, so only the server's replies. The `|` passes tcpdump's output to `sed -n '1,6p'`, which prints (`p`) lines 1 to 6 and, because of `-n`, nothing else: the summary line and the first five rows of hex, which is all you need.

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/network-layers
# First server reply (from port 80, push flag set) on the portal's link in hex; sed -n '1,6p' prints only lines 1 to 6
tcpdump -nn -e -XX -r portal.pcap -c 1 'tcp src port 80 and tcp[tcpflags] & tcp-push != 0' 2>/dev/null | sed -n '1,6p'
```

```text
05:40:22.008377 02:00:00:00:40:10 > 02:00:00:00:40:01, ethertype IPv4 (0x0800), length 251: 10.20.40.10.80 > 10.20.30.70.50000: Flags [P.], seq 928199107:928199292, ack 1747639980, win 64, options [nop,nop,TS val 887517088 ecr 1038019878], length 185: HTTP: HTTP/1.0 200 OK
	0x0000:  0200 0000 4001 0200 0000 4010 0800 4500  ....@.....@...E.
	0x0010:  00ed d528 4000 4006 0a6b 0a14 280a 0a14  ...(@.@..k..(...
	0x0020:  1e46 0050 c350 3753 31c3 682a deac 8018  .F.P.P7S1.h*....
	0x0030:  0040 5b57 0000 0101 080a 34e6 6fa0 3dde  .@[W......4.o.=.
	0x0040:  ed26 4854 5450 2f31 2e30 2032 3030 204f  .&HTTP/1.0.200.O
```

Expected: one summary line ending `HTTP: HTTP/1.0 200 OK`, then five hex rows labeled `0x0000` to `0x0040`. Your timestamp and sequence numbers may differ from this page.

If it differs: no output at all means the filter matched nothing, usually because `portal.pcap` is missing or from a failed run; go back to Part 1. If you see more than six lines, check that `| sed -n '1,6p'` is on the end of the command.

**Part 3: Decode the headers by hand.**

Purpose: find each layer's header in a real frame, the way the worked example did.

Do: without looking at the summary line, find each of these from the hex alone and write them in your notes:

1. The destination and source hardware addresses, and the Ethernet type.
2. The IP version, the IP header length in bytes, the packet's total length, the time-to-live and the transport protocol.
3. The source and destination IP addresses, converted to dotted decimal.
4. The source and destination ports, and the TCP header length in bytes.
5. The size of the HTTP data, worked out from your numbers, and its first readable words.

Expected: you have a value for every item. Your total length plus 14 equals the frame `length` in the summary line, and your HTTP data size equals the `length` after the ports.

If it differs: recount bytes. Each group of four hex digits is two bytes, and the IP header starts right after `0800`, once the first 14 bytes are done. A common slip is reading the time-to-live from `4000` instead of `4006`.

**Part 4: Predict, then check, the other link.**

Purpose: see which fields the router changed and which it left alone.

Do: first write one sentence: which of the fields from Part 3 would be the same if you captured this reply on the workstation's link instead, and which would be different? Then print the reply's first two lines from each capture. `-v` adds the IP header details, including the time-to-live:

**Linux**

```bash
# First two lines of the server's reply as caught on the portal's link (-v: IP details incl. time-to-live)
tcpdump -nn -e -v -r portal.pcap -c 1 'tcp src port 80 and tcp[tcpflags] & tcp-push != 0' 2>/dev/null | sed -n '1,2p'
# Same reply as caught on the workstation's link, after the router
tcpdump -nn -e -v -r ws.pcap -c 1 'tcp src port 80 and tcp[tcpflags] & tcp-push != 0' 2>/dev/null | sed -n '1,2p'
```

```text
18:28:01.527740 02:00:00:00:40:10 > 02:00:00:00:40:01, ethertype IPv4 (0x0800), length 251: (tos 0x0, ttl 64, id 48259, offset 0, flags [DF], proto TCP (6), length 237)
    10.20.40.10.80 > 10.20.30.70.50000: Flags [P.], cksum 0x5b57 (incorrect -> 0xa0d9), seq 34564605:34564790, ack 1438784499, win 64, options [nop,nop,TS val 731668784 ecr 2552300192], length 185: HTTP, length: 185
18:28:01.527753 02:00:00:00:30:01 > 02:00:00:00:30:70, ethertype IPv4 (0x0800), length 251: (tos 0x0, ttl 63, id 48259, offset 0, flags [DF], proto TCP (6), length 237)
    10.20.40.10.80 > 10.20.30.70.50000: Flags [P.], cksum 0x5b57 (incorrect -> 0xa0d9), seq 34564605:34564790, ack 1438784499, win 64, options [nop,nop,TS val 731668784 ecr 2552300192], length 185: HTTP, length: 185
```

Expected: the `portal.pcap` result shows `02:00:00:00:40:10 > 02:00:00:00:40:01` and `ttl 64`; the `ws.pcap` result shows `02:00:00:00:30:01 > 02:00:00:00:30:70` and `ttl 63`. The IP addresses, ports and lengths are the same in both. The course took this output from a later run of the lab than Part 3's, so its times and sequence numbers don't match Part 3's; in your own files they do.

If it differs: if one command prints nothing, that capture is missing or empty; go back to Part 1. If your sentence didn't match, reread the paragraph after the two `-v` captures in the worked example.

**Part 5: Place things by layer.**

Purpose: practice the two models and placing devices and attacks, with no commands.

Do: from memory, write the seven OSI layers from the bottom up, and next to each the TCP/IP layer it falls into. Then give the OSI layer number and name where each of these works: (a) a switch; (b) a flood of half-open TCP connections; (c) a rule that blocks all traffic to port 23; (d) a web filter that blocks a phishing page; (e) a router dropping packets from a forged source address range; (f) a jammed Wi-Fi radio. Finish with one sentence on why (e) can't do the job of (d).

Expected: every item placed, and your list matches the two tables in "Two maps: OSI and TCP/IP".

If it differs: reread "Where devices, tools and attacks sit". The usual slip is mixing up the two models' numbers: layer numbers always come from OSI.

**Part 6: Hack The Box Academy's Network Foundations module (optional, online)**

Purpose: a second, longer walk through the same layers with a skills assessment at the end, written by people who test networks for a living.

**Before you do it:** a free HTB Academy account. HTB's help article "Introduction to HTB Academy" (dated October 30, 2026) says Tier 0 modules cost no Cubes and that every new account starts with 200 free Cubes; Cubes are the Academy's own points, not money. The module's preview page shows it as Fundamental. If the module asks for Cubes, your free starting Cubes cover it; never buy Cubes for this course.

Do:

1. Open `https://academy.hackthebox.com/course/preview/network-foundations`, sign up or log in, and unlock the module.
2. Work through its sections from Introduction to Networks to Data Flow Example, answering each section's questions.
3. Do the Skills Assessment.
4. Pick one section the module explains differently from this lesson (for example, where it puts DNS or NAT) and write two sentences comparing the two.

Expected: the module shows every section and the Skills Assessment complete, and you have your comparison.

If it differs: if the module asks you to pay money, or more Cubes than your free balance, stop and tell the course maintainers through the course's repository; the free OSI and TCP/IP practice in this lesson's earlier Parts covers the same ground.

## Summary

- Network software is split into **layers**; each solves one part of the problem and offers a service to the layer above.
- The seven-layer OSI model supplies the layer numbers people use; the four-layer TCP/IP model (link, internet, transport, application) is what the Internet's protocols are built on.
- On the way down, each layer adds its own header (**encapsulation**); on the way up, each layer removes it (**decapsulation**).
- The units are the frame (link), packet (internet), segment or datagram (transport) and message (application).
- Routers replace the link-layer header at every hop, while IP addresses and everything above stay the same end to end.
- A protocol analyzer such as tshark decodes the same layers for you; reading one frame by hand shows what it is doing.
- A device, control or log only sees the layers it works at; pick controls and evidence sources by layer, and test problems from the bottom up.

### Key terms

- **Layer:** A group of protocols that solve one part of the communication problem and offer a service to the layer above.
- **Protocol:** An agreed set of rules for how two parties exchange data.
- **OSI model:** The seven-layer Open Systems Interconnection reference model (ISO/IEC 7498-1, ITU-T X.200).
- **TCP/IP model:** The four-layer model of the Internet protocol suite: link, internet, transport and application.
- **Payload:** The data a layer carries on behalf of the layer above it.
- **Header:** A block of fields a layer adds in front of its payload for the same layer on the receiver.
- **Encapsulation:** Wrapping a payload in a layer's header on the way down the layers.
- **Decapsulation:** Reading and removing a layer's header on the way up the layers.
- **Protocol data unit (PDU):** The block of data handled at one layer.
- **Frame:** The link-layer PDU: a link-layer header around a packet.
- **Packet:** The internet-layer PDU: an IP header followed by a transport PDU.
- **Segment:** The TCP PDU: a TCP header followed by application data.
- **Datagram:** The UDP PDU (a user datagram); RFC 1122 also calls a whole IP packet an IP datagram.
- **Network namespaces:** A Linux feature that gives a group of programs its own separate network stack, used here to simulate several hosts on one machine.

## Check your answers

1. **Because each layer only depends on the service of the layer below, not on how it works.** The browser asks the transport layer to deliver data; only the link layer has to know about the new cable.
2. **OSI layer 2, the data link layer.** In the TCP/IP model it sits inside the link layer, which covers OSI layers 1 and 2.
3. **No.** The firewall rule works at the transport layer: it decides which ports may be reached. The phishing page is application-layer content inside an allowed connection, which the rule never examines. You need a control that works at the application layer, such as an email or web filter.
4. **Ethernet first, then IP, then TCP.** Decapsulation is the reverse of encapsulation: the outermost header, added last by the sender, is read and removed first by the receiver.
5. **The link-layer (Ethernet) addresses change at every router**, because each router builds a new frame for the next link. The IP addresses, ports and application data stay the same. (Address translation, covered in *Routing and translation*, is an exception you'll meet later.)
6. **Into headers: 14 bytes of Ethernet, 20 of IP and 32 of TCP**, which add up to 66. Each layer's header was wrapped around the HTTP request on the way down.

**Try it answers.**

Part 1. Both names print, `portal.pcap` and `ws.pcap`, and nothing else. Part 2 is checked by its Expected line.

Part 3.

1. Destination `0200 0000 4001`, which is `02:00:00:00:40:01` (the router's portal-side port); source `0200 0000 4010`, which is `02:00:00:00:40:10` (the portal); type `0800`, which is IPv4.
2. Version 4; header length 5 words, so 20 bytes; total length `00ed`, which is 237 bytes; time-to-live `40`, which is 64; protocol `06`, which is TCP.
3. Source `0a14 280a` is 10.20.40.10 and destination `0a14 1e46` is 10.20.30.70.
4. Source port `0050`, which is 80; destination port `c350`, which is 50000; TCP header length 8 words (the `8` in `8018`), so 32 bytes.
5. 237 minus 20 minus 32 leaves 185 bytes of HTTP data, and it starts `HTTP/1.0 200 O` (the line continues as `OK`). The summary line agrees: `length 185` after the ports. Its frame `length 251` is the total length, 237, plus the 14-byte Ethernet header.

Part 4. A strong sentence: on the workstation's link, the Ethernet addresses would be different (the router would have built a new frame) and the time-to-live would be one lower, while the IP addresses, ports and HTTP data would be the same.

Part 5. Bottom up: 1 Physical and 2 Data link (TCP/IP link), 3 Network (internet), 4 Transport (transport), 5 Session, 6 Presentation and 7 Application (all three in TCP/IP application). (a) 2, data link. (b) 4, transport. (c) 4, transport, because it acts on a port; such rules usually check IP addresses at layer 3 as well. (d) 7, application. (e) 3, network. (f) 1, physical. A strong sentence: the router only reads IP headers, and the phishing page is application data inside a connection it allows, so it never looks at the page.

**Part 6.** HTB checks the section answers. A good comparison names the layer each source gives the protocol and says why both can be right: models are teaching tools, and a protocol such as DNS (an application protocol that runs over UDP or TCP) is placed by what it does, not by a rule.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- IETF, [RFC 1122: Requirements for Internet Hosts, Communication Layers](https://www.rfc-editor.org/rfc/rfc1122) (1989): the four TCP/IP layers (section 1.1.3), layering as an organizing principle and "strict layering is an imperfect model" (section 1.3.1), and the definitions of frame, packet, segment and IP datagram (section 1.3.3; RFC 1122 defines message as a transport-layer unit, and "user datagram" is RFC 768's term).
- ITU-T, [Recommendation X.200: Open Systems Interconnection, Basic Reference Model](https://www.itu.int/rec/T-REC-X.200-199407-I/en) (July 1994, in force, free PDF): the seven OSI layers; its Foreword says "The identical text is also published as ISO/IEC International Standard 7498-1."
- IETF, [RFC 791: Internet Protocol](https://www.rfc-editor.org/rfc/rfc791) (1981): IPv4 header fields (version, header length, total length, time to live, protocol, addresses).
- IETF, [RFC 9293: Transmission Control Protocol](https://www.rfc-editor.org/rfc/rfc9293) (2022): the TCP header, including ports and the data offset field; and [RFC 768: User Datagram Protocol](https://www.rfc-editor.org/rfc/rfc768) (1980).
- IANA, [Protocol Numbers](https://www.iana.org/assignments/protocol-numbers/) (TCP is 6) and [IEEE 802 Numbers](https://www.iana.org/assignments/ieee-802-numbers/) (EtherType 0x0800 is IPv4).
- Wireshark Foundation, [tshark(1) manual page](https://www.wireshark.org/docs/man-pages/tshark.html): the `-r`, `-Y`, `-V`, `-T fields`, `-e` and `-E` options. Accessed November 12, 2026; the lab used tshark 4.2.2 from Ubuntu 24.04.
- tcpdump, [tcpdump(1) manual page](https://www.tcpdump.org/manpages/tcpdump.1.html): the `-e`, `-XX`, `-v`, `-n`, `-i`, `-r`, `-c`, `-w`, `-Z` and `-K` options; and [pcap-filter(7)](https://www.tcpdump.org/manpages/pcap-filter.7.html): `tcp[tcpflags]`, `tcp-push` and `tcp src port`. Linux `ip-netns(8)` manual page: [man7.org](https://man7.org/linux/man-pages/man8/ip-netns.8.html).
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html) (opened November 8, 2026): `-r` maps your user to root in a new user namespace; `-n` and `-m` create new network and mount namespaces; `--propagation private` keeps mounts made inside from reaching your system. This is the lesson's rootless lab route.
- man7.org, [ip(8)](https://man7.org/linux/man-pages/man8/ip.8.html) (`-n` switches `ip` into a named namespace), [ip-link(8)](https://man7.org/linux/man-pages/man8/ip-link.8.html) (veth pairs and `peer name`), [sysctl(8)](https://man7.org/linux/man-pages/man8/sysctl.8.html) (`-q` and `-w`) and [setuid(2)](https://man7.org/linux/man-pages/man2/setuid.2.html) (switching to a user ID that isn't valid in the user namespace fails, which is why the lab needs `-Z root`).
- GNU, Bash Reference Manual: [Redirections](https://www.gnu.org/software/bash/manual/html_node/Redirections.html) (here-documents, `>` and `2>&1`), [Lists of Commands](https://www.gnu.org/software/bash/manual/html_node/Lists.html) (`&` and `&&`), [The Set Builtin](https://www.gnu.org/software/bash/manual/html_node/The-Set-Builtin.html) (`set -e` and `set --`) and [Job Control Builtins](https://www.gnu.org/software/bash/manual/html_node/Job-Control-Builtins.html) (`wait`).
- Launchpad, [Bug 2046477: Enable unprivileged user namespace restrictions by default](https://bugs.launchpad.net/bugs/2046477): why `unshare -r` fails on a native Ubuntu 24.04 install. On the course's Ubuntu 24.04.5 Desktop lab guest, on November 12, 2026, `unshare -rnm` failed with `write failed /proc/self/uid_map: Operation not permitted` and worked after the `sysctl` line above.
- openwall oss-security list, [Ubuntu 24.04 unprivileged user namespace restrictions](https://openwall.com/lists/oss-security/2024/04/19/4) (April 19, 2024): `kernel.apparmor_restrict_unprivileged_userns=0` turns the restriction off until reboot and gives up its protection against kernel exploits.
- Canonical, [Ubuntu WSL noble image manifest](https://cloud-images.ubuntu.com/wsl/releases/noble/current/ubuntu-noble-wsl-amd64-wsl.manifest): the WSL image's package list has `iproute2`, `curl` and `python3` but no `tcpdump`, accessed November 12, 2026.
- Further reading: [RFC 3439: Some Internet Architectural Guidelines and Philosophy](https://www.rfc-editor.org/rfc/rfc3439), section 3, "Layering Considered Harmful," for why real protocols bend the layer model.
- Hack The Box, [Introduction to HTB Academy](https://help.hackthebox.com/en/articles/12256202-introduction-to-htb-academy) (dated October 30, 2026: Tier 0 modules cost no Cubes; new accounts start with 200 free Cubes) and the [Network Foundations module preview](https://academy.hackthebox.com/course/preview/network-foundations) (Fundamental, 12 sections ending in a Skills Assessment), read December 14, 2026. Used by Try it Part 6 (optional).

---

[Module 4 overview](00_Module_overview.md)

Next: [IP addressing and subnets](04-02_ip-addressing.md) (Lesson 4.2)

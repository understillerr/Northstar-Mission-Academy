# Lesson 4.6: Capturing and reading packets

Module 4: How data moves · about 130 minutes · status: reviewed · facts checked 2026-11-15

## Why this matters

At 09:10 on a Monday, a Northstar scientist files a ticket: "The research portal is down." Ten minutes later, the portal's administrator replies: "The portal is fine. The server log shows no errors." Both of them are telling the truth as they see it, and neither of them knows what actually happened on the wire between the scientist's workstation and the server.

Packets settle arguments like this one. A log records what one program decided to write down. A packet capture records what was actually sent and received. If the workstation sent a connection request and the server answered with a refusal, the capture shows it. If the request never left the workstation, the capture shows that too.

That's why defenders treat captures as ground truth. Security teams use them to confirm or refute what logs claim, to see exactly what an attacker's tool sent, and to prove that sensitive data did or didn't cross the network. The same property makes captures dangerous: anything sent unencrypted, including passwords and research data, is readable in a capture.

## Before you start

This lesson uses ideas from earlier lessons:

- TCP opens a connection with a three-way handshake (SYN, SYN-ACK, ACK) and delivers data to a port, from [TCP, UDP and ports](04-04_tcp-udp.md) (Lesson 4.4).
- Each layer wraps the layer above it, so one captured frame holds Ethernet, IP and TCP headers around the data, from [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1).
- Addresses like 10.20.30.70/24, and which addresses share a subnet, from [IP addressing and subnets](04-02_ip-addressing.md) (Lesson 4.2).
- A Linux terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). Apart from the one install below, no block needs `sudo` or a snapshot: nothing outside the lesson folder changes. The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026.
On the Ubuntu lab guest, first turn off Ubuntu's user namespace restriction for the session, as [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this.
- `tracepath`, for one troubleshooting step, is in the `iputils-tracepath` package, which WSL2 Ubuntu 24.04 doesn't include. If `tracepath -V` says the command isn't found, install it once with the command below (this one step needs `sudo`). It adds one small program and starts nothing at boot.

**Linux**
```
# Install tracepath
sudo apt install iputils-tracepath
```

- `tshark`, Wireshark's terminal program, for one step; its install line is in [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1).

## What you'll be able to do

- Capture packets with `tcpdump`, save them to a file and read the file back, using capture filters to keep only what you need.
- Explain how capture filters and Wireshark display filters differ, and choose the right one.
- Read a TCP handshake and an unencrypted HTTP request field by field in `tcpdump` output.
- Troubleshoot a failed connection layer by layer with `ip`, `ping`, `tracepath` and `ss`, and confirm the cause with a capture.
- Draw a simple network diagram that records what you found.

## Capturing packets with tcpdump and Wireshark

### The problem

Network traffic is invisible. Commands like `curl` tell you whether a request worked, but not what was sent, what came back, or where it went wrong. To see the traffic itself, you need a tool that copies every packet passing through a network interface and shows it to you.

### What a packet capture is

A **packet capture** is a recording of the packets that crossed a network interface, copied as they passed, with a timestamp for each one. The tool doesn't change the traffic. It watches and records.

Two free tools do almost all capture work:

- **tcpdump** is a command-line capture tool for Linux and other Unix-like systems. It prints a one-line summary of each packet, and it can save packets to a file.
- **Wireshark** is a free graphical capture and analysis tool for Linux, Windows and macOS. It decodes every field of every protocol and lets you click through them.

`tcpdump -w` saves captures in the **pcap file** format: a standard file format for stored packets, read by `tcpdump -r`, Wireshark and most other network tools. Wireshark saves in a newer format, pcapng, by default, and can also save as pcap. A capture you take with `tcpdump` on a server can be opened later in Wireshark on your laptop.

Capturing from a live interface usually needs administrator rights, because it lets you see other programs' traffic. The tcpdump manual says reading packets from a network interface "may require that you have special privileges." Reading a saved pcap file needs no special rights at all.

### Where you capture decides what you see

A capture shows only the packets that reach the interface you capture on. Two facts limit that.

First, a network card normally filters out traffic that isn't addressed to it. **Promiscuous mode** is a setting that turns that filter off, so the interface hands every packet it receives to the capture tool. `tcpdump` puts the interface in promiscuous mode unless you give it `-p`.

Second, on a switched network, promiscuous mode alone doesn't show you other people's traffic. A switch sends each port only the unicast traffic meant for that port, plus broadcast and multicast. Wireshark's documentation puts it plainly: you won't see other hosts' packets "even if you capture in promiscuous mode." To watch traffic between two other machines, network teams use **port mirroring** (Cisco calls it SPAN): a managed-switch feature that copies one port's traffic to a monitoring port.

The practical rule: capture as close as possible to where the problem is. If a workstation can't reach the portal, capture on the workstation first. If the workstation's packets leave correctly, capture on the server next.

### tcpdump options you'll use

These come from the tcpdump manual:

| Option | What it does |
| --- | --- |
| `-i ws0` | Capture on interface `ws0`. Without `-i`, tcpdump picks the lowest-numbered interface that is up, excluding loopback. |
| `-n` | Don't convert addresses and port numbers to names. Name lookups are slow and can send extra traffic. |
| `-c 5` | Stop after 5 packets. |
| `-w file.pcap` | Write raw packets to a file instead of printing them. |
| `-r file.pcap` | Read packets from a saved file. |
| `-A` | Print each packet's contents as text. |
| `-S` | Print absolute TCP sequence numbers instead of relative ones. |
| `-e` | Print the link-level (Ethernet) header on each line. |
| `-tttt` | Print each timestamp with the date. |

This lesson uses `-nn`, which many guides use as "don't resolve hosts or ports." The current manual describes `-n` alone as covering both, so `-nn` is a harmless habit.

### Capture filters and display filters

A busy interface carries thousands of packets a second. Filters keep the capture readable.

A **capture filter** decides which packets are recorded at all. Both tcpdump and Wireshark use the same libpcap filter language, documented in the pcap-filter manual. Its building blocks include:

- `host 10.20.40.10`: packets to or from that address.
- `net 10.20.40.0/24`: packets to or from any address in that network.
- `port 80`: packets to or from TCP or UDP port 80.
- `tcp`, `udp`, `arp`: only that protocol.
- `and`, `or`, `not` to combine them, for example `host 10.20.40.10 and tcp port 80`.

Put the filter in single quotes so the shell doesn't interpret any of its characters.

A **display filter** is a Wireshark filter that hides packets from view without deleting them from the capture. It uses a different language, based on protocol field names: `ip.addr == 10.20.40.10` or `tcp.port == 80`. You can change a display filter as often as you like, because every packet is still in the file.

The tradeoff: a capture filter that's too narrow throws away evidence you can never get back. A display filter costs nothing. When you're investigating, capture broadly and filter the display.

The picture shows where each kind of filter acts, and why only one of them can lose evidence.

![Packets on an interface pass a capture filter in the pcap-filter language, such as 'host 10.20.40.10 and tcp port 80', before tcpdump writes them to a pcap file; packets it rejects are never saved. A Wireshark or tshark display filter, such as ip.addr == 10.20.40.10 && tcp.port == 80, only hides packets in the file from view; clear it and they come back.](assets/04-06-capture-filters.svg)

### Worked example: capturing the portal request

Northstar's lab has a workstation (10.20.30.70), a router (10.20.30.1 and 10.20.40.1) and the research portal (10.20.40.10, a web server on port 80). You'll build the same three machines as virtual hosts using network namespaces, the same virtual-host tool you used in [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1).

This block makes the lesson folder and a `portal` folder with one page; the web server serves only that folder, nothing else of yours:

**Linux**

```bash
# Make the lab folder and its portal subfolder (-p: no error if they exist) and move into the lab folder
mkdir -p ~/m4lab/packet-capture/portal && cd ~/m4lab/packet-capture
# Write the portal's one-line page into portal/index.html
echo "Northstar research portal: OK" > portal/index.html
```

This block creates the lab script, `m4-capture-lab.sh`; read it before you run it. It builds the three hosts, starts the web server, runs the command you give it inside the lab, then stops the server. `PORTAL_BIND` picks the server's listening address; you'll use it to break the portal later. Nothing in it uses `sudo`:

**Linux**

```bash
# Write m4-capture-lab.sh (up to SH): build ws, rtr and portal, start the portal's web server, run the command given as arguments, stop the server
cat > m4-capture-lab.sh <<'SH'
#!/usr/bin/env bash
# Builds ws -- rtr -- portal as network namespaces, runs the command given as
# arguments inside the lab, then stops the web server. Run it inside unshare -rnm,
# as the lesson shows: the whole lab disappears when that command ends.
PORTAL_BIND=${PORTAL_BIND:-10.20.40.10}
for n in ws rtr portal; do ip netns add $n; ip -n $n link set lo up; done
ip link add ws0 netns ws type veth peer name rtr-ws netns rtr
ip link add portal0 netns portal type veth peer name rtr-srv netns rtr
ip -n ws addr add 10.20.30.70/24 dev ws0
ip -n rtr addr add 10.20.30.1/24 dev rtr-ws
ip -n portal addr add 10.20.40.10/24 dev portal0
ip -n rtr addr add 10.20.40.1/24 dev rtr-srv
ip -n ws link set ws0 up; ip -n rtr link set rtr-ws up
ip -n rtr link set rtr-srv up; ip -n portal link set portal0 up
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip -n ws route add default via 10.20.30.1
ip -n portal route add default via 10.20.40.1
ip netns exec portal python3 -m http.server 80 --bind "$PORTAL_BIND" --directory portal >/dev/null 2>&1 &
sleep 1
"$@"
kill $(jobs -p) 2>/dev/null
wait
SH
```

Each `veth` pair is a virtual cable: whatever goes in one end comes out the other.

The shell syntax is from [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9). Two lines matter most here:

- `"$@"` stands for every argument given after the script's name, so `bash m4-capture-lab.sh bash get.sh` builds the lab, then runs `bash get.sh` at that line.
- `kill $(jobs -p)` stops the script's background jobs, and `wait` waits until they have ended.

Next, the capture. This block creates `get.sh`, which starts `tcpdump` on the workstation's interface in the background, saving to `portal-get.pcap`, makes one request to the portal, then stops the capture. Its status messages go to `tcpdump.log` (`2>` sends a program's error stream, where tcpdump writes them, to a file). `sleep 2` gives tcpdump two seconds to start, `kill %1` stops background job 1, the capture, and `wait` lets it finish writing the file. `-Z root` matters. Ubuntu's tcpdump gives up root by default and switches to a `tcpdump` user after it opens the interface and before it opens the file it writes. Inside the lab, only your own user ID is mapped (to root), and a user namespace lets a program switch only to mapped IDs, so that switch would fail. `-Z root` tells tcpdump to stay as the lab's root, which outside the lab is just you.

**Linux**

```bash
# Write get.sh: capture on ws's card into portal-get.pcap, fetch the portal's page once, stop the capture (kill %1 = the first background job)
cat > get.sh <<'SH'
ip netns exec ws tcpdump -Z root -i ws0 -w portal-get.pcap 2>tcpdump.log &
sleep 2
ip netns exec ws curl -s http://10.20.40.10/
sleep 1
kill %1; wait
SH
```

Now build the lab and run the capture inside it:

**Linux**

```bash
# In a throwaway user, network and mount namespace with an empty /run, build the lab and run get.sh inside it
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash m4-capture-lab.sh bash get.sh'
```

```text
Northstar research portal: OK
```

`unshare -r` starts a private user namespace where you're "root", but only inside it; outside, the commands still run as you, with no extra rights. That's why the capture works without `sudo`: the only interfaces it can see are the lab's. `-n` and `-m` give the lab its own network and mounts, and the empty tmpfs on `/run` holds the `ip netns` names without touching your real `/run`. `bash -c '...'` runs the text in single quotes as a command line inside the new namespaces, and `&&` starts the lab only if the mount worked. When the command ends the lab disappears, so there's no teardown and you can run the block again. The capture stays in the lesson folder, owned by you. (On the Ubuntu lab guest this line fails with "Operation not permitted" until you turn off the user namespace restriction, as [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1) explains. On any other native Ubuntu 24.04 install, use the WSL2 terminal rather than switching that protection off.)

Now read the file back. Reading a saved capture needs no special rights, so this runs as you, outside any namespace:

**Linux**

```bash
# Read every packet in the capture, addresses and ports as numbers (-nn)
tcpdump -nn -r portal-get.pcap
```

```text
reading from file portal-get.pcap, link-type EN10MB (Ethernet), snapshot length 262144
15:14:18.301706 IP6 :: > ff02::16: HBH ICMP6, multicast listener report v2, 1 group record(s), length 28
15:14:18.557747 IP6 fe80::866:53ff:fe6d:6ea1 > ff02::16: HBH ICMP6, multicast listener report v2, 1 group record(s), length 28
15:14:18.557758 IP6 fe80::866:53ff:fe6d:6ea1 > ff02::2: ICMP6, router solicitation, length 16
15:14:18.653813 IP6 fe80::64e1:3bff:fe2f:2e23 > ff02::16: HBH ICMP6, multicast listener report v2, 1 group record(s), length 28
15:14:18.653821 IP6 fe80::64e1:3bff:fe2f:2e23 > ff02::2: ICMP6, router solicitation, length 16
15:14:18.841070 ARP, Request who-has 10.20.30.1 tell 10.20.30.70, length 28
15:14:18.841079 ARP, Reply 10.20.30.1 is-at 66:e1:3b:2f:2e:23, length 28
15:14:18.841080 IP 10.20.30.70.49922 > 10.20.40.10.80: Flags [S], seq 1952663707, win 64240, options [mss 1460,sackOK,TS val 2360212706 ecr 0,nop,wscale 10], length 0
15:14:18.841094 IP 10.20.40.10.80 > 10.20.30.70.49922: Flags [S.], seq 2330410020, ack 1952663708, win 65160, options [mss 1460,sackOK,TS val 3029800791 ecr 2360212706,nop,wscale 10], length 0
15:14:18.841101 IP 10.20.30.70.49922 > 10.20.40.10.80: Flags [.], ack 1, win 63, options [nop,nop,TS val 2360212706 ecr 3029800791], length 0
15:14:18.841149 IP 10.20.30.70.49922 > 10.20.40.10.80: Flags [P.], seq 1:75, ack 1, win 63, options [nop,nop,TS val 2360212706 ecr 3029800791], length 74: HTTP: GET / HTTP/1.1
15:14:18.841155 IP 10.20.40.10.80 > 10.20.30.70.49922: Flags [.], ack 75, win 64, options [nop,nop,TS val 3029800791 ecr 2360212706], length 0
15:14:18.844903 IP 10.20.40.10.80 > 10.20.30.70.49922: Flags [P.], seq 1:186, ack 75, win 64, options [nop,nop,TS val 3029800795 ecr 2360212706], length 185: HTTP: HTTP/1.0 200 OK
15:14:18.844931 IP 10.20.30.70.49922 > 10.20.40.10.80: Flags [.], ack 186, win 63, options [nop,nop,TS val 2360212710 ecr 3029800795], length 0
15:14:18.844967 IP 10.20.40.10.80 > 10.20.30.70.49922: Flags [P.], seq 186:216, ack 75, win 64, options [nop,nop,TS val 3029800795 ecr 2360212710], length 30: HTTP
15:14:18.844969 IP 10.20.30.70.49922 > 10.20.40.10.80: Flags [.], ack 216, win 63, options [nop,nop,TS val 2360212710 ecr 3029800795], length 0
15:14:18.845000 IP 10.20.40.10.80 > 10.20.30.70.49922: Flags [F.], seq 216, ack 75, win 64, options [nop,nop,TS val 3029800795 ecr 2360212710], length 0
15:14:18.845004 IP 10.20.30.70.49922 > 10.20.40.10.80: Flags [F.], seq 75, ack 216, win 63, options [nop,nop,TS val 2360212710 ecr 3029800795], length 0
15:14:18.845014 IP 10.20.40.10.80 > 10.20.30.70.49922: Flags [.], ack 76, win 64, options [nop,nop,TS val 3029800795 ecr 2360212710], length 0
15:14:18.845018 IP 10.20.30.70.49922 > 10.20.40.10.80: Flags [.], ack 217, win 63, options [nop,nop,TS val 2360212710 ecr 3029800795], length 0
15:14:19.037785 IP6 fe80::866:53ff:fe6d:6ea1 > ff02::16: HBH ICMP6, multicast listener report v2, 1 group record(s), length 28
15:14:19.233658 IP6 fe80::64e1:3bff:fe2f:2e23 > ff02::16: HBH ICMP6, multicast listener report v2, 1 group record(s), length 28
```

One `curl` command produced more than a dozen packets, and not all of them are yours. Times, ports, sequence numbers and hardware addresses change every run, so read the shape, not the values:

- The first line says what's being read: an Ethernet capture, keeping up to 262,144 bytes of each packet.
- The `ARP` lines are the workstation asking which hardware address belongs to its router, 10.20.30.1, before it can send anything off its subnet. [Local networks and switching](04-03_switching.md) (Lesson 4.3) explains ARP.
- The `IP` lines with port 80 are the actual conversation: the handshake, the request, the response and the close.
- Any `IP6 ... ICMP6` lines are background noise the operating system sends on its own when an interface comes up.

That noise is why filters matter. To keep only the portal conversation, read the file again with a capture-filter expression:

**Linux**

```bash
# First 4 packets (-c 4) to or from the portal on TCP port 80 (capture filter in quotes)
tcpdump -nn -c 4 -r portal-get.pcap 'host 10.20.40.10 and tcp port 80'
```

```text
reading from file portal-get.pcap, link-type EN10MB (Ethernet), snapshot length 262144
15:14:18.841080 IP 10.20.30.70.49922 > 10.20.40.10.80: Flags [S], seq 1952663707, win 64240, options [mss 1460,sackOK,TS val 2360212706 ecr 0,nop,wscale 10], length 0
15:14:18.841094 IP 10.20.40.10.80 > 10.20.30.70.49922: Flags [S.], seq 2330410020, ack 1952663708, win 65160, options [mss 1460,sackOK,TS val 3029800791 ecr 2360212706,nop,wscale 10], length 0
15:14:18.841101 IP 10.20.30.70.49922 > 10.20.40.10.80: Flags [.], ack 1, win 63, options [nop,nop,TS val 2360212706 ecr 3029800791], length 0
15:14:18.841149 IP 10.20.30.70.49922 > 10.20.40.10.80: Flags [P.], seq 1:75, ack 1, win 63, options [nop,nop,TS val 2360212706 ecr 3029800791], length 74: HTTP: GET / HTTP/1.1
```

The ARP and IPv6 lines are gone, and `-c 4` stopped after four matching packets. Used with `-i` instead of `-r`, the same expression would have stopped tcpdump from recording the other packets at all.

**In Wireshark,** open `portal-get.pcap` and type `ip.addr == 10.20.40.10 && tcp.port == 80` in the display filter bar. The noise disappears from view but stays in the file: clear the filter and it comes back.

`tshark` takes the same display filters with `-Y`; `-T fields` and `-e` print only the fields you name. The second command is a deliberate mistake:

**Linux**

```bash
# HTTP frames only (-Y), printed as chosen fields (-T fields, each -e) separated by | (-E separator)
tshark -r portal-get.pcap -Y 'http' -T fields -E separator='|' -e ip.src -e ip.dst -e http.request.method -e http.request.uri -e http.response.code -e http.server
# One summary line per frame to or from the portal
tshark -r portal-get.pcap -Y 'host 10.20.40.10'
```

```text
10.20.30.70|10.20.40.10|GET|/||
10.20.40.10|10.20.30.70|||200|SimpleHTTP/0.6 Python/3.12.3
tshark: "10.20.40.10" was unexpected in this context.
    host 10.20.40.10
         ^~~~~~~~~~~
  Note: That read filter code looks like a valid capture filter;
        maybe you mixed them up?
```

`http` kept two rows, the request and the response; a capture filter cannot ask for a decoded field such as the response code. Handed capture-filter language, tshark refuses and says why. The two languages are not interchangeable.

### Captures are evidence, and sensitive

A capture can contain anything that crossed the wire: passwords sent without encryption, session cookies, private messages and research data. Treat a pcap file like the data it holds. Capture only on networks and machines you own or have written permission to monitor. Owning the network isn't the whole story when the traffic belongs to other people. In the United States, the federal Wiretap Act (18 U.S.C. 2511) makes it a crime to intercept the contents of other people's communications, with exceptions that include prior consent by one party and a service provider's staff intercepting in the normal course of their work. That's why organizations put monitoring in written policy, and why your written authorization should name the network, the hosts and the time window: the scope idea from [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4). Other countries have their own laws. Store captures where only you can read them, and delete them when you're done.

### Check your understanding

1. You run `tcpdump` in promiscuous mode on your laptop, plugged into an office switch. Will you see the traffic between two colleagues' computers? Why or why not?
2. You're not sure yet what's wrong with a connection. Should you rely on a narrow capture filter or a display filter? Explain the tradeoff.
3. Why can you run `tcpdump -r portal-get.pcap` without `sudo`, but not `tcpdump -i eth0` on your computer's real network interface?

## Following a TCP stream and reading a handshake

### The problem

A capture line is dense: flags, sequence and acknowledgment numbers, a window size and options, all on one line. It means a great deal once you can read it and nothing until then. To use captures as evidence, you need to read each field, follow one conversation out of many, and see what the data actually said.

### Reading one line, field by field

Take the first packet of the portal conversation:

**Linux**

```bash
# Only the first TCP packet: the client's SYN
tcpdump -nn -c 1 -r portal-get.pcap 'tcp'
```

```text
reading from file portal-get.pcap, link-type EN10MB (Ethernet), snapshot length 262144
15:14:18.841080 IP 10.20.30.70.49922 > 10.20.40.10.80: Flags [S], seq 1952663707, win 64240, options [mss 1460,sackOK,TS val 2360212706 ecr 0,nop,wscale 10], length 0
```

- The first field: when the packet was captured, to the microsecond. Add `-tttt` for the date, and always note the time zone in your evidence: tcpdump prints your machine's local time and doesn't name the zone.
- `IP`: an IPv4 packet.
- `10.20.30.70.NNNNN > 10.20.40.10.80`: source address and port, then destination address and port. tcpdump joins each port to its address with a dot. The workstation picked a random high port for its side; the portal listens on 80.
- `Flags [S]`: the TCP flags. The tcpdump manual's legend: `S` is SYN, `F` is FIN, `P` is PSH, `R` is RST, and `.` is ACK. So `[S.]` is SYN plus ACK, and `[P.]` is data pushed with an ACK.
- `seq`: the sequence number, a large number the workstation chose.
- `win`: the window, how much more data the sender is willing to receive. tcpdump prints the raw header field. In the SYN and SYN-ACK it counts bytes; after them, the receiver multiplies it by 2 to the power of the sender's `wscale` option, so `win 63` with `wscale 10` means 63 x 1024 = 64,512 bytes.
- `options [...]`: TCP options negotiated in the handshake.
- `length 0`: no data. Handshake packets carry none.

### Worked example: the handshake in the capture

Now the first three portal packets, the handshake you met in [TCP, UDP and ports](04-04_tcp-udp.md) (Lesson 4.4). Follow them in the filtered listing above:

1. **Workstation to portal, `[S]`.** The workstation asks to connect and chooses its initial sequence number.
2. **Portal to workstation, `[S.]`.** The portal agrees, chooses its own initial number in `seq`, and in `ack` acknowledges the workstation's number plus one. RFC 9293 explains the plus one: a SYN uses up one sequence number, so the first data byte is the initial number plus one.
3. **Workstation to portal, `[.]`, ack 1.** The workstation acknowledges the portal's SYN. The connection is open.

Why does the third line say `ack 1` instead of the portal's sequence number plus one? Because tcpdump prints **relative sequence numbers** by default: after the first packet of a conversation, it shows each sequence number as the difference from that conversation's initial number, so a conversation's numbers start near 0 or 1. `-S` turns this off and prints the real values, which is what you compare when you match a packet across two captures taken at different points.

The rest reads the same way. The request's `seq 1:N` covers bytes 1 to N minus 1 of the workstation's stream (tcpdump shows the end as one past the last byte), and the portal's `ack N` means "send byte N next." The two `[F.]` packets and the final `[.]` are each side closing its half of the connection.

### Seeing the data: tcpdump -A

The handshake shows a connection happened. The data shows what was said. This filter keeps only packets with the PSH flag set. `tcp[tcpflags]` reads the byte of the TCP header that holds the flags, `& tcp-push` picks out the PSH bit, and `!= 0` means "is set"; the parentheses keep that test together. In this small exchange, PSH marks exactly the packets that carry data. That isn't a rule: a data packet can arrive without PSH, and the tcpdump manual's examples test for data with a longer filter that subtracts the header lengths from the packet length. First the summary lines:

**Linux**

```bash
# Only port 80 packets with the push flag set: the ones carrying data
tcpdump -nn -r portal-get.pcap 'tcp port 80 and (tcp[tcpflags] & tcp-push != 0)'
```

```text
reading from file portal-get.pcap, link-type EN10MB (Ethernet), snapshot length 262144
15:14:18.841149 IP 10.20.30.70.49922 > 10.20.40.10.80: Flags [P.], seq 1952663708:1952663782, ack 2330410021, win 63, options [nop,nop,TS val 2360212706 ecr 3029800791], length 74: HTTP: GET / HTTP/1.1
15:14:18.844903 IP 10.20.40.10.80 > 10.20.30.70.49922: Flags [P.], seq 1:186, ack 74, win 64, options [nop,nop,TS val 3029800795 ecr 2360212706], length 185: HTTP: HTTP/1.0 200 OK
15:14:18.844967 IP 10.20.40.10.80 > 10.20.30.70.49922: Flags [P.], seq 186:216, ack 74, win 64, options [nop,nop,TS val 3029800795 ecr 2360212710], length 30: HTTP
```

Notice the first packet shows absolute numbers. The filter hid the handshake, so this is the first packet of the conversation tcpdump saw; it prints its real numbers and measures later packets from it. That is why the portal's replies show an `ack` one lower here than in the full listing: the starting point moved by one. Relative numbers depend on what's in view.

Now the contents. `-A` prints each packet's bytes as text, but the binary IP and TCP headers print as dots and stray symbols. `2>/dev/null` throws away the "reading from file" line, which tcpdump writes to its error stream. `grep -aoE` keeps only the readable request, headers and page: `-a` treats the binary input as text, `-o` prints only the part that matched, and `-E` lets `|` mean "or" between patterns. In a pattern, `.*` matches the rest of the line. `uniq` then drops a line that repeats the one directly above it, which removes the copies that tcpdump's summary lines also contain:

**Linux**

```bash
# Same packets printed as text (-A); grep -a treats the binary output as text, -o prints only the matching parts, -E allows |; uniq drops repeated lines
tcpdump -nn -A -r portal-get.pcap 'tcp port 80 and (tcp[tcpflags] & tcp-push != 0)' 2>/dev/null | grep -aoE 'GET / HTTP/1.1|Host: .*|User-Agent: .*|HTTP/1.0 200 OK|Server: .*|Northstar research portal: OK' | uniq
```

```text
GET / HTTP/1.1
Host: 10.20.40.10
User-Agent: curl/8.5.0
HTTP/1.0 200 OK
Server: SimpleHTTP/0.6 Python/3.12.3
Northstar research portal: OK
```

- The workstation's request is plain text: `GET / HTTP/1.1`, the host it asked for and the program that asked (the `User-Agent` line names curl and its version).
- The portal's reply names its software and the Python version it runs on (the `Server` line), and the last data packet holds the page itself.

Everything here crossed the network unencrypted. Anyone capturing on the path, whether on the workstation, the router or a mirrored switch port, could read the request, the server's version and the page. If the page had been a login form, the password would have been just as readable. This is the security reason encryption on the network matters. Module 5 shows what HTTPS changes.

### Following a stream in Wireshark

On a real network, a capture holds hundreds of conversations interleaved. A **TCP stream** is all the packets of one TCP connection, identified by its two addresses and two ports. In Wireshark, select any packet of the connection, then choose Analyze, then Follow, then TCP Stream. According to the Wireshark User's Guide, Wireshark then sets a display filter for that stream and opens a window with the conversation's data in order: the client's bytes in red, the server's in blue. For the portal capture, that shows the request, the response headers and the page as one exchange.

### Check your understanding

4. In the capture above, the portal's SYN-ACK has an `ack` one higher than the workstation's `seq`. What does that number tell you, and why is it one more?
5. Why did the first packet of the data-only listing show large absolute sequence numbers instead of a small range starting at 1?
6. A colleague says, "The portal is internal, so it doesn't matter that it uses plain HTTP." Using this capture, give one concrete thing an attacker on the network path could learn.

## Diagnostics and diagrams

### The problem

When "the portal is down," the cause could be a cable, an address, a route, a stopped service or the application itself. Beginners guess: they restart things until the problem goes away and never learn what it was. Guessing wastes time and destroys evidence. You need a fixed order of checks, where each check proves one layer works before you move up.

### Troubleshooting by layer

**Layered troubleshooting** means testing a connection from the bottom of the network stack upward, proving each layer before trusting the one above it. A good order for a failed connection, with the Linux command for each step:

| Step | Question | Command |
| --- | --- | --- |
| 1. Link | Is the interface up? | `ip -br link` |
| 2. Address | Does it have the right address and prefix? | `ip -br addr` |
| 3. Route | Which way will traffic to the target go? | `ip route get 10.20.40.10` |
| 4. Reachability | Does the target answer at all? | `ping -c 3 10.20.40.10` and `tracepath -n 10.20.40.10` |
| 5. Port | Is a service listening on the target's port and address? | `ss -tln` (on the server) |
| 6. Application | Does the service answer correctly? | `curl`, plus a capture to see what actually happened |

The steps climb the TCP/IP model from [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1): step 1 is the link layer, steps 2 to 4 the internet layer, step 5 the transport layer and step 6 the application layer. `ip -br` prints a brief, one-line-per-interface view. `ip route get` asks the kernel which route it would actually use for one destination, which is more reliable than reading the whole routing table yourself. `ping` sends a small test message and waits for a reply; the messages belong to ICMP, a protocol Module 5 covers. `tracepath` lists each router along the path and, according to its manual, needs no administrator rights. `ss -tln` lists listening TCP sockets with numeric addresses: `-t` for TCP, `-l` for listening, `-n` for numbers instead of names.

Then write down what you found as a **network diagram**: a simple drawing of the hosts, interfaces, addresses and links involved, marked with where the traffic stopped. A diagram turns a page of command output into something a colleague can check in ten seconds.

### Worked example: "the portal is down"

To reproduce Monday's ticket, run the web server so it listens only on the portal's own loopback address, 127.0.0.1. This block creates `broken.sh`, a helper that builds a fresh lab with `PORTAL_BIND=127.0.0.1` and runs the commands you give it in quotes:

**Linux**

```bash
# Write broken.sh: runs the commands you give it (in quotes) inside a fresh lab whose web server listens on 127.0.0.1 only
cat > broken.sh <<'SH'
# Usage: bash broken.sh 'COMMANDS'
# Runs COMMANDS inside a fresh lab whose web server listens on 127.0.0.1 only.
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && PORTAL_BIND=127.0.0.1 bash m4-capture-lab.sh bash -c "$1"' bash "$1"
SH
```

Read the long line from the inside out. `bash -c "$1"` runs the commands you gave `broken.sh` as its first argument, `$1`. They get there because the words after the single-quoted text, `bash "$1"`, become the inner shell's `$0` and `$1`. The single quotes stop the outer shell from expanding `$1` too early.

Now the scientist's view:

**Linux**

```bash
# Symptom: fetch the page from ws (-sS: quiet, but still show errors)
bash broken.sh 'ip netns exec ws curl -sS http://10.20.40.10/'
```

```text
curl: (7) Failed to connect to 10.20.40.10 port 80 after 0 ms: Couldn't connect to server
```

Now work up the layers from the workstation, without guessing.

**Steps 1 and 2: link and address.**

**Linux**

```bash
# Layer 1 and 2 check: ws's interfaces and then its addresses, one line each (-br brief)
bash broken.sh 'ip netns exec ws ip -br link; ip netns exec ws ip -br addr'
```

```text
lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP> 
ws0@if2          UP             3a:6b:34:9d:a1:83 <BROADCAST,MULTICAST,UP,LOWER_UP> 
lo               UNKNOWN        127.0.0.1/8 ::1/128 
ws0@if2          UP             10.20.30.70/24 fe80::386b:34ff:fe9d:a183/64 
```

`ws0` is `UP`, with `LOWER_UP` meaning the virtual cable is connected, and it has 10.20.30.70/24. Link and address are fine. (`lo` shows `UNKNOWN` because loopback has no cable to detect. The hardware address is random each build.)

**Step 3: route.**

**Linux**

```bash
# Layer 3 check: which route ws would use to reach the portal
bash broken.sh 'ip netns exec ws ip route get 10.20.40.10'
```

```text
10.20.40.10 via 10.20.30.1 dev ws0 src 10.20.30.70 uid 0 
    cache 
```

Traffic to the portal goes via the router 10.20.30.1, out of `ws0`, from 10.20.30.70. That's correct. (`uid 0` is just the user who asked: root, but only inside the lab's private namespace.)

**Step 4: reachability.**

**Linux**

```bash
# Layer 3 check: three pings to the portal (-c 3)
bash broken.sh 'ip netns exec ws ping -c 3 10.20.40.10'
```

```text
PING 10.20.40.10 (10.20.40.10) 56(84) bytes of data.
64 bytes from 10.20.40.10: icmp_seq=1 ttl=63 time=0.039 ms
64 bytes from 10.20.40.10: icmp_seq=2 ttl=63 time=0.032 ms
64 bytes from 10.20.40.10: icmp_seq=3 ttl=63 time=0.030 ms

--- 10.20.40.10 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 1999ms
rtt min/avg/max/mdev = 0.030/0.033/0.039/0.003 ms
```

The last two lines summarize the run: `3 received, 0% packet loss` means every request got a reply, and the `rtt` line gives the fastest, average and slowest round trip, plus `mdev`, how far the times varied from the average. `time 1999ms` is how long the whole run took: ping waits one second between requests by default, so three requests take about two seconds (a lab check with `-i 0.5`, half a second, gave `time 1000ms`). The portal answers every ping, and `ttl=63` shows each reply crossed one router (it left the portal at 64). The network works. Whatever is wrong is above this layer, so stop suspecting cables and routes.

Then trace the path (`tracepath` needs the one-time install from Before you start):

**Linux**

```bash
# Hop by hop path from ws to the portal, numbers only (-n)
bash broken.sh 'ip netns exec ws tracepath -n 10.20.40.10'
```

Hop 1 is the router, hop 2 the portal:

```text
 1?: [LOCALHOST]                      pmtu 1500
 1:  10.20.30.1                                            0.031ms 
 1:  10.20.30.1                                            0.006ms 
 2:  10.20.40.10                                           0.015ms reached
     Resume: pmtu 1500 hops 2 back 2 
```

**Step 5: port.** Check what the portal is listening on:

**Linux**

```bash
# Layer 4 check on the server: its listening TCP sockets (ss -t TCP, -l listening, -n numbers)
bash broken.sh 'ip netns exec portal ss -tln'
```

```text
State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
LISTEN 0      5          127.0.0.1:80        0.0.0.0:*          
```

Found it. The web server is listening on port 80, but only on 127.0.0.1, the portal's own loopback address. Requests arriving at 10.20.40.10 have nothing to talk to. On the working lab, the same command shows `10.20.40.10:80`.

**Step 6: confirm with a capture.** This block creates `refused.sh`, which captures the workstation's side of one failed request (`-c 2` stops after two TCP packets, `timeout 5` and `--max-time 3` stop tcpdump and curl if nothing answers), and runs it in the broken lab:

**Linux**

```bash
# Write refused.sh: capture the first 2 port 80 packets on ws (timeout 5 stops it after 5 s at most) while curl tries the page (--max-time 3)
cat > refused.sh <<'SH'
ip netns exec ws timeout 5 tcpdump -Z root -i ws0 -c 2 -w refused.pcap 'tcp port 80' 2>tcpdump.log &
sleep 1
ip netns exec ws curl -sS --max-time 3 http://10.20.40.10/
wait
SH
# Run that capture inside the broken lab
bash broken.sh 'bash refused.sh'
```

```text
curl: (7) Failed to connect to 10.20.40.10 port 80 after 0 ms: Couldn't connect to server
```

Read what the capture recorded:

**Linux**

```bash
# Read the two packets: the SYN and what came back
tcpdump -nn -r refused.pcap
```

```text
reading from file refused.pcap, link-type EN10MB (Ethernet), snapshot length 262144
15:14:30.324879 IP 10.20.30.70.59780 > 10.20.40.10.80: Flags [S], seq 4213459474, win 64240, options [mss 1460,sackOK,TS val 2827771801 ecr 0,nop,wscale 10], length 0
15:14:30.324895 IP 10.20.40.10.80 > 10.20.30.70.59780: Flags [R.], seq 0, ack 4213459475, win 0, length 0
```

The SYN reached the portal, and the portal answered at once with `[R.]`, a reset. As [TCP, UDP and ports](04-04_tcp-udp.md) (Lesson 4.4) showed, a reset (RST) refuses or aborts a connection, and a SYN to an address and port where nothing is listening gets one. This one packet settles the argument from the ticket: the workstation and network did their jobs, the portal machine received the request, and the portal refused it because no service was listening on that address. The administrator's "no errors" was true, because the web server never saw the request.

Now record it as a diagram:

```text
[ws 10.20.30.70/24] --ws0-- [rtr 10.20.30.1 | 10.20.40.1] --portal0-- [portal 10.20.40.10/24]
   link OK, address OK          route OK, ping OK, 1 router        web server bound to
                                                                   127.0.0.1:80 only
                                                                   SYN -> RST (refused)
```

The fix is to bind the server to 10.20.40.10 again (the lab's normal run), then capture a full handshake as proof it's resolved.

### Check your understanding

7. Ping to a server works perfectly, but `curl` to its web port fails. Which layers have you proven, and which step should you check next?
8. A capture shows the workstation sending SYN after SYN to a server, and nothing ever comes back. How does that differ from the RST in the worked example, and what does each suggest?
9. Why is a diagram worth adding to your notes when you already have all the command output?

## Common mistakes

**Capturing in the wrong place.** You run tcpdump on your own laptop and expect to see traffic between two servers. A switch only sends you your own traffic, plus broadcast and multicast. Capture on one of the machines in the conversation, or use a mirrored port someone authorized you to use.

**Filtering too hard at capture time.** A capture filter like `port 443` silently drops the DNS lookup or ARP failure that was the real problem, and that evidence is gone. Capture broadly with a file (`-w`), then narrow the view with `-r` and a filter, or with a Wireshark display filter.

**Forgetting `-n`.** Without it, tcpdump tries to turn every address into a name, which is slow and can generate its own DNS traffic into the capture you're trying to read. Use `-nn` by habit.

**Treating a pcap as harmless.** Captures can hold passwords, cookies and private data. Don't email them around, paste them into public forums or leave them in shared folders. Handle them like the data they contain.

**Jumping to the application.** You restart the web server before checking link, address and route. If the real problem was a missing route, the restart changes nothing and the guesswork continues. Work up the layers in order and write down each result.

## Try it

This takes about 35 minutes. Work in `~/m4lab/packet-capture`, the folder from the worked examples, as your ordinary user. Parts 1 to 8 need no `sudo` and no install; the one `tshark` line in part 7 is optional. Part C (parts 9 and 10) needs `sudo` and about 30 minutes more. Each part gives its purpose, what to do, what you should see and what to do if you don't. Write your answers down, then compare them with Check your answers.

**Part A: a supplied capture.** This part's kit is one file, a three-packet capture: [handshake.pcap](../../Lab_Toolkit/data/handshake.pcap). Reading online? Download the kit and use the path of your download below. In the course folder it's in `Lab_Toolkit`, `data`. Parts 1 to 4 all use it.

**Get the file.** Purpose: put the supplied capture where the commands expect it. Do: put the file's path into the block below, then run it. `wslpath` turns the Windows path into the path Linux uses, `$( )` runs the command inside it and puts its output in its place, and `cp` copies the file here under the name the next commands expect. Spaces in the path are fine. If it holds an apostrophe, copy the file to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the file into the VM and use its full Linux path, such as `/home/you/Downloads/handshake.pcap`.

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/packet-capture
# Find handshake.pcap in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\handshake.pcap"'
KIT_WIN='<full path of the file>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Copy the capture into this folder
cp "$KIT" handshake.pcap
```

Expected: no output, and `ls handshake.pcap` then prints the file name. If it differs: "No such file or directory" means the path is wrong: copy it again and keep the single quotes around it. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again. If you can't copy the file at all, use the output below as your supplied data; every question works from it.

**Read the file.** Purpose: see the handshake with dates (`-tttt`), then the first packet's Ethernet header (`-e`, with `-c 1` for one packet). Do:

**Linux**

```bash
# Read every packet with full date and time (-tttt), shown in UTC (TZ=UTC) so it matches this page
TZ=UTC tcpdump -nn -tttt -r handshake.pcap
# First packet only, with link-layer addresses (-e)
TZ=UTC tcpdump -nn -e -c 1 -r handshake.pcap
```

Expected: the output below. The file never changes, so yours matches it except for the path in the "reading from file" lines. `TZ=UTC` in front of each command makes tcpdump print the times in UTC. Without it, tcpdump uses your machine's own time zone and doesn't name it, so the hour would differ. `snapshot length 65535` isn't your tcpdump's default of 262144: when tcpdump reads a file, it reports the limit stored in that file by the program that wrote it.

```text keep-open
reading from file handshake.pcap, link-type EN10MB (Ethernet), snapshot length 65535
2026-10-26 07:33:20.000000 IP 10.20.30.70.51000 > 10.20.40.10.443: Flags [S], seq 100, win 64240, length 0
2026-10-26 07:33:21.000000 IP 10.20.40.10.443 > 10.20.30.70.51000: Flags [S.], seq 200, ack 101, win 64240, length 0
2026-10-26 07:33:22.000000 IP 10.20.30.70.51000 > 10.20.40.10.443: Flags [.], ack 1, win 64240, length 0
reading from file handshake.pcap, link-type EN10MB (Ethernet), snapshot length 65535
07:33:20.000000 02:00:00:00:00:01 > 02:00:00:00:00:02, ethertype IPv4 (0x0800), length 54: 10.20.30.70.51000 > 10.20.40.10.443: Flags [S], seq 100, win 64240, length 0
```

If it differs: "No such file or directory" means you're in another folder or the copy failed. A difference in the packet lines, other than the hour, means a different file. Now answer from the output:

1. Purpose: find who opened the connection and to which service. Do: read the addresses, ports and flags on the first packet line. Expected: one host and one port. If it differs: if you named two ports, look again at which side has the low, well-known number.
2. Purpose: check a handshake for completeness. Do: name each packet's role from its flags. Expected: three roles, in order. If it differs: reread the flag legend in "Reading one line, field by field."
3. Purpose: practice relative sequence numbers. Do: explain why the third packet says `ack 1` when the server's sequence number was 200, and say what `-S` would show instead. Expected: one subtraction and one number. If it differs: reread "Worked example: the handshake in the capture."
4. Purpose: judge where data came from. Do: find one clue in the output that this capture was generated for the course, not recorded on a real network. Expected: at least one clue; there are several. If it differs: compare these packets with your own `portal-get.pcap` listing: times, sequence numbers, options and hardware addresses.

**Part B: in the lab.** Work in `~/m4lab/packet-capture`, where `m4-capture-lab.sh`, `get.sh` and `refused.sh` from the worked examples must exist (`ls *.sh` lists them). If one is missing, run its block from the worked example again.

5. Purpose: capture, save and read back a new conversation, and count it with a filter. Do: make a copy of `get.sh` that asks for a page the portal doesn't have and saves to a new file. In `sed 's#old#new#'`, `s` means substitute and `#` separates the parts; `;` joins two substitutions, and `>` writes the result to `get-notes.sh`. Then run it in a fresh lab, as in the worked example, and count the packets of the portal conversation: tcpdump prints one line per packet, and `wc -l` counts lines.

**Linux**

```bash
# Make get-notes.sh from get.sh: fetch /notes.txt instead and save to portal-notes.pcap (# is sed's separator here)
sed 's#10.20.40.10/#10.20.40.10/notes.txt#; s#portal-get.pcap#portal-notes.pcap#' get.sh > get-notes.sh
# Build the lab in a throwaway namespace and run get-notes.sh
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash m4-capture-lab.sh bash get-notes.sh'
# Count the packets to or from the portal on port 80 (wc -l counts lines)
tcpdump -nn -r portal-notes.pcap 'host 10.20.40.10 and tcp port 80' | wc -l
```

```text
<!DOCTYPE HTML>
<html lang="en">
    <head>
        <meta charset="utf-8">
        <title>Error response</title>
    </head>
    <body>
        <h1>Error response</h1>
        <p>Error code: 404</p>
        <p>Message: File not found.</p>
        <p>Error code explanation: 404 - Nothing matches the given URI.</p>
    </body>
</html>
reading from file portal-notes.pcap, link-type EN10MB (Ethernet), snapshot length 262144
12
```

Expected: the `unshare` line prints the portal's short error page instead of "Northstar research portal: OK", and the last line ends with the count, a single number. Record the command and the number. If it differs: on the Ubuntu lab guest, `Operation not permitted` from `unshare` means the user namespace restriction is still on; see Before you start. A count of 0 usually means tcpdump started a moment after the request on a busy machine: run the `unshare` line and the count again. If it stays 0, the capture is empty or the filter has a typo: run `tcpdump -nn -r portal-notes.pcap` with no filter, and read `cat tcpdump.log` for tcpdump's own messages.
6. Purpose: read what the request and the reply said. Do: use `-A` and `grep` as in the worked example, with patterns that match any request line and any status line. `[^ ]+` means "one or more characters that aren't spaces" and `[0-9]{3}` means "three digits."

**Linux**

```bash
# Data packets as text; keep only the request line, User-Agent and status code, once each
tcpdump -nn -A -r portal-notes.pcap 'tcp port 80 and (tcp[tcpflags] & tcp-push != 0)' 2>/dev/null | grep -aoE 'GET [^ ]+ HTTP/1.1|User-Agent: .*|HTTP/1.0 [0-9]{3}' | uniq
```

```text
GET /notes.txt HTTP/1.1
User-Agent: curl/8.5.0
HTTP/1.0 404
```

Expected: three lines: the request line naming `/notes.txt`, the `User-Agent` line and the start of the portal's status line. Write down the User-Agent and the status code. If it differs: no output means the file name is wrong or the capture is empty, so redo part 5. A line printed twice means `| uniq` is missing.
7. Purpose: choose between the two filter languages. Do: write down a capture filter and a Wireshark display filter that each keep only the portal conversation in `portal-notes.pcap`. You tested the capture filter in part 5. If `tshark` is installed from [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1), test the display filter too; if not, skip the command.

**Linux**

```bash
# Count the same packets with a Wireshark display filter instead of a capture filter
tshark -r portal-notes.pcap -Y 'ip.addr == 10.20.40.10 && tcp.port == 80' | wc -l
```

```text
12
```

Then answer: you're about to capture on a live interface to investigate a problem you don't understand yet. Which filter do you keep broad, which do you narrow, and why? Expected: the same count as part 5, because both filters select the same packets. If it differs: "command not found" means tshark isn't installed, so answer in writing. An error like the worked example's means you gave `-Y` capture-filter language.
8. Purpose: diagnose a different failure layer by layer, confirm it with a capture and record it. Do: first make a copy of the failure capture that writes `noroute.pcap`:

**Linux**

```bash
# Make noroute.sh, a copy of refused.sh that saves to noroute.pcap
sed 's/refused.pcap/noroute.pcap/' refused.sh > noroute.sh
```

Then build a normal lab, break it by removing the portal's default route (its only way back to the workstation's subnet), and run the checks and the capture in that lab. Read the long line from the outside in. The single quotes hold everything for the first `bash -c`. Inside them, the double quotes group five commands into one argument for the second `bash -c`, which `m4-capture-lab.sh` runs at its `"$@"` line. `;` runs the commands one after another, even when one fails, and ping's `-W 1` waits at most one second for each reply.

**Linux**

```bash
# Build a normal lab, delete the portal's default route, then check ws's route, ping twice (-W 1: wait 1 s each), show the portal's routes and run the capture
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash m4-capture-lab.sh bash -c "ip -n portal route del default; ip netns exec ws ip route get 10.20.40.10; ip netns exec ws ping -c 2 -W 1 10.20.40.10; ip -n portal route; bash noroute.sh"'
```

```text
10.20.40.10 via 10.20.30.1 dev ws0 src 10.20.30.70 uid 0
    cache
PING 10.20.40.10 (10.20.40.10) 56(84) bytes of data.

--- 10.20.40.10 ping statistics ---
2 packets transmitted, 0 received, 100% packet loss, time 999ms

10.20.40.0/24 dev portal0 proto kernel scope link src 10.20.40.10
curl: (28) Connection timed out after 3001 milliseconds
```

Then read the capture with dated times. `TZ=UTC` in front of a command sets the time zone for that one command, so you know which zone your note uses:

**Linux**

```bash
# Read that capture with full dates, in UTC
TZ=UTC tcpdump -nn -tttt -r noroute.pcap
```

```text
reading from file noroute.pcap, link-type EN10MB (Ethernet), snapshot length 262144
2026-11-13 01:29:15.365938 IP 10.20.30.70.59368 > 10.20.40.10.80: Flags [S], seq 1479326829, win 64240, options [mss 1460,sackOK,TS val 3713308322 ecr 0,nop,wscale 10], length 0
2026-11-13 01:29:16.387727 IP 10.20.30.70.59368 > 10.20.40.10.80: Flags [S], seq 1479326829, win 64240, options [mss 1460,sackOK,TS val 3713309344 ecr 0,nop,wscale 10], length 0
```

Expected: the workstation's route matches the worked example; ping reports 2 packets transmitted and 0 received; the portal's routing table lists only its own subnet, 10.20.40.0/24, with no `default` line; curl fails after about three seconds; and `noroute.pcap` holds two `[S]` packets from 10.20.30.70 with no `[S.]` and no `[R.]`. Now write an evidence note in the format from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6), using the UTC times, and draw a diagram like the worked example's that marks where traffic stopped. If it differs: an `[R.]` in `noroute.pcap` means the route wasn't removed, so check the spelling of `ip -n portal route del default` and that it comes first. No `noroute.pcap` means `noroute.sh` is missing or still writes `refused.pcap`: run `cat noroute.sh`.

**Part C: your own traffic.** Parts 9 and 10 record a capture of your own, read it with `tshark`, which is Wireshark's command-line version and uses the same dissectors and display filters, and pull files back out of it. They need `sudo`. A later lesson runs two detection tools on the same file, so keep it.

9. Purpose: record traffic you made yourself and follow one conversation, as Wireshark's Follow TCP Stream does.

    Do: if `tshark --version` says it isn't installed, run `sudo apt install -y tshark`; if the installer asks whether non-superusers should be able to capture packets, answer No, because you'll only read files with it. The block also uses `dig`, a name lookup tool Module 5 covers; it comes in the `bind9-dnsutils` package, which WSL2 Ubuntu 24.04 doesn't include, so if `dig -v` says it isn't found, run `sudo apt install -y bind9-dnsutils`. Then run this block.

    It writes a small text file that only looks like the output of the `id` command for the root account, serves it on your own machine with Python's built-in web server, and records every packet on ports 53, 80, 443 and 8080 while you look up two names and fetch three pages.

    - `-i any` records every interface at once, which is how one file holds both your internet traffic and the loopback traffic to your own server.
    - `-y LINUX_SLL` picks the older of the two header formats tcpdump can write for `any`, because not every tool reads the newer one yet.
    - `nslab-lab-test.duckdns.org` is a made-up name under a free dynamic DNS service. It didn't exist when this lesson was checked, and looking it up is harmless.
    - `sudo -v` asks for your password once, before the capture starts in the background.
    - `pkill -INT` stops tcpdump the way Ctrl+C would, so it finishes writing the file.

**Linux**

```bash
# Make a folder for your own capture and move into it
mkdir -p ~/m4lab/own-capture && cd ~/m4lab/own-capture
# Write a text file that only looks like the id command's output for root
printf 'uid=0(root) gid=0(root) groups=0(root)\n' > id.txt
# Serve this folder on 127.0.0.1 port 8080 in the background (&), output thrown away
python3 -m http.server 8080 --bind 127.0.0.1 >/dev/null 2>&1 &
# Ask for your password now, before the capture starts in the background
sudo -v
# Record every interface (-i any) in the older LINUX_SLL header format (-y), ports 53, 80, 443 and 8080 only, into home.pcap, in the background
sudo tcpdump -i any -y LINUX_SLL -nn -w home.pcap 'port 53 or port 80 or port 443 or port 8080' 2>/dev/null &
# Give the capture a moment to start
sleep 3
# Look up example.com (+short: addresses only)
dig +short example.com
# Look up a made-up name that nobody had registered when this lesson was checked (no output = no address)
dig +short nslab-lab-test.duckdns.org
# Fetch example.com over plain HTTP and print only the status code (-w)
curl -s -o /dev/null -w '%{http_code} http\n' http://example.com/
# Same over HTTPS
curl -s -o /dev/null -w '%{http_code} https\n' https://example.com/
# Fetch the file from your own server
curl -s http://127.0.0.1:8080/id.txt
# Let the last packets arrive
sleep 2
# Stop tcpdump the way Ctrl+C would (-INT), matching the exact name (-x), so it finishes writing the file
sudo pkill -INT -x tcpdump
# Stop your web server (background job 1) and wait for it
kill %1; wait 2>/dev/null
# Make the capture yours, since root wrote it
sudo chown "$USER": home.pcap
# Print the file's size and name (fields 5 and 9 of ls -l)
ls -l home.pcap | awk '{print $5, $9}'
```

```text
172.66.147.243
104.20.23.154
200 http
200 https
uid=0(root) gid=0(root) groups=0(root)
13022 home.pcap
```

Your two addresses for `example.com` and the file size will differ. What should match: two status lines of `200` and the `uid=0(root)` line. Now list the HTTP requests in the file and the stream number of each. A stream is one TCP connection, numbered from 0 in the order it appears:

**Linux**

```bash
# Go to your capture's folder
cd ~/m4lab/own-capture
# List the HTTP requests: stream number, server address, Host and path
tshark -r home.pcap -Y http.request -T fields -e tcp.stream -e ip.dst -e http.host -e http.request.uri
```

```text
0	104.20.23.154	example.com	/
2	127.0.0.1	127.0.0.1:8080	/id.txt
```

Stream 1 is missing because it's the HTTPS connection to port 443: its request is encrypted, so there's no `http.request` to show. Follow stream 2, your own server:

**Linux**

```bash
# Go to your capture's folder
cd ~/m4lab/own-capture
# Print TCP stream 2 as one conversation in text (-z follow), without the per-frame list (-q)
tshark -r home.pcap -q -z follow,tcp,ascii,2
```

```text

===================================================================
Follow: tcp,ascii
Filter: tcp.stream eq 2
Node 0: 127.0.0.1:46646
Node 1: 127.0.0.1:8080
83
GET /id.txt HTTP/1.1
Host: 127.0.0.1:8080
User-Agent: curl/8.5.0
Accept: */*


	186
HTTP/1.0 200 OK
Server: SimpleHTTP/0.6 Python/3.12.3
Date: Sun, 15 Nov 2026 17:47:39 GMT
Content-type: text/plain
Content-Length: 39
Last-Modified: Sun, 15 Nov 2026 17:47:36 GMT


	39
uid=0(root) gid=0(root) groups=0(root)

===================================================================
```

Expected: the request and the reply as plain text. `Node 0` opened the connection; `Node 1` is the server. Each number is how many bytes one side sent in that chunk, and the server's chunks are indented by a tab. If your request to `/id.txt` has a different stream number, use yours. If it differs: if `home.pcap` is missing or tiny, tcpdump didn't start: run `sudo -v` on its own, then the block again. If the `uid` line is missing, something else is using port 8080: `ss -tln | grep 8080` shows it.

10. Purpose: get files back out of a capture, as Wireshark's Export Objects does. Do: run the block. `--export-objects http,objects` writes every file carried over plain HTTP into a folder named `objects`.

**Linux**

```bash
# Go to your capture's folder
cd ~/m4lab/own-capture
# Save every file carried over plain HTTP into a folder named objects
tshark -r home.pcap -q --export-objects http,objects
# List what it saved
ls objects
# Print the recovered file
cat objects/id.txt
```

```text
%2f
id.txt
uid=0(root) gid=0(root) groups=0(root)
```

`%2f` is `/`, the example.com home page, with the slash percent-encoded because a file name can't contain one. `id.txt` came out of the packets, not from your folder. Run the block a second time and `tshark` keeps the old files and adds `%2f(1)` and `id(1).txt` beside them, so delete `objects` before you export again. Then, optionally, do the same in the Wireshark window on Windows, a free download from wireshark.org: open `\\wsl$\Ubuntu-24.04\home\<you>\m4lab\own-capture\home.pcap` (your Linux user name in place of `<you>`), click a packet of stream 2 and choose Analyze, Follow, TCP Stream; then open the Export Objects dialog for HTTP from the File menu. The dialog lists each object's packet number, hostname, content type, size and file name. These menu names were checked against the Wireshark User's Guide on November 15, 2026; the course didn't run the Windows app, so if a name differs on your screen, use yours. If it differs: an empty `objects` folder means the capture holds no plain HTTP; check part 9's two `200` lines.

## Summary

- A packet capture records what actually crossed an interface, which makes it ground truth for checking what logs and people claim.
- tcpdump captures from the command line; Wireshark decodes captures graphically, and tshark is its terminal form. All three read and write pcap files, and reading a file needs no special rights.
- You see only traffic that reaches your interface. Promiscuous mode doesn't defeat a switch; capture on a machine in the conversation or a mirrored port.
- Capture filters decide what's recorded and use the pcap-filter language; display filters only hide packets in Wireshark and tshark, and use a different language. Capture broadly, filter the view.
- In tcpdump output, read the addresses and ports, then the flags (`S`, `F`, `P`, `R`, `.`), then sequence and acknowledgment numbers, which are relative unless you use `-S`.
- Unencrypted traffic is fully readable in a capture, and captures must be handled as sensitive evidence.
- Troubleshoot by layer: link, address, route, reachability, port, application. Confirm the cause with a capture and record it in a diagram.

### Key terms

- **Packet capture:** A recording of the packets that crossed a network interface, copied as they passed, with a timestamp for each.
- **tcpdump:** A free command-line tool that captures packets, prints a summary of each and can save them to a file.
- **Wireshark:** A free graphical tool that captures packets and decodes every field of every protocol.
- **pcap file:** The standard file format for stored packets, written and read by tcpdump, Wireshark and most network tools.
- **Promiscuous mode:** An interface setting that stops the network card from filtering out traffic not addressed to it.
- **Port mirroring:** A managed-switch feature (SPAN on Cisco) that copies one port's traffic to a monitoring port.
- **Capture filter:** A filter in the pcap-filter language that decides which packets are recorded at all.
- **Display filter:** A Wireshark filter that hides packets from view without removing them from the capture.
- **Relative sequence numbers:** tcpdump's default display of TCP sequence numbers as the difference from the conversation's initial number.
- **TCP stream:** All the packets of one TCP connection, identified by its two addresses and two ports.
- **Layered troubleshooting:** Testing a connection from the bottom of the stack upward, proving each layer before trusting the next.
- **Network diagram:** A simple drawing of the hosts, interfaces, addresses and links involved, marked with what you found.

## Check your answers

1. **No.** A switch sends your port only traffic addressed to your machine, plus broadcast and multicast. Promiscuous mode turns off your card's filter, but the colleagues' unicast packets never reach your port. You'd need to capture on one of their machines or on a mirrored port.
2. **A display filter, over a broad capture.** A capture filter that's too narrow throws away packets for good, and you might drop the one that explains the problem. A display filter only hides packets, so you can change it freely while all the evidence stays in the file.
3. **Because reading a live interface lets you see other programs' traffic, so it needs privileges.** Reading a saved file is just reading a file you already have permission to open. (In the lab you captured without `sudo` only because you were "root" inside your own private namespace, where the only interfaces are the lab's.)
4. **The portal received the SYN and expects the workstation's next byte to be that number.** The SYN itself uses up one sequence number, so the first data byte is the initial number plus one, as RFC 9293 describes.
5. **Because the filter hid the handshake.** tcpdump prints the first packet it sees of a conversation with its real numbers and measures later packets from it. With the SYN filtered out, the first packet it saw was a data packet, so that one shows absolute values and the replies count from it (their `ack` is one lower than in the full listing).
6. **Any one of these:** the exact request (`GET /`), the client software and version (the `User-Agent` line), the server software and its Python version (the `Server` line), or the page content. If the page were a login, the password would be readable too. "Internal" doesn't stop someone already on the network from capturing.
7. **Link, address, route and basic reachability are proven.** The target answers, so the network path works. Check the port next: on the server, `ss -tln` shows whether anything is listening on that port and on which address.
8. **Repeated SYNs with no reply means nothing answered at all;** the packets were dropped somewhere, for example by a filtering device, a wrong route on the way back, or a host that's down. **An RST means the host received the SYN and refused it,** usually because nothing listens on that port and address. One points at the path, the other at the server.
9. **Because a diagram shows the whole picture at once.** It records which hosts, addresses and links were involved and where traffic stopped, so a colleague can check your conclusion in seconds instead of rereading pages of output.

**Try it answers.**

1. **10.20.30.70 started it** (its packet has `[S]`), from port 51000, to the server 10.20.40.10 listening on **port 443**.
2. **Yes, it's complete.** Packet 1 is the SYN, packet 2 the SYN-ACK (`[S.]`, ack 101), packet 3 the final ACK (`[.]`).
3. **Because tcpdump shows relative numbers.** It subtracts the server's initial number, 200, so the ACK of 201 prints as 1. With `-S` it would print `ack 201`.
4. **Any of these:** packets exactly one second apart with zero microseconds, tiny made-up sequence numbers (100 and 200, where real systems pick large random-looking ones like those in your lab capture), no TCP options at all, or hardware addresses `02:00:00:00:00:01` and `02:00:00:00:00:02`, which look hand-picked. Spotting this is evidence reasoning: the data's shape tells you about its origin.
5. **Your number depends on your run, so record it with the command.** The count is one line per packet of the conversation: the handshake, the request, the reply and the close, with their acknowledgments. tcpdump writes its "reading from file" line to the error stream, which the pipe doesn't carry, so `wc -l` doesn't count it.
6. The request line reads `GET /notes.txt HTTP/1.1`. Look for the `User-Agent:` line in the request packet; with Ubuntu 24.04's curl it reads `curl/8.5.0`, and other systems show their own version. The portal's status line is no longer `200 OK`: Python's web server answers a missing file with a 404 status line.
7. **Capture filter `host 10.20.40.10 and tcp port 80`; display filter `ip.addr == 10.20.40.10 && tcp.port == 80`.** On a live interface, keep the capture filter broad and narrow the display filter. A capture filter that's too narrow throws packets away for good; a display filter only hides them, and you can change it as often as you like.
8. **Link, address and the workstation's route are fine; reachability fails.** The route lookup matches the worked example, but ping gets no replies, so you stop at step 4 and look at the way back. The portal's routing table explains it: with no default route, the portal has no route back to 10.20.30.0/24. `noroute.pcap` holds only the workstation's `[S]` packets (the first SYN and a retransmission about a second later), with no `[S.]` and no `[R.]`; curl gives up when its three seconds run out. A strong note gives the date, time and time zone (UTC) and says what the capture proves, for example "SYNs left 10.20.30.70 for 10.20.40.10:80 and nothing came back," without claiming why from the capture alone; the portal's routing table is the separate observation that explains it. Compare `refused.pcap`, where the portal answered at once with a reset, which proved the request arrived. Your diagram marks the portal with "no default route" and shows the reply path from the portal back to the router as where traffic stopped.
9. **Two `200` lines and the `uid=0(root)` line.** The file holds both kinds of traffic because `-i any` recorded every interface, including loopback. `tshark` lists two HTTP requests, streams 0 and 2; stream 1 is the HTTPS connection, which `tshark` can't read without the session keys. Following stream 2 shows the whole exchange in plain text, including the `User-Agent` and `Server` lines from part 6.
10. **Two objects:** `%2f`, the example.com home page, and `id.txt`. Only plain HTTP can be exported this way; the HTTPS page in stream 1 can't, which is the same limit a network sensor has on encrypted traffic.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- The Tcpdump Group, [tcpdump(1) manual page](https://www.tcpdump.org/manpages/tcpdump.1.html): options, privileges, flag legend and relative sequence numbers. Accessed October 30, 2026.
- Debian, [tcpdump package NEWS](https://metadata.ftp-master.debian.org/changelogs/main/t/tcpdump/stable_NEWS): "tcpdump now drops root privileges by default and runs as user 'tcpdump'", and `-Z root` restores the old behavior. Ubuntu builds from this package. Accessed November 12, 2026.
- man7.org, [user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html): only mapped user and group IDs may be used in calls that change IDs. Accessed November 12, 2026.
- The Tcpdump Group, [pcap_snapshot(3PCAP)](https://www.tcpdump.org/manpages/pcap_snapshot.3pcap.html): for a saved file, the snapshot length is the one stored in the file. Accessed November 12, 2026.
- The Tcpdump Group, [tcpdump 4.99.4 source, util-print.c](https://github.com/the-tcpdump-group/tcpdump/blob/tcpdump-4.99.4/util-print.c): default and `-tttt` timestamps are printed in local time. Accessed November 12, 2026.
- The Tcpdump Group, [pcap-filter(7) manual page](https://www.tcpdump.org/manpages/pcap-filter.7.html): the capture filter language. Accessed October 30, 2026.
- Wireshark Foundation, Wireshark User's Guide: [Filtering while capturing](https://www.wireshark.org/docs/wsug_html_chunked/ChCapCaptureFilterSection.html), [Building display filter expressions](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html) and [Following protocol streams](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvFollowStreamSection.html). Accessed October 30, 2026.
- Wireshark Foundation, Wireshark User's Guide: [Saving captured packets](https://www.wireshark.org/docs/wsug_html_chunked/ChIOSaveSection.html): Wireshark 1.8 and later save as pcapng by default and can also save as pcap. Accessed November 12, 2026.
- Wireshark Foundation, [tshark(1) manual page](https://www.wireshark.org/docs/man-pages/tshark.html): `-r`, `-Y`, `-T fields`, `-e` and `-E`. Accessed November 12, 2026; the lab used tshark 4.2.2 from Ubuntu 24.04.
- Wireshark Wiki, [Ethernet capture setup](https://wiki.wireshark.org/CaptureSetup/Ethernet): promiscuous mode, switches and port mirroring.
- IETF, [RFC 9293: Transmission Control Protocol](https://www.rfc-editor.org/rfc/rfc9293.html) (2022), sections 3.4 to 3.5: sequence numbers, the handshake and resets.
- IETF, [RFC 7323: TCP Extensions for High Performance](https://www.rfc-editor.org/rfc/rfc7323.html) (2014), section 2: the window scale option, and why the window in a SYN is never scaled.
- Legal Information Institute, [18 U.S. Code 2511, Interception and disclosure of wire, oral, or electronic communications prohibited](https://www.law.cornell.edu/uscode/text/18/2511): the interception offence and the provider and consent exceptions. Accessed November 12, 2026.
- Linux man-pages, [tracepath(8)](https://man7.org/linux/man-pages/man8/tracepath.8.html), [ping(8)](https://man7.org/linux/man-pages/man8/ping.8.html), [ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html) and [ip-route(8)](https://man7.org/linux/man-pages/man8/ip-route.8.html).
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html) (opened November 8, 2026): `-r` maps your user to root in a new user namespace; `-n` and `-m` create new network and mount namespaces; `--propagation` sets the new mount namespace's propagation (private by default). This is the lesson's rootless lab route.
- Further reading: the [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html_chunked/), chapters 3 to 6, for a full tour of the interface.

---

Previous: [Routing and translation](04-05_routing-and-nat.md) (Lesson 4.5)

[Module 4 overview](00_Module_overview.md)

Next: [Wireshark and tshark in depth](04-07_wireshark-depth.md) (Lesson 4.7)

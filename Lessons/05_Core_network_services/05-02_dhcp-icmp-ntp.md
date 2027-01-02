# Lesson 5.2: DHCP, ICMP and NTP

Module 5: Core network services · about 140 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

At 10:14 on a Thursday, Northstar's security monitoring flags an address on the staff network, 10.20.30.120, downloading research files at an odd hour. The IT lead asks two questions: "Whose laptop was that?" and "Exactly when?"

Neither answer is in the alert. The address belonged to *someone* for an hour, then may have gone to someone else. Finding the person means reading the record of which machine held it at that moment. Pinning down "when" means trusting that every system's clock agreed. If the file server's clock ran five minutes fast, your timeline is wrong before you start.

This lesson covers three small protocols that quietly hold networks together. The **Dynamic Host Configuration Protocol (DHCP)** hands out addresses, and its records tie an address to a machine at a time. The **Internet Control Message Protocol (ICMP)** carries the network's error messages. Troubleshooting depends on them, attackers abuse them, and careless firewall rules break them. The **Network Time Protocol (NTP)** keeps clocks in agreement, and without it, log evidence from different systems can't be lined up.

## Before you start

This lesson uses ideas from earlier lessons:

- A Linux terminal: the WSL2 Ubuntu 24.04 terminal from Module 1 (set up in [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7)), or the Ubuntu lab guest. It has `tcpdump` from Module 4 and every other tool used here except BusyBox, a single program that bundles many small Unix tools, which this lesson uses for its DHCP server, DHCP client and traceroute. WSL2 Ubuntu 24.04 doesn't include it. If `busybox` prints `command not found`, install it once with the command below; that one step needs `sudo`. No lab block needs `sudo`, and nothing outside the lesson folder changes, so you don't need a snapshot. The outputs shown here were captured in WSL2 Ubuntu 24.04 in October and November 2026. On the Ubuntu lab guest, first turn off Ubuntu's user namespace restriction for the session, as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this.

**Linux**
```
# Install busybox
sudo apt install busybox
```

- Subnets, the default gateway and the IPv4 broadcast address, from [IP addressing and subnets](../04_How_data_moves/04-02_ip-addressing.md) (Lesson 4.2).
- MAC addresses, broadcast frames and IPv6 Neighbor Discovery, from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3).
- UDP and port numbers, from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- Time to live (TTL), routers and path MTU discovery, from [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5).
- Capturing traffic and reading it back with `tcpdump -r`, from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- Writing times with a time zone, from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6).

**If you have not read one of these, this is enough to start:**

- [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5): Every IPv4 packet carries a time to live (TTL), a counter. Each router that forwards the packet lowers it by one. A router that brings it to zero drops the packet and sends an error message back.

## What you'll be able to do

- Describe the four DHCP messages, the options a lease carries, and when a client renews.
- Use DHCP lease records to tie an IP address to a MAC address at a point in time, and explain why rogue DHCP servers are dangerous.
- Identify common ICMP and ICMPv6 messages in a capture and explain what each tells you.
- Explain why blocking all ICMP breaks networks, and which ICMPv6 messages must never be dropped.
- Calculate a clock offset from NTP timestamps and explain why accurate time matters for evidence and authentication.

## DHCP leases

### The problem

Every host needs an address, a subnet mask, a default gateway and a DNS server before it can do anything useful. Typing those into every laptop doesn't scale, and two people typing the same address break both machines. Northstar has a few hundred devices that come and go daily. Something has to hand out settings automatically and keep track of who has what.

### How DHCP works

DHCP is a protocol that gives a host its network settings automatically, defined in RFC 2131. A **DHCP server** keeps a pool of addresses and hands them out. A **DHCP client** asks for one. The client has no address yet when it starts, so DHCP runs over UDP and uses broadcasts: clients send from UDP port 68 to the server's UDP port 67, and the server answers to port 68.

Getting an address takes four messages. People remember them as **DORA**:

1. **Discover.** The client broadcasts "is there a DHCP server here?" from source address 0.0.0.0, because it has no address yet.
2. **Offer.** A server replies with an address it's willing to give, plus the settings that go with it.
3. **Request.** The client broadcasts "I'll take that one, from that server." Broadcasting this step tells any *other* server that offered an address that it wasn't chosen.
4. **Acknowledge (ACK).** The server confirms. The client can now use the address.

The address isn't given forever. It's a **lease**: permission to use an address for a fixed time. RFC 2131 sets two timers. At **T1**, by default half the lease time, the client asks the same server to renew. If that fails, at **T2**, by default 87.5 percent of the lease, it asks any server. If the lease runs out, the client must stop using the address.

The picture puts the four messages on one timeline, with the lease timers from a one-hour lease underneath.

![The DHCP lease exchange between the workstation, which has no address yet, and the server at 10.20.30.1. Discover from 0.0.0.0 port 68 to 255.255.255.255 port 67; Offer from 10.20.30.1 port 67 to 255.255.255.255 port 68 with Your-IP 10.20.30.120 and a 3600-second lease; Request, still from 0.0.0.0, naming the address and Server-ID 10.20.30.1; ACK from the server. All four carry the same transaction ID. The lease line below shows T1 at 1800 seconds, when the client asks the same server to renew, T2 at 3150 seconds, when it asks any server, and the end at 3600 seconds.](assets/05-02-dhcp-dora.svg)

The settings travel as **DHCP options**, numbered fields defined in RFC 2132. The ones you'll see most are option 1 (subnet mask), 3 (router, meaning the default gateway), 6 (DNS servers), 15 (domain name) and 51 (lease time).

### Why DHCP matters to security

DHCP has no authentication. RFC 2131 says so directly in its security section: it calls DHCP "quite insecure," and warns that "unauthorized DHCP servers may be easily set up" that hand clients false information. That gives you two security facts to remember.

First, a **rogue DHCP server** is an unauthorized server that answers clients before the real one does. Whoever controls the "router" and "DNS server" options controls where a victim's traffic goes. Rogue servers also appear by accident, for example when someone plugs a home router into an office wall socket. The standard defense is **DHCP snooping**, a switch feature that only lets DHCP server messages through on ports marked as trusted, the ones that lead to the real server.

Second, the server's lease records are evidence. A **lease record** says which MAC address held which IP address, and when. That's how you answer "whose laptop was 10.20.30.120 at 10:14?"

### Worked example: watching a lease being granted

You'll build a two-host lab: a workstation `ws` and the router `rtr`, which also runs a small DHCP server. BusyBox, which you checked for in Before you start, includes a DHCP server (`udhcpd`) and client (`udhcpc`).

This block makes the lesson folder and creates the lab script `dhcp-lab.sh`. None of its commands use `sudo`, and it prints nothing when it works:

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m5lab/dhcp-icmp-ntp && cd ~/m5lab/dhcp-icmp-ntp
# Create the empty lease file the DHCP server will write to
touch leases
# Write dhcp-lab.sh (up to SH): ws with no address yet and rtr at 10.20.30.1 on one virtual cable; an optional argument sets ws's MAC
cat > dhcp-lab.sh <<'SH'
# Two-host DHCP lab: ws (no address yet) and rtr (10.20.30.1).
# usage: bash dhcp-lab.sh [WORKSTATION_MAC]
set -e
MAC=${1:-02:00:00:00:30:70}
ip netns add ws && ip netns add rtr
ip link add ws0 netns ws type veth peer name r30 netns rtr
ip -n ws link set dev ws0 address "$MAC"
ip -n rtr addr add 10.20.30.1/24 dev r30
ip -n rtr link set r30 up && ip -n ws link set ws0 up
SH
```

`touch leases` creates the empty lease file the server will write to. `cat > dhcp-lab.sh <<'SH'` writes every line up to the closing `SH` into the file, and the quotes around `SH` stop the shell from expanding anything inside, such as `$MAC`, while it writes. Inside the script, `set -e` stops it at the first command that fails, and `MAC=${1:-02:00:00:00:30:70}` means "the first argument if you gave one, otherwise 02:00:00:00:30:70". The `ip link add ... type veth peer` line makes a veth pair, a virtual network cable, with end `ws0` in the workstation and end `r30` in the router.

The workstation gets no address. The `address` line fixes its MAC address at 02:00:00:00:30:70 (virtual cards normally get random ones), so yours matches this page. This block creates the server's configuration, `udhcpd.conf`: addresses .100 to .150, one-hour leases.

**Linux**

```bash
# Write the DHCP server's config (up to EOF): the address pool, its interface and files, and the options it hands out
cat > udhcpd.conf <<'EOF'
start 10.20.30.100
end 10.20.30.150
interface r30
lease_file leases
pidfile udhcpd.pid
option subnet 255.255.255.0
option router 10.20.30.1
option dns 10.20.30.65
option domain lab.test
option lease 3600
EOF
```

`start` and `end` set the pool, `interface` names the port the server listens on, `lease_file` is where it writes its lease records, and `pidfile` is where it notes its process ID. Each `option` line becomes a DHCP option in the server's replies: `subnet` is option 1, `router` 3, `dns` 6, `domain` 15 and `lease` 51, in seconds.

The client runs a script when it gets a lease. This block creates `show.sh`, a two-line script that only prints what the server sent; it doesn't configure anything.

**Linux**

```bash
# Write show.sh, the script udhcpc runs on each event: on "bound" it prints the settings it received
cat > show.sh <<'SH'
#!/bin/sh
[ "$1" = bound ] && echo "bound: ip=$ip subnet=$subnet router=$router dns=$dns domain=$domain lease=$lease"
SH
```

udhcpc runs the script with the event's name as its first argument, `$1`, and puts the settings it received in variables named `ip`, `subnet`, `router`, `dns`, `domain` and `lease`. The `#!/bin/sh` line says which shell runs the script. `[ "$1" = bound ] && echo ...` means: if the event is `bound` (a lease was just obtained), print the line.

This block creates `dora.sh`. It starts a capture and the server on the router, asks for a lease from the workstation, then stops exactly what it started, using the process IDs it saved:

**Linux**

```bash
# Write dora.sh: capture DHCP ports 67 and 68 on rtr, start the server (-f stay in front), run the client once on ws asking for .120, save leases, stop everything
cat > dora.sh <<'SH'
ip netns exec rtr tcpdump -Z root -i r30 -w dora.pcap udp port 67 or udp port 68 2>tcpdump-dora.log &
CAP=$!
ip netns exec rtr busybox udhcpd -f udhcpd.conf 2>udhcpd.log &
SRV=$!
sleep 1
ip netns exec ws busybox udhcpc -i ws0 -n -q -r 10.20.30.120 -s ./show.sh
sleep 1
kill -USR1 $SRV    # USR1 asks udhcpd to write its lease file now
sleep 1
kill $SRV $CAP
wait
SH
```

`-Z root` stops tcpdump from switching to a `tcpdump` user that doesn't exist inside the lab. `-r 10.20.30.120` asks for that address, as a laptop does when it remembers its last lease. `&`, `$!` and `2>` work as in [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9). `udhcpd -f` keeps the server in the foreground instead of detaching on its own, so `$!` really is its process ID.

On the client, `-i ws0` names the interface, `-s ./show.sh` names the script to run, `-n` gives up if no lease arrives at once and `-q` quits after getting one. `wait` waits until the stopped programs have exited. Now run both scripts in a throwaway lab:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/dhcp-icmp-ntp
# Make show.sh executable, so udhcpc can run it
chmod +x show.sh
# In a throwaway user, network and mount namespace with an empty /run, build the DHCP lab and run the exchange
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash dhcp-lab.sh && bash dora.sh'
```

```text
udhcpc: started, v1.36.1
udhcpc: broadcasting discover
udhcpc: broadcasting select for 10.20.30.120, server 10.20.30.1
udhcpc: lease of 10.20.30.120 obtained from 10.20.30.1, lease time 3600
bound: ip=10.20.30.120 subnet=255.255.255.0 router=10.20.30.1 dns=10.20.30.65 domain=lab.test lease=3600
```

Network namespaces normally need root. `unshare -r` starts a private user namespace where you're "root" only inside it; outside, you have no extra rights. `-n` and `-m` give it its own network and mounts, and the throwaway `/run` holds the `ip netns` names. When the command ends, the whole lab disappears, so there's nothing to clean up and you can run it again. The capture and lease file stay in the lesson folder, owned by you.

The client's log shows only the two messages it sent ("select" is BusyBox's word for Request). The capture shows all four. Reading a saved capture needs no special rights, so this runs as you, outside any namespace. First, the Discover and the Offer in full (`-v` prints the DHCP fields and `-c 2` stops after two packets):

**Linux**

```bash
# First two packets of the exchange in detail (-v)
tcpdump -nn -v -r dora.pcap -c 2
```

```text
reading from file dora.pcap, link-type EN10MB (Ethernet), snapshot length 262144
05:56:27.594447 IP (tos 0x0, ttl 64, id 0, offset 0, flags [none], proto UDP (17), length 328)
    0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 02:00:00:00:30:70, length 300, xid 0x633d2b54, Flags [none]
	  Client-Ethernet-Address 02:00:00:00:30:70
	  Vendor-rfc1048 Extensions
	    Magic Cookie 0x63825363
	    DHCP-Message (53), length 1: Discover
	    Requested-IP (50), length 4: 10.20.30.120
	    MSZ (57), length 2: 576
	    Parameter-Request (55), length 7: 
	      Subnet-Mask (1), Default-Gateway (3), Domain-Name-Server (6), Hostname (12)
	      Domain-Name (15), BR (28), NTP (42)
	    Vendor-Class (60), length 12: "udhcp 1.36.1"
	    Client-ID (61), length 7: ether 02:00:00:00:30:70
05:56:27.622383 IP (tos 0x0, ttl 64, id 0, offset 0, flags [none], proto UDP (17), length 328)
    10.20.30.1.67 > 255.255.255.255.68: BOOTP/DHCP, Reply, length 300, xid 0x633d2b54, Flags [none]
	  Your-IP 10.20.30.120
	  Client-Ethernet-Address 02:00:00:00:30:70
	  Vendor-rfc1048 Extensions
	    Magic Cookie 0x63825363
	    DHCP-Message (53), length 1: Offer
	    Server-ID (54), length 4: 10.20.30.1
	    Lease-Time (51), length 4: 3600
	    Subnet-Mask (1), length 4: 255.255.255.0
	    Default-Gateway (3), length 4: 10.20.30.1
	    Domain-Name-Server (6), length 4: 10.20.30.65
	    Domain-Name (15), length 8: "lab.test"
```

Read them top to bottom:

1. **Discover.** The source is `0.0.0.0.68`, address zero and client port 68. The destination is `255.255.255.255.67`, the broadcast address and server port 67. The client identifies itself only by its MAC address, `02:00:00:00:30:70`, lists the options it wants under `Parameter-Request` and names the address it would like under `Requested-IP`. (tcpdump labels every DHCP message "BOOTP" because DHCP was built on the older Bootstrap Protocol; option 53, `DHCP-Message`, says which DHCP step it is.)
2. **Offer.** The server at 10.20.30.1 offers `Your-IP 10.20.30.120` with every setting from the configuration file: mask, router, DNS server, domain and a 3,600-second lease.

The Request and ACK repeat most of that. This block picks out the lines that tell the four messages apart (`grep -E` keeps every line that matches any of the patterns separated by `|`):

**Linux**

```bash
# All four packets in detail, keeping only the lines with the key DHCP fields
tcpdump -nn -v -r dora.pcap 2>/dev/null | grep -E 'BOOTP|Your-IP|DHCP-Message|Requested-IP|Server-ID'
```

```text
    0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 02:00:00:00:30:70, length 300, xid 0x633d2b54, Flags [none]
	    DHCP-Message (53), length 1: Discover
	    Requested-IP (50), length 4: 10.20.30.120
    10.20.30.1.67 > 255.255.255.255.68: BOOTP/DHCP, Reply, length 300, xid 0x633d2b54, Flags [none]
	  Your-IP 10.20.30.120
	    DHCP-Message (53), length 1: Offer
	    Server-ID (54), length 4: 10.20.30.1
    0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 02:00:00:00:30:70, length 300, xid 0x633d2b54, Flags [none]
	    DHCP-Message (53), length 1: Request
	    Requested-IP (50), length 4: 10.20.30.120
	    Server-ID (54), length 4: 10.20.30.1
    10.20.30.1.67 > 255.255.255.255.68: BOOTP/DHCP, Reply, length 300, xid 0x633d2b54, Flags [none]
	  Your-IP 10.20.30.120
	    DHCP-Message (53), length 1: ACK
	    Server-ID (54), length 4: 10.20.30.1
```

3. **Request.** Still from 0.0.0.0 and still broadcast, the client names the address it wants (`Requested-IP`) and the server it chose (`Server-ID`). The `xid` (transaction ID) on each `BOOTP` line is the same in all four messages, which is how both sides match them up. The client picks it at random, so yours changes every run.
4. **ACK.** The server confirms. From now on, until renewal, 10.20.30.120 belongs to that MAC address.

Notice what is *not* here: nothing proves the Offer came from Northstar's real server. Any machine that answered first with a different `Default-Gateway` would have been believed.

Finally, look at the server's record:

**Linux**

```bash
# List the leases the server recorded in the file leases (-f)
busybox dumpleases -f leases
```

```text
Mac Address       IP Address      Host Name           Expires in
02:00:00:00:30:70 10.20.30.120                        00:59:58
```

This is the evidence that answers "whose laptop?": a MAC address, an IP address and a time. Two cautions. The record shows the lease *now*; for a past event you need the server's logs or lease data from that time, since addresses get reused. And a MAC address identifies a network interface, not a person, and can be changed in software. It points to a device, which your asset inventory ties to an owner.

### Check your understanding

1. Explain to a classmate why a DHCP Discover goes from 0.0.0.0 to 255.255.255.255.
2. A client gets a 3,600-second lease. Explain to a classmate when it first tries to renew under the RFC 2131 defaults, and why then.
3. A rogue DHCP server hands out the correct addresses but sets option 6 to an attacker's machine. What can the attacker now do, and what switch feature prevents the rogue server's replies from reaching clients?

## ICMP and ICMPv6

### The problem

IP delivers packets on a best-effort basis. When a router can't forward a packet, or a host gets a packet for a service it doesn't run, the packet is dropped. If nobody said anything, the sender would just wait, and every failure would look the same: silence. Networks need a way to report *why* something failed.

### Error and test messages for IP

**ICMP** is IP's companion protocol for error reports and simple tests, defined for IPv4 in RFC 792. **ICMPv6**, defined in RFC 4443, does the same job for IPv6 and more besides. ICMP messages travel inside IP packets but aren't TCP or UDP: they have no ports. Instead, each message has a **type**, which says what kind of message it is, and a **code**, which gives detail.

The messages you'll meet most:

| Message | ICMP (IPv4) type | ICMPv6 type | What it tells you |
| --- | --- | --- | --- |
| Echo request and echo reply | 8 and 0 | 128 and 129 | "Are you there?" and "Yes." This is what `ping` sends. |
| Destination unreachable | 3 | 1 | The packet couldn't be delivered. The code says why: 0 network, 1 host, 3 port unreachable in IPv4. |
| Time exceeded | 11 | 3 | A router dropped the packet because its TTL (called hop limit in IPv6) reached zero. |
| Packet too big | (type 3, code 4 in IPv4) | 2 | The packet was too large for the next link. Path MTU discovery depends on this. |

An ICMP error is sent back to the packet's source, and it carries the start of the packet that failed. That's how the sender's system knows which connection or program the error belongs to.

ICMPv6 is not optional in IPv6. Neighbor Discovery, which IPv6 uses instead of ARP and to find routers, is made of ICMPv6 messages, as you saw in [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3). RFC 4861 defines five: router solicitation, router advertisement, neighbor solicitation, neighbor advertisement and redirect. Block ICMPv6 and IPv6 stops working.

### Why "block all ICMP" is the wrong rule

ICMP gets blamed for attacks, so some administrators block all of it. That breaks things. The best-known casualty is path MTU discovery: a host that never receives "packet too big" keeps sending packets that are too large, and connections hang. That's the black hole from [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5).

For IPv6, RFC 4890, an informational document, lists messages that must not be dropped by a firewall in transit, including destination unreachable, packet too big, time exceeded (code 0) and echo request and reply. The right approach is to allow the error messages networks need and decide deliberately about the rest, for example whether outsiders may ping your servers.

ICMP does carry real risks, and each has a defense:

- **Reconnaissance.** Echo replies tell an outsider which addresses are alive. Many organizations drop echo requests from the internet at the edge while allowing ICMP errors.
- **Covert channels.** Echo messages can carry arbitrary data, so malware can hide commands or stolen data inside pings. MITRE ATT&CK, a free public catalog of attacker techniques in which each technique has an ID, lists this under Non-Application Layer Protocol (T1095) and suggests watching for ICMP from unusual programs and pings in odd patterns or sizes.

### Worked example: four ICMP messages in one capture

The DHCP lab vanished when its line ended. The rest of the lesson uses the three-host layout from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6) (`ws` 10.20.30.70, `rtr` 10.20.30.1 and 10.20.40.1, `portal` 10.20.40.10), plus IPv6 addresses on the staff network. This block creates it as `three-lab.sh`:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/dhcp-icmp-ntp
# Write three-lab.sh (up to SH): ws, rtr and portal with IPv4 addresses, routes and forwarding, plus IPv6 on the staff link
cat > three-lab.sh <<'SH'
# Three-host lab: ws (staff), rtr (router), portal (servers).
set -e
for ns in ws rtr portal; do ip netns add $ns; ip -n $ns link set lo up; done
ip link add ws0 netns ws type veth peer name r30 netns rtr
ip link add r40 netns rtr type veth peer name p0 netns portal
ip -n rtr addr add 10.20.30.1/24 dev r30; ip -n rtr addr add 10.20.40.1/24 dev r40
ip -n rtr addr add 2001:db8:30::1/64 dev r30 nodad
ip -n rtr link set r30 up; ip -n rtr link set r40 up
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip -n ws addr add 10.20.30.70/24 dev ws0
ip -n ws addr add 2001:db8:30::70/64 dev ws0 nodad
ip -n ws link set ws0 up
ip -n ws route add default via 10.20.30.1
ip -n portal addr add 10.20.40.10/24 dev p0; ip -n portal link set p0 up
ip -n portal route add default via 10.20.40.1
SH
```

(The `for ns in ws rtr portal; do ...; done` line runs the same two commands once for each name, and `sysctl -qw net.ipv4.ip_forward=1` turns on IP forwarding in the router only. `nodad` skips duplicate address detection so the IPv6 address is usable at once.) Each run below builds the lab, runs one step and throws it away; rebuilding takes well under a second. First, a normal ping:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/dhcp-icmp-ntp
# Build the three-host lab in a throwaway namespace and ping the portal twice
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash three-lab.sh && ip netns exec ws ping -c 2 10.20.40.10'
```

```text
PING 10.20.40.10 (10.20.40.10) 56(84) bytes of data.
64 bytes from 10.20.40.10: icmp_seq=1 ttl=63 time=0.034 ms
64 bytes from 10.20.40.10: icmp_seq=2 ttl=63 time=0.032 ms

--- 10.20.40.10 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1032ms
rtt min/avg/max/mdev = 0.032/0.033/0.034/0.001 ms
```

The `ttl=63` tells you the reply crossed one router. Second, ping a network the router has no route to:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/dhcp-icmp-ntp
# Build the lab and ping 10.20.50.5, a network the router has no route to
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash three-lab.sh && ip netns exec ws ping -c 2 10.20.50.5'
```

```text
PING 10.20.50.5 (10.20.50.5) 56(84) bytes of data.
From 10.20.30.1 icmp_seq=1 Destination Net Unreachable
From 10.20.30.1 icmp_seq=2 Destination Net Unreachable

--- 10.20.50.5 ping statistics ---
2 packets transmitted, 0 received, +2 errors, 100% packet loss, time 1028ms

```

The answer came from 10.20.30.1, not from the target. The router is telling you *where* the path ended. This block creates and runs `icmp-tests.sh`, which captures on the workstation while it repeats both pings (quietly) and adds an IPv6 ping to the router and a UDP message to a port nothing listens on (`nc -u` sends over UDP, and `-w1` gives up after one second):

**Linux**

```bash
# Write icmp-tests.sh: capture on ws while it pings the portal, an unreachable network and the router over IPv6, and sends one UDP packet to a closed port
cat > icmp-tests.sh <<'SH'
ip netns exec ws tcpdump -Z root -i ws0 -w icmp.pcap 2>tcpdump-icmp.log &
CAP=$!
sleep 1
ip netns exec ws ping -c 2 10.20.40.10 >/dev/null
ip netns exec ws ping -c 2 10.20.50.5 >/dev/null
ip netns exec ws ping -6 -c 1 2001:db8:30::1 >/dev/null
echo hi | ip netns exec ws nc -u -w1 10.20.40.10 5555
sleep 1
kill $CAP
wait
SH
# Build the lab in a throwaway namespace and run the ICMP tests (prints nothing)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash three-lab.sh && bash icmp-tests.sh'
```

It prints nothing. Read the capture; the filter leaves out background messages a new IPv6 interface sends from its link-local address:

**Linux**

```bash
# Read the ICMP messages, leaving out IPv6 background messages from link-local addresses
tcpdump -nn -r icmp.pcap 'icmp or (icmp6 and net 2001:db8:30::/64)' 2>/dev/null
```

```text
05:56:32.854987 IP 10.20.30.70 > 10.20.40.10: ICMP echo request, id 692, seq 1, length 64
05:56:32.855000 IP 10.20.40.10 > 10.20.30.70: ICMP echo reply, id 692, seq 1, length 64
05:56:33.870369 IP 10.20.30.70 > 10.20.40.10: ICMP echo request, id 692, seq 2, length 64
05:56:33.870388 IP 10.20.40.10 > 10.20.30.70: ICMP echo reply, id 692, seq 2, length 64
05:56:33.872530 IP 10.20.30.70 > 10.20.50.5: ICMP echo request, id 693, seq 1, length 64
05:56:33.872544 IP 10.20.30.1 > 10.20.30.70: ICMP net 10.20.50.5 unreachable, length 92
05:56:34.894373 IP 10.20.30.70 > 10.20.50.5: ICMP echo request, id 693, seq 2, length 64
05:56:34.894387 IP 10.20.30.1 > 10.20.30.70: ICMP net 10.20.50.5 unreachable, length 92
05:56:34.896359 IP6 2001:db8:30::70 > ff02::1:ff00:1: ICMP6, neighbor solicitation, who has 2001:db8:30::1, length 32
05:56:34.896370 IP6 2001:db8:30::1 > 2001:db8:30::70: ICMP6, neighbor advertisement, tgt is 2001:db8:30::1, length 32
05:56:34.896373 IP6 2001:db8:30::70 > 2001:db8:30::1: ICMP6, echo request, id 694, seq 1, length 64
05:56:34.896377 IP6 2001:db8:30::1 > 2001:db8:30::70: ICMP6, echo reply, id 694, seq 1, length 64
05:56:34.899531 IP 10.20.40.10 > 10.20.30.70: ICMP 10.20.40.10 udp port 5555 unreachable, length 39
```

What each pair shows:

- **Echo request and reply** (types 8 and 0). The `id` matches a reply to its ping program; `seq` counts the pings.
- **Net unreachable** (type 3, code 0), from the router, once for each echo request, naming the destination it couldn't reach.
- **ICMPv6 Neighbor Discovery, then echo.** Before the IPv6 ping could leave, the workstation had to find the router's MAC address, and it did that with ICMPv6 too. Drop ICMPv6 and this exchange never completes.
- **Port unreachable** (type 3, code 3), from the portal itself. UDP has no reset, so the host reports a closed UDP port with ICMP instead. `nc` printed nothing: the error showed only in the capture.

### Worked example: how traceroute uses time exceeded

**Traceroute** finds the routers on a path by sending packets with the TTL set to 1, then 2, then 3, and so on. Each router that drops a packet because its TTL ran out sends back a time exceeded message, revealing its address. When a packet finally reaches the destination, the destination answers with port unreachable (for UDP probes), which tells traceroute it has arrived.

**Linux**

```bash
# Write trace.sh: capture on ws while busybox traceroute maps the path to the portal (-n numbers only)
cat > trace.sh <<'SH'
ip netns exec ws tcpdump -Z root -i ws0 -w trace.pcap 2>tcpdump-trace.log &
CAP=$!
sleep 1
ip netns exec ws busybox traceroute -n 10.20.40.10
sleep 1
kill $CAP
wait
SH
# Build the lab in a throwaway namespace and run the trace
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash three-lab.sh && bash trace.sh'
```

```text
traceroute to 10.20.40.10 (10.20.40.10), 30 hops max, 46 byte packets
 1  10.20.30.1  0.004 ms  0.003 ms  0.002 ms
 2  10.20.40.10  0.002 ms  0.002 ms  0.002 ms
```

The `-n` prints addresses as numbers instead of looking up names. Traceroute sends three probes per hop. Hop 1 is the router; hop 2 is the portal. A `*` means a probe got no answer in time. Routers, Linux included, limit how fast they send ICMP errors, so an odd `*` usually means rate limiting, and where one appears changes from run to run. The capture shows probes and answers:

**Linux**

```bash
# Read the trace's UDP probes and the ICMP replies
tcpdump -nn -r trace.pcap 'udp or icmp' 2>/dev/null
```

```text
05:56:36.958475 IP 10.20.30.70.60325 > 10.20.40.10.33435: UDP, length 18
05:56:36.958486 IP 10.20.30.1 > 10.20.30.70: ICMP time exceeded in-transit, length 54
05:56:36.958596 IP 10.20.30.70.60325 > 10.20.40.10.33436: UDP, length 18
05:56:36.958604 IP 10.20.30.1 > 10.20.30.70: ICMP time exceeded in-transit, length 54
05:56:36.958717 IP 10.20.30.70.60325 > 10.20.40.10.33437: UDP, length 18
05:56:36.958723 IP 10.20.30.1 > 10.20.30.70: ICMP time exceeded in-transit, length 54
05:56:36.958734 IP 10.20.30.70.60325 > 10.20.40.10.33438: UDP, length 18
05:56:36.958749 IP 10.20.40.10 > 10.20.30.70: ICMP 10.20.40.10 udp port 33438 unreachable, length 54
05:56:36.958832 IP 10.20.30.70.60325 > 10.20.40.10.33439: UDP, length 18
05:56:36.958840 IP 10.20.40.10 > 10.20.30.70: ICMP 10.20.40.10 udp port 33439 unreachable, length 54
05:56:36.958924 IP 10.20.30.70.60325 > 10.20.40.10.33440: UDP, length 18
05:56:36.958931 IP 10.20.40.10 > 10.20.30.70: ICMP 10.20.40.10 udp port 33440 unreachable, length 54
```

Each probe uses the next destination port up from 33435, so traceroute can match answers to probes. The first three leave with TTL 1, and the router answers time exceeded. Later ones reach the portal, which answers port unreachable. A probe with no ICMP line after it is a `*`.

### Check your understanding

4. A ping to a server reports "Destination Host Unreachable" from your default gateway's address. Did your echo request reach the server? What does the source of the error tell you?
5. A colleague proposes dropping all ICMPv6 at Northstar's firewall "to be safe." Name two things that would break.
6. A workstation sends thousands of 1,000-byte echo requests an hour to one internet address. Explain to a colleague why that's suspicious and which ATT&CK technique fits.

## NTP and time evidence

### The problem

Every investigation is built by putting log lines from different systems in order. That only works if the systems agree on the time. Clocks drift: a cheap crystal gains or loses seconds a day, and a virtual machine resumed from a snapshot can be hours behind. If the firewall says a connection happened at 10:14:02 and the file server's clock is 95 seconds slow, the download appears to happen *before* the connection that caused it. Your timeline now tells a story that didn't happen.

Time also matters to authentication. Kerberos, the login protocol behind Windows domains, rejects messages whose timestamps are too far off: MIT's Kerberos documentation sets the default allowed clock skew at 300 seconds, five minutes. TLS certificates have validity dates, so a client whose clock is a year wrong rejects good certificates or accepts expired ones. A wrong clock is an evidence problem and an outage waiting to happen.

### How NTP keeps clocks in agreement

NTP version 4, defined in RFC 5905, lets a client set its clock from a server over the network. It runs over UDP port 123. NTP timestamps count seconds from 1 January 1900 UTC (unlike Unix time, which counts from 1970).

Servers are arranged in a hierarchy of strata. A **stratum** number says how far a clock is from a real time source. Stratum 1 servers are attached directly to a reference clock such as GPS. A server that syncs from a stratum 1 server is stratum 2, and so on up to 15. Stratum 16 means "unsynchronized: don't trust me." Lower isn't automatically better; a nearby stratum 2 server on your own network is usually right.

One exchange gives the client four timestamps, written here in lower case so they aren't confused with the DHCP timers T1 and T2:

- t1: when the client sent its request (client clock)
- t2: when the server received it (server clock)
- t3: when the server sent its reply (server clock)
- t4: when the client received the reply (client clock)

From these, RFC 5905 defines the **clock offset**, how far the client's clock is from the server's, as ((t2 minus t1) plus (t3 minus t4)) divided by 2, and the **round-trip delay** as (t4 minus t1) minus (t3 minus t2). A positive offset means the server is ahead, so the client should move its clock forward.

To see why, imagine the network took no time at all. Then t1 and t2 are the same moment read on two different clocks, so t2 minus t1 is simply how far the server's clock reads ahead of the client's, and so is t3 minus t4. If the server's clock reads 10:12:25 when the client's reads 10:14:00, both differences are minus 95 seconds, their average is minus 95, and the minus sign tells you the server is behind. Averaging the two directions cancels the network travel time, as long as the trip takes equally long each way. A full NTP client such as chrony repeats this against several servers and adjusts the clock gradually.

**Simple Network Time Protocol (SNTP)** is a cut-down version that does a single exchange like this without NTP's filtering and server selection. It's fine for devices that need roughly correct time. Its old specification, RFC 4330, was replaced by RFC 5905, which now describes SNTP as a subset of NTP. Ubuntu releases before 25.10, including 24.04, set the clock with systemd-timesyncd, a service that implements only SNTP; since Ubuntu 25.10, chrony, a full NTP client, is the default.

### Securing time

Plain NTP isn't authenticated. An attacker on the path can change replies and shift a client's clock, breaking Kerberos logins, reviving expired certificates or scrambling evidence. **Network Time Security (NTS)**, RFC 8915 (September 2020), fixes most of this. The client first contacts the server's key-establishment service over TLS on TCP port 4460, then uses the keys it gets to authenticate every NTP packet. RFC 8915 is honest about one limit: no cryptography stops an attacker who *delays* packets unevenly in one direction, because that changes the measured offset without changing any bytes. It also limits the damage: such an attacker can shift the measured offset by at most half the round-trip delay, and using several time sources over different network paths makes the attack harder.

For an investigator, the practical rules are:

- Point every system at the same internal NTP servers, and point those at a few trusted upstream sources.
- Log in UTC, or record the time zone with every timestamp, as [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6) requires.
- When you collect evidence from a system, record its clock offset at the time. If you can't, say so under "What I don't know."

### Worked example: measuring an offset

The lab has no NTP server, so this block creates two short standard-library Python scripts: `sntp_server.py`, a minimal SNTP server whose optional "skew" in seconds simulates a wrong clock, and `sntp_query.py`, a client that does one exchange and applies the RFC 5905 formulas:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/dhcp-icmp-ntp
# Write sntp_server.py (up to PY): a minimal time server that can run a set number of seconds fast or slow (skew)
cat > sntp_server.py <<'PY'
# sntp_server.py: minimal SNTP server for the lab. usage: sntp_server.py BIND_ADDR [SKEW_SECONDS]
import socket, struct, sys, time
NTP_EPOCH = 2208988800                      # seconds from 1900-01-01 to 1970-01-01
bind, skew = sys.argv[1], float(sys.argv[2]) if len(sys.argv) > 2 else 0.0
def ts(t):
    t += NTP_EPOCH
    return struct.pack('>II', int(t), int((t % 1) * 2**32))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((bind, 123))
while True:
    data, addr = s.recvfrom(48)
    recv = time.time() + skew
    reply = bytearray(48)
    reply[0] = (0 << 6) | (4 << 3) | 4      # LI 0, version 4, mode 4 (server)
    reply[1] = 2                            # stratum 2
    reply[2] = 6; reply[3] = 0xEC           # poll 6, precision -20
    reply[12:16] = socket.inet_aton('10.20.40.1')    # reference ID: its upstream
    reply[16:24] = ts(recv - 30)            # reference time
    reply[24:32] = data[40:48]              # originate = client's transmit
    reply[32:40] = ts(recv)
    reply[40:48] = ts(time.time() + skew)
    s.sendto(bytes(reply), addr)
PY
# Write sntp_query.py (up to PY): asks a time server once and prints its time, the offset and the delay
cat > sntp_query.py <<'PY'
# sntp_query.py: ask an NTP server for the time once. usage: sntp_query.py SERVER
import socket, struct, sys, time
NTP_EPOCH = 2208988800
def unpack(b):
    sec, frac = struct.unpack('>II', b)
    return sec - NTP_EPOCH + frac / 2**32
req = bytearray(48); req[0] = (0 << 6) | (4 << 3) | 3    # version 4, mode 3 (client)
t1 = time.time()
req[40:48] = struct.pack('>II', int(t1 + NTP_EPOCH), int((t1 % 1) * 2**32))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
s.sendto(bytes(req), (sys.argv[1], 123))
data, _ = s.recvfrom(48); t4 = time.time()
t2, t3 = unpack(data[32:40]), unpack(data[40:48])
offset = ((t2 - t1) + (t3 - t4)) / 2
delay = (t4 - t1) - (t3 - t2)
print('server   %s' % sys.argv[1])
print('stratum  %d' % data[1])
print('server time  %s UTC' % time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(t3)))
print('local time   %s UTC' % time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(t4)))
print('offset   %+.3f s' % offset)
print('delay    %.3f s' % delay)
PY
```

Read the Python the way [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) showed: the comments name each field.

This block creates `sntp-run.sh`, which starts the server on the router with a skew, optionally captures, queries once from the workstation and stops what it started:

**Linux**

```bash
# Write sntp-run.sh: start the time server on rtr with the skew you give, capture if you give a file name, query it from ws, stop everything
cat > sntp-run.sh <<'SH'
# usage: bash sntp-run.sh SKEW_SECONDS [CAPTURE_FILE]
ip netns exec rtr python3 sntp_server.py 10.20.30.1 "$1" &
SRV=$!
CAP=
if [ -n "$2" ]; then
  ip netns exec ws tcpdump -Z root -i ws0 -w "$2" udp port 123 2>tcpdump-ntp.log &
  CAP=$!
fi
sleep 1
ip netns exec ws python3 sntp_query.py 10.20.30.1
sleep 1
kill $SRV $CAP
wait
SH
```

`"$1"` is the skew you pass, and `if [ -n "$2" ]; then ... fi` runs the capture only when you give a second argument, the capture file name.

Run the server with no skew, capturing the exchange into `ntp.pcap`:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/dhcp-icmp-ntp
# Build the lab and query a correct server (skew 0), capturing to ntp.pcap
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash three-lab.sh && bash sntp-run.sh 0 ntp.pcap'
```

```text
server   10.20.30.1
stratum  2
server time  2026-11-09 05:56:39 UTC
local time   2026-11-09 05:56:39 UTC
offset   +0.000 s
delay    0.000 s
```

All namespaces share one system clock, so the offset is zero. Now run the server with its clock 95 seconds behind. Each run builds a fresh network namespace with its own set of ports, so the last run's server can't be in the way:

**Linux**

```bash
# Build the lab and query a server 95 seconds slow (skew -95)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash three-lab.sh && bash sntp-run.sh -95'
```

```text
server   10.20.30.1
stratum  2
server time  2026-11-09 05:55:06 UTC
local time   2026-11-09 05:56:41 UTC
offset   -95.000 s
delay    0.000 s
```

The offset is negative: the server is 95 seconds behind, and a client that trusted it would set its clock back 95 seconds. If this were the file server's time source, its log of the 10:14 download would be stamped about 10:12:27, and the timeline would get the order wrong. The first exchange's capture, narrowed to the server's reply, shows the timestamps on the wire:

**Linux**

```bash
# Read the server's NTP reply (from port 123) in detail
tcpdump -nn -v -r ntp.pcap 'udp src port 123' 2>/dev/null
```

```text
05:56:39.046129 IP (tos 0x0, ttl 64, id 14722, offset 0, flags [DF], proto UDP (17), length 76)
    10.20.30.1.123 > 10.20.30.70.56665: NTPv4, Server, length 48
	Leap indicator:  (0), Stratum 2 (secondary reference), poll 6 (64s), precision -20
	Root Delay: 0.000000, Root dispersion: 0.000000, Reference-ID: 0x0a142801
	  Reference Timestamp:  4003192569.046093463 (2026-11-09T05:56:09Z)
	  Originator Timestamp: 4003192599.045960187 (2026-11-09T05:56:39Z)
	  Receive Timestamp:    4003192599.046093463 (2026-11-09T05:56:39Z)
	  Transmit Timestamp:   4003192599.046114921 (2026-11-09T05:56:39Z)
	    Originator - Receive Timestamp:  +0.000133275
	    Originator - Transmit Timestamp: +0.000154733
```

The Originator Timestamp is the client's t1 copied back, the Receive Timestamp is t2 and the Transmit Timestamp is t3; the client notes t4 when the reply arrives. The big numbers are seconds since 1900: subtract 2,208,988,800 (the seconds from 1900 to 1970) from the whole seconds and you get Unix time; tcpdump shows that moment in parentheses as a UTC date and time. The last two lines are tcpdump's own arithmetic: despite their labels, `Originator - Receive Timestamp` is the Receive time minus the Originator time, t2 minus t1, and `Originator - Transmit Timestamp` is t3 minus t1. Nothing in this packet proves it came from 10.20.30.1. That's the gap NTS closes.

On a real system running chrony, `chronyc tracking` shows the current offset and stratum, and `chronyc sources` shows the servers in use. On a system using systemd-timesyncd, `timedatectl timesync-status` shows the server, stratum and offset instead.

### Check your understanding

7. A client sends at t1 = 100.000, the server receives at t2 = 160.010, the server replies at t3 = 160.012 and the client receives at t4 = 100.022 (all in seconds). What is the clock offset, and which clock is ahead?
8. Explain to a colleague how an attacker who shifts a domain-joined workstation's clock by ten minutes can make its logins fail.
9. What does NTS protect, and what kind of attack does RFC 8915 say it can't stop?

## Common mistakes

**Treating a DHCP lease as proof of who did something.** A lease ties an IP address to a MAC address for a period. It doesn't name a person, MAC addresses can be changed, and addresses are reused. Use the lease record for the exact time, follow the MAC address to a device and the device to its owner, and say how confident each link is.

**Blocking all ICMP.** It looks safe and quietly breaks path MTU discovery, error reporting and, for IPv6, Neighbor Discovery. Connections hang instead of failing cleanly, and troubleshooting gets harder for everyone. Allow the error messages the network needs (RFC 4890 lists them for ICMPv6) and decide deliberately about echo requests from outside.

**Reading a `*` in traceroute as a broken router.** Many routers rate-limit or don't send ICMP errors at all, so a missing answer for one probe or even a whole hop is normal. What matters is whether later hops and the destination answer. A path that stops for good, or shows `!N` (network unreachable) or `!H` (host unreachable), is the real signal.

**Assuming everyone's clock agrees.** Lining up logs from different systems without checking their clocks produces timelines with events in the wrong order. Record each system's time zone and clock offset when you collect its logs, and say so when you couldn't.

**Thinking ping failing means the host is down.** A host or firewall may drop echo requests while the services you care about work fine. Ping is a quick first test, not proof. If ping fails, test the actual service (a TCP connection to its port) before concluding anything.

## Try it

This exercise takes about 60 minutes, in the WSL2 Ubuntu 24.04 terminal from Module 1 (or the Ubuntu lab guest), in the lesson folder with the scripts from this lesson. Nothing here needs `sudo` or an install beyond BusyBox from Before you start. If you can't run a lab, use the output printed under each step as your supplied data and answer the same questions from it.

1. **DHCP lease evidence.**

    Purpose: Watch a second laptop get a lease with different settings, and turn the capture and the lease file into a dated evidence statement.

    Do: A second laptop joins the staff network: MAC address 02:00:00:00:30:99, and this time the server hands out 20-minute leases. This block makes a copy of the server configuration with a 1,200-second lease and its own lease file, and a copy of the DHCP step that uses it. The laptop doesn't ask for any particular address, so the server picks one from its pool:

    **Linux**

    ```bash
    # Go to the lab folder
    cd ~/m5lab/dhcp-icmp-ntp
    # Make udhcpd-tryit.conf: a copy with a 1200-second lease and its own lease file (each -e is one replacement)
    sed -e 's/^option lease 3600$/option lease 1200/' -e 's/^lease_file leases$/lease_file leases-tryit/' udhcpd.conf > udhcpd-tryit.conf
    # Create that empty lease file
    touch leases-tryit
    # Make tryit-dhcp.sh from dora.sh: new capture file and config, and no -r (no requested address)
    sed -e 's/dora\.pcap/tryit.pcap/' -e 's/udhcpd\.conf/udhcpd-tryit.conf/' -e 's/ -r 10\.20\.30\.120//' dora.sh > tryit-dhcp.sh
    ```

    `sed` copies a file and changes it on the way. Each `-e 's/OLD/NEW/'` replaces text that matches OLD with NEW; `^` and `$` mean "start of line" and "end of line", so only a whole matching line changes; `\.` means a real dot (a bare `.` matches any character); and `>` saves the result in a new file. The first `sed` sets the lease to 1,200 seconds and points the server at a new lease file, `leases-tryit`. `touch` creates that lease file empty, the way you created `leases` earlier. The second `sed` builds `tryit-dhcp.sh` from `dora.sh`: it captures into `tryit.pcap`, starts the server with `udhcpd-tryit.conf`, and deletes ` -r 10.20.30.120` so the client asks for no particular address.

    Run it, passing the new laptop's MAC address to `dhcp-lab.sh` as its first argument:

    **Linux**

    ```bash
    # Build the DHCP lab with a different MAC and run your exchange
    unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash dhcp-lab.sh 02:00:00:00:30:99 && bash tryit-dhcp.sh'
    ```

    ```text
    udhcpc: started, v1.36.1
    udhcpc: broadcasting discover
    udhcpc: broadcasting select for 10.20.30.135, server 10.20.30.1
    udhcpc: lease of 10.20.30.135 obtained from 10.20.30.1, lease time 1200
    bound: ip=10.20.30.135 subnet=255.255.255.0 router=10.20.30.1 dns=10.20.30.65 domain=lab.test lease=1200
    ```

    Now read the evidence. `TZ=UTC` in front of a command sets the time zone for that one command, so tcpdump prints times in UTC, and `-tttt` adds the date. The `grep` keeps the first line of each packet (the one with the time) and the lines with the transaction ID, the offered address, the lease time and the message type:

    **Linux**

    ```bash
    # Read your capture with full UTC dates (-tttt), keeping the header, xid, offered address, lease time and message type lines
    TZ=UTC tcpdump -nn -tttt -v -r tryit.pcap 2>/dev/null | grep -E ' IP \(|xid|Your-IP|Lease-Time|DHCP-Message'
    # List the leases in your lease file
    busybox dumpleases -f leases-tryit
    ```

    ```text
    2026-11-13 02:16:06.547042 IP (tos 0x0, ttl 64, id 0, offset 0, flags [none], proto UDP (17), length 328)
        0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 02:00:00:00:30:99, length 300, xid 0xfd380d34, Flags [none]
    	    DHCP-Message (53), length 1: Discover
    2026-11-13 02:16:08.563053 IP (tos 0x0, ttl 64, id 0, offset 0, flags [none], proto UDP (17), length 328)
        10.20.30.1.67 > 255.255.255.255.68: BOOTP/DHCP, Reply, length 300, xid 0xfd380d34, Flags [none]
    	  Your-IP 10.20.30.135
    	    DHCP-Message (53), length 1: Offer
    	    Lease-Time (51), length 4: 1200
    2026-11-13 02:16:08.579004 IP (tos 0x0, ttl 64, id 0, offset 0, flags [none], proto UDP (17), length 328)
        0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 02:00:00:00:30:99, length 300, xid 0xfd380d34, secs 2, Flags [none]
    	    DHCP-Message (53), length 1: Request
    2026-11-13 02:16:08.587007 IP (tos 0x0, ttl 64, id 0, offset 0, flags [none], proto UDP (17), length 328)
        10.20.30.1.67 > 255.255.255.255.68: BOOTP/DHCP, Reply, length 300, xid 0xfd380d34, Flags [none]
    	  Your-IP 10.20.30.135
    	    DHCP-Message (53), length 1: ACK
    	    Lease-Time (51), length 4: 1200
    Mac Address       IP Address      Host Name           Expires in
    02:00:00:00:30:99 10.20.30.135                        00:19:58
    ```

    Write down the transaction ID, the offered address, the lease time and the time (in UTC) when the client will first try to renew. Then write a one-line evidence statement in the form "At [time and time zone], [IP] was leased to [MAC]."

    Expected: The client's log ends with a `bound:` line that shows `lease=1200` and an address from 10.20.30.100 to 10.20.30.150. The capture shows four messages, Discover, Offer, Request and ACK, all with the same `xid`, and the Offer and ACK carry `Lease-Time (51)` with the value 1200. The `dumpleases` line pairs 02:00:00:00:30:99 with the same address, expiring in just under 20 minutes.

    If it differs: If there's no `bound:` line, read the server's messages with `cat udhcpd.log`, and check the copied configuration with `grep lease udhcpd-tryit.conf`: it must show `lease_file leases-tryit` and `option lease 1200`. If `Lease-Time` still says 3600, the first `sed` didn't match: compare your `udhcpd.conf` with the one in the worked example, letter for letter. If tcpdump can't open `tryit.pcap`, the second `sed` didn't match: `grep pcap tryit-dhcp.sh` should show `tryit.pcap`. If `ip` prints an error, check that you typed the whole `unshare ...` line; the lab only works inside it.

2. **Read the Offer the way an attacker would.**

    Purpose: See which DHCP options a rogue server would change to redirect a victim, and confirm that nothing in the packet proves who sent it.

    Do: Print the Discover and the Offer from your capture in full, as in the worked example:

    **Linux**

    ```bash
    # First two packets of your exchange in detail
    tcpdump -nn -v -r tryit.pcap -c 2
    ```

    ```text
    reading from file tryit.pcap, link-type EN10MB (Ethernet), snapshot length 262144
    19:16:06.547042 IP (tos 0x0, ttl 64, id 0, offset 0, flags [none], proto UDP (17), length 328)
        0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 02:00:00:00:30:99, length 300, xid 0xfd380d34, Flags [none]
    	  Client-Ethernet-Address 02:00:00:00:30:99
    	  Vendor-rfc1048 Extensions
    	    Magic Cookie 0x63825363
    	    DHCP-Message (53), length 1: Discover
    	    MSZ (57), length 2: 576
    	    Parameter-Request (55), length 7: 
    	      Subnet-Mask (1), Default-Gateway (3), Domain-Name-Server (6), Hostname (12)
    	      Domain-Name (15), BR (28), NTP (42)
    	    Vendor-Class (60), length 12: "udhcp 1.36.1"
    	    Client-ID (61), length 7: ether 02:00:00:00:30:99
    19:16:08.563053 IP (tos 0x0, ttl 64, id 0, offset 0, flags [none], proto UDP (17), length 328)
        10.20.30.1.67 > 255.255.255.255.68: BOOTP/DHCP, Reply, length 300, xid 0xfd380d34, Flags [none]
    	  Your-IP 10.20.30.135
    	  Client-Ethernet-Address 02:00:00:00:30:99
    	  Vendor-rfc1048 Extensions
    	    Magic Cookie 0x63825363
    	    DHCP-Message (53), length 1: Offer
    	    Server-ID (54), length 4: 10.20.30.1
    	    Lease-Time (51), length 4: 1200
    	    Subnet-Mask (1), length 4: 255.255.255.0
    	    Default-Gateway (3), length 4: 10.20.30.1
    	    Domain-Name-Server (6), length 4: 10.20.30.65
    	    Domain-Name (15), length 8: "lab.test"
    ```

    In the Offer, find the two option lines a rogue server would change to send this laptop's traffic and its name lookups to the attacker's machine, and give their option numbers. Then look for any field that proves the Offer came from Northstar's real server.

    Expected: The second packet is the Offer. It lists `Default-Gateway (3)` as 10.20.30.1 and `Domain-Name-Server (6)` as 10.20.30.65, and `Server-ID (54)` as 10.20.30.1. There's no password or signature anywhere in it.

    If it differs: If tcpdump prints only its `reading from file` line, the capture is empty: run Part 1 again and read `tcpdump-dora.log`, where the copied script sends tcpdump's messages. If the second packet isn't the Offer, read the `DHCP-Message (53)` line of each packet to find it.

3. **Name the ICMPv6 messages IPv6 can't live without.**

    Purpose: Identify ICMPv6 messages in a capture and decide which ones a firewall must let through.

    Do: The worked example's filter hid the messages the workstation sent from its link-local address. Read every ICMPv6 message in `icmp.pcap`, with nothing left out:

    **Linux**

    ```bash
    # Only the ICMPv6 messages in the earlier capture, background ones included
    tcpdump -nn -r icmp.pcap icmp6 2>/dev/null
    ```

    ```text
    19:15:55.742958 IP6 :: > ff02::1:ff6b:b814: ICMP6, neighbor solicitation, who has fe80::68be:a0ff:fe6b:b814, length 32
    19:15:56.446981 IP6 :: > ff02::1:ff7a:9cba: ICMP6, neighbor solicitation, who has fe80::e89b:62ff:fe7a:9cba, length 32
    19:15:56.766966 IP6 fe80::68be:a0ff:fe6b:b814 > ff02::2: ICMP6, router solicitation, length 16
    19:15:57.470987 IP6 fe80::e89b:62ff:fe7a:9cba > ff02::2: ICMP6, router solicitation, length 16
    19:15:58.209088 IP6 2001:db8:30::70 > ff02::1:ff00:1: ICMP6, neighbor solicitation, who has 2001:db8:30::1, length 32
    19:15:58.209108 IP6 2001:db8:30::1 > 2001:db8:30::70: ICMP6, neighbor advertisement, tgt is 2001:db8:30::1, length 32
    19:15:58.209113 IP6 2001:db8:30::70 > 2001:db8:30::1: ICMP6, echo request, id 501, seq 1, length 64
    19:15:58.209120 IP6 2001:db8:30::1 > 2001:db8:30::70: ICMP6, echo reply, id 501, seq 1, length 64
    ```

    For each line, write down the message name tcpdump prints. Mark the ones that are Neighbor Discovery and the ones RFC 4890 says a firewall must not drop. Then answer: if the router dropped every ICMPv6 message it received, which message in this capture would never get its answer, and what would happen to the IPv6 ping?

    Expected: The four lines from the worked example (neighbor solicitation, neighbor advertisement, echo request and echo reply) plus a few more that the worked example's filter hid. The course took this output from a later run, so its times and `id` don't match the worked example's; in your own capture they do.

    If it differs: If tcpdump can't open `icmp.pcap`, run the `icmp-tests.sh` block from the worked example again first. If a line names a message this lesson doesn't cover, write it down as "not covered here" rather than guessing; RFC 4443 in Sources lists the ICMPv6 types.

4. **Traceroute to a network with no route.**

    Purpose: Predict, then read, how traceroute reports a destination unreachable error.

    Do: Before you run the next block, predict what hop 1 will show for a network the router has no route to, given what the router did to pings for that network. In this command, `-w 1` waits one second for each answer instead of the default three, and `-m 4` stops after four hops. Then run it, compare, and name the ICMP message, with its type and code, that produced the result.

    **Linux**

    ```bash
    # Build the lab and trace toward the unreachable network (-w 1 wait 1 s per probe, -m 4 at most 4 hops)
    unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash three-lab.sh && ip netns exec ws busybox traceroute -n -w 1 -m 4 10.20.50.5'
    ```

    ```text
    traceroute to 10.20.50.5 (10.20.50.5), 4 hops max, 46 byte packets
     1  10.20.30.1  0.007 ms !N  0.002 ms !N  *
    ```

    Expected: One hop only, the router 10.20.30.1, with `!N` after each probe that got an answer. A `*` in place of one of them is normal.

    If it differs: If hop 1 shows `*  *  *` and traceroute carries on to hop 4, nothing answered. Run the line again. If it still happens, run the worked example's ping to 10.20.50.5, which should print `Destination Net Unreachable` from 10.20.30.1; if it doesn't, rebuild `three-lab.sh` from the worked example.

5. **Measure a skewed clock and check it against Kerberos.**

    Purpose: Calculate a clock offset from NTP timestamps yourself, then judge what that offset does to Kerberos logins.

    Do: Run the SNTP server with a skew of 400 seconds and query it:

    **Linux**

    ```bash
    # Build the lab and query a server 400 seconds fast
    unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash three-lab.sh && bash sntp-run.sh 400'
    ```

    ```text
    server   10.20.30.1
    stratum  2
    server time  2026-10-30 13:36:39 UTC
    local time   2026-10-30 13:29:59 UTC
    offset   +400.000 s
    delay    0.000 s
    ```

    Now run it again, this time capturing the exchange into `tryit-ntp.pcap`, and read the server's reply:

    **Linux**

    ```bash
    # Same, capturing to tryit-ntp.pcap
    unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash three-lab.sh && bash sntp-run.sh 400 tryit-ntp.pcap'
    # Read the server's reply in detail
    tcpdump -nn -v -r tryit-ntp.pcap 'udp src port 123' 2>/dev/null
    ```

    ```text
    server   10.20.30.1
    stratum  2
    server time  2026-11-13 02:22:54 UTC
    local time   2026-11-13 02:16:14 UTC
    offset   +400.000 s
    delay    0.000 s
    19:16:14.787574 IP (tos 0x0, ttl 64, id 44412, offset 0, flags [DF], proto UDP (17), length 76)
        10.20.30.1.123 > 10.20.30.70.32816: NTPv4, Server, length 48
    	Leap indicator:  (0), Stratum 2 (secondary reference), poll 6 (64s), precision -20
    	Root Delay: 0.000000, Root dispersion: 0.000000, Reference-ID: 0x0a142801
    	  Reference Timestamp:  4003525344.787535190 (2026-11-13T02:22:24Z)
    	  Originator Timestamp: 4003524974.787384271 (2026-11-13T02:16:14Z)
    	  Receive Timestamp:    4003525374.787535190 (2026-11-13T02:22:54Z)
    	  Transmit Timestamp:   4003525374.787558555 (2026-11-13T02:22:54Z)
    	    Originator - Receive Timestamp:  +400.000150918
    	    Originator - Transmit Timestamp: +400.000174283
    ```

    From the reply's last two lines, take t2 minus t1 and t3 minus t1. In the lab the round trip is far shorter than a millisecond, so t4 is almost the same moment as t1, and t3 minus t4 is almost t3 minus t1. Put the two numbers into the offset formula and compare the result with the script's `offset` line. Then answer: which clock is ahead, and by how much? If a Windows domain controller used this server for its time while workstations used a correct source, would the workstations' requests pass Kerberos' clock check with Windows' default policy (5 minutes)? Explain using that clock skew.

    Expected: The script prints `offset   +400.000 s` both times. In the capture, `Originator - Receive Timestamp` and `Originator - Transmit Timestamp` are both a fraction of a millisecond over +400.

    If it differs: If `sntp_query.py` stops with a Python error that ends in `timed out`, the server didn't answer: check that the `sntp-run.sh` line has the number 400 after it, and read `tcpdump-ntp.log`. If the offset is near -400, you typed a minus sign: a negative skew puts the server behind. If tcpdump prints nothing, the second argument (the capture file name) is missing from the `sntp-run.sh` line.

There's nothing to remove afterward: each lab disappeared when its line ended. The scripts and captures stay in `~/m5lab/dhcp-icmp-ntp`.

## Summary

- DHCP hands out addresses and settings through four messages, Discover, Offer, Request and ACK, over UDP ports 67 and 68.
- A lease lasts a fixed time; by default the client renews at half the lease (T1) and asks any server at 87.5 percent (T2).
- DHCP has no authentication, so rogue DHCP servers can redirect traffic; DHCP snooping on switches blocks server replies from untrusted ports.
- Lease records tie an IP address to a MAC address at a time, which makes them evidence, but only for that time and only to a device.
- ICMP and ICMPv6 carry error reports and echo tests, identified by type and code; traceroute works by provoking time exceeded messages.
- Blocking all ICMP breaks networks; RFC 4890 lists ICMPv6 messages that must not be dropped, and IPv6 depends on ICMPv6 for Neighbor Discovery.
- NTP sets clocks from servers over UDP port 123 using four timestamps; strata describe distance from a reference clock.
- Accurate time is evidence and authentication infrastructure: Kerberos allows five minutes of skew by default, and NTS authenticates NTP packets.

### Key terms

- **Dynamic Host Configuration Protocol (DHCP):** A protocol that gives a host its network settings automatically, over UDP ports 67 and 68.
- **DHCP server:** A system that keeps a pool of addresses and hands them out to clients.
- **DHCP client:** A host that asks a DHCP server for an address and settings.
- **DORA:** The four DHCP messages that grant an address: Discover, Offer, Request, Acknowledge.
- **Lease:** Permission from a DHCP server to use an address for a fixed time.
- **T1:** The time, by default half the lease, when a DHCP client asks its server to renew.
- **T2:** The time, by default 87.5 percent of the lease, when a client asks any DHCP server to extend its lease.
- **DHCP options:** Numbered fields in DHCP messages that carry settings such as the subnet mask, router, DNS servers and lease time.
- **Rogue DHCP server:** An unauthorized DHCP server that answers clients, often with a false gateway or DNS server.
- **DHCP snooping:** A switch feature that only lets DHCP server messages through on ports marked as trusted.
- **Lease record:** A DHCP server's record of which MAC address held which IP address, and when.
- **Internet Control Message Protocol (ICMP):** IP's companion protocol for error reports and simple tests such as ping.
- **ICMPv6:** The version of ICMP for IPv6, which also carries Neighbor Discovery and router messages.
- **Type:** The field in an ICMP message that says what kind of message it is, such as echo request or time exceeded.
- **Code:** The field in an ICMP message that gives detail about its type, such as which kind of unreachable.
- **Traceroute:** A tool that finds the routers on a path by sending probes with increasing TTL and reading the time exceeded replies.
- **Network Time Protocol (NTP):** A protocol for setting a computer's clock from servers over the network, on UDP port 123.
- **Stratum:** A number that says how far an NTP clock is from a reference clock; 1 is directly attached, 16 means unsynchronized.
- **Clock offset:** How far a client's clock is from a server's, calculated from the four NTP timestamps.
- **Round-trip delay:** The time an NTP request and reply spent traveling, excluding the server's processing time.
- **Simple Network Time Protocol (SNTP):** A cut-down NTP that uses a single exchange without NTP's filtering and server selection.
- **Network Time Security (NTS):** A mechanism, RFC 8915, that uses a TLS key exchange to authenticate NTP packets.

## Check your answers

1. **Because it has no address and doesn't know where the server is.** It can't use an address it doesn't have, so it uses 0.0.0.0 as the source, and it broadcasts to 255.255.255.255 so every host on the local network, including any DHCP server, receives it.
2. **After 1,800 seconds (30 minutes).** RFC 2131 sets T1 by default to half the lease time.
3. **The attacker controls name lookups.** With option 6 pointing at their machine, they can answer DNS queries with addresses of their choosing and send victims to fake servers. DHCP snooping stops it: the switch drops DHCP server replies arriving on untrusted ports, so only the real server, on a trusted port, can reach clients.
4. **No.** The error came from the gateway, which means the packet got that far but the gateway couldn't deliver it to the final host, usually because nothing answered its ARP request on the server's network. The source of an ICMP error tells you where along the path delivery failed.
5. **IPv6 Neighbor Discovery and path MTU discovery,** among others. Hosts couldn't find each other's MAC addresses or their routers, so IPv6 would stop working; and without packet too big messages, connections that send large packets would hang. Error reports like destination unreachable and time exceeded would also vanish, which breaks traceroute.
6. **Because normal ping traffic is small and occasional, and large, steady echo traffic to one outside address is a classic way to hide data or commands inside ICMP.** ATT&CK lists this under Non-Application Layer Protocol (T1095). The next step is finding which program on the workstation sends it.
7. **The offset is +60.000 seconds, so the server is ahead.** ((t2 minus t1) plus (t3 minus t4)) / 2 = ((160.010 minus 100.000) plus (160.012 minus 100.022)) / 2 = (60.010 plus 59.990) / 2 = 60.000. (The delay is (100.022 minus 100.000) minus (160.012 minus 160.010) = 0.020 seconds.)
8. **Because Kerberos rejects messages whose timestamps are outside the allowed skew.** MIT Kerberos defaults to 300 seconds. A ten-minute difference from the domain controller makes the workstation's requests look stale or from the future, so they get a skew error, and a client that doesn't correct for it can't sign in.
9. **NTS protects NTP packets from being forged or altered,** proving they came from an identified server and answer the client's own request. RFC 8915 says it can't stop delay attacks, where an attacker holds packets back unevenly in one direction.

**Try it answers.**

1. The times and the `xid` change every run, so read yours. A strong answer reads the `xid` from all four `BOOTP` lines (they match), the `Your-IP` from the Offer or ACK (an address between 10.20.30.100 and 10.20.30.150 that the server chose), and `Lease-Time` 1200 from the Offer or ACK. T1 is half the lease, 600 seconds, so the first renewal is due 10 minutes after the ACK's UTC timestamp: an ACK at 14:05:12 UTC, for example, means renewal at 14:15:12 UTC. The `dumpleases` line shows the same pairing, 02:00:00:00:30:99 with that address. The evidence statement names the UTC time, the IP and the MAC, and nothing more: it doesn't name a person.
2. **Option 3 (`Default-Gateway`) and option 6 (`Domain-Name-Server`).** A rogue server that put its own address in option 3 would receive all the laptop's traffic to other networks; one that put its own address in option 6 would answer every name lookup and could send the laptop to fake servers. Nothing in the Offer proves where it came from: `Server-ID` (option 54) is only an address the sender writes in, and DHCP carries no signature. That's why the defense sits in the switch, with DHCP snooping, and not in the packet.
3. Neighbor solicitation, neighbor advertisement and router solicitation are all Neighbor Discovery messages. Echo request and echo reply are on RFC 4890's list of messages a firewall must not drop in transit, along with destination unreachable, packet too big and time exceeded. The extra lines come from the two new interfaces starting up: neighbor solicitations sent from the unspecified address `::`, which check that no other host already uses the new link-local address, and router solicitations from the link-local addresses, asking whether a router is there. If the router dropped every ICMPv6 message, the neighbor solicitation for 2001:db8:30::1 would never get its neighbor advertisement, so the workstation could never learn the router's MAC address, and the IPv6 ping would never leave and would get no reply.
4. Hop 1 is the router, marked `!N` for network unreachable: the router answered the probes with ICMP destination unreachable (type 3), code 0 (net unreachable), just as it did for the pings, so traceroute stopped there. A `*` in place of a `!N` is a probe that got no answer in time (rate limiting again).
5. **The server is 400 seconds ahead** (offset +400.000: its time is 6 minutes 40 seconds later than the local time). From the capture, t2 minus t1 and t3 minus t1 are both about +400.000. Since t4 is almost t1, t3 minus t4 is also about +400.000, so the offset is (400 plus 400) / 2 = about 400 seconds, the same as the script. **Every first request would get a skew error:** Windows' default Kerberos policy allows 5 minutes (300 seconds) of clock difference, and 400 seconds is more, so workstations with correct clocks would be more than five minutes off from the domain controller. Windows workstations normally correct for it with the controller's time and still sign in; software that doesn't correct for it fails. The fix is to point the domain controller at a correct, trusted time source, not to widen the allowed skew.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- IETF, [RFC 2131: Dynamic Host Configuration Protocol](https://www.rfc-editor.org/rfc/rfc2131.html) (March 1997): ports 67 and 68, the four-message exchange, T1 and T2 defaults, and the security considerations quoted in this lesson.
- IETF, [RFC 2132: DHCP Options and BOOTP Vendor Extensions](https://www.rfc-editor.org/rfc/rfc2132.html) (March 1997): option numbers for subnet mask, router, DNS servers, domain name and lease time.
- Cisco, [Configure DHCP Trusted Interface Settings on a Switch](https://www.cisco.com/c/en/us/support/docs/smb/switches/cisco-small-business-300-series-managed-switches/smb5516-configure-dynamic-host-configuration-protocol-dhcp-trusted-i.html): trusted and untrusted ports for DHCP snooping, accessed October 30, 2026.
- IETF, [RFC 792: Internet Control Message Protocol](https://www.rfc-editor.org/rfc/rfc792.html) (September 1981): ICMP types and destination unreachable codes.
- IETF, [RFC 4443: ICMPv6 for IPv6](https://www.rfc-editor.org/rfc/rfc4443.html) (March 2006): ICMPv6 message types.
- IETF, [RFC 4890: Recommendations for Filtering ICMPv6 Messages in Firewalls](https://www.rfc-editor.org/rfc/rfc4890.html) (May 2007, Informational): messages that must not be dropped.
- MITRE ATT&CK, [Non-Application Layer Protocol (T1095)](https://attack.mitre.org/techniques/T1095/): ICMP used for command and control, and detection ideas, accessed October 30, 2026.
- IETF, [RFC 5905: Network Time Protocol Version 4](https://www.rfc-editor.org/rfc/rfc5905.html) (June 2010): UDP port 123, strata, the 1900 epoch and the offset and delay formulas.
- IETF, [RFC 8915: Network Time Security for the Network Time Protocol](https://www.rfc-editor.org/rfc/rfc8915.html) (September 2020): NTS, TCP port 4460, the delay-attack limit and its bound of half the round-trip delay (section 8.6).
- MIT Kerberos, [krb5.conf documentation](https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html): `clockskew` default of 300 seconds, accessed October 30, 2026.
- Microsoft Learn, [Maximum tolerance for computer clock synchronization](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-tolerance-for-computer-clock-synchronization) (opened November 8, 2026): Windows Kerberos policy; Default Domain Policy and domain controller effective default are both 5 minutes.
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html): `-r` maps your user to root in a new user namespace; `-n` and `-m` create new network and mount namespaces; `--propagation private` keeps mounts made inside from reaching your system. This is the lesson's rootless lab route.
- freedesktop.org, [systemd-timesyncd.service](https://www.freedesktop.org/software/systemd/man/latest/systemd-timesyncd.service.html): a service that synchronizes the local clock with a remote NTP server and implements only SNTP, accessed November 12, 2026.
- Ubuntu Server documentation, [About time synchronization](https://ubuntu.com/server/docs/explanation/networking/about-time-synchronisation/): chrony is the default since Ubuntu 25.10, replacing systemd-timesyncd, accessed November 12, 2026.
- BusyBox, [BusyBox - The Swiss Army Knife of Embedded Linux](https://busybox.net/downloads/BusyBox.html): options for `udhcpc`, `udhcpd`, `dumpleases` and `traceroute`, accessed November 12, 2026.
- Ubuntu Manpage, [tcpdump(8)](https://manpages.ubuntu.com/manpages/noble/man8/tcpdump.8.html): `-Z`, `-tttt`, `-c` and `-v`, accessed November 12, 2026.
- man7.org, [network_namespaces(7)](https://man7.org/linux/man-pages/man7/network_namespaces.7.html): each network namespace has its own port numbers, accessed November 12, 2026.
- Further reading: [IETF, RFC 4330: SNTP Version 4](https://www.rfc-editor.org/rfc/rfc4330.html) (January 2006), obsoleted by RFC 5905 but still the clearest short description of SNTP.

---

Previous: [DNS](05-01_dns.md) (Lesson 5.1)

[Module 5 overview](00_Module_overview.md)

Next: [HTTP and the web](05-03_http.md) (Lesson 5.3)

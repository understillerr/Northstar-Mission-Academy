# Lesson 4.3: Local networks and switching

Module 4: How data moves · about 160 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

A visitor in Northstar Research's lobby plugs a laptop into a spare network jack behind the coffee machine. Within a minute, the laptop is on the same local network as the staff workstations, and it can do three things nobody intended.

It can tell every workstation "I'm the router," so their traffic flows through the laptop. It can flood the switch with thousands of fake addresses until the switch starts copying everyone's traffic to every port. Or, if the jack is configured carelessly, it can reach the server network that was supposed to be walled off.

None of this needs a password or a software bug. The protocols that move data around a local network trust everyone plugged into it. This lesson teaches how devices find each other's hardware addresses, how switches decide where to send traffic, how one switch becomes several networks, and how switches survive cables that form a loop. For each, you'll see the attack it enables and the switch feature that stops it.

## Before you start

This lesson uses ideas from earlier lessons:

- A network is built in layers, and each layer wraps the data from the layer above in its own header. This lesson works at the link layer, the one that moves data across a single local network. See [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1).
- Every host has an IP address, and hosts on the same subnet, such as 10.20.30.0/24, can reach each other directly. See [IP addressing and subnets](04-02_ip-addressing.md) (Lesson 4.2).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. No block needs `sudo`, and nothing outside the lesson folder, `~/m4lab/switching`, changes, so no snapshot is needed. The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026. On the Ubuntu lab guest, first turn off Ubuntu's user namespace restriction for the session, as [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this.
- For Try it Part 10, Cisco Packet Tracer on Windows. Packet Tracer is free, but Cisco Networking Academy hands out the download through its free, self-paced course Getting Started with Cisco Packet Tracer (about 2 hours), so you need a free Networking Academy account. The PC & lab setup page "Cisco Packet Tracer" walks through it. If you don't have it yet, do Part 10 from the outputs in Check your answers.

**You already run switches at work?** Answer the Check your understanding questions in "MAC, ARP and Neighbor Discovery" first. If they're easy, read "The attack and the defense: ARP spoofing", then start at "Switching and VLANs". Later labs and Try it use `switch-lab.sh`, so still run the first block of "Worked example: watching the workstation find the router".

## What you'll be able to do

- Read a MAC address and identify its manufacturer prefix, whether it is locally administered, and whether it is a broadcast or multicast address.
- Explain how ARP and IPv6 Neighbor Discovery map an IP address to a MAC address, and read a host's neighbor table.
- Explain how a switch learns addresses, when it forwards and when it floods, and read a bridge's forwarding table.
- Explain what VLANs and 802.1Q tags are, the difference between access and trunk ports, and why VLANs are a segmentation tool, and put switch ports into VLANs on a simulated Cisco switch.
- Explain why a loop is fatal on a switched network and how spanning tree prevents it, and name the switch defense for ARP spoofing, MAC flooding and VLAN hopping.

## MAC, ARP and Neighbor Discovery

### The problem

The workstation at 10.20.30.70 wants to send a packet to Northstar's router at 10.20.30.1. It knows the router's IP address. But the network card can't send to an IP address. On a local network, data travels in **frame**s, and every frame is addressed to a hardware address, not an IP address. The workstation needs a way to ask, "Who has 10.20.30.1, and what is your hardware address?"

### MAC addresses

An **Ethernet frame** is the unit of data on a wired Ethernet network. (Wi-Fi uses its own 802.11 frame format; the access point and your computer's driver convert between the two, so a Wi-Fi capture usually shows Ethernet-style frames.) It starts with a destination address, a source address and an **EtherType**, a number that says what the frame carries: 0x0800 for IPv4, 0x86DD for IPv6, 0x0806 for ARP.

The addresses in a frame are **MAC address**es (Media Access Control addresses): 48-bit hardware addresses, written as six bytes in hexadecimal, such as `02:00:00:00:30:70`. The first three bytes are the **organizationally unique identifier (OUI)**, a prefix the IEEE Registration Authority assigns to an organization, usually a manufacturer; the IEEE calls this 24-bit block an MA-L assignment. The last three are assigned by that organization. The IEEE also sells smaller blocks (MA-M and MA-S) with 28-bit and 36-bit prefixes, so a few three-byte prefixes are shared by several small organizations.

Two bits in the first byte change the meaning of the whole address:

- The lowest bit is the group bit. If it is 1, the address is **multicast**: a frame sent to it is meant for a group of devices, not one. If it is 0, the address is unicast: it belongs to one interface, and a frame sent to it is meant for that interface alone. Addresses beginning `33:33` carry IPv6 multicast.
- The next bit is the local bit. If it is 1, the address is **locally administered**: set by software, not burned in by a manufacturer. Virtual machines, containers and phones that randomize their address for privacy all use these. Any address whose first byte is `02`, `06`, `0a` or `0e` (or any value where that bit is set) is one.

The address `ff:ff:ff:ff:ff:ff` is the **broadcast MAC address**: every device on the local network receives a frame sent to it.

A MAC address only matters on the local network. When a router forwards a packet onward, it builds a new frame with new MAC addresses; the IP addresses stay the same. [Routing and translation](04-05_routing-and-nat.md) (Lesson 4.5), shows why.

### ARP

The **Address Resolution Protocol (ARP)**, defined in RFC 826 in 1982, answers "who has this IPv4 address?" It works in two steps:

1. The host that needs an address sends an **ARP request** to the broadcast address, so every device on the network hears it: "Who has 10.20.30.1? Tell 10.20.30.70."
2. The device that owns that address sends an **ARP reply** directly back: "10.20.30.1 is at 02:00:00:00:30:01."

The asking host saves the answer in its **neighbor table** (also called the ARP cache), a list of IP-to-MAC mappings it has recently learned, so it doesn't have to ask before every packet. Linux shows it with `ip neigh`. On Windows, `arp -a` shows the same table.

Notice what ARP doesn't do: it doesn't check anything. RFC 826 tells a receiver to update its table from the sender fields of the ARP packets it receives. Nothing proves the reply came from the real owner of the address.

### Neighbor Discovery

IPv6 doesn't use ARP. Its replacement is **Neighbor Discovery (ND)**, defined in RFC 4861, which uses ICMPv6 messages. (ICMPv6 is IPv6's built-in protocol for control and error messages; `ping -6` uses it too.) For address resolution:

- A **neighbor solicitation** (ICMPv6 type 135) asks for a target's MAC address. Instead of broadcasting, it goes to a multicast address derived from the target's IPv6 address, so only a few devices have to look at it.
- A **neighbor advertisement** (ICMPv6 type 136) answers with the MAC address.

ND has the same weakness as ARP. RFC 4861 itself says securing Neighbor Discovery is outside its scope.

### Worked example: watching the workstation find the router

You'll build a small Northstar office network: a virtual switch and three virtual hosts (a workstation, the DNS server and the router), each in its own **network namespace**, a separate copy of the Linux network stack that behaves like a separate machine. Here they're just a cheap way to get three hosts on one computer.

This block makes the lesson folder and creates the lab script, `switch-lab.sh`. Read the script before you run it; [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) covers the here-document, the `for` loops and the other shell syntax:

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m4lab/switching && cd ~/m4lab/switching
# Write switch-lab.sh (up to SH): a virtual switch br0 in namespace sw with three hosts plugged in, ws, dns and rtr
cat > switch-lab.sh <<'SH'
#!/usr/bin/env bash
# Builds a virtual switch (br0 in namespace sw) and three hosts: ws, dns, rtr.
# Run it inside unshare -rnm, as the lesson shows: the lab disappears when that ends.
set -euo pipefail
for n in sw ws dns rtr; do
  ip netns add "$n"
  # IPv6 off for now, so the switch only learns from traffic you send
  ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  ip netns exec "$n" sysctl -qw net.ipv6.conf.default.disable_ipv6=1
done
ip -n sw link add br0 type bridge
ip -n sw link set br0 up
for h in ws:70 dns:65 rtr:01; do
  n=${h%%:*}; o=${h##*:}
  ip link add eth0 netns "$n" type veth peer name "p-$n" netns sw
  ip -n "$n" link set eth0 address "02:00:00:00:30:$o"
  ip -n sw link set "p-$n" master br0
  ip -n sw link set "p-$n" up
  ip -n "$n" link set lo up
  ip -n "$n" link set eth0 up
done
ip -n ws addr add 10.20.30.70/24 dev eth0
ip -n dns addr add 10.20.30.65/24 dev eth0
ip -n rtr addr add 10.20.30.1/24 dev eth0
SH
```

Each host gets a virtual cable (a veth pair): one end is the host's `eth0`, the other plugs into the switch `br0`. Each MAC address is locally administered and ends in the host's IP address, so the output is easy to read. IPv6 stays off until the Neighbor Discovery step. Inside the script, two pieces are new: `set -euo pipefail` stops it at the first error, and `${h%%:*}` and `${h##*:}` split an item such as `ws:70` into the name before the colon and the number after it.

Network namespaces normally need root; the run line below avoids that. `unshare -r` starts a private user namespace where you're "root" only inside it (outside, the commands still run as you), `-n` and `-m` give it its own network and mounts, and the tmpfs on `/run` gives `ip netns` somewhere to keep the lab's names. When the command ends, the lab disappears: nothing to tear down, and you can run it again. So every step runs in the same command as `switch-lab.sh`, which rebuilds the lab in well under a second.

The first step checks the workstation's address and neighbor table, then sends one test packet to the router with `ping` (Module 5 covers it), while tcpdump records the workstation's traffic in `find-router.pcap`.

- `ip netns exec ws` runs a command inside the workstation's namespace.
- In the tcpdump line, `-i eth0` picks the interface, `-w` writes the frames to a file instead of the screen, and `'not igmp'` is a filter that drops IGMP, the messages hosts use to join IPv4 multicast groups.
- `-Z root` stops tcpdump from switching to its own `tcpdump` user, whose user ID isn't mapped inside the lab's user namespace, so the switch would fail; the file still ends up owned by you.
- The `&` at the end of that line runs tcpdump in the background, so the script carries on while it records, and `sleep 1` gives it a second to start.
- At the end, `kill %1` stops background job number 1, the tcpdump, and `wait` waits until it has finished writing the file.
- In the run line, `bash -c '...'` runs the quoted commands in a new shell, and each `&&` runs the next command only if the one before it succeeded.

**Linux**

```bash
# Write find-router.sh: capture on ws, show its card and its empty neighbor table, ping the router once, show the table again
cat > find-router.sh <<'SH'
# Step: the workstation finds the router. Run it after switch-lab.sh, inside the lab.
ip netns exec ws tcpdump -Z root -i eth0 -w find-router.pcap 'not igmp' 2>/dev/null &
sleep 1
ip netns exec ws ip link show eth0
ip netns exec ws ip neigh show
ip netns exec ws ping -c 1 10.20.30.1
ip netns exec ws ip neigh show
sleep 1
kill %1; wait
SH
# In a throwaway user, network and mount namespace with an empty /run, build the switch lab, then run the step
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash switch-lab.sh && bash find-router.sh'
```

```text
2: eth0@if3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000
    link/ether 02:00:00:00:30:70 brd ff:ff:ff:ff:ff:ff link-netns sw
PING 10.20.30.1 (10.20.30.1) 56(84) bytes of data.
64 bytes from 10.20.30.1: icmp_seq=1 ttl=64 time=0.131 ms

--- 10.20.30.1 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
rtt min/avg/max/mdev = 0.131/0.131/0.131/0.000 ms
10.20.30.1 dev eth0 lladdr 02:00:00:00:30:01 REACHABLE 
```

Reading it line by line:

- `link/ether 02:00:00:00:30:70` is the workstation's MAC address. Its first byte, `02`, has the local bit set, so it's locally administered. `brd ff:ff:ff:ff:ff:ff` is the broadcast address.
- The first `ip neigh show` printed nothing: the table started empty.
- After the ping, the table has one entry: 10.20.30.1 lives at `02:00:00:00:30:01`. `lladdr` means link-layer address. `REACHABLE` means the kernel recently confirmed the router answers. While the kernel is still waiting for the first answer, the entry is `INCOMPLETE`. Entries move to `STALE` when they haven't been confirmed for a while; the next time one is used, it passes through `DELAY` and `PROBE` while the kernel checks it again. If nobody answers the checks, the entry becomes `FAILED`. The ip-neighbour(8) manual page lists these states.

To see the conversation, read the capture ([Capturing and reading packets](04-06_packet-capture.md) (Lesson 4.6), teaches the tool properly). This needs no namespace or special rights. `-r` reads the file, `-e` prints MAC addresses, `-t` drops timestamps, `-nn` shows addresses and numbers instead of turning them into names, and `2>/dev/null` hides tcpdump's "reading from file" line. (`2>` sends error messages somewhere else, and `/dev/null` throws away whatever is sent to it. Later steps use `> /dev/null` the same way to hide ping's normal output, and `ping -q` keeps that output short.)

**Linux**

```bash
# Read the saved capture: no timestamps (-t), hardware addresses shown (-e), numbers not names (-nn)
tcpdump -t -e -nn -r find-router.pcap 2>/dev/null
```

```text
02:00:00:00:30:70 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 10.20.30.1 tell 10.20.30.70, length 28
02:00:00:00:30:01 > 02:00:00:00:30:70, ethertype ARP (0x0806), length 42: Reply 10.20.30.1 is-at 02:00:00:00:30:01, length 28
02:00:00:00:30:70 > 02:00:00:00:30:01, ethertype IPv4 (0x0800), length 98: 10.20.30.70 > 10.20.30.1: ICMP echo request, id 445, seq 1, length 64
02:00:00:00:30:01 > 02:00:00:00:30:70, ethertype IPv4 (0x0800), length 98: 10.20.30.1 > 10.20.30.70: ICMP echo reply, id 445, seq 1, length 64
```

1. The workstation sends an ARP request from its MAC to `ff:ff:ff:ff:ff:ff`, the broadcast address. Every host on the switch receives it.
2. The router replies directly to the workstation's MAC: `is-at 02:00:00:00:30:01`.
3. Only now can the workstation send the actual packet, in a frame addressed to the router's MAC. The EtherType changes from ARP (0x0806) to IPv4 (0x0800).

Now IPv6. Every IPv6 interface has an automatic link-local address starting with `fe80::`. The next step turns IPv6 on for the workstation and router, waits three seconds (a new address can't be used until the host has checked nobody else has it), and pings the router's link-local address. The router's link-local address, `fe80::ff:fe00:3001`, isn't set anywhere in the script: Linux built it from the router's MAC address by putting `ff:fe` in the middle and flipping the local bit (`02` becomes `00`), the method RFC 4291 describes. Every interface has an `fe80::` address, so `%eth0` tells ping which interface to use. The capture filter keeps only ICMPv6 types 135 and 136 (`ip6[40]` is the byte right after the 40-byte IPv6 header, where the ICMPv6 type sits), so other startup messages don't clutter the output:

**Linux**

```bash
# Write nd.sh: turn IPv6 on for ws and rtr, capture only Neighbor Solicitation/Advertisement (ICMPv6 types 135, 136), ping the router's link-local address, show the IPv6 neighbor table
cat > nd.sh <<'SH'
# Step: IPv6 on for ws and rtr, then ping the router's link-local address.
for n in ws rtr; do ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=0; done
sleep 3
ip netns exec ws tcpdump -Z root -i eth0 -w nd.pcap 'icmp6 and (ip6[40] == 135 or ip6[40] == 136)' 2>/dev/null &
sleep 1
ip netns exec ws ping -6 -c 1 -q fe80::ff:fe00:3001%eth0 > /dev/null
ip netns exec ws ip -6 neigh show
sleep 1
kill %1; wait
SH
# Build the switch lab in a throwaway namespace and run the Neighbor Discovery step
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash switch-lab.sh && bash nd.sh'
# Read the Neighbor Discovery capture (-t no timestamps, -e hardware addresses, -nn numbers)
tcpdump -t -e -nn -r nd.pcap 2>/dev/null
```

```text
fe80::ff:fe00:3001 dev eth0 lladdr 02:00:00:00:30:01 REACHABLE 
02:00:00:00:30:70 > 33:33:ff:00:30:01, ethertype IPv6 (0x86dd), length 86: fe80::ff:fe00:3070 > ff02::1:ff00:3001: ICMP6, neighbor solicitation, who has fe80::ff:fe00:3001, length 32
02:00:00:00:30:01 > 02:00:00:00:30:70, ethertype IPv6 (0x86dd), length 86: fe80::ff:fe00:3001 > fe80::ff:fe00:3070: ICMP6, neighbor advertisement, tgt is fe80::ff:fe00:3001, length 32
```

The first line is the new IPv6 neighbor entry. The frames are the same question and answer as ARP, with two differences. The solicitation goes to `33:33:ff:00:30:01`, a multicast MAC address (it starts with `33:33`), not to broadcast. And the IPv6 destination `ff02::1:ff00:3001` is built from the last three bytes of the target's address, which is why only the target is likely to care.

### The attack and the defense: ARP spoofing

Because ARP trusts whatever it hears, a device on the local network can send forged ARP replies claiming "10.20.30.1 is at my MAC address." Hosts that accept it send their traffic to the attacker, who can read or change it and pass it on. This is **ARP spoofing** (also called ARP cache poisoning), and it puts the attacker in the middle of the conversation: a confidentiality and integrity failure.

You can see a change from the victim's side without attacking anything. This step changes the router's MAC to `02:00:00:00:30:99`, as if its card had been replaced, flushes the workstation's entry so it asks again at once, and checks the table before and after:

**Linux**

```bash
# Write new-mac.sh: ping the router, change the router's MAC, flush ws's neighbor table, ping again, compare the tables
cat > new-mac.sh <<'SH'
# Step: the router's MAC changes; watch the workstation's neighbor table.
ip netns exec ws ping -c 1 -q 10.20.30.1 > /dev/null
ip netns exec ws ip neigh show
ip -n rtr link set dev eth0 address 02:00:00:00:30:99
ip -n ws neigh flush dev eth0
ip netns exec ws ping -c 1 -q 10.20.30.1 > /dev/null
ip netns exec ws ip neigh show
SH
# Build the switch lab in a throwaway namespace and run the MAC-change step
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash switch-lab.sh && bash new-mac.sh'
```

```text
10.20.30.1 dev eth0 lladdr 02:00:00:00:30:01 REACHABLE 
10.20.30.1 dev eth0 lladdr 02:00:00:00:30:99 REACHABLE 
```

The router's IP address now maps to a different MAC. Sometimes that's innocent. If nobody replaced the router, it's exactly what poisoning looks like. Defenders detect it by watching for these changes: `ip monitor neigh` prints every change to the table as it happens, and monitoring tools alert when the gateway's MAC changes. (The gateway is the router hosts send traffic to when it leaves the local network; [Routing and translation](04-05_routing-and-nat.md) (Lesson 4.5) covers it.)

The prevention lives on the switch. **Dynamic ARP Inspection (DAI)**, as Cisco documents it, intercepts ARP packets on untrusted ports and drops any whose IP-to-MAC binding doesn't match a trusted database, usually the one the switch builds by watching DHCP, a feature called DHCP snooping. Other vendors use similar names, and the U.S. Defense Information Systems Agency (DISA) requires both on user VLANs in its Layer 2 Switch Security Requirements Guide. You'll learn DHCP in Module 5.

### Check your understanding

1. A frame arrives with source MAC `0a:1b:2c:3d:4e:5f`. Is this address burned in by a manufacturer or locally administered? How can you tell?
2. Explain to a classmate why an ARP request is broadcast to `ff:ff:ff:ff:ff:ff` but the reply goes straight to one MAC address.
3. Your workstation's neighbor table showed the gateway at one MAC address this morning and a different one this afternoon. Nobody changed any hardware. What should you suspect, and why does ARP make this possible?

## Switching and VLANs

### The problem

A cable can connect two devices. Northstar's office has forty. Something has to connect them all and decide, for each frame, which cable it should go out of. Sending every frame everywhere would work, but it would waste capacity and let every device see every other device's traffic.

### How a switch learns and forwards

A **switch** is a device that connects many hosts on one local network and forwards frames between its ports based on MAC addresses. Linux can act as a switch too; it calls this a **bridge**.

A switch keeps a **forwarding table** (also called the MAC address table, or on Linux the FDB, forwarding database): a list of which MAC address was last seen on which port. It builds the table by learning:

1. When a frame arrives, the switch records the frame's *source* MAC and the port it came in on.
2. It looks up the frame's *destination* MAC in the table.
3. If it finds it, it sends the frame out of that one port. This is **forwarding**.
4. If it doesn't find it, or the destination is broadcast or multicast, it sends a copy out of every port except the one it came in on. This is **flooding**.

Entries that see no traffic expire. The Linux kernel's default aging time is 300 seconds, so a switch slowly forgets hosts that have gone quiet.

The picture follows the first two frames of a ping through the lab's switch, the same steps the worked example below shows in its output.

![Switch br0 with ports p-ws, p-dns and p-rtr. Step 1: the workstation's ARP request to ff:ff:ff:ff:ff:ff arrives on p-ws, so the switch learns 02:00:00:00:30:70 is on p-ws and floods the broadcast to p-dns and p-rtr. Step 2: the router's ARP reply to 02:00:00:00:30:70 arrives on p-rtr, so it learns 02:00:00:00:30:01 is on p-rtr and forwards the reply to p-ws only. The DNS server hears the flooded request but not the reply or the ping.](assets/04-03-switch-learning.svg)

### Worked example: watching the switch learn

This step prints the switch's forwarding table, pings the router from the workstation while capturing on the DNS server, then prints the table and the switch's ports. `bridge fdb show br br0` prints the forwarding table of bridge `br0`. Its `permanent` entries are addresses the switch adds for itself, such as its own ports' MACs, and they never expire. `grep -v permanent` prints only the lines that don't contain that word, so it hides them, and `'not igmp'` drops the IGMP messages Linux sends by itself when a link comes up:

**Linux**

```bash
# Write learn.sh: show the switch's learned addresses (fdb, minus the permanent entries) before and after one ping, capturing at the DNS server's port meanwhile
cat > learn.sh <<'SH'
# Step: watch the switch learn, and see what the DNS server receives.
echo "Switch table before the ping:"
ip netns exec sw bridge fdb show br br0 | grep -v permanent
ip netns exec dns tcpdump -Z root -i eth0 -w dns-port.pcap 'not igmp' 2>/dev/null &
sleep 1
ip netns exec ws ping -c 1 -q 10.20.30.1 > /dev/null
sleep 1
kill %1; wait
echo "Switch table after the ping:"
ip netns exec sw bridge fdb show br br0 | grep -v permanent
ip netns exec sw bridge link show
SH
# Build the switch lab in a throwaway namespace and run the learning step
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash switch-lab.sh && bash learn.sh'
```

```text
Switch table before the ping:
Switch table after the ping:
02:00:00:00:30:70 dev p-ws master br0 
02:00:00:00:30:01 dev p-rtr master br0 
3: p-ws@br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master br0 state forwarding priority 32 cost 2 
4: p-dns@br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master br0 state forwarding priority 32 cost 2 
5: p-rtr@br0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master br0 state forwarding priority 32 cost 2 
```

The table started empty, because IPv6 is off (with it on, hosts send a few multicast messages at startup, and the switch learns from those). After the ping, the switch knows two addresses: the workstation's MAC is behind port `p-ws`, the router's behind `p-rtr`. It learned them from the source addresses of the ARP request and reply. The DNS server sent nothing, so the switch doesn't know where it is. The port lines show each port in the `forwarding` state, which comes back in the next section.

Now the key test: what did the DNS server see? It wasn't part of the conversation:

**Linux**

```bash
# Read what reached the DNS server during the ping (-t no timestamps, -e hardware addresses, -nn numbers)
tcpdump -t -e -nn -r dns-port.pcap 2>/dev/null
```

```text
02:00:00:00:30:70 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 10.20.30.1 tell 10.20.30.70, length 28
```

The broadcast ARP request was flooded to every port, so the DNS server got a copy. The reply and the ping itself were addressed to known MACs, so the switch forwarded them only to the right port, and the DNS server never saw them. That's the whole point of a switch: unicast traffic between two hosts stays between those two hosts.

### The attack and the defense: MAC flooding

A forwarding table has a limited size. In **MAC flooding**, an attacker sends a stream of frames with thousands of made-up source MAC addresses. The table fills, real entries get pushed out, and the switch falls back to flooding, sending everyone's traffic out of every port, including the attacker's.

The defense is **port security**: limiting which and how many MAC addresses may use a switch port. In Cisco's implementation, the default allows one secure address per port, and the default action on a violation is to shut the port down and log it. A port in the lobby that suddenly shows two hundred MAC addresses is an alarm, not a busy visitor.

### VLANs

Northstar wants staff workstations and research servers on separate networks. A **VLAN** (virtual LAN; a LAN, or local area network, is a local network like this office's) does it in software: it splits one physical switch into several separate local networks. Ports in VLAN 30 and ports in VLAN 40 can't exchange frames directly, even on the same switch. Broadcasts in one VLAN never reach the other. Traffic between them has to go through a router, where it can be filtered.

Two kinds of switch port make this work:

- An **access port** belongs to one VLAN. The host plugged into it (a workstation, a printer) doesn't know VLANs exist; it sends ordinary frames, and the switch keeps them inside that port's VLAN.
- A **trunk port** carries several VLANs over one cable, usually between two switches or between a switch and a router. To keep the VLANs apart on that shared cable, each frame gets an **802.1Q tag**: four extra bytes inserted after the MAC addresses. The first two hold the tag type, 0x8100, in the place where the EtherType would be. The last two hold a 3-bit priority (0 to 7, used to give some traffic precedence), a 1-bit drop eligible indicator (DEI) and a 12-bit VLAN ID. IDs 0 and 4095 are reserved, so VLANs are numbered 1 to 4094. The real EtherType follows the tag. The far end reads the tag and puts the frame back in the right VLAN.

That's why VLANs are a **segmentation** tool: a way of dividing a network so a problem in one part can't spread freely to another. You'll design segmentation properly in Module 6.

### Worked example: seeing a VLAN tag

A second lab: switches `swa` and `swb` joined by a trunk link, `trunk0`. On each switch, a VLAN 30 interface, `trunk0.30`, sits on the trunk and is plugged into the switch; the workstation hangs off `swa`, the router off `swb`. Look for the line that creates the VLAN interface, `ip link add link trunk0 name trunk0.30 type vlan id 30`. This block creates `vlan-lab.sh`:

**Linux**

```bash
# Write vlan-lab.sh (up to SH): two switches joined by a trunk that carries VLAN 30, ws on one side, rtr on the other
cat > vlan-lab.sh <<'SH'
#!/usr/bin/env bash
# Two switches, swa and swb, joined by a trunk (trunk0) that carries VLAN 30.
# ws plugs into swa and rtr into swb. Run it inside unshare -rnm, like switch-lab.sh.
set -euo pipefail
for n in swa swb ws rtr; do
  ip netns add "$n"
  ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  ip netns exec "$n" sysctl -qw net.ipv6.conf.default.disable_ipv6=1
done
ip link add trunk0 netns swa type veth peer name trunk0 netns swb
for s in swa swb; do
  ip -n "$s" link add br0 type bridge
  ip -n "$s" link set br0 up
  ip -n "$s" link set trunk0 up
  # The VLAN 30 interface: it adds the 802.1Q tag on the way out and removes it on the way in.
  ip -n "$s" link add link trunk0 name trunk0.30 type vlan id 30
  ip -n "$s" link set trunk0.30 master br0
  ip -n "$s" link set trunk0.30 up
done
for h in ws:swa:70 rtr:swb:01; do
  IFS=: read -r n s o <<< "$h"
  ip link add eth0 netns "$n" type veth peer name "p-$n" netns "$s"
  ip -n "$n" link set eth0 address "02:00:00:00:30:$o"
  ip -n "$s" link set "p-$n" master br0
  ip -n "$s" link set "p-$n" up
  ip -n "$n" link set lo up
  ip -n "$n" link set eth0 up
done
ip -n ws addr add 10.20.30.70/24 dev eth0
ip -n rtr addr add 10.20.30.1/24 dev eth0
SH
```

The step shows the VLAN interface's first three detail lines on `swa`, then captures on the trunk during a ping (again without IGMP):

**Linux**

```bash
# Write vlan-tag.sh: show the VLAN interface's details (-d, first 3 lines), then capture on the trunk during one ping
cat > vlan-tag.sh <<'SH'
# Step: look at trunk0.30, then capture on the trunk during one ping.
ip netns exec swa ip -d link show trunk0.30 | head -3
ip netns exec swa tcpdump -Z root -i trunk0 -w trunk.pcap 'not (vlan and igmp)' 2>/dev/null &
sleep 1
ip netns exec ws ping -c 1 -q 10.20.30.1 > /dev/null
sleep 1
kill %1; wait
SH
# Build the VLAN lab in a throwaway namespace and run the tag step
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash vlan-lab.sh && bash vlan-tag.sh'
```

```text
4: trunk0.30@trunk0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue master br0 state UP mode DEFAULT group default qlen 1000
    link/ether a6:ec:e0:36:07:1c brd ff:ff:ff:ff:ff:ff promiscuity 1  allmulti 1 minmtu 0 maxmtu 65535 
    vlan protocol 802.1Q id 30 <REORDER_HDR> 
```

`trunk0.30@trunk0` means this interface rides on `trunk0`. `vlan protocol 802.1Q id 30` confirms the tag it adds. (Its MAC address is random, so yours will differ.)

**Linux**

```bash
# Read the trunk capture; -e shows the 802.1Q tag (vlan 30) on each frame
tcpdump -t -e -nn -r trunk.pcap 2>/dev/null
```

```text
02:00:00:00:30:70 > ff:ff:ff:ff:ff:ff, ethertype 802.1Q (0x8100), length 46: vlan 30, p 0, ethertype ARP (0x0806), Request who-has 10.20.30.1 tell 10.20.30.70, length 28
02:00:00:00:30:01 > 02:00:00:00:30:70, ethertype 802.1Q (0x8100), length 46: vlan 30, p 0, ethertype ARP (0x0806), Reply 10.20.30.1 is-at 02:00:00:00:30:01, length 28
02:00:00:00:30:70 > 02:00:00:00:30:01, ethertype 802.1Q (0x8100), length 102: vlan 30, p 0, ethertype IPv4 (0x0800), 10.20.30.70 > 10.20.30.1: ICMP echo request, id 642, seq 1, length 64
02:00:00:00:30:01 > 02:00:00:00:30:70, ethertype 802.1Q (0x8100), length 102: vlan 30, p 0, ethertype IPv4 (0x0800), 10.20.30.1 > 10.20.30.70: ICMP echo reply, id 642, seq 1, length 64
```

Compare this with the untagged ARP request in the first worked example. The outer EtherType is now `802.1Q (0x8100)`, then `vlan 30` (the VLAN ID) and `p 0` (the priority, 0 because nothing set one), then the real EtherType, ARP. The frame is 46 bytes instead of 42: the 4 extra bytes are the tag.

### The attack and the defense: VLAN hopping

**VLAN hopping** is any trick that gets frames from one VLAN into another without going through the router. The two classic forms abuse trunks. In switch spoofing, a host talks a switch into making its port a trunk, through a trunk negotiation protocol such as Cisco's Dynamic Trunking Protocol (DTP) on a port left to negotiate; the host then receives every VLAN the trunk carries. In double tagging, a host sends frames with two stacked tags: the first switch strips the outer one, and the inner one lands the frame in another VLAN on the next switch. Double tagging only works when the attacker's access port is in the trunk's **native VLAN**, the one VLAN a trunk carries without a tag. It is also one-way: the victim's replies are ordinary frames in the victim's own VLAN, so they never come back to the attacker.

DISA's switch guide lists the defenses: configure user-facing ports as access ports, set trunks statically instead of letting them negotiate, change the native VLAN from the default and assign no user ports to it.

### Check your understanding

4. A switch receives a frame whose destination MAC isn't in its forwarding table. What does it do, and what does it learn from that same frame?
5. A classmate is puzzled that the DNS server saw the lesson's ARP request but not the ping that followed. Explain what the switch did differently with each.
6. What is the difference between an access port and a trunk port, and which one should the jack behind Northstar's coffee machine be?

## Loops and spanning tree

### The problem

Northstar's IT lead connects two switches with a second cable, so that if one cable fails the other keeps the office running. Within seconds the whole network stops working. Redundancy, the thing meant to protect availability, just destroyed it.

### Why loops are fatal at layer 2

Remember that switches flood broadcasts out of every port. With two cables between two switches, a single ARP request leaves switch A on both cables. Switch B floods each copy back out of every other port, including the other cable to switch A. Switch A does the same. The copies circle forever.

Two things make this worse at the link layer. First, an Ethernet frame has no hop counter to make it expire. (IP packets do have one, the time to live, which *Routing and translation* covers.) Second, each loop multiplies the copies, so the traffic grows until the links are full. This is a **broadcast storm**. The switches' forwarding tables also break: the same source MAC keeps arriving on different ports, so the table keeps rewriting where each host is. Availability fails for everyone.

### Spanning tree

The **Spanning Tree Protocol (STP)**, standardized by the IEEE in 802.1D and now part of 802.1Q, lets you keep redundant cables safely. Switches exchange small messages called **BPDU**s (bridge protocol data units) and agree on a loop-free layout:

1. They elect a **root bridge**: the switch with the lowest **bridge ID**, a value made of a configurable priority (32768 unless someone changes it) followed by the switch's MAC address. With equal priorities, the lowest MAC address wins.
2. Every other switch works out its best path to the root.
3. Any port that would complete a loop is put into the **blocking** state: it stays physically connected and keeps listening to BPDUs, but forwards no frames.
4. If an active link fails, the switches recalculate, and a blocked port can start forwarding.

Linux bridges implement STP too; `bridge` lists the port states as disabled, listening, learning, forwarding and blocking.

### Worked example: a loop that spanning tree breaks

A third lab: bridges `s1` and `s2` joined by two cables (`a1` to `b1`, `a2` to `b2`), a loop, with STP on (`stp_state 1`) and default priorities. `s1`'s bridge MAC is `02:00:00:00:00:01`, `s2`'s is `02:00:00:00:00:02`. The script shortens the default timers (about 30 seconds of listening and learning before a port forwards), and the step waits eight seconds. The timer values are in hundredths of a second, as the comment says: the kernel's bridge documentation takes them in clock ticks of 1/100 second, even though ip-link(8) describes them in seconds.

**Linux**

```bash
# Write stp-lab.sh (up to SH): two bridges joined by two cables, a loop, with spanning tree on
cat > stp-lab.sh <<'SH'
#!/usr/bin/env bash
# Two bridges, s1 and s2, joined by two cables (a1-b1 and a2-b2): a loop, with STP on.
# Run it inside unshare -rnm, like switch-lab.sh.
set -euo pipefail
for s in s1 s2; do
  ip netns add "$s"
  # stp_state 1 turns spanning tree on; forward delay 2 s, hello time 1 s (hundredths of a second)
  ip -n "$s" link add br0 type bridge stp_state 1 forward_delay 200 hello_time 100
done
ip -n s1 link set br0 address 02:00:00:00:00:01
ip -n s2 link set br0 address 02:00:00:00:00:02
for i in 1 2; do
  ip link add "a$i" netns s1 type veth peer name "b$i" netns s2
  ip -n s1 link set "a$i" master br0
  ip -n s2 link set "b$i" master br0
  ip -n s1 link set "a$i" up
  ip -n s2 link set "b$i" up
done
ip -n s1 link set br0 up
ip -n s2 link set br0 up
SH
# Write stp-show.sh: wait 8 seconds for spanning tree to settle, then list each bridge's ports and their states
cat > stp-show.sh <<'SH'
# Step: let spanning tree settle, then list both bridges' ports.
sleep 8
ip netns exec s1 bridge link show
ip netns exec s2 bridge link show
SH
# Build the loop lab in a throwaway namespace and show the port states
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash stp-lab.sh && bash stp-show.sh'
```

```text
3: a1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master br0 state forwarding priority 32 cost 2 
4: a2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master br0 state forwarding priority 32 cost 2 
3: b1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master br0 state forwarding priority 32 cost 2 
4: b2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 master br0 state blocking priority 32 cost 2 
```

Reason through it:

1. Equal priorities, so the lower MAC address wins: `s1` is the root bridge.
2. All of the root bridge's ports forward, so `a1` and `a2` are both `forwarding`.
3. `s2` has two equal paths to the root. It keeps one (`b1`, forwarding) and blocks the other (`b2`, blocking). With `b2` blocked, there is no loop, and the second cable waits as a spare. The tie is broken at the root's end: each port has a port ID, made of a port priority and a port number, and `a1` has the lower one because it joined the bridge first. So the cable from `a1` wins.

In the port lines, `priority 32` is the port priority and `cost 2` is the path cost, the price STP gives a link when it adds up a path to the root. Neither is the bridge priority, which this output doesn't show.

Real office switches run faster variants such as Rapid STP, with vendor-specific commands; the logic is the same.

### The attack and the defense: rogue root bridges

STP trusts BPDUs from any port. A device that sends BPDUs claiming the lowest possible bridge ID can become the root bridge, pulling traffic through itself or forcing constant recalculations that disrupt the network. The answer in DISA's switch guide is **BPDU Guard** on user-facing ports: a port where a workstation should be connected shuts down if a BPDU ever arrives on it, because no workstation has a reason to send one. Root Guard on ports facing other access switches stops them from taking over as root.

### Check your understanding

7. Ethernet frames on a looped network circle forever, but IP packets caught in a routing loop eventually disappear. What's the difference?
8. Three switches all have the default STP priority. Their MAC addresses end in `:3c`, `:0a` and `:51`. Which becomes the root bridge, and what happens to the ports that would complete a loop?

## Common mistakes

**Thinking a MAC address proves who a device is.** Any interface's MAC address can be changed with one command, as the lab scripts did, and a copied address looks exactly like the original. MAC addresses identify interfaces for delivery, not for trust.

**Treating every changed neighbor entry as an attack, or none of them.** A gateway MAC changes when a router is replaced or fails over to a standby. Check with whoever runs the network before raising an alarm. But a change nobody can explain, especially one where an ordinary workstation's MAC appears for the gateway's IP address, needs investigating.

**Assuming a switch hides all your traffic from other hosts.** It hides unicast traffic between known hosts. Broadcasts and multicasts reach everyone, and a switch whose table overflows, or a port that's been mirrored for monitoring, sends unicast traffic too.

**Treating VLANs as a firewall.** VLANs separate traffic at layer 2, but the router between them passes whatever it's allowed to pass. Separation only becomes a control when something filters traffic between the VLANs, and trunks and native VLANs are configured so hosts can't hop.

## Try it

This exercise takes about 90 minutes. Work in `~/m4lab/switching`, where the worked examples created `switch-lab.sh`, `trunk.pcap`, `stp-lab.sh` and `stp-show.sh`. Parts 1 to 9 run as your ordinary user, with no `sudo` and no installs. Part 10 runs in Cisco Packet Tracer on Windows. Write your answers down before you check them under "Check your answers".

**Part 1: Run the experiment.**

Purpose: produce the evidence for Parts 2 to 5. This time the workstation already knows the router, and it pings the DNS server (10.20.30.65, MAC `02:00:00:00:30:65`) for the first time.

Do: run this block. It creates `try-it.sh` and runs it in a fresh lab. Some of its shell is new. `ip -n ws monitor neigh` prints every change to the workstation's neighbor table as it happens, and `> try-monitor.txt` saves that into a file. `jobs -p` lists the process IDs of the background jobs started with `&`, and `$( )` puts that list on the command line, so `kill $(jobs -p)` stops all three recorders at once; `wait` then waits until they have finished writing. The last line saves the switch's table, without its permanent entries, into `try-fdb.txt`:

**Linux**

```bash
# Write try-it.sh: ws pings rtr, then pings the DNS server for the first time while capturing on ws and rtr and recording neighbor-table changes; save the switch table
cat > try-it.sh <<'SH'
# Try it: ws already knows rtr; now it pings the DNS server for the first time.
ip netns exec ws ping -c 1 -q 10.20.30.1 > /dev/null
ip netns exec ws tcpdump -Z root -i eth0 -w try-ws.pcap 'not igmp' 2>/dev/null &
ip netns exec rtr tcpdump -Z root -i eth0 -w try-rtr.pcap 'not igmp' 2>/dev/null &
ip -n ws monitor neigh > try-monitor.txt &
sleep 1
ip netns exec ws ping -c 1 -q 10.20.30.65 > /dev/null
sleep 1
kill $(jobs -p); wait
ip netns exec sw bridge fdb show br br0 | grep -v permanent > try-fdb.txt
SH
# Build the switch lab in a throwaway namespace and run the Try it step (prints nothing; it saves files)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash switch-lab.sh && bash try-it.sh'
```

Expected: the block prints nothing.

The listing below shows the four files it saved, plus `try-it.sh` itself: the capture on the workstation (`try-ws.pcap`), the capture on the router's interface (`try-rtr.pcap`), the switch's table after the ping (`try-fdb.txt`) and the neighbor-table changes (`try-monitor.txt`):

**Linux**

```bash
# List the files the step saved
ls try-*
```

If it differs: if a file is missing, check that you're in `~/m4lab/switching` (`pwd` prints where you are) and that `switch-lab.sh` is there, then run the block again. The lab is rebuilt from scratch every time, so running it twice is safe.

**Part 2: Classify the frames.**

Purpose: practice reading source and destination MACs and EtherTypes, and telling forwarding from flooding.

Do: read the workstation's capture. For each frame, write the source MAC, the destination MAC and the EtherType, and say whether the switch forwarded it to one port or flooded it.

**Linux**

```bash
# Read the workstation's capture (-t no timestamps, -e hardware addresses, -nn numbers)
tcpdump -t -e -nn -r try-ws.pcap 2>/dev/null
```

Expected: four frames, in the same pattern as the first worked example, but for 10.20.30.65 instead of the router.

If it differs: if you see more than four frames, classify the four that mention 10.20.30.65. If nothing is printed, the capture is missing or empty: run Part 1 again.

**Part 3: Check what reached the router.**

Purpose: confirm from evidence that a switch keeps unicast traffic away from other ports.

Do: read the router's capture. Which of the Part 2 frames reached the router's port, and why only those?

**Linux**

```bash
# Read the capture from the router's interface the same way
tcpdump -t -e -nn -r try-rtr.pcap 2>/dev/null
```

Expected: fewer frames than in Part 2.

If it differs: if the router's capture holds all four frames, compare their destination MACs with Part 2 and reread "How a switch learns and forwards": a frame reaches every port only when it is flooded.

**Part 4: Predict the forwarding table.**

Purpose: practice how a switch learns from source addresses.

Do: before you open `try-fdb.txt`, write the entries you expect the switch's table to hold, using the port names `p-ws`, `p-dns` and `p-rtr`. Then compare:

**Linux**

```bash
# Print the switch table saved after the ping
cat try-fdb.txt
```

Expected: one line per learned MAC address, each in the form `MAC dev PORT master br0`, like the table in "Watching the switch learn".

If it differs: if an entry you predicted is missing, find a frame in Part 2 with that MAC as its source. The switch learns only from source addresses, so a host that has sent nothing isn't in the table.

**Part 5: Read the neighbor-table changes.**

Purpose: practice reading neighbor states and linking them to frames.

Do: read the monitor's file. What does it say happened to the workstation's neighbor entry for 10.20.30.65, and which frame in `try-ws.pcap` filled it in?

**Linux**

```bash
# Print the neighbor-table changes ip monitor recorded
cat try-monitor.txt
```

Expected: one or more lines about 10.20.30.65, using the states from "Watching the workstation find the router".

If it differs: if the file is empty, the monitor missed the change; run Part 1 again. If you see a state the lesson didn't name, look it up in the ip-neighbour(8) manual page listed under Sources.

**Part 6: Decode two MAC addresses.**

Purpose: practice reading the group and local bits.

Do: a laptop's built-in card reports `a4:bb:6d:12:34:56`, and a frame arrives addressed to `01:00:5e:00:00:fb`. For each, is it locally administered, and is it multicast? Explain from the first byte.

Expected: for each address, its first byte in binary and two yes-or-no answers.

If it differs: if you're unsure of the binary, convert each hex digit to four bits on its own, as in [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1): `a` is 1010 and `4` is 0100.

**Part 7: Find the 802.1Q tag in the raw bytes.**

Purpose: see the tag fields from "VLANs" in a real frame.

Do: print the first frame of the VLAN worked example's trunk capture with every byte in hexadecimal. `-xx` prints the bytes, starting from the MAC addresses, and `-c 1` stops after one frame. The bytes come in groups of two after an offset such as `0x0000:`. Find `8100`, write the two bytes after it in binary, and split them into the 3-bit priority, the 1-bit DEI and the 12-bit VLAN ID.

**Linux**

```bash
# First frame of the trunk capture (-c 1) with its bytes in hex (-xx), to find the 802.1Q tag
tcpdump -t -e -nn -xx -c 1 -r trunk.pcap 2>/dev/null
```

```text
02:00:00:00:30:70 > ff:ff:ff:ff:ff:ff, ethertype 802.1Q (0x8100), length 46: vlan 30, p 0, ethertype ARP (0x0806), Request who-has 10.20.30.1 tell 10.20.30.70, length 28
	0x0000:  ffff ffff ffff 0200 0000 3070 8100 001e
	0x0010:  0806 0001 0800 0604 0001 0200 0000 3070
	0x0020:  0a14 1e46 0000 0000 0000 0a14 1e01
```

Expected: the bytes start with the broadcast address, then the workstation's MAC, then `8100`. The values you work out match `p 0` and `vlan 30` in the summary line above the bytes.

If it differs: if nothing is printed, `trunk.pcap` is missing from this folder (`ls trunk.pcap` checks): run the two blocks of "Seeing a VLAN tag" again here.

**Part 8: Change the root bridge.**

Purpose: practice predicting a spanning tree election from bridge IDs.

Do: this runs the spanning tree lab again, but sets `s2`'s bridge priority to 4096 before the ports settle. Before you run it, write down which bridge you expect to become root and which port you expect to block. Then run it and compare:

**Linux**

```bash
# Build the loop lab, give s2's bridge priority 4096 (lower wins the root election), then show the port states
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash stp-lab.sh && ip -n s2 link set br0 type bridge priority 4096 && bash stp-show.sh'
```

Expected: four port lines, as in "A loop that spanning tree breaks", but now both of `s2`'s ports are `forwarding` and one of `s1`'s ports is `blocking`.

If it differs: if `b2` is still `blocking`, the bridges hadn't finished recalculating: change `sleep 8` in `stp-show.sh` to `sleep 12` and run the block again. If the command prints an error, compare it with the block above character by character.

**Part 9: Match each attack to its defense.**

Purpose: practice naming the switch defense for each layer 2 attack.

Do: go back to the lobby laptop in "Why this matters". For each of its three tricks, name the attack, the switch feature or setting that stops it, and where it is configured (which ports or VLANs).

Expected: three lines, one per trick.

If it differs: if you can't name one, reread "The attack and the defense" in the matching concept section.

**Part 10: Build two VLANs in Packet Tracer.**

Purpose: in the worked examples you built VLANs with Linux commands on a software bridge. Office switches are usually configured through the vendor's own command line instead. Here you make the same split on a Cisco switch and watch it cut traffic between two groups of ports.

Do: install Cisco Packet Tracer and sign in with your Networking Academy account, as Before you start describes. Packet Tracer is a **network simulator**: the switch and the PCs are software models running on your PC, so nothing you do reaches your real network. Then:

1. In the device box at the bottom left, choose **Network Devices**, then **Switches**, and drag a **2960** onto the workspace. Packet Tracer names it Switch0.
2. Choose **End Devices** and drag a **PC** onto the workspace four times: PC0 to PC3.
3. Choose **Connections** (the lightning bolt), then **Copper Straight-Through**. Click PC0, pick **FastEthernet0**, then click Switch0 and pick **FastEthernet0/1**. Connect PC1 to FastEthernet0/2, PC2 to FastEthernet0/3 and PC3 to FastEthernet0/4 the same way. After a few seconds the link lights turn green.
4. Click PC0, open its **Desktop** tab, then **IP Configuration**. Leave **Static** selected, type `192.168.10.11` as the IPv4 address, then click the Subnet Mask box: it fills in 255.255.255.0. Close the window. Give PC1, PC2 and PC3 the addresses `192.168.10.12`, `192.168.10.13` and `192.168.10.14` the same way. All four are on one subnet, with no gateway.
5. On PC0, open **Desktop**, then **Command Prompt**, and run `ping 192.168.10.13`. Write down the result.
6. Click Switch0, open its **CLI** tab and press Enter at "Press RETURN to get started!". Type the lines below, pressing Enter after each. `enable` and `configure terminal` enter configuration mode. `vlan 10` and `name staff` create VLAN 10 and name it, and the next two lines do the same for VLAN 20, named lab. `interface range fastethernet0/1 - 2` selects ports 1 and 2, `switchport mode access` makes them access ports and `switchport access vlan 10` puts them in VLAN 10; the next three lines put ports 3 and 4 in VLAN 20. `end` leaves configuration mode and `show vlan brief` lists each VLAN with its ports.

```text
enable
configure terminal
vlan 10
name staff
vlan 20
name lab
interface range fastethernet0/1 - 2
switchport mode access
switchport access vlan 10
interface range fastethernet0/3 - 4
switchport mode access
switchport access vlan 20
end
show vlan brief
```

7. Back on PC0's Command Prompt, run `ping 192.168.10.12`, then `ping 192.168.10.13` again.
8. In Switch0's CLI, run `show mac address-table`.

Write in your notes: why does the second ping to 192.168.10.13 fail although both PCs are still on the same subnet, and what would you need to add so the staff VLAN can reach the lab VLAN?

Expected: the first ping to 192.168.10.13 gets four replies. `show vlan brief` lists VLAN 10, staff, with Fa0/1 and Fa0/2, and VLAN 20, lab, with Fa0/3 and Fa0/4. Afterward PC0 still reaches 192.168.10.12, but the ping to 192.168.10.13 prints "Request timed out." four times. The MAC address table lists only VLAN 10 entries, on Fa0/1 and Fa0/2; your MAC addresses will differ.

If it differs: if a ping fails before step 6, check that every link light is green and that the PC's address and mask are right (open IP Configuration again). If `show vlan brief` leaves a port in VLAN 1, select that port with `configure terminal` and `interface fastethernet0/3` (or the port you need) and type its two `switchport` lines again. Packet Tracer accepts typed commands; pasting with Ctrl+V into its CLI may do nothing.

## Summary

- Local networks deliver frames by 48-bit MAC address. The first three bytes are the manufacturer's OUI; the local bit marks software-set addresses, the group bit marks multicast, and `ff:ff:ff:ff:ff:ff` is broadcast.
- ARP (IPv4) and Neighbor Discovery (IPv6) map IP addresses to MAC addresses and store the answers in the neighbor table. Neither checks who is answering, which makes spoofing possible.
- A switch learns MAC addresses from source addresses, forwards frames to known destinations and floods broadcasts and unknown destinations.
- VLANs split one switch into separate networks. Access ports carry one VLAN; trunk ports carry many using 802.1Q tags. On a Cisco switch, `switchport access vlan` puts a port in a VLAN, and hosts in different VLANs can't reach each other without a router.
- A loop at layer 2 causes a broadcast storm, because frames never expire. Spanning tree elects a root bridge and blocks the ports that would complete a loop.
- Each layer 2 attack has a switch defense: Dynamic ARP Inspection for ARP spoofing, port security for MAC flooding, careful trunk and native VLAN settings for VLAN hopping, and BPDU Guard for rogue root bridges.

### Key terms

- **Ethernet frame:** A frame on a wired Ethernet network, carrying a destination MAC, a source MAC and an EtherType.
- **EtherType:** The number in a frame that says what it carries, such as 0x0800 for IPv4, 0x0806 for ARP and 0x86DD for IPv6.
- **MAC address:** A 48-bit hardware address that identifies a network interface on a local network.
- **Organizationally unique identifier (OUI):** The first three bytes of a MAC address, assigned by the IEEE to an organization, usually a manufacturer.
- **Multicast:** An address meant for a group of devices; in a MAC address, marked by the lowest bit of the first byte.
- **Locally administered:** A MAC address set by software rather than a manufacturer, marked by the second-lowest bit of the first byte.
- **Broadcast MAC address:** `ff:ff:ff:ff:ff:ff`, which every device on the local network receives.
- **Address Resolution Protocol (ARP):** The IPv4 protocol that finds the MAC address for an IP address on the local network.
- **ARP request:** A broadcast asking which device has a given IPv4 address.
- **ARP reply:** The answer to an ARP request, sent directly to the asker, giving the MAC address.
- **Neighbor table:** A host's list of recently learned IP-to-MAC mappings, shown by `ip neigh`; also called the ARP cache.
- **Neighbor Discovery (ND):** The IPv6 replacement for ARP, using ICMPv6 messages.
- **Neighbor solicitation:** The ND message (ICMPv6 type 135) asking for a target's MAC address.
- **Neighbor advertisement:** The ND message (ICMPv6 type 136) answering with a MAC address.
- **ARP spoofing:** Sending forged ARP replies so hosts map someone else's IP address to the attacker's MAC; also called ARP cache poisoning.
- **Dynamic ARP Inspection (DAI):** A switch feature that drops ARP packets whose IP-to-MAC binding doesn't match a trusted database.
- **Switch:** A device that connects hosts on one local network and forwards frames between ports by MAC address.
- **Bridge:** Linux's name for a software switch.
- **Forwarding table:** A switch's list of which MAC address was last seen on which port; on Linux, the FDB.
- **Forwarding:** Sending a frame out of only the port where its destination MAC was learned.
- **Flooding:** Sending a copy of a frame out of every port except the one it arrived on.
- **MAC flooding:** Filling a switch's forwarding table with fake addresses so it floods all traffic.
- **Port security:** A switch feature that limits which and how many MAC addresses may use a port.
- **VLAN:** A virtual LAN; a separate local network carved out of a switch in software.
- **Access port:** A switch port that belongs to a single VLAN and sends untagged frames.
- **Trunk port:** A switch port that carries several VLANs, marking frames with 802.1Q tags.
- **802.1Q tag:** Four bytes added to a frame, with type 0x8100 and a VLAN number, to keep VLANs apart on a trunk.
- **Segmentation:** Dividing a network so a problem in one part can't spread freely to another.
- **VLAN hopping:** Getting frames from one VLAN into another without passing through the router.
- **Native VLAN:** The one VLAN a trunk carries without a tag.
- **Broadcast storm:** Broadcast frames multiplying around a layer 2 loop until the network is overwhelmed.
- **Spanning Tree Protocol (STP):** The protocol switches use to agree on a loop-free layout by blocking redundant ports.
- **BPDU:** A bridge protocol data unit, one of the messages switches exchange to run spanning tree.
- **Root bridge:** The switch with the lowest bridge ID, which every other switch builds its paths toward.
- **Bridge ID:** A switch's spanning tree identity: a priority followed by its MAC address.
- **Blocking:** A port state where the port forwards no frames but keeps listening to BPDUs.
- **BPDU Guard:** A switch feature that shuts down a user-facing port if a BPDU arrives on it.
- **Network simulator:** A program that models network devices and links in software, so you can build and test a network without the hardware.

## Check your answers

1. **Locally administered.** The first byte is `0a`, which in binary is 00001010. The second-lowest bit is 1, so it's locally administered (and the lowest bit is 0, so it's an individual address, not multicast).
2. **Because the asker doesn't yet know who to send it to.** It has an IP address but no MAC, so it must ask everyone. The owner of the address learns the asker's MAC from the request itself, so it can reply directly.
3. **ARP spoofing.** Another device may be sending forged replies claiming the gateway's IP address. ARP is possible to abuse this way because receivers update their tables from the ARP packets they receive without any check that the sender owns the address.
4. **It floods it.** The switch sends a copy out of every port except the one it came in on. From the same frame, it learns the source MAC and records it against the incoming port.
5. **The ARP request was broadcast and the ping was not.** The switch floods broadcasts to every port, so the DNS server got a copy. The ping was addressed to the router's MAC, which the switch had already learned, so it went out of the router's port only.
6. **An access port carries one VLAN with untagged frames; a trunk carries several with 802.1Q tags.** The coffee machine jack faces whoever plugs in, so it should be an access port, in a VLAN that limits what a visitor can reach, with port security on it.
7. **IP packets carry a hop counter; Ethernet frames don't.** Every router lowers the IP packet's counter and discards the packet when it reaches zero. Nothing in an Ethernet frame changes as it is flooded, so it can circle forever.
8. **The switch ending `:0a`.** With equal priorities, the lowest MAC address gives the lowest bridge ID. Ports that would complete a loop are put into the blocking state, forwarding nothing but still listening to BPDUs.

**Try it answers.**

1. `ls` prints `try-fdb.txt  try-it.sh  try-monitor.txt  try-rtr.pcap  try-ws.pcap`: the script itself and the four files it saved. The block printed nothing because every command's output went into a file or to `/dev/null`.
2. Four frames. Frame 1: from `02:00:00:00:30:70` to `ff:ff:ff:ff:ff:ff`, ARP (0x0806), a request for 10.20.30.65, **flooded** because it's broadcast. Frame 2: from `02:00:00:00:30:65` to `02:00:00:00:30:70`, ARP, the DNS server's reply, **forwarded** to the workstation's port only, because the switch learned that address during the first ping. Frame 3: from `02:00:00:00:30:70` to `02:00:00:00:30:65`, IPv4 (0x0800), the echo request, **forwarded** to the DNS server's port, learned from frame 2. Frame 4: the echo reply back to `02:00:00:00:30:70`, IPv4, **forwarded**.
3. Only frame 1, the broadcast ARP request. The switch flooded it to every port, so the router got a copy and ignored it, since it asked for someone else's address. The reply and the ping went to MAC addresses the switch already knew, so they never reached the router's port.
4. Three entries: `02:00:00:00:30:70 dev p-ws master br0`, `02:00:00:00:30:01 dev p-rtr master br0` and `02:00:00:00:30:65 dev p-dns master br0` (the order may differ). The DNS server is in the table now because its ARP reply passed through the switch.
5. The file shows the workstation's entry for 10.20.30.65 appearing and ending with `lladdr 02:00:00:00:30:65` in a `REACHABLE` state: the entry was created when the workstation asked (an `INCOMPLETE` line, if your file has one, is the moment before the answer came), and filled in by the ARP reply, frame 2.
6. `a4:bb:6d:12:34:56`: the first byte `a4` is 10100100 in binary, so the local bit and the group bit are both 0: a manufacturer-assigned, individual address. `01:00:5e:00:00:fb`: `01` is 00000001, so the group bit is 1 (multicast) and the local bit is 0 (not locally administered).
7. After the two MAC addresses (12 bytes) comes `8100`, the tag type, and then `001e`. In binary that is 0000 0000 0001 1110. The first three bits, 000, are the priority, 0 (`p 0`). The next bit, 0, is the DEI. The last twelve bits, 0000 0001 1110, are 30, the VLAN ID (`vlan 30`). The next two bytes, `0806`, are the real EtherType, ARP.
8. **`s2` becomes the root bridge.** Its bridge ID starts with priority 4096, lower than `s1`'s 32768, and the priority is compared before the MAC address, so `s1`'s lower MAC no longer matters. All of the root's ports forward, so `b1` and `b2` are `forwarding`. Now `s1` has two equal paths to the root, and the tie is broken at the root's end: `b1` has the lower port ID, so `a1` forwards and `a2` blocks.
9. Claiming to be the router is ARP spoofing: Dynamic ARP Inspection, with DHCP snooping, on the user VLANs, with the lobby port untrusted. Flooding the switch with fake addresses is MAC flooding: port security on the lobby port, limiting how many MAC addresses it accepts. Reaching the server network is VLAN hopping: make the lobby port a static access port, set trunks statically instead of letting them negotiate, and move the native VLAN off the default with no user ports in it. BPDU Guard on the lobby port also stops the laptop from posing as a root bridge.
10. **PC2 is now in VLAN 20, a separate network, and nothing routes between the VLANs.** Sharing a subnet doesn't help: PC0's ARP broadcast for 192.168.10.13 stays inside VLAN 10, so PC2 never hears it and never answers. To let staff reach lab you'd add a router, or a switch that can route, between the VLANs, give each VLAN its own subnet and give each PC a gateway. That router is also the place to filter what crosses, which is why VLANs count as segmentation. The MAC table shows the same thing: since the change, only PC0 and PC1 have sent frames the switch learned from, so only VLAN 10 entries remain. The run, in Packet Tracer 8.2.2 (your MAC addresses will differ):

```text
Reply from 192.168.10.13: bytes=32 time=1ms TTL=128
Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
```

That was the first ping, shortened to one of its four reply lines and the totals. Then the switch:

```text
Switch#show vlan brief
VLAN Name                             Status    Ports
---- -------------------------------- --------- -------------------------------
1    default                          active    Fa0/5, Fa0/6, Fa0/7, Fa0/8
                                                Fa0/9, Fa0/10, Fa0/11, Fa0/12
                                                Fa0/13, Fa0/14, Fa0/15, Fa0/16
                                                Fa0/17, Fa0/18, Fa0/19, Fa0/20
                                                Fa0/21, Fa0/22, Fa0/23, Fa0/24
                                                Gig0/1, Gig0/2
10   staff                            active    Fa0/1, Fa0/2
20   lab                              active    Fa0/3, Fa0/4
1002 fddi-default                     active
1003 token-ring-default               active
1004 fddinet-default                  active
1005 trnet-default                    active
```

The two pings after the change, totals only for 192.168.10.12:

```text
Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Request timed out.
Request timed out.
Request timed out.
Request timed out.
Packets: Sent = 4, Received = 0, Lost = 4 (100% loss),
```

And the switch's table:

```text
Switch#show mac address-table
          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  10    0001.c7cb.96d9    DYNAMIC     Fa0/1
  10    0090.2b40.973c    DYNAMIC     Fa0/2
```

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Wireshark wiki, [VLAN](https://wiki.wireshark.org/VLAN): the 4-byte 802.1Q tag and 12-bit VLAN ID, accessed October 30, 2026.
- IETF, [RFC 826: An Ethernet Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826.html) (November 1982): ARP request and reply, broadcast requests, table updates from sender fields.
- IETF, [RFC 4861: Neighbor Discovery for IP version 6](https://www.rfc-editor.org/rfc/rfc4861.html): neighbor solicitation (type 135) and advertisement (type 136), solicited-node multicast, ND's lack of built-in security.
- IETF, [RFC 9542: IANA Considerations and IETF Protocol and Documentation Usage for IEEE 802 Parameters](https://www.rfc-editor.org/rfc/rfc9542.html) (April 2024, replaces RFC 7042): OUI and the MA-L, MA-M and MA-S prefix sizes, group and local bits, `33:33` IPv6 multicast, EtherTypes 0x0800, 0x0806, 0x86DD and 0x8100.
- IETF, [RFC 4291: IP Version 6 Addressing Architecture](https://www.rfc-editor.org/rfc/rfc4291.html): building an interface identifier from a MAC address (Appendix A) and the solicited-node multicast address.
- Linux kernel documentation, [Ethernet Bridging](https://docs.kernel.org/networking/bridge.html): 300-second default ageing, STP behavior, root bridge election by lowest bridge ID, 32768 as the standard bridge priority (a new Linux bridge shows `priority 32768` in `ip -d link show`), timer values in clock ticks (USER_HZ).
- Linux man pages, [bridge(8)](https://man7.org/linux/man-pages/man8/bridge.8.html), [ip-neighbour(8)](https://man7.org/linux/man-pages/man8/ip-neighbour.8.html) and [ip-link(8)](https://man7.org/linux/man-pages/man8/ip-link.8.html): FDB, port states, neighbor states, VLAN and bridge interfaces.
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html) (opened November 8, 2026): `-r` maps your user to root in a new user namespace so an unprivileged user can manage the new namespaces; `-n` and `-m` create new network and mount namespaces. This is the lesson's rootless lab route.
- Cisco, [Configuring Dynamic ARP Inspection, Catalyst 9300, IOS XE 17.9](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-9/configuration_guide/sec/b_179_sec_9300_cg/configuring_dynamic_arp_inspection.html) and [Port Security](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-9/configuration_guide/sec/b_179_sec_9300_cg/port_security.html), accessed October 30, 2026.
- DISA, [Layer 2 Switch Security Requirements Guide](https://stigviewer.com/stigs/layer_2_switch_security_requirements_guide) (via STIG Viewer, V3R4, February 12, 2026): native VLAN and double encapsulation (V-206671, V-206672), static trunks instead of DTP negotiation (V-206665), access ports, DAI and DHCP snooping, BPDU Guard and Root Guard requirements.
- IEEE, [IEEE 802.1Q-2022: Bridges and Bridged Networks](https://standards.ieee.org/ieee/802.1Q/10323/) (the standard defining VLAN tags and spanning tree; the PDF is free through the IEEE GET program).
- Cisco Networking Academy, [Cisco Packet Tracer](https://www.netacad.com/learning-collections/cisco-packet-tracer), read December 12, 2026: Packet Tracer is free, and the latest version is downloaded by enrolling in the free, self-paced Getting Started with Cisco Packet Tracer course (2 hours).
- Output: Try it Part 10 ran in Cisco Packet Tracer 8.2.2 on Windows (2960 switch, IOS 15.0(2)SE4) on December 12, 2026.
- Further reading: [IEEE Registration Authority](https://regauth.standards.ieee.org/standards-ra-web/pub/view.html#registries), where you can look up any OUI.

---

Previous: [IP addressing and subnets](04-02_ip-addressing.md) (Lesson 4.2)

[Module 4 overview](00_Module_overview.md)

Next: [TCP, UDP and ports](04-04_tcp-udp.md) (Lesson 4.4)

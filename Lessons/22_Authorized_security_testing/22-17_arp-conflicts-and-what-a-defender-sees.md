# Lesson 22.17: ARP conflicts and what a defender sees

Module 22: Authorized security testing · about 75 minutes · status: reviewed · facts checked 2026-12-07

## Why this matters

Every host on a local network keeps a short list that says which MAC address owns which IP address. [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3) showed where that list comes from: ARP asks, someone answers, and nothing checks the answer. [Session theft and network interception](../12_Threats_attacks_and_threat_modeling/12-03_session-theft.md) (Lesson 12.3) named the attack that lives in that gap, and [Security in captures](../17_Digital_forensics/17-08_capture-security.md) (Lesson 17.8) found its marks in a capture after the fact. This lesson stands on the defender's side while it happens. When another machine claims your gateway's address, what changes on your workstation, what does a capture show, what does a watcher like arpwatch report, and what can you set so the claim no longer moves your traffic?

You build a small switched network in your WSL2 with network namespaces: a switch, your workstation, the gateway and one more machine. You read the workstation's neighbor table and the switch's table, then start two watchers on the workstation: a capture of every ARP message and arpwatch. Then two things happen that a defender has to tell apart. First the gateway gets a new network card, an innocent change. Then the other machine claims the gateway's address, made with nothing but `ip` commands. You'll see which signals fire for each, and that the loudest one fires the same way for both. Finally you pin the gateway's address with a static entry, run the same claim again, and prove the entry held. At the end everything is removed and a list taken at the start matches one taken at the end byte for byte.

## Before you start

- Recall ARP requests and replies, the neighbor table, `ip neigh`, the switch's table from `bridge fdb`, and Dynamic ARP Inspection, from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3).
- Recall `tcpdump -w`, `-r`, `-e` and filters, from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- Recall ARP spoofing as a way to put a machine in the middle of other people's traffic, from [Session theft and network interception](../12_Threats_attacks_and_threat_modeling/12-03_session-theft.md) (Lesson 12.3), and its marks in a capture, from [Security in captures](../17_Digital_forensics/17-08_capture-security.md) (Lesson 17.8).
- Recall network namespaces and veth cables used as a small lab network, and stopping background programs in them, from [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15).
- Recall the list taken before and after a lab to prove the cleanup, from [Auditing Linux for escalation paths](22-14_auditing-linux-for-escalation-paths.md) (Lesson 22.14), and why every test needs written permission, from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1).

Everything runs in your WSL2 Ubuntu 24.04 terminal; nothing needs the lab VMs. arpwatch isn't installed in WSL2 Ubuntu, so install it first, if you haven't already. The install also starts Ubuntu's own arpwatch service, which this lesson never uses, so turn that off in the same sitting. Both lines need sudo and the internet:

**Linux**
```
# Install arpwatch
sudo apt install arpwatch
# Stop the arpwatch service now and keep it from starting at boot
sudo systemctl disable --now arpwatch.service
```

The lab never uses that service: it runs its own arpwatch inside the workstation's namespace, with its own database file in your lesson folder, and stops it at the end. Most blocks use sudo, because making namespaces and capturing in them need root. sudo may ask for your password.

**Work only on a system you administer, and in one sitting.** The blocks add four network namespaces and run arpwatch and tcpdump in them. The namespaces have no route to your real network, and no block sends anything outside them; if you have to stop in between, run the cleanup block, the last one in the third section, first.

The course ran every block on December 7, 2026, in WSL2 Ubuntu 24.04 (kernel 6.18.58.1-microsoft-standard-WSL2) from a fresh home folder, with arpwatch 2.1a15 (Ubuntu package 2.1a15-8.1build2), iproute2 6.1.0, tcpdump 4.99.4 and iputils ping 20240117. Every MAC address in the lab is set by the blocks, so your outputs should match the lesson's; neighbor states such as `REACHABLE` depend on timing, which is why most blocks print only the address and the MAC.

## What you'll be able to do

- Read a host's neighbor table and a switch's table, and run a capture and arpwatch as an ARP watcher on a lab network.
- Tell what each watcher shows for a replaced network card and for a second machine claiming the gateway's address, and say why the first report is the same for both.
- Find the port a claiming machine sits behind, from the switch's table.
- Set a static neighbor entry for a gateway, name its cost, and prove it holds by running the same claim again.

## Reading the neighbor table

### The problem

Your workstation, 10.66.40.10, sends everything bound for other networks to the gateway, 10.66.40.1. It reaches the gateway by putting the gateway's MAC address on each frame, and it learned that MAC from ARP. If the list that holds it changes, your traffic goes wherever the new MAC lives, and nothing on the screen tells you. Where can a defender look, and what does a normal day look like there?

### Four places to look

- The workstation's neighbor table, from `ip neigh`: each address with the MAC it maps to and a state. It is what your traffic actually uses.
- The switch's table, from `bridge fdb`: each MAC with the port it was last seen on. It tells you where a MAC physically is.
- A capture of ARP itself, from `tcpdump`: every question and answer the workstation's card saw, with the MAC that sent it.
- arpwatch: a program that listens for ARP messages, remembers each pair of MAC and IP address it has seen in a database file, and reports when a pair is new or when an address changes MAC. The `arpwatch(8)` manual describes it as keeping track of ethernet and IP address pairings. Normally it runs in the background and mails its reports; with `-d` it stays in the foreground and writes them to the screen instead, and `-f` names its database file, which must exist, empty, before the first run.

### Worked example: build the lab

The first block takes a list of what the lab will add (network namespaces, and any arpwatch or tcpdump already running) before it adds anything. Then it builds a switch, a Linux bridge called `br0` in its own namespace, and plugs three hosts into it with veth cables, each with a MAC address set by the block: the workstation (`m22-client`, 10.66.40.10, `02:00:00:00:40:10`), the gateway (`m22-gw`, 10.66.40.1, `02:00:00:00:40:01`) and the other machine (`m22-other`, 10.66.40.66, `02:00:00:00:40:66`). The MACs are locally administered and end in each host's address, as in [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3), so the outputs are easy to read. IPv6 stays off, so only ARP does address resolution.

**Linux**

```bash
# Make this lesson's folder in your lab terminal and work in it
mkdir -p ~/m22lab/arp && cd ~/m22lab/arp
# Record what this lab will add, before it adds anything: network namespaces and any arpwatch or tcpdump running
{ ip netns list; pgrep -a arpwatch; pgrep -a tcpdump; } > before.txt 2>/dev/null
# Make four network namespaces: a switch, your workstation (client), the gateway and one more machine (other)
for n in m22-sw m22-client m22-gw m22-other; do sudo ip netns add $n; sudo ip -n $n link set lo up; done
# Keep IPv6 off in all four, so the captures hold only ARP's own messages
for n in m22-sw m22-client m22-gw m22-other; do sudo ip netns exec $n sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1; done
# The switch: a bridge called br0 in the switch's namespace
sudo ip -n m22-sw link add br0 type bridge && sudo ip -n m22-sw link set br0 up
# The client's cable: its end c0 has the MAC 02:00:00:00:40:10, the switch's end is port p-client
sudo ip link add c0 netns m22-client address 02:00:00:00:40:10 type veth peer name p-client netns m22-sw
# The gateway's cable: g0, MAC 02:00:00:00:40:01, port p-gw
sudo ip link add g0 netns m22-gw address 02:00:00:00:40:01 type veth peer name p-gw netns m22-sw
# The other machine's cable: o0, MAC 02:00:00:00:40:66, port p-other
sudo ip link add o0 netns m22-other address 02:00:00:00:40:66 type veth peer name p-other netns m22-sw
# Plug the three ports into the switch and bring them up
for p in p-client p-gw p-other; do sudo ip -n m22-sw link set $p master br0 up; done
# Give each host its address on 10.66.40.0/24 and bring its card up: the client
sudo ip -n m22-client addr add 10.66.40.10/24 dev c0 && sudo ip -n m22-client link set c0 up
# The gateway
sudo ip -n m22-gw addr add 10.66.40.1/24 dev g0 && sudo ip -n m22-gw link set g0 up
# The other machine
sudo ip -n m22-other addr add 10.66.40.66/24 dev o0 && sudo ip -n m22-other link set o0 up
# Give the cables a second to come up
sleep 1
# The client pings the gateway once (-W 1: wait at most a second for the answer)
sudo ip netns exec m22-client ping -c 1 -W 1 10.66.40.1 > /dev/null && echo "the gateway answers"
# The client's neighbor table: what it learned
sudo ip -n m22-client neigh show dev c0
# The switch's table, without the entries for its own ports: which MAC it saw behind which port
sudo bridge -n m22-sw fdb show br br0 | grep -v permanent
```

```text
the gateway answers
10.66.40.1 lladdr 02:00:00:00:40:01 REACHABLE
02:00:00:00:40:10 dev p-client master br0
02:00:00:00:40:01 dev p-gw master br0
```

The ping worked, so the workstation learned the gateway's MAC: one entry, `10.66.40.1 lladdr 02:00:00:00:40:01 REACHABLE`. The switch learned two MACs from the frames it carried: the workstation's behind port `p-client`, the gateway's behind `p-gw`. The other machine hasn't sent anything yet, so the switch doesn't know where it is.

### Worked example: start the watchers

The next block starts both watchers on the workstation's card, `c0`, in the background: tcpdump writes every ARP frame to `arp.pcap`, and arpwatch writes its reports to `arpwatch.log` and its database to `arp.dat`. Then the workstation forgets its table and asks for both neighbors again, ordinary traffic. The block prints only three lines of each arpwatch report: its subject, the IP address and the MAC. The rest is the computer's name, the card's vendor and times.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/arp
# arpwatch needs its database file to exist, empty, before its first run
: > arp.dat
# Record every ARP frame the client's card sees, with MAC addresses (-e), in the background; -Z: the file is yours
sudo ip netns exec m22-client tcpdump -i c0 -nn -e -U -Z "$(id -un)" -w arp.pcap arp > tcpdump.log 2>&1 &
# Start arpwatch on the client's card in the background: -d writes its reports to the screen (here a log file), not to mail; -f names the database
sudo ip netns exec m22-client arpwatch -d -i c0 -f "$PWD/arp.dat" > arpwatch.log 2>&1 &
# Give both a second to start
sleep 2
# Make the client forget what it learned, then ask for both neighbors: ordinary traffic
sudo ip -n m22-client neigh flush dev c0
# Ping the gateway, then the other machine
sudo ip netns exec m22-client ping -c 1 -W 1 10.66.40.1 > /dev/null; sudo ip netns exec m22-client ping -c 1 -W 1 10.66.40.66 > /dev/null
# Give arpwatch a second to report
sleep 2
# What arpwatch reported so far: each report's subject, address and MAC (the rest is times and names)
grep -E 'Subject:|ip address:|ethernet address:' arpwatch.log
```

```text
Subject: new station (10.66.40.10) c0
          ip address: 10.66.40.10
    ethernet address: 02:00:00:00:40:10
Subject: new station (10.66.40.1) c0
          ip address: 10.66.40.1
    ethernet address: 02:00:00:00:40:01
Subject: new station (10.66.40.66) c0
          ip address: 10.66.40.66
    ethernet address: 02:00:00:00:40:66
```

arpwatch reported a **new station** for each of the three pairs it saw: the workstation's own, from its requests, then the gateway's and the other machine's, from their replies. The manual's meaning of new station is a MAC it hasn't seen before. These first reports are noise you expect: on a real network arpwatch needs a quiet period to learn every pair before its reports mean something, and the database it saves is the list of known pairs you compare against later.

### Check your understanding

1. What does the workstation's neighbor table tell you that the switch's table doesn't, and the other way round?
2. A colleague is puzzled that arpwatch reported a new station for the workstation's own address. Explain why.
3. Before arpwatch's reports mean anything on a real network, what has to happen first?

## A changed MAC and a conflict

### The problem

A gateway's MAC changes for honest reasons: the card is replaced, or a standby router takes over. It also changes when another machine claims the gateway's address. Both reach your workstation the same way, as an ARP message stating a new pair. What does each look like to the four places you're watching, and which signal tells them apart?

### Announcements nobody asked for

A host doesn't have to wait to be asked. It can send a **gratuitous ARP**: a request to the broadcast address whose sender and target are both its own address, stating its own pair to everyone on the network. [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3) quoted RFC 826: a receiver updates its table from the sender fields of the ARP packets it gets. The Linux kernel's `ip-sysctl` documentation adds the detail that matters here: a gratuitous ARP updates an entry the table already holds, whatever the `arp_accept` setting says. `arp_accept` only decides whether such a message may create a new entry.

The same documentation describes `arp_notify`: set to 1 on a card, the kernel sends gratuitous ARP requests when the card is brought up or its hardware address changes. It is off by default. The next two blocks use it to make each change announce itself.

![A gratuitous ARP: a host broadcasts its own address pair unasked, and every neighbor updates an entry it already holds whatever arp_accept says; arp_accept only decides whether a new entry may be created, and arp_notify makes the kernel announce card and MAC changes.](assets/22-17-gratuitous-arp.svg)

### Worked example: the gateway gets a new card

The gateway's card changes MAC from `02:00:00:00:40:01` to `02:00:00:00:40:02`, the way a replaced card would, with `arp_notify` on.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/arp
# Note how many lines arpwatch has written, to show only the new ones later
n=$(wc -l < arpwatch.log)
# The gateway gets a new network card: tell its kernel to announce address changes (arp_notify), then change its MAC
sudo ip netns exec m22-gw sysctl -q -w net.ipv4.conf.g0.arp_notify=1
# The new card's MAC
sudo ip -n m22-gw link set g0 address 02:00:00:00:40:02
# Give the announcement a second to arrive
sleep 2
# The client's entry for the gateway: address, the word lladdr, MAC
sudo ip -n m22-client neigh show 10.66.40.1 dev c0 | cut -d ' ' -f 1-3
# The client still reaches the gateway
sudo ip netns exec m22-client ping -c 1 -W 1 10.66.40.1 > /dev/null && echo "the gateway answers"
# What arpwatch reported about it: subject, address, MACs
tail -n +$((n + 1)) arpwatch.log | grep -E 'Subject:|ip address:|ethernet address:'
```

```text
10.66.40.1 lladdr 02:00:00:00:40:02
the gateway answers
Subject: changed ethernet address (10.66.40.1) c0
          ip address: 10.66.40.1
    ethernet address: 02:00:00:00:40:02
old ethernet address: 02:00:00:00:40:01
```

The workstation's entry moved to the new MAC without asking, and the gateway still answers. arpwatch reported a **changed ethernet address** for 10.66.40.1: the new MAC, and the old one under it. Hold on to that subject line.

### Worked example: the other machine claims the gateway's address

Now the other machine adds 10.66.40.1 to its own card as a second address. Nothing else is needed for a claim: it now answers ARP for that address too. To make the claim reach the workstation at once, the block turns on `arp_notify` for its card and sets the card's MAC to the one it already has. In the course's run that counted as a hardware address change, and the kernel announced both of the card's addresses. Then the workstation pings "the gateway" three times while a second capture counts the ICMP packets on the real gateway's card.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/arp
# Note how many lines arpwatch has written
n=$(wc -l < arpwatch.log)
# The other machine takes the gateway's address as a second address on its card
sudo ip -n m22-other addr add 10.66.40.1/24 dev o0
# Turn on arp_notify for its card, so its kernel announces its addresses whenever the card's MAC is set
sudo ip netns exec m22-other sysctl -q -w net.ipv4.conf.o0.arp_notify=1
# Set the card's MAC to the one it already has: that counts as a change, so the kernel announces both addresses
sudo ip -n m22-other link set o0 address 02:00:00:00:40:66
# Give the announcement a second to arrive
sleep 2
# The client's table: address, lladdr, MAC for each neighbor, sorted by address
sudo ip -n m22-client neigh show dev c0 | cut -d ' ' -f 1-3 | sort
# Record ICMP on the real gateway's card in the background while the client pings "the gateway" three times
sudo ip netns exec m22-gw tcpdump -i g0 -nn -U -Z "$(id -un)" -w gw-icmp.pcap icmp > /dev/null 2>&1 & g=$!
# Give the capture a second to start
sleep 1
# Three pings, 0.3 seconds apart: how many were answered
sudo ip netns exec m22-client ping -c 3 -i 0.3 -W 1 10.66.40.1 | grep -c 'bytes from'
# Stop the gateway's capture (INT lets tcpdump finish its file) and wait for it
sleep 1; sudo kill -INT $g; wait $g
# How many of those packets crossed the real gateway's card
echo "ICMP packets on the gateway's card: $(tcpdump -r gw-icmp.pcap 2>/dev/null | wc -l)"
# The switch's table: which port each MAC is behind
sudo bridge -n m22-sw fdb show br br0 | grep -v permanent
# The capture on the client: every ARP message that claimed 10.66.40.1, with the MAC that sent it (-t: no times)
tcpdump -nn -e -t -r arp.pcap 2>/dev/null | grep -E 'tell 10\.66\.40\.1,|Reply 10\.66\.40\.1 is-at'
# What arpwatch reported: subject, address, MACs
tail -n +$((n + 1)) arpwatch.log | grep -E 'Subject:|ip address:|ethernet address:'
```

```text
10.66.40.1 lladdr 02:00:00:00:40:66
10.66.40.66 lladdr 02:00:00:00:40:66
3
ICMP packets on the gateway's card: 0
02:00:00:00:40:10 dev p-client master br0
02:00:00:00:40:02 dev p-gw master br0
02:00:00:00:40:01 dev p-gw master br0
02:00:00:00:40:66 dev p-other master br0
02:00:00:00:40:01 > 02:00:00:00:40:10, ethertype ARP (0x0806), length 42: Reply 10.66.40.1 is-at 02:00:00:00:40:01, length 28
02:00:00:00:40:02 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 10.66.40.1 tell 10.66.40.1, length 28
02:00:00:00:40:02 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 10.66.40.10 tell 10.66.40.1, length 28
02:00:00:00:40:66 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 10.66.40.1 tell 10.66.40.1, length 28
02:00:00:00:40:66 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 10.66.40.10 tell 10.66.40.1, length 28
Subject: changed ethernet address (10.66.40.1) c0
          ip address: 10.66.40.1
    ethernet address: 02:00:00:00:40:66
old ethernet address: 02:00:00:00:40:02
```

Read it as the defender, one place at a time:

- **The neighbor table.** 10.66.40.1 and 10.66.40.66 now map to the same MAC, `02:00:00:00:40:66`. One MAC holding two addresses happens honestly (a host with two addresses), but one of them being the gateway's is the mark to check first.
- **The pings.** All 3 were answered, and the real gateway's card carried 0 ICMP packets. A successful ping proves that something answered, not which machine it was.
- **The switch's table.** `02:00:00:00:40:66` is behind port `p-other`. That's how you find the machine: the port leads to a cable and a desk. (`02:00:00:00:40:01` is still listed behind `p-gw` too: a switch keeps a MAC until it ages out, so the old card's entry outlived the card.)
- **The capture.** Every message that stated a pair for 10.66.40.1, with the MAC that sent it: the gateway's first reply from `...40:01`, its announcement and one request from `...40:02` (a request carries the sender's pair too), then the same two from `...40:66`. Three MACs have claimed one address in a few seconds.
- **arpwatch.** One report: **changed ethernet address** for 10.66.40.1, new MAC `02:00:00:00:40:66`, old `02:00:00:00:40:02`. It's the same subject line the new card produced. arpwatch tells you that a pair changed, not why.

That is the defender's real problem with ARP: the honest change and the claim look the same to the host and to arpwatch. What tells them apart is outside ARP: whether anyone replaced the gateway's card, whether the new MAC belongs to the gateway's vendor and port, and whether the same MAC also holds an ordinary workstation's address, as `02:00:00:00:40:66` does here.

### From a conflict to a machine in the middle

This claim was crude: the other machine answered for the gateway itself, so the workstation's traffic stopped at the other machine and nothing reached the real gateway. An attacker in the middle, as in [Session theft and network interception](../12_Threats_attacks_and_threat_modeling/12-03_session-theft.md) (Lesson 12.3) and [Security in captures](../17_Digital_forensics/17-08_capture-security.md) (Lesson 17.8), does two things more. It doesn't add the address; it only sends forged replies, to the workstation and to the gateway, so each maps the other's address to the attacker's MAC. And it passes every packet on, so pings and pages keep working and nobody notices a fault. The real gateway's card would then carry the traffic, one hop late, and [Security in captures](../17_Digital_forensics/17-08_capture-security.md) (Lesson 17.8) showed the mark that leaves: the same packet seen twice, the second copy from the attacker's MAC with its TTL one lower.

Everything else in this section still fires: the table shows the gateway's address at the attacker's MAC, the switch shows that MAC behind the attacker's port, the capture shows two MACs for one address, and arpwatch reports a changed address. The blocks in this lesson stop at the claim on purpose. Forwarding other people's traffic through a machine you control is an interception test, which belongs in a written scope, as [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1) says, and adds nothing a defender needs here.

### Check your understanding

4. After the claim, the workstation's three pings to 10.66.40.1 were all answered. Why doesn't that prove the gateway is fine?
5. arpwatch printed the same subject line for the new card and for the claim. What would you check to tell them apart?
6. How did the switch's table help, and why was the old card's MAC still listed behind `p-gw`?

## A static entry and the proof

### The problem

You can't stop another machine on the same network from sending ARP. What you can control is whether your workstation believes it. Which setting does that, what does it cost, and how do you prove it holds?

### A static entry

`ip neigh` can write an entry by hand. With `nud permanent`, the `ip-neighbour(8)` manual says, the entry is valid forever and can only be removed administratively. The kernel doesn't update it from ARP and doesn't age it out, and the manual adds that `ip neigh flush` leaves permanent entries alone by default. This is a **static neighbor entry**. `replace` writes it whether or not an entry for the address already exists.

Its cost is the other half of the last section. A static entry can't tell an honest change from a claim either; it refuses both. Had the gateway's entry been static when its card was replaced, the workstation would have kept sending to `02:00:00:00:40:01`, a MAC nobody owned any more, and lost the gateway until someone changed the entry by hand. So static entries go where the list is short and the MACs are known and changed on purpose: a gateway, a few servers, a monitoring host. For a whole network, the control is on the switch: Dynamic ARP Inspection, from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3), which drops ARP messages whose pair doesn't match the switch's trusted list.

### Worked example: pin the gateway and run the same claim

The block first undoes the last section: the other machine's owner removes the address, and the gateway announces itself again. Then it writes the static entry, runs the same claim as before and repeats every check.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/arp
# The other machine's owner removes the address
sudo ip -n m22-other addr del 10.66.40.1/24 dev o0
# The gateway announces itself again (arp_notify is still on): set its MAC to the one it has
sudo ip -n m22-gw link set g0 address 02:00:00:00:40:02
# Give the announcement a second to arrive
sleep 2
# The client's entry for the gateway is back
sudo ip -n m22-client neigh show 10.66.40.1 dev c0 | cut -d ' ' -f 1-3
# Note how many lines arpwatch has written
n=$(wc -l < arpwatch.log)
# The control: pin the gateway's address to its known MAC on the client, as a permanent entry
sudo ip -n m22-client neigh replace 10.66.40.1 lladdr 02:00:00:00:40:02 dev c0 nud permanent
# The same conflict as before: the other machine takes the address
sudo ip -n m22-other addr add 10.66.40.1/24 dev o0
# And announces it, the same way
sudo ip -n m22-other link set o0 address 02:00:00:00:40:66
# Give the announcement a second to arrive
sleep 2
# The client's entry for the gateway, whole
sudo ip -n m22-client neigh show 10.66.40.1 dev c0
# Record ICMP on the real gateway's card again
sudo ip netns exec m22-gw tcpdump -i g0 -nn -U -Z "$(id -un)" -w gw-icmp2.pcap icmp > /dev/null 2>&1 & g=$!
# Give the capture a second to start
sleep 1
# Three pings: how many were answered
sudo ip netns exec m22-client ping -c 3 -i 0.3 -W 1 10.66.40.1 | grep -c 'bytes from'
# Stop the capture and wait for it
sleep 1; sudo kill -INT $g; wait $g
# How many crossed the real gateway's card this time
echo "ICMP packets on the gateway's card: $(tcpdump -r gw-icmp2.pcap 2>/dev/null | wc -l)"
# A flush doesn't remove a permanent entry
sudo ip -n m22-client neigh flush dev c0; sudo ip -n m22-client neigh show 10.66.40.1 dev c0
# arpwatch still saw the claim: subject, address, MACs
tail -n +$((n + 1)) arpwatch.log | grep -E 'Subject:|ip address:|ethernet address:'
# The other machine's owner removes the address again
sudo ip -n m22-other addr del 10.66.40.1/24 dev o0
```

```text
10.66.40.1 lladdr 02:00:00:00:40:02
10.66.40.1 lladdr 02:00:00:00:40:02 PERMANENT
3
ICMP packets on the gateway's card: 6
10.66.40.1 lladdr 02:00:00:00:40:02 PERMANENT
Subject: flip flop (10.66.40.1) c0
          ip address: 10.66.40.1
    ethernet address: 02:00:00:00:40:66
old ethernet address: 02:00:00:00:40:02
Subject: flip flop (10.66.40.1) c0
          ip address: 10.66.40.1
    ethernet address: 02:00:00:00:40:02
old ethernet address: 02:00:00:00:40:66
```

- The first line shows the workstation back on the gateway's MAC, `...40:02`, after the gateway's own announcement.
- After the claim, the entry is unchanged and reads `PERMANENT`. The other machine's announcement arrived and changed nothing.
- All 3 pings were answered, and this time the gateway's card carried 6 ICMP packets: the three requests and the three replies. That's the proof: the same claim, the same pings, and the packets went to the real gateway.
- `ip neigh flush` removed nothing: the permanent entry is still there.
- arpwatch reported two **flip flop** reports for 10.66.40.1, a report the manual describes as a MAC changing back to the one seen just before it: first to `...40:66` (the claim), then back to `...40:02` (the gateway's own request while it answered the pings). The static entry protects the workstation's traffic; it doesn't hide the claim. Keep the watcher running.

### Worked example: remove it all and compare

The last block stops arpwatch and both captures, prints the pairs arpwatch saved in its database, deletes the four namespaces (their cables and the switch go with them) and compares a new list with `before.txt`.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/arp
# Stop every program still running in the four namespaces: arpwatch and tcpdump
for n in m22-sw m22-client m22-gw m22-other; do sudo ip netns pids $n | xargs -r sudo kill; done
# Wait until no program is left in any of them
while for n in m22-sw m22-client m22-gw m22-other; do sudo ip netns pids $n; done | grep -q .; do sleep 1; done
# What arpwatch saved in its database on the way out: MAC and address, one pair a line (the third field is a time)
cut -f 1,2 arp.dat | sort
# Delete the four namespaces; the switch and the cables go with them
for n in m22-sw m22-client m22-gw m22-other; do sudo ip netns del $n; done
# Record the same list as before.txt
{ ip netns list; pgrep -a arpwatch; pgrep -a tcpdump; } > after.txt 2>/dev/null
# Compare the two byte for byte
cmp before.txt after.txt && echo "after.txt and before.txt are identical"
```

```text
02:00:00:00:40:01	10.66.40.1
02:00:00:00:40:02	10.66.40.1
02:00:00:00:40:10	10.66.40.10
02:00:00:00:40:66	10.66.40.1
02:00:00:00:40:66	10.66.40.66
after.txt and before.txt are identical
```

arpwatch's database holds every pair it saw: three MACs for 10.66.40.1, and `02:00:00:00:40:66` under two addresses. On a real network this file is the history you search when a report comes in. `cmp` found the two lists identical: no namespace and no arpwatch or tcpdump left running. The `arpwatch` package stays installed, with its own service off, as you left it before the first block. Your lesson folder keeps `arp.pcap`, `arpwatch.log` and `arp.dat` for the Try it.

### Check your understanding

7. After the static entry, the same claim changed nothing in the workstation's table. What did the block check to prove the traffic still went to the real gateway?
8. Why would a static entry have hurt when the gateway's card was replaced?
9. The static entry held, yet arpwatch reported two flip flops. Why is that the behavior you want?

## Common mistakes

**Making a claim on a network you don't administer.** Adding someone else's address to your card, even for a second, moves other people's traffic. [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1)'s rule applies: do it in a lab like this one, and in a real test only with the written scope that names it.

**Treating every changed address as an attack, or none of them.** The new card and the claim gave arpwatch the same subject line. Check the change with whoever runs the gateway, and look for the marks that only a claim has: a MAC that also holds an ordinary host's address, a port that isn't the gateway's.

**Trusting a ping as proof of the right host.** During the claim every ping was answered and none reached the gateway. Prove where packets went by counting them where they should arrive.

**Pinning every address with static entries.** Each one breaks the day its MAC changes honestly, and nobody remembers it is there. Pin the few addresses that matter, write them down where the network's changes are planned, and use Dynamic ARP Inspection for the rest.

## Try it

**Part 1: Pairs from the capture**

Purpose: find claims in a capture with nothing but tcpdump and awk.

Do: the block reads `arp.pcap` from the lesson and lists every address-to-MAC pair a message stated, taking each request's sender pair (`tell` and the source MAC) and each reply's pair (`is-at`). Then it prints any address with more than one MAC and any MAC with more than one address. Before you run it, write down what you expect both lists to hold. It needs no sudo and no lab.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/arp
# Every address-to-MAC claim in the capture, from each message's sender: "tell IP" in a request, "IP is-at MAC" in a reply
tcpdump -nn -e -t -r arp.pcap 2>/dev/null | awk '/Request who-has/ {for (i = 1; i <= NF; i++) if ($i == "tell") print $(i+1), $1} /Reply/ {for (i = 1; i <= NF; i++) if ($i == "is-at") print $(i-1), $(i+1)}' | tr -d ',' | sort -u > claims.txt
# The claims, one pair a line
cat claims.txt
# Addresses claimed by more than one MAC
awk '{n[$1]++} END {for (a in n) if (n[a] > 1) print "address with", n[a], "MACs:", a}' claims.txt
# MACs that claimed more than one address
awk '{n[$2]++} END {for (m in n) if (n[m] > 1) print "MAC with", n[m], "addresses:", m}' claims.txt
```

```text
10.66.40.1 02:00:00:00:40:01
10.66.40.1 02:00:00:00:40:02
10.66.40.1 02:00:00:00:40:66
10.66.40.10 02:00:00:00:40:10
10.66.40.66 02:00:00:00:40:66
address with 3 MACs: 10.66.40.1
MAC with 2 addresses: 02:00:00:00:40:66
```

Expected: compare with your prediction. Which of the three MACs for 10.66.40.1 would you ask about first, and why?

**Part 2: A rule from a report**

Purpose: turn arpwatch's reports into an alert someone can act on.

Do: without a block, write a rule in plain words for your SIEM: which arpwatch subjects, for which addresses, alert at once, and which only go into a daily list. Use the subjects the manual lists: new station, new activity, changed ethernet address and flip flop.

Expected: a rule that alerts at once on a changed ethernet address or flip flop for the gateway and other pinned addresses, and lists new stations and changes for ordinary hosts. Compare with the course's answer under Check your answers.

**Part 3: Where each control lives**

Purpose: place the lesson's controls on a real network.

Do: for an office with one gateway, twenty workstations and a managed switch, say where you would use a static entry, where arpwatch would run, and what the switch would do.

Expected: an answer that names the static entry's cost and the switch's trusted list from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3).

## Summary

- A host's neighbor table decides where its frames go; ARP and gratuitous ARP update it from whatever they state, and a gratuitous ARP updates an entry the table already holds.
- A defender watches four places: the neighbor table, the switch's table, a capture of ARP and arpwatch's reports and database.
- A replaced card and a claim of the gateway's address both show as a changed ethernet address; tell them apart from outside ARP: change records, the switch port, and a MAC that also holds another host's address.
- A successful ping doesn't prove which machine answered; count packets where they should arrive.
- A static neighbor entry refuses every change, the honest ones too, so it belongs only on a few addresses that matter; Dynamic ARP Inspection is the network-wide control.
- Prove a control by running the same claim again, and prove the cleanup by comparing a list taken before with one taken after.

### Key terms

- **Gratuitous ARP:** An ARP message a host sends unasked, whose sender and target are both its own address, announcing its own pair.
- **New station:** arpwatch's report for a MAC it hasn't seen before.
- **Changed ethernet address:** arpwatch's report for an address that moved to a MAC other than the one last seen for it.
- **Flip flop:** arpwatch's report for an address whose MAC changed back to the one seen just before.
- **Static neighbor entry:** A neighbor table entry set by hand with `nud permanent`, which ARP doesn't change or age out.

## Check your answers

1. **The neighbor table says which MAC your traffic goes to; the switch's table says which port each MAC was last seen behind.** One says where your packets go, the other where that machine is.
2. **It saw the workstation's own requests.** A request carries the sender's pair, and arpwatch listens on the workstation's own card.
3. **A quiet period in which it learns every normal pair.** Until then every report is a new station, and the database isn't yet a list of known pairs.
4. **Something answered, not necessarily the gateway.** The other machine owned the address and answered; the gateway's card carried no ICMP packets at all.
5. **Whether anyone changed the gateway, and the marks only a claim has.** Ask who runs the gateway, check the switch port and the MAC's vendor, and see whether the same MAC also holds another host's address.
6. **It showed the claiming MAC behind port `p-other`, which leads to the machine.** The old card's MAC stayed because a switch keeps a learned MAC until it ages out.
7. **It counted the ICMP packets on the real gateway's card.** Six packets, the three requests and the three replies, against none before the static entry.
8. **It would have kept the old MAC.** The workstation would have sent to a MAC nobody owned and lost the gateway until someone changed the entry by hand.
9. **The claim still happened.** The static entry protects one host's traffic; the report is how you learn someone is claiming the gateway's address and go find them.

**Try it answers.**

1. The course's run listed five pairs and printed `address with 3 MACs: 10.66.40.1` and `MAC with 2 addresses: 02:00:00:00:40:66`. **Ask about `02:00:00:00:40:66` first: it also holds an ordinary host's address, and nobody planned a change to that MAC, while `...40:02` was the replaced card.**
2. **For example: alert at once on changed ethernet address or flip flop for the gateway and every other pinned address; put new station, new activity and changes for ordinary hosts in a daily list someone reads; and keep the alert's text short: the address, the old and new MAC, and the switch port from the switch's table.**
3. **For example: a static entry for the gateway on the few machines that must never lose it (or none, if the switch does its job), written down in the change process so a card swap updates it; arpwatch on a host or monitoring port that sees the office's broadcasts; and Dynamic ARP Inspection with DHCP snooping on the switch, the workstations' ports untrusted, the gateway's port trusted.**

## Sources and further reading

Sources and facts checked as of December 7, 2026.

- WSL2 Ubuntu 24.04, read on December 7, 2026: the manual pages of `arpwatch(8)` (`-d`, `-f`, `-i`, the empty database file before the first run, and the report messages new activity, new station, flip flop and changed ethernet address), `ip-neighbour(8)` (`replace`, `nud permanent`, `show`, and `flush` leaving permanent entries alone by default), `ip-link(8)` (veth, `address`), `bridge(8)` (`fdb show`), `ip-netns(8)`, `tcpdump(8)` (`-e`, `-i`, `-n`, `-r`, `-t`, `-U`, `-w`, `-Z`) and `ping(8)` (`-c`, `-i`, `-W`).
- The Linux kernel documentation, [IP Sysctl](https://docs.kernel.org/networking/ip-sysctl.html) (read December 21, 2026): `arp_notify`, `arp_accept`, and that a gratuitous ARP updates an existing entry whatever `arp_accept` says.
- The course's own runs, December 7, 2026: that setting a card's MAC to the one it has made the kernel announce its addresses, which messages each change produced, and arpwatch's reports for each, are what this lesson's blocks showed, not statements from the manuals.
- [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3), [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6), [Session theft and network interception](../12_Threats_attacks_and_threat_modeling/12-03_session-theft.md) (Lesson 12.3), [Security in captures](../17_Digital_forensics/17-08_capture-security.md) (Lesson 17.8), [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1), [Auditing Linux for escalation paths](22-14_auditing-linux-for-escalation-paths.md) (Lesson 22.14) and [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15) of this course.

---

Previous: [Auditing Windows for escalation paths](22-16_auditing-windows-for-escalation-paths.md) (Lesson 22.16)

[Module 22 overview](00_Module_overview.md)

Next: [Python sockets and what a defender sees](22-18_python-sockets-and-what-a-defender-sees.md) (Lesson 22.18)

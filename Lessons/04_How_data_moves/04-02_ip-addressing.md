# Lesson 4.2: IP addressing and subnets

Module 4: How data moves · about 80 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

At 06:40 on a Thursday, Northstar's security tool raises two alerts within a minute. Both say "repeated failed logins to the research portal." The first lists the source as 10.20.30.70. The second lists 203.0.113.50.

Those two numbers tell you very different stories. The first is a Northstar staff workstation, on a network nobody outside the building can reach directly; the likeliest explanation is someone who forgot a password, or a compromised machine already inside. The second is an address on the public internet, which means the portal is reachable from outside, and someone out there is guessing. One is a phone call to a colleague. The other may be an exposure problem that needs fixing today.

Every log line, alert, firewall rule and scan you'll ever work with is full of addresses. If you can't read them, you can't tell inside from outside, you can't tell which hosts share a network, and you can't write a rule that covers exactly the machines you mean and no others. Scanning a range one bit too wide can put a system you don't own in your scope, which is a legal problem, not just a technical one. This lesson teaches you to read IP addresses and the network ranges they belong to, precisely.

## Before you start

This lesson uses these earlier lessons:

- A Linux terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest, as set up in [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). None of this lesson's own Linux blocks needs `sudo` (the lab-guest setting below does), and nothing outside the lesson folder changes, so you don't need a snapshot. The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026. On the Ubuntu lab guest, first turn off Ubuntu's user namespace restriction for the session, as [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this.
- Binary, hexadecimal and how 8 bits make a byte, from [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1). IP addresses are just binary numbers written in a friendlier way, and subnet math is binary math.
- The idea that the internet layer carries packets between hosts using IP addresses, from [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1).
- How to read a script you didn't write: start at its usage line and entry point, find its inputs, outputs and the one line that decides what it does, then change one value and predict the result, from [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9). Use it on the short Python scripts and the lab script in this lesson before you run them.

You'll run short Python scripts and the `ip` command. Every output is shown in full, so you can follow along even without a terminal.

## What you'll be able to do

- Convert an IPv4 address between dotted-decimal and binary, and write an IPv6 address in its full and shortened forms.
- Classify an address by scope (private, loopback, link-local, documentation, unique local, multicast or global) and explain what that means for who can reach it.
- Calculate the network address, broadcast address, netmask and usable host range of an IPv4 prefix.
- Split a /24 into smaller subnets and decide whether two hosts are on the same subnet.
- Use Python's `ipaddress` module and `ip -br addr` to check your work.

## IPv4 and IPv6 address scope

### The problem

An address alone looks like noise: 10.20.30.70, 169.254.12.7, fe80::f8dd:6dff:fea3:79c4. But certain ranges are set aside for special purposes, and the range an address falls in tells you a lot about it before you look anything up. Is it reachable from the internet? Is it only meaningful on one cable? Is it fake on purpose, made for documentation? Knowing the special ranges is like knowing that a phone number starting with 555 in an American film isn't a real line.

### What an IP address is

An **IP address** is a number that identifies a network interface so packets can be delivered to it. There are two versions in use.

An **IPv4 address** is 32 bits long. Thirty-two ones and zeros are hard to read, so people write IPv4 in **dotted-decimal** notation: split the 32 bits into four bytes (8 bits each, called **octet**s in networking), write each byte as a decimal number from 0 to 255, and put dots between them. Here is Northstar's workstation address taken apart. The block's first line makes a folder for this lesson (`-p` also creates any missing parent folders and doesn't complain if the folder exists) and, because of `&&`, moves into it only if that worked. Every later block assumes you're still there:

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m4lab/ip-addressing && cd ~/m4lab/ip-addressing
# Run a short Python program: print 10.20.30.70 as one number, as 32 bits, as 4 hex bytes, then each octet in 8 bits
python3 -c "
import ipaddress as ia
a=ia.ip_address('10.20.30.70'); print(int(a)); print(format(int(a),'032b')); print(a.packed.hex())
for o in str(a).split('.'): print(o, format(int(o),'08b'))
"
```

```text
169090630
00001010000101000001111001000110
0a141e46
10 00001010
20 00010100
30 00011110
70 01000110
```

`python3 -c "..."` runs the quoted text as a small Python program, and `import ipaddress as ia` loads Python's built-in address module under the short name `ia`. The rest is the kind of code you read in [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9), with a few new calls. `ia.ip_address('10.20.30.70')` turns the text into an address object, saved as `a`. `int(a)` is its value as one whole number, `format(..., '032b')` writes a number as 32 binary digits (`'08b'` means 8), and `a.packed.hex()` gives its bytes in hex. The `for` line cuts the text at every dot with `split('.')` and prints each piece next to its bits.

Now the output, line by line: the first line is the whole address as one integer. The second is the same value as 32 bits. The third is the four bytes in hex (`0a 14 1e 46`), exactly what you'd see in a hex dump of a packet. The last four lines show each octet next to its 8 bits. Glue those four 8-bit groups together and you get line two. That's all dotted-decimal is.

Thirty-two bits allow about 4.3 billion addresses, which ran out. An **IPv6 address** is 128 bits long, defined in RFC 4291. It's written as eight groups of 16 bits, each group as one to four hex digits, separated by colons. Two shortening rules make it bearable, and RFC 5952 says how to apply them so everyone writes the same address the same way:

1. Drop leading zeros in each group: `0db8` becomes `db8`, `0000` becomes `0`.
2. Replace the longest run of all-zero groups with `::`, once per address. Never use `::` for a single zero group. If two runs tie, shorten the first. Write hex letters in lowercase.

**Linux**

```bash
# Print an IPv6 address in short form, in full (exploded) form, and the short form of a second one
python3 -c "
import ipaddress as ia
a = ia.ip_address('2001:0db8:0030:0000:0000:0000:0000:0070')
print(a); print(a.exploded); print(ia.ip_address('2001:db8:0:0:1:0:0:1'))
"
```

```text
2001:db8:30::70
2001:0db8:0030:0000:0000:0000:0000:0070
2001:db8::1:0:0:1
```

`print(a)` gives the short (canonical) form and `a.exploded` the full form. By hand, the first address takes two steps. Drop leading zeros: 2001:db8:30:0:0:0:0:70. The longest zero run is groups four to seven, so it becomes `::`: 2001:db8:30::70. To expand a short form, count the groups you can see (here four) and put back enough zero groups at the `::` to make eight. The third line shows the tie rule: two runs of two zero groups, and only the first is shortened. Logs and tools may print either form, so when you search a log for an IPv6 address, search for the canonical form and know the full form may also appear.

### Address scope

**Address scope** describes how far an address is meant to be valid or reachable: only inside one host, only on one local link, inside one organization, or across the whole internet. The Internet Assigned Numbers Authority (IANA) keeps two registries of special-purpose ranges, one for IPv4 and one for IPv6, and each entry says whether the range is "globally reachable." The table below lists the ones you'll meet constantly (as of the registries' October 9, 2025 update), plus multicast:

| Range | Name | Defined in | What it means for you |
| --- | --- | --- | --- |
| 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 | Private-use | RFC 1918 | Internal networks. Not routed on the internet. |
| 100.64.0.0/10 | Shared address space | RFC 6598 | Inside internet providers' networks. Neither private-use nor global. |
| 127.0.0.0/8 and ::1 | Loopback | RFC 1122, RFC 4291 | The host talking to itself. Never leaves the machine. |
| 169.254.0.0/16 and fe80::/10 | Link-local | RFC 3927, RFC 4291 | Valid only on one network link. |
| 0.0.0.0/8 and 255.255.255.255 | "This network" and limited broadcast | RFC 1122 | A host with no address yet, and every host on this link. Never routed. |
| fc00::/7 | Unique local | RFC 4193 | IPv6's rough equivalent of private-use. |
| 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, 3fff::/20 | Documentation | RFC 5737, RFC 3849, RFC 9637 | For examples and books. Should never appear on a real network. |
| 224.0.0.0/4 and ff00::/8 | Multicast | RFC 5771, RFC 4291 | One-to-many group addresses, not a single host. |

Multicast is listed in IANA's separate multicast registries, not the special-purpose ones.

The `/8`, `/12` and so on are prefix lengths, which the next section explains. For now, read "10.0.0.0/8" as "every address starting with 10."

A **private address** (private-use, RFC 1918) can be used by any organization inside its own network, and internet routers don't carry traffic for it. Millions of homes and offices use 192.168.1.0 at the same time without conflict, because those addresses never meet on the internet. That's why Northstar can use 10.20.30.0 internally. A private host reaches the internet through translation at the network edge, which you'll learn in [Routing and translation](04-05_routing-and-nat.md) (Lesson 4.5).

100.64.0.0/10 (100.64.0.0 to 100.127.255.255) is shared address space, RFC 6598. Internet providers use it inside their own networks for carrier-grade NAT, where many customers share a few public addresses through translation ([Routing and translation](04-05_routing-and-nat.md) (Lesson 4.5) covers NAT). It isn't RFC 1918 space and it isn't global. If your home router's outside address falls in it, you're behind your provider's translation, and you can't be reached from the internet directly.

**Loopback** addresses let a program on a machine talk to another program on the same machine. A service listening only on 127.0.0.1 can't be reached from any other host.

Two more IPv4 addresses turn up in captures and configurations. 0.0.0.0, from the "this network" block, is the source a host uses before it has an address. 255.255.255.255 is the limited broadcast: it reaches every host on the local link, and routers never forward it (RFC 1122, section 3.2.1.3).

A **link-local address** works only on the directly attached network segment and is never forwarded beyond it. In IPv4, an address in 169.254.0.0/16 usually means a machine asked for an address automatically and got no answer, so it made one up: a classic sign that something on the network is broken. In IPv6, every interface gets an fe80:: address automatically, and that's normal.

A **unique local address** (fc00::/7) is meant for use inside an organization or a set of cooperating sites, not on the global internet. RFC 4193 splits the block in two. fd00::/8 is for prefixes an organization picks itself, with 40 random bits after the `fd` so two organizations are unlikely to clash if their networks ever join. fc00::/8 is left for a future scheme nobody has defined, which is why real unique local addresses start with `fd`.

**Documentation address**es exist so books, lessons and vendor manuals have addresses that will never belong to a real system. IPv6 has two: the original 2001:db8::/32, and 3fff::/20, added in 2024 by RFC 9637 because one /32 is too small to draw a realistic large network. This course uses them for every "internet" example, so nothing you copy from it points at a stranger's machine.

A **multicast address** names a group of receivers rather than one host. In IPv6, part of the address sets the multicast scope: `ff02::` addresses are link-scope (one link only) and `ff0e::` are global, per RFC 4291.

Anything outside all of IANA's special-purpose ranges is a **global address**: publicly routable, assigned through the internet registries, and reachable from anywhere unless something like a firewall stops it. The table shows the common special ranges; the registries list more, such as 198.18.0.0/15 for benchmarking and 240.0.0.0/4, reserved. The table shows the common special ranges; the registries list more, such as 198.18.0.0/15 for benchmarking and 240.0.0.0/4, reserved.

### Why scope matters to defenders

Scope answers the first question in almost every investigation: inside or outside? A private source in an alert means the traffic came from within your network or through a path you control, such as a VPN (an encrypted tunnel into your network; Module 6 covers VPNs). A global source means the internet can reach that service. A documentation address in real traffic means something is misconfigured or forged. A 169.254 address on a server means it lost its network configuration. And a global address on a machine you thought was internal is an exposure finding all on its own.

### Worked example: classifying Northstar's addresses

Northstar's IT lead hands you a list of addresses pulled from alerts, configuration files and an interface listing. You classify them with Python's `ipaddress` module, part of the standard library, so it needs no installation. This block creates `scope.py` with a here-document, and later blocks create files the same way:

**Linux**

```bash
# Write scope.py: for each sample address, print whether Python's ipaddress module calls it private, global, loopback, link-local or multicast
cat > scope.py <<'PY'
import ipaddress as ia
for a in ["10.20.30.70","172.16.5.4","192.168.1.20","127.0.0.1","169.254.12.7","203.0.113.50","::1","fe80::94c8:b6ff:feea:a141","fd12:3456:789a::10","2001:db8:30::70","ff02::1"]:
    x=ia.ip_address(a); print(f"{a:26} private={x.is_private!s:5} global={x.is_global!s:5} loopback={x.is_loopback!s:5} link_local={x.is_link_local!s:5} multicast={x.is_multicast}")
PY
```

Run it:

**Linux**

```bash
# Run it
python3 scope.py
```

```text
10.20.30.70                private=True  global=False loopback=False link_local=False multicast=False
172.16.5.4                 private=True  global=False loopback=False link_local=False multicast=False
192.168.1.20               private=True  global=False loopback=False link_local=False multicast=False
127.0.0.1                  private=True  global=False loopback=True  link_local=False multicast=False
169.254.12.7               private=True  global=False loopback=False link_local=True  multicast=False
203.0.113.50               private=True  global=False loopback=False link_local=False multicast=False
::1                        private=True  global=False loopback=True  link_local=False multicast=False
fe80::94c8:b6ff:feea:a141  private=True  global=False loopback=False link_local=True  multicast=False
fd12:3456:789a::10         private=True  global=False loopback=False link_local=False multicast=False
2001:db8:30::70            private=True  global=False loopback=False link_local=False multicast=False
ff02::1                    private=False global=True  loopback=False link_local=False multicast=True
```

The script repeats one line for each address in the square brackets. `x` is the address object, and `x.is_private`, `x.is_global` and the rest are True or False answers Python keeps for it. The `f"..."` text fills each `{...}` with a value, and `:26` and `:5` pad values to a fixed width so the columns line up.

Python has refined these flags over the years, and its most recent fixes touched ranges this list doesn't use, so these results hold on current versions. Read them carefully, because they also teach a lesson about tools:

1. **The RFC 1918 addresses** (10.20.30.70, 172.16.5.4, 192.168.1.20) are `private=True`. Internal.
2. **Loopback and link-local** are flagged by their own columns. The 169.254.12.7 entry on a Northstar printer would mean it never got a proper address.
3. **203.0.113.50 says `private=True`.** It isn't RFC 1918. Python's `is_private` really means "not globally reachable according to IANA," and documentation ranges are not globally reachable. Python's documentation lists one exception: for the shared address space, 100.64.0.0/10, both `is_private` and `is_global` are `False`. So in the opening alert, 203.0.113.50 is a stand-in for an internet address: in a real alert you'd see a global address there, and Python would say `global=True`.
4. **ff02::1 says `global=True`**, yet it's a link-scope multicast address (all nodes on this link). The flags answer narrow questions, and multicast doesn't fit them well. Always check `is_multicast` first, and when a classification matters, check the IANA registry rather than trusting one flag.

The honest takeaway: tools are a fast first pass. The registry is the authority.

Next, see what scope looks like on a real interface. You'll build one practice host, `ws`, with a network namespace, the virtual-host tool from [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1). It gets the workstation's IPv4 address plus one IPv6 address from the documentation range, connected by a virtual cable. This block creates the lab script, `ws-lab.sh`:

**Linux**

```bash
# Write ws-lab.sh (up to SH): one namespace ws with an IPv4 and an IPv6 address on eth0 (its own comments say what each part does)
cat > ws-lab.sh <<'SH'
# One practice host, ws, with the workstation's addresses (teaching lab).
# Run it inside unshare -rnm, as the lesson shows: it disappears when that ends.
ip netns add ws
ip -n ws link set lo up
ip link add eth0 netns ws type veth peer name r30
# A fixed hardware (MAC) address, so the fe80:: address below is the same on every run.
ip -n ws link set eth0 address 02:00:00:00:00:70
ip -n ws addr add 10.20.30.70/24 dev eth0
ip -n ws addr add 2001:db8:30::70/64 dev eth0
ip -n ws link set eth0 up
ip link set r30 up
# Give Linux a moment to add the automatic fe80:: address.
sleep 1
SH
```

Network namespaces normally need root, and this line gets around that safely. `unshare -r` starts a private user namespace where you're "root", but only inside it; outside, the commands still run as you, with no extra rights. `-n` and `-m` give it its own network and its own mounts, and the empty tmpfs on `/run` gives `ip netns` somewhere to keep the name `ws` without touching your real `/run`. When the command ends, the host and its cable disappear, so there's nothing to clean up and you can run it again. That's why the listing runs inside the same command:

**Linux**

```bash
# In a throwaway user, network and mount namespace with an empty /run, build ws, then list its addresses (-br: brief, one line per interface)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash ws-lab.sh && ip netns exec ws ip -br addr'
```

```text
lo               UNKNOWN        127.0.0.1/8 ::1/128 
eth0@if2         UP             10.20.30.70/24 2001:db8:30::70/64 fe80::ff:fe00:70/64 
```

`ip -br addr` prints one line per interface: name, state and every address. `lo` is the loopback interface with both loopback addresses. `eth0` has a private IPv4 address, an IPv6 address from the documentation range (standing in for a global one), and an fe80:: link-local address that Linux created automatically. The `@if` part after `eth0` names the interface at the other end of the virtual cable. The fe80:: address is built from the interface's hardware (MAC) address, which *Local networks and switching* covers. A virtual cable normally gets a random one, but `ws-lab.sh` sets it to 02:00:00:00:00:70, so your fe80:: address should match the one shown here. Linux puts ff:fe in the middle of the hardware address and flips one bit, which turns 02:00:00:00:00:70 into fe80::ff:fe00:70. Each address carries a prefix length (`/24`, `/64`), which is where the next section starts. On Windows, `ipconfig` shows the same information.

### Check your understanding

1. Explain to a classmate how to turn 192.168.1.20 into binary, showing how you work out each octet.
2. Explain to a classmate how the RFC 5952 rules shorten `2001:0db8:0000:0000:0000:0000:0000:0001`, one rule at a time.
3. A web server's log shows a login from 169.254.40.2. What does that address range tell you, and why is it odd in a web server's log?

## CIDR and subnet arithmetic

### The problem

An address alone doesn't tell you which other addresses are its neighbors. Is 10.20.40.10 on the same network as 10.20.30.70? It depends entirely on where the network boundary is drawn. Firewall rules, routing tables, scan scopes and access lists all describe ranges, not single addresses. Get the boundary wrong and a rule meant for 64 machines covers 65,536, or a scan meant for your lab touches someone else's network.

### Network and host bits

Every IP address is split into two parts. The leading bits are the **network portion**, shared by every host on the same network. The remaining bits are the **host portion**, which identifies one host within it.

**CIDR** (Classless Inter-Domain Routing, RFC 4632) writes where the split falls as a **prefix length**: a slash and the number of network bits. 10.20.30.70/24 means "the first 24 bits are the network; the last 8 bits identify the host." CIDR replaced an older scheme of fixed "classes" that wasted addresses; you may still hear "Class C" used to mean a /24.

The same split can be written as a **netmask** (or subnet mask): 32 bits with a 1 for every network bit and a 0 for every host bit, written in dotted-decimal.

**Linux**

```bash
# Print the masks 255.255.255.0 and 255.255.255.192 as 32 bits, to count the 1s (the prefix length)
python3 -c "
import ipaddress as ia
print(format(int(ia.ip_address('255.255.255.0')),'032b'))
print(format(int(ia.ip_address('255.255.255.192')),'032b'))
"
```

```text
11111111111111111111111100000000
11111111111111111111111111000000
```

255.255.255.0 is 24 ones: a /24. 255.255.255.192 is 26 ones: a /26. Netmasks always have all their ones first, so you can convert by counting.

### The numbers that define a subnet

A **subnet** is a range of addresses that share a network portion. For IPv4, each subnet has:

- The **network address**: host bits all 0. It names the subnet itself.
- The **broadcast address**: host bits all 1. A packet sent to it goes to every host on the subnet.
- The **usable host**s: everything in between. With h host bits there are 2^h addresses, and 2^h minus 2 usable host addresses, because two are reserved. The network address is the name routing tables and rules use for the whole subnet, and a packet to the broadcast address is meant for every host, so neither can identify one machine.

RFC 4632's prefix table notes two exceptions. A /31 has just 2 addresses, and RFC 3021 lets both be hosts on a point-to-point link (a link with exactly two ends, usually between routers): with only two ends, nothing needs a broadcast. A /32 is a single address, used to mean one host in a rule or a route. Python's `hosts()` follows both exceptions. IPv6 has no broadcast address, and its normal subnet size is /64, with 64 host bits.

Here is Northstar's staff network, 10.20.30.0/24, worked out by Python. This block creates `subnet.py`:

**Linux**

```bash
# Write subnet.py: print the network, netmask, broadcast, address count and usable host range of 10.20.30.0/24
cat > subnet.py <<'PY'
import ipaddress as ia
net = ia.ip_network("10.20.30.0/24")
print("network:  ", net.network_address)
print("netmask:  ", net.netmask)
print("broadcast:", net.broadcast_address)
print("addresses:", net.num_addresses)
hosts = list(net.hosts())
print("usable:   ", len(hosts), "from", hosts[0], "to", hosts[-1])
PY
```

Run it:

**Linux**

```bash
# Run it
python3 subnet.py
```

```text
network:   10.20.30.0
netmask:   255.255.255.0
broadcast: 10.20.30.255
addresses: 256
usable:    254 from 10.20.30.1 to 10.20.30.254
```

In the script, `ia.ip_network("10.20.30.0/24")` makes a network object, and `.network_address`, `.netmask`, `.broadcast_address` and `.num_addresses` read its parts. `net.hosts()` produces the usable addresses, `list(...)` collects them, `len(hosts)` counts them, and `hosts[0]` and `hosts[-1]` are the first and the last.

Check it by hand: 8 host bits, 2^8 = 256 addresses, minus 2 = 254 usable. The network address ends in .0 (host bits 00000000) and the broadcast in .255 (11111111). Northstar's router uses the first usable address, 10.20.30.1, which is a common convention, not a rule.

For a quick sense of scale: a /16 has 65,536 addresses, a /8 over 16 million, and a single IPv6 /64 has 18,446,744,073,709,551,616. That last number is why scanning an IPv6 subnet address by address is impractical, and why defenders find IPv6 hosts through logs and neighbor tables instead.

### Is this host on my subnet?

To decide whether two addresses are on the same subnet, find each one's network address and compare them. You find a network address with a bitwise AND of the address and its netmask: line the two up bit by bit, and each result bit is 1 only where both bits are 1. The mask is all ones over the network bits, so AND keeps those bits and turns every host bit into 0.

Try it on 10.20.30.70/26. The mask is 255.255.255.192. Its first three octets are all ones, so 10.20.30 passes through unchanged and only the last octet needs work. 70 is 01000110 and 192 is 11000000. Only the second bit from the left is 1 in both, so the AND is 01000000, which is 64: the network address is 10.20.30.64. Set the six host bits to 1 instead (01111111, which is 127) and you get the broadcast address, 10.20.30.127. Do the same for the other address. If the network addresses match, the hosts can talk directly on the local network. If not, traffic must go through a router, which you'll study in *Routing and translation*.

### Worked example: splitting the server network and checking neighbors

Northstar wants its server network, 10.20.40.0/24, divided into four equal parts: one each for research servers, backups, management interfaces and a test area. Four equal parts means borrowing 2 host bits for the network (2^2 = 4), so /24 becomes /26.

**Step 1: do it by hand.** A /26 leaves 6 host bits: 2^6 = 64 addresses per subnet, 62 usable. Each subnet starts 64 addresses after the last: .0, .64, .128, .192.

The picture lays the four subnets side by side, with the two borrowed bits that pick each one.

![10.20.40.0/24 split into four /26 subnets: 10.20.40.0/26 (top bits 00, usable .1 to .62, broadcast .63, where the portal at 10.20.40.10 sits), 10.20.40.64/26 (01, usable .65 to .126, broadcast .127), 10.20.40.128/26 (10, usable .129 to .190, broadcast .191) and 10.20.40.192/26 (11, usable .193 to .254, broadcast .255). Two borrowed bits give 4 subnets; six host bits give 64 addresses, 62 usable.](assets/04-02-subnet-split.svg)

**Step 2: check it with Python.** This block creates `split.py`:

**Linux**

```bash
# Write split.py: split 10.20.40.0/24 into /26 subnets and print each one's broadcast and usable count
cat > split.py <<'PY'
import ipaddress as ia
for s in ia.ip_network("10.20.40.0/24").subnets(new_prefix=26):
    print(s, "broadcast", s.broadcast_address, "usable", s.num_addresses - 2)
PY
```

Run it:

**Linux**

```bash
# Run it
python3 split.py
```

```text
10.20.40.0/26 broadcast 10.20.40.63 usable 62
10.20.40.64/26 broadcast 10.20.40.127 usable 62
10.20.40.128/26 broadcast 10.20.40.191 usable 62
10.20.40.192/26 broadcast 10.20.40.255 usable 62
```

`.subnets(new_prefix=26)` cuts the network into every /26 inside it, and the `for` loop prints one line per piece; `s.num_addresses - 2` is the usable count. Your hand calculation and the tool agree. The portal at 10.20.40.10 lands in the first subnet, 10.20.40.0/26.

**Step 3: check who is a neighbor of the workstation.** This block creates `neighbors.py`:

**Linux**

```bash
# Write neighbors.py: is each address on the same /24 network as 10.20.30.70 (True or False)?
cat > neighbors.py <<'PY'
import ipaddress as ia
mine = ia.ip_interface("10.20.30.70/24")
print(mine.network)
for other in ["10.20.30.65", "10.20.40.10", "10.20.31.5"]:
    print(other, ia.ip_address(other) in mine.network)
PY
```

Run it:

**Linux**

```bash
# Run it
python3 neighbors.py
```

```text
10.20.30.0/24
10.20.30.65 True
10.20.40.10 False
10.20.31.5 False
```

`ip_interface` takes an address with its prefix, the way `ip addr` shows it, and `.network` gives the subnet. `ia.ip_address(other) in mine.network` is True when the address falls inside that network, and the `for` loop repeats the test for each address in the list. The DNS server (10.20.30.65) is a direct neighbor. The portal (10.20.40.10) is not: the workstation must reach it through the router. 10.20.31.5 differs only in the third octet, and that's enough to put it outside a /24.

**Step 4: see what a wrong prefix does.** Suppose someone configures the workstation as 10.20.30.70/16 by mistake:

**Linux**

```bash
# Same question with a /16 prefix: print the network and whether 10.20.40.10 is now inside it
python3 -c "
import ipaddress as ia
print(ia.ip_interface('10.20.30.70/16').network)
print(ia.ip_address('10.20.40.10') in ia.ip_network('10.20.0.0/16'))
"
```

```text
10.20.0.0/16
True
```

With /16, the workstation believes the portal is on its own local network and tries to reach it directly instead of through the router. Since the portal really lives on a different network segment, the traffic never arrives. One wrong number in a prefix length is a very common cause of "I can reach some machines but not others," and you'll hunt one down in this module's Mission.

The same arithmetic protects you when scoping. A firewall rule allowing 10.20.40.0/26 covers 64 addresses. The same rule written as 10.20.40.0/16 would be rejected by some tools as not a valid network address, and silently widened by others into 65,536 addresses, including Northstar's whole staff network.

### Check your understanding

4. How many usable host addresses does a /27 have, and what is the broadcast address of 10.20.30.64/27?
5. A colleague assumes 10.20.30.70/26 and 10.20.30.130/26 share a subnet because the first three octets match. Explain how to check, and what you find.
6. A classmate counts 256 usable addresses in a /24. Explain which two they can't give to hosts and why.

## Common mistakes

**Treating every non-RFC-1918 address as "the internet."** Loopback, link-local, shared, documentation and multicast ranges are neither private-use nor global. A 100.64 address is usually a provider's carrier-grade NAT, not an outside host. A 169.254 address is a broken configuration, not an outside attacker. Classify against the special ranges before drawing conclusions.

**Trusting one tool flag as the classification.** As the worked example showed, Python calls 203.0.113.50 "private" and ff02::1 "global." Tools encode particular definitions. Use them for speed, and check the IANA registries when the answer matters.

**Counting the network and broadcast addresses as hosts.** A /24 holds 256 addresses but only 254 hosts. Forgetting the minus 2 leads to address plans that run out one machine early, and to scan reports that list the broadcast address as a "host that didn't respond."

**Getting the prefix length wrong by a few bits.** /16 and /24 look similar on screen but differ by a factor of 256. A wrong prefix on an interface breaks connectivity to some hosts; a wrong prefix in a firewall rule or scan scope silently covers machines you never meant to include. Calculate the range and read it back before you apply it.

**Searching logs for only one form of an IPv6 address.** The same address can be written fully, shortened, or with uppercase letters. Normalize to the RFC 5952 form first, for example with `ipaddress.ip_address(x)`, then search.

## Try it

This exercise takes about 35 minutes. Do every calculation by hand first and write your answers down, then check them with Python in Part 6. If you have no terminal, do Parts 1 to 5 and compare with the answers under "Check your answers".

**Part 1: Shorten and expand IPv6 addresses.**

Purpose: normalize an address the way you would before searching a log.

Do: write the canonical short form of `2001:0db8:0000:0000:0001:0000:0000:0000` and of `FE80:0000:0000:0000:02AA:00FF:FE00:0070`. Then write `2001:db8:30::70` in full form.

Expected: each short form has at most one `::` and only lowercase letters; the full form has eight groups of four hex digits.

If it differs: redo the two steps from "What an IP address is": drop leading zeros, then replace the longest zero run (the first one on a tie) with `::`.

**Part 2: Classify addresses by scope.**

Purpose: read scope from the range an address falls in.

Do: using the scope table, classify 100.64.12.5, 198.51.100.9, 172.31.255.1, 172.32.0.1, 224.0.0.251, fd00:ab::1 and 3fff:0:30::5, and say which one the internet is meant to reach.

Expected: seven labels, exactly one of them global.

If it differs: for a prefix that doesn't end on an octet, such as /12 or /10, work out where the range ends before you decide. 172.16.0.0/12 ends at 172.31.255.255.

**Part 3: Calculate a subnet by hand.**

Purpose: practice the AND method from "Is this host on my subnet?"

Do: for 10.20.30.200/27, write the last octet of the address and of the mask in binary, AND them to get the network address, set the host bits to 1 to get the broadcast address, and write the usable range.

Expected: a network address whose last octet is a multiple of 32, a broadcast address 31 above it, and 30 usable addresses between.

If it differs: check the mask. A /27 is 27 ones, so its last octet is 11100000, which is 224.

**Part 4: Split a network.**

Purpose: plan subnets the way the worked example split the server network.

Do: Northstar wants 10.20.30.0/24 split into eight equal subnets. Find the prefix length, the usable hosts in each, and the first three subnets.

Expected: subnets that start a fixed block size apart, beginning at 10.20.30.0.

If it differs: count the borrowed bits again. 2 to the power of the borrowed bits must equal 8.

**Part 5: Decide whether two hosts are neighbors.**

Purpose: answer the "same subnet?" question that comes up in every connectivity problem.

Do: by hand, decide whether 10.20.30.200 and 10.20.30.190 are on the same /27, and write both network addresses.

Expected: two network addresses and a yes or no that follows from comparing them.

If it differs: compare whole network addresses, not just the first three octets.

**Part 6: Check Parts 1 to 5 with Python.**

Purpose: confirm your hand work, and see where tool flags and the registry part ways.

Do: create `tryit.py` and run it. It uses the same pieces as the worked examples, plus three new ones. `strict=False` lets `ip_network` accept an address with host bits set and round it down to its network; without it, Python refuses, like the tools the scoping paragraph mentioned. `[:3]` keeps the first three items of a list. `platform.python_version()` prints your Python version, because these flags have changed between versions.

**Linux**

```bash
# Write tryit.py: the Python version, two IPv6 short forms, one full form, the scope of seven addresses, and a /27 split of 10.20.30.0/24
cat > tryit.py <<'PY'
import ipaddress as ia
import platform
print("python", platform.python_version())
for a in ["2001:0db8:0000:0000:0001:0000:0000:0000", "FE80:0000:0000:0000:02AA:00FF:FE00:0070"]:
    print(ia.ip_address(a))
print(ia.ip_address("2001:db8:30::70").exploded)
for a in ["100.64.12.5", "198.51.100.9", "172.31.255.1", "172.32.0.1", "224.0.0.251", "fd00:ab::1", "3fff:0:30::5"]:
    x = ia.ip_address(a)
    print(f"{a:13} private={x.is_private!s:5} global={x.is_global!s:5} multicast={x.is_multicast}")
net = ia.ip_network("10.20.30.200/27", strict=False)
hosts = list(net.hosts())
print(net, "broadcast", net.broadcast_address, "usable", hosts[0], "to", hosts[-1])
for s in list(ia.ip_network("10.20.30.0/24").subnets(new_prefix=27))[:3]:
    print(s, "usable", s.num_addresses - 2)
print("10.20.30.190 in", net, ia.ip_address("10.20.30.190") in net)
PY
```

**Linux**

```bash
# Run it
python3 tryit.py
```

```text
python 3.12.3
2001:db8:0:0:1::
fe80::2aa:ff:fe00:70
2001:0db8:0030:0000:0000:0000:0000:0070
100.64.12.5   private=False global=False multicast=False
198.51.100.9  private=True  global=False multicast=False
172.31.255.1  private=True  global=False multicast=False
172.32.0.1    private=False global=True  multicast=False
224.0.0.251   private=False global=True  multicast=True
fd00:ab::1    private=True  global=False multicast=False
3fff:0:30::5  private=False global=True  multicast=False
10.20.30.192/27 broadcast 10.20.30.223 usable 10.20.30.193 to 10.20.30.222
10.20.30.0/27 usable 30
10.20.30.32/27 usable 30
10.20.30.64/27 usable 30
10.20.30.190 in 10.20.30.192/27 False
```

Expected: your Python version, three lines for Part 1, seven flag lines for Part 2, then one line for Part 3, three lines for Part 4 and a True or False line for Part 5.

If it differs: if a calculation line disagrees with your hand answer, find the bit you counted wrong; that's the useful part. If a flag disagrees with your Part 2 label, the IANA registry decides, not the flag.

**Part 7: Read scope from an interface listing.**

Purpose: classify the addresses `ip -br addr` shows, the way you would on a real host.

Do: run the practice host from the worked example with two extra addresses. `ip -n ws addr add ADDRESS/PREFIX dev eth0` adds one more address to `ws`'s `eth0`, just as the lab script does.

**Linux**

```bash
# Build ws again in a throwaway namespace, add two more addresses (100.64.7.9/10 and fd00:ab::70/64), then list them briefly
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash ws-lab.sh && ip -n ws addr add 100.64.7.9/10 dev eth0 && ip -n ws addr add fd00:ab::70/64 dev eth0 && ip netns exec ws ip -br addr'
```

```text
lo               UNKNOWN        127.0.0.1/8 ::1/128
eth0@if2         UP             10.20.30.70/24 100.64.7.9/10 fd00:ab::70/64 2001:db8:30::70/64 fe80::ff:fe00:70/64
```

Expected: a `lo` line and an `eth0` line; `eth0` now lists two IPv4 addresses and three IPv6 addresses. Classify every address and say what its prefix length tells you.

If it differs: if Linux says it can't find `ws-lab.sh`, run `cd ~/m4lab/ip-addressing` and try again. If `eth0` is missing, compare your `ws-lab.sh` with the one in the worked example.

## Summary

- IPv4 addresses are 32 bits, written as four decimal octets; IPv6 addresses are 128 bits, written as eight hex groups shortened by RFC 5952's rules.
- Address scope tells you how far an address reaches: loopback stays on the host, link-local stays on one link, private-use stays inside an organization, global addresses are reachable from the internet.
- Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, 3fff::/20) should never appear on a real network.
- IANA's special-purpose registries are the authority; tool flags are a fast first pass with their own definitions.
- CIDR notation gives the number of network bits; the netmask writes the same split as ones and zeros.
- An IPv4 subnet has a network address, a broadcast address and 2^h minus 2 usable hosts.
- Two hosts are on the same subnet when their network portions match under the prefix; otherwise traffic goes through a router.
- A wrong prefix length breaks connectivity or silently widens a rule or scan scope.

### Key terms

- **IP address:** A number that identifies a network interface so packets can be delivered to it.
- **IPv4 address:** A 32-bit IP address, written in dotted-decimal.
- **Dotted-decimal:** Writing a 32-bit IPv4 address as four decimal numbers from 0 to 255 separated by dots.
- **Octet:** One of the four 8-bit bytes of an IPv4 address.
- **IPv6 address:** A 128-bit IP address, written as eight groups of hex digits separated by colons.
- **Address scope:** How far an address is meant to be valid or reachable, from one host to the whole internet.
- **Private address:** An RFC 1918 address (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) for internal use, not routed on the internet.
- **Loopback:** Addresses (127.0.0.0/8, ::1) a host uses to talk to itself.
- **Link-local address:** An address valid only on the directly attached network link (169.254.0.0/16, fe80::/10).
- **Unique local address:** An IPv6 address in fc00::/7 for use inside an organization, not the global internet.
- **Documentation address:** An address from a range reserved for examples and manuals, never for real systems.
- **Multicast address:** An address that names a group of receivers rather than one host.
- **Global address:** A publicly routable address outside the special-purpose ranges.
- **Network portion:** The leading bits of an address, shared by every host on the same network.
- **Host portion:** The remaining bits of an address, identifying one host on its network.
- **CIDR:** Classless Inter-Domain Routing, which writes the network/host split as a prefix length.
- **Prefix length:** The number of network bits, written after a slash, as in /24.
- **Netmask:** The network/host split written as 32 bits of ones then zeros, in dotted-decimal.
- **Subnet:** A range of addresses that share a network portion.
- **Network address:** The address with all host bits 0, which names the subnet.
- **Broadcast address:** The address with all host bits 1, which reaches every host on an IPv4 subnet.
- **Usable host:** An address between the network and broadcast addresses that can be assigned to a host.

## Check your answers

1. **11000000.10101000.00000001.00010100.** 192 = 128 + 64; 168 = 128 + 32 + 8; 1 = 1; 20 = 16 + 4.
2. **2001:db8::1.** Drop leading zeros (`0db8` to `db8`, `0001` to `1`), then replace the single long run of six zero groups with `::`.
3. **It's an IPv4 link-local address (169.254.0.0/16).** Link-local addresses aren't forwarded beyond one link, and a host usually picks one only when it failed to get a real address. Seeing one as a source in a web server's log suggests a client on the server's own link with a broken configuration, or that the log's source field isn't what you think it is. Either way, investigate rather than assume an outside attacker.
4. **30 usable hosts, broadcast 10.20.30.95.** A /27 leaves 5 host bits: 2^5 = 32 addresses, minus 2 = 30. The block starting at .64 runs 32 addresses to .95, so .95 is the broadcast (and .65 to .94 are usable).
5. **Compare the network addresses: they differ.** A /26 creates blocks of 64: .0 to .63, .64 to .127, .128 to .191, .192 to .255. 10.20.30.70 is in 10.20.30.64/26 and 10.20.30.130 is in 10.20.30.128/26. Different network portions, different subnets.
6. **Because two addresses are reserved.** The network address (all host bits 0, .0) names the subnet, and the broadcast address (all host bits 1, .255) reaches every host. Neither can be assigned to a single host, so 256 minus 2 = 254.

**Try it answers.**

1. **2001:db8:0:0:1::, fe80::2aa:ff:fe00:70 and 2001:0db8:0030:0000:0000:0000:0000:0070.** In the first, there are two zero runs: groups three and four, and groups six to eight. The longer one, at the end, becomes `::`. The second needs leading zeros dropped (`02AA` to `2aa`, `00FF` to `ff`) and lowercase letters. For the full form, four groups are visible, so `::` stands for four zero groups.
2. **100.64.12.5 is shared address space (RFC 6598); 198.51.100.9 is documentation; 172.31.255.1 is private-use; 172.32.0.1 is global; 224.0.0.251 is multicast; fd00:ab::1 is unique local; 3fff:0:30::5 is documentation (RFC 9637).** Only 172.32.0.1 is meant to be reachable from the internet. The 172 pair is the classic trap: a /12 fixes the first octet and the top four bits of the second, so the range runs from 172.16 (00010000) to 172.31 (00011111), and 172.32 falls just outside.
3. **Network 10.20.30.192, broadcast 10.20.30.223, usable 10.20.30.193 to 10.20.30.222.** 200 is 11001000 and the mask octet is 11100000; the AND is 11000000, which is 192. Setting the five host bits to 1 gives 11011111, which is 223.
4. **/27, with 30 usable hosts each.** Eight subnets need 3 borrowed bits (2^3 = 8), so 24 + 3 = 27. The first three are 10.20.30.0/27, 10.20.30.32/27 and 10.20.30.64/27.
5. **No.** 190 is 10111110; AND 11100000 gives 10100000, which is 160, so 10.20.30.190 is in 10.20.30.160/27. 10.20.30.200 is in 10.20.30.192/27. Different network addresses, different subnets.
6. The calculation lines should match answers 1, 3, 4 and 5, and the last line should say `False`. For the flags, Python's documentation says 100.64.12.5 gets `private=False` and `global=False`, and the documentation address 198.51.100.9 and the unique local address fd00:ab::1 show `private=True`. As with ff02::1 in the worked example, read the `multicast` column before the `global` column on 224.0.0.251. 3fff::/20 reached Python's lists later than the other ranges, and Ubuntu 24.04's Python 3.12.3 still calls 3fff:0:30::5 `global=True`, as the run shows. That's the lesson's point about tools: the registry is the authority.
7. **`lo`: 127.0.0.1 and ::1 are loopback. `eth0`: 10.20.30.70 is private-use, 100.64.7.9 is shared address space, 2001:db8:30::70 is documentation, fd00:ab::70 is unique local and the fe80:: address is link-local.** The prefix lengths give each address's subnet: /24 and /64 are ordinary subnets, and /10 covers the whole shared address block.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.

- IANA, [IPv4 Special-Purpose Address Registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml) and [IPv6 Special-Purpose Address Registry](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml), last updated October 9, 2025, accessed October 30, 2026.
- [RFC 1918: Address Allocation for Private Internets](https://www.rfc-editor.org/rfc/rfc1918) (1996).
- [RFC 4291: IP Version 6 Addressing Architecture](https://www.rfc-editor.org/rfc/rfc4291) (2006): sections 2.2 (text form), 2.5.6 (link-local) and 2.7 (multicast scope).
- [RFC 5952: A Recommendation for IPv6 Address Text Representation](https://www.rfc-editor.org/rfc/rfc5952) (2010), section 4.
- [RFC 4632: Classless Inter-domain Routing (CIDR)](https://www.rfc-editor.org/rfc/rfc4632) (2006), including its prefix table (/31 point-to-point, /32 host route).
- [RFC 5737: IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737), [RFC 3849: IPv6 Address Prefix Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc3849), [RFC 9637: Expanding the IPv6 Documentation Space](https://www.rfc-editor.org/rfc/rfc9637) (2024), [RFC 6598: IANA-Reserved IPv4 Prefix for Shared Address Space](https://www.rfc-editor.org/rfc/rfc6598) (2012), [RFC 1122: Requirements for Internet Hosts -- Communication Layers](https://www.rfc-editor.org/rfc/rfc1122), section 3.2.1.3 (loopback, "this host" and limited broadcast), [RFC 3927: Dynamic Configuration of IPv4 Link-Local Addresses](https://www.rfc-editor.org/rfc/rfc3927), [RFC 4193: Unique Local IPv6 Unicast Addresses](https://www.rfc-editor.org/rfc/rfc4193) and [RFC 5771: IANA Guidelines for IPv4 Multicast Address Assignments](https://www.rfc-editor.org/rfc/rfc5771).
- Python documentation, [ipaddress: IPv4/IPv6 manipulation library](https://docs.python.org/3/library/ipaddress.html).
- Further reading: [RFC 3021: Using 31-Bit Prefixes on IPv4 Point-to-Point Links](https://www.rfc-editor.org/rfc/rfc3021).

---

Previous: [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1)

[Module 4 overview](00_Module_overview.md)

Next: [Local networks and switching](04-03_switching.md) (Lesson 4.3)

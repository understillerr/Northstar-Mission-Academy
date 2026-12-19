# Lesson 6.1: Firewalls

Module 6: Network defenses · about 160 minutes · status: published · facts checked 2026-10-30

## Why this matters

Northstar's research portal at 10.20.40.10 exists to serve one thing: web pages on port 80. But a server rarely runs only what it was built for. This one also has a database listening on port 5432 and a remote-administration port, 22. Nobody decided that the guest Wi-Fi in the lobby should be able to reach the database. Nobody decided it shouldn't, either. Without a firewall, "nobody decided" means "anyone can."

A **firewall** is a device or program that controls the flow of network traffic between networks or hosts, allowing what its rules permit and blocking the rest. That is the definition NIST uses in its firewall guide, SP 800-41. It turns an exposure decision ("only staff may reach SSH") into something the network enforces on every packet.

Firewalls matter to defenders twice over. They prevent: a port nobody can reach is a port nobody can attack. And they document: a ruleset is a written record of what the organization intended to allow. When an investigator asks "should this connection ever have happened?", the firewall rules are the answer.

This lesson teaches how firewalls decide, why remembering connections changes everything, and how to build and test a real host firewall with nftables.

## Before you start

This lesson builds directly on Module 4:

- A TCP connection opens with a three-way handshake (SYN, SYN-ACK, ACK), and each side uses a port. The client's port is usually an ephemeral one chosen at random. From [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- A service bound to `0.0.0.0` accepts connections on every address the host has, so anyone who can reach the host can reach the service. Also from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- Practice hosts built from network namespaces, joined by a router namespace and run without `sudo` through `unshare -rnm`, from [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) and [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5).
- Treating test results as evidence, and saying what a test didn't check, from [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. No Linux block needs `sudo`, and nothing outside the lesson folder changes, so you don't need a snapshot. On the Ubuntu lab guest, this module's labs need the user namespace restriction turned off for the session first, exactly as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) shows; WSL2 doesn't need it. The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026.
- The `nft` command. The WSL2 Ubuntu 24.04 image doesn't include it. You installed it in Lesson 4.5 ([Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5)); if `nft --version` says the command isn't found, install it once with the command below (this one step needs `sudo`, from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2)). It adds three packages and enables nothing at boot, and this lesson's labs load rules only inside private namespaces, never on your real system.

```
sudo apt install nftables
```

- For Try it Part 8, VirtualBox with your Kali VM from Module 2 and two small VMs you set up from the PC & lab setup page "OPNsense": the OPNsense firewall and srv01, an Alpine Linux server. OPNsense and Alpine are free. If you don't have them yet, do Part 8 from the outputs in Check your answers.

## What you'll be able to do

- Explain what a firewall rule matches on, and how rule order and a default policy decide each packet's fate.
- Explain the difference between a stateless packet filter and a stateful firewall, and demonstrate why stateless return-traffic rules open holes.
- Explain ingress and egress filtering, and why blocking outbound traffic matters after a compromise.
- Write, check, apply and test an nftables host firewall, prove each rule with counters and test traffic, read a firewall log for scans, internal sweeps, timed callbacks and floods, and build, test and read the log of a block rule on an OPNsense network firewall.
- Describe the equivalent tools on Ubuntu (ufw) and Windows (Windows Defender Firewall), and the lockout risk of changing a firewall remotely.

## Stateful and stateless filtering

### The problem

A firewall has to decide, for every packet, "allow or block?" It decides quickly and without understanding what the packet is for. It sees headers: addresses, protocol and ports, from [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1). So the rules have to describe "the traffic we want" in those terms, and the hard part is the traffic that comes *back*.

### Rules, order and the default

A **firewall rule** is a condition plus an action. The condition matches packet fields: source and destination address, protocol (TCP, UDP, ICMP), source and destination port, which interface it arrived on, and the direction it's travelling. The action is usually accept or drop. A rule like "TCP to port 80 from anywhere: accept" lets anyone open a web connection.

Rules are checked in order, and the first one that matches decides. This is **first-match** evaluation. If a rule near the top accepts a packet, a rule further down that would have dropped it never gets a say. Most rule mistakes are order mistakes.

If no rule matches, the firewall falls back to its default policy. **Default deny** means anything not explicitly allowed is dropped. NIST SP 800-41 recommends exactly this: block all traffic that the firewall policy has not expressly permitted. The opposite, default allow, lists what's forbidden and lets everything else through. Default deny is safer because the list of things you meant to allow is short and known. The list of things an attacker might try is not.

The picture shows the order a packet is checked in, using rules from this lesson's portal firewall: the first rule that matches decides, and the policy decides whatever falls through.

![A packet arrives at the input chain and is checked against the rules from the top. Rule 1, ct state established or related, accepts packets of connections already allowed. Rule 2 accepts staff addresses to port 22. Rule 3 accepts anyone to port 80. The first rule that matches decides and no later rule is read. A packet that matches no rule falls to the chain policy, drop, which sends nothing back, so the sender sees a timeout.](assets/06-01-rule-order.svg)

### Stateless and stateful

A **stateless packet filter** judges every packet on its own, with no memory of what came before. That's a problem for return traffic. When the portal fetches an update from a web server, the reply packets arrive *from* port 80 *to* some random high port on the portal. A stateless filter has no idea those replies belong to a conversation the portal started. To let them in, you have to write a rule like "accept TCP from source port 80," and that rule can't tell a genuine reply from a new connection an attacker started from port 80.

A **stateful firewall** remembers connections. When the portal sends a SYN out, the firewall records the conversation, and packets that belong to it are recognized coming back. On Linux this is **connection tracking**, known as conntrack, and nftables exposes it as `ct state`. The nftables documentation defines the states. `new` means packets have been seen in one direction only, such as a SYN. `established` means valid packets have travelled in both directions. `related` means a packet that starts something new but belongs with an existing connection. The Linux conntrack manual, iptables-extensions(8), gives two examples: a second connection that some protocols open alongside the first, and an ICMP error message, such as Destination Unreachable, about a tracked connection. That second example matters later in this lesson. `invalid` means a packet that doesn't fit how a connection should behave. NIST SP 800-41 notes that most modern firewalls keep state, so a pure stateless filter is rare today. But you'll still meet stateless rules: in old router access lists, in cloud network ACLs, and in rulesets copied from somewhere without understanding.

### Ingress, egress, network and host

**Ingress filtering** controls traffic coming in. **Egress filtering** controls traffic going out. Most people think of firewalls as keeping attackers out, but egress matters as much. Once malware is running on a server, its first move is usually to connect *out* to its operator, because outbound connections are rarely blocked. A server that is only supposed to answer web requests and fetch updates from one place has no business opening a connection to an unknown address on port 4444. If the firewall blocks that, the malware is stranded. NIST SP 800-41 also uses "egress filtering" for blocking outbound packets with source addresses that don't belong to the organization, which stops spoofed traffic from leaving.

A **network firewall** sits between networks, usually on or beside a router, and protects everything behind it. A **host firewall** runs on one computer and protects only that computer. They complement each other. A network firewall can't see traffic between two machines on the same subnet, but a host firewall can. And a host firewall goes wherever its laptop goes.

### Worked example: three rulesets for the portal

You'll build a small Northstar network and give the portal three firewalls in turn. It has a staff workstation `ws` (10.20.30.70), a guest device `guest` (10.20.50.20), the portal (10.20.40.10), an update server on the "internet" `upd` (198.51.100.25), and a router joining them. This block makes the lesson folder and creates two scripts. `firewall-lab.sh` builds the lab, starts the stand-in services, runs whatever command you give it, then stops the services. `test.sh` loads a ruleset on the portal, runs three tests and lists the ruleset with its counters.

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m6lab/firewalls && cd ~/m6lab/firewalls
# Write firewall-lab.sh (up to SH): ws, guest, rtr, portal and upd with stand-in services; runs the command you give it, then stops them
cat > firewall-lab.sh <<'SH'
#!/bin/bash
# Firewall lesson lab: ws, guest, rtr, portal, upd. Builds the lab, runs the
# command given as arguments inside it, then stops the stand-in services.
# Run it inside unshare -rnm, as the lesson shows: the lab disappears when that ends.
for ns in ws guest rtr portal upd; do ip netns add $ns; ip -n $ns link set lo up; done
ip link add ws0 netns ws type veth peer name r30 netns rtr
ip link add g0 netns guest type veth peer name r50 netns rtr
ip link add p0 netns portal type veth peer name r40 netns rtr
ip link add u0 netns upd type veth peer name r198 netns rtr
ip -n rtr addr add 10.20.30.1/24 dev r30; ip -n rtr addr add 10.20.50.1/24 dev r50
ip -n rtr addr add 10.20.40.1/24 dev r40; ip -n rtr addr add 198.51.100.1/24 dev r198
for i in r30 r50 r40 r198; do ip -n rtr link set $i up; done
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip -n ws addr add 10.20.30.70/24 dev ws0; ip -n ws link set ws0 up; ip -n ws route add default via 10.20.30.1
ip -n guest addr add 10.20.50.20/24 dev g0; ip -n guest link set g0 up; ip -n guest route add default via 10.20.50.1
ip -n portal addr add 10.20.40.10/24 dev p0; ip -n portal link set p0 up; ip -n portal route add default via 10.20.40.1
ip -n upd addr add 198.51.100.25/24 dev u0; ip -n upd link set u0 up; ip -n upd route add default via 198.51.100.1
# stand-in services: portal web (80), database (5432) and SSH (22);
# the update server's web (80) and an attacker's server on port 4444
mkdir -p www; echo hi > www/index.html
ip netns exec portal python3 -m http.server 80 --bind 10.20.40.10 --directory www > /dev/null 2>&1 &
ip netns exec portal nc -lk 10.20.40.10 5432 > /dev/null 2>&1 &
ip netns exec portal nc -lk 10.20.40.10 22 > /dev/null 2>&1 &
ip netns exec upd python3 -m http.server 80 --bind 198.51.100.25 --directory www > /dev/null 2>&1 &
ip netns exec upd nc -lk 198.51.100.25 4444 > /dev/null 2>&1 &
sleep 1
"$@"
kill $(jobs -p) 2>/dev/null
SH
# Write test.sh: load the ruleset you name onto the portal (nft -f), run three connection tests, then list the ruleset with its counters
cat > test.sh <<'SH'
#!/bin/bash
# Usage, inside the lab: bash test.sh RULESET.nft
ip netns exec portal nft -f "$1" || exit 1
ip netns exec ws curl -s -o /dev/null -w '%{http_code}\n' -m 3 http://10.20.40.10/
ip netns exec portal curl -sS -o /dev/null -w '%{http_code}\n' -m 5 http://198.51.100.25/
ip netns exec guest nc -zv -w 3 -p 80 10.20.40.10 5432
ip netns exec portal nft list ruleset
SH
```

The `nc` listeners stand in for the database, SSH and the attacker's server: the firewall only cares that something is listening. The guest's test uses `-p 80`, which makes `nc` send from source port 80. You'll see why that matters in Step 2.

Here's what the test lines ask for. In `curl`, `-s` keeps it quiet, `-o /dev/null` throws the page away, `-w '%{http_code}\n'` prints only the HTTP status code and a newline, and `-m 3` gives up after 3 seconds. If no HTTP reply arrives at all, curl prints `000` as the code. The portal's curl uses `-sS`: the capital `S` brings back curl's error message, so you also see why it failed. In `nc -zv -w 3`, `-z` only checks whether a connection opens and sends no data, `-v` prints the result, and `-w 3` gives up after 3 seconds.

The scripts also use some shell syntax that's new. Module 8 covers Bash scripting properly; for now, one sentence each:

- `cat > firewall-lab.sh <<'SH'` is a here-document: every line up to the line `SH` becomes the file's contents. Quoting the word (`'SH'`, `'EOF'`) makes the shell copy those lines exactly, so `$ns`, `"$@"` and `$(jobs -p)` land in the file as written instead of being filled in now.
- `for ns in ws guest rtr portal upd; do ...; done` runs the commands once per name, with `$ns` standing for the current one.
- `> /dev/null 2>&1` throws away a program's normal output and its error messages, so the listeners stay quiet.
- A `&` at the end of a line starts that program in the background, so the script carries on while it keeps listening.
- `"$@"` stands for all the arguments the script was given, so `bash firewall-lab.sh bash test.sh v1.nft` runs `bash test.sh v1.nft` inside the finished lab.
- `$(jobs -p)` is replaced by the process IDs of the background programs, so `kill` stops them all.
- In `test.sh`, `"$1"` is the first argument (the ruleset file), and `|| exit 1` stops the script if loading that ruleset fails.

Network namespaces normally need root, and every run line below gets around that safely. `unshare -r` starts a private user namespace where you're "root", but only inside it; outside, the commands still run as you, with no extra rights. `-n` and `-m` give it its own network and its own mounts, `--propagation private` stops mounts made inside from spreading to your real system, `bash -c '...'` runs the quoted command line in there, and the empty tmpfs on `/run` gives `ip netns` somewhere to keep the host names without touching your real `/run`. When the command ends, the hosts, links, listeners and firewall rules all disappear, so there's nothing to tear down. Each step rebuilds a fresh lab, which takes well under a second, so no step inherits connections or counters from the one before.

**Step 1: a naive stateless filter.** This block creates `v1.nft`, which allows web traffic in and drops everything else. Then it prints your nftables version and runs the tests: staff loading the portal, the portal checking for updates, and the guest trying to reach the database.

**Linux**

```bash
# Write v1.nft (up to EOF): an inbound chain that drops everything except TCP port 80
cat > v1.nft <<'EOF'
table inet portal_fw {
    chain inbound {
        type filter hook input priority 0; policy drop;
        tcp dport 80 counter accept
    }
}
EOF
# Print the nftables version, which also shows it is installed
nft --version
# In a throwaway user, network and mount namespace with an empty /run, build the lab and test v1.nft
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash firewall-lab.sh bash test.sh v1.nft'
```

```text
nftables v1.0.9 (Old Doc Yak #3)
200
curl: (28) Connection timed out after 5005 milliseconds
000
nc: connect to 10.20.40.10 port 5432 (tcp) timed out: Operation now in progress
table inet portal_fw {
	chain inbound {
		type filter hook input priority filter; policy drop;
		tcp dport 80 counter packets 6 bytes 394 accept
	}
}
```

The lines come in the order of the commands: `nft --version`, then the staff curl (`200`), the portal's update curl (its error line, then `000`), the guest's `nc`, and finally `nft list ruleset`. That last block is your ruleset read back from the kernel with each counter filled in: `packets` is how many packets matched the rule and `bytes` is their total size. It shows `priority filter` where your file said `priority 0`: `filter` is nft's name for the value 0, so they're the same thing. Your packet and byte counts on the port 80 and `established` rules can differ by one or two from these, run to run, depending on how each connection closes; the counts this lesson explains (1 packet and 3 packets) come out the same every time.

Staff get a 200. The guest can't reach the database. But the portal's update check times out. Its SYN left fine, and the update server's SYN-ACK came back from port 80 to the portal's random port. No rule matched that, so the policy dropped it. The filter has no memory, so it broke the portal's own outbound traffic.

**Step 2: the stateless "fix."** The classic repair is to accept anything *from* port 80. This block creates `stateless.nft` and runs the same five commands of `test.sh` in a fresh lab:

**Linux**

```bash
# Write stateless.nft: v1 plus a rule that accepts anything from source port 80 (a stateless fix)
cat > stateless.nft <<'EOF'
table inet portal_fw {
    chain inbound {
        type filter hook input priority 0; policy drop;
        tcp dport 80 counter accept
        tcp sport 80 counter accept
    }
}
EOF
# Build the lab in a throwaway namespace and test stateless.nft
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash firewall-lab.sh bash test.sh stateless.nft'
```

```text
200
200
Connection to 10.20.40.10 5432 port [tcp/postgresql] succeeded!
table inet portal_fw {
	chain inbound {
		type filter hook input priority filter; policy drop;
		tcp dport 80 counter packets 7 bytes 446 accept
		tcp sport 80 counter packets 10 bytes 723 accept
	}
}
```

The update check works now. So does something nobody intended. The guest's `nc` sent from source port 80, and to a stateless filter that looks exactly like a web server's reply, so the guest reached the database. Any attacker who knows the rule can do the same against any port on this host.

**Step 3: stateful.** This block creates `stateful.nft` and runs the tests again:

**Linux**

```bash
# Write stateful.nft: accept packets of connections already allowed (ct state established,related), plus port 80
cat > stateful.nft <<'EOF'
table inet portal_fw {
    chain inbound {
        type filter hook input priority 0; policy drop;
        ct state established,related counter accept
        tcp dport 80 counter accept
    }
}
EOF
# Build the lab in a throwaway namespace and test stateful.nft
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash firewall-lab.sh bash test.sh stateful.nft'
```

```text
200
200
nc: connect to 10.20.40.10 port 5432 (tcp) timed out: Operation now in progress
table inet portal_fw {
	chain inbound {
		type filter hook input priority filter; policy drop;
		ct state established,related counter packets 12 bytes 893 accept
		tcp dport 80 counter packets 1 bytes 60 accept
	}
}
```

Everything legitimate works, and the trick fails. The guest's packet from port 80 is `new`, not `established`, because conntrack never saw the portal start that conversation. Now read the counters. The port 80 rule matched only **1** packet: the staff SYN. Every later packet of that connection, and of the update download, matched the `established` rule. That's the point of stateful filtering. Your specific rules decide which connections may *start*, and conntrack handles everything after.

### Check your understanding

1. A ruleset has "drop TCP from 10.20.50.0/24" above "accept TCP to port 80." Explain to a colleague, using first-match, whether a guest at 10.20.50.20 can load the portal, and what changes if the rules swap.
2. Explain to a colleague why the stateless filter in Step 2 had no way to tell the update server's reply from the guest's own connection.
3. A server only needs to answer web requests. Why add egress rules, if inbound is already locked down?

## Host firewalls in practice

### The problem

Knowing the theory isn't enough. A host firewall has to allow everything the server legitimately needs and nothing else, on both IPv4 and IPv6, and keep doing so after a reboot. And you have to prove it works: a ruleset nobody tested is a guess. This section builds one complete host firewall for the portal with **nftables**, the packet-filtering framework in current Linux kernels, then covers the friendlier tools on Ubuntu and Windows. Ubuntu has used nftables underneath since release 20.10: even the older `iptables` command there writes nftables rules. The `nft` command itself comes preinstalled on Ubuntu's server cloud images and on the Desktop lab guest, but not in WSL2 Ubuntu, which is why you installed it there.

### How nftables is organized

nftables has four building blocks:

- A **nftables table** is a container for chains, with an address family. The `inet` family covers both IPv4 and IPv6 at once.
- A **base chain** is a list of rules attached to a hook in the kernel's packet path. On a host, `input` sees packets addressed to this machine and `output` sees packets it sends. A router also uses `forward`, for packets passing through. A base chain declares its type (`filter`), its hook, its priority and its **chain policy**: what happens to packets no rule decided. `policy drop` gives you default deny.
- A **named set** is a list of values that rules can reference by name, like `@staff`. You change the set without rewriting rules.
- A **counter** statement counts the packets and bytes that matched a rule. Counters are your evidence that a rule fires.

### Worked example: a complete host firewall for the portal

The portal's policy, in plain words:

- Staff (10.20.30.0/24) may use SSH on port 22. Nobody else may.
- Anyone internal may load the web portal on port 80.
- Ping is allowed, for troubleshooting.
- The portal may look up names at the DNS server (10.20.30.65, UDP 53) and fetch updates from 198.51.100.25 on ports 80 and 443. Nothing else may leave.

This block creates `portal-host.nft`:

**Linux**

```bash
# Write portal-host.nft (up to EOF): the portal's full host firewall, inbound and outbound, default drop
cat > portal-host.nft <<'EOF'
#!/usr/sbin/nft -f
# Host firewall for the Northstar portal (10.20.40.10).
flush ruleset

table inet host_fw {
    set staff {
        type ipv4_addr
        flags interval
        elements = { 10.20.30.0/24 }
    }

    chain inbound {
        type filter hook input priority 0; policy drop;
        iif "lo" accept
        ct state established,related accept
        ct state invalid counter drop
        icmp type echo-request counter accept
        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
        ip saddr @staff tcp dport 22 counter accept
        tcp dport 80 counter accept
        counter comment "everything else inbound is dropped"
    }

    chain outbound {
        type filter hook output priority 0; policy drop;
        oif "lo" accept
        ct state established,related accept
        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld2-listener-report } accept
        ip daddr 10.20.30.65 udp dport 53 counter accept
        ip daddr 198.51.100.25 tcp dport { 80, 443 } counter accept
        counter comment "everything else outbound is dropped"
    }
}
EOF
```

Walk through it in order:

- `flush ruleset` clears old rules first, so the file always produces exactly this state.
- The `staff` set has `flags interval` so it can hold a range, such as the prefix 10.20.30.0/24, not only single addresses.
- Loopback is accepted first, because programs on the host talk to each other through it. `iif "lo"` matches packets that arrived on the loopback interface, and `oif "lo"` matches packets leaving by it.
- `established,related` comes early, so ongoing conversations skip the rest of the list. `invalid` packets are dropped and counted.
- The `icmpv6` lines matter. An `inet` table filters IPv6 too, and IPv6 can't find neighbors without Neighbor Discovery messages, from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3). When this ruleset was first tested without them, the outbound drop counter caught 4 IPv6 control packets the portal needed to send. "Block everything" silently broke IPv6, as [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2) warned. RFC 4890 lists the ICMPv6 messages that must not be dropped (its section 4.4.1 covers traffic addressed to the machine itself), and that list is longer than this ruleset's. It includes the error messages Packet Too Big and Destination Unreachable, which Path MTU Discovery and failing connections depend on, from [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5). The ruleset never names them, and for its own connections it doesn't need to: conntrack labels an ICMP or ICMPv6 error about a tracked connection `related`, so the early `established,related` rule lets it in. Remove that rule and Path MTU Discovery breaks without any error message. The short `icmpv6` sets here are only what this lab needs; a production server would also allow the other types on the RFC's list that apply to it, such as multicast listener queries.
- The final `counter` with no action counts whatever is about to fall to the policy. That turns "dropped" from an invisible event into a number.

The lab already has a stand-in SSH listener on the portal and an attacker's server on the update host's port 4444. This block creates `host-test.sh`, which checks the file, applies it, tests every line of the policy, then lists the ruleset with its counters, and runs it in a fresh lab. The `grep` keeps only ping's result line, because the timing on the rest changes every run.

**Linux**

```bash
# Write host-test.sh: check the file's syntax (nft -c changes nothing), load it, then test SSH, web, ping and outbound connections
cat > host-test.sh <<'SH'
#!/bin/bash
# Usage, inside the lab: bash host-test.sh
ip netns exec portal nft -c -f portal-host.nft && echo "syntax OK"
ip netns exec portal nft -f portal-host.nft
ip netns exec ws nc -zv -w 3 10.20.40.10 22
ip netns exec guest nc -zv -w 3 10.20.40.10 22
ip netns exec guest curl -s -o /dev/null -w '%{http_code}\n' -m 3 http://10.20.40.10/
ip netns exec guest ping -c 1 -W 1 10.20.40.10 | grep -o '.*packet loss'
ip netns exec portal curl -s -o /dev/null -w '%{http_code}\n' -m 3 http://198.51.100.25/
ip netns exec portal nc -zv -w 3 198.51.100.25 4444
ip netns exec portal nft list ruleset
SH
# Build the lab in a throwaway namespace and run the host firewall tests
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash firewall-lab.sh bash host-test.sh'
```

```text
syntax OK
Connection to 10.20.40.10 22 port [tcp/ssh] succeeded!
nc: connect to 10.20.40.10 port 22 (tcp) timed out: Operation now in progress
200
1 packets transmitted, 1 received, 0% packet loss
200
nc: connect to 198.51.100.25 port 4444 (tcp) timed out: Operation now in progress
table inet host_fw {
	set staff {
		type ipv4_addr
		flags interval
		elements = { 10.20.30.0/24 }
	}

	chain inbound {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state established,related accept
		ct state invalid counter packets 0 bytes 0 drop
		icmp type echo-request counter packets 1 bytes 84 accept
		icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
		ip saddr @staff tcp dport 22 counter packets 1 bytes 60 accept
		tcp dport 80 counter packets 1 bytes 60 accept
		counter packets 3 bytes 180 comment "everything else inbound is dropped"
	}

	chain outbound {
		type filter hook output priority filter; policy drop;
		oif "lo" accept
		ct state established,related accept
		icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld2-listener-report } accept
		ip daddr 10.20.30.65 udp dport 53 counter packets 0 bytes 0 accept
		ip daddr 198.51.100.25 tcp dport { 80, 443 } counter packets 1 bytes 60 accept
		counter packets 3 bytes 180 comment "everything else outbound is dropped"
	}
}
```

`nft -c` checks the file without applying it, so a typo can't half-load a firewall. Every line of the policy behaved as written. Staff reached SSH and the guest didn't. The guest loaded the portal and could ping it. The portal fetched its update, and its attempt to call out to port 4444 went nowhere. Notice how the blocked attempts look from the outside: a timeout, not a refusal. A drop sends nothing back, so the sender just waits.

Now read the counters as evidence:

1. **SSH from staff: 1 packet.** That's the staff SYN. The rest of the connection was `established`.
2. **Inbound "everything else": 3 packets.** These are the guest's SSH attempt. `nc` sent its SYN and got nothing back, so the kernel retransmitted it. Linux waits 1 second before the first retransmission. Kernels with the `tcp_syn_linear_timeouts` setting (WSL2's 6.18 kernel had it in November 2026, set to 4) then wait 1 second again for each of the first four retries, so the copies left at about 1 and 2 seconds; kernels without it double the wait each time, so the second copy left at about 3 seconds, just as `nc`'s 3-second timeout ran out. Either way, 3 packets.
3. **DNS: 0 packets.** Nothing in this test looked up a name, because every command used addresses. A zero counter tells you a rule hasn't been exercised yet, not that it works. Test it before you trust it.
4. **Outbound "everything else": 3 packets.** These are the callback SYN and its two retransmissions. On a real server, a nonzero counter here is worth investigating: something on the host tried to reach a place it shouldn't.

**Making it permanent.** Rules loaded with `nft -f` vanish at reboot. On Ubuntu, the `nftables` package ships a systemd service whose start command is `nft -f /etc/nftables.conf`. So you put your ruleset in `/etc/nftables.conf`, check it with `sudo nft -c -f /etc/nftables.conf`, and enable the service with `sudo systemctl enable --now nftables`. These are described here, not run: they would change your real system's firewall, and the lab rules disappear anyway.

### Reading a firewall log

A counter says how many packets a rule matched. It doesn't say who sent them, to which port, or when. For that the firewall has to write a record for each packet it decides, and those records are one of the most useful things a security team reads, because the firewall sees every connection that crosses it, including the ones it allowed.

In nftables the `log` statement writes the record. Its manual, nft(8), describes two forms you'll meet. Plain `log` prints the packet's header fields to the kernel log, which only root can read. `log group 1` hands the packet to a numbered nflog group instead, where one program can subscribe and receive it. `prefix` puts a label of your choice on each record, and `queue-threshold 1` passes every packet on at once; without it the kernel hands them over in batches, and in the course's test run records that were seconds apart arrived with the same time. The manual also notes that `log` is a non-terminating statement: the rule carries on after it, so `log ... accept` records the packet and then accepts it.

Which rules log is a decision. Many firewalls log only what they drop. That hides the connections that mattered most in an incident, the ones that got through. The ruleset below logs the first packet of every connection it allows and every packet it drops. Packets of connections already under way match the `established,related` rule first and are never logged, so an allowed connection is one line however long it lasts.

### Worked example: four patterns in one log

Until now the firewall sat on the portal. This one sits on the router, where it sees traffic between every network, and its policy is the one Northstar wants: staff and guests may load the portal, staff may use SSH on it, the portal may fetch updates, and nothing else crosses. The traffic script then sends ordinary traffic and four things that stand in for stages of an attack, all inside the lab: a guest device trying ports 1 to 100 on the portal, the portal trying SSH on six staff addresses, the portal fetching the same page from the update server every 3 seconds, and the guest opening 300 connections to the portal's web port at once. `tcpdump -i nflog:1` subscribes to group 1 and saves what arrives; `$!` is the process ID of that background job, used to stop it at the end. Each `( ... & done; wait )` starts its connections side by side and waits for them all.

After the lab ends, `tshark` reads the saved file as you, outside any namespace. `-T fields` prints only the fields named with `-e`: the seconds since the first record, the rule's prefix, the source and destination addresses and the destination port. `awk` lines them up in columns.

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/firewalls
# Write rtr-log.nft (up to EOF): the router's forward chain, default drop, logging the first packet of each connection it allows and every packet it drops to nflog group 1
cat > rtr-log.nft <<'EOF'
table inet rtr_fw {
    chain forward {
        type filter hook forward priority 0; policy drop;
        ct state established,related accept
        ip saddr { 10.20.30.0/24, 10.20.50.0/24 } ip daddr 10.20.40.10 tcp dport 80 log prefix "ALLOW " group 1 queue-threshold 1 accept
        ip saddr 10.20.30.0/24 ip daddr 10.20.40.10 tcp dport 22 log prefix "ALLOW " group 1 queue-threshold 1 accept
        ip saddr 10.20.40.10 ip daddr 198.51.100.25 tcp dport { 80, 443 } log prefix "ALLOW " group 1 queue-threshold 1 accept
        log prefix "DROP " group 1 queue-threshold 1
    }
}
EOF
# Write fwlog-run.sh: load the ruleset on the router, record nflog group 1 with tcpdump, then send ordinary traffic and four kinds of suspicious traffic
cat > fwlog-run.sh <<'SH'
#!/bin/bash
# Usage, inside the lab: bash fwlog-run.sh
ip netns exec rtr nft -f rtr-log.nft || exit 1
ip netns exec rtr tcpdump -Z root -i nflog:1 -w fw.pcap 2> /dev/null &
TD=$!
sleep 1
# ordinary: staff load the portal three times and open SSH to it
for i in 1 2 3; do ip netns exec ws curl -s -o /dev/null -m 3 http://10.20.40.10/; done
ip netns exec ws nc -z -w 2 10.20.40.10 22 2> /dev/null
sleep 2
# 1: the guest tries ports 1 to 100 on the portal
( for p in $(seq 1 100); do ip netns exec guest nc -z -w 1 10.20.40.10 $p & done; wait ) > /dev/null 2>&1
sleep 2
# 2: the portal tries SSH on six staff addresses
for h in 70 71 72 73 74 75; do ip netns exec portal nc -z -w 1 10.20.30.$h 22 2> /dev/null; done
sleep 2
# 3: the portal fetches the same page from the update server every 3 seconds
for i in 1 2 3 4 5 6 7 8; do ip netns exec portal curl -s -o /dev/null -m 2 http://198.51.100.25/; sleep 3; done
# 4: the guest opens 300 connections to the portal's web port at once
( for i in $(seq 300); do ip netns exec guest nc -z -w 1 10.20.40.10 80 & done; wait ) > /dev/null 2>&1
sleep 1
kill $TD; wait $TD 2> /dev/null
SH
# Build the lab in a throwaway namespace and run the traffic (about 45 seconds)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash firewall-lab.sh bash fwlog-run.sh'
# Turn the capture into fw.log, one line per record: seconds since the first record, prefix, source, destination, destination port
tshark -r fw.pcap -T fields -e frame.time_relative -e nflog.prefix -e ip.src -e ip.dst -e tcp.dstport | awk '{printf "%7.2f %-5s %-12s %-14s %s\n", $1, $2, $3, $4, $5}' > fw.log
# Show the first six records
head -6 fw.log
# Count the records for each verdict
awk '{print $2}' fw.log | sort | uniq -c
```

```text
   0.00 ALLOW 10.20.30.70  10.20.40.10    80
   0.01 ALLOW 10.20.30.70  10.20.40.10    80
   0.01 ALLOW 10.20.30.70  10.20.40.10    80
   0.02 ALLOW 10.20.30.70  10.20.40.10    22
   2.02 DROP  10.20.50.20  10.20.40.10    1
   2.02 DROP  10.20.50.20  10.20.40.10    4
    328 ALLOW
    105 DROP
```

Each line is one decision: when, the verdict, who, to whom, which port. Your times and totals will differ a little from run to run: a dropped connection that retries is logged once per try. Four hundred lines is already too many to read one by one, and a real firewall writes millions a day, so you ask the log questions. Each question below is a pattern worth knowing by sight.

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/firewalls
# Print a heading
echo "different ports tried, per source and destination:"
# List each source, destination and port once (sort -u), then count the ports per pair, largest first
awk '{print $3, "->", $4, $5}' fw.log | sort -u | awk '{print $1, $2, $3}' | uniq -c | sort -rn | head -3
# Print a heading
echo "different hosts tried on port 22, per source:"
# List each source and destination on port 22 once, then count the destinations per source
awk '$5 == 22 {print $3, $4}' fw.log | sort -u | awk '{print $1}' | uniq -c | sort -rn
# Print a heading
echo "seconds between the portal's connections to 198.51.100.25:"
# For those records, print the time since the previous one (p holds the previous record's time)
awk '$3 == "10.20.40.10" && $4 == "198.51.100.25" {if (p != "") printf "%.1f ", $1 - p; p = $1} END {print ""}' fw.log
# Print a heading
echo "busiest seconds:"
# Cut each time down to its whole second, then count identical second, source, destination and port
awk '{print int($1) " s", $3, "->", $4, $5}' fw.log | sort | uniq -c | sort -rn | head -3
```

```text
different ports tried, per source and destination:
    100 10.20.50.20 -> 10.20.40.10
      2 10.20.30.70 -> 10.20.40.10
      1 10.20.40.10 -> 198.51.100.25
different hosts tried on port 22, per source:
      6 10.20.40.10
      1 10.20.50.20
      1 10.20.30.70
seconds between the portal's connections to 198.51.100.25:
3.0 3.0 3.0 3.0 3.0 3.0 3.2 
busiest seconds:
    300 37 s 10.20.50.20 -> 10.20.40.10 80
     15 38 s 10.20.50.20 -> 10.20.40.10 80
      3 0 s 10.20.30.70 -> 10.20.40.10 80
```

Read the four answers in order.

1. **A scan.** One source tried 100 different ports on one destination, and normal clients use one or two. Finding out what a host offers by trying its ports is the usual first step of an attack, and it's loud in a firewall log as long as drops are logged. The allowed line among them, port 80, tells you what the scanner learned.
2. **An internal sweep.** The portal tried port 22 on six different staff addresses. A server has no reason to open administration connections to workstations, and one host trying the same administration port across many internal hosts is what an attacker moving from a first machine to the next looks like. Defenders call that lateral movement. Every try was dropped here; on a flat network with no internal rules, nothing would have stopped it or recorded it.
3. **A timed callback.** The portal's connections to the update server were all allowed, on an allowed port, to an allowed address. Nothing about any one of them is wrong. The spacing is: about 3 seconds apart, every time. People and update checks aren't that regular over a long stretch, and malware that calls its operator for instructions on a timer is. Real malware waits minutes or hours and varies the wait on purpose, so in practice you look for regular spacing over days, toward a destination few other hosts use. This is the reason to log allowed connections: a drops-only log has no line for any of these.
4. **A flood.** Hundreds of new connections from one source to one port inside a second or two. Against a real service that's an attempt to use up its capacity, a denial of service. The firewall allowed every one, because the rule allows guests to load the portal; a rule that matches can't tell 3 requests from 300. Rate limits handle that, and nftables has a `limit` statement for them.

Keep the limits in view. A firewall log shows addresses, ports, times and verdicts. It doesn't show what was said inside a connection, whether a login succeeded, or who was at the keyboard. An address is not a person, and the counts that make a pattern suspicious (100 ports, 6 hosts, 300 connections) are thresholds you choose for your own network, not standards. The log tells you where to look next: the host's own logs, and the proxy and IDS you'll meet in the rest of this module. Module 12 names the attack stages these four patterns belong to.

### ufw and Windows Defender Firewall

Ubuntu also ships **ufw** (Uncomplicated Firewall), available but disabled by default, which its manual describes as a program for managing a netfilter firewall. It hides the rule syntax behind short commands. The portal's inbound policy in ufw looks like this:

`ufw enable` turns on a firewall for the machine you type it on, so these lines are a plain block: run them only in a disposable VM, and never over a remote session without a second way in.

**Linux**

```
sudo ufw default deny incoming
sudo ufw allow from 10.20.30.0/24 to any port 22 proto tcp
sudo ufw allow 80/tcp
sudo ufw enable
sudo ufw status verbose
```

These commands are shown without output: ufw manages the real system's firewall and files, which the namespace lab can't touch, and WSL2 Ubuntu doesn't include it. The Desktop lab guest has it installed but inactive: `sudo ufw status` there prints `Status: inactive`. Note ufw's defaults on Ubuntu: `/etc/default/ufw` sets the incoming policy to drop but the outgoing policy to accept. Egress filtering is something you add on purpose.

**Windows Defender Firewall** is the host firewall built into Windows. Microsoft's current documentation calls it Windows Firewall, while the Services list still shows the older name. Microsoft documents its default behavior as blocking incoming traffic unless it is solicited or matches a rule, and allowing outgoing traffic unless it matches a rule. It applies rules per **firewall profile**: Domain (applied automatically when a domain-joined computer can reach a domain controller), Private (for trusted networks like a home network) and Public (the default for unidentified networks, designed with higher security in mind for places like hotspots and airports). In PowerShell, `Get-NetFirewallProfile` shows each profile's settings, and `New-NetFirewallRule` creates a rule, for example `New-NetFirewallRule -DisplayName "SSH from staff" -Direction Inbound -Protocol TCP -LocalPort 22 -RemoteAddress 10.20.30.0/24 -Action Allow`. You'll use these on a real Windows machine in Module 7.

### Lockout

The most common firewall accident is locking yourself out. You're connected to a server over SSH, you apply `policy drop` before the rule that allows your own connection, and the session freezes. The ufw manual warns about exactly this: enabling the firewall over SSH can drop existing connections, so add the SSH rule first. Safe habits:

- Check rules with `nft -c` before loading them.
- Put the `established,related` rule early, so existing sessions survive a reload.
- Keep a second way in (a console, or a scheduled job that restores the old rules in five minutes unless you cancel it). For example, before changing rules over SSH, an administrator saves the working ruleset with `nft list ruleset > old.nft`, adds `flush ruleset` as that file's first line, and starts `sleep 300 && nft -f old.nft` as root in the background. Then they apply the new rules and test them from a second session. If everything works, they stop the background job; if they're locked out, the old rules come back by themselves after five minutes. This is described here, not run.

### Check your understanding

4. A teammate sees 0 packets on the DNS rule's counter after testing and calls the rule fine. Explain what that zero really tells them and what to do next.
5. A colleague expected one dropped packet for the guest's blocked SSH attempt and the counter shows 3. Explain where the extra two came from.
6. A colleague loaded the portal ruleset with `nft -f`, tested it and went home. Explain what will happen at the next reboot and how to make the rules stick.

## Common mistakes

**Putting a broad accept above a narrow drop.** Because the first match wins, "accept TCP port 80" above "drop everything from the guest network" lets guests through. Write specific rules first, and read the list top to bottom as the firewall does.

**Writing stateless return rules.** "Accept anything from source port 80" (or 53, or 443) looks like it only lets replies in. Step 2 showed it lets in any connection an attacker starts from that port. Use `ct state established,related` instead.

**Filtering only inbound.** A server with strict inbound rules and an open outbound policy will happily let malware call home and send data out. If a server's outbound needs are small and known, write them down and enforce them.

**Dropping all ICMP and ICMPv6.** It feels secure, but it breaks Path MTU Discovery and, for IPv6, Neighbor Discovery itself. Allow the specific types you need, as the portal ruleset does, and keep the `established,related` rule: it's what lets in ICMP errors such as Packet Too Big for your own connections. The firewall's own drop counter caught this mistake in testing.

**Trusting a ruleset you haven't tested.** A rule that looks right can sit under another rule that already decided, or never match because of a typo in an address. Test each line of the policy with real traffic from the right place, and check that the counters moved.

## Try it

This takes about 85 minutes: 45 for Parts 1 to 7 and 40 for Part 8. Work in `~/m6lab/firewalls`, where `firewall-lab.sh` and `portal-host.nft` from this lesson already are. Parts 1 to 7 run as your ordinary user, with no `sudo` and nothing to install, in a fresh namespace lab that disappears when its command ends. Part 8 runs in three VirtualBox VMs. Write your answers down, then compare them with "Check your answers."

Northstar decides the portal should no longer be reachable on port 80 from guest Wi-Fi. Staff must still load it.

**Part 1: Plan the change.**

- **Purpose:** Practise reading a ruleset top to bottom and changing exactly one rule.
- **Do:** Read the `inbound` chain in `portal-host.nft`. Write down the one line that lets the guest load the portal, and what it must become so that only addresses in the `@staff` set can reach port 80.
- **Expected:** One line before and one line after. Nothing else in the file needs to change.
- **If it differs:** If you changed more than one line, ask of each extra change which packet it decides that the original didn't. The SSH rule just above already does the same job for port 22, so use it as a model.

**Part 2: Create `tryit.nft` and compare it with the original.**

- **Purpose:** Turn your plan into a file and prove that only one line changed.
- **Do:** This block writes the new file with a here-document, then runs `diff`, which prints only the lines that differ between two files: `<` marks a line from the first file and `>` a line from the second.

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/firewalls
# Write tryit.nft (up to EOF): portal-host.nft with the web rule limited to the staff set
cat > tryit.nft <<'EOF'
#!/usr/sbin/nft -f
# Host firewall for the Northstar portal (10.20.40.10).
flush ruleset

table inet host_fw {
    set staff {
        type ipv4_addr
        flags interval
        elements = { 10.20.30.0/24 }
    }

    chain inbound {
        type filter hook input priority 0; policy drop;
        iif "lo" accept
        ct state established,related accept
        ct state invalid counter drop
        icmp type echo-request counter accept
        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
        ip saddr @staff tcp dport 22 counter accept
        ip saddr @staff tcp dport 80 counter accept
        counter comment "everything else inbound is dropped"
    }

    chain outbound {
        type filter hook output priority 0; policy drop;
        oif "lo" accept
        ct state established,related accept
        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld2-listener-report } accept
        ip daddr 10.20.30.65 udp dport 53 counter accept
        ip daddr 198.51.100.25 tcp dport { 80, 443 } counter accept
        counter comment "everything else outbound is dropped"
    }
}
EOF
# Show the lines that differ between the two rulesets
diff portal-host.nft tryit.nft
```

- **Expected:** `diff` shows one line removed and one line added, and they match what you wrote in Part 1.
- **If it differs:** If `diff` lists more lines, part of the block was lost or changed when you pasted it, so run the whole block again. If `diff` prints nothing, the two files are identical and the change is missing.

**Part 3: Check, apply and test the new rule.**

- **Purpose:** Test the ruleset from both sides, the way the worked example did.
- **Do:** This block creates `tryit-test.sh` and runs it in a fresh lab. The script checks `tryit.nft` with `nft -c` and applies it only if the check passes (`&&`), loads the portal from `ws` and from `guest`, and lists the inbound chain with its counters. The guest's curl uses `-sS`, so it also prints curl's error message.

**Linux**

```bash
# Write tryit-test.sh: check and load tryit.nft, fetch the page from ws and from guest, list the inbound chain
cat > tryit-test.sh <<'SH'
#!/bin/bash
# Usage, inside the lab: bash tryit-test.sh
ip netns exec portal nft -c -f tryit.nft && ip netns exec portal nft -f tryit.nft
ip netns exec ws curl -s -o /dev/null -w '%{http_code}\n' -m 3 http://10.20.40.10/
ip netns exec guest curl -sS -o /dev/null -w '%{http_code}\n' -m 3 http://10.20.40.10/
ip netns exec portal nft list chain inet host_fw inbound
SH
# Build the lab in a throwaway namespace and run the Part 3 test
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash firewall-lab.sh bash tryit-test.sh'
```

- **Expected:** `200` for `ws`. For `guest`, a curl timeout error after about 3 seconds and then `000`, meaning no HTTP reply came back at all. Then the inbound chain. Record both curl results.
- **If it differs:** If `nft` prints `Error:` with a line number, the file has a typo: fix it in Part 2 and run both blocks again. If the guest also gets `200`, the port 80 rule still accepts everyone, so look at the `diff` from Part 2 again. If `ws` gets `000` too, the new rule matches the wrong address: it must test the source (`saddr`) against `@staff`, not the destination. If you see `No such file or directory`, you're not in `~/m6lab/firewalls`.

**Part 4: Read the counters.**

- **Purpose:** Use counters as evidence of which rule decided each packet.
- **Do:** In the inbound chain from Part 3, find every rule whose `counter packets` number isn't 0. For each one, write which test sent those packets and why there were that many.
- **Expected:** Two counters moved. You can explain both numbers from the two curl tests.
- **If it differs:** A counter at 0 means that rule never matched: either an earlier rule decided the packet first, or no test sent that traffic. Read the chain from the top, as the firewall does, for each test packet.

**Part 5: Predict, then test, a ping from the guest.**

- **Purpose:** Practise predicting what a ruleset does before testing it, then prove the prediction.
- **Do:** First write down: can the guest still ping the portal under `tryit.nft`, and why? Then run this block. It applies `tryit.nft` and sends one ping from `guest`: `-c 1` sends one ping, `-W 1` waits at most 1 second for the reply, and `grep -o` keeps only the summary line, as in the worked example.

**Linux**

```bash
# Write ping-test.sh: load tryit.nft, then one ping from guest (-W 1: wait 1 s), keeping the loss summary
cat > ping-test.sh <<'SH'
#!/bin/bash
# Usage, inside the lab: bash ping-test.sh
ip netns exec portal nft -f tryit.nft
ip netns exec guest ping -c 1 -W 1 10.20.40.10 | grep -o '.*packet loss'
SH
# Build the lab in a throwaway namespace and run the ping test
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash firewall-lab.sh bash ping-test.sh'
```

- **Expected:** One summary line, ending in `0% packet loss` if the ping got through or `100% packet loss` if it was dropped. It matches your prediction.
- **If it differs:** If the result doesn't match your prediction, find the rule in `tryit.nft` that matches `icmp type echo-request` and ask who it accepts. If nothing prints at all, check the `grep` part of the line for a typo.

**Part 6: Watch rule order decide.**

- **Purpose:** Prove first-match evaluation with two rulesets that hold the same two rules in a different order.
- **Do:** This block creates `order-a.nft` (accept port 80, then drop the guest network) and `order-b.nft` (the same two rules swapped). Both use `policy accept`, so only these two rules can drop anything. `order-test.sh` loads each file in turn: the `flush ruleset` line at the top of each file clears the one before, `echo` prints which file is being tested, and the guest loads the portal each time.

**Linux**

```bash
# Write order-a.nft: accept port 80 first, then drop the guest network
cat > order-a.nft <<'EOF'
flush ruleset
table inet order_fw {
    chain inbound {
        type filter hook input priority 0; policy accept;
        tcp dport 80 counter accept
        ip saddr 10.20.50.0/24 counter drop
    }
}
EOF
# Write order-b.nft: the same two rules in the opposite order
cat > order-b.nft <<'EOF'
flush ruleset
table inet order_fw {
    chain inbound {
        type filter hook input priority 0; policy accept;
        ip saddr 10.20.50.0/24 counter drop
        tcp dport 80 counter accept
    }
}
EOF
# Write order-test.sh: for each file, load it, fetch the page from guest, list the chain with its counters
cat > order-test.sh <<'SH'
#!/bin/bash
# Usage, inside the lab: bash order-test.sh
for f in order-a.nft order-b.nft; do
    echo "== $f"
    ip netns exec portal nft -f "$f" || exit 1
    ip netns exec guest curl -s -o /dev/null -w '%{http_code}\n' -m 3 http://10.20.40.10/
    ip netns exec portal nft list chain inet order_fw inbound
done
SH
# Build the lab in a throwaway namespace and compare the two orders
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash firewall-lab.sh bash order-test.sh'
```

- **Expected:** For `order-a.nft`, the guest gets `200` and the drop rule's counter stays at 0. For `order-b.nft`, the guest gets `000`, the drop rule's counter is above 0 and the accept rule's counter stays at 0. Same rules, opposite results.
- **If it differs:** If both files give the same result, run `diff order-a.nft order-b.nft`: it should show only the two rule lines, in swapped places. If `nft` prints `Error:`, compare the file with the block above character by character.

**Part 7: Translate the rule and plan a safe change.**

- **Purpose:** Express the same policy in ufw and Windows, and plan the lockout-safe order of work. Nothing in this part is run: ufw isn't in WSL2 Ubuntu and would change a real firewall, and you'll use PowerShell firewall commands in Module 7.
- **Do:** Write down (a) the ufw command that allows TCP port 80 only from 10.20.30.0/24, and the ufw command that removes the old `allow 80/tcp` rule; (b) a `New-NetFirewallRule` line that allows inbound TCP port 80 only from 10.20.30.0/24; (c) the order of steps you'd follow to load `tryit.nft` on a real server you can reach only over SSH.
- **Expected:** Two ufw commands, one PowerShell line and a short ordered list of steps.
- **If it differs:** Model (a) on the lesson's ufw SSH rule, (b) on its `New-NetFirewallRule` example, and (c) on the habits under "Lockout."

**Part 8: Block the database port on an OPNsense network firewall.**

- **Purpose:** Parts 1 to 7 changed one server's own host firewall. A network firewall sits between networks and decides for every host behind it, so one rule protects the whole server network. Here you write the same kind of policy, staff may load the web page but not reach the database, on OPNsense, a free firewall that you manage from a web page, and read its log.
- **Do:** This part uses three VirtualBox VMs joined by two internal networks, so nothing reaches your real network. Set up OPNsense and srv01 first, as the PC & lab setup page "OPNsense" shows. Then:
  - OPNsense: card 1 on the internal network `northstar-users`, card 2 on `northstar-servers`.
  - srv01: a small Alpine Linux VM, booted from its live image, on `northstar-servers`.
  - Your Kali VM from Module 2, moved onto `northstar-users` for this part.

  The three VMs as the course set them up use about 12.5 GB of memory together (OPNsense 4 GB, srv01 512 MB, Kali 8 GB). If your PC can't spare that, read the steps and do this part from the outputs in Check your answers.

1. Start srv01. At its `localhost login:` prompt, type `root`; the live image has no root password. Type the lines below, pressing Enter after each. They name the server, give it the address 10.77.20.20 with OPNsense as its gateway, and start two stand-in services with `nc`: a database on port 5432 and a web page on port 80, each in a loop that answers one connection at a time. The live image has no web server, so `nc` plays one.

    ```bash
    # Name the server srv01, now and in the prompt
    setup-hostname -n srv01 && hostname srv01
    # Bring the network card up
    ip link set eth0 up
    # Give it the address 10.77.20.20 on a /24 network
    ip addr add 10.77.20.20/24 dev eth0
    # Send traffic for other networks to OPNsense's Servers address
    ip route add default via 10.77.20.1
    # Stand-in database: answer each connection to port 5432 with one line, forever, in the background
    (while true; do echo 'Northstar database on srv01' | nc -l -p 5432; done) &
    # Stand-in web server: answer each connection to port 80 with a short web page, forever, in the background
    (while true; do printf 'HTTP/1.0 200 OK\r\n\r\nNorthstar web server on srv01\n' | nc -l -p 80; done) &
    # List the listening TCP ports: 80 and 5432 should be there
    netstat -ltn
    ```

2. With Kali powered off, open its **Settings**, then **Network**. Write down how cards 1 to 3 are set, so you can put them back. Set **Adapter 1** to **Attached to: Internal Network**, name `northstar-users`, and under **Advanced** tick **Cable Connected**. On **Adapter 2** and **Adapter 3**, untick **Cable Connected**. Click **OK**.
3. Start OPNsense and wait for its login prompt, then start Kali and log in. OPNsense hands out addresses on `northstar-users`, so Kali gets one from 192.168.1.0/24. In Kali's Firefox, open `https://192.168.1.1`, and if Firefox warns that the certificate isn't trusted, choose **Advanced**, then **Accept the Risk and Continue**: the address is your own lab firewall. Log in as `root` with the password you set during install.
4. **Interfaces**, then **Assignments**. Delete the **WAN** row (device em1) with its delete button and click **Apply**. Now add em1 back as the Servers network: click **+**, type the description `SERVERS`, pick device **em1**, click **Save**, then **Apply**. OPNsense names it opt1.
5. **Interfaces**, then **[SERVERS]**. Tick **Enable Interface**, set **IPv4 Configuration Type** to **Static IPv4**, type `10.77.20.1` in **IPv4 address** and pick **24** beside it. Click **Save**, then **Apply changes**.
6. In a Kali terminal, test both services before any rule:

    ```bash
    # Fetch the web page from srv01
    curl http://10.77.20.20/
    # Try TCP port 5432 without sending data (-z), report it (-v), give up after 3 seconds (-w 3)
    nc -vz -w 3 10.77.20.20 5432
    ```

7. **Firewall**, then **Rules**, and pick **LAN** in the interface filter. Click **+** to add a rule and set: **Action** Block; **Quick** ticked; **Interface** LAN; **Direction** in; **Version** IPv4; **Protocol** TCP; **Source** any; **Destination** Single host or Network, `10.77.20.20`; **Destination port** Single port or range, `5432`; **Log** ticked; **Description** `Block users to srv01 database port`. Click **Save**. The new rule lands at the bottom of the LAN rules, below the default allow rule, so tick its box and click the move arrow (**Move selected rule before this rule**) on the first LAN rule. Then turn on logging for the default IPv4 allow rule on LAN (its bell icon), and click **Apply**.
8. Run the two commands from step 6 again.
9. **Firewall**, then **Log Files**, then **Live View**. Find the rows for 10.77.20.20. Then open **Plain View** on the same menu and find the raw line for one of the blocked packets.
10. Shut the three VMs down and put Kali's network cards back the way you wrote them down in step 2.

Write in your notes: why did `nc` wait 3 seconds instead of being refused at once, and on which interface and in which direction does the rule sit, and why there?

- **Expected:** `netstat` on srv01 lists ports 80 and 5432 as `LISTEN`. Before the rule, `curl` prints the web page and `nc` reports port 5432 `open`. After the rule, `curl` still prints the page, but `nc` ends with `Connection timed out`. Live View shows red block rows on LAN for TCP from Kali's address to 10.77.20.20 with your rule's description, one per SYN, and green pass rows for the web request.
- **If it differs:** If **Save** in step 4 does nothing, the WAN deletion wasn't applied yet: close the dialog, click **Apply**, then add em1 again. If port 5432 is still open after the rule, check that the rule sits above the default allow rule and that you clicked **Apply**. If Live View shows nothing for port 5432, open the rule and tick **Log**. If Kali has no 192.168.1.x address, check that its card 1 is on `northstar-users` with the cable connected and that OPNsense has finished starting.

## Summary

- A firewall allows or blocks traffic by matching rules on addresses, protocols, ports, interfaces and direction. The first matching rule wins, and the default policy decides the rest.
- Default deny is the safe starting point: allow only what you've decided to allow.
- A stateless packet filter has no memory, so return traffic needs rules that attackers can abuse. A stateful firewall uses connection tracking to recognize replies.
- Egress filtering limits what a compromised host can reach. Ingress filtering limits who can reach it.
- nftables organizes rules into tables, base chains with hooks and policies, named sets and counters. `nft -c` checks a file, and `/etc/nftables.conf` makes rules permanent on Ubuntu.
- Prove every rule with real traffic from the right source, and read the counters. A timeout from the outside usually means a drop.
- A firewall log records each decision. Log allowed connections as well as drops, and ask it for many ports from one source, one port across many hosts, evenly spaced connections and sudden bursts.
- ufw and Windows Defender Firewall manage the same ideas with simpler commands, and a network firewall such as OPNsense applies them from a web page to every host behind it, first match first. Changing a firewall remotely risks locking you out.

### Key terms

- **Firewall:** A device or program that controls the flow of network traffic, allowing what its rules permit and blocking the rest.
- **Firewall rule:** A condition on packet fields plus an action, such as accept or drop.
- **First-match:** Rule evaluation in order, where the first rule that matches decides a packet's fate.
- **Default deny:** A policy that blocks everything not explicitly allowed.
- **Stateless packet filter:** A filter that judges each packet on its own, with no memory of connections.
- **Stateful firewall:** A firewall that tracks connections and recognizes packets that belong to them.
- **Connection tracking:** The Linux kernel feature (conntrack) that records connections and labels packets new, established, related or invalid.
- **Ingress filtering:** Controlling traffic coming into a network or host.
- **Egress filtering:** Controlling traffic leaving a network or host.
- **Network firewall:** A firewall between networks that protects everything behind it.
- **Host firewall:** A firewall running on one computer that protects only that computer.
- **nftables:** The Linux packet-filtering framework, managed with the `nft` command.
- **nftables table:** A container for chains, with an address family such as `inet` for IPv4 and IPv6.
- **Base chain:** A list of rules attached to a kernel hook such as `input` or `output`, with a type, priority and policy.
- **Chain policy:** What a base chain does with packets no rule decided, such as `drop`.
- **Named set:** A list of values, such as addresses, that rules reference by name.
- **Counter:** An nftables statement that counts the packets and bytes matching a rule.
- **ufw:** Uncomplicated Firewall, Ubuntu's simplified front end for managing the Linux firewall.
- **Windows Defender Firewall:** The host firewall built into Windows.
- **Firewall profile:** A Windows Defender Firewall rule set (Domain, Private or Public) applied according to the type of network.

## Check your answers

1. **No, then yes.** First-match means the "drop TCP from 10.20.50.0/24" rule decides first, so the guest can't load the portal. Swap the order and "accept TCP to port 80" matches first, so the guest's web traffic is accepted before the drop rule is ever checked.
2. **Because both packets looked the same to it.** Each was TCP from source port 80. A stateless filter judges one packet at a time and has no record of which conversations the portal started, so it can't tell a genuine reply from a new connection that happens to come from port 80.
3. **Because a compromised server connects out.** Inbound rules don't stop malware already running on the host from calling its operator or sending data away. Egress rules limit the host to the destinations it legitimately needs, as the blocked callback to port 4444 showed.
4. **Only that the rule hasn't been exercised.** No DNS lookup happened during the test, so the rule has neither proved itself nor failed. It doesn't tell you the rule works. Test it with a real lookup, then check that the counter moved.
5. **Because TCP retransmits.** The guest's SYN got no reply, since a drop sends nothing back. So the guest's kernel sent the SYN again after about 1 second and once more before `nc` gave up at 3 seconds: at about 2 seconds on a kernel with `tcp_syn_linear_timeouts` (WSL2's), or at about 3 seconds on one that doubles the wait. Each copy was counted.
6. **The rules are gone.** `nft -f` loads rules into the running kernel only. Put the ruleset in `/etc/nftables.conf`, check it with `nft -c -f`, and enable the `nftables` service so it loads at boot.

**Try it answers.**

1. The changed line is `tcp dport 80 counter accept`, which becomes `ip saddr @staff tcp dport 80 counter accept`.
2. **One line changed.** A real run of `diff` gave:

    ```text
    20c20
    <         tcp dport 80 counter accept
    ---
    >         ip saddr @staff tcp dport 80 counter accept
    ```

    The `<` line is the old rule from `portal-host.nft` and the `>` line is the new one from `tryit.nft`. Everything else in the two files is identical.
3. `nft -c` prints nothing and exits successfully if the syntax is valid, so the file is then applied. A real run gave:

    ```text
    200
    curl: (28) Connection timed out after 3003 milliseconds
    000
    ```

    The first line is `ws` and the next two are `guest`. Staff get a 200. The guest's connection times out, because a drop sends nothing back. The run then listed the inbound chain, which Part 4 reads.
4. In that run, the port 80 rule showed `counter packets 1 bytes 60` (the staff SYN), and the inbound catch-all showed `counter packets 3 bytes 180` (the guest's SYN and two retransmissions). The other counters stayed at 0, because nothing else was tested.
5. **Yes.** The `icmp type echo-request` rule still accepts ping from anyone. You changed only the port 80 rule. If Northstar wants guests unable to see the portal at all, that rule needs the same `@staff` restriction. A real run of `ping-test.sh` gave:

    ```text
    1 packets transmitted, 1 received, 0% packet loss
    ```

6. **Order decided it.** A real run gave:

    ```text
    == order-a.nft
    200
    table inet order_fw {
    	chain inbound {
    		type filter hook input priority filter; policy accept;
    		tcp dport 80 counter packets 6 bytes 394 accept
    		ip saddr 10.20.50.0/24 counter packets 0 bytes 0 drop
    	}
    }
    == order-b.nft
    000
    table inet order_fw {
    	chain inbound {
    		type filter hook input priority filter; policy accept;
    		ip saddr 10.20.50.0/24 counter packets 3 bytes 180 drop
    		tcp dport 80 counter packets 0 bytes 0 accept
    	}
    }
    ```

    In `order-a.nft`, the guest's packets are to port 80, so the accept rule matches first and the drop rule never gets a say. In `order-b.nft`, the drop rule matches the guest's address first, so the SYN and its retransmissions are dropped and curl reports `000`. This is the first common mistake below, shown with real traffic.
7. (a) `sudo ufw allow from 10.20.30.0/24 to any port 80 proto tcp`, then `sudo ufw delete allow 80/tcp`; ufw deletes a rule when you put `delete` in front of the rule as you first wrote it. (b) `New-NetFirewallRule -DisplayName "Web from staff" -Direction Inbound -Protocol TCP -LocalPort 80 -RemoteAddress 10.20.30.0/24 -Action Allow`; Windows already blocks unsolicited inbound traffic that no rule allows, so this one allow rule is enough as long as no broader rule for port 80 exists. (c) Check the file with `nft -c -f tryit.nft`. Confirm it keeps `ct state established,related accept` early and still allows SSH from where you are. Save the working rules and start the five-minute restore job. Apply the file. Test from a second SSH session, and test the policy from a staff and a guest address. Only then cancel the restore job, and put the ruleset in `/etc/nftables.conf` if it should survive a reboot.

8. **Because Block drops the SYN and sends nothing back.** Kali's `nc` heard no reply, not even a refusal, so it waited until its 3-second limit. OPNsense's Reject action would have answered with a TCP reset and `nc` would have failed at once. The rule sits on LAN, in the inbound direction, because OPNsense filters traffic where it enters the firewall: Kali's packets come in on the LAN card. It has to sit above the default allow rule because Quick rules work first match, and the allow rule would otherwise pass the packet first. A real run on OPNsense 26.7 gave, on srv01:

    ```text
    Active Internet connections (only servers)
    Proto Recv-Q Send-Q Local Address           Foreign Address         State
    tcp        0      0 :::5432                 :::*                    LISTEN
    tcp        0      0 :::80                   :::*                    LISTEN
    ```

    On Kali, before the rule:

    ```text
    Northstar web server on srv01
    (UNKNOWN) [10.77.20.20] 5432 (postgresql) open
    ```

    And after it:

    ```text
    Northstar web server on srv01
    (UNKNOWN) [10.77.20.20] 5432 (postgresql) : Connection timed out
    ```

    Live View showed three red rows, LAN, in, TCP, 192.168.1.188 to 10.77.20.20 port 5432, block, with the rule's description, one second apart: the SYN and its two retries. A green row showed the web request passing on the default allow rule. One raw line from Plain View, shortened:

    ```text
    69,,,e8a7a292-e44d-4058-acd2-2f4246edefa2,em0,match,block,in,4,0x0,,64,57580,0,DF,6,tcp,60,192.168.1.188,10.77.20.20,39624,5432,0,S,...
    ```

    Read it left to right: the rule's number and its ID, the card (em0, which is LAN), why it was logged (match), the action (block), the direction (in), IP version 4, then the source and destination addresses, the source and destination ports, and the TCP flag S, a SYN. Your rule number, ID, Kali address and source port will differ.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- NIST, [SP 800-41 Rev. 1: Guidelines on Firewalls and Firewall Policy](https://doi.org/10.6028/NIST.SP.800-41r1) (September 2009): firewall definition, deny by default, stateless and stateful inspection, egress filtering (sections 2.1 and 4).
- nftables wiki, [Matching connection tracking stateful metainformation](https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation): the `ct state` values new, established, related and invalid, accessed October 30, 2026.
- nftables wiki, [Quick reference: nftables in 10 minutes](https://wiki.nftables.org/wiki-nftables/index.php/Quick_reference-nftables_in_10_minutes): tables, chains, hooks, policies and counters, accessed October 30, 2026.
- IETF, [RFC 4890: Recommendations for Filtering ICMPv6 Messages in Firewalls](https://www.rfc-editor.org/rfc/rfc4890.html) (May 2007): section 4.4.1 lists the ICMPv6 messages addressed to the machine itself that must not be dropped, including Destination Unreachable and Packet Too Big.
- Ubuntu manual, [iptables-extensions(8) for Ubuntu 24.04](https://manpages.ubuntu.com/manpages/noble/man8/iptables-extensions.8.html): the conntrack states, where RELATED includes an ICMP error about an existing connection.
- Ubuntu manual, [nft(8) for Ubuntu 24.04](https://manpages.ubuntu.com/manpages/noble/man8/nft.8.html): `-c` (check without applying), the priority name `filter` for the value 0, the `interval` set flag and `iif`/`oif`. Its LOG STATEMENT section (read on WSL2 Ubuntu 24.04, nftables 1.0.9, on December 3, 2026): the kernel-log and `group` forms, `prefix`, `queue-threshold`, and that `log` is non-terminating.
- The firewall log example was run on WSL2 Ubuntu 24.04 on December 3, 2026 with nftables 1.0.9, tcpdump reading `nflog:1` and TShark 4.2.2 (whose field list names `nflog.prefix`). The batching without `queue-threshold 1` was seen in the course's own test run, not taken from a document.
- IETF, [RFC 6298: Computing TCP's Retransmission Timer](https://www.rfc-editor.org/rfc/rfc6298.html) (June 2011): the 1-second initial retransmission timeout and the doubling of the timeout on each retry.
- Linux kernel documentation, [IP Sysctl](https://docs.kernel.org/networking/ip-sysctl.html): `tcp_syn_linear_timeouts` (default 4), the linear 1-second SYN retries before exponential backoff, accessed November 17, 2026; the value 4 was read from `/proc/sys/net/ipv4/tcp_syn_linear_timeouts` in WSL2.
- Ubuntu, [Firewall - Ubuntu security documentation](https://documentation.ubuntu.com/security/security-features/network/firewall/): the nftables backend for iptables as the default since Ubuntu 20.10, the nftables service disabled by default, and ufw available but disabled by default, accessed November 12, 2026.
- Ubuntu cloud images, [Ubuntu 24.04 server cloud image manifest](https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.manifest) and [Ubuntu 24.04 WSL image manifest](https://cloud-images.ubuntu.com/wsl/noble/current/ubuntu-noble-wsl-amd64-wsl.manifest): nftables and ufw are in the server image and absent from the WSL image, accessed November 12, 2026.
- Ubuntu manual, [ufw(8) for Ubuntu 24.04](https://manpages.ubuntu.com/manpages/noble/man8/ufw.8.html): default policies, allow rules, status and the SSH warning when enabling.
- Microsoft Learn, [Windows Firewall overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/): default behavior, network profiles and the current name Windows Firewall, accessed November 12, 2026.
- Microsoft Learn, [New-NetFirewallRule](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule): creating inbound and outbound rules, accessed October 30, 2026.
- OPNsense documentation, [Rules](https://docs.opnsense.org/manual/firewall.html), read December 12, 2026: stateful rules, the Pass, Block and Reject actions (Block tells the client nothing; Reject returns a TCP reset), Quick rules as first match, the default inbound direction, the move-rule-before button, and the live log viewer with the rule's Log option.
- OPNsense documentation, [Installation and setup](https://docs.opnsense.org/manual/install.html), read December 12, 2026: LAN 192.168.1.1/24 by default.
- Output: Try it Part 8 ran on December 12, 2026 in VirtualBox 7.2 on Windows with OPNsense 26.7, Alpine Linux 3.25.0 (the virt live image) and the course's Kali VM.
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html): `-r`, `-n` and `-m`, the lesson's rootless lab route.
- The `nft -c` check option and the Ubuntu `nftables.service` start command (`nft -f /etc/nftables.conf`) were read from nftables 1.0.9 on WSL2 Ubuntu 24.04, the version `nft --version` prints in Step 1. ufw's default policies in `/etc/default/ufw` come from the Ubuntu ufw package.

---

[Module 6 overview](00_Module_overview.md)

Next: [Proxies and load balancers](06-02_proxies.md) (Lesson 6.2)

# Lesson 6.5: Segmentation and zero trust

Module 6: Network defenses · about 95 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

In late 2013, attackers stole data on as many as 110 million Target customers, including 40 million payment card accounts. A U.S. Senate committee staff report traced their first step to a small heating, ventilation and air conditioning (HVAC) contractor. The attackers stole the contractor's credentials for a Target vendor portal and got onto Target's network. From there they moved from less sensitive areas into the systems that handled customer data. The report said the attackers' movement suggested Target "failed to properly isolate its most sensitive network assets."

The stolen login wasn't what made it a disaster. A heating contractor's account reached systems that had nothing to do with heating contracts, because nothing in the network's design stopped it. You saw the same pattern in [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1): the U.S. Government Accountability Office's report on the Equifax breach lists four factors Equifax's own review identified, and one was "segmenting of access to databases." Because the databases weren't isolated from each other, attackers who got in through one online dispute portal could reach databases far beyond it.

This lesson is about limiting that blast radius. First you'll divide a network into zones and enforce rules between them and inside them. Then you'll meet zero trust, the idea that being "inside" the network should earn nothing by itself.

## Before you start

This lesson builds on these ideas:

- Segmentation divides a network so a problem in one part can't spread freely, and VLANs are one way to divide a local network, from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3).
- A router forwards packets between subnets, and hosts on the same subnet talk directly without it, from [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5).
- A stateful firewall allows replies to connections it has already accepted, and a default-deny policy drops anything no rule allows, from [Firewalls](06-01_firewalls.md) (Lesson 6.1).
- `nc -zv` tests whether a TCP connection to a port succeeds, from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- The lab uses network namespaces as virtual hosts, from [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The lab runs without `sudo` (the worked example shows how) and uses `ip` and `nc`, which it already has. Nothing outside the lesson folder changes, so you don't need a snapshot. The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026. On the Ubuntu lab guest, first turn off Ubuntu's user namespace restriction for the session, as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this.
- The lab also runs `nft`, the nftables command, and WSL2 Ubuntu 24.04 doesn't include it. You installed it in [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5); if `nft --version` says the command isn't found, install it once with the command below (this one step needs `sudo`). It adds three packages and enables nothing at boot, and this lesson's labs load rules only inside private namespaces, never on your real system.

**Linux**
```
# Install nftables
sudo apt install nftables
```

## What you'll be able to do

- Explain why a flat network lets one compromised host reach everything, and divide a network into security zones.
- Write nftables rules that allow only documented flows between zones and to a single host, and prove them with a test matrix and counters.
- Explain why a router's firewall can't filter traffic between two hosts on the same subnet, and what microsegmentation adds.
- Describe zero trust using NIST SP 800-207: its core idea, its tenets and the roles of the policy decision point and policy enforcement point.
- Decide a zero trust access request from identity, device and context signals, and explain the decision.

## Segmentation and microsegmentation

### The problem

Most small networks start flat. A **flat network** is one where every host can reach every other host, because nothing between them filters traffic. It's easy to build and easy to run. It also means a single compromised machine, whether it's a phished laptop, a vendor account or a lab instrument with an old operating system, can reach every server on the network. Moving sideways from one system to the next is called lateral movement, and a flat network gives it no resistance at all. (Module 12 covers it.)

Segmentation, which you met in [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3), is the fix. This section shows how to plan it, how to enforce it, and why enforcement between subnets isn't enough on its own.

### Zones: grouping by trust and function

A **security zone** is a group of hosts that share the same trust level and the same job, and so the same rules. Instead of writing rules for every pair of hosts, you write rules between zones.

Northstar has four obvious zones:

| Zone | Network | Who's there | Trust |
| --- | --- | --- | --- |
| Staff | 10.20.30.0/24 | Researchers' workstations | Medium: people click links |
| Servers | 10.20.40.0/24 | Portal, database, backup | High value |
| Guest | 10.20.50.0/24 | Visitors' devices | None |
| Instruments | 10.20.60.0/24 | Lab equipment with vendor software | Low: hard to patch |

Each zone gets its own subnet and, on a switched network, its own VLAN. The router between them becomes the place to enforce policy. The rule of thumb is **deny by default between zones, then allow documented flows.** A documented flow names a source zone, a destination host, a protocol and a port, and has a reason someone can check: "staff to portal, TCP 80, researchers use the portal." Written down, it's one short entry per allowed flow in a shared document or ticket, for example:

- Flow: staff (10.20.30.0/24) to portal (10.20.40.10), TCP 80
- Reason: researchers use the portal every day
- Owner: IT lead; added 2026-10-30; review every six months

When the reason goes away, the owner removes the rule and its record together.

Zones only help if traffic between them actually crosses the firewall. That's the point that catches people out, and the worked example shows it.

### Microsegmentation: rules down to the host

Zones stop traffic *between* subnets. They do nothing for two hosts *inside* the same subnet, because those hosts reach each other directly through the switch, and the router never sees the packets.

**Microsegmentation** closes that gap by applying policy to individual hosts or workloads, not just to subnets. In practice it's done with host firewalls on each server, with switches or hypervisors that filter between ports, or with software agents that enforce policy based on the identity of the workload rather than its address. NIST SP 800-207 describes it as placing individual resources or small groups of them behind a gateway security component, and lists switches, routers, next-generation firewalls and host-based firewalls as components that can do the enforcing.

The goal is simple to state. A host can talk only to the hosts its job requires, on the ports its job requires. That's least privilege, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3), applied to network paths.

### Worked example: segmenting Northstar's server zone

Northstar's database at 10.20.40.50 holds research data. Only the portal at 10.20.40.10 should ever connect to it, on PostgreSQL's port 5432. The portal also has an admin page on port 8443 that only IT should use. You'll build the network flat, then add one zone rule at the router, then microsegment the database, testing the same five flows each time.

**Step 1: build the lab.** This block makes the lesson folder and creates `zt-lab.sh`. The script builds a router `rtr`, a workstation `ws` (staff), an instrument `instr` (instruments zone), and three servers `portal`, `db` and `backup` plugged into a switch inside the router. Small `nc` listeners stand in for the real services. The script then runs whatever command you give it inside the lab, and stops the listeners at the end. It prints nothing itself.

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m6lab/zero-trust && cd ~/m6lab/zero-trust
# Write zt-lab.sh (up to SH): router with staff, instrument and server legs, the servers on one switch, and three listeners; runs the command you give it
cat > zt-lab.sh <<'SH'
#!/bin/bash
# Builds the microsegmentation lab, runs the command given as arguments inside it,
# then stops the listeners. Run it inside unshare -rnm, as the lesson shows.
for ns in rtr ws instr portal db backup; do ip netns add $ns; ip -n $ns link set lo up; done
# router legs: staff (ws), instruments (instr), servers (bridge in rtr with portal, db, backup)
ip link add ws0 netns ws type veth peer name r30 netns rtr
ip link add eth0 netns instr type veth peer name r60 netns rtr
ip -n rtr link add br40 type bridge
# br_netfilter, if loaded, sends bridged frames through the forward hook: turn that off so br40 acts as a plain switch
if [ -e /proc/sys/net/bridge/bridge-nf-call-iptables ]; then ip netns exec rtr sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0; fi
for h in portal db backup; do ip link add eth0 netns $h type veth peer name sw-$h netns rtr; ip -n rtr link set sw-$h master br40; ip -n rtr link set sw-$h up; ip -n $h link set eth0 up; done
ip -n rtr addr add 10.20.30.1/24 dev r30; ip -n rtr addr add 10.20.60.1/24 dev r60; ip -n rtr addr add 10.20.40.1/24 dev br40
for i in r30 r60 br40; do ip -n rtr link set $i up; done
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip -n ws addr add 10.20.30.70/24 dev ws0; ip -n ws link set ws0 up; ip -n ws route add default via 10.20.30.1
ip -n instr addr add 10.20.60.20/24 dev eth0; ip -n instr link set eth0 up; ip -n instr route add default via 10.20.60.1
ip -n portal addr add 10.20.40.10/24 dev eth0; ip -n db addr add 10.20.40.50/24 dev eth0; ip -n backup addr add 10.20.40.60/24 dev eth0
for h in portal db backup; do ip -n $h route add default via 10.20.40.1; done
# listeners
ip netns exec portal nc -lk 10.20.40.10 80 >/dev/null 2>&1 &
ip netns exec portal nc -lk 10.20.40.10 8443 >/dev/null 2>&1 &
ip netns exec db nc -lk 10.20.40.50 5432 >/dev/null 2>&1 &
sleep 1
"$@"
kill $(jobs -p) 2>/dev/null
SH
```

Here's what the script's lines do, in plain words. The shell syntax is from [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9).

- `ip netns add NAME` creates a virtual host. `ip -n NAME ...` runs an `ip` command inside that host, and `ip netns exec NAME command` runs any command there.
- `ip link add ws0 netns ws type veth peer name r30 netns rtr` makes a veth pair: two virtual network interfaces joined like the two ends of one cable. The end called `ws0` goes into `ws` and the end called `r30` goes into `rtr`. The same pattern wires `instr` and each server to the router.
- `ip -n rtr link add br40 type bridge` creates a software switch, a bridge from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3), inside the router. `ip -n rtr link set sw-$h master br40` plugs one server's cable end into it: `master br40` means "make this interface a port of br40". The bridge itself gets the address 10.20.40.1, which gives the router its leg on the server subnet.
- `sysctl -qw net.ipv4.ip_forward=1` turns on IP forwarding in the router only. The `if [ -e ... ]; then ...; fi` line before it runs its `sysctl` only if that setting exists; the worked example explains it at Step 3.
- `for h in portal db backup; do ...; done` repeats the commands once for each name, and `$h` stands for the current name.
- `nc -lk ADDRESS PORT` listens on that address and port, and `-k` keeps it listening after each connection. `>/dev/null 2>&1` throws its messages away, and the `&` at the end runs it in the background so the script can carry on.
- `sleep 1` gives the listeners a second to start. `"$@"` runs whatever you typed after `zt-lab.sh` as a command, for example `bash tests.sh`. Finally, `jobs -p` lists the process IDs of the background listeners, `$( )` puts that list on the command line, and `kill` stops them.

Network namespaces normally need root. Every run line below starts with `unshare -rnm`: `-r` gives you a private user namespace where you're "root" only inside it (outside, it's still just you), and `-n` and `-m` give it its own network and its own mounts. `--propagation private` keeps mounts made inside from showing up outside. `bash -c '...'` runs the quoted commands in a new shell inside those namespaces, and `&&` runs the second command only if the first one succeeded. The empty tmpfs (a filesystem that lives only in memory) on `/run` gives `ip netns` a throwaway place to keep the host names without touching your real `/run`. When the command ends, the hosts, links, listeners and firewall rules all disappear, so there's nothing to tear down and you can rerun any step. That also means each step rebuilds the lab and loads again any rules it needs. Rebuilding takes well under a second.

**Step 2: test the flat network.** This block creates `tests.sh`, which runs five tests, and runs it in the lab. Each test tries one connection and gives up after two seconds:

**Linux**

```bash
# Write tests.sh: the five connection tests, always in the same order (nc -z connect only, -v report, -w 2 wait 2 s)
cat > tests.sh <<'SH'
# The five flows, in the same order every time. nc reports on stderr, so send it to stdout.
exec 2>&1
ip netns exec ws nc -zv -w 2 10.20.40.10 80
ip netns exec instr nc -zv -w 2 10.20.40.10 8443
ip netns exec instr nc -zv -w 2 10.20.40.50 5432
ip netns exec backup nc -zv -w 2 10.20.40.50 5432
ip netns exec portal nc -zv -w 2 10.20.40.50 5432
SH
# In a throwaway user, network and mount namespace with an empty /run, build the lab and run the five tests (no rules yet)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash zt-lab.sh bash tests.sh'
```

```text
Connection to 10.20.40.10 80 port [tcp/http] succeeded!
Connection to 10.20.40.10 8443 port [tcp/*] succeeded!
Connection to 10.20.40.50 5432 port [tcp/postgresql] succeeded!
Connection to 10.20.40.50 5432 port [tcp/postgresql] succeeded!
Connection to 10.20.40.50 5432 port [tcp/postgresql] succeeded!
```

Each line is one test. `-z` tells `nc` to connect and close without sending data, `-v` makes it report the result, and `-w 2` makes it give up after two seconds. `succeeded!` means the three-way handshake finished. The part in brackets is the service name `nc` found for the port in the system's list of well-known ports, the file `/etc/services`; 8443 isn't in that list, so it shows `*`. When a test fails later you'll see `timed out: Operation now in progress` instead: nothing answered within two seconds, and the words after the colon are just the system's generic message for a connection that was still waiting to finish.

Everything succeeds. A lab instrument, the lowest-trust device on the network, can reach both the portal's admin page and the research database. Only the first and last of these five flows have a business reason.

**Step 3: add a zone rule at the router.** This block creates `zones.nft`. It drops all forwarded traffic by default, allows replies to accepted connections, and allows staff and instruments to reach the portal's web page on port 80 and nothing else. The last line has no verdict: it only counts what falls through to the drop policy. In the sets, `flags interval` lets a set hold a whole range such as a /24, and `@staff` in a rule means "any address in the set named staff".

**Linux**

```bash
# Write zones.nft (up to EOF): the router's forward chain, drop by default, only staff and instruments to the portal's port 80
cat > zones.nft <<'EOF'
table inet northstar {
    set staff       { type ipv4_addr; flags interval; elements = { 10.20.30.0/24 } }
    set instruments { type ipv4_addr; flags interval; elements = { 10.20.60.0/24 } }

    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        ip saddr @staff ip daddr 10.20.40.10 tcp dport 80 counter accept
        ip saddr @instruments ip daddr 10.20.40.10 tcp dport 80 counter accept
        counter comment "everything else between zones"
    }
}
EOF
```

This block creates `step3.sh`, which loads the rules on the router, runs the same five tests and lists the chain with its counters, and runs it in a fresh lab:

**Linux**

```bash
# Write step3.sh: load the zone rules on the router, run the tests, list the chain with counters
cat > step3.sh <<'SH'
ip netns exec rtr nft -f zones.nft
bash tests.sh
ip netns exec rtr nft list chain inet northstar forward
SH
# Build the lab and run step 3
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash zt-lab.sh bash step3.sh'
```

```text
Connection to 10.20.40.10 80 port [tcp/http] succeeded!
nc: connect to 10.20.40.10 port 8443 (tcp) timed out: Operation now in progress
nc: connect to 10.20.40.50 port 5432 (tcp) timed out: Operation now in progress
Connection to 10.20.40.50 5432 port [tcp/postgresql] succeeded!
Connection to 10.20.40.50 5432 port [tcp/postgresql] succeeded!
table inet northstar {
	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		ip saddr @staff ip daddr 10.20.40.10 tcp dport 80 counter packets 1 bytes 60 accept
		ip saddr @instruments ip daddr 10.20.40.10 tcp dport 80 counter packets 0 bytes 0 accept
		counter packets 4 bytes 240 comment "everything else between zones"
	}
}
```

The instrument is now cut off from the admin page and the database: its connection attempts time out, because the router silently drops them. The counters confirm it. One packet matched the staff rule: the workstation's opening SYN. The rest of that connection was accepted by the `established` rule. The catch-all counted four packets: two blocked connections, each a SYN plus one retransmission before `nc` gave up. Why exactly one? When a SYN gets no answer, Linux resends it after 1 second, the standard starting retransmission timeout. The next resend comes 2 seconds or more after the first SYN, depending on the kernel version, and by then `nc -w 2` has given up.

But look at test 4. The backup server still reaches the database. `backup` and `db` are on the same subnet, so their packets cross the switch, and a plain switch never hands them to the router's forward chain, whatever rules you load there. (Linux is a special case: when its `br_netfilter` module is loaded, as it often is on machines that run Docker, bridged traffic also passes the forward hook. `zt-lab.sh` switches that off inside the lab so `br40` behaves like a real switch.) If an attacker takes over the backup server, the database is wide open.

**Step 4: microsegment the database.** Give the database its own host firewall that allows exactly one flow. This block creates `db.nft`. Its `iif "lo" accept` line accepts anything arriving on the loopback interface (`iif` means input interface), so the database can still talk to itself:

**Linux**

```bash
# Write db.nft (up to EOF): the database host's own input chain, only the portal to port 5432
cat > db.nft <<'EOF'
table inet dbhost {
    chain input {
        type filter hook input priority filter; policy drop;
        iif "lo" accept
        ct state established,related accept
        ip saddr 10.20.40.10 tcp dport 5432 counter accept
        counter comment "dropped by the database host"
    }
}
EOF
```

This block creates `step4.sh`, which loads the zone rules on the router as before, loads `db.nft` on the database itself, reruns the tests and lists the database's chain:

**Linux**

```bash
# Write step4.sh: load the zone rules on the router and db.nft on the database, run the tests, list the database's chain
cat > step4.sh <<'SH'
ip netns exec rtr nft -f zones.nft
ip netns exec db nft -f db.nft
bash tests.sh
ip netns exec db nft list chain inet dbhost input
SH
# Build the lab and run step 4
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash zt-lab.sh bash step4.sh'
```

```text
Connection to 10.20.40.10 80 port [tcp/http] succeeded!
nc: connect to 10.20.40.10 port 8443 (tcp) timed out: Operation now in progress
nc: connect to 10.20.40.50 port 5432 (tcp) timed out: Operation now in progress
nc: connect to 10.20.40.50 port 5432 (tcp) timed out: Operation now in progress
Connection to 10.20.40.50 5432 port [tcp/postgresql] succeeded!
table inet dbhost {
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state established,related accept
		ip saddr 10.20.40.10 tcp dport 5432 counter packets 1 bytes 60 accept
		counter packets 2 bytes 120 comment "dropped by the database host"
	}
}
```

Now only the two documented flows work. The database's own counters show the backup server's blocked attempt: a SYN and one retransmission. The instrument's attempt never got this far, because the router dropped it.

**Step 5: read the result as a defender.** The final state follows the policy: two allowed flows, three denied, and counters that prove each rule did its job. The two layers do different work. The router stops whole zones from reaching places they shouldn't. The host firewall protects one high-value server even from its neighbors. Neither replaces the other, and the test matrix is how you prove both.

Each step starts from a freshly built lab and runs the tests in the same order, so your counters should match the ones shown.

### Worked example: adding one rule from the command line

So far every rule came from a file. You can also add a single rule to a chain that's already loaded. The general form is:

```text
nft insert rule FAMILY TABLE CHAIN MATCH counter VERDICT
```

`FAMILY`, `TABLE` and `CHAIN` say where the rule goes. They are the names on the `table` and `chain` lines of the ruleset file: for `zones.nft`, that's `inet northstar forward`. The rest is the rule itself, written just as in a file: what to match, a counter, and `accept` or `drop`. `insert` puts the rule at the top of the chain. `nft add rule`, with the same words after it, puts it at the end.

Suppose the instrument at 10.20.60.20 starts behaving strangely, and IT wants it cut off at the router while they look. This block creates `one-rule.sh`. It loads the zone rules, tests the instrument's allowed flow to the portal, inserts one drop rule, and tests again:

**Linux**

```bash
# Write one-rule.sh: load the zone rules, test the instrument, insert one drop rule at the top, test again, list the chain
cat > one-rule.sh <<'SH'
exec 2>&1
ip netns exec rtr nft -f zones.nft
echo "before:"; ip netns exec instr nc -zv -w 2 10.20.40.10 80
ip netns exec rtr nft insert rule inet northstar forward ip saddr 10.20.60.20 counter drop
echo "after:"; ip netns exec instr nc -zv -w 2 10.20.40.10 80
ip netns exec rtr nft list chain inet northstar forward
SH
# Build the lab and run one-rule.sh
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash zt-lab.sh bash one-rule.sh'
```

```text
before:
Connection to 10.20.40.10 80 port [tcp/http] succeeded!
after:
nc: connect to 10.20.40.10 port 80 (tcp) timed out: Operation now in progress
table inet northstar {
	chain forward {
		type filter hook forward priority filter; policy drop;
		ip saddr 10.20.60.20 counter packets 2 bytes 120 drop
		ct state established,related accept
		ip saddr @staff ip daddr 10.20.40.10 tcp dport 80 counter packets 0 bytes 0 accept
		ip saddr @instruments ip daddr 10.20.40.10 tcp dport 80 counter packets 1 bytes 60 accept
		counter packets 0 bytes 0 comment "everything else between zones"
	}
}
```

Read the inserted command from left to right. `ip netns exec rtr` runs it on the router, `nft insert rule` adds one rule at the top, `inet northstar forward` names the chain, and `ip saddr 10.20.60.20 counter drop` is the rule. In the listing it comes first, and its 2 packets are the blocked SYN and its retransmission. The 1 packet on the `@instruments` rule is from the test before the change.

Position matters here. With `add`, the drop rule would sit at the bottom, below the `@instruments` rule. That rule would accept the instrument's traffic first, and the block would do nothing.

The top is the right place for this rule because it is a block: above the `established` line it also stops connections that are already open. A new *allow* rule belongs lower, below `established` and above the catch-all. `nft add rule` can do that when you name a line to follow, counting from 0. In the database's chain, `established` is rule 1, so an allow rule starts `nft add rule inet dbhost input index 1`.

### Check your understanding

1. Explain to a manager why one compromised laptop is a bigger problem on a flat network than on a segmented one.
2. A colleague is surprised that the backup server still reached the database after the zone rule loaded. Explain why the router couldn't block it and what finally did.
3. A colleague sees 4 packets on the catch-all counter for only 2 blocked connections. Explain where the extra packets came from.

## Zero trust and explicit decisions

### The problem

Segmentation still trusts location. Inside a zone, or once a connection is allowed into it, the old model says "you're on the inside, so you're probably fine." The Target attackers were "inside" the moment they used a vendor's valid login. Remote work, cloud services and contractors have made "inside" a weaker signal every year: the researcher on a cafe's Wi-Fi is legitimate, and the stolen account on the office network isn't.

Zero trust starts from the opposite assumption: the network may already be compromised, so where a request comes from proves nothing by itself.

### What NIST means by zero trust

The U.S. National Institute of Standards and Technology defines it in NIST Special Publication 800-207, *Zero Trust Architecture* (August 2020). **Zero trust** is a set of ideas for making access decisions as precise as possible: each request gets a least-privilege decision, made on the assumption that the network is already compromised. A **zero trust architecture (ZTA)** is an organization's plan for applying those ideas to its systems, workflows and access policies. The publication's central statement is that there is no implicit trust granted to assets or user accounts based solely on their physical or network location.

SP 800-207 lists seven tenets. In short:

1. All data sources and computing services are resources to protect.
2. All communication is secured, wherever it happens. The internal network gets no special treatment.
3. Access to each resource is granted per session, with the least privilege needed.
4. Access is decided by dynamic policy using the requester's identity, the device's state and other attributes.
5. The organization monitors the health and security of every asset it owns or uses, and trusts none of them by default.
6. Authentication and authorization are dynamic and strictly enforced before access is allowed.
7. The organization collects information about its assets, network and requests, and uses it to improve its security.

### Who decides, and who enforces

SP 800-207 separates deciding from enforcing. The **policy decision point (PDP)** decides whether a specific request is allowed. NIST splits it into a policy engine, which makes and logs the decision, and a policy administrator, which sets up or tears down the connection that the decision allows. The **policy enforcement point (PEP)** sits in the path between the user and the resource. It opens, monitors and closes the connection as the PDP instructs, and nothing reaches the resource except through it.

Everything behind the PEP is an **implicit trust zone**: an area where everything is trusted to the level of the last check. Zero trust tries to make that zone as small as possible, ideally just the resource itself. That's why microsegmentation and zero trust fit together: the host firewall on `db` in the worked example is a tiny PEP with a trust zone of one server. NIST is explicit that an organization's whole private network is *not* an implicit trust zone.

The picture shows one request passing through those components: the enforcement point asks, the decision point decides from the signals listed next, and only an allowed session reaches the resource.

![A zero trust access decision. A user on a device sends a request to the portal. It reaches the policy enforcement point, the gateway in the path, which asks the policy decision point. The policy engine weighs the identity, device and context signals and logs its decision; the policy administrator tells the enforcement point to open or refuse the session. Only an allowed session reaches the resource, and the implicit trust zone behind the enforcement point is as small as possible.](assets/06-05-zero-trust-decision.svg)

### Signals, not locations

A PDP decides from signals. The common ones are:

- **Identity:** who is asking, and how strongly they proved it (passwords and multi-factor authentication are covered in Module 10).
- **Device:** whether the device is known to the organization, patched and running its security software.
- **Context:** the resource requested, the time, the location and whether the behavior is normal for this person.

The U.S. Cybersecurity and Infrastructure Security Agency (CISA) organizes zero trust work in its Zero Trust Maturity Model, version 2.0 (April 2023). It has five pillars: Identity, Devices, Networks, Applications and Workloads, and Data. Three cross-cutting capabilities apply to all of them: Visibility and Analytics, Automation and Orchestration, and Governance. Each pillar moves through four maturity stages: Traditional, Initial, Advanced and Optimal. The model is a roadmap, not a checklist you finish.

Zero trust is not a product. SP 800-207 says zero trust "is not a single architecture but a set of guiding principles for workflow, system design and operations." Vendors sell components that can act as a PDP or PEP, but zero trust is a design approach you apply to your own resources, one at a time, starting with the most valuable. NIST's practice guide SP 1800-35, *Implementing a Zero Trust Architecture*, finalized in June 2025, shows this in practice: NIST and 24 industry collaborators built 19 different example implementations of the same principles. Zero trust doesn't make segmentation obsolete: segmentation is one of the ways a ZTA limits trust zones.

### Worked example: four requests to the portal

Northstar's IT lead wants the research portal behind a zero trust gateway. The gateway is the PEP; it asks the policy engine about every new session. The policy for the portal is:

- the user is a Northstar researcher who signed in with multi-factor authentication within the last 8 hours
- the device is enrolled with IT and its security checks passed
- admin pages require the IT group, and only from an enrolled device

Here are four requests, each reasoned through.

**Request 1: Dana, a researcher, on her enrolled laptop at home, opens the portal at 10:15.** Identity: researcher, signed in with multi-factor authentication at 08:40. Device: enrolled, checks passed. Context: normal page, normal hours. **Allow**, for this session only. Notice that being at home, outside the office network, cost her nothing.

**Request 2: the same account, from an unknown device in another country, three minutes later.** Identity: the password was right. Device: not enrolled. Context: Dana can't be in two places three minutes apart. **Deny**, and alert the security team. Under a location-based model, a stolen password and a VPN connection might have been enough.

**Request 3: an office workstation on the staff network, not enrolled with IT, opens the portal's admin page.** Identity: a researcher, not in the IT group. Device: unknown. **Deny**. Under the old model, "it's on the office network" would have been the main thing in its favor; here it counts for nothing.

**Request 4: the lab instrument at 10.20.60.20 uploads results to the portal's web page.** Identity: the instrument has its own service identity and certificate, a signed digital ID that proves which device it is (Module 9 covers certificates). Device: known asset, but it can't run the security checks. **Allow only the upload path**, nothing else, and log every session. The policy is narrowed, not abandoned, for a device that can't meet the standard. That's a decision someone has to own and record.

Every decision named its signals. That's the practical meaning of "explicit": you can say why access was granted, and the PDP's log says it too. SP 800-207 says the policy engine makes and logs every decision, approved or denied. A useful log entry holds the time, the account, the device, the resource asked for, the decision and the signals behind it. For request 2 it would record Dana's account, the unenrolled device, the portal, a deny, and the reason: a sign-in from another country three minutes after one from her home. When someone later asks why a session was refused or allowed, that entry is the answer.

### Check your understanding

4. Explain to a colleague how one sentence in NIST SP 800-207 rejects the old "trusted inside the network" model, quoting it.
5. In the worked example in the previous section, which component acted like a policy enforcement point for the database, and how big was its implicit trust zone?
6. A vendor promises its product "makes you zero trust." Explain to your manager why that claim doesn't hold up.

## Common mistakes

**Segmenting by subnet and assuming hosts inside are protected from each other.** Traffic between two hosts on the same subnet goes through the switch, not through the router's firewall, as the backup server showed. Protect high-value hosts with their own firewall rules, or put them in their own segment.

**Adding allow rules without writing down why.** Rules without a recorded reason pile up, because no one dares remove them. Every allowed flow should name a source, a destination, a port and a business reason someone can check.

**Writing the policy and never testing it.** A ruleset that loads without errors can still allow the wrong traffic. Keep a test matrix of allowed and denied flows, and rerun it after every change. The counters tell you which rule each test actually hit.

**Putting a new rule in the wrong place.** Rules run in order. A new allow rule inserted above the `established` rule matches every later packet of its connection, so its counter counts packets and not connections. Put a new allow rule below the `established` rule. Try it breaks this rule once, on purpose. Read the whole chain after every change.

**Treating zero trust as a purchase or a switch you flip.** Zero trust is an approach applied resource by resource, with policies, signals and logs. Buying a gateway without deciding what it should allow, and for whom, gives you a new product and the old trust problem.

## Try it

This exercise takes about 20 minutes, in `~/m6lab/zero-trust`, where the worked example created `zt-lab.sh` and `db.nft`.

Northstar's backup server, 10.20.40.60, now needs nightly access to the database on port 5432. Nothing else changes.

Start from this exact state: a freshly built lab with only `db.nft` loaded on `db`. Don't load `zones.nft` on the router this time. The `unshare` line builds a fresh lab every time, so the counters start at zero.

Work through the parts in order. Write and predict before you run anything, and look at the reference run only in Part 5.

**Part 1: Write the rule.**

Purpose: add one documented flow to a host firewall with `nft`, and see what its place in the chain does to its counter.

Do: Write the single `nft` command, run on the `db` host, that adds an accept rule for the backup server (10.20.40.60) to TCP port 5432, at the top of the database's `input` chain. The top is on purpose, to show you what that place does to the counter; in real use an allow rule goes below the `established` rule. Start from the portal's rule in `db.nft` and the form of the command in "Worked example: adding one rule from the command line". Save your command as a one-line file, `my-rule.sh`, with a here-document like the worked example's: type `cat > my-rule.sh <<'SH'` and press Enter, type your command on one line and press Enter, then type `SH` on its own line and press Enter. Then show the file:

**Linux**

```bash
# Print the rule you wrote
cat my-rule.sh
```

Expected: one line that starts `ip netns exec db nft` and holds your rule. Try it answer 1, near the end of the page, has a correct version; look at it after Part 3.

If it differs: if the prompt shows `>` and waits, you haven't typed the closing `SH` on a line of its own yet; type it and press Enter. If the file holds the wrong text, repeat the steps: `>` replaces the whole file.

**Part 2: Predict.**

Purpose: decide what the policy should do before the tests tell you.

Do: Write down the result you expect, succeeded or timed out, for three tests: backup to the database, portal to the database, and the workstation to the database. Then write the packet count you expect on each counter in the database's chain: your new rule, the portal's rule and the catch-all. Think about where your rule sits compared with the `ct state established,related accept` line.

Expected: three results and three numbers on paper. Try it answers 2 and 3 have them; don't look yet.

If it differs: if you can't decide about the workstation, ask what's in its path this time. `zones.nft` isn't loaded on the router.

**Part 3: Run your rule and explain every counter.**

Purpose: prove the change with a test matrix and counters, as the worked example did.

Do: This block creates `my-try.sh` and runs it in a fresh lab with the same `unshare` line as the worked example. The script loads `db.nft` on `db`, runs your `my-rule.sh`, runs the three tests with a label before each, and lists the database's chain. `echo` prints its words as a label, and `;` runs the next command on the same line after it.

**Linux**

```bash
# Write my-try.sh: load db.nft, add your rule, test backup, portal and ws to the database, list the chain
cat > my-try.sh <<'SH'
exec 2>&1
ip netns exec db nft -f db.nft
bash my-rule.sh
echo "backup to db:"; ip netns exec backup nc -zv -w 2 10.20.40.50 5432
echo "portal to db:"; ip netns exec portal nc -zv -w 2 10.20.40.50 5432
echo "ws to db:"; ip netns exec ws nc -zv -w 2 10.20.40.50 5432
ip netns exec db nft list chain inet dbhost input
SH
# Build the lab and test your rule
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash zt-lab.sh bash my-try.sh'
```

Now write one sentence for each counter in the chain saying which packets it counted.

Expected: backup and portal succeed, the workstation times out, and the chain lists your rule first with its own counter. Compare your results, counters and sentences with your predictions and with Try it answers 2 and 3.

If it differs: if `nft` prints an error, the problem is in your command: fix `my-rule.sh` as in Part 1 and run the `unshare` line again. If backup times out, your rule didn't load or doesn't match: check the address 10.20.40.60, `tcp dport 5432` and `accept`. If your rule shows up last in the chain and its counter is 1, you used `add`, which puts a rule at the end.

**Part 4: Write the change record.**

Purpose: give the new flow a reason someone can check, so it doesn't become a rule no one dares remove.

Do: Write one sentence for the change record that names the source, the destination, the protocol and port, the reason, the owner and the date.

Expected: a sentence like the one in Try it answer 4.

If it differs: if yours leaves out one of those six items, add it.

**Part 5: Compare with the reference run.**

Purpose: check your run against a known-good one, line by line.

Do: This block runs one answer in the same starting state:

**Linux**

```bash
# Write try-ref.sh: the same test with the reference rule, inserted at the top of the chain (nft insert)
cat > try-ref.sh <<'SH'
exec 2>&1
ip netns exec db nft -f db.nft
ip netns exec db nft insert rule inet dbhost input ip saddr 10.20.40.60 tcp dport 5432 counter accept
echo "backup to db:"; ip netns exec backup nc -zv -w 2 10.20.40.50 5432
echo "portal to db:"; ip netns exec portal nc -zv -w 2 10.20.40.50 5432
echo "ws to db:"; ip netns exec ws nc -zv -w 2 10.20.40.50 5432
ip netns exec db nft list chain inet dbhost input
SH
# Build the lab and test the reference rule
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash zt-lab.sh bash try-ref.sh'
```

```text
backup to db:
Connection to 10.20.40.50 5432 port [tcp/postgresql] succeeded!
portal to db:
Connection to 10.20.40.50 5432 port [tcp/postgresql] succeeded!
ws to db:
nc: connect to 10.20.40.50 port 5432 (tcp) timed out: Operation now in progress
table inet dbhost {
	chain input {
		type filter hook input priority filter; policy drop;
		ip saddr 10.20.40.60 tcp dport 5432 counter packets 4 bytes 216 accept
		iif "lo" accept
		ct state established,related accept
		ip saddr 10.20.40.10 tcp dport 5432 counter packets 1 bytes 60 accept
		counter packets 2 bytes 120 comment "dropped by the database host"
	}
}
```

Because `zones.nft` wasn't loaded, the router forwarded the workstation's attempt and the database host dropped it.

Expected: if your command matches Try it answer 1, your Part 3 output matches this one line for line, counters included. Look first at the order of the rules in the chain, then at each `packets` number.

If it differs: compare the two chain listings rule by rule; a rule in a different position explains most counter differences. Try it answer 5 explains what the reference counters show.

**Part 6: Decide a zero trust request.**

Purpose: practice deciding an access request from signals, and naming who decides and who enforces.

Do: Use the portal policy from "Worked example: four requests to the portal". Decide this fifth request and write down the decision, each signal you used, which component decides and which enforces. Request 5: a member of the IT group signed in with multi-factor authentication at 07:50. At 11:00 she opens the portal's admin page from her enrolled laptop, at her desk on the office network, but this morning's device check failed because the laptop's security software is turned off.

Expected: a decision, the three kinds of signal, and the PDP and PEP named. Compare with Try it answer 6.

If it differs: if you allowed it because she's in the IT group and in the office, reread the policy's second bullet: the device checks apply to every request, and the office network earns nothing.

## Summary

- A flat network lets one compromised host reach everything; segmentation limits how far a compromise can spread.
- Group hosts into security zones by trust and function, deny by default between zones, and allow only documented flows.
- A router's firewall only sees traffic between subnets. Hosts on the same subnet need host firewalls or microsegmentation.
- Prove a policy with a test matrix of allowed and denied flows, and use counters to see which rule each test hit.
- Zero trust, as NIST SP 800-207 defines it, grants no implicit trust based on network location and decides access per session.
- A policy decision point decides and a policy enforcement point enforces; zero trust shrinks the implicit trust zone behind each enforcement point.
- Decisions use identity, device and context signals, and a good decision can say which signals it used.
- Zero trust is an approach applied resource by resource, not a product.

### Key terms

- **Flat network:** A network where every host can reach every other host because nothing between them filters traffic.
- **Security zone:** A group of hosts that share the same trust level and job, and so the same rules.
- **Microsegmentation:** Applying network policy to individual hosts or workloads, not just to whole subnets.
- **Zero trust:** A set of ideas for deciding each access request with least privilege, assuming the network is already compromised and granting nothing for location alone.
- **Zero trust architecture (ZTA):** An organization's plan for applying zero trust to its systems, workflows and access policies.
- **Policy decision point (PDP):** The component that decides whether a specific access request is allowed.
- **Policy enforcement point (PEP):** The component in the path to a resource that opens, monitors and closes connections as the PDP decides.
- **Implicit trust zone:** The area behind an enforcement point where everything is trusted to the level of the last check.

## Check your answers

1. **Because nothing limits where it can go.** In a flat network the laptop can reach every server directly, so one compromise can become all of them. In a segmented network, the rules between zones restrict it to the few flows its zone is allowed.
2. **The traffic never crossed the router.** The backup server and the database share a subnet, so their packets went through the switch and never reached the router's forward chain (the lab switches off `br_netfilter`'s bridge filtering so the switch behaves like a real one). The database's own host firewall stopped it, by allowing only the portal's address on port 5432.
3. **From retransmissions.** Each blocked connection sent a SYN, got no answer, and sent the SYN again after Linux's 1-second retransmission timeout. The next resend would have come no sooner than 2 seconds in, when `nc` gave up. Two connections times two SYNs is four packets.
4. **"There is no implicit trust granted to assets or user accounts based solely on their physical or network location."** Being on the internal network earns nothing by itself; every request has to be decided.
5. **The database's host firewall (`db.nft`).** Every connection to the database passed through it, and it allowed only one flow. Its implicit trust zone was one server: the database itself.
6. **Zero trust isn't a product.** It's an approach applied resource by resource, with policies, signals and logs. A product can provide a PDP or PEP, but someone still has to decide what each resource allows and for whom.

**Try it answers.**

1. `ip netns exec db nft insert rule inet dbhost input ip saddr 10.20.40.60 tcp dport 5432 counter accept`. The word `insert` puts the rule at the top of the chain; `add` would put it at the end.
2. Backup succeeds (the new rule), portal succeeds (its existing rule), and the workstation times out (no rule allows it, so the drop policy applies).
3. The new rule shows 4 packets: because it sits above the `established` rule, it matched every packet the backup server sent in its short connection, not just the opening SYN. The portal rule shows 1 packet, the SYN; the rest of that connection matched `established`. The catch-all shows 2 packets, the workstation's SYN and its retransmission. In real use, put a new allow rule *below* the `established` rule (`nft add rule inet dbhost input index 1 ...`), so its counter counts connections opened rather than packets. This part used the top only to show the difference.
4. A good answer names the source, destination, port and reason, for example: "Allow backup (10.20.40.60) to db (10.20.40.50) on TCP 5432 for the nightly database backup; owner: IT lead; added 2026-10-30."
5. Read the reference chain from the top. The new rule is first and shows 4 packets and 216 bytes: the backup server's whole short connection, its 60-byte SYN and three smaller packets. The portal's rule shows 1 packet of 60 bytes, its SYN. The catch-all shows 2 packets of 120 bytes, the workstation's two SYNs. If your run shows your rule at the bottom with 1 packet and a bigger catch-all count, you used `add`: the catch-all counted the backup server's SYN on its way down before your rule accepted it.
6. **Deny.** Identity: an IT group member with a recent multi-factor sign-in, which the admin page needs. Device: enrolled, but its security checks failed, and the policy requires checks that passed. Context: the office network counts for nothing in a zero trust decision. The policy engine, part of the PDP, makes and logs the decision with these signals; the gateway, the PEP, refuses the session. Once the security software is back on and the device passes its checks, a new request can be allowed.

## Sources and further reading

Sources and facts checked as of November 12, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- NIST, [SP 800-207: Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final) (August 2020): definitions of zero trust and ZTA, the seven tenets (section 2.1), implicit trust zones, the policy engine, policy administrator and policy enforcement point (section 3), microsegmentation (section 3.1.2), and the statement that zero trust is not a single architecture (section 1).
- CISA, [CISA Releases Updated Zero Trust Maturity Model](https://www.cisa.gov/news-events/news/cisa-releases-updated-zero-trust-maturity-model): the release of version 2 and its new Initial stage. CISA, [Zero Trust Maturity Model, Version 2.0](https://www.cisa.gov/sites/default/files/2023-04/CISA_Zero_Trust_Maturity_Model_Version_2_508c.pdf) (April 2023): the five pillars, the three cross-cutting capabilities and the four stages, Traditional, Initial, Advanced and Optimal.
- NIST, [SP 1800-35: Implementing a Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/1800/35/final) (June 2025): the practice guide and its 19 example implementations.
- U.S. Senate Committee on Commerce, Science, and Transportation, majority staff report, [A "Kill Chain" Analysis of the 2013 Target Data Breach](https://www.commerce.senate.gov/services/files/24d3c229-4f2f-405d-b8db-a3a67f183883) (March 26, 2014).
- U.S. Government Accountability Office, [GAO-18-559](https://www.gao.gov/products/gao-18-559) (August 2018): the four factors from Equifax's review, including "segmenting of access to databases," and the databases that were not isolated from each other.
- Linux kernel documentation, [Ethernet Bridging](https://docs.kernel.org/networking/bridge.html): `br_netfilter` as a legacy feature that is scheduled for removal and not available in user namespaces. A November 17, 2026 check on WSL2's 6.18 kernel found otherwise inside an `unshare -r` lab: with `bridge-nf-call-iptables` set to 1, a `policy drop` forward chain dropped pings between two hosts on one bridge, and with 0 they passed, which is why `zt-lab.sh` switches it off.
- Linux kernel documentation, [IP Sysctl](https://docs.kernel.org/networking/ip-sysctl.html): `tcp_syn_retries` and `tcp_syn_linear_timeouts`, the SYN retransmission timing.
- IETF, [RFC 6298: Computing TCP's Retransmission Timer](https://www.rfc-editor.org/rfc/rfc6298): the 1-second starting retransmission timeout and doubling on each timeout.
- Ubuntu manuals, [nft(8)](https://manpages.ubuntu.com/manpages/noble/man8/nft.8.html) for Ubuntu 24.04: `add` appends a rule to the chain and `insert` puts it at the beginning.
- nftables project, [nftables wiki](https://wiki.nftables.org/wiki-nftables/index.php/Main_Page): sets, counters and rule insertion.
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html) and [user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html): the rootless labs.

---

Previous: [Wireless security](06-04_wireless-security.md) (Lesson 6.4)

[Module 6 overview](00_Module_overview.md)

Next: [Intrusion detection and prevention](06-06_ids-ips.md) (Lesson 6.6)

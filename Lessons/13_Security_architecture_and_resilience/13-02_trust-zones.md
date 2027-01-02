# Lesson 13.2: Trust zones and management paths

Module 13: Security architecture and resilience · about 110 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

On June 13, 2023, CISA issued Binding Operational Directive 23-02. It ordered U.S. federal civilian agencies to take the networked management interfaces (the admin pages and ports) of specific devices off the public internet, or to put them behind zero trust access control enforced by a policy enforcement point separate from the interface itself, within 14 days of finding one or being told about one by CISA. The devices are routers, switches, firewalls, VPN concentrators, proxies, load balancers, and server management controllers such as iLO and iDRAC. The reason is simple: the interface that configures a device controls everything that device does. An attacker who reaches it doesn't need to break the traffic it carries; they can change the rules.

The guidance hasn't softened since. In December 2024, CISA, NSA and partner agencies published hardening guidance for communications infrastructure telling network owners to use an out-of-band management network that is physically separate from the operational network, and to make sure devices can only be managed from it.

[Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1) tied Northstar's design to business requirements and owners. This lesson draws the map: which parts of the network trust which others, how administrators reach servers without opening a path for everyone else, and how identity, device health and remote access fit together so that the map still means something when people work from anywhere.

## Before you start

This lesson builds on these:

- Security zones, the PEP and PDP, implicit trust zones and microsegmentation, from [Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5). You built a zone firewall and a test there; this lesson designs the zones and the admin path.
- Segmentation and VLANs, from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3), and default-deny forwarding rules in nftables, from [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1).
- Jump hosts, from [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4), and remote-access VPNs and VPN gateways, from [VPNs and tunnels](../06_Network_defenses/06-03_vpns.md) (Lesson 6.3).
- Control plane and data plane, from [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5).
- Identity providers and SSO, from [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5); phishing-resistant MFA, from [Passwords, MFA and passkeys](../10_Identity_and_access/10-02_authentication.md) (Lesson 10.2); conditional access and just-in-time access, from [Privileged and conditional access](../10_Identity_and_access/10-07_privileged-access.md) (Lesson 10.7); and privileged access workstations (PAWs) and the administrative tier model, from [Service accounts and administrative tiers](../11_Enterprise_directories/11-04_service-accounts.md) (Lesson 11.4).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The zone lab runs without `sudo` in WSL2 and uses `ip`, `nc` and `python3`, which WSL2 Ubuntu already has. The Ubuntu 24.04 desktop lab guest blocks the lab by default; the worked example shows what to do there. Try it uses `jq`; a fresh WSL2 Ubuntu may not have it, so if `jq --version` says the command isn't found, install it once with the command below (this one step needs `sudo`). The outputs shown here were captured in WSL2 Ubuntu 24.04 (iproute2, OpenBSD netcat, Python 3.12.3) in November 2026.
- nftables (`nft`), for the zone policy the lab loads on its router. WSL2 Ubuntu 24.04 doesn't ship it, so install it once with the second command below (this also needs `sudo`). It adds three packages, enables nothing at boot, and the labs load rules only inside private namespaces, never on the real host.

This changes your system (it installs a package): run it in WSL2 or the lab guest only.

**Linux**
```
# Install jq
sudo apt install jq
```

This also changes your system: run it in WSL2 or the lab guest only.

**Linux**
```
# Install nftables
sudo apt install nftables
```

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4): SSH is an encrypted way to log in to a remote computer and run commands, normally on TCP port 22. A jump host is one hardened server that administrators must go through to reach the others.
- [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1): In an nftables rule, `ip saddr` is the source address, `ip daddr` the destination address and `tcp dport` the destination port. Rules are checked from the top, and the first one that accepts or drops a packet decides.
- [Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5): A security zone is a group of hosts with the same trust level and the same job. A rule between zones names a flow that may cross, such as staff to the portal on one port. Everything else is denied.
- [Passwords, MFA and passkeys](../10_Identity_and_access/10-02_authentication.md) (Lesson 10.2): MFA asks for two different types of proof. A fake site can pass on a typed code, and a tired user may approve a push prompt. A passkey is phishing-resistant: it signs only for the real site.
- [Privileged and conditional access](../10_Identity_and_access/10-07_privileged-access.md) (Lesson 10.7): Standing access is held all the time. Just-in-time access is granted for one task and expires by itself. Conditional access checks each request against signals such as device, network and risk, then allows, blocks or asks for more proof.

## What you'll be able to do

- Group systems into trust zones and write down which flows between zones are allowed and why.
- Design a management path that keeps administration separate from ordinary traffic, using a PAW, a jump host and a management zone.
- Prove a zone design with a test matrix of allowed and denied flows, and use firewall counters as evidence.
- Explain how a central identity provider, managed devices, and remote access (VPN or ZTNA) fit together in an access architecture.
- Review a list of access paths against architecture rules and name what each failing path needs.

## Trust zones and management paths

### The problem

In [Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5) you split a flat network into zones and wrote rules between them. That answers *how* to enforce a boundary. The architect's harder question is *where* the boundaries go and what crosses them. Get that wrong and the rules are precise but pointless: the firewall carefully separates staff from servers, and then lets every workstation SSH to every server "so IT can work from their desk."

### Trust zones

A **trust zone** is a part of a system in which all components are trusted to the same level and treated the same way by policy, separated from other zones by a boundary where traffic is checked. It's the architect's version of the security zone from [Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5): the security zone is the group of hosts on the network; the trust zone is the design decision about how much those hosts are trusted and what may cross into and out of them. Every trust boundary you drew on the portal's data-flow diagram in Module 12 sits between two trust zones.

Zones are usually defined by two things: what the systems do and how bad it would be if they were compromised. Northstar's design uses five:

| Zone | Example host | Address range | Trust | Who may connect in |
| --- | --- | --- | --- | --- |
| Outside | a researcher at home | 203.0.113.0/24 (example) | none | nobody |
| Staff | workstations, laptops | 10.20.30.0/24 | low to medium | nobody from other zones |
| Servers | portal, database | 10.20.40.0/24 | high | portal web from staff and outside; SSH only from the jump host |
| Admin | privileged access workstations | 10.20.80.0/24 | high | nobody |
| Management | jump host | 10.20.90.0/24 | highest | SSH only from the admin zone |

The picture shows the five zones and the only flows the design allows between them.

![Northstar's five trust zones and the flows the zone policy allows. The portal's web port, TCP 443, is open from outside and from staff. Administrators go from a PAW in the admin zone to the jump host in the management zone, then from the jump host to the servers, on SSH port 22, one way only. Staff SSH to the management zone and the PAW going straight to the servers are denied, and servers can't connect back into management.](assets/13-02-zones-mgmt-path.svg)

Two design rules make the table work. First, connections are allowed *into* a more trusted zone only for a documented reason (a business requirement from [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1)), and the reason is written next to the rule. Second, a more trusted zone should never depend on a less trusted one: if the jump host must call a staff workstation to work, compromising that workstation compromises the jump host.

### The management path

Every system is used through two kinds of traffic. Users send ordinary requests (web pages, file uploads). Administrators send commands that change how the system behaves (SSH sessions, admin consoles, configuration APIs, hypervisor and storage consoles, server baseboard controllers such as iLO or iDRAC). The **management plane** is that second kind: the interfaces and traffic used to configure, monitor and control systems, as opposed to the data plane that carries users' traffic and the control plane that makes routing decisions, both from [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5).

The management plane is the most valuable target on any network, for the reason in BOD 23-02. So a sound design gives it its own path:

1. Administrators start from a **PAW**, a dedicated, locked-down device used only for administration, in its own admin zone.
2. The PAW can reach only the **jump host**, in the management zone, using phishing-resistant MFA and just-in-time approval from [Privileged and conditional access](../10_Identity_and_access/10-07_privileged-access.md) (Lesson 10.7).
3. Only the jump host can reach the servers' management ports. Sessions through it are logged or recorded.
4. Nothing in the server zone can connect back into the management zone.

**Out-of-band management** goes one step further: management traffic travels over a separate network (separate switches, cabling or even a cellular link) instead of sharing the network it manages. NSA's 2020 guidance on out-of-band network management says this isolation stops compromised user devices or malicious network traffic from affecting network operations. It describes two ways to build it: a physically separate management network, with a dedicated interface on every device (the most secure), or virtual separation that shares the operational network's physical links (less secure). A physically separate network also keeps working when the production network is broken, which matters in [Availability and graceful degradation](13-04_availability.md) (Lesson 13.4). Many organizations can't afford fully separate hardware for everything; a dedicated management zone with its own firewall rules, like Northstar's, is the common middle ground ("in-band, but segmented"). It shares the production switches and links, so it's closer to NSA's weaker, virtual form than to a physically separate network.

### Worked example: building and proving the zones

Build Northstar's five zones as a lab. As in Module 6, each zone is a network namespace with one host, joined by a router namespace, and `nc` listeners stand in for real services (port 443 for the portal, port 22 for SSH). In WSL2 nothing here needs `sudo`, and nothing outside the lab's own namespaces changes.

The test matrix is a plain text file: one line per flow, with the source host, destination, port, what the design expects and why. The `matrix.sh` script tries each connection with a two-second timeout and compares the result with the expectation. The lab script, `mgmt-lab.sh`, builds the zones, starts the listeners, runs the command you give it inside the lab, then stops the listeners. It contains its own `EOF` marker, so it is written with a different one, `LAB`. This block makes the lesson folder and creates the three files:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m13lab/trust-zones && cd ~/m13lab/trust-zones
# Write mgmt-lab.sh: builds a router and five zones, one host each, starts stand-in services, runs the command it is given
cat > mgmt-lab.sh <<'LAB'
#!/bin/bash
# Build Northstar's zone lab: one router, five zones, one host in each (teaching lab),
# run the command given as arguments inside it, then stop the stand-in services.
# Run it inside unshare -rnm, as the lesson shows: the lab disappears when that ends.
ip netns add rtr
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
# zone   host    host address     router address
while read zone host addr gw; do
  ip netns add $host
  ip link add r-$zone netns rtr type veth peer name eth0 netns $host
  ip -n rtr addr add $gw/24 dev r-$zone; ip -n rtr link set r-$zone up
  ip -n $host addr add $addr/24 dev eth0; ip -n $host link set eth0 up
  ip -n $host link set lo up; ip -n $host route add default via $gw
done <<'EOF'
outside  ext     203.0.113.7    203.0.113.1
staff    ws      10.20.30.70    10.20.30.1
servers  portal  10.20.40.10    10.20.40.1
admin    paw     10.20.80.20    10.20.80.1
mgmt     jump    10.20.90.10    10.20.90.1
EOF
# stand-in services: the portal's web port and SSH, and the jump host's SSH
ip netns exec portal nc -lk 10.20.40.10 443 >/dev/null 2>&1 &
ip netns exec portal nc -lk 10.20.40.10 22 >/dev/null 2>&1 &
ip netns exec jump nc -lk 10.20.90.10 22 >/dev/null 2>&1 &
sleep 1
echo "zones ready: outside, staff, servers, admin, mgmt"
"$@"
kill $(jobs -p) 2>/dev/null
LAB
# Write matrix.sh: tests every flow in a matrix file with nc and prints PASS or FAIL against the expected result
cat > matrix.sh <<'EOF'
#!/bin/bash
# Test every flow in a matrix file and compare with what the design expects.
# Usage, inside the lab: ./matrix.sh flows.txt
pass=0; fail=0
while read src dst port expect why; do
  case $src in ''|'#'*) continue ;; esac
  if ip netns exec $src nc -z -w 2 $dst $port 2>/dev/null; then got=allow; else got=deny; fi
  if [ $got = $expect ]; then r=PASS; pass=$((pass+1)); else r=FAIL; fail=$((fail+1)); fi
  printf '%-4s %-6s -> %-11s %-3s expect %-5s got %-5s %s\n' $r $src $dst $port $expect $got "$why"
done < "$1"
echo "passed $pass, failed $fail"
EOF
# Write flows.txt: the flow matrix, one line per source, destination, port, expected result and reason
cat > flows.txt <<'EOF'
# src  dst          port expect why
ext    10.20.40.10  443  allow  researchers reach the portal from outside
ws     10.20.40.10  443  allow  staff use the portal
ext    10.20.40.10  22   deny   no administration from the internet
ws     10.20.40.10  22   deny   no administration from an ordinary workstation
ws     10.20.90.10  22   deny   workstations can't reach the management zone
paw    10.20.90.10  22   allow  administrators start at the jump host
paw    10.20.40.10  22   deny   the PAW must go through the jump host
jump   10.20.40.10  22   allow  the jump host manages servers
portal 10.20.90.10  22   deny   a server can't connect back into management
EOF
# Make matrix.sh executable
chmod +x matrix.sh
```

What the two scripts do:

- `ip netns add rtr` creates a named network namespace for the router, and `sysctl -qw net.ipv4.ip_forward=1` turns on IP forwarding inside it (`-w` writes the setting, `-q` keeps it quiet), so it passes packets between zones.
- The `while read` loop reads the five lines between `<<'EOF'` and `EOF`, one zone per line, into four variables. For each zone, `ip link add ... type veth peer name eth0` makes a veth pair: a virtual network cable with two ends. One end goes into the router as `r-` plus the zone name (`r-staff`, for example), the other into the zone's host as `eth0`. `ip -n NAME` runs `ip` inside that namespace; the next lines give each end its address, bring the links up and point the host's default route at the router.
- `nc -lk ADDRESS PORT` listens on a port (`-l`) and keeps listening after each test connection closes (`-k`). `>/dev/null 2>&1` throws its output away and `&` runs it in the background. `sleep 1` gives the listeners a moment to start before any test.
- `"$@"` runs the command you gave the script, with its arguments unchanged. Afterward `kill $(jobs -p)` stops the background listeners.
- In `matrix.sh`, `read src dst port expect why` splits each line into five fields; the last, `why`, gets the rest of the line. The `case` line skips empty lines and comments. `nc -z -w 2` tries to open a TCP connection without sending data (`-z`) and gives up after two seconds (`-w 2`). It exits with status 0 if the connection opened and non-zero if it was refused or timed out, and `if` acts on that exit status, so `got` becomes `allow` or `deny`. `$((pass+1))` is Bash arithmetic, and `printf '%-4s ...'` pads each field to a fixed width so the columns line up.

Network namespaces normally need root. This block gets around that safely. `unshare -r` starts a private user namespace where you're "root", but only inside it; outside, the commands still run as you, with no extra rights. `-n` and `-m` give it its own network and its own mounts, and `--propagation private` makes sure no mount made inside spreads back to your real system (it's `unshare`'s default with `-m`; the command spells it out). `bash -c '...'` runs the quoted commands in a shell inside all that: first `mount -t tmpfs none /run` puts an empty, memory-only filesystem (a tmpfs) over `/run`, which gives `ip netns` somewhere to keep the zone names without touching your real `/run`; then, only if the mount worked (`&&`), the lab. When the command ends, the zones, links and listeners all disappear, so there's nothing to clean up and you can run it again. That's also why the matrix runs inside the same command: a later command wouldn't find the lab.

**On the Ubuntu 24.04 desktop lab guest.** Ubuntu 24.04 restricts unprivileged user namespaces with AppArmor by default, so there the command stops at once with `unshare: write failed /proc/self/uid_map: Operation not permitted`. The outputs in this lesson were captured in WSL2, where it runs as an ordinary user. On the guest you have two routes. The simple one: follow the lab using the captured outputs here and the answers in Check your answers. The other: lift the restriction only while you run the lab, and set it back straight after. The restriction blocks a common first step of kernel attacks, so don't leave it off. `sysctl -w` changes a kernel setting until the next reboot.

This changes your system's security settings: run it on the lab guest only.

**Linux**
```
# Turn the user namespace restriction off (lab guest only)
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

When you've finished the lab runs (including Try it), put the restriction back. This also changes your system: lab guest only.

**Linux**
```
# Turn the restriction back on
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=1
```

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/trust-zones
# In a throwaway user, network and mount namespace (-r -n -m, no sudo), put a private tmpfs on /run, build the zones and test the matrix with no policy
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash mgmt-lab.sh ./matrix.sh flows.txt'
```

```text
zones ready: outside, staff, servers, admin, mgmt
PASS ext    -> 10.20.40.10 443 expect allow got allow researchers reach the portal from outside
PASS ws     -> 10.20.40.10 443 expect allow got allow staff use the portal
FAIL ext    -> 10.20.40.10 22  expect deny  got allow no administration from the internet
FAIL ws     -> 10.20.40.10 22  expect deny  got allow no administration from an ordinary workstation
FAIL ws     -> 10.20.90.10 22  expect deny  got allow workstations can't reach the management zone
PASS paw    -> 10.20.90.10 22  expect allow got allow administrators start at the jump host
FAIL paw    -> 10.20.40.10 22  expect deny  got allow the PAW must go through the jump host
PASS jump   -> 10.20.40.10 22  expect allow got allow the jump host manages servers
FAIL portal -> 10.20.90.10 22  expect deny  got allow a server can't connect back into management
passed 4, failed 5
```

The router forwards everything, so every flow works, including the five the design forbids. The third line is the risk BOD 23-02 targets, in miniature: a management port answers from the internet. (The directive itself names network devices and server management controllers rather than every server's SSH, but the danger is the same.) The matrix turns "we think it's segmented" into a list of failures you can count.

Read each line left to right: the verdict, source host, destination, port, what the design expects, what the probe got, and the reason. One caution: `nc` reports `deny` whether a firewall blocked the probe or nothing was listening, so a `deny` is evidence only if another line proves the service is up. Here one does: the jump host's allowed probe proves the portal's SSH listener is running, and the PAW's proves the jump host's.

Now the zone policy for the router. It drops forwarded traffic by default, allows replies, and opens exactly three things, each with a comment that says why.

Expect the run to pause for about ten seconds: each of the five denied probes waits the full two seconds.

Loading it needs the `nft` command you installed in Before you start; inside the lab, the router's namespace root can load it, and it disappears with the lab. This block creates the policy and a helper, `with-policy.sh`, that loads a policy on the router, runs the matrix and lists the rule counters, then runs the helper inside the lab:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/trust-zones
# Write zones.nft: the zone policy for the router, drop by default and allow only the flows the design needs
cat > zones.nft <<'EOF'
table inet zones {
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        ip daddr 10.20.40.10 tcp dport 443 counter accept comment "portal web for staff and outside"
        ip saddr 10.20.80.0/24 ip daddr 10.20.90.10 tcp dport 22 counter accept comment "admin PAWs to the jump host"
        ip saddr 10.20.90.10 ip daddr 10.20.40.0/24 tcp dport 22 counter accept comment "jump host to servers"
        counter comment "everything else between zones"
    }
}
EOF
# Write with-policy.sh: loads a policy on the router, tests a matrix, then lists the rule counters
cat > with-policy.sh <<'SH'
#!/bin/bash
# Load a zone policy on the router, test a matrix, then list the rule counters.
# Usage, inside the lab: bash with-policy.sh POLICY.nft FLOWS.txt
ip netns exec rtr nft -f "$1" || exit 1
./matrix.sh "$2"
ip netns exec rtr nft list chain inet zones forward
SH
# Build the zone lab in a throwaway namespace, load zones.nft and test the matrix against it
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash mgmt-lab.sh bash with-policy.sh zones.nft flows.txt'
```

```text
zones ready: outside, staff, servers, admin, mgmt
PASS ext    -> 10.20.40.10 443 expect allow got allow researchers reach the portal from outside
PASS ws     -> 10.20.40.10 443 expect allow got allow staff use the portal
PASS ext    -> 10.20.40.10 22  expect deny  got deny  no administration from the internet
PASS ws     -> 10.20.40.10 22  expect deny  got deny  no administration from an ordinary workstation
PASS ws     -> 10.20.90.10 22  expect deny  got deny  workstations can't reach the management zone
PASS paw    -> 10.20.90.10 22  expect allow got allow administrators start at the jump host
PASS paw    -> 10.20.40.10 22  expect deny  got deny  the PAW must go through the jump host
PASS jump   -> 10.20.40.10 22  expect allow got allow the jump host manages servers
PASS portal -> 10.20.90.10 22  expect deny  got deny  a server can't connect back into management
passed 9, failed 0
table inet zones {
	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		ip daddr 10.20.40.10 tcp dport 443 counter packets 2 bytes 120 accept comment "portal web for staff and outside"
		ip saddr 10.20.80.0/24 ip daddr 10.20.90.10 tcp dport 22 counter packets 1 bytes 60 accept comment "admin PAWs to the jump host"
		ip saddr 10.20.90.10 ip daddr 10.20.40.0/24 tcp dport 22 counter packets 1 bytes 60 accept comment "jump host to servers"
		counter packets 10 bytes 600 comment "everything else between zones"
	}
}
```

You met tables, base chains, policies and counters in [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1). Here's how `zones.nft` uses them.

- `table inet zones` makes a table in the `inet` family, which handles IPv4 and IPv6 together.
- `type filter hook forward priority filter` makes the chain a base chain on the forward hook: it sees packets the router passes from one link to another, not packets addressed to the router itself.
- `policy drop` drops anything no rule accepts.
- `ct state established,related accept` uses connection tracking: once a connection's first packet is accepted, its replies and later packets are established, and related covers packets tied to it, such as ICMP error messages. So only the first packet of each new connection reaches the rules below.
- `counter` counts the packets and bytes a rule matches; the last line has only a counter, so it counts what's about to fall through to the drop policy.
- In `with-policy.sh`, `|| exit 1` stops the helper if `nft` can't load the file, so a typo can't leave you testing an open router.

All nine flows now match the design. The counters are the evidence: the portal rule counted the opening packets of the two allowed portal connections (one from outside, one from staff), each SSH rule counted the opening packet of its one allowed connection, and the catch-all counted the packets of the five denied connections, each sending its first packet and any retransmissions before `nc` gave up after two seconds. Every opening packet here is 60 bytes, so `packets 2 bytes 120` means two connections. The catch-all's 10 packets and 600 bytes fit five denied connections that each sent their opening packet twice: Linux resends an unanswered opening packet after about one second (the initial retransmission timeout in RFC 6298), and `nc` gave up at two seconds, before the next retry. (The catch-all count depends on timing; you may see a slightly different number.)

Read the policy as an architect. The firewall rules are short because the zones did the work: "admins come from the admin zone, through the management zone" is two rules, not a rule per administrator per server. And the management path is one-way. A compromised portal server can't reach the jump host, so it can't attack the tool used to fix it.

Two limits of this lab policy matter for a real design. First, the portal rule names no source, so it lets every zone reach the portal's web port, the PAW and the jump host included: the rule allows more than its comment says, and the matrix doesn't test it. Try it part 4 tightens it. Second, the chain is on the forward hook only. Packets addressed to the router itself go through the input hook, which this lab leaves open. A real firewall's own admin interface is exactly the kind BOD 23-02 covers, so a real policy adds an input chain that accepts management only from the management zone.

### Check your understanding

1. A colleague wants to add a rule letting servers reach the jump host "for symmetry." Explain why only the jump-host-to-servers rule on port 22 should exist.
2. A colleague proposes letting the staff zone reach the management zone "only on port 22, and the jump host needs MFA anyway." What does the design lose?
3. What is the difference between a dedicated management zone and true out-of-band management, and when does the difference matter?

## Identity, endpoint and remote-access architecture

### The problem

Zones decide which *networks* can talk. But Northstar's researchers work from home and field sites, the vendor's engineers are in another company, and a laptop in the staff zone may be infected. The network address alone says little about who is asking or whether their device is safe. Zero trust, from [Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5), says to decide each request using identity, device and context. Architecture is where you decide *which components* provide those signals and *which path* every kind of user takes.

### Three building blocks

**Identity.** Every human and workload signs in through one central identity provider (IdP), as in [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5). Northstar's is the Entra tenant synced from Active Directory. Central identity is what makes the rest possible: one place to require phishing-resistant MFA, apply conditional access, disable a leaver, and log every sign-in. A path that signs in with a local account on some appliance is invisible to all of that.

**Endpoint.** A **managed device** is one that is enrolled in the organization's device management, meets its configuration and patch policy, and reports its health so that access decisions can use it. Most managed devices also run endpoint detection and response (EDR) software, which records what happens on the device, reports suspicious behavior to a central console and lets responders isolate the device remotely; [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3) covers EDR in depth. Microsoft Defender Antivirus from [Endpoint protection and application control](../07_Windows/07-06_endpoint-protection.md) (Lesson 7.6) blocks known-bad files; EDR adds the recording and the remote response. A conditional access policy can then say "only managed devices with EDR reporting healthy may reach the portal," which turns device health into an access signal.

**Remote access.** There are two common patterns:

- A remote-access VPN, from [VPNs and tunnels](../06_Network_defenses/06-03_vpns.md) (Lesson 6.3), puts the device *on the network*: once the tunnel is up, the device is in a zone and can try every flow that zone allows. Colonial Pipeline's legacy VPN profile was this pattern with one password in front of it: its CEO told the U.S. Senate in June 2021 that it had only single-factor authentication.
- **Zero trust network access (ZTNA)** is the industry name for remote access that connects a user to *one application at a time* through a broker or identity-aware proxy, after checking identity, device and context for each request. The user never joins a network zone, so there's nothing else to scan. In NIST SP 800-207's terms, the broker is a policy enforcement point in front of each resource.

Neither is automatically safe. A VPN that requires phishing-resistant MFA and a managed device, and lands in a tightly limited zone, can be well designed. A ZTNA product that trusts any device, or publishes a whole subnet as one "application," recreates the flat network. What matters is that every path has strong identity, a device check that fits its risk, the narrowest reach that meets the business need, and a log.

### Access paths

An architect documents each kind of access as an access path: who, from where, on what device, signing in how, through which components, to what, and for how long. Northstar's rules for every path are:

1. Sign in through the central IdP (no local accounts).
2. From the internet, use phishing-resistant MFA.
3. Administer only from a PAW.
4. Administrators and vendors go through the jump host.
5. An unmanaged device is allowed only for a vendor, through the jump host, with the session recorded.
6. Vendor access is just-in-time, never standing.

Rule 5 is a realistic compromise. Northstar can't install its EDR on Kestrel's laptops, so it doesn't trust them: the vendor sees only a recorded jump-host session to the instrument network, as ADR 0003 in [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1) decided.

### Worked example: reviewing Northstar's access paths

Northstar listed its current access paths as JSON. The list is made up for this lesson. A short script checks each path against the six rules and says what's wrong in plain words.

**Linux**

```bash
# Make the lab folder (if missing) and move into it
mkdir -p ~/m13lab/trust-zones && cd ~/m13lab/trust-zones
# Write paths.json: six access paths, who, from where, on what device, through what, to what (sample data)
cat > paths.json <<'EOF'
[
  {"id": "P1", "who": "researchers", "role": "user", "from": "internet", "device": "managed", "auth": "entra", "mfa": "phishing-resistant", "via": ["proxy"], "to": "portal", "access": "standing", "recorded": false},
  {"id": "P2", "who": "field tablets", "role": "user", "from": "internet", "device": "managed", "auth": "entra", "mfa": "push", "via": ["proxy"], "to": "portal", "access": "standing", "recorded": false},
  {"id": "P3", "who": "jdoe", "role": "admin", "from": "office", "device": "managed", "auth": "entra", "mfa": "phishing-resistant", "via": ["jump"], "to": "servers:ssh", "access": "jit", "recorded": true},
  {"id": "P4", "who": "jdoe", "role": "admin", "from": "office", "device": "paw", "auth": "entra", "mfa": "phishing-resistant", "via": ["jump"], "to": "servers:ssh", "access": "jit", "recorded": true},
  {"id": "P5", "who": "kestrel engineers", "role": "vendor", "from": "internet", "device": "unmanaged", "auth": "entra", "mfa": "phishing-resistant", "via": ["jump"], "to": "instruments", "access": "jit", "recorded": true},
  {"id": "P6", "who": "kestrel-shared", "role": "vendor", "from": "internet", "device": "unmanaged", "auth": "local", "mfa": "none", "via": ["staff-vpn"], "to": "all servers", "access": "standing", "recorded": false}
]
EOF
# Write pathcheck.py: checks each access path against the six access architecture rules and counts the ones that break them
cat > pathcheck.py <<'EOF'
#!/usr/bin/env python3
"""Review access paths against Northstar's access architecture rules (teaching tool)."""
import json, sys

def problems(p):
    out = []
    if p["auth"] != "entra":
        out.append("signs in outside the central identity provider")
    if p["from"] == "internet" and p["mfa"] != "phishing-resistant":
        out.append("remote sign-in without phishing-resistant MFA")
    if p["role"] == "admin" and p["device"] != "paw":
        out.append("administration from a device that is not a PAW")
    if p["role"] in ("admin", "vendor") and "jump" not in p["via"]:
        out.append("privileged path bypasses the jump host")
    if p["device"] == "unmanaged" and not (p["role"] == "vendor" and p["recorded"]):
        out.append("unmanaged device without a recorded vendor session")
    if p["role"] == "vendor" and p["access"] != "jit":
        out.append("standing vendor access")
    return out

paths = json.load(open(sys.argv[1]))
bad = 0
for p in paths:
    found = problems(p)
    bad += bool(found)
    print(f'{p["id"]} {p["who"]} -> {p["to"]}: ' + ("ok" if not found else "; ".join(found)))
print(f"{bad} of {len(paths)} paths break the architecture")
EOF
# Review the six paths
python3 pathcheck.py paths.json
```

```text
P1 researchers -> portal: ok
P2 field tablets -> portal: remote sign-in without phishing-resistant MFA
P3 jdoe -> servers:ssh: administration from a device that is not a PAW
P4 jdoe -> servers:ssh: ok
P5 kestrel engineers -> instruments: ok
P6 kestrel-shared -> all servers: signs in outside the central identity provider; remote sign-in without phishing-resistant MFA; privileged path bypasses the jump host; unmanaged device without a recorded vendor session; standing vendor access
3 of 6 paths break the architecture
```

How the script works: `problems()` checks one path against the six rules in order and returns a list of plain-English problems; an empty list means the path passes. `p["role"] in ("admin", "vendor")` is true if the role is either value, and `"jump" not in p["via"]` is true if the list of components doesn't include the jump host. In the loop, `bool(found)` is `True` when the list isn't empty, and Python counts `True` as 1 and `False` as 0 in arithmetic, so `bad` counts the failing paths. `"ok" if not found else "; ".join(found)` prints `ok`, or the problems joined with semicolons.

Three paths break the rules, each in a different way:

- **P2, field tablets:** push MFA from the internet. Module 12 showed how push approvals get phished and fatigued. The fix is passkeys on the tablets, which are managed devices, so they can hold one.
- **P3, Joe Doe (`jdoe`) from his ordinary laptop:** everything else is right (jump host, JIT, recorded), but the device he administers from also reads email and browses the web. If it's compromised, the attacker rides his admin session. P4, the same work from his PAW, passes. The fix is a habit and a control: conditional access that only lets admin roles sign in to the jump host from PAWs.
- **P6, the shared Kestrel account:** fails five rules at once. It's the account ADR 0003 said to delete, and the one the inventory in [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1) showed was still used on October 28. P5 is the replacement, and it passes.

The script is a teaching tool: real reviews pull these facts from the IdP's sign-in logs, the device-management console and firewall configuration instead of a hand-written file. The reasoning is the same.

### Check your understanding

4. Northstar's remote researchers connect with a full-tunnel VPN that lands them in the staff zone. Name one thing a ZTNA design would change, and one rule from this lesson that both designs still need.
5. Why does rule 5 allow an unmanaged vendor device at all, and what makes that acceptable?
6. A path passes every rule in `pathcheck.py`, but the IdP's logs show sign-ins from it at 3 a.m. from a country Northstar doesn't work in. What part of the access architecture should catch that, and why can't a static path review?

## Common mistakes

**Drawing zones by department instead of by trust.** "Finance VLAN, HR VLAN" isn't a trust model. Group systems by what they do and how bad their compromise would be, and write a reason next to every allowed flow between zones.

**Letting admin traffic ride the user network.** If any workstation can reach SSH or an admin console, every phished laptop is one stolen password away from the management plane. Give administration its own path: PAW, jump host, management zone.

**Building a jump host that everything can reach.** A jump host reachable from the staff zone, or one that servers can connect back to, is just another hop for an attacker. Lock down both sides and test them.

**Trusting the VPN as if it were the office.** A VPN puts a remote device inside a zone; it doesn't make the device or the user trustworthy. Require phishing-resistant MFA and a managed device, and land VPN users in the narrowest zone that works.

**Never testing the design.** A policy can load without errors and still allow the wrong flows. Keep the test matrix with the design, rerun it after every change, and treat a FAIL as a broken requirement.

## Try it

This exercise takes about 45 minutes. Work in `~/m13lab/trust-zones` for every part. Parts 1 to 4 use `mgmt-lab.sh`, `matrix.sh`, `flows.txt`, `zones.nft` and `with-policy.sh` from the first worked example; parts 5 and 6 use `paths.json` and `pathcheck.py` from the second. If `ls` doesn't list one of them, run the worked-example block that creates it again: those blocks only write files and run the lab, so rerunning them is safe. Each lab run builds the zones fresh and removes them when it ends, so there's nothing to rebuild or clean up between parts. On the Ubuntu 24.04 desktop lab guest, either lift the user-namespace restriction for the session as the first worked example shows (and set it back when you finish), or follow parts 1 to 4 with the captured outputs and the answers.

**Part 1: Check the baseline.**

Purpose: prove the lab and the zone policy work before you change anything, so a later failure means your change, not a broken setup.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/trust-zones
# Check the five lab files from the worked example are here
ls mgmt-lab.sh matrix.sh flows.txt zones.nft with-policy.sh
# Build the lab, load zones.nft, test the matrix and keep only the FAIL lines and the count (-E = extended regex, | = or)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash mgmt-lab.sh bash with-policy.sh zones.nft flows.txt' | grep -E "FAIL|passed"
```

```text
flows.txt
matrix.sh
mgmt-lab.sh
with-policy.sh
zones.nft
passed 9, failed 0
```

Expected: `ls` lists the five files without an error. The lab run pauses for about ten seconds, then prints no FAIL lines and the same count as the worked example's policy run.

If it differs: `ls: cannot access` names a missing file: rerun the block that creates it. `unshare: write failed /proc/self/uid_map: Operation not permitted` means the desktop lab guest's restriction is on: see the note in the first worked example. `nft: command not found` means nftables isn't installed; `with-policy.sh` then stops before the matrix, so nothing else prints. Install it as Before you start shows, or use the worked example's captured output. FAIL lines here mean `zones.nft` or `flows.txt` has changed: rerun the block that creates it. If you stopped a lab run with Ctrl+C, its `nc` listeners may keep running in the background; `pkill -f "nc -lk 10.20"` stops them.

**Part 2: Test a "temporary" exception.**

Purpose: see how one convenient rule undoes the management path, and practice predicting a test result before you run it.

Do: someone adds a rule at the top of the router's chain that lets the staff zone reach SSH anywhere: `ip saddr 10.20.30.0/24 tcp dport 22 counter accept comment "temporary: jdoe from his desk"`. Using `flows.txt` and the zone policy, work out which lines of the matrix would fail, and what each failure means for an attacker who phishes a staff member. Write your prediction down. Then test it. In the block below, `sed '/policy drop;/a\...'` appends the new rule as a line straight after the line containing `policy drop;` and writes the result to a copy, `zones-temp.nft`, so the real policy stays unchanged. The second command runs the copy in the lab and keeps only the FAIL lines and the count.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/trust-zones
# Copy zones.nft to zones-temp.nft with one extra rule added after the policy line (a\ = append a line): SSH from the whole staff network
sed '/policy drop;/a\        ip saddr 10.20.30.0/24 tcp dport 22 counter accept comment "temporary: jdoe from his desk"' zones.nft > zones-temp.nft
# Test the matrix with the temporary rule loaded, showing only FAIL lines and the count
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash mgmt-lab.sh bash with-policy.sh zones-temp.nft flows.txt' | grep -E "FAIL|passed"
```

Expected: some FAIL lines and a count. Compare them with your prediction before you read the answer.

If it differs: if no line fails, check the copy with `grep temporary zones-temp.nft`: it should print the new rule. If it prints nothing, the `sed` line was mistyped; copy it again. If you see more FAIL lines than you predicted, check that you ran `zones-temp.nft` with `flows.txt`.

**Part 3: Close a gap in the matrix.**

Purpose: a matrix proves only what it tests. Add a missing flow and see what it shows with and without the policy.

Do: the matrix doesn't test the internet trying to reach the jump host on port 22 yet. This block adds that line, with the expectation `deny`, to a copy of the matrix and runs the copy in the lab without the zone policy:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/trust-zones
# Start a fresh copy of the matrix
cp flows.txt flows-v2.txt
# Add one flow to the copy (>> appends): SSH from the internet to the jump host must be denied
echo 'ext    10.20.90.10  22   deny   no administration from the internet to the jump host' >> flows-v2.txt
# Test the new matrix with no policy loaded and show the last two lines
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash mgmt-lab.sh ./matrix.sh flows-v2.txt' | tail -2
```

Why is `deny` the right expectation? What does the new line show without the policy, and what should it show once `zones.nft` is loaded? Check the second answer with this block, which runs the same copy with the zone policy loaded:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/trust-zones
# Test the new matrix with zones.nft loaded and show only the new line and the count
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash mgmt-lab.sh bash with-policy.sh zones.nft flows-v2.txt' | grep -E "internet to the jump host|passed"
```

Expected: the first block prints the new line and the count; the second prints the new line and the count with the policy loaded. Write down what changed between them.

If it differs: if `flows-v2.txt` holds the new line twice (you ran `echo` twice), rerun the whole first block: `cp` starts the copy fresh from `flows.txt`. If the new line shows `got deny` even without the policy, the jump host's listener didn't start in time; run the block again.

**Part 4: Make the portal rule say what its comment says.**

Purpose: find a rule that allows more than the design says, prove it with a test, then fix it and prove the fix.

Do: first add a flow the design forbids: a PAW opening the portal's web pages. A PAW is for administration only, and the portal serves files that outside researchers upload, so the PAW has no business opening it. This block adds the line to a new copy of the matrix and runs it with the current policy:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/trust-zones
# Start another fresh copy of the matrix
cp flows.txt flows-v3.txt
# Add one flow (>> appends): a PAW must not reach the portal's web port
echo 'paw    10.20.40.10  443  deny   a PAW does not open the portal that outsiders upload to' >> flows-v3.txt
# Test it with zones.nft loaded and show only FAIL lines and the count
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash mgmt-lab.sh bash with-policy.sh zones.nft flows-v3.txt' | grep -E "FAIL|passed"
```

```text
FAIL paw    -> 10.20.40.10 443 expect deny  got allow a PAW does not open the portal that outsiders upload to
passed 9, failed 1
```

Now tighten the rule. The router knows which of its links a packet arrived on, and `iifname` (input interface name) matches that link. Every zone has its own link on the router (`r-outside`, `r-staff` and so on, from `mgmt-lab.sh`), so matching the link is matching the zone, and a sender can't forge which link its packet arrived on the way it can forge a source address. `{ "r-outside", "r-staff" }` is an anonymous set: the rule matches either name. This `sed` command puts that match at the front of the portal rule (`&` in the replacement stands for the text it found) and writes a new policy file. `grep` shows the changed rule, and the last command runs the new policy in the lab:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/trust-zones
# Copy zones.nft to zones-v2.nft with the portal rule limited to packets arriving on the outside and staff links (& = the matched text)
sed 's/ip daddr 10.20.40.10 tcp dport 443/iifname { "r-outside", "r-staff" } &/' zones.nft > zones-v2.nft
# Show the changed rule
grep iifname zones-v2.nft
# Test the PAW matrix with zones-v2.nft loaded and show FAIL lines, the count and the changed rule's counter
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash mgmt-lab.sh bash with-policy.sh zones-v2.nft flows-v3.txt' | grep -E "FAIL|passed|iifname"
```

```text
        iifname { "r-outside", "r-staff" } ip daddr 10.20.40.10 tcp dport 443 counter accept comment "portal web for staff and outside"
passed 10, failed 0
		iifname { "r-staff", "r-outside" } ip daddr 10.20.40.10 tcp dport 443 counter packets 2 bytes 120 accept comment "portal web for staff and outside"
```

Expected: before the fix, the new PAW line should be the only FAIL. After it, the changed rule should list the two interface names, and no line should fail.

If it differs: if the staff or outside portal lines now fail, the names in the set don't match the router's links: they must be exactly `r-outside` and `r-staff`, in double quotes. If `nft` reports a syntax error, or `grep iifname` prints nothing, rerun the `sed` line exactly as shown.

**Part 5: Fix an access path and review again.**

Purpose: practice changing a design input without hand-editing JSON, then rerun the review.

Do: `select(.id == "P2")` keeps only the object whose `id` is P2. Wrapping that path in parentheses and adding `= "phishing-resistant"` sets its `mfa` field, and `jq` prints the whole array with that one change, which the block saves as a new file:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/trust-zones
# Set P2's MFA to phishing-resistant and save the result as paths-v2.json
jq '(.[] | select(.id == "P2") | .mfa) = "phishing-resistant"' paths.json > paths-v2.json
# Review the paths again and show only the last line, the count
python3 pathcheck.py paths-v2.json | tail -1
```

Expected: one line: how many paths still break the architecture. Which ones are they?

If it differs: `jq: command not found` means jq isn't installed: install it as Before you start shows, or read the answer. If the count hasn't changed, check the new file with `jq '.[1].mfa' paths-v2.json`; it should print `"phishing-resistant"`.

**Part 6: List the privileged paths.**

Purpose: pull one view out of the data for a review: who has privileged access, from what device, and whether it's standing or just in time.

Do: `select(.role != "user")` keeps every path that isn't an ordinary user's. Inside the double-quoted string, `\(.id)` is replaced by the value of `.id` (string interpolation), and `-r` prints the result as plain text instead of a quoted JSON string:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/trust-zones
# Print every path whose role is not "user", with its device and access type (-r = plain text)
jq -r '.[] | select(.role != "user") | "\(.id) \(.who) \(.device) \(.access)"' paths.json
```

Expected: one line per privileged path. Which one has standing access, and which ADR from [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1) already says what to do about it?

If it differs: if every line is wrapped in double quotes, you left out `-r`.

**Part 7: Make the architect's decision.**

Purpose: practice the decision, not only the test: where a new management interface goes, which flows it gets, what to change first, and what risk you accept.

Do: an audit finds that the portal server's management controller (its iLO-style console, which can power the server off, reinstall it and watch its screen) sits in the server zone at 10.20.40.11, with its web console on port 443. The hardware vendor asks for one more rule, `ip daddr 10.20.40.0/24 tcp dport 443 counter accept`, "so the console works," and wants its engineer to reach the console during outages. This block writes a short decision template; fill it in with any text editor (for example `nano decision.txt`), one or two sentences per line:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/trust-zones
# Write decision.txt: a six-question template for your architecture decision, to fill in
cat > decision.txt <<'EOF'
Decision: where the portal server's management controller lives
1. Zone, and why:
2. Flows allowed in (source, port, reason):
3. The vendor's proposed rule: accept or refuse, and why:
4. First change, and why it comes first:
5. Vendor engineer's access path, and which of the six rules apply:
6. Risk that remains:
EOF
```

Expected: a note with six answers, each with a reason. Compare it with the answer: your wording will differ, but the reasoning (how much the controller is trusted, the one-way management path, BOD 23-02, named just-in-time vendor access, the risk that remains) should match.

If it differs: if you left the controller in the server zone or accepted the vendor's rule, reread "The management path" and the two limits of the lab policy in the first worked example, then try again before you read the answer.

## Summary

- A trust zone groups systems trusted to the same level and treated the same way by policy; every trust boundary on a data-flow diagram sits between two zones.
- Allow connections into a more trusted zone only for a documented reason, and never make a more trusted zone depend on a less trusted one.
- The management plane (admin consoles, SSH, configuration APIs, baseboard controllers) is the most valuable target, and BOD 23-02 requires U.S. federal civilian agencies to take the management interfaces of network devices and server management controllers off the internet or put them behind zero trust access control.
- A sound management path runs PAW to jump host to server, one way only; out-of-band management separates it physically, and a dedicated management zone is the common middle ground.
- A test matrix of allowed and denied flows, with firewall counters, proves a zone design and catches "temporary" exceptions.
- Access architecture combines central identity (one IdP), managed devices with EDR, and remote access by VPN or ZTNA; the design rules matter more than the product.
- Review every access path against written rules; the shared vendor account failed five of them.

### Key terms

- **Trust zone:** A part of a system whose components are trusted to the same level and treated the same way by policy, separated from other zones by a checked boundary.
- **Management plane:** The interfaces and traffic used to configure, monitor and control systems, as distinct from the traffic users send through them.
- **Out-of-band management:** Managing systems over a separate network or channel from the one that carries their normal traffic.
- **Managed device:** A device enrolled in the organization's device management that meets its policy and reports its health for access decisions.
- **Zero trust network access (ZTNA):** Remote access that connects a user to one application at a time through a broker or proxy, after checking identity, device and context for each request.

## Check your answers

1. **Because management flows one way.** The jump host is in the most trusted zone and must reach servers to manage them. If servers could connect to the jump host, a compromised server could attack the very system administrators use to investigate and repair it.
2. **It loses the PAW step and the admin zone.** Any phished workstation could then attack the jump host directly (password spraying, exploiting the SSH service, or reusing a stolen session), and the jump host becomes reachable from the least trusted internal zone. MFA helps, but the design's point was that ordinary workstations can't even try.
3. **A management zone shares the production network's switches and links, separated by firewall rules; out-of-band management uses a separate network or channel.** The difference matters when the production network is down or compromised: a physically separate out-of-band network still works during an outage and can't be reached from compromised production devices at all. A virtual one that shares the production links, which NSA rates less secure, gives up some of that.
4. **ZTNA would connect researchers to the portal only, not to the staff zone**, so a compromised laptop couldn't scan or reach anything else. Both designs still need phishing-resistant MFA through the central IdP (rules 1 and 2), and a device check.
5. **Because Northstar can't manage another company's laptops but still needs vendor support (B3).** It's acceptable because the device is never trusted: the vendor reaches only a recorded jump-host session, just in time, to the instrument network, and signs in through Northstar's IdP with phishing-resistant MFA.
6. **Conditional access and sign-in monitoring at the identity provider** (context signals such as location, time and unusual behavior). A static path review checks how access is *designed*; it can't see how a path is being *used* right now. Both are needed.

**Try it answers.**

1. **The baseline holds:** no FAIL lines and the same count as the worked example's policy run (nine passed, none failed). Checking first matters: if the baseline were broken, every later result would be meaningless.
2. The rule lets every staff workstation reach port 22 in any zone, so two lines fail: staff to the portal's SSH port ("no administration from an ordinary workstation") and staff to the jump host ("workstations can't reach the management zone"). The test run prints those two FAIL lines and a count of seven passed, two failed. An attacker who phishes any staff member can now try SSH on every server and on the jump host from that workstation: the "temporary" rule undid the whole management path.
3. **Deny**: administrators reach the jump host only from the admin zone, so nothing outside should reach the management zone at all. Without the policy the router forwards everything, so the new line fails like the other five denied flows (`expect deny  got allow`), and the matrix ends with six failures instead of five. With `zones.nft` loaded, no rule allows outside traffic to the management zone, so the catch-all drops it: the check block shows the line as PASS with `expect deny  got deny`, and the matrix ends with ten passed and no failures. Adding the line makes sure a future rule can't open that path silently.
4. Before the fix, the PAW line fails (`expect deny  got allow`) because the portal rule has no source: it accepts port 443 from every zone. After the fix, only packets arriving on the outside and staff links match it, so the PAW's probe falls through to the catch-all and is dropped, while the staff and outside lines still pass. That second point is the proof the fix didn't break the business requirement. The habit: a rule should match exactly what its comment says, and the matrix should test each zone the rule must keep out.
5. The real run printed `2 of 6 paths break the architecture`: P3 and P6 remain.
6. The output lists `P3 jdoe managed jit`, `P4 jdoe paw jit`, `P5 kestrel engineers unmanaged jit` and `P6 kestrel-shared unmanaged standing`. **P6** has standing access, and **ADR 0003** says the shared VPN account is deleted and replaced by named, MFA, 8-hour access through the jump host.
7. A model answer.

    - **Zone:** its own small zone (a separate VLAN for management controllers), or better a physically separate out-of-band network. Not the server zone: the controller can switch off or reinstall the server, so it's at least as trusted as the jump host. And not the jump host's own zone: two machines in one zone talk without crossing the router, so the zone policy would never see that traffic.
    - **Flows in:** port 443 only from the jump host, so administrators reach it from a PAW through the jump host; nothing from staff, outside or the server zone.
    - **The vendor's rule:** refuse it. It names no source, so it would open every server's port 443 to every zone, including the internet.
    - **First change:** confirm the controller can't be reached from the internet (it's exactly the kind of interface BOD 23-02 covers), then move it off the server network and add matrix lines for it, with an allowed line from the jump host that proves it's listening.
    - **Vendor access:** the P5 pattern: a named account in Northstar's IdP, phishing-resistant MFA, just in time, through a recorded jump-host session, which applies rules 1, 2, 4, 5 and 6.
    - **Risk that remains:** the jump host is now the one way in, so its compromise reaches every controller, and a controller zone that shares production switches fails with them in an outage. A physically separate network removes that second risk at a cost the system owner has to accept or refuse.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- CISA, [Binding Operational Directive 23-02: Mitigating the Risk from Internet-Exposed Management Interfaces](https://www.cisa.gov/news-events/directives/binding-operational-directive-23-02) (June 13, 2023), and its press release, [CISA Directs Federal Agencies to Secure Internet-Exposed Management Interfaces](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/35fc39d) (June 13, 2023): remove specific networked management interfaces from the internet or protect them with zero trust access control "within 14 days of discovery."
- CISA, NSA and partners, [Enhanced Visibility and Hardening Guidance for Communications Infrastructure](https://www.ic3.gov/CSA/2024/241203.pdf) (December 3, 2024): "Use an out-of-band management network that is physically separate from the operational data flow network."
- NSA and CISA, [Harden Baseboard Management Controllers](https://media.defense.gov/2023/Jun/14/2003241405/-1/-1/0/CSI_HARDEN_BMCS.PDF) (June 2023): a VLAN that isolates the controllers' network connections, and limits on which machines may reach them.
- NSA, [Performing Out-of-Band Network Management](https://media.defense.gov/2020/Sep/17/2002499616/1/-1/0/PERFORMING_OUT_OF_BAND_NETWORK_MANAGEMENT20200911.PDF) (September 2020): out-of-band management isolates management traffic from operational traffic.
- NIST, [SP 800-207, Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final) (August 2020): zero trust "focuses on protecting resources ... not network segments"; policy enforcement points in front of resources.
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html) (opened November 8, 2026): `-r` maps your user to root in a new user namespace so an unprivileged user can configure network interfaces or mount filesystems; `-n` and `-m` create new network and mount namespaces. This is the lesson's rootless lab route.
- NSA's guidance above also describes physical out-of-band management ("the most secure") and virtual separation over shared links (less secure), and says the isolation "prevents compromised user devices or malicious network traffic from impacting network operations."
- U.S. Senate Committee on Homeland Security and Governmental Affairs, [Threats to Critical Infrastructure: Examining the Colonial Pipeline Cyberattack](https://www.govinfo.gov/content/pkg/CHRG-117shrg46569/html/CHRG-117shrg46569.htm) (S. Hrg. 117-429, June 8, 2021): Colonial's CEO said the attacker "exploited the legacy VPN profile that was not intended to be in use" and that it "did only have single-factor authentication."
- Qualys, [Three bypasses of Ubuntu's unprivileged user namespace restrictions](https://www.qualys.com/2025/three-bypasses-of-Ubuntu-unprivileged-user-namespace-restrictions.txt) (March 27, 2025): Ubuntu 24.04 enables the restrictions by default, controlled by `kernel.apparmor_restrict_unprivileged_userns`; an unprivileged `unshare -r` fails with `unshare: write failed /proc/self/uid_map: Operation not permitted`.
- nftables wiki, [Netfilter hooks](https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks): traffic to the local machine passes the input hook; packets not addressed to the local system are seen by the forward hook.
- IETF, [RFC 6298: Computing TCP's Retransmission Timer](https://www.rfc-editor.org/rfc/rfc6298) (June 2011): the initial retransmission timeout is 1 second and doubles on each retry.
- Output: all outputs, including the zone policy's nftables counters, come from the WSL2 Ubuntu 24.04 run.
- Further reading: CISA, [Zero Trust Maturity Model Version 2.0](https://www.cisa.gov/sites/default/files/2023-04/zero_trust_maturity_model_v2_508.pdf) (April 2023), for how identity, devices and networks mature together.

---

Previous: [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1)

[Module 13 overview](00_Module_overview.md)

Next: [Third-party integrations](13-03_third-party-integrations.md) (Lesson 13.3)

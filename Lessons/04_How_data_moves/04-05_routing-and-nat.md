# Lesson 4.5: Routing and translation

Module 4: How data moves · about 140 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

On February 24, 2008, YouTube disappeared for much of the internet for about two hours. Nobody broke into YouTube's servers. Pakistan Telecom announced to its upstream provider that a block of YouTube's addresses could be reached through Pakistan Telecom, the provider passed that claim on, and routers around the world believed it. Traffic meant for YouTube flowed to the wrong network and vanished. The RIPE NCC, which runs a global routing data collection service, reconstructed the event minute by minute from routing data.

That incident shows something every security person needs to understand: **routes decide where traffic, and attackers, can go**. A wrong route can take a service offline or send traffic somewhere it can be read. Closer to home, two related mechanisms shape almost every investigation you'll do. Address translation decides which address appears in a log, so it decides who you can actually identify. And packet size limits produce failures that look exactly like a firewall or an attack when they're neither.

This lesson teaches how a packet finds its way from Northstar's staff network to the research portal and out to the internet, what translation does to its addresses on the way, and why some connections connect and then hang.

## Before you start

This lesson uses ideas from earlier lessons:

- Data is wrapped in layers, and the IP layer is the one that carries a packet across networks, from [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1).
- An address with a prefix length, such as 10.20.30.70/24, names a host and the network it belongs to, from [IP addressing and subnets](04-02_ip-addressing.md) (Lesson 4.2).
- Connections are identified by addresses plus port numbers, from [TCP, UDP and ports](04-04_tcp-udp.md) (Lesson 4.4).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. No Linux block needs `sudo`, and nothing outside the lesson folder changes, so you don't need a snapshot. Every output you need is printed here. The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026. On the Ubuntu lab guest, first turn off Ubuntu's user namespace restriction for the session, as [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this.
- nftables (`nft`), for the NAT and black-hole steps, and `tracepath`, for the path MTU steps. The WSL2 Ubuntu 24.04 image ships neither, nor `tcpdump`, which the capture steps use, so install all three once with the command below; that install and the one in Try it Part 7 are the only uses of `sudo`, from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2). Neither starts anything at boot, and the labs load rules only inside private namespaces, never on the real host.
- Two Try it parts use free network labs outside WSL. Part 6 uses GNS3 with its GNS3 VM in VirtualBox; the PC & lab setup page "GNS3" walks through the install. Part 7 uses Cisco's free DevNet sandbox for Cisco Modeling Labs (CML), which needs a free Cisco.com account and a reservation of up to 2 days; the setup page "Cisco Modeling Labs (CML) sandbox" explains it. If you can't run one of them yet, work from its outputs in Check your answers.
- How to read a script you didn't write: start at its usage line and entry point, find its inputs, outputs and the one line that decides what it does, then change one value and predict the result, from [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9). Use it on the lab scripts and `server.py` in this lesson before you run them.

```
sudo apt install nftables iputils-tracepath tcpdump
```

## What you'll be able to do

- Read a Linux or router routing table and predict, with longest-prefix match, which route a packet will take, and watch a routing protocol withdraw a route when a link fails.
- Diagnose a missing return route, on Linux hosts or Cisco routers, and explain why asymmetric paths confuse stateful devices and investigations.
- Explain what source NAT, port translation and destination NAT do to addresses, and what that means for logs.
- Explain MTU and path MTU discovery, and recognize a path MTU black hole from its symptoms.
- Tell bandwidth, latency and throughput apart when someone says "the network is slow."

## Routing and asymmetric paths

### The problem

A workstation at 10.20.30.70 wants to reach the research portal at 10.20.40.10. Those addresses are on different networks. The workstation can deliver a packet directly only to hosts on its own network, so something has to decide where the packet goes next, and the same decision has to be made again at every step. That decision is routing.

### How a host decides where to send a packet

**Routing** is the process of choosing the path a packet takes across networks. Every host and router keeps a **routing table**: a list of destination networks and, for each one, where to send packets headed there. Each entry names either a directly attached network (deliver it yourself) or a **next hop**, the address of the router that should receive the packet next.

Almost every host has a **default route**, written `default` or 0.0.0.0/0, which matches every destination. Its next hop is the host's **default gateway**: the router a host sends traffic to when no more specific route matches.

When several entries match a destination, the most specific one wins. This is **longest-prefix match**: the route whose prefix shares the most leading bits with the destination is chosen. RFC 4632 states it directly: "Forwarding in the Internet is done on a longest-match basis." A /26 route beats a /24 route, which beats the default route's /0.

A host that receives a packet addressed to someone else and passes it on is doing **IP forwarding**. Linux hosts don't forward by default; a router has it switched on. Each time a router forwards an IPv4 packet, it lowers the packet's **time to live (TTL)**, a counter in the IP header. RFC 1812 requires each router to reduce the TTL by at least one, and a router drops a packet whose TTL reaches zero. TTL stops a packet from looping forever when routes are wrong. A router that drops a packet this way also sends an error message back to the sender; Module 5 covers those messages.

### Worked example: from workstation to portal

The lab has three small virtual hosts: `ws` (a Northstar workstation), `rtr` (the router) and `portal` (the research portal server). Each is a separate network namespace with its own interfaces and routing table, joined by virtual cables. You'll learn how namespaces isolate programs in Module 24; here they are just convenient lab hosts.

This block makes the lesson folder and creates `lab.sh`, which builds the hosts and links and prints nothing. The steps add the routes.

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m4lab/routing-and-nat && cd ~/m4lab/routing-and-nat
# Write lab.sh (up to SH): hosts ws, rtr and portal and their links and addresses, no routes yet
cat > lab.sh <<'SH'
#!/bin/bash
# Routing lab: workstation ws, router rtr, research portal portal.
# Builds the hosts and links only. Run it inside unshare -rnm, as the lesson shows.
for n in ws rtr portal; do ip netns add $n; ip -n $n link set lo up; done
ip link add ws0 type veth peer name rtr0
ip link add portal0 type veth peer name rtr1
ip link set ws0 netns ws; ip link set rtr0 netns rtr
ip link set rtr1 netns rtr; ip link set portal0 netns portal
ip -n ws addr add 10.20.30.70/24 dev ws0
ip -n rtr addr add 10.20.30.1/24 dev rtr0
ip -n rtr addr add 10.20.40.1/24 dev rtr1
ip -n portal addr add 10.20.40.10/24 dev portal0
ip -n ws link set ws0 up; ip -n rtr link set rtr0 up
ip -n rtr link set rtr1 up; ip -n portal link set portal0 up
SH
```

How the block works: `cat > lab.sh <<'SH'` is a here-document. Every line up to the line `SH` is written into `lab.sh` instead of being run, and the quotes around `SH` stop the shell from changing anything in those lines. Inside the script, `;` separates commands on one line, and `for n in ws rtr portal; do ...; done` repeats the commands once for each name, with `$n` standing for the current one. `ip link add ws0 type veth peer name rtr0` makes a veth pair, two interfaces joined like the ends of a cable, and `ip link set ... netns` moves one end into a host. `ip -n ws` runs an `ip` command inside the `ws` namespace; `ip netns exec ws` runs any program there.

Network namespaces normally need root. Every run line below starts with `unshare -rnm`: `-r` gives you a private user namespace where you're "root" only inside it (outside, it's still just you), and `-n` and `-m` give it its own network and its own mounts. The empty tmpfs on `/run` gives `ip netns` a throwaway place to keep the names `ws`, `rtr` and `portal` without touching your real `/run`. `bash -c '...'` runs the quoted commands in a new shell inside the namespace, and `&&` runs each command only if the one before it succeeded. When the command ends, the hosts, links and routes all disappear, so there's nothing to tear down and you can rerun any step. That also means each step rebuilds the lab and repeats any route an earlier step added that it still needs. Rebuilding takes well under a second.

**Step 1: read the workstation's table.** `ip route` prints the routing table. `ip route get` asks the kernel which route it would use for one destination, which is the most useful single troubleshooting command in this lesson.

**Linux**

```bash
# Write step1.sh: show ws's routing table, then ask which route a packet to the portal would take (get = show, change nothing)
cat > step1.sh <<'SH'
ip netns exec ws ip route
ip netns exec ws ip route get 10.20.40.10
SH
# In a throwaway user, network and mount namespace with an empty /run, build the lab, then run step 1
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash step1.sh'
```

```text
10.20.30.0/24 dev ws0 proto kernel scope link src 10.20.30.70 
RTNETLINK answers: Network is unreachable
```

The only route is the workstation's own network, added automatically (`proto kernel`) when the address was assigned. There is no route that matches 10.20.40.10, so the kernel refuses to send at all. "Network is unreachable" on your own machine always means a missing route, not a remote problem.

**Step 2: add a default gateway and ask again.**

**Linux**

```bash
# Write step2.sh: give ws a default route via the router, then ask again for the portal and for a host on its own subnet
cat > step2.sh <<'SH'
ip -n ws route add default via 10.20.30.1
ip netns exec ws ip route get 10.20.40.10
ip netns exec ws ip route get 10.20.30.65
SH
# Build the lab in a throwaway namespace and run step 2
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash step2.sh'
```

```text
10.20.40.10 via 10.20.30.1 dev ws0 src 10.20.30.70 uid 0 
    cache 
10.20.30.65 dev ws0 src 10.20.30.70 uid 0 
    cache 
```

Read each line left to right: destination, `via` next hop (if any), the interface it leaves through, and the source address the host will use. You can ignore `uid 0` and the `cache` line here: `uid` is the user ID the lookup was made for (`ip route get` takes a `uid` option to ask on behalf of another user), 0 here because you're root inside the namespace. The portal goes via the router. Northstar's DNS server at 10.20.30.65 is on the local network, so it has no `via`: the workstation delivers it directly.

**Step 3: see longest-prefix match decide.** Keep the default route from step 2 and add a more specific route for part of the server network, pointing at a different next hop, 10.20.30.2.

**Linux**

```bash
# Write step3.sh: add the default route plus a more specific /26 route, then ask for two portal-side addresses
cat > step3.sh <<'SH'
ip -n ws route add default via 10.20.30.1
ip -n ws route add 10.20.40.0/26 via 10.20.30.2
ip netns exec ws ip route
ip netns exec ws ip route get 10.20.40.10
ip netns exec ws ip route get 10.20.40.100
SH
# Build the lab in a throwaway namespace and run step 3 (longest prefix wins)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash step3.sh'
```

```text
default via 10.20.30.1 dev ws0 
10.20.30.0/24 dev ws0 proto kernel scope link src 10.20.30.70 
10.20.40.0/26 via 10.20.30.2 dev ws0 
10.20.40.10 via 10.20.30.2 dev ws0 src 10.20.30.70 uid 0 
    cache 
10.20.40.100 via 10.20.30.1 dev ws0 src 10.20.30.70 uid 0 
    cache 
```

10.20.40.0/26 covers 10.20.40.0 to 10.20.40.63, so the portal at .10 now goes to 10.20.30.2. The address .100 is outside that /26, so only the default route matches it. One added line silently redirected traffic for the portal. That's exactly why route changes are a security event: whoever controls the routing table controls the path. The test route vanished with the lab when the command ended.

**Step 4: forwarding and the return path.** Turn forwarding off on the router, then on, and ping the portal each time. `ping` sends a small test message, an ICMP echo request, and waits for an echo reply. ICMP, the Internet Control Message Protocol, carries IP's tests and error reports; Module 5 covers it. `sysctl -w` changes a kernel setting, here `net.ipv4.ip_forward` (0 is off, 1 is on), and prints the new value; `-qw`, used later, does the same quietly. While each ping runs, `tcpdump` records what crosses the router's portal-side link into a file. The next lesson, Capturing and reading packets, teaches capture properly; for now, just read the result. Inside the namespace tcpdump needs `-Z root` to write its file, and the file still ends up owned by you. The `&` after a tcpdump line starts it in the background so the script can go on, `$!` is the process ID of that background job, `kill` stops it and `wait` waits until it has finished writing. `2>/dev/null` throws away tcpdump's status messages. The `grep` keeps only ping's result line, because the timing on the rest changes every run.

**Linux**

```bash
# Write step4.sh: ping the portal with forwarding off on the router, then on, capturing the router's portal side each time (ping -c2 two pings, -W1 wait 1 s for each)
cat > step4.sh <<'SH'
ip -n ws route add default via 10.20.30.1
ip netns exec rtr sysctl -w net.ipv4.ip_forward=0
ip netns exec rtr tcpdump -Z root -i rtr1 -nn -w fwd-off.pcap 2>/dev/null & sleep 1
ip netns exec ws ping -c2 -W1 10.20.40.10 | grep -o '.*packet loss'
sleep 1; kill $!; wait
ip netns exec rtr sysctl -w net.ipv4.ip_forward=1
ip netns exec rtr tcpdump -Z root -i rtr1 -nn -w fwd-on.pcap 2>/dev/null & sleep 1
ip netns exec ws ping -c2 -W1 10.20.40.10 | grep -o '.*packet loss'
sleep 1; kill $!; wait
SH
# Build the lab in a throwaway namespace and run step 4
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash step4.sh'
```

```text
net.ipv4.ip_forward = 0
2 packets transmitted, 0 received, 100% packet loss
net.ipv4.ip_forward = 1
2 packets transmitted, 0 received, 100% packet loss
```

Both pings fail the same way, but the identical symptom hides two different faults. Read the two captures. Reading a saved capture needs no special rights, so this runs as you, outside any namespace. `-t` leaves out the timestamps, and the `icmp` filter keeps only ping traffic. The first command counts the ICMP packets that crossed with forwarding off:

**Linux**

```bash
# Count the ICMP packets that crossed the router with forwarding off (wc -l counts lines)
tcpdump -nn -t -r fwd-off.pcap icmp 2>/dev/null | wc -l
# Show the ICMP packets that crossed it with forwarding on
tcpdump -nn -t -r fwd-on.pcap icmp 2>/dev/null
```

```text
0
IP 10.20.30.70 > 10.20.40.10: ICMP echo request, id 513, seq 1, length 64
IP 10.20.30.70 > 10.20.40.10: ICMP echo request, id 513, seq 2, length 64
```

With forwarding off, nothing crossed: the router dropped the requests. With it on, the requests reach the portal's network (the `id` value changes every run), but no reply comes back. Check the portal's table:

**Linux**

```bash
# Write step5.sh: show the portal's routing table and ask how it would reach the workstation
cat > step5.sh <<'SH'
ip netns exec portal ip route
ip netns exec portal ip route get 10.20.30.70
SH
# Build the lab in a throwaway namespace and run step 5
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash step5.sh'
```

```text
10.20.40.0/24 dev portal0 proto kernel scope link src 10.20.40.10 
RTNETLINK answers: Network is unreachable
```

The portal received the request but has no route back to 10.20.30.70. Routing is decided separately in each direction. Add the return route, and compare a ping to the router with a ping to the portal (the `grep` keeps each reply line up to its TTL):

**Linux**

```bash
# Write step6.sh: routes both ways and forwarding on, then ping the router and the portal and keep the part of each reply up to ttl=
cat > step6.sh <<'SH'
ip -n ws route add default via 10.20.30.1
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip -n portal route add default via 10.20.40.1
ip netns exec ws ping -c1 10.20.30.1 | grep -o '.*ttl=[0-9]*'
ip netns exec ws ping -c1 10.20.40.10 | grep -o '.*ttl=[0-9]*'
SH
# Build the lab in a throwaway namespace and run step 6
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash step6.sh'
```

```text
64 bytes from 10.20.30.1: icmp_seq=1 ttl=64
64 bytes from 10.20.40.10: icmp_seq=1 ttl=63
```

The router answers with `ttl=64`. The reply from the portal shows 63 because the router lowered it by one on the way back: one router between you and the portal.

### Asymmetric paths

That missing return route is a special case of a wider pattern. **Asymmetric routing** is when traffic between two hosts takes one path out and a different path back. On large networks it's normal: two internet providers, or two data center links, each carry one direction.

Asymmetry matters for security in two ways. First, devices that track connections, such as stateful firewalls, need to see both directions. If the reply comes back through a different firewall, that firewall sees a reply to a connection it never saw start, and it may drop it. You'll meet this again with firewalls in Module 6. Second, an investigator who captures on one link may see only half a conversation and wrongly conclude that the server never answered.

Linux hosts run a check of their own, reverse path filtering, set by `rp_filter`. In strict mode (1), the kernel drops an incoming packet if its route back to the sender would leave through a different interface; in loose mode (2), any route back will do; 0 turns the check off. Ubuntu sets loose mode in `/etc/sysctl.d/10-network-security.conf`, so an Ubuntu host tolerates asymmetric paths, but a host set to strict mode silently drops them. `sysctl` with a setting's name reads it as an ordinary user:

**Linux**

```bash
# Show this machine's reverse-path filter settings (0 off, 1 strict, 2 loose)
sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter
```

```text
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
```

The kernel uses the higher of the `all` value and the interface's own value.

### Routing control: who writes the table

So far you wrote routes by hand. A **static route** is one an administrator configures manually; it never changes unless someone changes it. **Dynamic routing** means routers exchange routing information with a routing protocol and update their tables automatically when links come and go.

Between organizations on the internet, that protocol is the **Border Gateway Protocol (BGP)**, specified in RFC 4271. Each network announces the address blocks it can deliver, and neighbors pass the announcements on. BGP was designed around trust between operators, which is why a **route hijack**, an announcement of address space the announcer has no right to, can spread. In the YouTube incident, the RIPE NCC's timeline shows Pakistan Telecom's announcement starting at 18:47 UTC. It was a /24, more specific than the /22 YouTube normally announced, so wherever it spread, longest-prefix match sent YouTube's traffic to Pakistan. YouTube began announcing the same /24 at 20:07 and at 20:18 announced more specific blocks, so longest-prefix match pulled traffic back. The upstream provider withdrew the bad routes at 21:01.

The main defense today is route origin validation, RFC 6811. Address holders publish signed records, in a system called the Resource Public Key Infrastructure (RPKI), saying which network may originate their address blocks, and routers that check them can reject announcements that contradict them. An announcement like Pakistan Telecom's would be marked invalid, but only networks that check would reject it. Origin validation doesn't check the rest of the path; Autonomous System Provider Authorization (ASPA), a proposal that does, was still an IETF draft in December 2026.

Inside data centers and cloud platforms, routing is increasingly centralized. Every router has a **control plane**, the functions that decide how packets should be handled, and a **data plane**, the resources that actually forward the packets. **Software-defined networking (SDN)**, as RFC 7426 defines it, is a programmable approach that separates the two through standardized interfaces, so one controller programs many forwarding devices. That makes the controller a high-value target: compromise it and you can rewrite every path at once.

### Check your understanding

1. A host's table contains `default via 10.20.30.1`, `10.20.40.0/24 via 10.20.30.5` and `10.20.40.128/25 via 10.20.30.9`. Which next hop does it use for 10.20.40.200, and why?
2. Pings from a workstation to a server fail, but a capture on the server's network shows the requests arriving. What is the most likely cause, and which command on the server confirms it?
3. A colleague can't see why a stateful firewall drops replies after a routing change sent outbound traffic through another device. Explain it to them.

## NAT and PAT

### The problem

Northstar's internal addresses, 10.20.30.0/24 and 10.20.40.0/24, come from private ranges that are not routed on the public internet. Northstar has one public address on its router, 203.0.113.2. Forty staff still need to reach websites. Something has to rewrite their addresses on the way out and back again on the way in.

### Rewriting addresses and ports

**Network address translation (NAT)** is a router rewriting the IP addresses in packets as they pass through it, and remembering each rewrite so replies can be translated back. RFC 3022 describes traditional NAT. Its "Basic NAT" maps each internal host to one address from a pool of public addresses. Its NAPT variant maps internal address and port pairs to a public address and port, so many hosts share one public address. NAPT is what most people call **port address translation (PAT)**, and it's what nearly every home and office router does.

Two directions matter:

- **Source NAT** rewrites the source address of outgoing packets. **Masquerade** is the Linux form of source NAT that automatically uses the address of the outgoing interface, so it keeps working if that address changes.
- **Destination NAT** rewrites the destination address of incoming packets, usually to send traffic arriving at the public address to an internal server. Home routers call this port forwarding.

The picture shows masquerade on Northstar's router: what changes on each side, and the record that lets the reply find its way back.

![The workstation 10.20.30.70 port 50694 sends to 198.51.100.25 port 80. Leaving through wan0, the router rewrites the source to 203.0.113.2 port 50694 and stores the mapping in its connection tracking table. The reply comes back to 203.0.113.2 port 50694 and the router rewrites the destination to 10.20.30.70. If two inside hosts use the same source port, the second gets a new outside port. The site's log shows only 203.0.113.2.](assets/04-05-nat-translation.svg)

### Worked example: what the internet and the portal each see

Extend the lab with an "internet" host. The router gets a WAN link at 203.0.113.2, the upstream host gets 203.0.113.1, and a test web server stands in for an internet site at 198.51.100.25. (These are reserved documentation addresses, so they never reach a real system.) This block creates `inet.sh`, which adds the internet side to the lab built by `lab.sh` and also sets up the working routes and forwarding from the first worked example:

**Linux**

```bash
# Write inet.sh (up to SH): add an internet host inet behind the router's wan0, plus the routes and forwarding from the first example
cat > inet.sh <<'SH'
#!/bin/bash
# Adds the internet host inet to the routing lab, plus the routes and forwarding
# from the first worked example. Run it after lab.sh in the same unshare -rnm command.
ip netns add inet; ip -n inet link set lo up
ip link add wan0 type veth peer name up0
ip link set wan0 netns rtr; ip link set up0 netns inet
ip -n rtr addr add 203.0.113.2/24 dev wan0
ip -n inet addr add 203.0.113.1/24 dev up0
ip -n inet addr add 198.51.100.25/32 dev lo
ip -n rtr link set wan0 up; ip -n inet link set up0 up
ip -n rtr route add default via 203.0.113.1
ip -n ws route add default via 10.20.30.1
ip -n portal route add default via 10.20.40.1
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
SH
```

Without translation, see what reaches the internet. This step pings the test site from the workstation while capturing on the internet host's link:

**Linux**

```bash
# Write nonat.sh: capture on the internet host's link while ws pings the test site twice
cat > nonat.sh <<'SH'
ip netns exec inet tcpdump -Z root -i up0 -nn -w nonat.pcap 2>/dev/null & sleep 1
ip netns exec ws ping -c2 -W1 198.51.100.25 | grep -o '.*packet loss'
sleep 1; kill $!; wait
SH
# Build the lab and the internet host in a throwaway namespace, then run the no-NAT step
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash inet.sh && bash nonat.sh'
# Show the ICMP packets that reached the internet host, with their (private) source address
tcpdump -nn -t -r nonat.pcap icmp 2>/dev/null
```

```text
2 packets transmitted, 0 received, 100% packet loss
IP 10.20.30.70 > 198.51.100.25: ICMP echo request, id 621, seq 1, length 64
IP 10.20.30.70 > 198.51.100.25: ICMP echo request, id 621, seq 2, length 64
```

The requests leave the router with source 10.20.30.70. The internet host has no route to that private address, so it can't answer. On the real internet, providers would drop such packets anyway.

**Step 1: add masquerade with nftables.** `nft` is the Linux tool for packet-filtering and translation rules. The rule says: for packets leaving through `wan0`, replace the source with the router's own address. You installed `nft` in Before you start; inside the lab, the router's namespace root can load rules, and they vanish with the lab.

This block creates the test web server, `server.py`. It replies with its own address and the client address it sees, and logs each request. Its small `Server` class skips a startup DNS lookup that would stall in the lab:

**Linux**

```bash
# Write server.py, a tiny web server that answers "hello from ADDRESS, you are CLIENT" and logs each client's address
cat > server.py <<'PY'
import http.server, socketserver, sys

addr, port = sys.argv[1], int(sys.argv[2])

class Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"hello from {addr}, you are {self.client_address[0]}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        sys.stderr.write(f"{self.client_address[0]} {fmt % args}\n")

class Server(http.server.HTTPServer):
    def server_bind(self):
        # skip HTTPServer's reverse DNS lookup of its own address, which stalls in the lab
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = addr, port

Server((addr, port), Hello).serve_forever()
PY
```

This block creates and runs `nat.sh`. It adds masquerade, starts servers on the test site and the portal (port 8443), captures the router's three links, sends one request from the workstation, then one each from the workstation and the portal forced onto source port 40000, then adds destination NAT and connects to the public address from the internet host. `curl -s` fetches a page and prints it without a progress display, and `--local-port` picks the source port. At the end, `$(jobs -p)` is replaced by the process IDs of everything the script started in the background, so `kill` stops the servers and captures:

**Linux**

```bash
# Write nat.sh (up to SH): add masquerade on wan0, start the two servers, capture the router's three links, make the requests, then add a port forward (dnat) from 443 to the portal's 8443 and test it
cat > nat.sh <<'SH'
#!/bin/bash
# NAT steps. Run after lab.sh and inet.sh in the same unshare -rnm command. Needs nft.
ip netns exec rtr nft add table ip nat
ip netns exec rtr nft 'add chain ip nat postrouting { type nat hook postrouting priority 100 ; }'
ip netns exec rtr nft add rule ip nat postrouting oifname "wan0" masquerade
ip netns exec rtr nft list table ip nat
ip netns exec inet python3 server.py 198.51.100.25 80 2>site.log &
ip netns exec portal python3 server.py 10.20.40.10 8443 2>portal.log &
ip netns exec rtr tcpdump -Z root -i rtr0 -nn -w inside.pcap 2>/dev/null &
ip netns exec rtr tcpdump -Z root -i wan0 -nn -w outside.pcap 2>/dev/null &
ip netns exec rtr tcpdump -Z root -i rtr1 -nn -w portal-side.pcap 2>/dev/null &
sleep 1
ip netns exec ws curl -s http://198.51.100.25/
ip netns exec ws curl -s --local-port 40000 http://198.51.100.25/
ip netns exec portal curl -s --local-port 40000 http://198.51.100.25/
ip netns exec rtr nft 'add chain ip nat prerouting { type nat hook prerouting priority -100 ; }'
ip netns exec rtr nft add rule ip nat prerouting iifname "wan0" tcp dport 443 dnat to 10.20.40.10:8443
ip netns exec inet curl -s --local-port 44100 http://203.0.113.2:443/
sleep 1; kill $(jobs -p); wait
SH
# Build the lab and the internet host in a throwaway namespace, then run the NAT steps
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash inet.sh && bash nat.sh'
```

```text
table ip nat {
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "wan0" masquerade
	}
}
hello from 198.51.100.25, you are 203.0.113.2
hello from 198.51.100.25, you are 203.0.113.2
hello from 198.51.100.25, you are 203.0.113.2
hello from 10.20.40.10, you are 203.0.113.1
```

The table at the top shows the rule in place; `nft` prints the priority you typed, 100, by its standard name, `srcnat`. Each `hello` line is one `curl` reply with the client address the server saw: first the three requests to the test site (two from the workstation, one from the portal), then the internet host's request to the router's public address.

Here's what each `nft` line in `nat.sh` does; Module 6 teaches nft properly. `add table ip nat` makes a table, a named container for rules, for IPv4 (`ip`). The first `add chain` line makes a chain in it: `type nat` holds translation rules, and `hook postrouting` attaches it where packets are about to leave the router. `priority 100` is the standard slot for source NAT. The single quotes stop the shell from reading the braces and semicolon. The `add rule` line matches packets whose outgoing interface name (`oifname`) is `wan0` and masquerades them. The prerouting chain attaches where packets have just arrived, at the destination NAT slot, -100 (`dstnat`). Its rule matches TCP packets that arrive on `wan0` (`iifname`) for port 443 and rewrites their destination to 10.20.40.10 port 8443.

**Step 2: compare both sides of the router.** Read the connection openings (SYN packets) from the inside and outside captures. The quoted filter keeps only packets whose one TCP flag is SYN. `-c1` keeps the first match on each link, which is the workstation's first request, `cut` drops the TCP options and `sed` labels each line:

**Linux**

```bash
# First SYN (connection opener) on the inside link; cut keeps the first two comma fields, sed adds the label
tcpdump -nn -c1 -r inside.pcap 'tcp[tcpflags] == tcp-syn' 2>/dev/null | cut -d, -f1-2 | sed 's/^/inside:  /'
# First SYN on the outside link, labeled the same way, to compare the source address after masquerade
tcpdump -nn -c1 -r outside.pcap 'tcp[tcpflags] == tcp-syn' 2>/dev/null | cut -d, -f1-2 | sed 's/^/outside: /'
```

```text
inside:  15:13:59.085213 IP 10.20.30.70.50694 > 198.51.100.25.80: Flags [S], seq 377978188
outside: 15:13:59.085231 IP 203.0.113.2.50694 > 198.51.100.25.80: Flags [S], seq 377978188
```

Same time, port and sequence number: the same packet (the values change every run). Only the source address changed. The reply came back to 203.0.113.2, and the router translated it back to 10.20.30.70.

**Step 3: two hosts on the same port.** To show the port part of PAT, the workstation and the portal both connected to the website from source port 40000. Outside the router, the last two SYNs to port 80 are those two connections:

**Linux**

```bash
# Last two SYNs to port 80 on the outside link: the two requests sent from local port 40000
tcpdump -nn -r outside.pcap 'dst port 80 and tcp[tcpflags] == tcp-syn' 2>/dev/null | cut -d, -f1-2 | tail -n 2
```

```text
15:13:59.090858 IP 203.0.113.2.40000 > 198.51.100.25.80: Flags [S], seq 2837549633
15:13:59.096908 IP 203.0.113.2.42851 > 198.51.100.25.80: Flags [S], seq 3724151999
```

Both connections now come from 203.0.113.2. The first kept port 40000; the second would have clashed, so the router gave it another port (it changes every run). This capture alone can't tell you which inside host got which port. The record is on the router, in the kernel's connection tracking table, conntrack for short: a list of current connections, each with its original and translated addresses and ports. Only a connection's first packet goes through the nat chain; the kernel stores the translation and applies it to every later packet and to the replies. An entry is removed some time after its connection ends, so unless the router logs translations, the mapping is gone.

**Step 4: read the web server's log.** For those two connections, `curl` printed `you are 203.0.113.2` both times, and the server's last two log lines agree:

**Linux**

```bash
# Last two lines of the test site's log: the client address it saw for each request
tail -n 2 site.log
```

```text
203.0.113.2 "GET / HTTP/1.1" 200 -
203.0.113.2 "GET / HTTP/1.1" 200 -
```

Two different internal machines, one identical log line each. If one of them did something malicious, the website's log alone could never say which.

**Step 5: destination NAT.** The second rule in `nat.sh` sends web traffic arriving at the router's public address on port 443 to the portal on port 8443. Read the incoming connection on the portal's side of the router:

**Linux**

```bash
# SYN to port 8443 on the portal's link: the forwarded request, after dnat
tcpdump -nn -r portal-side.pcap 'tcp port 8443 and tcp[tcpflags] == tcp-syn' 2>/dev/null | cut -d, -f1-2
```

```text
15:13:59.107644 IP 203.0.113.1.44100 > 10.20.40.10.8443: Flags [S], seq 3293873525
```

The last `hello` line shows the portal saw the upstream host, 203.0.113.1. The client asked for 203.0.113.2 port 443 and never learned that the portal or port 8443 exist. The portal is now reachable from the internet through one rule, which is exactly why every port-forward is an exposure decision.

### NAT is not a security control

Because outside hosts can't start connections to inside addresses, people treat NAT as a firewall. There's a grain of truth in it: a packet that arrives at the public address and matches no translation has nowhere to go inside, so unsolicited inbound traffic is dropped as a side effect. RFC 4787 calls this the NAT's filtering behavior. But it's a side effect, not a policy you choose. RFC 3022 is more careful: it says traditional NAT can be seen as providing privacy because sessions start from inside, and in the same breath that this "potentially makes debugging problems (including security violations) more difficult." NAT doesn't inspect anything, it passes whatever rides on a connection an inside host started, a single destination NAT rule exposes a server completely, and IPv6 networks often use no NAT at all. Filtering belongs to firewalls, taught in Module 6.

For investigations, NAT's real effect is on attribution. When an outside party reports abuse from 203.0.113.2 at a given time and source port, only the router's translation log can turn that into an internal host. If the router doesn't keep translation logs, or its clock is wrong, the trail ends there.

### Check your understanding

4. An external website's log shows an attack from your organization's public address. Why can't you identify the internal host from that log alone, and what record would let you?
5. What is the difference between masquerade and destination NAT, in terms of which address each rewrites?
6. A colleague says "the portal is safe because it's behind NAT." Give two reasons that is not enough.

## MTU and performance

### The problem

A Northstar researcher reports that the portal "half works": the login page loads, but uploading a large dataset hangs forever. Pings succeed. The help desk suspects an attack or a broken firewall. Often the real cause is packet size.

### MTU, fragmentation and path MTU discovery

Every link has a **maximum transmission unit (MTU)**: the largest IP packet, in bytes, it can carry in one piece. Ethernet's usual MTU is 1,500. Tunnels and some provider links have smaller ones, because they add their own headers.

When an IPv4 packet is larger than the next link's MTU, a router can split it into pieces. This is **fragmentation**, and the destination reassembles the pieces. Fragmentation costs performance, and attackers have long abused fragments to slip past filters that only inspect the first piece, so modern hosts avoid it.

Instead, hosts use **path MTU discovery (PMTUD)**, defined for IPv4 in RFC 1191. The sender sets the "don't fragment" (DF) bit on its packets. A router that can't forward a packet without fragmenting it drops it and sends back an ICMP "destination unreachable" message (type 3) with code 4, "fragmentation needed and DF set," including the MTU of the smaller link. The sender lowers its packet size to match. IPv6 routers never fragment at all: RFC 8201 has them drop oversize packets and return an ICMPv6 Packet Too Big message, so for IPv6 discovery isn't optional. In return, RFC 8200 requires every IPv6 link to carry at least 1,280 bytes.

### Worked example: finding the small link

Shrink the MTU of the router-to-portal link to 1,400, as a tunnel would. This block creates `mtu-lab.sh`, which does that and adds the working routes and forwarding; like `lab.sh`, it prints nothing:

**Linux**

```bash
# Write mtu-lab.sh (up to SH): working routes, plus a 1,400-byte MTU on the router to portal link
cat > mtu-lab.sh <<'SH'
#!/bin/bash
# Working routes plus a 1,400-byte link between router and portal.
# Run it after lab.sh in the same unshare -rnm command.
ip -n ws route add default via 10.20.30.1
ip -n portal route add default via 10.20.40.1
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip -n rtr link set rtr1 mtu 1400
ip -n portal link set portal0 mtu 1400
SH
```

`tracepath` discovers the path MTU hop by hop (install it first; see Before you start):

**Linux**

```bash
# Build the lab with the small link and trace the path MTU hop by hop to the portal (-n numbers only)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash mtu-lab.sh && ip netns exec ws tracepath -n 10.20.40.10'
```

```text
 1?: [LOCALHOST]                      pmtu 1500
 1:  10.20.30.1                                            0.031ms 
 1:  10.20.30.1                                            0.007ms 
 2:  10.20.30.1                                            0.011ms pmtu 1400
 2:  10.20.40.10                                           0.024ms reached
     Resume: pmtu 1400 hops 2 back 2 
```

It starts at the local MTU of 1,500, the router reports that the next link only takes 1,400, and the path completes at 1,400.

You can test a size yourself with ping, which WSL2 has. `-M do` sets DF, and `-s` sets the payload size. A 1,472-byte payload plus 28 bytes of ICMP and IP headers makes exactly 1,500 bytes. The `grep` drops ping's summary lines, and `sed` cuts the round-trip time off the reply line, because both change every run.

**Linux**

```bash
# Write pmtu.sh: ping with DF set (-M do) at payload sizes 1472 and 1372 (-s), keeping only the lines that show what happened
cat > pmtu.sh <<'SH'
ip netns exec ws ping -c2 -W1 -M do -s 1472 10.20.40.10 2>&1 | grep -E 'bytes of data|Frag needed|local error|bytes from' | sed 's/ time=.*//'
ip netns exec ws ping -c1 -W1 -M do -s 1372 10.20.40.10 2>&1 | grep -E 'bytes of data|Frag needed|local error|bytes from' | sed 's/ time=.*//'
SH
# Build the small-link lab in a throwaway namespace and run the two pings
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash mtu-lab.sh && bash pmtu.sh'
```

```text
PING 10.20.40.10 (10.20.40.10) 1472(1500) bytes of data.
From 10.20.30.1 icmp_seq=1 Frag needed and DF set (mtu = 1400)
ping: local error: message too long, mtu=1400
PING 10.20.40.10 (10.20.40.10) 1372(1400) bytes of data.
1380 bytes from 10.20.40.10: icmp_seq=1 ttl=63
```

The router answered the first ping with "Frag needed and DF set (mtu = 1400)," and the kernel remembered it: the second attempt failed locally with "message too long." A 1,400-byte packet goes through. Its reply line says 1380 bytes because ping counts only the ICMP part: the 1,372-byte payload plus the 8-byte ICMP header.

### The black hole

Now block those ICMP messages on the router, the way an over-eager firewall rule does, and try again. The rule drops the router's own "fragmentation needed" messages before they leave: its chain hooks `output`, the router's own outgoing packets, and the rule matches ICMP type `destination-unreachable` (type 3) with code `frag-needed` (code 4). Because the lab is rebuilt, the workstation starts with no remembered path MTU; on a real host you'd clear it with `ip route flush cache`. In a lab check, `ip route get 10.20.40.10` on `ws` showed `cache expires 600sec mtu 1400` after an oversized ping, and a plain `cache` after the flush. This block creates `blackhole.sh` and runs it:

**Linux**

```bash
# Write blackhole.sh (up to SH): an nft rule on the router that drops its own "frag needed" ICMP messages, then the same two pings
cat > blackhole.sh <<'SH'
#!/bin/bash
# Black hole step. Run after lab.sh and mtu-lab.sh in the same unshare -rnm command. Needs nft.
ip netns exec rtr nft add table ip filter
ip netns exec rtr nft 'add chain ip filter output { type filter hook output priority 0 ; }'
ip netns exec rtr nft add rule ip filter output icmp type destination-unreachable icmp code frag-needed drop
ip netns exec ws ping -c2 -W1 -M do -s 1472 10.20.40.10 | grep 'packet loss'
ip netns exec ws ping -c1 -W1 -M do -s 1372 10.20.40.10 | grep 'packet loss'
SH
# Build the small-link lab and run the black hole step
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash mtu-lab.sh && bash blackhole.sh'
```

```text
2 packets transmitted, 0 received, 100% packet loss, time 1008ms
1 packets transmitted, 1 received, 0% packet loss, time 0ms
```

Large packets vanish without a word, while small ones still work. `tracepath` is fooled too. `head -5` copies the part of `blackhole.sh` that loads the rule into `bh-rules.sh`, and `-m 5` stops after five hops:

**Linux**

```bash
# Copy only the first 5 lines (the nft rules, no pings) into bh-rules.sh
head -5 blackhole.sh > bh-rules.sh
# Build the small-link lab with the black hole rule and run tracepath (-m 5: at most 5 hops)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash mtu-lab.sh && bash bh-rules.sh && ip netns exec ws tracepath -n -m 5 10.20.40.10'
```

```text
 1?: [LOCALHOST]                      pmtu 1500
 1:  10.20.30.1                                            0.032ms 
 1:  10.20.30.1                                            0.007ms 
 2:  no reply
 3:  no reply
 4:  no reply
 5:  no reply
     Too many hops: pmtu 1500
     Resume: pmtu 1500 
```

After the router, every hop is `no reply`, and the result still says `pmtu 1500`: it never learned about the small link. This is a **PMTUD black hole**. RFC 2923 describes exactly the researcher's symptom: the connection's handshake and small exchanges succeed, but "bulk transfers fail with the first large packet and the connection eventually times out." The lesson for defenders is that blocking all ICMP is not a free security win; it breaks the network in ways that look like attacks.

The modern fix is packetization layer path MTU discovery (PLPMTUD: RFC 4821 for TCP, RFC 8899 for datagram protocols). The sender probes with larger packets and watches which ones arrive, so it doesn't depend on the ICMP report. Linux offers it for TCP through the `net.ipv4.tcp_mtu_probing` setting, but it isn't on everywhere, so still allow the ICMP messages.

### Bandwidth, latency and throughput

"Slow" means different things. **Bandwidth** is the maximum rate a link can carry, such as 1 gigabit per second. **Latency** is the time a packet takes to get there; ping's `time=` value is a round trip. **Throughput** is the rate a transfer actually achieves, which is limited by the slowest link, by latency, by lost and resent packets, and by problems like the MTU one above. A high-bandwidth link with high latency can still give a single connection poor throughput. When someone reports slowness, ask which of the three they mean before blaming the network or an attacker.

### Check your understanding

7. A classmate sends a 1,472-byte ping payload and is surprised the packet is 1,500 bytes. Explain where the other 28 bytes come from.
8. Users can load a web page's login form but large uploads hang, and pings work. Which problem fits these symptoms, and what kind of rule usually causes it?
9. A link is rated at 1 Gbit/s, but a file copy across it runs at 40 Mbit/s. Which of bandwidth, latency and throughput is 40 Mbit/s?

## Common mistakes

**Reading "Network is unreachable" as a remote failure.** That message comes from your own kernel: it has no route for the destination. Check `ip route get` on your host before blaming the far end.

**Fixing only one direction.** Routing is decided separately on the way out and on the way back. If requests arrive and replies don't, check the server's table and every router on the return path.

**Treating NAT as a firewall.** NAT hides addresses but enforces no policy, and one destination NAT rule exposes a server fully. Filter traffic with a firewall and treat every port-forward as an exposure decision.

**Losing attribution at the NAT.** An external report names only your public address and port. Without translation logs and accurate router time, you can't map it to an internal host. Turn those logs on before you need them.

**Blocking all ICMP for "security."** Dropping fragmentation-needed and Packet Too Big messages creates black holes where small traffic works and large transfers hang. Allow the ICMP messages path MTU discovery depends on.

## Try it

Parts 1 to 5 take about 30 minutes; Parts 6 and 7 take about 25 minutes each once GNS3 is installed and the sandbox is reserved. Work in `~/m4lab/routing-and-nat`, where the worked examples left `lab.sh`, `mtu-lab.sh`, `bh-rules.sh` and the capture files. Parts 1 to 5 run as you, with no `sudo`; Part 6 runs in GNS3, and Part 7 installs two packages and connects to Cisco's sandbox. Part 3 reads the captures that `nat.sh` made, so it needs the nftables install from Before you start. If you can't run the labs, make each prediction and then use the outputs in Check your answers. Write your answers in your notes.

**Part 1: predict routes with longest-prefix match.**

Purpose: read a routing table and choose a route the way the kernel does.

Do: a host shows this table:

```text
default via 10.20.30.1 dev ws0
10.20.30.0/24 dev ws0 proto kernel scope link src 10.20.30.70
10.20.40.0/24 via 10.20.30.1 dev ws0
10.20.40.64/26 via 10.20.30.8 dev ws0
```

For each destination, write the next hop (or "direct"): 10.20.30.65, 10.20.40.10, 10.20.40.70, 198.51.100.25. Then build the same table on `ws` and ask the kernel. `try1.sh` adds the three routes and runs `ip route get` once for each destination; the `for` loop works like the one in `lab.sh`.

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/routing-and-nat
# Write try1.sh: three routes on ws, then ask which route each of four destinations would take
cat > try1.sh <<'SH'
ip -n ws route add default via 10.20.30.1
ip -n ws route add 10.20.40.0/24 via 10.20.30.1
ip -n ws route add 10.20.40.64/26 via 10.20.30.8
for d in 10.20.30.65 10.20.40.10 10.20.40.70 198.51.100.25; do ip netns exec ws ip route get $d; done
SH
# Build the lab in a throwaway namespace and run Part 1
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash try1.sh'
```

Expected: four answers in the format you read in step 2, one per destination, in the order you listed them. A `via` address is the next hop; no `via` means direct delivery. Each should match your prediction.

If it differs: for a wrong prediction, list every route whose prefix contains the destination and keep the longest, as in step 3. If the script stops with an error instead, check that you ran it after `lab.sh` in the same `unshare` line.

**Part 2: find and fix a missing return route.**

Purpose: diagnose a one-way failure from the server's side, as in step 4.

Do: `try2.sh` sets up the workstation's route and forwarding, but gives the portal no way back. It pings, asks the portal how it would reach the workstation, adds a route for just the staff network, then asks and pings again.

**Linux**

```bash
# Write try2.sh: ping with no return route, check the portal's route back, add it, check and ping again
cat > try2.sh <<'SH'
ip -n ws route add default via 10.20.30.1
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip netns exec ws ping -c1 -W1 10.20.40.10 | grep -o '.*packet loss'
ip netns exec portal ip route get 10.20.30.70
ip -n portal route add 10.20.30.0/24 via 10.20.40.1
ip netns exec portal ip route get 10.20.30.70
ip netns exec ws ping -c1 -W1 10.20.40.10 | grep -o '.*packet loss'
SH
# Build the lab in a throwaway namespace and run Part 2
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash try2.sh'
```

Expected: the first ping loses its packet and the portal answers "Network is unreachable." After the new route, the portal's answer goes `via 10.20.40.1` and the second ping gets its reply. Note in your notes which host had the fault, and which command proved it.

If it differs: if the second ping still fails, check that the route's next hop is the router's address on the portal's network, 10.20.40.1, and that the `sysctl` line turns forwarding on in `rtr`.

**Part 3: trace a translated port back to an inside host.**

Purpose: see what it takes to attribute a connection that passed through PAT.

Do: in step 3 the router moved one of the two port-40000 connections to a new port. Find out which inside host that was. Masquerade changes addresses and ports but, as step 2 showed, not the sequence number, so you can match the outside SYN to an inside one. These commands list the SYNs to port 80 outside the router, on the workstation's side and on the portal's side:

**Linux**

```bash
# Last two SYNs to port 80 on the outside link (first two comma fields only)
tcpdump -nn -r outside.pcap 'dst port 80 and tcp[tcpflags] == tcp-syn' 2>/dev/null | cut -d, -f1-2 | tail -n 2
# SYNs to port 80 on the workstation's link
tcpdump -nn -r inside.pcap 'dst port 80 and tcp[tcpflags] == tcp-syn' 2>/dev/null | cut -d, -f1-2
# SYNs to port 80 on the portal's link
tcpdump -nn -r portal-side.pcap 'dst port 80 and tcp[tcpflags] == tcp-syn' 2>/dev/null | cut -d, -f1-2
```

Take the outside line whose source port is not 40000, note its `seq` value, and find the same value in one of the other two lists. Then answer: an outside service reports abuse from 203.0.113.2 at a given port and time, and you have no inside captures. What record would you need?

Expected: the times, ports and sequence numbers are your run's own, but exactly one inside line carries the same `seq` as the moved connection, and its source address names the host.

If it differs: if a file is missing or empty, rerun the `nat.sh` line from the NAT worked example in the same folder, then repeat all three commands, since every run creates new values.

**Part 4: size a ping for a 1,420-byte link, then hide the answer.**

Purpose: practise the MTU arithmetic, then see a black hole's symptom from the sender's side.

Do: first work out the largest `ping -M do -s` payload that crosses a link with an MTU of 1,420. Then make a copy of the MTU setup with that MTU. `sed 's/mtu 1400/mtu 1420/'` replaces the text `mtu 1400` with `mtu 1420` on each line, and `>` writes the result to a new file. `try4.sh` pings at 1,392 and 1,393 bytes; check that 1,392 is your answer. The first `unshare` line runs it on the plain path, and the second loads the black hole rule from `bh-rules.sh` first.

**Linux**

```bash
# Make mtu-1420.sh, a copy of mtu-lab.sh with MTU 1420 instead of 1400
sed 's/mtu 1400/mtu 1420/' mtu-lab.sh > mtu-1420.sh
# Write try4.sh: one ping with DF set at payload 1392, one at 1393
cat > try4.sh <<'SH'
ip netns exec ws ping -c1 -W1 -M do -s 1392 10.20.40.10 2>&1 | grep -E 'Frag needed|local error|bytes from' | sed 's/ time=.*//'
ip netns exec ws ping -c1 -W1 -M do -s 1393 10.20.40.10 2>&1 | grep -E 'Frag needed|local error|bytes from' | sed 's/ time=.*//'
SH
# Build the 1420 lab and run the two pings on the plain path
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash mtu-1420.sh && bash try4.sh'
# Same, with the black hole rule added first
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash mtu-1420.sh && bash bh-rules.sh && bash try4.sh'
```

Expected: on the plain path, the 1,392-byte ping gets a reply and the 1,393-byte ping gets "Frag needed and DF set (mtu = 1420)" from the router. With the black hole rule, the 1,392-byte reply still appears, but the 1,393-byte ping prints nothing at all.

If it differs: if both pings fail on the plain path, run `grep mtu mtu-1420.sh` and check both lines say 1420. If `bash bh-rules.sh` reports that `nft` is not found, install nftables as Before you start shows.

**Part 5: name the "slow".**

Purpose: separate bandwidth, latency and throughput in a real complaint.

Do: a researcher sends three facts. (a) Ping to the portal shows `time=180 ms`. (b) The office link is rated 500 Mbit/s. (c) A dataset copy averaged 12 Mbit/s. Write which measure each one is, and one question you'd ask next about (c).

Expected: one measure per fact, and a question that looks for what limits the transfer.

If it differs: reread Bandwidth, latency and throughput. Bandwidth is what a link can carry, latency is time, and throughput is what a transfer actually got.

**Part 6: watch OSPF lose and find a route in GNS3.**

Purpose: the lesson's routes were typed by hand. Larger networks let routers learn routes from each other with a dynamic routing protocol. Here two routers run **Open Shortest Path First (OSPF)** and you watch it find a route, lose it when a link fails and find it again.

Do: install GNS3 and its GNS3 VM as the setup page "GNS3" describes. GNS3 is a **network emulator**: each router runs real routing software, here FRRouting (FRR) in a container on the GNS3 VM, rather than a model of one. Then, in GNS3:

1. When GNS3 asks for a project, create a new one named `m4-ospf`.
2. Once only: select **File**, then **New template**, then **Install an appliance from the GNS3 server (recommended)**. Type `FRR` in the filter, open **Routers**, select **FRRDocker** and **Install**. Choose **Install the appliance on the GNS3 VM (recommended)**, then **Next** and **Finish**. GNS3 confirms that a template named FRRDocker was created. A red error about downloading the router's symbol is harmless.
3. Drag **FRRDocker** from the **Routers** list onto the workspace twice: FRRDocker-1 (R1 below) and FRRDocker-2 (R2). The first one takes about 30 seconds while the GNS3 VM pulls the image. Drag **VPCS**, GNS3's tiny virtual PC, from **End devices** twice: PC1 and PC2. When asked which server should run it, choose the GNS3 VM.
4. Select the **Add a link** tool and connect PC1 Ethernet0 to R1 eth1, R1 eth0 to R2 eth0, and R2 eth1 to PC2 Ethernet0.
5. Select **Start all** (the green play button) and confirm. Right-click each node and choose **Console**. The FRR consoles open in FRR's router shell, with a prompt such as `FRRDocker-1#`; the PCs show `PC1>`.
6. Type R1's lines in its console, pressing Enter after each. `terminal length 0` stops long output from pausing. The interface lines give eth0 the link address and eth1 the LAN gateway address. Under `router ospf`, each `network` line turns OSPF on for the interfaces whose address falls inside it, in area 0.

```text
terminal length 0
configure terminal
interface eth0
ip address 10.0.12.1/30
interface eth1
ip address 192.168.1.1/24
router ospf
network 10.0.12.0/30 area 0
network 192.168.1.0/24 area 0
end
```

7. Type R2's lines in its console:

```text
terminal length 0
configure terminal
interface eth0
ip address 10.0.12.2/30
interface eth1
ip address 192.168.2.1/24
router ospf
network 10.0.12.0/30 area 0
network 192.168.2.0/24 area 0
end
```

8. Give the PCs their address and gateway: type `ip 192.168.1.10/24 192.168.1.1` at PC1 and `ip 192.168.2.10/24 192.168.2.1` at PC2.
9. Wait about 40 seconds. On R1 run `show ip ospf neighbor` and `show ip route`. At PC1 run `ping 192.168.2.10` and `trace 192.168.2.10`.
10. Right-click the link between R1 and R2 and choose **Suspend**: GNS3 stops passing frames on it. OSPF routers send each other hellos and drop a neighbor they haven't heard from for the **dead interval**, so R1 doesn't notice at once. At once, run `show ip ospf neighbor` on R1. Wait about 40 seconds more and run it again, then `show ip route ospf`, and at PC1 `ping 192.168.2.10`.
11. Right-click the link and choose **Resume**. After about 15 seconds, run `show ip ospf neighbor` and `show ip route ospf` on R1 again.

Write in your notes: how long R1 kept R2 as a neighbor after the link stopped, what PC1's ping said once the route was gone, and which device said it.

Expected: before the break, R1 lists 192.168.2.1 as a neighbor in state `Full` and has a route `O>* 192.168.2.0/24 [110/20] via 10.0.12.2`; PC1's pings get replies, and its trace passes 192.168.1.1 and 10.0.12.2. Just after the Suspend, R1 still lists the neighbor, with its Dead Time counting down. Within 40 seconds the neighbor and the route are gone, and PC1's pings come back "Destination network unreachable" from 192.168.1.1. After the Resume, the neighbor and the route return.

If it differs: if R1 shows no neighbor before the break, check the links in step 4 in the Topology Summary pane, which lists what is connected to what, and that both routers have the 10.0.12.0/30 `network` line. If the FRRDocker drag fails, check that the GNS3 VM is running in the Servers Summary pane. Take the route away with Suspend, not by shutting down a router interface: on the PC used for this lesson, shutting an interface down and up left R1 without the route until OSPF was restarted.

**Part 7: break a return route on Cisco routers.**

Purpose: Part 2 found a missing return route between Linux namespaces. Here you find the same fault on Cisco IOS routers in Cisco Modeling Labs (CML), reached over a VPN, and meet a router that keeps two separate routing tables, called **virtual routing and forwarding (VRF)**.

Do: reserve the CML sandbox as the setup page "Cisco Modeling Labs (CML) sandbox" explains. Your reservation lists a VPN endpoint (a host name and port), a VPN username and password, and the routers' addresses and logins: R1 at 10.10.20.171 and R2 at 10.10.20.172, over Telnet. In a WSL terminal, install the OpenConnect VPN client and a Telnet client, then connect. Replace `VPN_ENDPOINT` and `VPN_USERNAME` with your reservation's values; OpenConnect asks for the VPN password, and `--no-dtls`, which Cisco's connection guide recommends, keeps the tunnel on TLS. Leave this terminal open: the VPN lasts while OpenConnect runs.

**Linux**

```bash
# Install the OpenConnect VPN client and a Telnet client
sudo apt install openconnect telnet
# Connect to the sandbox VPN; it asks for your VPN password
sudo openconnect VPN_ENDPOINT --user VPN_USERNAME --no-dtls
```

Then open a second WSL terminal and log in to R1 with the login your reservation shows:

**Linux**

```bash
# Open a Telnet session to router R1
telnet 10.10.20.171
```

1. At `R1>`, type the lines below. `show ip route` prints R1's routing table, and `show ip route vrf Mgmt-intf` prints a second table, the one that holds the address you just logged in to. Then `ping 1.1.1.2` tests the link to R2, and `ping 20.20.20.100 source e0/0` pings R2's LAN address from R1's own LAN address, 10.10.10.100.

```text
terminal length 0
show ip route
show ip route vrf Mgmt-intf
ping 1.1.1.2
ping 20.20.20.100 source e0/0
```

2. The last line fails with "% Invalid input detected": choosing a ping's source needs privileged mode. Type `enable`, give the enable password from your reservation, and run `ping 20.20.20.100 source e0/0` again.
3. Open a third WSL terminal, run `telnet 10.10.20.172` and log in to R2. Delete R2's route back to R1's LAN with these lines:

```text
enable
configure terminal
no ip route 10.10.10.0 255.255.255.0 1.1.1.1
end
```

4. Back at `R1#`, run `ping 20.20.20.100 source e0/0`, then a plain `ping 20.20.20.100`.
5. Put the route back at `R2#`, and check it:

```text
configure terminal
ip route 10.10.10.0 255.255.255.0 1.1.1.1
end
show ip route static
```

6. Leave each Telnet session with Ctrl+] and then `quit`, and stop the VPN with Ctrl+C in its terminal.

Write in your notes: which table holds 10.10.20.0/24 on R1, why the sourced ping failed after step 3 while the plain ping still worked, and which router had the fault.

Expected: OpenConnect prints a line beginning "Configured as" with your VPN address, and stays running. R1's main table has 1.1.1.0/24 and 10.10.10.0/24 connected and a static route `S 20.20.20.0 [1/0] via 1.1.1.2`, with no gateway of last resort; the `Mgmt-intf` table has 10.10.20.0/24 and its own default route via 10.10.20.254. Both pings succeed (`!!!!!`) before step 3. After it, the sourced ping prints `.....` and "Success rate is 0 percent (0/5)" while the plain ping still gets `!!!!!`. After step 5, `show ip route static` on R2 shows `S 10.10.10.0 [1/0] via 1.1.1.1` again.

If it differs: if OpenConnect can't find the host, check that the endpoint is just the host name and port from your reservation. If `telnet` waits and then fails, check that the OpenConnect terminal is still connected, and run Telnet in WSL: the VPN runs inside WSL, so Windows programs can't reach the sandbox through it. If the routers' addresses differ, use the ones your reservation lists.

## Summary

- Every host and router chooses a next hop from its routing table; the most specific matching route wins (longest-prefix match), and the default route catches everything else.
- `ip route get` shows exactly which route the kernel will use, and "Network is unreachable" means your own host has no route.
- Routers forward packets and lower the TTL; routing is decided separately in each direction, so asymmetric and missing return paths are common faults.
- Static routes are set by hand; dynamic routing, such as BGP between organizations, can spread a bad announcement, as in the 2008 YouTube hijack. Inside one network, OSPF drops a silent neighbor after its dead interval and withdraws the routes through it. SDN centralizes the control plane.
- NAT and PAT rewrite addresses and ports; destination NAT exposes internal servers. NAT is not a firewall, and it moves attribution into the router's translation records.
- Path MTU discovery depends on ICMP; blocking it creates black holes where small packets work and large transfers hang.
- Bandwidth, latency and throughput are different measures of "speed."

### Key terms

- **Routing:** The process of choosing the path a packet takes across networks.
- **Routing table:** A host's or router's list of destination networks and where to send packets for each.
- **Next hop:** The address of the router that should receive a packet next.
- **Default route:** The route that matches every destination (0.0.0.0/0), used when nothing more specific matches.
- **Default gateway:** The router a host sends traffic to when no more specific route matches.
- **Longest-prefix match:** The rule that the most specific matching route is chosen.
- **IP forwarding:** Receiving a packet addressed to another host and passing it on toward that host.
- **Time to live (TTL):** A counter in the IPv4 header that each router lowers; the packet is dropped at zero.
- **Asymmetric routing:** Traffic between two hosts taking a different path in each direction.
- **Static route:** A route an administrator configures by hand.
- **Dynamic routing:** Routers exchanging routing information through a protocol and updating their tables automatically.
- **Border Gateway Protocol (BGP):** The routing protocol networks use to announce address blocks to each other on the internet.
- **Route hijack:** An announcement of address space the announcer has no right to, which draws traffic away from its owner.
- **Open Shortest Path First (OSPF):** A dynamic routing protocol that routers inside one organization use to share the state of their links and compute routes.
- **Dead interval:** How long an OSPF router waits without hearing a hello from a neighbor before it drops that neighbor; 40 seconds by default in FRR.
- **Network emulator:** A tool that runs real network device software, such as a router's operating system, on virtual links.
- **Virtual routing and forwarding (VRF):** Separate routing tables inside one router, so traffic in one VRF can't use another's routes.
- **Control plane:** The functions that decide how packets should be handled and routed.
- **Data plane:** The resources that actually forward packets.
- **Software-defined networking (SDN):** A programmable networking approach that separates the control and data planes through standardized interfaces.
- **Network address translation (NAT):** A router rewriting packet addresses as they pass, and translating replies back.
- **Port address translation (PAT):** NAT that maps internal address and port pairs to a shared public address and assigned ports.
- **Source NAT:** Rewriting the source address of outgoing packets.
- **Masquerade:** Linux source NAT that automatically uses the outgoing interface's address.
- **Destination NAT:** Rewriting the destination address of incoming packets, often to reach an internal server.
- **Maximum transmission unit (MTU):** The largest IP packet a link can carry in one piece.
- **Fragmentation:** Splitting a packet that is too large for a link into pieces to be reassembled at the destination.
- **Path MTU discovery (PMTUD):** Finding the largest packet a whole path can carry by sending unfragmentable packets and listening for ICMP reports.
- **PMTUD black hole:** A path where oversize packets are dropped and the ICMP report never arrives, so large transfers hang.
- **Bandwidth:** The maximum rate a link can carry.
- **Latency:** The time a packet takes to travel, often measured as a round trip.
- **Throughput:** The rate a transfer actually achieves.

## Check your answers

1. **10.20.30.9.** All three routes match 10.20.40.200, but 10.20.40.128/25 (addresses .128 to .255) is the longest prefix, so it wins over the /24 and the default.
2. **The server has no route back to the workstation**, or its route back points the wrong way. On the server, `ip route get <workstation address>` shows it: "Network is unreachable" or an unexpected next hop.
3. **Because it sees only one direction.** A stateful firewall tracks connections from their start. If the outbound packets pass a different device, this firewall sees replies to a connection it never saw begin and may treat them as invalid and drop them.
4. **Because PAT makes every internal host share the public address.** The website's log shows only that address and a translated port. The router's translation log (or connection-tracking records), with accurate time, maps the public port back to the internal host.
5. **Masquerade rewrites the source address** of outgoing packets to the router's outside address. **Destination NAT rewrites the destination address** of incoming packets, usually to an internal server.
6. **NAT enforces no policy, and one destination NAT rule exposes the server directly**, as the worked example showed. Also, attacks can ride on connections the inside host starts, and IPv6 networks often have no NAT at all. Filtering is a firewall's job.
7. **Because ping adds headers.** The 1,472-byte payload gets an 8-byte ICMP header and a 20-byte IPv4 header: 1,472 + 8 + 20 = 1,500.
8. **A path MTU discovery black hole.** It's usually caused by a firewall rule that drops all ICMP, including the fragmentation-needed or Packet Too Big messages hosts depend on.
9. **Throughput.** 1 Gbit/s is the link's bandwidth; 40 Mbit/s is what the transfer actually achieved, limited by latency, loss or another bottleneck.

**Try it answers.**

1. 10.20.30.65: **direct** (on the local /24). 10.20.40.10: **10.20.30.1** (matches the /24 route; it's outside .64 to .127). 10.20.40.70: **10.20.30.8** (inside 10.20.40.64/26, the longest match). 198.51.100.25: **10.20.30.1** (only the default matches). The lab run:

```text
10.20.30.65 dev ws0 src 10.20.30.70 uid 0
    cache
10.20.40.10 via 10.20.30.1 dev ws0 src 10.20.30.70 uid 0
    cache
10.20.40.70 via 10.20.30.8 dev ws0 src 10.20.30.70 uid 0
    cache
198.51.100.25 via 10.20.30.1 dev ws0 src 10.20.30.70 uid 0
    cache
```

2. **The portal had the fault: no route back to the staff network.** `ip route get 10.20.30.70` on the portal proved it: `Network is unreachable` before the fix, a route via 10.20.40.1 after it, and then the ping got its reply. The run:

```text
1 packets transmitted, 0 received, 100% packet loss
RTNETLINK answers: Network is unreachable
10.20.30.70 via 10.20.40.1 dev portal0 src 10.20.40.10 uid 0
    cache
1 packets transmitted, 1 received, 0% packet loss
```

3. **The moved connection came from the portal, 10.20.40.10.** Its outside `seq` matches the portal-side SYN from 10.20.40.10 port 40000; the workstation kept port 40000 because it connected first. A run looked like this (your values will differ):

```text
18:31:39.308198 IP 203.0.113.2.40000 > 198.51.100.25.80: Flags [S], seq 363558288
18:31:39.314230 IP 203.0.113.2.54257 > 198.51.100.25.80: Flags [S], seq 2768997847
18:31:39.301389 IP 10.20.30.70.38462 > 198.51.100.25.80: Flags [S], seq 2454255875
18:31:39.308165 IP 10.20.30.70.40000 > 198.51.100.25.80: Flags [S], seq 363558288
18:31:39.314214 IP 10.20.40.10.40000 > 198.51.100.25.80: Flags [S], seq 2768997847
```

Without inside captures, you need the router's translation record (its NAT or conntrack log) for that public port and time, and the router's clock must be accurate. A real abuse report rarely comes with inside captures.

4. **1,392 bytes.** 1,420 minus 20 bytes of IPv4 header minus 8 bytes of ICMP header. On the plain path, 1,393 fails with "Frag needed and DF set (mtu = 1420)". With the black hole, the router's report never leaves, so the oversize ping just vanishes: small packets work and large ones disappear without a word. The two runs:

```text
1400 bytes from 10.20.40.10: icmp_seq=1 ttl=63
From 10.20.30.1 icmp_seq=1 Frag needed and DF set (mtu = 1420)
1400 bytes from 10.20.40.10: icmp_seq=1 ttl=63
```

5. (a) **Latency**, as a round trip. (b) **Bandwidth.** (c) **Throughput.** Good next questions: what is the latency and packet loss on the path, and do small transfers work while large ones hang (an MTU problem)?
6. **R1 kept R2 for up to 40 seconds, its dead interval, counted from the last hello it heard.** OSPF routers send hellos (every 10 seconds by default in FRR) and drop a neighbor only after the dead interval passes with none, so until then R1 still routed toward a dead link. Once the neighbor was gone, OSPF withdrew 192.168.2.0/24, and **R1, 192.168.1.1, answered PC1's pings with "Destination network unreachable"**: like the namespaces' "Network is unreachable", it means a router on the way has no route. After the Resume the neighbor came back within about 15 seconds and the route returned. The run, in GNS3 2.2.63 with FRR 10.3 (your times will differ):

```text
FRRDocker-1# show ip ospf neighbor
Neighbor ID     Pri State           Up Time         Dead Time Address         Interface                        RXmtL RqstL DBsmL
192.168.2.1       1 Full/DR         18.304s           31.697s 10.0.12.2       eth0:10.0.12.1                       0     0     0

FRRDocker-1# show ip route
IPv4 unicast VRF default:
O   10.0.12.0/30 [110/10] is directly connected, eth0, weight 1, 00:01:11
C>* 10.0.12.0/30 is directly connected, eth0, weight 1, 00:01:15
L>* 10.0.12.1/32 is directly connected, eth0, weight 1, 00:01:15
O   192.168.1.0/24 [110/10] is directly connected, eth1, weight 1, 00:01:10
C>* 192.168.1.0/24 is directly connected, eth1, weight 1, 00:01:13
L>* 192.168.1.1/32 is directly connected, eth1, weight 1, 00:01:13
O>* 192.168.2.0/24 [110/20] via 10.0.12.2, eth0, weight 1, 00:00:19

PC1> ping 192.168.2.10
84 bytes from 192.168.2.10 icmp_seq=1 ttl=62 time=2.547 ms

PC1> trace 192.168.2.10
trace to 192.168.2.10, 8 hops max, press Ctrl+C to stop
 1   192.168.1.1   1.745 ms  0.425 ms  0.271 ms
 2   10.0.12.2   1.077 ms  1.169 ms  0.981 ms
 3   *192.168.2.10   1.774 ms (ICMP type:3, code:3, Destination port unreachable)
```

The `show ip route` output is shown without its legend of codes: `O` is OSPF, `C` connected, `L` local, and `>*` marks the route in use. The ping printed five replies like the one shown. After the Suspend, the neighbor stayed `Full` for a while with its Dead Time falling (17.852s at one check), then `show ip ospf neighbor` printed only its header line, `show ip route ospf` listed only the two `O` lines for R1's own networks, 10.0.12.0/30 and 192.168.1.0/24, and PC1's ping got:

```text
*192.168.1.1 icmp_seq=1 ttl=64 time=0.088 ms (ICMP type:3, code:0, Destination network unreachable)
```

Pings 2 to 4 got the same answer as ping 1. In the trace, the final `*` and the `(ICMP type:3, code:3, Destination port unreachable)` mean PC2 itself answered.

7. **10.10.20.0/24 is in the Mgmt-intf VRF, and R2 had the fault.** The sourced ping left from 10.10.10.100, so R2's replies needed a route to 10.10.10.0/24, the one you deleted; R1's request arrived, but no reply came back. The plain ping left from R1's outgoing interface address, 1.1.1.1, on a network R2 reaches directly, so it still worked. As in Part 2, the fault sat on the far router while the symptom showed at the sender. The Mgmt-intf VRF keeps the sandbox's management network, the one you log in through, apart from the lab's own routes: R1's main table has no route to 10.10.20.0/24 at all. The run, in the CML 2.7 sandbox (legend of codes left out):

```text
R1>show ip route
Gateway of last resort is not set

      1.0.0.0/8 is variably subnetted, 2 subnets, 2 masks
C        1.1.1.0/24 is directly connected, Ethernet0/1
L        1.1.1.1/32 is directly connected, Ethernet0/1
      10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks
C        10.10.10.0/24 is directly connected, Ethernet0/0
L        10.10.10.100/32 is directly connected, Ethernet0/0
      20.0.0.0/24 is subnetted, 1 subnets
S        20.20.20.0 [1/0] via 1.1.1.2
R1>show ip route vrf Mgmt-intf

Routing Table: Mgmt-intf
Gateway of last resort is 10.10.20.254 to network 0.0.0.0

S*    0.0.0.0/0 [1/0] via 10.10.20.254
      10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks
C        10.10.20.0/24 is directly connected, Ethernet0/2
L        10.10.20.171/32 is directly connected, Ethernet0/2
R1>ping 1.1.1.2
Type escape sequence to abort.
Sending 5, 100-byte ICMP Echos to 1.1.1.2, timeout is 2 seconds:
!!!!!
Success rate is 100 percent (5/5), round-trip min/avg/max = 1/1/1 ms
R1>ping 20.20.20.100 source e0/0
                     ^
% Invalid input detected at '^' marker.

R1>enable
Password:
R1#ping 20.20.20.100 source e0/0
Type escape sequence to abort.
Sending 5, 100-byte ICMP Echos to 20.20.20.100, timeout is 2 seconds:
Packet sent with a source address of 10.10.10.100
!!!!!
Success rate is 100 percent (5/5), round-trip min/avg/max = 1/1/1 ms
```

After R2's route was deleted:

```text
R1#ping 20.20.20.100 source e0/0
Type escape sequence to abort.
Sending 5, 100-byte ICMP Echos to 20.20.20.100, timeout is 2 seconds:
Packet sent with a source address of 10.10.10.100
.....
Success rate is 0 percent (0/5)
R1#ping 20.20.20.100
Type escape sequence to abort.
Sending 5, 100-byte ICMP Echos to 20.20.20.100, timeout is 2 seconds:
!!!!!
Success rate is 100 percent (5/5), round-trip min/avg/max = 1/1/1 ms
```

And OpenConnect, as it connected (your address and expiry will differ):

```text
CSTP connected. DPD 30, Keepalive 20
Configured as 192.168.254.11, with SSL connected and DTLS disabled
Session authentication will expire at Sat Dec 26 08:55:20 2026
```

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- IETF, [RFC 4632: Classless Inter-domain Routing (CIDR)](https://www.rfc-editor.org/rfc/rfc4632.html), section 5.1: forwarding on a longest-match basis.
- IETF, [RFC 1812: Requirements for IP Version 4 Routers](https://www.rfc-editor.org/rfc/rfc1812.html), sections 2.3 and 5.3.1: routers reduce TTL by at least one and drop datagrams whose TTL reaches zero.
- IETF, [RFC 4271: A Border Gateway Protocol 4 (BGP-4)](https://www.rfc-editor.org/rfc/rfc4271.html).
- IETF, [RFC 6811: BGP Prefix Origin Validation](https://www.rfc-editor.org/rfc/rfc6811.html): validating the network that originates a route.
- IETF Datatracker, [ASPA-based AS_PATH Verification (draft-ietf-sidrops-aspa-verification)](https://datatracker.ietf.org/doc/draft-ietf-sidrops-aspa-verification/): still an Internet-Draft, not an RFC, in December 2026.
- RIPE NCC, [YouTube Hijacking: A RIPE NCC RIS case study](https://www.ripe.net/publications/news/youtube-hijacking-a-ripe-ncc-ris-case-study/) (2008): timeline of the February 24, 2008 hijack, and the routing data collected from peers around the world.
- IRTF (Informational), [RFC 7426: Software-Defined Networking (SDN): Layers and Architecture Terminology](https://www.rfc-editor.org/rfc/rfc7426.html), section 2: definitions of SDN, control plane and forwarding plane (section 3.1 notes it's also called the data plane).
- IETF, [RFC 3022: Traditional IP Network Address Translator (Traditional NAT)](https://www.rfc-editor.org/rfc/rfc3022.html), sections 2 and 6.1.
- nftables wiki, [Performing Network Address Translation (NAT)](https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_%28NAT%29): masquerade, snat and dnat hooks and priorities, and NAT's use of connection tracking (only a flow's first packet is matched against the nat chain).
- Ubuntu manpages, [nft(8)](https://manpages.ubuntu.com/manpages/noble/man8/nft.8.html): standard priority names (dstnat -100, srcnat 100), the masquerade and dnat statements, and ICMP code names such as frag-needed (4).
- IETF, [RFC 1191: Path MTU Discovery](https://www.rfc-editor.org/rfc/rfc1191.html), [RFC 8201: Path MTU Discovery for IP version 6](https://www.rfc-editor.org/rfc/rfc8201.html) and [RFC 2923: TCP Problems with Path MTU Discovery](https://www.rfc-editor.org/rfc/rfc2923.html) (black hole symptoms).
- IETF, [RFC 8200: Internet Protocol, Version 6 (IPv6) Specification](https://www.rfc-editor.org/rfc/rfc8200.html), sections 4.5 and 5: only sources fragment, and every link carries at least 1,280 bytes.
- IETF, [RFC 4821: Packetization Layer Path MTU Discovery](https://www.rfc-editor.org/rfc/rfc4821.html) and [RFC 8899: Packetization Layer Path MTU Discovery for Datagram Transports](https://www.rfc-editor.org/rfc/rfc8899.html): probing that doesn't rely on ICMP.
- Linux kernel documentation, [IP Sysctl](https://docs.kernel.org/networking/ip-sysctl.html): `rp_filter` modes and how `all` and per-interface values combine, and `tcp_mtu_probing`.
- Linux kernel documentation, [Netfilter Conntrack Sysfs variables](https://docs.kernel.org/networking/nf_conntrack-sysctl.html): how long connection tracking keeps entries.
- Linux man pages, [ip-route(8)](https://man7.org/linux/man-pages/man8/ip-route.8.html) and [tracepath(8)](https://man7.org/linux/man-pages/man8/tracepath.8.html); Ubuntu manpages, [ping(8)](https://manpages.ubuntu.com/manpages/noble/man8/ping.8.html): `-s` data bytes plus the 8-byte ICMP header, and `-M do`.
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html) and [user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html): the rootless labs.
- Canonical, [Ubuntu WSL noble image manifest](https://cloud-images.ubuntu.com/wsl/releases/noble/current/ubuntu-noble-wsl-amd64-wsl.manifest): the package list of the WSL image, which has no nftables, iputils-tracepath or tcpdump.
- GNS3 Documentation, [VPCS](https://docs.gns3.com/docs/emulators/vpcs) and [The GNS3 GUI](https://docs.gns3.com/docs/using-gns3/beginners/the-gns3-gui), read December 12, 2026: VPCS is included by default under End devices and asks which server runs it; the Topology Summary and Servers Summary panes.
- GNS3 appliance registry, [frr-docker.gns3a](https://github.com/GNS3/gns3-registry/blob/master/appliances/frr-docker.gns3a), read December 12, 2026: the FRRDocker appliance runs the `gns3/frr` image, and its console opens directly in FRR's vtysh.
- FRRouting documentation, [OSPFv2](https://docs.frrouting.org/en/latest/ospfd.html), read December 12, 2026: the `network` command enables OSPF on interfaces inside the prefix; hello interval 10 seconds and dead interval 40 seconds by default.
- Cisco DevNet, [DevNet Sandbox documentation](https://developer.cisco.com/docs/sandbox/) and [Connecting to Your Sandbox](https://developer.cisco.com/docs/sandbox/connection/), read December 12, 2026: free sandboxes reserved with a Cisco.com account; Cisco Secure Client needs a support contract, while OpenConnect needs none; `sudo openconnect <VPN_SERVER> --user <VPN_USERNAME> --no-dtls`; Ctrl+C disconnects.
- Cisco DevNet, [Cisco Modeling Labs (CML) sandbox](https://developer.cisco.com/sandbox/detail/cml-sandbox), read December 12, 2026: on demand, sessions of up to 2 days, CML 2.7, and the device table (R1 10.10.20.171 and R2 10.10.20.172 over Telnet).
- Output: every output from Parts 1 to 5 and the worked examples comes from the WSL2 Ubuntu 24.04 run, including the nftables and `tracepath` steps. Part 6 ran in GNS3 2.2.63 (GNS3 VM in VirtualBox 7.2, FRR 10.3) and Part 7 in the CML sandbox (CML 2.7.2) from WSL2 with OpenConnect 9.12, both on December 12, 2026.
- Further reading: [RFC 4787: NAT Behavioral Requirements for Unicast UDP](https://www.rfc-editor.org/rfc/rfc4787.html), on how NAT mappings are kept and expire; section 5 covers how a NAT filters unsolicited inbound packets.

---

Previous: [TCP, UDP and ports](04-04_tcp-udp.md) (Lesson 4.4)

[Module 4 overview](00_Module_overview.md)

Next: [Capturing and reading packets](04-06_packet-capture.md) (Lesson 4.6)

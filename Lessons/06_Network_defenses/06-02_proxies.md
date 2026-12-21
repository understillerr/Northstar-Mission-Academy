# Lesson 6.2: Proxies and load balancers

Module 6: Network defenses · about 115 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

Northstar's IT lead has two questions this week. The first comes from the security team: "If a workstation gets infected and starts sending research data to some website, would we even know where it went?" The second comes from the portal team: "The portal's logs say every single visitor came from the same address, 10.20.40.10. How are we supposed to investigate anything?"

Both answers involve a **proxy**: a program that sits between a client and a server, accepts the client's connection, and opens a separate connection of its own to the server on the client's behalf. Because a proxy handles every request that passes through it, it is a natural place to enforce rules (only approved sites, only healthy servers) and to write down who did what.

That position cuts both ways for security. An outbound proxy can block a site and record exactly which internal machine asked for it, which is often the best evidence an investigator has. But a proxy in front of servers also hides the real client from the servers behind it, and the header that's supposed to put that information back is easy to forge. This lesson teaches both kinds of proxy, what each one can and can't see, and how to read their logs without being fooled.

## Before you start

This lesson builds on Modules 4 and 5 and on the previous lesson:

- A TCP connection runs between exactly two endpoints, identified by their addresses and ports, from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- An HTTP request has a request line, a `Host` header and other `Name: value` headers, and HTTPS wraps all of it in encryption, from [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3).
- Names are turned into addresses before a connection starts, from [DNS](../05_Core_network_services/05-01_dns.md) (Lesson 5.1).
- A firewall rule on a router can drop traffic between two networks, from [Firewalls](06-01_firewalls.md) (Lesson 6.1).
- Network namespaces let you build several practice hosts on one machine, from [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The lab runs without `sudo` (the lab section shows how) and uses `ip`, `curl`, `openssl` and `python3`, which it already has, and `tcpdump`, which you installed in Lesson 4.5 ([Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5)). The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026. On the Ubuntu lab guest, first turn off Ubuntu's user namespace restriction for the session, as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this.
- How to read a script you didn't write: start at its usage line and entry point, find its inputs, outputs and the one line that decides what it does, then change one value and predict the result, from [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9). Use it on `fwdproxy.py`, `lb.py`, `backend.py` and the lab scripts in this lesson before you run them.
- The router's firewall rule needs nftables (the `nft` command), which the WSL2 Ubuntu 24.04 image doesn't include. You installed it in Lesson 4.5 ([Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5)); if `nft --version` says the command isn't found, install it once with the command below (this one step needs `sudo`). It adds three packages, enables nothing at boot, and the labs load rules only inside private namespaces, never on the real host.

```
sudo apt install nftables
```

## What you'll be able to do

- Explain how a forward proxy and a reverse proxy differ, and which side of a connection each one serves.
- Read a forward proxy's log and say which internal client requested which destination and whether it was allowed, and search it for the timed, rare, same-sized connections of malware calling its operator.
- Explain what a proxy can see in an HTTPS request sent with the CONNECT method, and what it can't.
- Describe how a load balancer uses health checks to stop sending traffic to a failed server.
- Read an X-Forwarded-For header, identify which part of it you can trust, and explain why trusting the rest is a spoofing hole.

## Forward proxies

### The problem

Without a proxy, every workstation talks to the internet directly. The router's firewall can see addresses and ports, but a modern website is usually just "some address, port 443." That tells an investigator very little, and it gives the security team no simple way to say "staff may reach these sites and no others."

The fix is to stop letting workstations out directly at all, and to send their web traffic through one controlled point instead.

### How a forward proxy works

A **forward proxy** is a proxy that acts for clients inside an organization when they reach servers outside it. The workstation doesn't connect to the website; it connects to the proxy and asks the proxy to fetch the page. The proxy decides whether the request is allowed, makes its own connection to the website, and passes the answer back.

Two separate TCP connections are involved: workstation to proxy, and proxy to website. The website's connection comes from the proxy's address, not the workstation's. (Many proxies, Squid in its default setup among them, also pass the workstation's address along in an `X-Forwarded-For` header, which the second half of this lesson explains, so don't count on a proxy to hide it.) That's why organizations pair a forward proxy with a firewall rule on the router that blocks workstations from reaching the internet directly. Without that rule, a user or a piece of malware can simply skip the proxy.

For plain HTTP, the client sends the proxy its normal request but with the full URL in the request line, such as `GET http://updates.example/ HTTP/1.1`, so the proxy knows where to go. The proxy can read and log the whole URL.

HTTPS is different, because the client wants encryption all the way to the website. It sends the proxy a request using the **CONNECT method**: an HTTP request that asks a proxy to open a raw connection to a host and port and then relay bytes in both directions without reading them. The request line names only the destination, such as `CONNECT updates.example:443`, and a few plain headers such as `Host` follow it. Any success answer (a 2xx status) means the tunnel is open. Most proxies send `200 Connection established`, but RFC 9110 doesn't require that wording. Then the client and the website perform their encrypted handshake through the proxy. The proxy sees the host name and port, how long the connection lasted and how many bytes moved. It does not see the path, the headers of the request sent inside the tunnel, or the page.

Some organizations want more than that, and configure their proxies to decrypt and re-encrypt HTTPS so they can inspect it. That technique, TLS interception (TLS is the encryption protocol HTTPS runs on), needs every workstation to trust a certificate the organization controls, and it has real privacy and security costs. Certificates and trust are explained in Module 9; for now, know that a proxy without interception sees destinations, not content.

A proxy enforces policy with lists. A **domain allowlist** names the only destinations the proxy will reach; everything else is refused. A denylist does the opposite, blocking named destinations and allowing the rest. An allowlist is stricter and is common for servers and lab instruments that only ever need a handful of sites. Staff browsing usually needs a denylist plus categories supplied by a vendor.

Normally a client must be configured to use the proxy. A **transparent proxy** intercepts traffic without any client configuration: the router quietly redirects outbound web traffic to the proxy. It's convenient, and users may not know their traffic passes through it. HTTPS is harder for it: the client never sent a CONNECT, so the proxy starts with only an address and port. Many such proxies then read the server name (SNI, from [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3)) in the client's first TLS message, which travels unencrypted, and allow or deny the connection by that name without decrypting anything. Squid calls this peek and splice. Seeing the pages themselves still needs interception. A newer TLS feature, Encrypted Client Hello (RFC 9849, March 2026), encrypts that first message, name included, so a proxy that relies on SNI loses the name.

Real deployments use mature software such as Squid for forward proxies. This lesson uses a short teaching proxy written in Python, `fwdproxy.py`, so you can read every line of what it does. It isn't for production use.

### Building the lab

You'll build a small copy of Northstar's network in your terminal:

- staff network 10.20.30.0/24: workstation `ws` (10.20.30.70)
- server network 10.20.40.0/24: the forward proxy `proxy` (10.20.40.80, port 3128), the load balancer `lb` (10.20.40.10, which `portal.lab.test` points to), and two portal servers, `web1` (10.20.40.11) and `web2` (10.20.40.12)
- a pretend internet host `inet` that answers for two websites: `updates.example` (198.51.100.20) and `files.example` (203.0.113.50)
- a router `rtr` joining them, with one firewall rule: staff machines may not send traffic straight to the internet

The `.example` names and the 198.51.100.0/24 and 203.0.113.0/24 addresses are reserved for documentation, and `.test` names such as `portal.lab.test` are reserved for private testing, so the lab can never touch a real site.

Read each file before you run anything. This block makes the lesson folder, enters it, and creates the teaching forward proxy, `fwdproxy.py`:

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m6lab/proxies && cd ~/m6lab/proxies
# Write fwdproxy.py (up to PY): a teaching forward proxy that reaches only allowlisted hosts and logs every request
cat > fwdproxy.py <<'PY'
"""Teaching forward proxy (stdlib only). Not for production: use Squid.
usage: python3 fwdproxy.py BIND_ADDR PORT ALLOWLIST_FILE LOGFILE
Handles plain HTTP (GET with a full URL) and HTTPS tunnels (CONNECT).
Only hosts named in the allowlist file are reached; everything is logged.
"""
import http.client, http.server, select, socket, sys, time
from urllib.parse import urlsplit

BIND, PORT, ALLOW, LOG = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
allowed = {line.strip().lower() for line in open(ALLOW) if line.strip()}

def log(client, method, target, status, nbytes):
    with open(LOG, 'a') as f:
        f.write('%s %s %s %s %d %d\n' % (time.strftime('%Y-%m-%dT%H:%M:%S%z'),
                client, method, target, status, nbytes))

class Proxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def deny(self, target):
        body = b'Blocked by Northstar proxy policy\n'
        self.send_response(403)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        log(self.client_address[0], self.command, target, 403, len(body))

    def do_GET(self):
        url = urlsplit(self.path)
        host, port = url.hostname, url.port or 80
        target = 'http://%s:%d%s' % (host, port, url.path or '/')
        if host is None or host.lower() not in allowed:
            return self.deny(target)
        upstream = http.client.HTTPConnection(host, port, timeout=5)
        upstream.request('GET', url.path or '/', headers={'Host': host})
        resp = upstream.getresponse()
        data = resp.read()
        self.send_response(resp.status)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        log(self.client_address[0], 'GET', target, resp.status, len(data))

    def do_CONNECT(self):
        host, _, port = self.path.rpartition(':')
        if host.lower() not in allowed:
            return self.deny(self.path)
        upstream = socket.create_connection((host, int(port)), timeout=5)
        self.send_response(200, 'Connection established')
        self.end_headers()
        total, socks = 0, [self.connection, upstream]
        while True:   # copy bytes both ways; the proxy can't read them
            ready, _, _ = select.select(socks, [], [], 10)
            if not ready:
                break
            for s in ready:
                data = s.recv(65536)
                if not data:
                    upstream.close()
                    log(self.client_address[0], 'CONNECT', self.path, 200, total)
                    return
                (upstream if s is self.connection else self.connection).sendall(data)
                total += len(data)

http.server.ThreadingHTTPServer((BIND, PORT), Proxy).serve_forever()
PY
```

`cat > fwdproxy.py <<'PY'` is a here-document: the shell writes every line up to the closing `PY` into the file, and the quotes around `PY` stop the shell from changing anything inside. You don't need to follow every line of Python (Module 8 teaches it). Look for four things. The `allowed = ...` line reads `allowlist.txt` into a set of names. In `do_GET` and in `do_CONNECT`, the line `if ... not in allowed:` is the whole policy: a name that isn't listed goes to `deny`, which answers 403 (Forbidden) and never contacts the site. Each `log(...)` call writes one line to the log file. And the `while True:` loop in `do_CONNECT` only copies bytes between the two connections and adds up how many moved; nothing in it reads them.

The lab also runs the portal's load balancer and its two backends. You'll read them closely in the next section; this block creates them now so the lab can start them. `lb.py` is a teaching load balancer, and `backend.py` is a portal server that answers with its own name:

**Linux**

```bash
# Write lb.py (up to PY): a teaching reverse proxy that health-checks its backends and sends requests to the healthy ones in turn
cat > lb.py <<'PY'
"""Teaching reverse proxy and round-robin load balancer (stdlib only).
Not for production: use nginx or HAProxy.
usage: python3 lb.py BIND_ADDR PORT BACKEND [BACKEND ...]   (BACKEND = ip:port)
Checks GET /health on every backend every 2 seconds and sends requests
only to healthy ones, in turn. Adds the client's address to X-Forwarded-For.
"""
import http.client, http.server, sys, threading, time

BIND, PORT, BACKENDS = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
healthy = {b: True for b in BACKENDS}
turn = 0
lock = threading.Lock()

def health_checks():
    while True:
        for b in BACKENDS:
            host, port = b.split(':')
            try:
                c = http.client.HTTPConnection(host, int(port), timeout=1)
                c.request('GET', '/health')
                ok = c.getresponse().status == 200
            except OSError:
                ok = False
            if ok != healthy[b]:
                print('%s health check: %s is now %s' % (time.strftime('%H:%M:%S'),
                      b, 'UP' if ok else 'DOWN'), flush=True)
            healthy[b] = ok
        time.sleep(2)

def pick():
    global turn
    with lock:
        live = [b for b in BACKENDS if healthy[b]]
        if not live:
            return None
        turn += 1
        return live[turn % len(live)]

class LB(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        backend = pick()
        if backend is None:
            self.send_error(503, 'No healthy backend')
            return
        xff = self.headers.get('X-Forwarded-For')
        xff = (xff + ', ' if xff else '') + self.client_address[0]
        host, port = backend.split(':')
        c = http.client.HTTPConnection(host, int(port), timeout=5)
        c.request('GET', self.path, headers={'Host': self.headers.get('Host', ''),
                                             'X-Forwarded-For': xff})
        r = c.getresponse()
        data = r.read()
        self.send_response(r.status)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

threading.Thread(target=health_checks, daemon=True).start()
http.server.ThreadingHTTPServer((BIND, PORT), LB).serve_forever()
PY
# Write backend.py (up to PY): a web backend that answers with its own name and logs the client address and X-Forwarded-For
cat > backend.py <<'PY'
"""Teaching web backend (stdlib only): answers with its own name and logs
the connecting address and any X-Forwarded-For header.
usage: python3 backend.py BIND_ADDR PORT NAME LOGFILE
"""
import http.server, sys, time

BIND, PORT, NAME, LOG = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]

class Backend(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = ('ok\n' if self.path == '/health' else 'Northstar portal, served by %s\n' % NAME).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        if self.path != '/health':
            with open(LOG, 'a') as f:
                f.write('%s %s from=%s xff=%s "GET %s"\n' % (time.strftime('%Y-%m-%dT%H:%M:%S%z'),
                        NAME, self.client_address[0], self.headers.get('X-Forwarded-For', '-'), self.path))

http.server.ThreadingHTTPServer((BIND, PORT), Backend).serve_forever()
PY
```

The lab script, `lab.sh`, builds the hosts, the two websites, the names and the firewall rule, then starts the proxy, the portal servers and the load balancer. Instead of running a DNS server, it gives every host the same short list of names: it writes `lab-hosts` and mounts it over `/etc/hosts`, but only inside the lab, so your real `/etc/hosts` never changes. A second script, `stop.sh`, ends every program still running in the lab's hosts. This block creates both:

**Linux**

```bash
# Write lab.sh (up to SH): staff and server networks, a pretend internet, the egress rule, the names, and every server; its comments mark each part
cat > lab.sh <<'SH'
#!/usr/bin/env bash
# Proxy lab: a staff network, a server network and a pretend internet.
# Builds the hosts and starts the servers. Run it inside unshare -rnm, as the
# lesson shows: the lab disappears when that command ends.
set -euo pipefail
D="$(pwd)"

for n in ws rtr proxy lb web1 web2 inet; do ip netns add "$n"; ip -n "$n" link set lo up; done

# The router holds two switches (bridges): br30 for staff, br40 for servers.
ip -n rtr link add br30 type bridge
ip -n rtr link add br40 type bridge
ip -n rtr addr add 10.20.30.1/24 dev br30
ip -n rtr addr add 10.20.40.1/24 dev br40
ip -n rtr link set br30 up
ip -n rtr link set br40 up
plug() {  # host, switch, address, gateway
  ip link add eth0 netns "$1" type veth peer name "p-$1" netns rtr
  ip -n rtr link set "p-$1" master "$2"
  ip -n rtr link set "p-$1" up
  ip -n "$1" link set eth0 up
  ip -n "$1" addr add "$3" dev eth0
  ip -n "$1" route add default via "$4"
}
plug ws    br30 10.20.30.70/24 10.20.30.1
plug proxy br40 10.20.40.80/24 10.20.40.1
plug lb    br40 10.20.40.10/24 10.20.40.1
plug web1  br40 10.20.40.11/24 10.20.40.1
plug web2  br40 10.20.40.12/24 10.20.40.1

# The pretend internet: one host answering for two documentation addresses.
ip link add wan0 netns rtr type veth peer name eth0 netns inet
ip -n rtr addr add 192.0.2.1/24 dev wan0
ip -n rtr link set wan0 up
ip -n inet addr add 192.0.2.2/24 dev eth0
ip -n inet link set eth0 up
ip -n inet addr add 198.51.100.20/32 dev lo
ip -n inet addr add 203.0.113.50/32 dev lo
ip -n inet route add 10.20.0.0/16 via 192.0.2.1
ip -n rtr route add 198.51.100.20/32 via 192.0.2.2
ip -n rtr route add 203.0.113.50/32 via 192.0.2.2
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1

# Policy: staff machines may not reach the internet directly.
ip netns exec rtr nft -f - <<'NFT'
table inet egress {
  chain forward {
    type filter hook forward priority 0; policy accept;
    iifname "br30" oifname "wan0" counter drop
  }
}
NFT

# Names for the lab and the two pretend websites, seen by every lab host.
cat > "$D/lab-hosts" <<'HOSTS'
127.0.0.1 localhost
10.20.40.10 portal.lab.test
10.20.40.80 proxy.lab.test
198.51.100.20 updates.example
203.0.113.50 files.example
HOSTS
mount --bind "$D/lab-hosts" /etc/hosts

mkdir -p "$D/site1" "$D/site2"
echo "Northstar instrument updates: version 4.2 available" > "$D/site1/index.html"
echo "Personal file sharing site" > "$D/site2/index.html"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=updates.example -addext subjectAltName=DNS:updates.example \
  -keyout "$D/site.key" -out "$D/site.crt" 2> /dev/null
ip netns exec inet nohup python3 -m http.server 80 --bind 198.51.100.20 --directory "$D/site1" > /dev/null 2>&1 &
ip netns exec inet nohup python3 -m http.server 80 --bind 203.0.113.50 --directory "$D/site2" > /dev/null 2>&1 &
ip netns exec inet nohup openssl s_server -quiet -accept 198.51.100.20:443 -www \
  -cert "$D/site.crt" -key "$D/site.key" > /dev/null 2>&1 &

# The forward proxy, the two portal backends and the load balancer.
echo "updates.example" > "$D/allowlist.txt"
ip netns exec proxy nohup python3 "$D/fwdproxy.py" 10.20.40.80 3128 "$D/allowlist.txt" "$D/proxy.log" > /dev/null 2>&1 &
ip netns exec web1 nohup python3 "$D/backend.py" 10.20.40.11 8080 web1 "$D/backend.log" > /dev/null 2>&1 &
ip netns exec web2 nohup python3 "$D/backend.py" 10.20.40.12 8080 web2 "$D/backend.log" > /dev/null 2>&1 &
sleep 1
ip netns exec lb nohup python3 -u "$D/lb.py" 10.20.40.10 80 10.20.40.11:8080 10.20.40.12:8080 > "$D/lb.log" 2>&1 &
sleep 2
SH
# Write stop.sh: stop every program still running in the lab's hosts
cat > stop.sh <<'SH'
#!/usr/bin/env bash
# Ends every program still running in the proxy lab's hosts.
# Run it last, inside the same unshare -rnm command as lab.sh.
for n in ws rtr proxy lb web1 web2 inet; do
  for p in $(ip netns pids "$n" 2>/dev/null); do kill "$p" 2>/dev/null; done
done
true
SH
```

Read `lab.sh` in blocks; its comments mark them. `set -euo pipefail` makes the script stop at the first command that fails instead of carrying on half-built, and `D="$(pwd)"` saves the lesson folder's path so every file lands there. `plug` is a small shell function that wires one host to a switch and gives it an address and a default route. The `nft -f -` block loads the router's one firewall rule. `mount --bind` lays `lab-hosts` over `/etc/hosts`. `openssl req` makes the HTTPS site's self-made certificate. Each line that ends in `&` starts a server in the background inside its host: `nohup` makes it ignore the hang-up signal, so it keeps running after the script ends, and `> /dev/null 2>&1` throws its screen output away (the load balancer's goes to `lb.log` instead). In `stop.sh`, `ip netns pids HOST` lists the process IDs of the programs running inside that host, and the loop kills each one.

Network namespaces normally need root. Every run line below starts with `unshare -rnm`: `-r` gives you a private user namespace where you're "root" only inside it (outside, it's still just you), and `-n` and `-m` give it its own network and its own mounts. The empty tmpfs on `/run` gives `ip netns` a throwaway place to keep the host names, and the private mounts are why the lab's `/etc/hosts` stays inside the lab. Each run line builds the lab with `lab.sh`, runs one step, and ends with `stop.sh`, which stops the lab's servers so none is left running unseen after the command ends. Then the hosts, links and rules disappear, so there's nothing to tear down and you can rerun any step. Each rebuild takes a few seconds, mostly waiting for the servers to start. The logs (`proxy.log`, `backend.log`, `lb.log`) and the capture file stay in the lesson folder, owned by you.

### Worked example: tracing outbound requests through the proxy

The security team's question was whether Northstar would know where an infected workstation sent data. Follow four requests from `ws` and see what the proxy records. Every command and output below comes from a real run of this lab.

**Step 1: try to skip the proxy.** The step asks for the website directly (`-sS` hides curl's progress meter but keeps its error messages, and `-m 3` gives up after 3 seconds), then lists the router's firewall rule with its counter. The first line clears any proxy log left from an earlier run:

**Linux**

```bash
# Delete any old proxy log (-f: no error if there is none)
rm -f proxy.log
# Write fwd1.sh: ws tries the update site directly (-m 3: give up after 3 s), then list the router's egress chain with its counters
cat > fwd1.sh <<'SH'
ip netns exec ws curl -sS -m 3 http://updates.example/
ip netns exec rtr nft list chain inet egress forward
SH
# In a throwaway user, network and mount namespace with an empty /run, build the lab, run the step, then stop everything (; runs stop.sh either way)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash fwd1.sh; bash stop.sh'
```

```text
curl: (28) Connection timed out after 3001 milliseconds
table inet egress {
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "br30" oifname "wan0" counter packets 3 bytes 180 drop
	}
}
```

The name resolved, but the router dropped the packets. The counter shows how many packets from the staff network (`br30`) toward the internet (`wan0`) were dropped: 3 packets: the workstation's first attempt to open the connection and two retransmissions of it, sent before curl gave up after 3 seconds. This rule is what makes the proxy unavoidable.

**Step 2: go through the proxy.** curl's `-x` option names the proxy to use:

**Linux**

```bash
# Write fwd2.sh: fetch the allowed site and the blocked one through the proxy (-x names the proxy)
cat > fwd2.sh <<'SH'
ip netns exec ws curl -sS -x http://proxy.lab.test:3128 http://updates.example/
ip netns exec ws curl -sS -x http://proxy.lab.test:3128 http://files.example/
SH
# Build the lab, fetch both sites through the proxy, stop everything
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash fwd2.sh; bash stop.sh'
```

```text
Northstar instrument updates: version 4.2 available
Blocked by Northstar proxy policy
```

`updates.example` is on the allowlist, so the proxy fetched the page. `files.example` isn't, so the proxy refused it with status 403 and never contacted the site.

**Step 3: use HTTPS.** The proxy's job changes to tunneling. `--cacert site.crt` tells curl to trust the lab website's self-made certificate, so the encrypted connection is checked properly instead of skipped. While the allowed request runs, `tcpdump` records the traffic on the proxy's interface into `https.pcap` (inside a namespace it needs `-Z root` to write the file; the file is still yours). The filter `tcp port 3128` keeps only the workstation-to-proxy side. The `&` at the end of the tcpdump line runs it in the background, `$!` is the process ID of that background job, and `kill $!; wait` stops the capture and waits for it to finish writing. On the curl line, `-v` (verbose) prints curl's conversation with the proxy and the website, `-o /dev/null` throws the page away, and `2>&1` sends curl's messages, which go to the error stream, into the pipe so `grep -E` can filter them:

**Linux**

```bash
# Write fwd3.sh: capture the proxy's port 3128 while ws fetches over HTTPS through it (--cacert trusts the lab certificate), keep the key lines; then try the blocked site over HTTPS
cat > fwd3.sh <<'SH'
ip netns exec proxy tcpdump -Z root -i eth0 -nn -w https.pcap tcp port 3128 2>/dev/null &
sleep 1
ip netns exec ws curl -v -sS -x http://proxy.lab.test:3128 --cacert site.crt https://updates.example/ -o /dev/null 2>&1 | grep -E 'CONNECT|Proxy replied|subject:|verify ok|^> GET'
sleep 1; kill $!; wait
ip netns exec ws curl -sS -x http://proxy.lab.test:3128 --cacert site.crt https://files.example/
SH
# Build the lab, run the HTTPS step, stop everything
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash fwd3.sh; bash stop.sh'
```

```text
* CONNECT tunnel: HTTP/1.1 negotiated
> CONNECT updates.example:443 HTTP/1.1
* CONNECT phase completed
* CONNECT tunnel established, response 200
*  subject: CN=updates.example
*  SSL certificate verify ok.
> GET / HTTP/1.1
curl: (56) CONNECT tunnel failed, response 403
```

The `grep` keeps the lines that matter from curl's long verbose output. The order tells the story:

1. curl asks the proxy for a tunnel to `updates.example:443`. This request line and the few plain headers sent with it (the capture below shows its `Host` header) are all the proxy reads.
2. The proxy agrees, and from then on it just copies bytes.
3. curl checks the website's certificate through the tunnel, and it's valid for `updates.example`.
4. Only then does curl send `GET /`, and that request travels encrypted inside the tunnel, invisible to the proxy.

The CONNECT to `files.example` was refused before any tunnel existed.

Now check what crossed the wire in readable form. Reading a saved capture needs no special rights, so this runs as you, outside any namespace. `-A` prints each packet's bytes as text, which also prints a few random characters before the readable part, so the first `grep` keeps only the request line, the `Host` header and the proxy's answer. In it, `-a` makes grep treat the binary-looking capture as text, `-o` prints only the part that matched instead of the whole line, and `-E` allows `|` (or) and `+` (one or more) in the pattern. The second grep's `-c` prints a count of matching lines instead of the lines, here lines that contain `GET / HTTP`:

**Linux**

```bash
# Read the capture as text and pull out the CONNECT line, Host lines and the proxy's 200 reply
tcpdump -nn -A -r https.pcap 2>/dev/null | grep -aoE '(CONNECT|Host:) [a-z0-9.:]+|HTTP/1\.[01] 200 [A-Za-z ]+'
# Count lines where a GET request shows in readable text (inside the tunnel it is encrypted)
tcpdump -nn -A -r https.pcap 2>/dev/null | grep -ac 'GET / HTTP'
```

```text
CONNECT updates.example:443
Host: updates.example:443
HTTP/1.0 200 Connection established
0
```

The CONNECT request and the proxy's answer crossed in plain text. The `GET /` that curl sent a moment later doesn't appear anywhere in the capture, because it traveled inside the encrypted tunnel. After the proxy's answer, every packet between the workstation and the proxy carried encrypted bytes.

**Step 4: read the proxy log.** Each line records the time, the client address, the method, the destination, the status and a byte count. For GET and refused requests the count is the size of the page sent back (52 bytes is the one-line update notice); for CONNECT it is every byte copied through the tunnel. The log is a file in your lesson folder, so you read it as yourself:

**Linux**

```bash
# Print the proxy's log
cat proxy.log
```

```text
2026-11-09T08:07:05+0000 10.20.30.70 GET http://updates.example:80/ 200 52
2026-11-09T08:07:05+0000 10.20.30.70 GET http://files.example:80/ 403 34
2026-11-09T08:07:09+0000 10.20.30.70 CONNECT updates.example:443 200 7309
2026-11-09T08:07:11+0000 10.20.30.70 CONNECT files.example:443 403 34
```

This is the answer to the security team. Northstar would know which internal machine (10.20.30.70) tried to reach which site, when, whether it was allowed and roughly how much data moved. For HTTPS it would know the site name but not the pages. The byte count on the allowed CONNECT line is the whole encrypted exchange in both directions, handshake included; it changes a little from run to run. A sudden tunnel carrying hundreds of megabytes to a site nobody uses would be exactly the clue an investigator looks for.

### Hunting command and control in a proxy log

Malware on a workstation is little use to its operator until it can ask for instructions and send results back. That channel is called command and control, or C2. Most C2 hides in web traffic, because web traffic is what every network lets out. Where the proxy is the only way out, that's good news: every C2 connection has to pass through it, and gets a log line like any other. Finding those lines among a day of ordinary browsing is called hunting, and four traits make them findable even when each is a CONNECT tunnel you can't read:

- **Regular timing.** The malware checks in on a timer. People click in bursts and then go quiet.
- **Similar sizes.** A check-in that asks "anything for me?" and hears "no" moves about the same number of bytes each time.
- **A rare destination.** The whole company uses the mail site. One machine uses the attacker's server.
- **All hours.** The malware doesn't go home at 18:00.

Start with what a timer looks like in this lab's own log. The step fetches the update site over HTTPS six times, 2 seconds apart, as a script standing in for malware would:

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/proxies
# Write beacon.sh: fetch the update site through the proxy six times, 2 seconds apart
cat > beacon.sh <<'SH'
for i in 1 2 3 4 5 6; do
  ip netns exec ws curl -sS -o /dev/null -x http://proxy.lab.test:3128 --cacert site.crt https://updates.example/
  sleep 2
done
SH
# Build the lab, run the timed fetches, stop everything
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash beacon.sh; bash stop.sh'
# Show the six newest lines of the proxy log
tail -6 proxy.log
```

```text
2026-12-03T18:55:28-0700 10.20.30.70 CONNECT updates.example:443 200 7339
2026-12-03T18:55:30-0700 10.20.30.70 CONNECT updates.example:443 200 7340
2026-12-03T18:55:32-0700 10.20.30.70 CONNECT updates.example:443 200 7341
2026-12-03T18:55:35-0700 10.20.30.70 CONNECT updates.example:443 200 7341
2026-12-03T18:55:37-0700 10.20.30.70 CONNECT updates.example:443 200 7340
2026-12-03T18:55:39-0700 10.20.30.70 CONNECT updates.example:443 200 7341
```

Six tunnels to one name, a steady 2 or 3 seconds apart (the log's clock counts whole seconds), each within a few bytes of the others. No line is suspicious alone. The row of them is. Your times and byte counts will differ slightly.

Six lines are easy to see. A real log has hundreds of thousands, so you compute. The next block writes two short Python tools. `mkday.py` makes a made-up day of proxy log for nine staff workstations in this lab's format: bursts of browsing in working hours, an hourly update check from every machine, and one planted check-in every five minutes or so from one machine. Its random numbers start from a fixed seed, so your file matches this one. `hunt.py` groups the lines by client and destination. For every pair with at least 20 requests it prints how many clients use that destination, the median gap between requests, how much the gaps vary and how much the sizes vary (each as a percentage of its average: low means steady), and in how many of the day's 24 hours the pair was seen.

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/proxies
# Write mkday.py (up to PY): a made-up day of proxy log with browsing, hourly update checks and one planted check-in
cat > mkday.py <<'PY'
"""Write proxy-day.log: one made-up day of forward proxy log in this lab's format (teaching data, fixed seed)."""
import random
from datetime import datetime, timedelta, timezone
r = random.Random(62)
day = datetime(2026, 11, 9, tzinfo=timezone.utc)
clients = ['10.20.30.%d' % n for n in range(70, 79)]
sites = ['mail', 'calendar', 'search', 'news', 'papers', 'maps', 'video', 'weather', 'docs', 'shop']
rows = []
for c in clients:
    for _ in range(r.randint(30, 45)):              # browsing: bursts between 08:00 and 18:00
        t = 8 * 3600 + r.random() * 10 * 3600
        site = r.choice(sites) + '.example:443'
        for _ in range(r.randint(3, 12)):
            t += r.random() * 20
            rows.append((t, c, site, r.randint(2000, 900000)))
    t = r.random() * 3600                           # every machine: an update check about once an hour
    while t < 86400:
        rows.append((t, c, 'updates.example:443', r.randint(7280, 7340)))
        t += 3600 + r.uniform(-5, 5)
t = 140.0                                           # one machine: a check-in about every five minutes
while t < 86400:
    rows.append((t, '10.20.30.74', 'cdn-metrics.example:443', r.randint(5150, 5250)))
    t += 300 + r.uniform(-20, 20)
with open('proxy-day.log', 'w') as f:
    for t, c, site, size in sorted(rows):
        f.write('%s %s CONNECT %s 200 %d\n' % ((day + timedelta(seconds=int(t))).strftime('%Y-%m-%dT%H:%M:%S%z'), c, site, size))
print('wrote proxy-day.log: %d lines' % len(rows))
PY
# Write hunt.py (up to PY): per client and destination, how regular the timing and sizes are and how many clients share the destination
cat > hunt.py <<'PY'
"""List client and destination pairs in a proxy log by how regular their timing is (teaching tool).
Usage: python3 hunt.py LOGFILE"""
import statistics, sys
from collections import defaultdict
from datetime import datetime
pairs, users = defaultdict(list), defaultdict(set)
for line in open(sys.argv[1]):
    when, client, method, target, status, size = line.split()
    host = target.rsplit(':', 1)[0]
    pairs[client, host].append((datetime.strptime(when, '%Y-%m-%dT%H:%M:%S%z'), int(size)))
    users[host].add(client)
out = []
for (client, host), seen in pairs.items():
    if len(seen) < 20:
        continue
    times = sorted(t for t, _ in seen)
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
    sizes = [s for _, s in seen]
    out.append((100 * statistics.pstdev(gaps) / statistics.mean(gaps), client, host, len(seen), len(users[host]),
                statistics.median(gaps), 100 * statistics.pstdev(sizes) / statistics.mean(sizes), len({t.hour for t in times})))
print('%-12s %-20s %5s %7s %8s %8s %8s %5s' % ('client', 'destination', 'reqs', 'clients', 'gap s', 'gap var', 'size var', 'hours'))
for var, client, host, n, shared, gap, svar, hours in sorted(out)[:12]:
    print('%-12s %-20s %5d %7d %8.0f %7.0f%% %7.0f%% %5d' % (client, host, n, shared, gap, var, svar, hours))
print('%d pairs with 20 or more requests; the 12 steadiest are shown' % len(out))
PY
# Make the day's log
python3 mkday.py
# List the steadiest client and destination pairs
python3 hunt.py proxy-day.log
```

```text
wrote proxy-day.log: 2832 lines
client       destination           reqs clients    gap s  gap var size var hours
10.20.30.74  updates.example         24       9     3600       0%       0%    24
10.20.30.70  updates.example         24       9     3601       0%       0%    24
10.20.30.72  updates.example         24       9     3599       0%       0%    24
10.20.30.75  updates.example         24       9     3600       0%       0%    24
10.20.30.77  updates.example         24       9     3602       0%       0%    24
10.20.30.71  updates.example         24       9     3599       0%       0%    24
10.20.30.78  updates.example         24       9     3599       0%       0%    24
10.20.30.73  updates.example         24       9     3599       0%       0%    24
10.20.30.76  updates.example         24       9     3602       0%       0%    24
10.20.30.74  cdn-metrics.example    289       1      298       4%       1%    24
10.20.30.74  docs.example            27       9        9     232%      62%     6
10.20.30.72  video.example           22       8       13     254%      65%     4
70 pairs with 20 or more requests; the 12 steadiest are shown
```

Read the table from the top: the steadiest pairs come first. Nine of them are every workstation's hourly check with `updates.example`: very regular and around the clock, and shared by all nine clients. That's what known software on every machine looks like, and a hunter learns to recognize it and set it aside. One line is different in the column that matters. 10.20.30.74 reached `cdn-metrics.example` hundreds of times, about 300 seconds apart, in all 24 hours, with sizes that barely moved, and it is the only client that ever went there. Regular, same-sized, rare and sleepless: that pair goes to the top of the list. Below them, browsing looks nothing like either: gaps and sizes that vary by more than their own average.

The planted check-in varies its wait by up to 20 seconds each way, as real malware does to avoid a perfectly even rhythm, and it still stands out, because a few percent of variation is nothing like a person's. What the table gives you is a shortlist and not a verdict. Backup agents, chat clients and telemetry all poll on timers. The next questions go elsewhere: which program on 10.20.30.74 opened those tunnels (the endpoint's own logs, Module 14), what else is known about the name (Module 19), and whether to block it at the proxy today.

Know where the method runs out. A check-in once a day gives too few points to measure. C2 that hides inside a service everyone uses, such as a big cloud storage or chat provider, fails the rarity test. And without TLS interception you have names, times and sizes only. Production proxies log more per request than this lab's: Squid's native log line, for example, also carries how long the transaction took, the user name when the proxy makes users sign in, and the content type, and each of those gives a hunter another column to compare.

### Check your understanding

1. A manager asks why installing the forward proxy isn't enough on its own. Explain why it needs a matching firewall rule on the router.
2. A workstation sends `CONNECT updates.example:443` through the proxy and then downloads a page. List two things the proxy can record about that request and two things it can't see.
3. Northstar's lab instruments only need to reach one vendor's update site. Would you give them an allowlist or a denylist, and why?

## Reverse proxies and load balancers

### The problem

The portal team has the opposite problem. Northstar's portal runs on two servers, `web1` and `web2`, so it survives one of them failing. Staff shouldn't need to know two addresses or pick one. And if one server crashes at 02:00, nobody should have to edit DNS before the portal works again.

### How a reverse proxy works

A **reverse proxy** is a proxy that acts for servers: clients connect to it as if it were the website, and it passes each request to a server behind it. Each server behind it is a **backend**: a server that actually produces the responses a reverse proxy or load balancer returns.

Because clients only ever talk to the reverse proxy, the backends can stay on a private network that clients can't reach. A reverse proxy is also a convenient single place to handle encryption, add security headers or place a web application firewall in front of an application (Module 21 covers web defenses).

A **load balancer** is a reverse proxy that spreads requests across several backends so their combined capacity is larger than any one of them. The simplest rule for choosing a backend is **round robin**: send each new request to the next backend in turn.

A load balancer also needs to know which backends are working. A **health check** is a regular test request a load balancer sends to each backend to confirm it's working, so it can stop sending traffic to a backend that fails. HAProxy's documentation makes the point that a check should match the failure you care about: a simple ping would say a server is fine even if its web service has crashed.

Load balancers work at different layers. **Layer 4 load balancing** forwards TCP connections based on addresses and ports, without reading their contents. It's fast but blind to the request. **Layer 7 load balancing** reads each HTTP request and can choose a backend by path, header or cookie, at the cost of more processing. The teaching load balancer in this lab, `lb.py`, which you created when you built the lab, works at layer 7, as nginx and HAProxy in HTTP mode do. Read it now with this section in mind: `health_checks` asks every backend for `/health` every 2 seconds and prints a line whenever one changes state, `pick` chooses the next healthy backend in turn, and `do_GET` passes the request on with an `X-Forwarded-For` header (explained below). The two lines that start `xff =` build that header: they take any value the client sent and add the client's address on the end. If no backend is healthy, `do_GET` answers 503 (Service Unavailable) instead.

Each portal backend runs `backend.py`. It answers with its own name, so you can see which backend served you, and it writes one line to `backend.log` for each request: who connected (`from=`) and what `X-Forwarded-For` said (`xff=`). The `f.write(...)` line near the end does this, and it skips the load balancer's `/health` checks so they don't fill the log.

The picture puts the two kinds of proxy side by side: the forward proxy you traced in the first half, and the load balancer you're about to test.

![Two kinds of proxy. Top: a forward proxy works for clients. A staff workstation inside the organization connects to the proxy, the proxy checks its allowlist and opens its own connection to the website on the internet, and the router drops any direct connection from staff to the internet. Bottom: a reverse proxy, here a load balancer, works for servers. Clients connect to it as if it were the website, and it passes each request to one of two backends, adding the client's address in X-Forwarded-For.](assets/06-02-forward-reverse-proxy.svg)

### The logging trap and X-Forwarded-For

Every request a backend receives comes from the load balancer. That's the portal team's complaint: their logs show 10.20.40.10 for every visitor. The original client's address only exists in the load balancer's own connection.

The common fix is a header. **X-Forwarded-For** is an HTTP request header in which each proxy appends the address it received the request from, so a backend can see the chain of addresses a request passed through. It started as a non-standard convention. RFC 7239 later defined a standard `Forwarded` header for the same job, but X-Forwarded-For is still everywhere.

Here is the trap. A header is just text the client sends, and the client can send any text it likes. RFC 7239 warns that its own `Forwarded` header "cannot be relied upon to be correct", because any node on the path, including the client, can change it; the same is true of X-Forwarded-For. A proxy appends to whatever value it received, so a forged value stays in the header, in front of the real one.

The rule that follows: only trust entries that were added by proxies you control, reading from the right. Everything to the left of your own proxy's entry came from the client and may be fiction. Production software builds this rule in. nginx's real-IP module, for example, only accepts a replacement client address from a list of trusted proxy addresses (`set_real_ip_from`), reads it from the header you name (`real_ip_header X-Forwarded-For`), and with `real_ip_recursive on` takes the last address in that header that isn't on the trusted list. In other words, it walks in from the right, skips your own proxies, and stops at the first address they didn't vouch for.

### Worked example: balancing, failing and forging

Each step rebuilds the same lab and tests the portal from the workstation.

**Step 1: watch round robin.** The first line clears any backend log left from an earlier run:

**Linux**

```bash
# Delete any old backend log
rm -f backend.log
# Write lb1.sh: fetch the portal four times through the load balancer
cat > lb1.sh <<'SH'
ip netns exec ws curl -sS http://portal.lab.test/
ip netns exec ws curl -sS http://portal.lab.test/
ip netns exec ws curl -sS http://portal.lab.test/
ip netns exec ws curl -sS http://portal.lab.test/
SH
# Build the lab, fetch four times, stop everything
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash lb1.sh; bash stop.sh'
```

```text
Northstar portal, served by web2
Northstar portal, served by web1
Northstar portal, served by web2
Northstar portal, served by web1
```

One name, one address, and the requests alternate between the two backends.

**Step 2: break a backend.** The step stops `web2` as if it had crashed (`$( )` runs `ip netns pids web2` and puts its output, the process ID of web2's server, on the `kill` line), waits five seconds so the health checker has time to notice, requests the portal twice, and prints the load balancer's log:

**Linux**

```bash
# Write lb2.sh: kill web2, wait for the health check, fetch twice, print the load balancer's log
cat > lb2.sh <<'SH'
kill $(ip netns pids web2)
sleep 5
ip netns exec ws curl -sS http://portal.lab.test/
ip netns exec ws curl -sS http://portal.lab.test/
cat lb.log
SH
# Build the lab, run the failover step, stop everything
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash lb2.sh; bash stop.sh'
```

```text
Northstar portal, served by web1
Northstar portal, served by web1
08:07:17 health check: 10.20.40.12:8080 is now DOWN
```

Within one health-check interval, the load balancer marked `web2` as down and sent every request to `web1`. Staff saw no error at all. That's the availability benefit. The wait matters with this teaching load balancer: a request sent before the next check could still go to `web2` and fail. Real load balancers can also watch real traffic for failures (passive checks) and retry a failed request on another backend. nginx, for example, by default stops using a backend for 10 seconds after a single failed attempt to reach it. The cost is that someone must watch the load balancer's log, or a portal running on one server instead of two goes unnoticed.

**Step 3: read the backend's log.** It holds the requests from steps 1 and 2:

**Linux**

```bash
# Print the backends' log: each request's sender and X-Forwarded-For
cat backend.log
```

```text
2026-11-09T08:07:14+0000 web2 from=10.20.40.10 xff=10.20.30.70 "GET /"
2026-11-09T08:07:14+0000 web1 from=10.20.40.10 xff=10.20.30.70 "GET /"
2026-11-09T08:07:14+0000 web2 from=10.20.40.10 xff=10.20.30.70 "GET /"
2026-11-09T08:07:14+0000 web1 from=10.20.40.10 xff=10.20.30.70 "GET /"
2026-11-09T08:07:22+0000 web1 from=10.20.40.10 xff=10.20.30.70 "GET /"
2026-11-09T08:07:22+0000 web1 from=10.20.40.10 xff=10.20.30.70 "GET /"
```

`from=` is the connection's real source: always the load balancer. `xff=` holds the workstation's address, added by the load balancer. A log that recorded only `from=` would be useless for investigations, which is exactly what the portal team saw.

**Step 4: forge the header.** Now send the request with a made-up X-Forwarded-For value, as an attacker could (curl's `-H` adds a header of your choice), and read the newest backend log line with `tail -1`, which prints a file's last line:

**Linux**

```bash
# Write lb4.sh: fetch the portal with a forged X-Forwarded-For header (-H adds a header)
cat > lb4.sh <<'SH'
ip netns exec ws curl -sS -H 'X-Forwarded-For: 203.0.113.99' http://portal.lab.test/
SH
# Build the lab, send the forged request, stop everything
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash lb4.sh; bash stop.sh'
# Last line of the backends' log: how the forged header arrived
tail -1 backend.log
```

```text
Northstar portal, served by web2
2026-11-09T08:07:25+0000 web2 from=10.20.40.10 xff=203.0.113.99, 10.20.30.70 "GET /"
```

The header now holds two addresses. The load balancer appended the true one, 10.20.30.70, on the right, and the forged one, 203.0.113.99, sits on the left. An application that takes the leftmost value as "the client" would record an internet address that was never involved. An attacker can use that to hide in the logs, to frame someone else, or to get past a rule like "allow admin pages only from internal addresses."

The trustworthy entry is the rightmost one, because your own load balancer wrote it. If there were two proxies you controlled, you would trust the rightmost two and nothing further left. The first proxy writes the client's address and the second writes the first proxy's address, so the real client is the second entry from the right.

### Check your understanding

4. A developer is puzzled that the portal's backend logs show every visitor as 10.20.40.10. Explain why that happens.
5. A backend receives `X-Forwarded-For: 10.20.30.12, 203.0.113.7, 10.20.30.70`, and Northstar runs exactly one load balancer. Which address is the real client, and what can you say about the other two?
6. What is the difference between layer 4 and layer 7 load balancing, and which one can route `/admin` requests to a separate backend?

## Common mistakes

**Running a proxy without blocking direct access.** If workstations can still reach the internet directly, the proxy only sees traffic from software that chooses to use it, and malware usually doesn't. Pair every forward proxy with a router or firewall rule that blocks direct outbound web traffic, then test it, as Step 1 of the first worked example did.

**Expecting a proxy to see inside HTTPS.** Without TLS interception, a forward proxy sees the destination name and port of a CONNECT tunnel, the timing and the byte counts, and nothing else. Don't write "the proxy log shows the user downloaded X" when it only shows a tunnel to a site.

**Trusting the leftmost X-Forwarded-For value.** Clients can put anything in that header. Trust only the entries added by proxies you control, counted from the right, and configure applications with the list of trusted proxy addresses.

**Health checks that test the wrong thing.** A check that only confirms a server answers a ping keeps sending traffic to a server whose web service has crashed. Check the service itself, ideally a page that exercises what users need.

**Logging only the connection's source address behind a load balancer.** Backend logs that record only `from=` show the load balancer for every request. Log the forwarded client address too, and keep the load balancer's own logs, so an investigator can tie a request to a real client.

## Try it

This exercise takes about 30 minutes, in the WSL2 Ubuntu 24.04 terminal from Module 1 (or the Ubuntu lab guest). Work in `~/m6lab/proxies`, where the worked examples created `lab.sh`, `stop.sh` and the three Python files. If you can't run the lab, answer each part from the outputs shown in this lesson.

1. **Use an address instead of a name.**

    **Purpose:** see that an allowlist compares the name the client asked for, not the address behind it.

    **Do:** predict what happens, then run this. It asks the proxy for `files.example` by its address instead of its name, then prints the last line of the proxy log:

    **Linux**

    ```bash
    # Write try1.sh: fetch the blocked site through the proxy by its address instead of its name
    cat > try1.sh <<'SH'
    ip netns exec ws curl -sS -x http://proxy.lab.test:3128 http://203.0.113.50/
    SH
    # Build the lab, run it, stop everything
    unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash try1.sh; bash stop.sh'
    # Last line of the proxy log
    tail -1 proxy.log
    ```

    Now repeat it with the address of the allowed site, `updates.example` (198.51.100.20). `sed 's/OLD/NEW/'` copies a file and replaces the first match of OLD on each line with NEW; here it writes the changed copy to `try1b.sh` and leaves `try1.sh` as it was:

    **Linux**

    ```bash
    # Make try1b.sh, a copy that uses the allowed site's address instead
    sed 's/203.0.113.50/198.51.100.20/' try1.sh > try1b.sh
    # Build the lab, run it, stop everything
    unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash try1b.sh; bash stop.sh'
    # Last line of the proxy log
    tail -1 proxy.log
    ```

    ```text
    Blocked by Northstar proxy policy
    2026-11-13T03:34:03+0000 10.20.30.70 GET http://198.51.100.20:80/ 403 34
    ```

    Why did the proxy answer the way it did both times, even though 198.51.100.20 is the address of a site it allows by name?

    **Expected:** the first run prints `Blocked by Northstar proxy policy` and a log line ending `GET http://203.0.113.50:80/ 403 34`. The second run is refused the same way, with the address `198.51.100.20` in the log line.

    **If it differs:** if you see `No such file or directory`, you're not in `~/m6lab/proxies` (run `cd ~/m6lab/proxies`) or the worked examples' blocks weren't run there. If the second run fetched the page, run `cat try1b.sh`: the URL must hold the address `198.51.100.20`, not a name.
2. **Fail and recover.**

    **Purpose:** watch a health check take a failed backend out of rotation and put it back once it recovers.

    **Do:** this step stops `web2`, waits five seconds, starts it again, waits five more seconds, requests the portal twice and prints `lb.log`. The third line restarts web2's server inside its host the same way `lab.sh` started it:

    **Linux**

    ```bash
    # Write try2.sh: kill web2, wait, start it again, wait, fetch twice, print the load balancer's log
    cat > try2.sh <<'SH'
    kill $(ip netns pids web2)
    sleep 5
    ip netns exec web2 nohup python3 backend.py 10.20.40.12 8080 web2 backend.log > /dev/null 2>&1 &
    sleep 5
    ip netns exec ws curl -sS http://portal.lab.test/
    ip netns exec ws curl -sS http://portal.lab.test/
    cat lb.log
    SH
    # Build the lab, run Part 2, stop everything
    unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash try2.sh; bash stop.sh'
    ```

    What two lines did the health checker write, and how do your two responses show that `web2` is back?

    **Expected:** `lb.log` holds a `DOWN` line and then an `UP` line for `10.20.40.12:8080`, a few seconds apart, and the two responses name both `web1` and `web2`. Your times will differ.

    **If it differs:** if there's no `UP` line, or both responses say `web1`, the restarted server hadn't passed a health check yet. Change the second `sleep 5` in `try2.sh` to `sleep 8` and run the `unshare` line again.
3. **Frame a colleague.**

    **Purpose:** see how a forged X-Forwarded-For entry can point the blame at an innocent internal machine, and which entry still tells the truth.

    **Do:** the `sed` line copies `lb4.sh` to `try3.sh` with the forged address changed to 10.20.30.99, another staff workstation. Then run it the same way and read the last line of `backend.log`:

    **Linux**

    ```bash
    # Make try3.sh from lb4.sh, forging a staff address instead
    sed 's/203.0.113.99/10.20.30.99/' lb4.sh > try3.sh
    # Build the lab, send it, stop everything
    unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash try3.sh; bash stop.sh'
    # Last line of the backends' log
    tail -1 backend.log
    ```

    If the portal application trusted the leftmost address, whom would it blame for this request? Which address in the line can you trust, and why?

    **Expected:** a portal response, then a log line with `from=10.20.40.10` and `xff=10.20.30.99, 10.20.30.70`.

    **If it differs:** if `sed` says it can't read `lb4.sh`, create it first with the Step 4 block of the second worked example. If `xff=` shows only one address, check that `try3.sh` still contains the `-H` option (`cat try3.sh`).

4. **See what a tunnel hides.**

    **Purpose:** prove that the proxy learns the site name of an HTTPS request but not the file asked for.

    **Do:** this asks for a made-up file, `/salary-report.pdf`, over HTTPS through the proxy while tcpdump records the workstation-to-proxy traffic, as in Step 3 of the first worked example. Then it searches the capture for the destination and for the file name, and prints the proxy's last log line:

    **Linux**

    ```bash
    # Write try4.sh: capture the proxy's port 3128 while ws fetches a file over HTTPS through it
    cat > try4.sh <<'SH'
    ip netns exec proxy tcpdump -Z root -i eth0 -nn -w try4.pcap tcp port 3128 2>/dev/null &
    sleep 1
    ip netns exec ws curl -sS -x http://proxy.lab.test:3128 --cacert site.crt https://updates.example/salary-report.pdf -o /dev/null
    sleep 1; kill $!; wait
    SH
    # Build the lab, run it, stop everything
    unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash lab.sh && bash try4.sh; bash stop.sh'
    # Pull the CONNECT line out of the capture
    tcpdump -nn -A -r try4.pcap 2>/dev/null | grep -aoE 'CONNECT [a-z0-9.:]+'
    # Count lines where the file name shows in readable text
    tcpdump -nn -A -r try4.pcap 2>/dev/null | grep -ac 'salary-report'
    # Last line of the proxy log
    tail -1 proxy.log
    ```

    ```text
    CONNECT updates.example:443
    0
    2026-11-13T03:34:23+0000 10.20.30.70 CONNECT updates.example:443 200 7327
    ```

    Which of the three results would an investigator get from the proxy, and which piece of the request is missing from all of them?

    **Expected:** the first command prints the CONNECT line for `updates.example:443`, the count is `0`, and the log's last line is an allowed CONNECT to `updates.example:443` with a byte count.

    **If it differs:** if the count isn't `0`, check that the URL starts with `https://`; over plain `http://` the proxy reads the whole URL. If the log's last line isn't a CONNECT, the proxy writes that line only when the tunnel closes: change the `sleep 1` before `kill` to `sleep 3` and run again.

There's nothing to remove afterward: each run line removed its lab when it ended.

## Summary

- A proxy accepts a client's connection and opens its own connection to the server, so it can enforce rules and log every request it handles.
- A forward proxy serves internal clients reaching outside servers. Paired with a firewall rule that blocks direct access, it gives a single point to allow, deny and record outbound web traffic.
- For HTTPS, clients use the CONNECT method. Without TLS interception, the proxy sees only the destination name, port, timing and byte counts.
- A reverse proxy serves backends: clients reach one address, and the backends stay private.
- A load balancer spreads requests across backends, and health checks remove failed backends automatically.
- Backends behind a proxy see the proxy's address. X-Forwarded-For carries the client's address, but clients can forge it, so trust only entries added by proxies you control, counted from the right.
- Proxy and load balancer logs are evidence. Keep them, and log forwarded client addresses on backends.
- Malware calling its operator through a proxy shows as regular, same-sized connections to a destination few clients use, at all hours. Compute those per client and destination, and treat the result as a shortlist.

### Key terms

- **Proxy:** A program that accepts a client's connection and opens a separate connection to the server on the client's behalf.
- **Forward proxy:** A proxy that acts for clients inside an organization when they reach servers outside it.
- **CONNECT method:** An HTTP request asking a proxy to open a raw connection to a host and port and relay bytes both ways without reading them.
- **Domain allowlist:** A list of the only destinations a proxy will reach; everything else is refused.
- **Transparent proxy:** A proxy that intercepts traffic without any client configuration, usually because the router redirects traffic to it.
- **Reverse proxy:** A proxy that acts for servers, receiving clients' requests and passing them to servers behind it.
- **Backend:** A server behind a reverse proxy or load balancer that actually produces the responses.
- **Load balancer:** A reverse proxy that spreads requests across several backends.
- **Round robin:** Choosing backends in turn, one request each.
- **Health check:** A regular test request a load balancer sends to each backend to confirm it's working.
- **Layer 4 load balancing:** Forwarding TCP connections by address and port without reading their contents.
- **Layer 7 load balancing:** Reading each HTTP request and choosing a backend by its path, headers or cookies.
- **X-Forwarded-For:** An HTTP request header in which each proxy appends the address it received the request from.

## Check your answers

1. **Because otherwise the proxy is optional.** Software that doesn't use the proxy, including most malware, would connect to the internet directly, and the proxy would never see or log it. The firewall rule blocking direct outbound traffic is what forces everything through the proxy, as the dropped-packet counter in the worked example showed.
2. **It can record** the client's address, the destination name and port (`updates.example:443`), the time, how long the tunnel stayed open and how many bytes moved. **It can't see** the URL path, the HTTP headers, cookies or the page content, because those travel encrypted inside the tunnel. (It could only see them with TLS interception.)
3. **An allowlist.** The instruments need exactly one known site, so naming that site and refusing everything else is simple and strict. A denylist would allow every site nobody thought to list, which is far too much for a device that never browses.
4. **Because the load balancer opens its own connection to each backend.** The backend's TCP connection really does come from 10.20.40.10. The original client's address exists only on the load balancer's side, so the backend learns it only if the load balancer passes it on, for example in X-Forwarded-For.
5. **10.20.30.70 is the real client**, because the rightmost entry was added by Northstar's own load balancer, which saw the actual connection. The other two, 10.20.30.12 and 203.0.113.7, arrived inside the client's request, so they may be forged or may come from proxies Northstar doesn't control. Either way they can't be trusted as evidence.
6. **Layer 4** forwards TCP connections by address and port without reading the request. **Layer 7** reads each HTTP request and can route by path, header or cookie. Only layer 7 can see the path `/admin`, so only a layer 7 load balancer can send those requests to a separate backend.

**Try it answers.**

1. The proxy refused it. A real run printed:

    ```text
    Blocked by Northstar proxy policy
    2026-11-09T08:13:09+0000 10.20.30.70 GET http://203.0.113.50:80/ 403 34
    ```

    The allowlist names hosts, and the request named the address `203.0.113.50`, which isn't on the list. A proxy can only compare what the client asks for against its rules, so a request by address doesn't match a rule written by name. (Here that blocked the request. In a denylist, the same mismatch would have let it through, which is why denylists of names are easy to dodge.) The second run, with the allowed site's address, printed:

    ```text
    Blocked by Northstar proxy policy
    2026-11-13T03:34:03+0000 10.20.30.70 GET http://198.51.100.20:80/ 403 34
    ```

    It was refused too. The proxy never looks up what a name points to before comparing; `198.51.100.20` simply isn't the text `updates.example`.
2. In a real run, `lb.log` showed:

    ```text
    08:13:13 health check: 10.20.40.12:8080 is now DOWN
    08:13:19 health check: 10.20.40.12:8080 is now UP
    ```

    After the restart, the two portal requests were served by `web2` and then `web1`, so round robin included `web2` again. Your times will differ.
3. A real run logged:

    ```text
    2026-11-09T08:13:26+0000 web2 from=10.20.40.10 xff=10.20.30.99, 10.20.30.70 "GET /"
    ```

    An application trusting the leftmost value would blame 10.20.30.99, an innocent colleague's workstation. The trustworthy address is 10.20.30.70, the rightmost entry, because Northstar's own load balancer wrote it from the real connection. Everything to its left came from the client.
4. A real run printed:

    ```text
    CONNECT updates.example:443
    0
    2026-11-13T03:34:23+0000 10.20.30.70 CONNECT updates.example:443 200 7327
    ```

    The capture and the log both give the destination, `updates.example:443`, and the log adds the client, the time, the status and the bytes moved. The file name `salary-report` appears nowhere, because the `GET /salary-report.pdf` request traveled encrypted inside the tunnel. An investigator could say the workstation opened a tunnel to that site and moved that many bytes, not which file it fetched.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- IETF, [RFC 9110: HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110.html) (June 2022): proxies, tunnels and the CONNECT method (section 9.3.6, where any 2xx response means the tunnel is open).
- IETF, [RFC 7239: Forwarded HTTP Extension](https://www.rfc-editor.org/rfc/rfc7239.html) (June 2014): the standard Forwarded header, X-Forwarded-For as its non-standard predecessor, and the warning (section 8.1) that forwarded values can be forged.
- nginx, [Module ngx_http_realip_module](https://nginx.org/en/docs/http/ngx_http_realip_module.html): trusting forwarded client addresses only from listed proxies (`set_real_ip_from`, `real_ip_header`, `real_ip_recursive`), accessed October 30, 2026.
- nginx, [Module ngx_http_upstream_module](https://nginx.org/en/docs/http/ngx_http_upstream_module.html): passive failure counting with `max_fails` (default 1) and `fail_timeout` (default 10 seconds), accessed November 12, 2026.
- HAProxy, [Starter Guide, version 3.4](https://docs.haproxy.org/3.4/intro.html): load balancing, round robin, health checks (including checks that watch production traffic), and layer 4 versus layer 7, accessed November 12, 2026. 3.4 is the newest long-term-support branch listed on [haproxy.org](https://www.haproxy.org/).
- Squid, [Squid configuration directive forwarded_for](https://www.squid-cache.org/Doc/config/forwarded_for/): Squid adds the client's address in X-Forwarded-For unless configured otherwise.
- Squid, [Configuration reference: acl](https://www.squid-cache.org/Doc/config/acl/): destination-domain rules in a production forward proxy.
- Squid wiki, [Feature: Customizable Log Formats](https://wiki.squid-cache.org/Features/LogFormat): the fields of Squid's native access log (time, duration, client address, result codes, bytes, method, URL, user, hierarchy code, content type), accessed December 3, 2026. The timed fetches and the hunt over the made-up day were run on WSL2 Ubuntu 24.04 with Python 3.12.3 on December 3, 2026.
- Squid, [Feature: SslBump Peek and Splice](https://wiki.squid-cache.org/Features/SslPeekAndSplice): reading the SNI of an intercepted HTTPS connection and passing it through without decrypting.
- IETF, [RFC 9849: TLS Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html) (March 2026): encrypting the first TLS message, SNI included.
- IETF, [RFC 6761: Special-Use Domain Names](https://www.rfc-editor.org/rfc/rfc6761.html) and [RFC 5737: IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737.html): the reserved names and addresses used in the lab.
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html) and [user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html): the rootless lab.

---

Previous: [Firewalls](06-01_firewalls.md) (Lesson 6.1)

[Module 6 overview](00_Module_overview.md)

Next: [VPNs and tunnels](06-03_vpns.md) (Lesson 6.3)

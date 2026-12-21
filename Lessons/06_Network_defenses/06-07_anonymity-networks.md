# Lesson 6.7: Anonymity networks for defenders

Module 6: Network defenses · about 100 minutes · status: reviewed · facts checked 2026-12-02

## Why this matters

Two things land on Dana's desk at Northstar Research on the same morning. The staff portal's login page logged 40 failed sign-ins overnight from a handful of addresses nobody recognizes. And the firewall shows a lab workstation that held one encrypted connection open all night to an address on port 9001, a port nobody at Northstar uses.

Both turn out to be Tor, from opposite ends. The failed sign-ins came out of Tor exit relays, so the addresses belong to volunteers, not to whoever typed the passwords. The workstation was running a Tor client, so the firewall saw only its first hop, not where it was going. Dana's manager asks the obvious question: "Can't we just block Tor?"

Answering that well takes three things this lesson teaches: how Tor and other proxies actually move traffic, what each one leaves in your logs and captures, and what the published lists of Tor addresses can and can't tell you. It's taught from the defender's side throughout. The aim is to recognize this traffic and decide what to do about it, not to hide your own.

## Before you start

This lesson builds on:

- A forward proxy opens its own connection to the server, so the server sees the proxy's address, and HTTPS goes through it with the `CONNECT` method, from [Proxies and load balancers](06-02_proxies.md) (Lesson 6.2).
- A tunnel carries packets inside other packets, and a VPN is a tunnel with encryption and authentication, from [VPNs and tunnels](06-03_vpns.md) (Lesson 6.3).
- Zeek's `conn.log` has one line per connection, from [Intrusion detection and prevention](06-06_ids-ips.md) (Lesson 6.6) (its Try it part 9 installs Zeek).
- Picking fields out of a capture with `tshark -T fields`, from [Wireshark and tshark in depth](../04_How_data_moves/04-07_wireshark-depth.md) (Lesson 4.7).
- Network namespaces as private virtual hosts, from [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1).
- How to read a script you didn't write: start at its usage line and entry point, find its inputs, outputs and the one line that decides what it does, then change one value and predict the result, from [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9). Use it on `lookup.py`, `socks5.py` and the other scripts in this lesson before you run them.

Use the WSL2 Ubuntu 24.04 terminal from Module 1, as your ordinary account. Install two packages once: `proxychains4`, which sends a program's connections through a proxy, and `tor`, the Tor client. Installing `tor` also starts it as a system service; this lesson runs its own copy as your account, so stop and disable the system one straight away:

**Linux**
```
# Install proxychains and Tor
sudo apt install proxychains4 tor
# Stop the system's Tor service now and keep it from starting at boot
sudo systemctl disable --now tor
```

Two blocks reach the internet. One downloads the Tor Project's published address lists over ordinary HTTPS. One starts a Tor client that connects to the Tor network for about a minute and sends nothing through it. Skip that one on a school or work network unless you have permission; its output is printed, so you can follow the lesson without running it. Every other block runs inside private namespaces on your own machine. The outputs were captured in WSL2 Ubuntu 24.04 on December 2, 2026; your addresses, counts and times will differ.

## What you'll be able to do

- Explain how a Tor circuit is built, and what the guard, middle and exit relays, the destination and a network observer each learn, including how onion services and Tor bridges change that.
- Read a SOCKS5 exchange in a capture and in Zeek's `socks.log`, and say what a proxied connection hides from the destination's log.
- Label connections with the Tor exit list and the full relay list, and explain what each list misses.
- Choose and justify a block, alert or allow policy for anonymity traffic, inbound and outbound.

## How Tor works

### The problem

A proxy hides the client from the server, but the proxy itself knows both ends, and so does anyone who can read its logs. A commercial VPN works the same way: the provider sees who you are and where you go. Tor's design goal is that no single machine in the path knows both.

### Relays and circuits

**Tor** is a network of several thousand relays, run mostly by volunteers, and the client software that uses them. A **Tor relay** is a server that passes Tor traffic for others. A Tor client, such as the one inside Tor Browser, sends each connection through a **circuit**: a path through several relays, normally three, that the client builds one hop at a time. The Tor Project's overview puts the result plainly: each relay knows only the relay that handed it data and the relay it passes data to, and no single relay knows the whole path.

The three positions have names:

- The **guard relay** is the first hop. It sees the client's real IP address but not the destination.
- The **middle relay** sees only the guard and the exit.
- The **exit relay** is the last hop. It opens the ordinary connection to the destination, so the destination sees the exit's address. It knows the destination, and it can read the traffic if that traffic isn't encrypted end to end, such as plain HTTP.

The client agrees on a separate set of keys with each hop and wraps everything it sends in one layer of encryption per hop, which is where the name onion routing comes from; each relay removes one layer. Between relays, and between the client and its guard, the traffic travels over TLS connections in fixed-size units called cells: the Tor specification fixes a cell at 514 bytes on current links. A network observer next to the client therefore sees one TLS connection to one address, and nothing about the destination.

Circuits aren't built for every connection. The Tor Project's documentation says Tor reuses a circuit for new connections for about ten minutes, and keeps a long-lived connection on its original circuit for as long as it lasts.

![A Tor circuit from the client through the guard, middle and exit relays to the destination, with what each point knows: the guard sees the client but not the destination, the exit sees the destination but not the client](assets/06-07-tor-circuit.svg)

### The consensus and guards

The client needs a list of relays to choose from. Every hour a small set of servers, each called a **directory authority**, vote and publish the **consensus**: the signed list of running relays, with their addresses, ports and flags that say what each relay is fit for, such as `Guard`, `Exit`, `Fast` and `Stable`. A client downloads it and picks its paths from it. Tor's path specification sets the rules, including:

- the first hop must have the `Guard` flag;
- no two relays in one circuit may be in the same family (relays declared as run by one operator) or, by default, the same /16 IPv4 network;
- the exit must have an exit policy that allows the destination address and port.

A client doesn't pick a new first hop for every circuit. It picks a few guards and keeps using them. The reason, in the Tor Project's own explanation, is that an attacker who can watch both the first hop and the destination can match up timing and volume, and a client that changed its first hop all the time would sooner or later pick one the attacker runs. For a defender this has a practical side: a Tor client inside your network keeps starting its circuits at the same few guard addresses for a long time, not at thousands.

The consensus is public, so the address of every listed relay is public too. That's what makes the lists in this lesson possible.

### Onion services and Tor bridges

Two parts of Tor change what you can see.

An **onion service** is a server reachable only through Tor, at an address ending in `.onion`. The address is the service's public key, 56 characters for the current version, so a client can check that it reached the right service. The service builds circuits to three relays it uses as introduction points and publishes them in a signed descriptor inside Tor. The client picks a rendezvous relay, and both sides build circuits to it: six relays in all, no exit relay, and traffic encrypted end to end. Neither the client nor the network learns the service's IP address, and onion service traffic never comes out of an exit, so it never shows up in your servers' logs from an exit address.

A **Tor bridge** is a relay that isn't listed in the public consensus. Bridges exist for users whose networks block the public relay addresses; users get bridge addresses a few at a time from the Tor Project's website, its Telegram bot or email. Most bridges also use a **pluggable transport**, a program that disguises the connection between the client and the bridge. The Tor Project describes obfs4 as making the traffic look random and resisting discovery by scanning, and WebTunnel as making the connection look like an ordinary visit to an HTTPS website. Two other transports, Snowflake and meek, don't need bridge addresses at all. For a defender the summary is short: a Tor client using a bridge with a pluggable transport doesn't connect to any address on a public list, and doesn't look like Tor on the wire.

### Worked example: the lists, and your own Tor client from the outside

First, download the Tor Project's lists. This is ordinary HTTPS to the Tor Project's servers, not Tor. The bulk exit list is one address per line. The longer `exit-addresses` file is an **exit list** in the TorDNSEL format: the Tor Project tests each exit by connecting out through it and records the address the connection really came from, which isn't always the address the relay listens on. **Onionoo** is the Tor Project's web service that describes the current relays in JSON; the query asks for running relays with five fields each. The block also writes `lookup.py`, which checks addresses against both lists; the third part of this lesson reuses it.

**Linux**

```bash
# Make the lesson folder and, if that worked, move into it
mkdir -p ~/anonymity && cd ~/anonymity
# The bulk exit list: one exit address per line (-s: no progress meter, -o: save to this file)
curl -s -o exits.txt https://check.torproject.org/torbulkexitlist
# TorDNSEL's exit list, with each exit's fingerprint, times and tested exit address
curl -s -o exit-addresses.txt https://check.torproject.org/exit-addresses
# Onionoo: every running relay with its nickname, fingerprint, OR addresses, exit addresses and flags
curl -s -o relays.json 'https://onionoo.torproject.org/details?running=true&type=relay&fields=nickname,fingerprint,or_addresses,exit_addresses,flags'
# Write lookup.py (up to PY): checks addresses against both lists
cat > lookup.py <<'PY'
"""Check addresses against the downloaded Tor lists.
usage: python3 lookup.py ADDRESS[:PORT]...   (or import tor_status from it)"""
import json, sys

RELAYS = json.load(open('relays.json'))['relays']
EXITS = set(open('exits.txt').read().split())
FLAGS = {}                              # OR address without its port -> that relay's flags
for relay in RELAYS:
    for addr in relay['or_addresses']:
        FLAGS[addr.rsplit(':', 1)[0].strip('[]')] = relay.get('flags', [])

def tor_status(ip):
    """Return 'relay (Guard)', 'relay (Guard Exit)', 'relay' or 'not a listed relay', and the exit-list result."""
    if ip in FLAGS:
        roles = ' '.join(f for f in FLAGS[ip] if f in ('Guard', 'Exit'))
        relay = 'relay (%s)' % roles if roles else 'relay'
    else:
        relay = 'not a listed relay'
    return relay, ('on exit list' if ip in EXITS else 'not on exit list')

if __name__ == '__main__':
    for arg in sys.argv[1:]:
        ip = arg.rsplit(':', 1)[0] if arg.count(':') == 1 else arg
        print(arg, '|', ' | '.join(tor_status(ip)))
PY
# How many addresses are on the bulk list, and the first entry of the detailed list
wc -l < exits.txt; head -n 4 exit-addresses.txt
# Count the running relays and their six commonest flags (-c runs the Python in quotes)
python3 -c "import json, collections; r = json.load(open('relays.json'))['relays']; print(len(r), 'running relays'); print(collections.Counter(f for x in r for f in x.get('flags', [])).most_common(6))"
```

Real output:

```text
1276
ExitNode 64D74AAA74F30DC2CFB36343CE5D4451B9A4DBA8
Published 2026-12-02 11:01:53
LastStatus 2026-12-03 01:00:00
ExitAddress 171.25.193.25 2026-12-03 01:19:16
9867 running relays
[('Running', 9867), ('Valid', 9867), ('Fast', 9348), ('Stable', 8475), ('V2Dir', 8117), ('Guard', 4985)]
```

That's the size of the network on the day this lesson was prepared, and it already holds the lesson's main point. `most_common(6)` stops before the `Exit` flag; counting it in the same file gave 2,835 relays, fewer than a third of those running, and about 1,300 addresses are on the exit list, while about half the relays can serve as a guard. A list of exits tells you about connections coming *in* from Tor. It says almost nothing about a Tor client *inside* your network, because that client connects to a guard.

Now look at a Tor client from the outside. This block starts `tor` as your account with a private configuration: its data stays in the lesson folder, it accepts local programs only on 127.0.0.1 port 9250, and it logs to a file. It waits until Tor reports that it has bootstrapped (downloaded the consensus and built a circuit), lists the TCP connections that belong to the `tor` process with `ss` ([Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6)), looks each remote address up, and stops Tor. Nothing is sent through the circuit. Skip it on a network where you don't have permission.

**Linux**

```bash
# Go to the lesson folder
cd ~/anonymity
# Write torrc: data in this folder, SOCKS only on 127.0.0.1:9250, notices to tor.log
printf 'DataDirectory %s/tor-data\nSocksPort 127.0.0.1:9250\nLog notice file %s/tor.log\n' "$PWD" "$PWD" > torrc
# Make the data folder, private to you
mkdir -p tor-data && chmod 700 tor-data
# Start tor in the background with only this file (-f), quietly, and remember its process ID
tor -f torrc --quiet & TORPID=$!
# Wait until tor logs that it has bootstrapped (at most 120 seconds)
for i in $(seq 120); do grep -q 'Bootstrapped 100%' tor.log 2>/dev/null && break; sleep 1; done
# The first and last bootstrap milestones from tor's log
grep -o 'Bootstrapped [0-9]*% ([a-z_]*)' tor.log | sed -n '1p;$p'
# tor's established TCP connections: -t TCP, -n numbers, -p owning process, -H no header; keep the remote address
ss -tnpH state established | grep "pid=$TORPID," | awk '{print $4}' | sort -u > tor-peers.txt
# Look each remote address up in the two lists
python3 lookup.py $(cat tor-peers.txt)
# Stop tor, wait for it to exit, and say so
kill $TORPID; wait $TORPID 2>/dev/null; echo "tor stopped"
```

Real output:

```text
Bootstrapped 0% (starting)
Bootstrapped 100% (done)
137.226.34.45:9001 | relay (Guard) | not on exit list
192.42.116.104:443 | relay (Exit) | on exit list
192.42.116.29:443 | relay (Guard) | not on exit list
96.9.98.220:443 | relay (Guard) | not on exit list
tor stopped
```

Read it the way a firewall would. In this run the client held four TLS connections, every one to an address on the public relay list. Three went to relays with the `Guard` flag, and none of those addresses was on the exit list. The fourth went to a relay with the `Exit` flag, so its address was on the exit list. The output doesn't say which connection did which job (a client also fetches directory information while it starts), and it doesn't need to. With only the exit list, a firewall would have flagged one connection in four, by luck, and would have read it as traffic coming from an exit. Matched against the relay list, all four say plainly "a Tor client is running here", and none of them says where that client went. Your relays will differ: each client picks its own.

### Check your understanding

1. Which relay in a circuit knows the user's IP address, and which knows the destination? Why does neither know both?
2. A Tor client in your network has been running for a month. Would you expect its connections to go to hundreds of relays or to a few? Why?
3. A colleague says "we block every address on the exit list at the firewall, so nobody inside can use Tor." Give two reasons that's wrong.

## SOCKS proxies and proxychains

### The problem

The forward proxy in [Proxies and load balancers](06-02_proxies.md) (Lesson 6.2) speaks HTTP: the client sends it a URL or a `CONNECT` request. Plenty of programs don't speak HTTP at all, such as SSH clients, database clients and mail clients. They need a proxy that relays any TCP connection without caring what's inside. That's SOCKS, and it's also how local programs hand their connections to a Tor client. A defender meets SOCKS in three places: a sanctioned proxy, a Tor client on a workstation, and an attacker relaying tools through a machine they've taken over.

### SOCKS5 on the wire

**SOCKS** is a protocol for asking a proxy to make a TCP connection on the client's behalf and then relay bytes both ways. Version 5, defined in RFC 1928 (March 1996), works in four short messages before any data flows:

1. **Greeting.** The client sends the version (5) and a list of authentication methods it supports: `00` none, `01` GSSAPI, `02` username and password.
2. **Choice.** The proxy answers with the method it picked, or `FF` if none is acceptable.
3. **Request.** The client sends a command (`01` CONNECT, `02` BIND, `03` UDP ASSOCIATE), an address type and the destination. The address type matters to a defender: `01` is an IPv4 address and `04` an IPv6 address, which the client looked up itself, while `03` is a host name for the proxy to look up.
4. **Reply.** The proxy answers with a result code (`00` succeeded, `02` not allowed by the ruleset, `05` connection refused, and so on) and the address it connected from.

After that the proxy copies bytes. SOCKS5 adds no encryption of its own: whatever the client sends, the proxy and anyone on the path between client and proxy can read, unless the application encrypted it, as HTTPS does. The usual port is TCP 1080; `/etc/services` lists it as `socks`, and `curl` assumes it when you give no port. Tor's client offers local programs a SOCKS port too, 9050 by default according to `man tor`, normally on 127.0.0.1.

`curl` can use a SOCKS5 proxy in two ways, and its manual draws the line exactly: `--socks5` resolves the host name locally, and `--socks5-hostname` lets the proxy resolve it.

### Worked example: one request, four ways

To see every byte, you'll run a small teaching proxy, `socks5.py`, written for this lesson. It does only the no-authentication method and CONNECT, logs one line per request, and makes its outgoing connections from a second loopback address, 127.0.0.5, so the web server's log can tell the proxy apart from a direct client. It isn't for production use.

The lab needs two names. `portal.lab.test` is in the hosts file the client uses, so the client can look it up. `files.lab.test` is only in the proxy's own hosts file, standing in for a name that only the far side can resolve, such as an internal name behind a company proxy or a `.onion` address behind a Tor client. `lab.sh` runs inside a private network and mount namespace (`unshare`, from [Storage, kernel, network and services](../03_Linux_fundamentals/03-08_linux-system.md) (Lesson 3.8)), starts the website and the proxy (the proxy in a second mount namespace with its own hosts file), captures the proxy's port on the loopback interface, runs the command you give it, and stops everything. `fetch4.sh` fetches the page four ways.

**Linux**

```bash
# Go to the lesson folder
cd ~/anonymity
# Write socks5.py (up to PY): the teaching SOCKS5 proxy
cat > socks5.py <<'PY'
"""Teaching SOCKS5 proxy (RFC 1928): no authentication, CONNECT only, one log line per request.
usage: python3 socks5.py PORT SOURCE_ADDRESS LOGFILE   (listens on 127.0.0.1 only)"""
import select, socket, struct, sys, threading, time

PORT, SOURCE, LOG = int(sys.argv[1]), sys.argv[2], open(sys.argv[3], 'a', buffering=1)

def take(s, n):                                  # read exactly n bytes
    data = b''
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise ConnectionError('client closed early')
        data += chunk
    return data

def reply(s, code, addr='0.0.0.0', port=0):      # VER REP RSV ATYP=IPv4 BND.ADDR BND.PORT
    s.sendall(bytes([5, code, 0, 1]) + socket.inet_aton(addr) + struct.pack('!H', port))

def relay(a, b):                                 # copy bytes both ways until one side closes
    while True:
        ready, _, _ = select.select([a, b], [], [], 30)
        if not ready:
            return
        for s in ready:
            data = s.recv(4096)
            if not data:
                return
            (b if s is a else a).sendall(data)

def handle(client, peer):
    with client:
        try:
            ver, n = take(client, 2)             # greeting: VER NMETHODS METHODS
            methods = take(client, n)
            if ver != 5 or 0 not in methods:
                client.sendall(b'\x05\xff')      # FF: no acceptable method
                return
            client.sendall(b'\x05\x00')          # 00: no authentication required
            ver, cmd, _, atyp = take(client, 4)  # request: VER CMD RSV ATYP
            if atyp == 1:
                host, kind = socket.inet_ntoa(take(client, 4)), 'ipv4'
            elif atyp == 3:
                host, kind = take(client, take(client, 1)[0]).decode(), 'name'
            else:
                host, kind = socket.inet_ntop(socket.AF_INET6, take(client, 16)), 'ipv6'
            port = struct.unpack('!H', take(client, 2))[0]
            line = '%s client=%s:%d request=%s:%d type=%s' % (time.strftime('%H:%M:%S'), peer[0], peer[1], host, port, kind)
            if cmd != 1:
                reply(client, 7)                 # 07: command not supported
                LOG.write(line + ' result=refused-command\n')
                return
            try:
                up = socket.create_connection((host, port), timeout=5, source_address=(SOURCE, 0))
            except OSError:
                reply(client, 5)                 # 05: connection refused
                LOG.write(line + ' result=refused\n')
                return
            with up:
                LOG.write(line + ' result=ok from=%s\n' % SOURCE)
                reply(client, 0, *up.getsockname()[:2])   # 00: succeeded
                relay(client, up)
        except (ConnectionError, OSError, UnicodeDecodeError):
            return

server = socket.create_server(('127.0.0.1', PORT))
print('SOCKS5 proxy on 127.0.0.1:%d, connecting out from %s' % (PORT, SOURCE), flush=True)
while True:
    conn, peer = server.accept()
    threading.Thread(target=handle, args=(conn, peer), daemon=True).start()
PY
# Make the one-page website
mkdir -p site && echo "Northstar portal: staff login" > site/index.html
# The client's hosts file: a copy of yours plus portal.lab.test (used only inside the namespace)
cp /etc/hosts hosts.lab && echo '127.0.0.1 portal.lab.test' >> hosts.lab
# The proxy's hosts file: the client's plus files.lab.test
cp hosts.lab hosts.proxy && echo '127.0.0.1 files.lab.test' >> hosts.proxy
# Write lab.sh (up to SH): website, proxy and capture inside the namespace, then your command, then stop them all
cat > lab.sh <<'SH'
ip link set lo up
mount --bind hosts.lab /etc/hosts
python3 -m http.server --bind 127.0.0.1 --directory site 8080 2>> web.log &
unshare -m sh -c 'mount --bind hosts.proxy /etc/hosts && exec python3 socks5.py 1080 127.0.0.5 socks.log' > /dev/null &
sleep 1
tcpdump -Z root -i lo -nn -U -w "$1" 'tcp port 1080' 2>/dev/null & sleep 1
shift; "$@"
sleep 1; kill %3 %2 %1; wait; echo "website, proxy and capture stopped"
SH
# Write fetch4.sh (up to SH): direct, then three ways through the proxy (-sS: quiet, but show errors)
cat > fetch4.sh <<'SH'
echo "direct, portal:                $(curl -sS http://portal.lab.test:8080/ 2>&1)"
echo "--socks5, portal:              $(curl -sS --socks5 127.0.0.1:1080 http://portal.lab.test:8080/ 2>&1)"
echo "--socks5, files:               $(curl -sS --socks5 127.0.0.1:1080 http://files.lab.test:8080/ 2>&1)"
echo "--socks5-hostname, files:      $(curl -sS --socks5-hostname 127.0.0.1:1080 http://files.lab.test:8080/ 2>&1)"
SH
# Run it all in a private user, network and mount namespace (nothing outside changes)
unshare -rnm --propagation private bash lab.sh curl.pcap bash fetch4.sh
# The proxy's log, then the website's log
cat socks.log; cat web.log
```

Real output:

```text
direct, portal:                Northstar portal: staff login
--socks5, portal:              Northstar portal: staff login
--socks5, files:               curl: (97) Could not resolve host: files.lab.test
--socks5-hostname, files:      Northstar portal: staff login
website, proxy and capture stopped
19:30:36 client=127.0.0.1:57744 request=127.0.0.1:8080 type=ipv4 result=ok from=127.0.0.5
19:30:36 client=127.0.0.1:57754 request=files.lab.test:8080 type=name result=ok from=127.0.0.5
127.0.0.1 - - [02/Dec/2026 19:30:36] "GET / HTTP/1.1" 200 -
127.0.0.5 - - [02/Dec/2026 19:30:36] "GET / HTTP/1.1" 200 -
127.0.0.5 - - [02/Dec/2026 19:30:36] "GET / HTTP/1.1" 200 -
```

Three things to notice. The website logged the direct request from 127.0.0.1 and both proxied requests from 127.0.0.5: the destination of a proxied connection sees only the proxy, exactly as with the HTTP proxy in [Proxies and load balancers](06-02_proxies.md) (Lesson 6.2). The proxy's log, though, knows the real client, the destination and the time, which is why a sanctioned proxy's logs are evidence and an attacker's proxy is something to find. And the proxied requests differ. With `--socks5`, `curl` looked the name up itself first: for `portal.lab.test` it sent the address 127.0.0.1 (`type=ipv4`), and for `files.lab.test`, a name only the proxy knows, it failed before the proxy was ever asked. With `--socks5-hostname` it sent the name (`type=name`), and the proxy did the lookup.

Now read the same exchange from the capture, the way a sensor would. `tshark` decodes SOCKS on port 1080 by default:

**Linux**

```bash
# Go to the lesson folder
cd ~/anonymity
# Each SOCKS request and reply: frame, sender port, command, address type, address or name, port, result
tshark -r curl.pcap -Y 'socks.address_type' -T fields -e frame.number -e tcp.srcport -e socks.command -e socks.address_type -e socks.dst -e socks.remote_name -e socks.port -e socks.results 2>/dev/null
```

Real output:

```text
8	57744	1	1	127.0.0.1		8080	
9	1080		1	127.0.0.5		47769	0
33	57754	1	3		files.lab.test	8080	
34	1080		1	127.0.0.5		37999	0
```

Each request, from the client's port, is followed by the proxy's reply, from port 1080. The address type column is the one to watch: `1` (IPv4) for the request where `curl` looked the name up itself, and `3` (domain name), with the name in its own column, for the one where the proxy did. Both replies carry result `0`, succeeded, and the address the proxy connected out from, 127.0.0.5. The failed `--socks5` fetch of `files.lab.test` isn't here at all: it never reached the proxy.

### proxychains and DNS leaks

Most programs can't be told to use a SOCKS proxy. **proxychains** is a tool that makes them anyway. Its manual says it intercepts a program's TCP calls and forces every TCP connection through a proxy, or through a chain of proxies listed in a configuration file; it supports SOCKS4, SOCKS5 and HTTP `CONNECT` proxies. Ubuntu packages the current version as `proxychains4`.

The name lookup is the part defenders care about. A **DNS leak** is a name lookup that goes to the client's normal DNS resolver instead of through the proxy or tunnel the connection uses. Leaks matter in both directions. A user who meant to hide a destination has told the local DNS server anyway, and a defender looking for that user has a record in the DNS logs. proxychains' `proxy_dns` setting sends names to the proxy instead. The comments in Ubuntu's `/etc/proxychains4.conf` explain how: the program gets a placeholder address from the 224.x.x.x range, and when it connects to that address proxychains sends the saved name to the proxy. The same comments note an exception, which the next example shows: a name found in `/etc/hosts` is resolved locally.

### Worked example: proxychains, and what Zeek records

The configuration file chains the proxies strictly in order, turns `proxy_dns` on, and lists one proxy, the teaching proxy. `curl` runs with no proxy option at all, once for each name, under the same namespace setup with a new capture. `-q` keeps proxychains' own banner lines quiet.

**Linux**

```bash
# Go to the lesson folder
cd ~/anonymity
# Write pc.conf: proxies used strictly in order, names sent through the proxy, one proxy in the list
printf 'strict_chain\nproxy_dns\n[ProxyList]\nsocks5 127.0.0.1 1080\n' > pc.conf
# Write pc.sh (up to SH): curl under proxychains4 (-q quiet, -f this config file), once per name
cat > pc.sh <<'SH'
echo "proxychains, files:   $(proxychains4 -q -f pc.conf curl -sS http://files.lab.test:8080/ 2>&1)"
echo "proxychains, portal:  $(proxychains4 -q -f pc.conf curl -sS http://portal.lab.test:8080/ 2>&1)"
SH
# Run it inside the namespace, capturing to pc.pcap
unshare -rnm --propagation private bash lab.sh pc.pcap bash pc.sh
# The proxy's two newest log lines, and the website's
tail -n 2 socks.log; tail -n 2 web.log
```

Real output:

```text
proxychains, files:   Northstar portal: staff login
proxychains, portal:  Northstar portal: staff login
website, proxy and capture stopped
19:30:39 client=127.0.0.1:40768 request=files.lab.test:8080 type=name result=ok from=127.0.0.5
19:30:39 client=127.0.0.1:40774 request=127.0.0.1:8080 type=ipv4 result=ok from=127.0.0.5
127.0.0.5 - - [02/Dec/2026 19:30:39] "GET / HTTP/1.1" 200 -
127.0.0.5 - - [02/Dec/2026 19:30:39] "GET / HTTP/1.1" 200 -
```

`curl` had no proxy option, yet both requests went through the proxy, and the website again saw only 127.0.0.5. `files.lab.test` reached the proxy as a name, as `proxy_dns` promises. `portal.lab.test` didn't: it's in the client's `/etc/hosts`, so proxychains looked it up locally and sent the address. A tool configured "not to leak" still made a local lookup, and only the capture or the proxy's log shows which happened. Now give both captures to Zeek, as [Intrusion detection and prevention](06-06_ids-ips.md) (Lesson 6.6) did with your home capture. Zeek's SOCKS analyzer is registered for port 1080, so it writes a `socks.log` alongside `conn.log`, and because it follows the bytes after the handshake, it decodes the HTTP inside as well:

**Linux**

```bash
# Go to the lesson folder
cd ~/anonymity
# Make a folder for Zeek's logs and move into it
mkdir -p zeek && cd zeek
# Run Zeek on both captures, one after the other (-r), without checking checksums (-C)
/opt/zeek/bin/zeek -C -r ../curl.pcap && mv socks.log socks-curl.log && mv http.log http-curl.log && /opt/zeek/bin/zeek -C -r ../pc.pcap
# The SOCKS requests from both runs: client, proxy port, version, requested address or name, port, status
cat socks-curl.log socks.log | /opt/zeek/bin/zeek-cut id.orig_h id.resp_p version request.host request.name request_p status
# The HTTP Zeek decoded inside the proxied connections: method, host header, path, status
cat http-curl.log http.log | /opt/zeek/bin/zeek-cut method host uri status_code
```

Real output:

```text
127.0.0.1	1080	5	-	files.lab.test	8080	succeeded
127.0.0.1	1080	5	127.0.0.1	-	8080	succeeded
127.0.0.1	1080	5	127.0.0.1	-	8080	succeeded
127.0.0.1	1080	5	-	files.lab.test	8080	succeeded
GET	portal.lab.test:8080	/	200
GET	files.lab.test:8080	/	200
GET	files.lab.test:8080	/	200
GET	portal.lab.test:8080	/	200
```

A sensor that sees the client's side of a SOCKS proxy sees nearly everything: which destination was asked for, by name or by address, and, for plain HTTP, the request itself. Only encryption inside the tunnel, such as HTTPS or Tor's own layers, takes that away. Tor's local SOCKS port is the clearest case: the SOCKS exchange happens on the user's own machine, and what leaves it is the TLS connection to a guard.

### Check your understanding

4. A SOCKS5 request in a capture has address type `01` and destination 198.51.100.23. Where did the client get that address, and what other log might show the name it looked up?
5. Your web server logs requests from 203.0.113.80, which is your company's SOCKS proxy. Where do you look to find which internal user made a given request?
6. What does `proxy_dns` change in proxychains' configuration, and what does a defender lose when a user turns it on?

## Finding anonymity traffic and choosing a policy

### The problem

Dana now knows what Tor and SOCKS look like up close. The firewall, Zeek and the flow collector don't see them up close: they see addresses, ports, durations and byte counts. The job is to turn those into a label, and the label into a decision, without blaming the wrong people or blocking the wrong traffic.

### What each one looks like in your logs

| Traffic | Where it shows | What gives it away | What stays hidden |
|---|---|---|---|
| A Tor client inside your network | Firewall, Zeek `conn.log`, flow records | A long TLS connection to an address on the relay list, often to port 443 or 9001, the two commonest relay ports | Every destination |
| Connections to you from Tor | Web, VPN and sign-in logs | A source address on the exit list | The user's real address |
| A SOCKS proxy | `conn.log`, Zeek `socks.log`, a capture on the client's side | The SOCKS handshake; port 1080 by convention | Nothing on the client's side unless the payload is encrypted |
| A VPN tunnel | `conn.log`, flow records | UDP 500 and 4500 (IPsec key exchange and NAT traversal) or 1194 (OpenVPN) in `/etc/services`; WireGuard on a UDP port the admin picks (51820 in WireGuard's own quickstart); one long flow carrying most of a host's bytes | Everything inside the tunnel |

Ports are hints, not proof: anything can run on any port. In the relay list you downloaded, 443, the port most networks allow out for HTTPS, was the commonest relay port, just ahead of 9001. Durations and volumes come from connection logs and flow records; [Security in captures](../17_Digital_forensics/17-08_capture-security.md) (Lesson 17.8) builds flow records from a capture and shows what they keep.

### What the lists can and can't tell you

The exit list answers one question well: did this connection to my service come out of the Tor network? It can't tell you who sent it. Many Tor users share each exit, so an exit address in a sign-in log is context, not a suspect.

The relay list answers a different question: is this internal host talking to the Tor network? Most relays aren't exits, so you need the full relay list for this, and it still misses Tor bridges, which aren't published.

Both lists go stale. The consensus is rebuilt every hour, relays join and leave, and the Tor Project's own advice to services is that exit policies and the relay list change, so any block has to be kept up to date. Download them on a schedule ([Shell environment, scheduling and archives](../03_Linux_fundamentals/03-07_linux-ops.md) (Lesson 3.7)'s cron), not once.

### Worked example: labeling a night of connections

`gen.py` writes `conn.tsv`, a night of Northstar connections in the shape of Zeek's `conn.log`, using real addresses picked from the lists you downloaded: three exits sending sign-ins to the portal, two guards that workstations connected to, and some VPN and SOCKS traffic. `check.py` labels each line using `lookup.py`'s function and the port hints from the table. The last command measures the gap between the two lists in today's data.

**Linux**

```bash
# Go to the lesson folder
cd ~/anonymity
# Write gen.py (up to PY): a night of connections built from real list entries
cat > gen.py <<'PY'
import ipaddress, json
exits = sorted(set(open('exits.txt').read().split()), key=ipaddress.ip_address)
relays = sorted(json.load(open('relays.json'))['relays'], key=lambda r: r['fingerprint'])
def guard(port):        # first Guard relay without the Exit flag with an IPv4 OR address on this port
    for r in relays:
        for a in r['or_addresses']:
            if 'Guard' in r.get('flags', []) and 'Exit' not in r.get('flags', []) and a.count(':') == 1 and a.endswith(':' + port):
                return a.split(':')[0]
rows = [
    ('02:14', exits[0], '10.20.40.10', 443, 'tcp', 'ssl', 2, 1840, 5120),
    ('02:15', exits[1], '10.20.40.10', 443, 'tcp', 'ssl', 2, 1902, 5120),
    ('02:17', exits[2], '10.20.40.10', 443, 'tcp', 'ssl', 3, 1877, 5120),
    ('02:20', '192.0.2.44', '10.20.40.10', 443, 'tcp', 'ssl', 41, 9210, 88410),
    ('22:03', '10.20.30.70', guard('9001'), 9001, 'tcp', 'ssl', 28800, 4100000, 61000000),
    ('08:12', '10.20.30.75', guard('443'), 443, 'tcp', 'ssl', 3600, 900000, 12000000),
    ('09:00', '10.20.30.71', '203.0.113.80', 51820, 'udp', '-', 14400, 52000000, 310000000),
    ('09:05', '10.20.30.72', '198.51.100.30', 4500, 'udp', '-', 7200, 8000000, 41000000),
    ('09:10', '10.20.30.73', '203.0.113.90', 1080, 'tcp', 'socks', 300, 52000, 830000),
    ('09:12', '10.20.30.74', '198.51.100.77', 443, 'tcp', 'ssl', 12, 2100, 48000),
]
with open('conn.tsv', 'w') as f:
    f.write('ts\tid.orig_h\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\n')
    for row in rows:
        f.write('\t'.join(map(str, row)) + '\n')
PY
# Write check.py (up to PY): label each connection
cat > check.py <<'PY'
import csv, ipaddress
from lookup import tor_status
for c in csv.DictReader(open('conn.tsv'), delimiter='\t'):
    src, dst, port, proto = c['id.orig_h'], c['id.resp_h'], int(c['id.resp_p']), c['proto']
    if not ipaddress.ip_address(src).is_private and tor_status(src)[1] == 'on exit list':
        label = 'from a Tor exit'
    elif tor_status(dst)[0] != 'not a listed relay':
        label = 'Tor client inside, to ' + tor_status(dst)[0]
    elif c['service'] == 'socks' or port == 1080:
        label = 'SOCKS proxy outside'
    elif proto == 'udp' and port in (500, 4500):
        label = 'IPsec VPN'
    elif port == 1194:
        label = 'OpenVPN'
    elif proto == 'udp' and int(c['duration']) >= 3600:
        label = 'long UDP flow: possible VPN tunnel'
    else:
        label = '-'
    print('%s %-15s -> %-15s %5d/%s %6ss  %s' % (c['ts'], src, dst, port, proto, c['duration'], label))
PY
# Make the log, then label it
python3 gen.py && python3 check.py
# Today's gap: relay IPv4 addresses not on the exit list, and exit-list addresses that are no relay's OR address
python3 -c "import json; r = json.load(open('relays.json'))['relays']; o = {a.rsplit(':',1)[0] for x in r for a in x['or_addresses'] if a.count(':') == 1}; e = set(open('exits.txt').read().split()); print(len(o - e), 'relay addresses not on the exit list;', len(e - o), 'exit addresses that no relay listens on')"
```

Real output:

```text
02:14 2.29.201.23     -> 10.20.40.10       443/tcp      2s  from a Tor exit
02:15 2.56.10.36      -> 10.20.40.10       443/tcp      2s  from a Tor exit
02:17 2.56.119.122    -> 10.20.40.10       443/tcp      3s  from a Tor exit
02:20 192.0.2.44      -> 10.20.40.10       443/tcp     41s  -
22:03 10.20.30.70     -> 84.234.21.98     9001/tcp  28800s  Tor client inside, to relay (Guard)
08:12 10.20.30.75     -> 96.9.98.148       443/tcp   3600s  Tor client inside, to relay (Guard)
09:00 10.20.30.71     -> 203.0.113.80    51820/udp  14400s  long UDP flow: possible VPN tunnel
09:05 10.20.30.72     -> 198.51.100.30    4500/udp   7200s  IPsec VPN
09:10 10.20.30.73     -> 203.0.113.90     1080/tcp    300s  SOCKS proxy outside
09:12 10.20.30.74     -> 198.51.100.77     443/tcp     12s  -
6049 relay addresses not on the exit list; 15 exit addresses that no relay listens on
```

The labels are only as good as their evidence, so read them with the table in mind. The first three lines are confident: those sources were on the exit list when you downloaded it. The two "Tor client inside" lines are confident too, and the exit list alone would have missed both: neither guard is an exit, and one used port 443, which looks like any HTTPS connection in a firewall log. The SOCKS and VPN lines rest on ports and duration, so they're leads to check against the hosts and their owners, not findings. The last line counts what you'd miss by checking only one list: thousands of relays that would never appear on the exit list, and a handful of exits whose traffic leaves from an address that isn't any relay's listening address.

### Block, alert or allow

There's no single right answer, but there is a right way to decide: separate the directions, say what each choice costs, and write the decision down.

**Inbound: people reaching your services through Tor.** The Tor Project's guidance for services is worth reading before blocking: many Tor users are ordinary people protecting their privacy or getting past a restrictive local network, a ban loses all of them, and you usually notice only the abusive few. It suggests alternatives: allow reading but require a sign-in for actions, or treat Tor users as anonymous. If you do block, block only exits whose policies allow your port, and keep the list current. For Northstar's portal, a sensible policy is to alert on sign-in failures from exit addresses, rate-limit failures per account, and require multi-factor authentication on every sign-in anyway, so that sprayed passwords are useless whatever network they come from. A full block makes sense for a service with no legitimate anonymous users, such as an administrative interface, and that interface shouldn't be reachable from the internet at all.

**Outbound: Tor clients and personal proxies inside your network.** This is a question of acceptable use, which the organization decides, not the analyst. Detection is the relay list plus a check of the host. Blocking public relay addresses at the egress firewall stops ordinary Tor clients, but Tor bridges and pluggable transports get past it, so a block on its own is weak. The stronger controls are the ones from earlier lessons: default-deny egress ([Firewalls](06-01_firewalls.md) (Lesson 6.1)), web traffic only through the forward proxy with an allowlist where possible ([Proxies and load balancers](06-02_proxies.md) (Lesson 6.2)), and control over what software can run on managed machines. A common, defensible policy is: alert on connections to relays, ask the host's owner, and treat an unexplained Tor client on a server as an incident.

**VPNs.** Your own remote-access VPN is allowed by definition ([VPNs and tunnels](06-03_vpns.md) (Lesson 6.3)). A personal VPN on a work laptop is the same decision as an outbound proxy: everything inside the tunnel bypasses your proxy, your DNS logs and your sensors, so many organizations forbid it on managed machines and alert on the long UDP flows it leaves.

### Check your understanding

7. Your portal sees 40 failed sign-ins from three addresses on the exit list. Name one action that works whoever the attacker is and whatever network they use next, and say why blocking the three addresses helps less than it seems.
8. A server in your data center has a 9-hour connection to an address on port 443 that's on the relay list with the `Guard` flag. What does that tell you, what doesn't it tell you, and what's your next step?
9. Why is a block of public Tor relays at the firewall a weak control on its own, and what would you pair it with?

## Common mistakes

**Treating an exit address as the attacker.** It's shared by many Tor users and run by a volunteer. Record it as "came through Tor", and investigate the account and the behavior instead.

**Hunting internal Tor clients with the exit list.** Clients connect to guards, and most guards aren't exits. Use the full relay list, and remember that Tor bridges aren't on any list.

**Blocking from a list downloaded once.** The consensus changes every hour. Refresh the list on a schedule and log when the block was last updated.

**Assuming a proxy encrypts.** SOCKS5 relays bytes as they are. Only the application's own encryption, or a tunnel such as Tor or a VPN, hides the content.

**Deciding policy from the console.** Whether staff may use Tor or a personal VPN is an acceptable-use decision. Bring evidence and options to the people who own that policy, and record what they decide.

## Try it

This exercise takes about 35 minutes, in the WSL2 terminal, after the worked examples. Nothing needs `sudo`. Keep a notes file open.

**Part 1: Read the exit list's own record.**

Purpose: see what TorDNSEL actually tested, and how old each test is.

Do:

**Linux**

```bash
# Go to the lesson folder
cd ~/anonymity
# Exit relays with more than one tested exit address (count ExitAddress lines per ExitNode)
awk '/^ExitNode/{n=$2} /^ExitAddress/{c[n]++} END{for (k in c) if (c[k] > 1) m++; print m+0, "exits with more than one tested address"}' exit-addresses.txt
# The oldest and newest test dates in the file
grep '^ExitAddress' exit-addresses.txt | awk '{print $3}' | sort | sed -n '1p;$p'
```

Expected: a count of exits that left from more than one address, then two dates. Write down how many days apart the dates are, and what that means for a list you'd use to block.

If it differs: an empty file means the download failed; rerun the first worked example's `curl` lines.

**Part 2: A refused SOCKS request.**

Purpose: read a failure in the proxy's log and in a capture.

Do:

**Linux**

```bash
# Go to the lesson folder
cd ~/anonymity
# Ask the proxy for port 8099, where nothing listens, inside the namespace
unshare -rnm --propagation private bash lab.sh refused.pcap curl -s --socks5-hostname 127.0.0.1:1080 http://portal.lab.test:8099/
# The proxy's newest log line
tail -n 1 socks.log
# The proxy's reply code in the capture
tshark -r refused.pcap -Y 'socks.address_type && tcp.srcport == 1080' -T fields -e socks.results 2>/dev/null
```

Expected: `website, proxy and capture stopped`, a log line ending `result=refused`, and the reply code `5`. Look the code up in the list earlier in this lesson and write down what it means.

If it differs: if the last command prints nothing, run it without `-T fields` and the options after it, and read the reply in the packet details.

**Part 3: Label one more night.**

Purpose: practice the decision, not just the label.

Do: add three lines to `gen.py`'s `rows` list before rerunning `python3 gen.py && python3 check.py`: a connection from `exits[3]` to the portal at 03:00, one from `10.20.30.76` to `guard('9001')` at 23:00 lasting 20000 seconds, and one from `10.20.30.77` to `198.51.100.50` on UDP 1194 at 10:00 lasting 9000 seconds. Copy one of the existing lines and change the values.

Expected: three new labeled lines: from a Tor exit, Tor client inside, and OpenVPN. For each, write one line: block, alert or allow, and why, using the policy section.

If it differs: `IndexError` means a typo in `exits[3]`; a `SyntaxError` usually means a missing comma at the end of a line in `rows`.

**Part 4: Write Northstar's rule.**

Purpose: turn the lesson into a policy someone else can apply.

Do: in your notes, write a short policy (under 150 words) with three headings: "Inbound from Tor", "Tor clients inside", and "Personal VPNs and proxies". For each, give the action (block, alert or allow), the evidence that triggers it (which list or log), how the list is kept current, and who decides exceptions.

Expected: three short paragraphs. Compare them with the policy section and the answers below.

If it differs: if you wrote "block" everywhere, go back to the Tor Project's points on what blocking costs and what bridges do.

## Summary

- Tor sends each connection through a circuit of usually three relays, guard, middle and exit, with one layer of encryption per hop; no single relay knows both the user and the destination.
- The destination sees an exit relay's address; a network observer next to the user sees one TLS connection to a guard and nothing about the destination.
- The directory authorities publish the relay list as an hourly consensus; clients keep a few guards for a long time.
- Onion services never use an exit, and Tor bridges with pluggable transports aren't on any public list and can look like random data or HTTPS.
- SOCKS5 asks a proxy to connect for the client; a request with an address means the client looked the name up itself (a DNS leak), and a name means the proxy did.
- The destination of a proxied connection sees only the proxy; the proxy's own logs, and a sensor on the client's side, see the real client and the request.
- The exit list labels connections coming from Tor; the full relay list labels internal Tor clients; both go stale and neither shows bridges.
- Decide inbound and outbound policy separately: alert and harden for inbound Tor, and use egress control, software control and acceptable-use rules for clients inside.

### Key terms

- **Tor:** A network of volunteer-run relays, and the software that uses them, that sends connections through several relays so no single one knows both ends.
- **Tor relay:** A server in the Tor network that passes Tor traffic for others.
- **Circuit:** The path through several Tor relays, normally three, that a client builds one hop at a time and reuses for a while.
- **Guard relay:** The first relay in a circuit, chosen from relays with the `Guard` flag and kept for a long time; it sees the client's address.
- **Middle relay:** The relay between the guard and the exit, which knows neither the client nor the destination.
- **Exit relay:** The last relay in a circuit, which connects to the destination and whose address the destination sees.
- **Directory authority:** One of the few servers that vote on and sign the list of Tor relays.
- **Consensus:** The signed list of running Tor relays, with their addresses and flags, that the directory authorities publish every hour.
- **Onion service:** A service reachable only through Tor, whose `.onion` address is its public key; its traffic never leaves through an exit.
- **Tor bridge:** A Tor relay that isn't listed publicly, used by people whose networks block the public relays.
- **Pluggable transport:** A program that disguises the connection between a Tor client and a bridge, for example as random-looking data or HTTPS.
- **Exit list:** A list of addresses that traffic from Tor exit relays has been seen to come from.
- **Onionoo:** The Tor Project's web service that describes the current relays and bridges in JSON.
- **SOCKS:** A protocol for asking a proxy to make a TCP connection on the client's behalf and relay bytes both ways; version 5 is RFC 1928.
- **proxychains:** A tool that sends a program's TCP connections through one or more proxies listed in a configuration file.
- **DNS leak:** A name lookup that goes to the normal DNS resolver instead of through the proxy or tunnel the connection uses.

## Check your answers

1. **The guard knows the user's address; the exit knows the destination.** Each relay knows only its neighbors in the circuit, and the layers of encryption mean the guard can't read where the traffic is going while the exit never sees where it came from.
2. **A few.** A client picks a few guards and keeps using them, so all its circuits start at the same few addresses for a long time.
3. **Clients connect to guards, and most guards aren't exits,** so the exit list doesn't contain them. And Tor bridges aren't on any public list, so a client using one avoids every list-based block. (Also: the list goes stale if it isn't refreshed.)
4. **The client looked it up itself, before contacting the proxy.** Address type `01` means an IPv4 address. Your DNS resolver's logs (or a capture of DNS) may show the lookup for the name that returned 198.51.100.23 shortly before.
5. **In the proxy's own logs.** The web server sees only the proxy's address; the proxy recorded which internal client asked for that destination at that time.
6. **It sends host names to the proxy instead of looking them up locally.** The defender loses the DNS record of the lookup, because the name now appears only inside the SOCKS request.
7. **Require multi-factor authentication** (or rate-limit failures per account): it stops the sprayed passwords working, whatever network the attacker uses next. Blocking three exits helps less than it seems because the attacker can use any of over a thousand other exits within minutes, and the block also stops every legitimate Tor user of the portal.
8. **It tells you the server is very likely running a Tor client:** a long connection to a listed guard. It doesn't tell you where the traffic went, or who started the client. Next: check the server's processes and services for `tor` or a program that bundles it, ask the owner, and treat it as an incident if nobody can explain it.
9. **Because Tor bridges and pluggable transports aren't on the public list and can look like random data or HTTPS,** so a determined user gets past it. Pair it with default-deny egress through a proxy, control over which software runs on managed machines, and an acceptable-use policy with alerts.

**Try it answers.**

1. In this run one exit had more than one tested address, and the test dates ran from 2026-12-01 to 2026-12-03, two days apart. Every entry is a past observation: an exit tested two days ago may have changed address or left, and a new exit isn't listed until it's tested. A block built from the list has to be refreshed, and an address missing from it doesn't prove a connection didn't come through Tor.
2. The proxy's log ended `request=portal.lab.test:8099 type=name result=refused`, and the reply code was `5`: connection refused, in RFC 1928's list. The proxy looked the name up and tried, but nothing was listening on 8099. Many refused requests to different ports through one proxy is what a port scan relayed through a SOCKS proxy looks like in that proxy's log.
3. Your three new lines are labeled `from a Tor exit`, `Tor client inside, to relay (Guard)` and `OpenVPN`. A reasonable decision: alert and rely on multi-factor authentication for the exit line; alert and ask the owner of 10.20.30.76 for the Tor client; and for OpenVPN, allow it if it's a sanctioned vendor or company VPN, otherwise alert under the personal-VPN rule.
4. A strong answer resembles this. Inbound from Tor: alert, don't block; trigger on a source on the exit list in sign-in logs; the list is downloaded every hour by a scheduled job; MFA is required for every sign-in; the service owner decides exceptions. Tor clients inside: alert; trigger on a connection to an address on the relay list; refreshed hourly; the security team asks the host owner and opens an incident for unexplained servers; acceptable-use exceptions are approved by management. Personal VPNs and proxies: not allowed on managed machines; alert on long UDP flows and SOCKS traffic leaving the network; egress is default-deny through the forward proxy; exceptions are approved and recorded.

## Sources and further reading

Sources and facts checked as of December 2, 2026. The Tor network changes every hour; counts in this lesson are from one day.

- Tor Project support, [How Tor works: overview](https://support.torproject.org/about-tor/how-tor-works/overview/), [What are entry guards?](https://support.torproject.org/about-tor/how-tor-works/entry-guards/) and [Tor path selection](https://support.torproject.org/about-tor/how-tor-works/path-selection/) (circuit reuse for about ten minutes), accessed December 21, 2026.
- Tor Project, [Tor Path Specification: path selection constraints](https://spec.torproject.org/path-spec/path-selection-constraints.html) (Guard flag for the first hop, families, /16) and [Tor Protocol Specification: preliminaries](https://spec.torproject.org/tor-spec/preliminaries.html) and [cell packet format](https://spec.torproject.org/tor-spec/cell-packet-format.html) (514-byte cells over TLS), accessed December 21, 2026.
- Tor Project, [How do onion services work?](https://community.torproject.org/onion-services/overview/), accessed December 21, 2026.
- Tor Project support, [What to do if access to Tor is blocked?](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/) (bridges, obfs4, WebTunnel, Snowflake, meek) and [Where to find Tor bridges?](https://support.torproject.org/tor-browser/circumvention/getting-bridges/), accessed December 21, 2026.
- Tor Project support, [How to block or restrict Tor users from accessing your service](https://support.torproject.org/abuse/ban-tor/), accessed December 21, 2026.
- Tor Metrics, [CollecTor](https://metrics.torproject.org/collector.html) (exit lists, the hourly consensus) and [Onionoo](https://metrics.torproject.org/onionoo.html) (summary and details documents, parameters), accessed December 21, 2026; the lists themselves from [check.torproject.org/torbulkexitlist](https://check.torproject.org/torbulkexitlist), [check.torproject.org/exit-addresses](https://check.torproject.org/exit-addresses) and onionoo.torproject.org, downloaded December 2, 2026.
- IETF, [RFC 1928: SOCKS Protocol Version 5](https://www.rfc-editor.org/rfc/rfc1928.html) (March 1996), accessed December 21, 2026.
- WireGuard, [Quick Start](https://www.wireguard.com/quickstart/) (example listen port 51820, not a default), accessed December 21, 2026.
- Local manual pages and files on WSL2 Ubuntu 24.04, read on December 2, 2026: `man tor` (`SocksPort`, default 9050; `DataDirectory`; `Log`; `--quiet`) for tor 0.4.9.11; `man proxychains4`, `proxychains4 --help` (`-q`, `-f`) and `/etc/proxychains4.conf` (`strict_chain`, `proxy_dns`, `remote_dns_subnet 224`, the note on `/etc/hosts`) for proxychains4 4.17; `man curl` (`--socks5`, `--socks5-hostname`, default port 1080); `man ss`, `man tcpdump`, `man tshark` and `tshark -G fields` (the `socks` fields); `man unshare`; `/etc/services` (`socks` 1080/tcp, `isakmp` 500/udp, `ipsec-nat-t` 4500/udp, `openvpn` 1194); and Zeek 8.0.11's `base/protocols/socks/main.zeek` (the `socks.log` fields, port 1080).

---

Previous: [Intrusion detection and prevention](06-06_ids-ips.md) (Lesson 6.6)

[Module 6 overview](00_Module_overview.md)

Next: [Mission 6](99_Mission.md)

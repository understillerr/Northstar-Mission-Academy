# Lesson 4.4: TCP, UDP and ports

Module 4: How data moves · about 75 minutes · status: published · facts checked 2026-10-30

## Why this matters

During a routine review, Northstar's IT lead runs one command on a test copy of the research portal and finds three programs waiting for connections. One is the portal's web server, which is supposed to be reachable. One is a database that nobody meant to expose. The third is a small test program a contractor left behind months ago. Each of those waiting programs is a door, and every door that faces the network is something an attacker can knock on.

That is the security reason this lesson exists. Every service an attacker can reach is reached through a port, and most attacks against servers start by finding which ports answer. Defenders need the same skill from the other side: list what is listening, decide what should be, and close the rest.

You'll also need this to read almost any evidence about network activity. Alerts, firewall logs and packet captures all describe traffic as addresses, ports and TCP flags. When an analyst says "lots of SYNs, no ACKs" or "the server sent a reset," they are speaking the language this lesson teaches.

## Before you start

This lesson builds on no earlier lessons in the map, but it helps to have these in mind:

- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The lab in this lesson runs without `sudo` (the first worked example shows how) and uses `ip`, `tcpdump`, `curl`, `nc`, `ss` and `python3`. All but `tcpdump` come with WSL2 Ubuntu 24.04; its one-time install is in [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1). On the Ubuntu lab guest, first turn off Ubuntu's user namespace restriction for the session, as [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this. Nothing outside the lesson folder changes, so you don't need a snapshot. The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026.
- A host can run many programs at once, each a separate process, from [Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3).
- Running commands and reading their output in a terminal, from [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1).
- Network communication is built in layers, and TCP and UDP sit in the transport layer above IP, from [Layers and encapsulation](04-01_network-layers.md) (Lesson 4.1).

## What you'll be able to do

- Explain how TCP uses sequence numbers, acknowledgments and the three-way handshake to deliver data reliably and in order.
- Read the TCP flags and connection states in `ss` and `tcpdump` output, including what a reset from a closed port means.
- Explain how UDP differs from TCP and when each is used.
- Identify a socket by its five parts and tell a listening socket from a connected one.
- Determine from `ss -tlnp` and `ss -ulnp` which services on a host are reachable from the network and which are bound to the local machine only.

## TCP state and delivery

### The problem

IP, the layer underneath, makes no promises. A packet can be lost, delivered twice, or arrive after a packet that was sent later. That is fine for some uses, but a web page, a file download or a login can't have missing or shuffled pieces. Something has to notice what's missing, resend it and put everything back in order. On most of the internet, that something is TCP.

### What TCP does

The **Transmission Control Protocol (TCP)** gives two programs a reliable, ordered stream of bytes between them. It is defined today in RFC 9293, published in August 2022, which replaced the original 1981 specification, RFC 793. TCP is **connection-oriented**: the two sides set up a shared state before any data flows, keep it while they talk, and tear it down at the end.

TCP breaks the stream into **segment**s, the unit TCP sends inside each IP packet. Three ideas make delivery reliable:

- A **sequence number** labels each byte. A segment carries the number of its first byte, so the receiver can put segments in order and spot gaps or duplicates.
- An **acknowledgment (ACK)** is the receiver's reply saying "I have everything up to here." RFC 9293 defines the acknowledgment number as the next sequence number the sender of the segment expects to receive.
- If an acknowledgment doesn't arrive in time, the sender sends the data again. That's a **retransmission**.

Each side picks its own random starting sequence number, so the numbers you see in a capture are large and look arbitrary. That is intentional: hard-to-guess numbers make it harder for an outsider to inject fake segments into someone else's connection.

### Flags: the control bits

Every TCP segment carries a set of on/off **flag**s that say what the segment is for. RFC 9293 defines them; these five matter most:

| Flag | Name | Meaning |
| --- | --- | --- |
| SYN | Synchronize | Start a connection and set my starting sequence number |
| ACK | Acknowledge | The acknowledgment number in this segment is valid |
| PSH | Push | Deliver this data to the application now, don't wait for more |
| FIN | Finish | I have no more data to send |
| RST | Reset | Abort: this connection doesn't exist or must end immediately |

RFC 9293 defines three more: URG, plus ECE and CWR, which carry congestion signals; tcpdump shows them as `U`, `E` and `W`. After the first segment, almost every segment has ACK set, because each side keeps acknowledging what it has received.

### The three-way handshake

A connection opens with the **three-way handshake**:

1. The client sends a SYN carrying its starting sequence number.
2. The server replies with SYN and ACK together: its own starting number, plus an acknowledgment of the client's SYN.
3. The client sends an ACK acknowledging the server's SYN.

A SYN counts as one byte of sequence space even though it carries no data, which is why each side acknowledges the other's starting number plus one. After step 3, both sides are in the ESTABLISHED state and data can flow.

### Connection states

Each side of a TCP connection moves through named **connection state**s. RFC 9293 lists eleven. These are the ones you'll see most often in `ss` output:

- **LISTEN**: a server waiting for connections. No client is involved yet.
- **SYN-SENT**: a client has sent its SYN and is waiting for the reply. Many of these at once often means the far end isn't answering.
- **ESTABLISHED**: the handshake finished and data can flow.
- **FIN-WAIT-2**: this side has sent its FIN, it was acknowledged, and it is waiting for the other side's FIN.
- **CLOSE-WAIT**: the other side has sent its FIN and this side's application hasn't closed its end yet.
- **TIME-WAIT**: this side closed first, and it waits a while before forgetting the connection, so late duplicate segments can't be mistaken for a new connection. RFC 9293 sets the wait at twice the **maximum segment lifetime (MSL)**, and takes the MSL as two minutes for the specification. Real systems often wait less: Linux, for example, holds TIME-WAIT for about 60 seconds.

### Closing and resetting

A normal close uses FIN. Each side sends a FIN when it's done sending and acknowledges the other's FIN, so a full close usually takes four segments, sometimes three when a FIN and an ACK travel together.

A **reset (RST)** is different: it aborts. RFC 9293 says a host sends a reset in response to a segment that doesn't belong to any existing connection. The most common case is a SYN to a port where nothing is listening. The host replies RST, and the client reports "connection refused." That reply is useful information: it tells the sender that the host is up and that the port is closed. Scanners use exactly this difference between "answered with SYN-ACK," "answered with RST" and "no answer at all" to map which hosts and ports exist. Scanning your own lab is taught in the authorized testing module; for now, recognize the pattern.

The picture puts a whole connection on one timeline, with the reset a closed port sends at the bottom.

![Client and server timelines. The client sends a SYN with seq x; the server answers SYN-ACK with seq y and ack x+1, because the SYN used one sequence number; the client sends an ACK of y+1 and both sides are ESTABLISHED. The request and the page follow with PSH and ACK. Each side then sends a FIN and the other acknowledges it; the side that sent the first FIN holds TIME-WAIT. A SYN to a closed port gets RST-ACK with seq 0 and ack x+1, reported as Connection refused.](assets/04-04-tcp-handshake.svg)

### Worked example: a connection to the portal, from first SYN to last ACK

To see all of this happen, you'll build a small lab network matching Northstar's: a workstation at 10.20.30.70, a router, and a test copy of the portal at 10.20.40.10. The portal runs four programs: a web server on port 8080 open to the network, a database stand-in on port 5432 bound to the portal's loopback address only, the contractor's leftover program on port 9000, and a UDP listener on port 5514 for sensor readings. The workstation fetches one page, tries two ports where nothing is reachable and sends one sensor reading, while a capture on the workstation records every packet.

This block makes the lesson folder and creates four files: the lab script `LAB.sh` (it builds the network and prints nothing), `portal-services.sh` (it starts the portal's programs), the leftover program `leftover.py`, and a one-line web page for the portal to serve. None of the commands use `sudo`.

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m4lab/tcp-udp && cd ~/m4lab/tcp-udp
# Write LAB.sh (up to SH): namespaces ws, r and portal, wired ws to r to portal, with addresses, default routes and forwarding on r
cat > LAB.sh <<'SH'
# Lesson 4.4 lab: workstation, router and test portal. Run it inside unshare -rnm, as the lesson shows.
ip netns add ws; ip netns add r; ip netns add portal
ip link add ws0 type veth peer name r-ws
ip link add portal0 type veth peer name r-portal
ip link set ws0 netns ws; ip link set r-ws netns r
ip link set portal0 netns portal; ip link set r-portal netns r
ip -n ws addr add 10.20.30.70/24 dev ws0
ip -n r addr add 10.20.30.1/24 dev r-ws
ip -n r addr add 10.20.40.1/24 dev r-portal
ip -n portal addr add 10.20.40.10/24 dev portal0
for ns in ws r portal; do ip -n $ns link set lo up; done
ip -n ws link set ws0 up; ip -n r link set r-ws up
ip -n r link set r-portal up; ip -n portal link set portal0 up
ip -n ws route add default via 10.20.30.1
ip -n portal route add default via 10.20.40.1
ip netns exec r sysctl -qw net.ipv4.ip_forward=1
SH
# Write portal-services.sh: the portal's programs (web server on 8080, a listener on 127.0.0.1:5432, leftover.py on 9000, a UDP listener on 5514)
cat > portal-services.sh <<'SH'
# Lesson 4.4 portal programs. Step scripts load this file with ". ./portal-services.sh".
ip netns exec portal python3 -m http.server 8080 --bind 0.0.0.0 --directory site >/dev/null 2>&1 &
ip netns exec portal nc -d -l 127.0.0.1 5432 >/dev/null 2>&1 &
ip netns exec portal python3 leftover.py &
ip netns exec portal nc -d -u -l 10.20.40.10 5514 >udp-received.txt &
sleep 1
SH
# Write leftover.py, the contractor's test program that accepts connections on port 9000 and never closes them
cat > leftover.py <<'PY'
# The contractor's leftover test program: it accepts connections on port 9000
# and never reads from them or closes them.
import socket

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("0.0.0.0", 9000))
srv.listen(128)
held = []
while True:
    conn, peer = srv.accept()
    held.append(conn)  # never closed: that's the bug
PY
# Make the folder the portal's web server serves
mkdir -p site
# Write a one-line test page into site/index.html (up to EOF)
cat > site/index.html <<'EOF'
<p>Northstar research portal (test copy)</p>
EOF
```

The next block creates the capture step, `step-capture.sh`, and runs the lab with it. The step starts the portal's programs, starts `tcpdump` on the workstation's interface, makes the four attempts, then stops everything. `-Z root` matters: tcpdump normally switches to its own `tcpdump` user before writing the file, but that user's ID isn't mapped inside the lab's user namespace, so the switch, and the capture with it, would fail. tcpdump's status messages go to `tcpdump.log`, so they don't mix with the results.

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/tcp-udp
# Write step-capture.sh: start the portal's programs, capture on ws, fetch the page, try ports 8443 and 5432 (nc -z: connect only, -v: say what happened), send one UDP reading, stop everything
cat > step-capture.sh <<'SH'
# Lesson 4.4 capture step: run it after LAB.sh, in the same unshare line.
. "${SERVICES:-./portal-services.sh}"
ip netns exec ws tcpdump -Z root -i ws0 -nn -w portal-test.pcap 2>tcpdump.log &
CAP=$!
sleep 1
ip netns exec ws curl -s -o /dev/null -w 'page fetch: HTTP %{http_code}\n' http://10.20.40.10:8080/
ip netns exec ws nc -zv 10.20.40.10 8443
ip netns exec ws nc -zv 10.20.40.10 5432
printf 'temp=21.5 sensor=lab-4\n' | ip netns exec ws nc -u -w1 10.20.40.10 5514
sleep 1
kill "$CAP"; wait "$CAP"
echo "the UDP listener received: $(cat udp-received.txt)"
kill $(jobs -p) 2>/dev/null; wait
SH
# In a throwaway user, network and mount namespace with an empty /run, build the lab, then run the capture step
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash LAB.sh && bash step-capture.sh'
```

```text
page fetch: HTTP 200
nc: connect to 10.20.40.10 port 8443 (tcp) failed: Connection refused
nc: connect to 10.20.40.10 port 5432 (tcp) failed: Connection refused
the UDP listener received: temp=21.5 sensor=lab-4
```

`unshare -r` starts a private user namespace where you're "root", but only inside it; outside, the commands still run as you, with no extra rights. `-n` and `-m` give it its own network and its own mounts, and the empty tmpfs on `/run` gives `ip netns` a throwaway place to keep the names `ws`, `r` and `portal` without touching your real `/run`. When the command ends, the namespaces, the links and the programs all disappear, so there's nothing to clean up and you can run the block again. Rebuilding the lab takes well under a second. The capture, `portal-test.pcap`, stays in the lesson folder, owned by you.

A few pieces of shell and tool syntax do the work in these scripts. `cat > FILE <<'SH'` writes every line up to the closing `SH` into FILE; the quotes around `SH` stop the shell from changing anything inside. A `&` at the end of a line starts that program in the background and moves on, and `$!` holds the process ID of the last one started, so `kill "$CAP"; wait "$CAP"` stops tcpdump and waits for it to finish writing. `. FILE` runs a file's lines in the current shell, so `jobs -p` can later list the portal's background programs, and `$( )` drops that list into the `kill` line. `${SERVICES:-./portal-services.sh}` means the value of the variable SERVICES, or `./portal-services.sh` if it isn't set. `>/dev/null 2>&1` throws away a program's output and its error messages. In the tools, `nc -l` listens, `-u` uses UDP, `-d` stops nc reading your keyboard, `-z` only checks whether a port answers, `-v` prints the result and `-w1` gives up after one idle second. `curl -s -o /dev/null -w '...'` fetches quietly, throws the page away and prints only the HTTP status code. `http.server --directory site` serves the files in `site`. Module 8 covers shell scripting properly.

The page fetch worked, and two of the attempts were refused. Now read the capture. Reading a saved file needs no special rights, so this runs as you, outside any namespace. `tcpdump` is a packet-reading tool you'll learn properly later in this module; `-t` leaves out timestamps, and `2>/dev/null` hides its "reading from file" note. For now, read each line as: who sent it, to whom, which flags, which numbers. First the page fetch, the only connection to port 8080:

**Linux**

```bash
# Read the saved capture, only packets to or from TCP port 8080 (-nn numbers, -t no timestamps)
tcpdump -nn -t -r portal-test.pcap 'tcp port 8080' 2>/dev/null
```

```text
IP 10.20.30.70.49444 > 10.20.40.10.8080: Flags [S], seq 2293972380, win 64240, options [mss 1460,sackOK,TS val 2512755666 ecr 0,nop,wscale 10], length 0
IP 10.20.40.10.8080 > 10.20.30.70.49444: Flags [S.], seq 3085598526, ack 2293972381, win 65160, options [mss 1460,sackOK,TS val 2679820104 ecr 2512755666,nop,wscale 10], length 0
IP 10.20.30.70.49444 > 10.20.40.10.8080: Flags [.], ack 1, win 63, options [nop,nop,TS val 2512755666 ecr 2679820104], length 0
IP 10.20.30.70.49444 > 10.20.40.10.8080: Flags [P.], seq 1:80, ack 1, win 63, options [nop,nop,TS val 2512755666 ecr 2679820104], length 79: HTTP: GET / HTTP/1.1
IP 10.20.40.10.8080 > 10.20.30.70.49444: Flags [.], ack 80, win 64, options [nop,nop,TS val 2679820104 ecr 2512755666], length 0
IP 10.20.40.10.8080 > 10.20.30.70.49444: Flags [P.], seq 1:186, ack 80, win 64, options [nop,nop,TS val 2679820106 ecr 2512755666], length 185: HTTP: HTTP/1.0 200 OK
IP 10.20.30.70.49444 > 10.20.40.10.8080: Flags [.], ack 186, win 63, options [nop,nop,TS val 2512755668 ecr 2679820106], length 0
IP 10.20.40.10.8080 > 10.20.30.70.49444: Flags [P.], seq 186:231, ack 80, win 64, options [nop,nop,TS val 2679820106 ecr 2512755668], length 45: HTTP
IP 10.20.30.70.49444 > 10.20.40.10.8080: Flags [.], ack 231, win 63, options [nop,nop,TS val 2512755668 ecr 2679820106], length 0
IP 10.20.40.10.8080 > 10.20.30.70.49444: Flags [F.], seq 231, ack 80, win 64, options [nop,nop,TS val 2679820106 ecr 2512755668], length 0
IP 10.20.30.70.49444 > 10.20.40.10.8080: Flags [F.], seq 80, ack 232, win 63, options [nop,nop,TS val 2512755668 ecr 2679820106], length 0
IP 10.20.40.10.8080 > 10.20.30.70.49444: Flags [.], ack 81, win 64, options [nop,nop,TS val 2679820106 ecr 2512755668], length 0
```

In the Flags field, `S` is SYN, `.` is ACK, `P` is PSH, `F` is FIN and `R` is RST. `win` is the window: how many more bytes the sender of that line can accept right now. The `options [...]` list holds TCP options, extras the two sides offer in their SYNs: `mss` is the largest segment each side wants to receive, `sackOK` agrees to acknowledge separate blocks of data, `TS val` and `ecr` are timestamps, `nop` is padding, and `wscale 10` says every later window is multiplied by 1024 (2 to the power 10). That's why `win 64240` in the SYN becomes `win 63` afterward: 63 times 1024 bytes. You can ignore the options for now. Now walk through it:

1. **The first line, SYN.** The workstation, from a port the operating system picked, sends a SYN to port 8080 with its starting sequence number.
2. **The second line, SYN-ACK.** The portal answers `[S.]`: its own starting number, and an `ack` that is the workstation's starting number plus one, because the SYN used one sequence number. Compare the two numbers in your output.
3. **The third line, ACK.** The workstation acknowledges. From here on `tcpdump` shows numbers relative to each side's start, so `ack 1` means "I have your SYN." The handshake is done.
4. **The request.** The workstation sends its web request with PSH set, which asks the portal to hand it to the web server right away. `seq 1:N` means bytes 1 up to, but not including, N, and the `length` at the end of the line is the same count of bytes.
5. **The acknowledgment.** The portal replies with `ack N`: "I have everything up to byte N minus 1, send N next." This is reliability in action. If this ACK had never arrived, the workstation would have resent the request.
6. **The page.** The portal's lines with a nonzero `length` carry the response, and the workstation acknowledges what it receives.
7. **The close.** Each side sends `[F.]` once it's done, and the other side acknowledges it with an `ack` one higher than the FIN's sequence number, since a FIN also takes one sequence number. Here both sides close almost at once (the web server closes after every reply, and curl closes as soon as it has the whole page), so which FIN comes first can change from run to run.

Whichever side sends the first FIN is the side that holds TIME-WAIT afterward. If the two FINs cross in flight, RFC 9293 calls it a simultaneous close, and both sides hold TIME-WAIT. You'll see TIME-WAIT in `ss` in the next section. You'll go deeper into reading captures in Lesson 4.6, Capturing and reading packets.

Now the two refused attempts:

**Linux**

```bash
# Same capture, only the attempts on ports 8443 and 5432
tcpdump -nn -t -r portal-test.pcap 'tcp port 8443 or tcp port 5432' 2>/dev/null
```

```text
IP 10.20.30.70.52384 > 10.20.40.10.8443: Flags [S], seq 1793795303, win 64240, options [mss 1460,sackOK,TS val 3124182248 ecr 0,nop,wscale 10], length 0
IP 10.20.40.10.8443 > 10.20.30.70.52384: Flags [R.], seq 0, ack 1793795304, win 0, length 0
IP 10.20.30.70.59682 > 10.20.40.10.5432: Flags [S], seq 3809278039, win 64240, options [mss 1460,sackOK,TS val 1419932688 ecr 0,nop,wscale 10], length 0
IP 10.20.40.10.5432 > 10.20.30.70.59682: Flags [R.], seq 0, ack 3809278040, win 0, length 0
```

Each SYN got an immediate `[R.]`, a reset. Its `ack` is the SYN's number plus one, and its `seq` is 0 because no connection exists to take a number from; RFC 9293 gives exactly this form for a reset to a closed port. Nothing on the portal accepted connections on 8443 from the network, so the portal's own TCP software refused, and `nc` on the workstation reported "Connection refused" for both ports in the capture step's output.

Hold on to port 5432. Something *was* listening on it: `portal-services.sh` started a program there. The reset tells you only that nothing answered *for this address*.

### Check your understanding

1. Explain to a classmate why the portal's SYN-ACK acknowledges the workstation's starting sequence number plus one.
2. A colleague blames clients for hundreds of CLOSE-WAIT connections that never clear on a server. Explain which side is really at fault and what it isn't doing.
3. You send a SYN to a host and get a RST back. What two things have you learned about the host and the port?

## UDP, ports and sockets

### The problem

The handshake in the last section took three segments before any data moved, and closing took three more. For a single small question and answer, such as looking up a name or sending a sensor reading, that overhead is wasted. Some applications would rather send one message and accept that it might get lost. And whichever transport is used, a host running dozens of programs needs a way to deliver each arriving message to the right one.

### UDP: no connection, no promises

The **User Datagram Protocol (UDP)**, defined in RFC 768 in 1980, sends independent messages called **datagram**s. There's no handshake, no sequence numbers, no acknowledgments and no retransmission. RFC 768 says it plainly: delivery and duplicate protection are not guaranteed. UDP is **connectionless**: each datagram stands alone.

UDP's header is only 8 bytes: source port, destination port, length and checksum. Anything else an application needs, such as retrying a lost request, it must do itself.

| | TCP | UDP |
| --- | --- | --- |
| Setup before data | Three-way handshake | None |
| Delivery | Reliable, ordered, retransmitted | Best effort; may be lost, duplicated or reordered |
| Typical uses | Web, email, file transfer, remote login | Name lookups, time sync, voice and video, streaming logs |
| Security consequence | A closed port answers with RST | A closed port usually triggers an ICMP "port unreachable" error, IP's own error message, but an open port often sends nothing back, so open is hard to tell from filtered |

Both protocols matter for defenders. Name lookups (taught in Module 5) travel mostly over UDP, so a lot of revealing traffic is UDP even on networks that seem to be "all web."

### Ports

A **port** is a 16-bit number, from 0 to 65535, that identifies which program on a host a message is for. TCP and UDP each have their own set: TCP port 53 and UDP port 53 are different ports.

RFC 6335 divides the range into three parts, and the Internet Assigned Numbers Authority (IANA) keeps the registry of which services use which numbers:

- **System ports (well-known ports)**, 0 to 1023, assigned by IANA to standard services. Examples: 22 for SSH, 53 for DNS, 443 for HTTPS.
- **User ports (registered ports)**, 1024 to 49151, also assigned by IANA. Example: 5432 for PostgreSQL databases.
- **Dynamic ports**, 49152 to 65535, never assigned.

A client usually doesn't choose its own port. The operating system picks a temporary one, called an **ephemeral port**, for each outgoing connection. That's why the workstation's ports in your capture are different for each connection, and different again every time you run the lab. Linux takes these from the range set by `ip_local_port_range`, which defaults to 32768 to 60999, a range that differs from RFC 6335's dynamic range.

**Linux**

```bash
# Print the range Linux picks client (ephemeral) source ports from
cat /proc/sys/net/ipv4/ip_local_port_range
```

```text
32768	60999
```

On Linux, binding to a port below 1024 normally needs administrator rights; the kernel setting `ip_unprivileged_port_start` defaults to 1024. A port number is a convention, not a guarantee: nothing stops someone running a web server on port 22. Identifying what a port really carries is covered in Module 5.

### Sockets: what a connection really is

A **socket** is the endpoint a program uses to send and receive network data. A connected TCP socket is identified by five things together, often called the **5-tuple**: the protocol, the source address, the source port, the destination address and the destination port.

In the worked example, the page fetch was TCP, from 10.20.30.70 at the ephemeral port in your capture, to 10.20.40.10 port 8080. Change any one of the five, such as the ephemeral port, and it's a different connection. That's how one web server on port 8080 can talk to thousands of clients at once: every connection has a different 5-tuple.

A **listening socket** is different. It's a server's open door: bound to a local address and port, with no remote side yet, waiting in the LISTEN state.

### Binding: who can reach the door

When a program creates a listening socket, it **bind**s it to a local address. That choice decides who can connect, and it's one of the most important security settings you'll ever check:

- **0.0.0.0** (or `[::]` for IPv6) means "every address this host has." Anyone who can reach the host on the network can reach the service. On Linux an IPv6 socket bound to every address also accepts IPv4 unless it's set to IPv6-only; `ss` shows such a socket as `*` and an IPv6-only one as `[::]`.
- **127.0.0.1** (or `[::1]`) is the loopback address from [IP addressing and subnets](04-02_ip-addressing.md) (Lesson 4.2), which exists only inside the host. Only programs on the same machine can connect. Every 127.x.x.x address is loopback, such as 127.0.0.53, where Ubuntu's name-lookup service listens. When `ss` adds `%lo` to an address, as in `127.0.0.53%lo:53`, the socket is also tied to the loopback interface, `lo`.
- **A specific address**, such as 10.20.40.10, means only traffic sent to that address reaches the service.

A database that only the local web application uses should bind to 127.0.0.1. Bound to 0.0.0.0, it's exposed to the whole network, protected only by whatever comes next: its password, and the firewalls you'll meet in Module 6.

### Worked example: what is the test portal exposing?

Back to the IT lead's review. On the test portal (10.20.40.10), list the listening TCP sockets. The options are `-t` TCP, `-l` listening only, `-n` numbers instead of names and `-p` the process that owns each socket. In the lab every process is yours, so `-p` works without `sudo`; on a real server you need `sudo` to see processes other users own. This block creates a step that starts the portal's programs and lists them, and runs it in a freshly built lab:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/tcp-udp
# Write step-tcp.sh: start the portal's programs and list its listening TCP sockets (ss -t TCP, -l listening, -n numbers, -p process)
cat > step-tcp.sh <<'SH'
# Lesson 4.4: list the portal's listening TCP sockets.
. ./portal-services.sh
ip netns exec portal ss -tlnp
kill $(jobs -p) 2>/dev/null; wait
SH
# Build the lab in a throwaway namespace and run the TCP listing step
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash LAB.sh && bash step-tcp.sh'
```

```text
State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess                           
LISTEN 0      1          127.0.0.1:5432      0.0.0.0:*    users:(("nc",pid=1934,fd=3))     
LISTEN 0      5            0.0.0.0:8080      0.0.0.0:*    users:(("python3",pid=1933,fd=3))
LISTEN 0      128          0.0.0.0:9000      0.0.0.0:*    users:(("python3",pid=1935,fd=3))
```

Read each row's **Local Address:Port** first:

1. **0.0.0.0:8080** is the web server, a Python process. Reachable from the network, as intended.
2. **0.0.0.0:9000** is another Python process, also reachable from the network. Nobody listed it as a service. This is the contractor's leftover program, and it's the finding: an unexplained listener open to everyone.
3. **127.0.0.1:5432** is the database port, bound to loopback. Only programs on this host can reach it. That explains the reset in the previous worked example: the workstation's SYN to 10.20.40.10 port 5432 found nothing listening *on that address*.

The **Process** column names the owner and its process ID, so you can find and stop the leftover. The process IDs are different every run. **Peer Address `0.0.0.0:*`** means "any remote side," because nobody is connected to a listening socket itself.

Now UDP. `-u` replaces `-t`:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/tcp-udp
# Write step-udp.sh: start the portal's programs and list its UDP sockets (ss -u UDP, -l, -n, -p)
cat > step-udp.sh <<'SH'
# Lesson 4.4: list the portal's UDP sockets.
. ./portal-services.sh
ip netns exec portal ss -ulnp
kill $(jobs -p) 2>/dev/null; wait
SH
# Build the lab in a throwaway namespace and run the UDP listing step
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash LAB.sh && bash step-udp.sh'
```

```text
State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
UNCONN 0      0        10.20.40.10:5514      0.0.0.0:*    users:(("nc",pid=1970,fd=3))
```

UDP has no LISTEN state because it has no connections. `ss` shows a waiting UDP socket as `UNCONN`, unconnected. This one is bound to one specific address, 10.20.40.10, port 5514, so it accepts datagrams sent to that address only. In the capture step it received the sensor reading the workstation sent with `nc -u`, and the whole exchange in the capture is one line, with no handshake and no reply:

**Linux**

```bash
# Read the capture, only the UDP packet to port 5514
tcpdump -nn -t -r portal-test.pcap 'udp port 5514' 2>/dev/null
```

```text
IP 10.20.30.70.36804 > 10.20.40.10.5514: UDP, length 23
```

Finally, `ss -tan` shows all TCP sockets, not just listeners (`-a` means all, in place of `-l`), after the workstation fetches a page and opens a connection to port 9000 that it then closes, while the leftover program never closes its end. The step lists the sockets on both sides:

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/tcp-udp
# Write step-states.sh: make two connections that end, then list every TCP socket and its state on both sides (ss -t TCP, -a all, -n numbers)
cat > step-states.sh <<'SH'
# Lesson 4.4: connection states on both sides after two connections end.
. ./portal-services.sh
ip netns exec ws curl -s -o /dev/null http://10.20.40.10:8080/
ip netns exec ws python3 -c 'import socket; s = socket.create_connection(("10.20.40.10", 9000)); s.close()'
sleep 1
echo "--- on the test portal"
ip netns exec portal ss -tan
echo "--- on the workstation"
ip netns exec ws ss -tan
kill $(jobs -p) 2>/dev/null; wait
SH
# Build the lab in a throwaway namespace and run the states step
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash LAB.sh && bash step-states.sh'
```

```text
--- on the test portal
State      Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN     0      5            0.0.0.0:8080      0.0.0.0:*           
LISTEN     0      128          0.0.0.0:9000      0.0.0.0:*           
LISTEN     0      1          127.0.0.1:5432      0.0.0.0:*           
CLOSE-WAIT 1      0        10.20.40.10:9000  10.20.30.70:60748       
TIME-WAIT  0      0        10.20.40.10:8080  10.20.30.70:56032       
--- on the workstation
State      Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess
FIN-WAIT-2 0      0        10.20.30.70:60748  10.20.40.10:9000       
```

The TIME-WAIT row on port 8080 is the web server's side of a finished page fetch: in this run the server closed first, so it waits. If curl's FIN wins the race, that row shows up on the workstation instead. The port 9000 pair shows a half-closed connection. The workstation sent FIN and waits in FIN-WAIT-2; the leftover program received the FIN (CLOSE-WAIT) but never closed its end. That is a small bug here, but a server with thousands of CLOSE-WAIT sockets is an application leaking connections until it runs out.

The fix the IT lead wrote up: stop and remove the program on port 9000, confirm the database stays on 127.0.0.1, and re-run `ss -tlnp` to prove only port 8080 is open to the network. On Windows, `netstat -ano` and the PowerShell cmdlet `Get-NetTCPConnection` give similar listings. You'll go deeper into identifying what each listener really is in [Monitoring and service identification](../05_Core_network_services/05-07_service-identification.md) (Lesson 5.7).

### Check your understanding

4. Two browser tabs on the same workstation are connected to the same web server on port 443 at the same time. Which part of the 5-tuple is different between the two connections?
5. A service shows `127.0.0.1:6379` in `ss -tlnp`. Another shows `0.0.0.0:6379` on a different host. Which one can a machine elsewhere on the network connect to, and why?
6. A classmate expects `ss -ulnp` to show UDP sockets in LISTEN and sees UNCONN instead. Explain why.

## Common mistakes

**Treating a port number as proof of the service.** Port 8080 "should" be a web server and 5432 "should" be PostgreSQL, but any program can bind any port. In the lab, port 5432 was `nc`, not a database. Use `ss -p` to see which process owns it, and confirm the service from its behavior.

**Checking only TCP.** UDP services don't appear in `ss -tlnp`. Run `ss -ulnp` too, or `ss -tulnp` for both. A forgotten UDP service is just as exposed as a TCP one.

**Assuming "connection refused" means the service is down.** A reset means nothing accepted the connection *at that address and port*. The service may be running but bound to 127.0.0.1, as port 5432 was. Check the binding on the server before concluding anything.

**Binding to 0.0.0.0 by default.** Many tools and quick tests listen on every address unless told otherwise. If only local programs need a service, bind it to 127.0.0.1. Relying on a firewall alone means one rule change exposes it.

**Reading TIME-WAIT as a problem.** TIME-WAIT is normal after every closed connection on the side that closed first. CLOSE-WAIT that piles up and never clears is the state worth investigating.

## Try it

This takes about 35 minutes in the WSL2 Ubuntu 24.04 terminal from Module 1 (or the Ubuntu lab guest), with no `sudo` and no installs. Parts 1 to 5 and 7 use your real system; parts 6 and 8 use the lab in `~/m4lab/tcp-udp`. Keep notes as you go: the answers are under "Check your answers."

**Part 1: Start a web server that only this machine can reach.**

Purpose: get a listener whose binding you control, without sharing any of your files.

Do: in one terminal, make an empty folder and start Python's web server there, bound to loopback.

**Linux**

```bash
# Make an empty folder for the web server to share (it shares everything in its folder) and move into it
mkdir -p ~/m4lab/tcp-udp/empty-www && cd ~/m4lab/tcp-udp/empty-www
# Start Python's web server on port 8080, answering on loopback only (127.0.0.1); Ctrl+C stops it
python3 -m http.server 8080 --bind 127.0.0.1
```

The empty folder is the safety step. `http.server` shares every file and subfolder of the folder it starts in, with no password, to anyone who can connect. Started in your home folder, it would publish your files. In part 3 you'll open it to more than loopback, so it must have nothing to give away.

Expected: a line that begins `Serving HTTP on 127.0.0.1 port 8080`, and the server keeps running in that terminal.

If it differs: "Address already in use" means another program has port 8080. Run `ss -tlnp | grep 8080` in a second terminal to see which, and use 8090 instead everywhere in parts 1 to 4.

**Part 2: Read the binding.**

Purpose: find the local address in `ss` output, the setting that decides who can connect.

Do: in a second terminal, list listening TCP sockets.

**Linux**

```bash
# In a second terminal, list listening TCP sockets with their numbers and process names
ss -tlnp
```

Expected: a `LISTEN` row with Local Address:Port `127.0.0.1:8080` and `python3` in the Process column. Write down its local address.

If it differs: no 8080 row means the server in the first terminal stopped; start it again. `0.0.0.0:8080` means `--bind 127.0.0.1` was left out.

**Part 3: Open it to every address and decide who can connect.**

Purpose: see what a 0.0.0.0 binding changes, and what that means in WSL2.

Do: in the first terminal press Ctrl+C, then start the server again from the same empty folder, bound to every address. Then run `ss -tlnp` in the second terminal again.

**Linux**

```bash
# Start it again bound to 0.0.0.0, every address this machine has
python3 -m http.server 8080 --bind 0.0.0.0
```

Expected: the row now shows `0.0.0.0:8080`. Who can connect depends on where you run it, so work it out before you check the answer. If you want to test from Windows, open `http://localhost:8080/` in a Windows browser: you should get an empty directory listing.

If it differs: if `ss` still shows `127.0.0.1:8080`, the first server is still running in another window; stop it and start this one again. If the Windows browser can't load the page, your WSL may not use the default networking mode; the answer explains the modes.

**Part 4: Catch a TIME-WAIT and name its 5-tuple.**

Purpose: see which side closed first, and identify a connection by its five parts.

Do: fetch the page and list TCP sockets straight away. `;` runs the second command after the first, and `grep 8080` keeps only the lines that mention port 8080.

**Linux**

```bash
# Fetch the page once (quietly, body thrown away), then list all TCP sockets and keep the lines with 8080
curl -s -o /dev/null http://127.0.0.1:8080/; ss -tan | grep 8080
```

Expected: the `LISTEN` row for `0.0.0.0:8080` and a `TIME-WAIT` row. Note which side's address is `127.0.0.1:8080`, then write that connection's 5-tuple.

If it differs: no TIME-WAIT row means more than about 60 seconds passed, Linux's TIME-WAIT time; run the whole line again. A TIME-WAIT row on the other side, or on both, is a race between the two FINs, explained in the worked example.

**Part 5: Get a reset from a closed port.**

Purpose: see what a closed TCP port sends back and how a client reports it.

Do: try a port where nothing listens.

**Linux**

```bash
# Try to connect to port 8081, where nothing listens (-z connect only, -v report the result)
nc -zv 127.0.0.1 8081
```

Expected: one line ending in `failed: Connection refused`, the same form as the worked example's. Write down the message and which TCP flag caused it.

If it differs: a line ending in `succeeded!` means something does listen on 8081. Check with `ss -tlnp`, pick a port it doesn't list, and try again.

**Part 6: Read your own handshake and your own datagram.**

Purpose: check the sequence and acknowledgment numbers yourself, and compare a TCP exchange with a UDP one. Do this before part 8, which overwrites the capture.

Do: read the first three lines of the page fetch, then the UDP reading. `| head -n 3` keeps only the first three lines.

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/tcp-udp
# First three packets of the port 8080 connection: the handshake
tcpdump -nn -t -r portal-test.pcap 'tcp port 8080' 2>/dev/null | head -n 3
# The UDP packet to port 5514, for comparison
tcpdump -nn -t -r portal-test.pcap 'udp port 5514' 2>/dev/null
```

Expected: three lines with flags `[S]`, `[S.]` and `[.]`, with your own numbers, not the lesson's, then one UDP line with `length 23`. Compare the `seq` in line 1 with the `ack` in line 2, and say what the UDP line lacks.

If it differs: no output means `portal-test.pcap` is missing; run the capture step's block from the first worked example again, then repeat this part.

**Part 7: Audit your own machine.**

Purpose: decide, for every real listener, whether the network can reach it.

Do: list listening TCP and UDP sockets.

**Linux**

```bash
# List this machine's listening TCP and UDP sockets, with numbers and process names
ss -tulnp
```

Expected: a list that depends on your machine, including your web server on `0.0.0.0:8080`. Mark each socket "local only" or "reachable from the network," using the binding rules from this lesson. Process names show only for programs you own; the others stay blank, and that's fine.

If it differs: if you want the blank process names, `sudo ss -tulnp` shows them, but you don't need it for this part.

**Part 8: Expose the lab database and capture again.**

Purpose: prove the reset on port 5432 came from the binding, not from a stopped program.

Do: make a copy of the portal's programs with the database bound to every address, then rerun the capture step with it. `sed 's/OLD/NEW/'` copies each line with OLD replaced by NEW, and `>` saves the result as a new file. `SERVICES=./services-open.sh` in front of `bash step-capture.sh` sets that variable for that one command, so the step loads the open copy.

**Linux**

```bash
# Go to the lab folder
cd ~/m4lab/tcp-udp
# Make services-open.sh, a copy of portal-services.sh with the 5432 listener on 0.0.0.0 instead of 127.0.0.1
sed 's/nc -d -l 127.0.0.1 5432/nc -d -l 0.0.0.0 5432/' portal-services.sh > services-open.sh
# Rerun the capture step with that copy (SERVICES= tells step-capture.sh which file to load)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash LAB.sh && SERVICES=./services-open.sh bash step-capture.sh'
```

Expected: the page fetch and the UDP reading as before, port 8443 still refused, and for port 5432 a line that begins `Connection to 10.20.40.10 5432` and ends `succeeded!`. What does that tell you about the reset in the worked example?

If it differs: if 5432 is still refused, run `grep 5432 services-open.sh`; the line must say `0.0.0.0`. If it doesn't, the `sed` pattern didn't match; copy it again exactly. This part overwrites `portal-test.pcap`; to get the original back, run the `unshare` line from the capture step's block again.

When you're done, press Ctrl+C in the first terminal to stop the web server.

## Summary

- TCP gives programs a reliable, ordered byte stream using sequence numbers, acknowledgments and retransmission.
- A TCP connection opens with the three-way handshake (SYN, SYN-ACK, ACK) and closes with FINs; a RST aborts it.
- A RST in reply to a SYN means the host is up and nothing accepted the connection at that address and port; scanners rely on that difference.
- `ss -tan` shows connection states: LISTEN, ESTABLISHED, TIME-WAIT after a normal close, and CLOSE-WAIT when an application hasn't closed its end.
- UDP is connectionless and unreliable, with an 8-byte header and no handshake.
- Ports identify programs; Linux picks ephemeral client ports from 32768 to 60999 by default.
- A connection is identified by its 5-tuple; a listening socket waits for connections on a bound address.
- Binding decides exposure: 0.0.0.0 is every address, 127.0.0.1 is this host only. Check every listener with `ss -tulnp`.

### Key terms

- **Transmission Control Protocol (TCP):** The transport protocol that gives two programs a reliable, ordered stream of bytes.
- **Connection-oriented:** Setting up shared state between two sides before data flows and tearing it down afterward.
- **Sequence number:** The number TCP gives each byte so the receiver can order data and spot gaps or duplicates.
- **Acknowledgment (ACK):** A receiver's reply giving the next sequence number it expects, confirming everything before it.
- **Retransmission:** Sending data again when no acknowledgment arrives in time.
- **Flag:** An on/off control bit in a TCP segment, such as SYN, ACK, PSH, FIN or RST.
- **Three-way handshake:** The SYN, SYN-ACK, ACK exchange that opens a TCP connection.
- **Connection state:** A named stage each side of a TCP connection passes through, such as LISTEN, ESTABLISHED or TIME-WAIT.
- **Maximum segment lifetime (MSL):** The longest time a segment is assumed to survive in the network; TIME-WAIT lasts twice this.
- **Reset (RST):** A segment that aborts a connection or refuses one that doesn't exist.
- **User Datagram Protocol (UDP):** A connectionless transport protocol that sends independent messages with no delivery guarantee.
- **Connectionless:** Sending each message on its own, with no setup or shared state.
- **Port:** A 16-bit number identifying which program on a host a TCP or UDP message is for.
- **System ports (well-known ports):** Ports 0 to 1023, assigned by IANA to standard services.
- **User ports (registered ports):** Ports 1024 to 49151, assigned by IANA.
- **Dynamic ports:** Ports 49152 to 65535, never assigned by IANA.
- **Ephemeral port:** A temporary port the operating system picks for a client's outgoing connection.
- **Socket:** The endpoint a program uses to send and receive network data.
- **5-tuple:** Protocol, source address, source port, destination address and destination port, which together identify a connection.
- **Listening socket:** A socket bound to a local address and port, waiting for connections.
- **Bind:** To attach a socket to a local address and port, which decides who can reach it.

## Check your answers

1. **Because the SYN uses one sequence number.** The acknowledgment number is the next sequence number the portal expects. The SYN occupied the starting number, so the next one is the starting number plus one.
2. **The application on the server.** CLOSE-WAIT means the other side sent its FIN and the local application hasn't closed its socket. The server program is failing to close connections when clients finish, so they pile up.
3. **The host is up, and nothing accepted a connection on that port at that address.** A reset comes from the host's own TCP software, so something answered. It doesn't prove no program is running there: it may be bound to a different address, such as loopback.
4. **The source port.** Protocol, source address, destination address and destination port are all the same. The operating system gives each connection its own ephemeral source port, which makes the 5-tuples different.
5. **The one bound to 0.0.0.0.** 0.0.0.0 means every address the host has, so any machine that can reach the host can connect. 127.0.0.1 is loopback and exists only inside its own host.
6. **Because UDP has no connections.** LISTEN is a TCP state for a socket waiting for handshakes. A UDP socket just receives datagrams, so `ss` reports it as unconnected.

**Try it answers.**

1. **A running server and an empty folder.** Nothing to read yet. The empty folder means that whoever reaches the server later sees an empty listing, not your files.
2. The local address is **127.0.0.1:8080**. Only programs on this machine can connect.
3. The local address changes to **0.0.0.0:8080**: the server now accepts connections on every address the machine has. In WSL2's default networking mode (NAT), that means programs inside WSL and, through WSL's localhost forwarding, Windows programs on the same PC at `localhost:8080`. Other machines on your network can't reach it by default, because WSL2 sits behind its own virtual network adapter; someone would have to set up port forwarding on Windows. In WSL's mirrored networking mode, other machines on your network can connect if Windows' Hyper-V firewall allows it. On the lab guest, any machine that can reach the guest can connect. In every case, 0.0.0.0 is the binding that lets the network in, which is why you started it in an empty folder.
4. The TIME-WAIT row is normally on the **server side**, local address `127.0.0.1:8080`, because Python's simple server closes the connection first. Whichever side shows TIME-WAIT is the side that closed first. (Both ends are on your machine, so you see both sides in one listing.) The 5-tuple is **TCP, 127.0.0.1, your ephemeral port, 127.0.0.1, 8080**, written from the client's side; the ephemeral port is the number after the other `127.0.0.1:` in the row.
5. `nc` reports **Connection refused**. Your SYN was answered with a **RST**, because nothing was listening on port 8081.
6. **The `ack` in line 2 is the `seq` in line 1 plus one**, because the SYN uses one sequence number. Line 3 shows `ack 1`, the same thing in relative numbers. The UDP line has no flags, no `seq`, no `ack` and no reply after it: UDP has no handshake and no acknowledgments.
7. Your list will differ by machine. A strong answer marks every `127.x.x.x` address (such as `127.0.0.53%lo`), `[::1]` and `%lo` entry "local only," and every `0.0.0.0`, `[::]`, `*` or specific network address "reachable from the network," with the WSL2 limits from answer 3. It names the process for each one you own, including `python3` on `0.0.0.0:8080`.
8. Port 8443 is still refused, but `nc` now reports that the connection to port 5432 **succeeded**: the portal answered the SYN with a SYN-ACK instead of a reset. The program on 5432 was running all along; in the worked example the reset came from its binding to 127.0.0.1, not from a stopped service. That's why you check the binding before calling a service down.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- IETF, [RFC 9293: Transmission Control Protocol (TCP)](https://www.rfc-editor.org/rfc/rfc9293.html) (August 2022): handshake, flags, connection states, reset rules, TIME-WAIT and MSL.
- IETF, [RFC 768: User Datagram Protocol](https://www.rfc-editor.org/rfc/rfc768.html) (August 1980): UDP header and delivery guarantees.
- IETF, [RFC 1122: Requirements for Internet Hosts -- Communication Layers](https://www.rfc-editor.org/rfc/rfc1122.html) (October 1989): a UDP datagram to a port with no listener should get an ICMP Port Unreachable (section 4.1.3.1).
- IETF, [RFC 7323: TCP Extensions for High Performance](https://www.rfc-editor.org/rfc/rfc7323.html) (September 2014): the window scale (`wscale`) and timestamps (`TS`) options.
- IETF, [RFC 2018: TCP Selective Acknowledgment Options](https://www.rfc-editor.org/rfc/rfc2018.html) (October 1996): the `sackOK` option.
- IETF, [RFC 6335: IANA Procedures for the Management of the Service Name and Transport Protocol Port Number Registry](https://www.rfc-editor.org/rfc/rfc6335.html) (August 2011): the three port ranges.
- IANA, [Service Name and Transport Protocol Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml): port assignments such as 22, 53, 443 and 5432.
- Microsoft Learn, [Accessing network applications with WSL](https://learn.microsoft.com/en-us/windows/wsl/networking): localhost access from Windows, LAN access in NAT mode, mirrored mode and the Hyper-V firewall, accessed November 12, 2026.
- Linux kernel source, [include/net/tcp.h](https://github.com/torvalds/linux/blob/master/include/net/tcp.h) (`TCP_TIMEWAIT_LEN`, about 60 seconds), accessed October 30, 2026.
- Linux kernel documentation, [IP Sysctl](https://docs.kernel.org/networking/ip-sysctl.html): `ip_local_port_range` and `ip_unprivileged_port_start` defaults, accessed October 30, 2026.
- Linux manual page, [ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html): options and state filters.
- iproute2 source, [misc/ss.c](https://github.com/iproute2/iproute2/blob/main/misc/ss.c) (`inet_addr_print`): `*` for an IPv6 any-address socket that isn't IPv6-only, `[...]` around IPv6 addresses, `%` and the interface name for a socket tied to an interface, accessed November 12, 2026.
- Linux manual page, [IPV6_V6ONLY(2const)](https://man7.org/linux/man-pages/man2/IPV6_V6ONLY.2const.html): IPv6 sockets also take IPv4 unless set IPv6-only; default from `bindv6only` is 0.
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html) and [user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html): the rootless lab; [setuid(2)](https://man7.org/linux/man-pages/man2/setuid.2.html): switching to a user ID that isn't valid in the namespace fails.
- tcpdump.org, [tcpdump(1) man page](https://www.tcpdump.org/manpages/tcpdump.1.html): the flag letters, including `U`, `W` and `E`, and the `-Z` option.

---

Previous: [Local networks and switching](04-03_switching.md) (Lesson 4.3)

[Module 4 overview](00_Module_overview.md)

Next: [Routing and translation](04-05_routing-and-nat.md) (Lesson 4.5)

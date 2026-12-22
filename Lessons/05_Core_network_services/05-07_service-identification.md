# Lesson 5.7: Monitoring and service identification

Module 5: Core network services · about 90 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

Northstar's IT lead asks a simple question before an audit: "What's running on the portal server?" The answer on file is a two-year-old spreadsheet listing a web server on port 443. When you look at the server itself, you find five programs listening for connections, on ports the spreadsheet doesn't mention. One of them sits on the database port but isn't a database at all.

Every listening service is a door into a machine. You can't protect a door you don't know about, and you can't patch software you can't name. That's why asset inventory comes first in almost every security framework, and why attackers spend their first hours doing the same thing you're about to learn: working out what each open port really is.

Network devices make this harder and easier at once. Routers, switches and printers usually report on themselves through the Simple Network Management Protocol, which is a gift to defenders when it's locked down and a gift to attackers when it isn't. In 2021, a Russian state-sponsored group used SNMP with the default password "public" to pull information from Cisco routers around the world, according to a 2023 joint advisory from the UK's National Cyber Security Centre, the NSA, CISA and the FBI.

This lesson teaches both halves: how SNMP monitoring works and how it goes wrong, and how to identify a service from evidence instead of trusting its port number.

## Before you start

This lesson builds on Module 4 and the earlier lessons in this module:

- Your terminal is the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The lab in this lesson runs without `sudo`, and nothing outside the lesson folder changes. The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026. On the Ubuntu lab guest, first turn off Ubuntu's user namespace restriction for the session, as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this.
- A port identifies which program on a host a message is for, and a listening socket bound to an address is what exposes a service, from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- `ss -tlnp` lists listening TCP sockets and the process behind each one, also from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- The lab's test mail server comes from the `python3-aiosmtpd` package, as in [Email protocols](05-06_email-protocols.md) (Lesson 5.6), and WSL2 Ubuntu 24.04 doesn't include it. If `python3 -c 'import aiosmtpd'` prints an error, install it once with the command below (this one step needs `sudo`); without it the lab simply has no port 2525.

**Linux**
```
# Install aiosmtpd
sudo apt install python3-aiosmtpd
```
- Reading packets and working through a problem layer by layer, from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- An HTTP response carries headers such as `Server`, from [HTTP and the web](05-03_http.md) (Lesson 5.3).
- An SSH server announces itself before you log in, from [Remote access: SSH and RDP](05-04_ssh-and-rdp.md) (Lesson 5.4).

The lab examples use virtual hosts built with network namespaces, the same lab equipment as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1), built here without `sudo`.

## What you'll be able to do

- Explain how an SNMP manager reads and changes data on an agent, and decode an SNMP object identifier.
- Explain why SNMPv1 and v2c community strings are weak, and what SNMPv3 adds.
- Recall the default ports of the core network services in this module and explain why a port number alone proves nothing.
- Identify a service from evidence: its banner, its protocol headers, its certificate and the process that owns the socket.
- Write an inventory finding for an unknown listener that separates what you observed from what you concluded.

## SNMP monitoring

### The problem

Northstar has a few dozen network devices: routers, switches, wireless access points, a firewall, printers and an uninterruptible power supply. The IT lead wants a dashboard that shows which links are up, how busy each one is and which device is running low on memory. Logging in to every device every five minutes isn't possible. The devices need a standard way to answer questions about themselves.

### How SNMP works

The **Simple Network Management Protocol (SNMP)** is the standard protocol for reading and changing management data on network devices. It has two roles.

- An **SNMP agent** is software on the managed device that answers questions about it and can send alerts.
- An **SNMP manager** is the monitoring system that asks the questions, usually on a schedule, and collects the answers.

The data an agent can report is organized as a tree called the **Management Information Base (MIB)**. Each item in the tree has an **object identifier (OID)**: a sequence of numbers that gives its path from the root, written with dots. Standard MIBs, defined in RFCs, describe things every device has, such as its description and its interfaces. Vendors add their own branches for their own hardware.

The manager and agent exchange a handful of operations, defined in RFC 3416:

- **Get** requests the value of specific OIDs. **GetNext** and **GetBulk** step through the tree, which is how a "walk" lists everything under a branch.
- **Set** changes a value on the agent. On many devices, a Set can change configuration.
- **Response** is the agent's answer.
- A **trap** is an unsolicited message from the agent to the manager, such as "interface 3 just went down." An **Inform** is a trap the manager must acknowledge.

IANA, the Internet Assigned Numbers Authority that keeps the official list of port numbers, registers SNMP on port 161 for requests to agents and port 162 for traps sent to managers. In practice both use UDP.

### Community strings and versions

How does an agent decide who may ask? In SNMP version 1 and version 2c, the answer is a **community string**: a shared word sent with every request, which works like a password for the whole device. Many devices ship with "public" for read access and "private" for read and write access.

Community strings have two serious weaknesses. First, they travel in clear text, so anyone who can capture the traffic can read them, as you learned to do in [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6). Second, a single string usually grants access to the whole tree, and a write string grants control over the device.

**SNMPv3** replaced community strings with named users. Its **User-based Security Model (USM)**, defined in RFC 3414, provides three protections: authentication (the message really came from that user and wasn't altered), privacy (the message contents are encrypted) and timeliness (a message whose generation time falls outside a time window of 150 seconds is rejected, which limits replaying old messages). RFC 3414 requires authentication whenever privacy is used. SNMPv3 is only as strong as its configuration, though: a device set to "no authentication, no privacy" is no better than v2c.

### Worked example: decoding an OID and reading the advisory

Northstar's monitoring system polls this OID on each router to get its description:

```text
1.3.6.1.2.1.1.1.0
```

Read it from the left, one branch at a time:

| Numbers | Branch |
| --- | --- |
| 1.3.6.1 | The internet branch of the global tree |
| .2.1 | `mib-2`, the standard management MIB |
| .1 | `system`, defined in RFC 3418 as `{ mib-2 1 }` |
| .1 | `sysDescr`, the device's description, `{ system 1 }` |
| .0 | The single instance of that value |

So this OID asks, "Describe yourself." The answer is typically the device's model and software version, which is exactly what an attacker wants in order to choose an exploit.

To ask an agent for it with v2c, you'd use `snmpget` from the free `snmp` package. It isn't installed on the course's WSL2 image, and this lesson's lab has no SNMP agent, so this lesson shows no output for it. Installing the package needs `sudo`:

**Linux**
```
# Install the SNMP tools
sudo apt install snmp
```

The command looks like this. Run it only against an agent in your own lab:

**Linux**
```
# Ask the agent for one value, its system description, with the community string public
snmpget -v2c -c public 10.20.40.1 1.3.6.1.2.1.1.1.0
```

`-v2c` picks SNMP version 2c, the `-c public` option is the community string, and anyone capturing the packet sees it. `snmpwalk` with the same options and the OID `1.3.6.1.2.1.1` would list the whole `system` branch. If you build an SNMP agent in your own lab guest, run both there and record what you see.

Now connect this to the 2021 incident. The joint advisory published on April 18, 2023 by the NCSC, NSA, CISA and FBI reports that the group known as APT28:

1. Accessed Cisco routers that accepted SNMPv2 requests, using weak community strings including the default "public."
2. Sent further SNMP requests to list the routers' interfaces.
3. On some routers, exploited CVE-2017-6742 (a CVE number is the public ID given to one known vulnerability), an SNMP flaw Cisco disclosed and patched on June 29, 2017, to install malware the advisory calls Jaguar Tooth, which collected device information and opened an unauthenticated backdoor: a hidden way in that asks for no password.

Separate the pieces the way you learned in [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1). The vulnerabilities were a default community string, SNMPv2 in clear text, SNMP reachable by outsiders, and a four-year-old unpatched flaw. The advisory's mitigations map one to one: patch the routers, turn SNMP off where it isn't needed, restrict which hosts may send SNMP requests, disable v1 and v2c and use SNMPv3 with encryption, and log device commands so misuse is visible.

### Check your understanding

1. Explain to a classmate how to decode OID 1.3.6.1.2.1.1.5.0 using RFC 3418's `sysName ::= { system 5 }`, and what the manager is asking for.
2. A colleague says SNMPv2c and SNMPv3 are equally safe on an internal network. Explain what one captured packet of each gives an attacker.
3. Northstar's printers support only SNMPv1. Name two things you could do, short of replacing them, to reduce the risk.

## Default ports and identification

### The problem

When you see a listening port, the obvious guess is the service registered for it. Port 22 is SSH, port 80 is HTTP, and so on. Most of the time the guess is right, which is exactly why it's dangerous. Nothing forces a program to use its registered port. Administrators move services to "hide" them, developers run test servers on whatever port is free, and attackers put backdoors on ports that look boring. An inventory built on guesses is wrong in exactly the places that matter.

### Default ports

A **default port** is the port a service uses unless someone configures another. These are the ones from this module, from the IANA Service Name and Transport Protocol Port Number Registry:

| Service | Default port | Transport |
| --- | --- | --- |
| DNS | 53 | UDP and TCP |
| DHCP (server, client) | 67, 68 | UDP |
| NTP | 123 | UDP |
| HTTP, HTTPS | 80, 443 | TCP (HTTP/3 uses UDP 443) |
| SSH | 22 | TCP |
| RDP | 3389 | TCP (and UDP) |
| SMB | 445 | TCP |
| LDAP, LDAPS | 389, 636 | TCP |
| SMTP relay, submission, submission over TLS | 25, 587, 465 | TCP |
| IMAP, IMAPS | 143, 993 | TCP |
| SNMP, SNMP traps | 161, 162 | UDP |

Learn these well enough to spot one that's out of place. Then treat every one as a hypothesis to test.

### Identifying a service from evidence

You can identify a service from several kinds of evidence. The strongest inventory uses more than one.

- **The process that owns the socket.** On a host you manage, `sudo ss -tlnp` shows which program is listening on each port. This is the defender's view and the most direct evidence.
- **The banner.** A **banner** is text a service sends when a client connects, often before the client says anything. SSH, SMTP and FTP servers all greet you first. **Banner grabbing** means connecting with a plain tool such as `nc` and reading that greeting.
- **Protocol headers.** Some services speak only when spoken to. An HTTP server stays silent until it gets a request, then names itself in the `Server` header, which `curl -sI` shows.
- **Certificates.** A TLS service presents a certificate before any data flows. Its subject and alternative names say which site the server claims to be. `openssl s_client` shows it.
- **Silence.** A service that says nothing and closes, or waits forever, is still evidence. TLS servers wait for the client to speak first, so a plain `nc` gets nothing back.

Whether a plain connection shows anything depends on which side speaks first, as the picture shows for the four kinds of listener in the worked example below.

![Who speaks first decides what a plain nc connection shows. An SSH server and an SMTP server send a banner as soon as the connection opens, so nc prints it: SSH-2.0-OpenSSH_9.6p1 or 220 mail.lab.test. An HTTP server waits for a request, so nc gets nothing until curl sends one and reads the Server header. A TLS server waits for the client's first handshake message, so nc gets nothing; openssl s_client starts the handshake and shows the certificate.](assets/05-07-who-speaks-first.svg)

Every one of these can be changed or faked by whoever runs the service. Banners can be edited and headers rewritten. Treat them as strong clues, record exactly what you saw, and say how sure you are. Tools that automate this across many hosts and ports are called **service fingerprinting** tools; they send probes and compare the replies against a database of known responses.


### Worked example: identifying five listeners on the portal server

Northstar's portal server, 10.20.40.10, has five listeners. The lab copy rebuilds four of them without `sudo`: a web server on port 80, a TLS service on 8443, something on the database port 5432, and a test mail server on 2525 (it needs `python3-aiosmtpd`; see Before you start). The fifth, an SSH server on 2222, needs the OpenSSH server program, `sshd`, from the `openssh-server` package. That isn't installed on the WSL2 image, and installing it needs `sudo`, so this lab leaves it out and its step shows output from an earlier run.

This block makes the lesson folder and creates the lab's files: a self-signed lab certificate for `portal.lab.test`, a one-line web page, the word the port 5432 listener sends, and the lab script `svc-lab.sh`. The script builds a workstation `ws` (10.20.30.70), a router and the server `srv`, starts the listeners, runs the command you give it inside the lab, then stops the listeners. None of its commands use `sudo`. The empty `resolv.lab` file replaces the system's DNS settings, only inside the lab's private mount namespace: the Python servers look up names when they start or take a connection, and with no DNS server reachable from the lab, each lookup would stall for seconds. The block also creates `cert.sh`, the certificate check for port 8443. Read them before you run them.

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m5lab/service-identification && cd ~/m5lab/service-identification
# Make a self-signed certificate (req -x509) with a new unencrypted P-256 key (-nodes), valid 30 days, for Northstar Research's portal.lab.test (-subj names it, -addext adds the subjectAltName)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout portal.key -out portal.crt -days 30 -subj "/O=Northstar Research/CN=portal.lab.test" -addext "subjectAltName=DNS:portal.lab.test"
# Make the web server's folder and a one-word page in it
mkdir -p www && printf 'ok\n' > www/index.html
# Write hello.txt, the word the port 5432 listener sends
printf 'hello\n' > hello.txt
# Write svc-lab.sh (up to SH): ws, rtr and srv with four listeners (web on 80, TLS on 8443, netcat on 5432, mail on 2525); runs the command you give it, then stops them
cat > svc-lab.sh <<'SH'
#!/bin/bash
# Lab copy of Northstar's portal server (teaching lab): a workstation ws, a
# router and the server srv with its listeners. Builds the lab, runs the command
# given as arguments inside it, then stops the listeners. Run it inside
# unshare -rnm, as the lesson shows: the lab disappears when that command ends.
# no DNS in the lab: an empty resolver file makes name lookups fail at once
: > resolv.lab; mount --bind resolv.lab /etc/resolv.conf
for ns in ws rtr srv; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip link add ws0 netns ws type veth peer name r30 netns rtr
ip link add s0 netns srv type veth peer name r40 netns rtr
ip -n rtr addr add 10.20.30.1/24 dev r30; ip -n rtr addr add 10.20.40.1/24 dev r40
ip -n rtr link set r30 up; ip -n rtr link set r40 up
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip -n ws addr add 10.20.30.70/24 dev ws0; ip -n ws link set ws0 up
ip -n ws route add default via 10.20.30.1
ip -n srv addr add 10.20.40.10/24 dev s0; ip -n srv link set s0 up
ip -n srv route add default via 10.20.40.1
# The listeners: a Python web server, a TLS server, and netcat sending one word.
ip netns exec srv python3 -m http.server 80 --bind 10.20.40.10 --directory www > /dev/null 2>&1 &
ip netns exec srv openssl s_server -accept 10.20.40.10:8443 -cert portal.crt -key portal.key -www > /dev/null 2>&1 &
ip netns exec srv nc -l -N 10.20.40.10 5432 < hello.txt > /dev/null 2>&1 &
# The test mail server needs the python3-aiosmtpd package; without it, no 2525.
if python3 -c 'import aiosmtpd' 2>/dev/null; then
  ip netns exec srv unshare -u sh -c 'hostname mail.lab.test; exec python3 -m aiosmtpd -n -l 10.20.40.10:2525' > /dev/null 2>&1 &
fi
sleep 2
"$@"
kill $(jobs -p) 2>/dev/null
wait
SH
# Write cert.sh: start a TLS handshake to port 8443 from ws and print the certificate's subject, issuer and subjectAltName
cat > cert.sh <<'SH'
# Port 8443: start a TLS handshake from the workstation and print the certificate.
ip netns exec ws openssl s_client -connect 10.20.40.10:8443 < /dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -ext subjectAltName
SH
```

The here-document and the loops are from [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9). The `openssl req` line is new: it makes the certificate. `-x509` makes a finished, self-signed certificate instead of a request to a certificate authority, `-newkey ec` with `ec_paramgen_curve:P-256` makes a new elliptic-curve key, `-nodes` leaves that key without a passphrase, `-days 30` sets how long the certificate is valid, and `-subj` and `-addext` set the names it claims. Module 9 explains certificates properly.

Inside the script, each listener line starts a program in `srv` and ends with `&`, which runs it in the background so the script can carry on:

- `python3 -m http.server 80 --bind 10.20.40.10 --directory www` is Python's built-in web server, serving the `www` folder on port 80.
- `openssl s_server -accept 10.20.40.10:8443 -cert portal.crt -key portal.key -www` is OpenSSL's test TLS server. `-accept` sets the address and port, `-cert` and `-key` name the certificate and its key, and `-www` makes it send a status page back to a client that asks for one.
- `nc -l -N 10.20.40.10 5432 < hello.txt` makes netcat listen (`-l`) on port 5432 and send the contents of `hello.txt` to whoever connects; `-N` shuts down its side of the connection once the whole file has been sent.
- The mail server line uses `unshare -u` to give that one program its own host name, `mail.lab.test`, and then starts the aiosmtpd test mail server on port 2525: `-l` sets the address and port, and `-n` stops it from trying to switch to the user `nobody`, which only root may do.

`> /dev/null 2>&1` throws away each program's own messages. After `sleep 2` gives the listeners time to start, `"$@"` runs whatever command you gave the script, word for word. Then `kill $(jobs -p)` stops every background listener: `jobs -p` prints their process IDs, and `$( )` puts that list on the `kill` line.

Start with the defender's view, on the server itself. Network namespaces normally need root, and this line gets around that safely. `unshare -r` starts a private user namespace where you're "root", but only inside it; outside, the commands still run as you, with no extra rights. `-n` and `-m` give it its own network and its own mounts, and the empty tmpfs on `/run` gives `ip netns` somewhere to keep the host names without touching your real `/run`. When the command ends, the hosts, links and listeners all disappear, so there's nothing to clean up, and running the line again rebuilds the lab in about two seconds. That's why every step below runs through `svc-lab.sh` on the same line: a later command wouldn't find the lab.

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/service-identification
# In a throwaway user, network and mount namespace with an empty /run, build the lab and list srv's listening TCP sockets with their processes
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash svc-lab.sh ip netns exec srv ss -tlnp'
```

```text
State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess                          
LISTEN 0      1        10.20.40.10:5432      0.0.0.0:*    users:(("nc",pid=597,fd=3))     
LISTEN 0      100      10.20.40.10:2525      0.0.0.0:*    users:(("python3",pid=599,fd=6))
LISTEN 0      5        10.20.40.10:80        0.0.0.0:*    users:(("python3",pid=595,fd=3))
LISTEN 0      4096     10.20.40.10:8443      0.0.0.0:*    users:(("openssl",pid=596,fd=3))
```

Read three columns. `Local Address:Port` is the address and port each listener is bound to. All four are bound to 10.20.40.10, the server's own lab address, so any host that can route to that address can reach them. A listener bound to 127.0.0.1 could be reached only from the same machine, and one bound to 0.0.0.0 or `[::]` listens on every address the host has. `Peer Address:Port` shows `0.0.0.0:*` because a listening socket has no peer yet; in the header line, its title runs straight into the `Process` title. `Process` shows the program name, its process ID (`pid`) and the file descriptor (`fd`) of the socket. The `-p` option adds that column; `-t`, `-l` and `-n` pick TCP, listening sockets only, and numbers instead of names.

The process names already contradict a port guess. Port 5432 is registered to PostgreSQL, but the process is `nc`, netcat, a general tool for sending raw data over a connection, not a database. Two of the four are `python3`, on ports 80 and 2525: whatever they serve, they're Python programs. Now confirm each one from the workstation, the way someone without access to the server would.

**Port 2222.** This listener isn't in the lab, because `sshd` isn't installed on the WSL2 image. So this one was checked on the Ubuntu 24.04 lab guest, with `openssh-server` installed and set to listen on port 2222 as well as 22. There `sudo ss -tlnp` named two processes on each SSH port, `sshd` and `systemd`: on Ubuntu 24.04, systemd opens the SSH ports itself and hands them to `sshd`. Connecting and reading the greeting looked like this:

**Linux**
```
# Send one empty line to port 2222 and print the greeting
echo | nc -w 3 127.0.0.1 2222
```

```
SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
Invalid SSH identification string.
```

The first line is the SSH banner: protocol version 2.0, then the OpenSSH version and Ubuntu's package suffix. Port 2222 isn't registered to SSH, so that's an SSH server on a non-default port, and the exact version tells you which security updates it has. The second line is the server complaining that the blank line from `echo` isn't a valid SSH greeting. It hung up, which is correct.

OpenSSH 9.6p1 is the version Ubuntu 24.04 ships, and the suffix names the package build. Part 6 of Try it lets you read the same banner on port 22 of your own lab guest.

**Port 2525.** Connect without sending anything; `-w 2` makes `nc` give up after two quiet seconds:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/service-identification
# Build the lab and connect to port 2525 from ws, sending nothing (< /dev/null), giving up after 2 s (-w 2): read its banner
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash svc-lab.sh ip netns exec ws nc -w 2 10.20.40.10 2525 < /dev/null'
```

```text
220 mail.lab.test Python SMTP 1.4.4.post2
```

A three-digit code, 220, followed by a host name is how an SMTP server greets a client, as [Email protocols](05-06_email-protocols.md) (Lesson 5.6) explains. This one even says what it is: a Python test mail server. That's a test tool, not Northstar's real mail server, listening on a server network.

**Port 80.** HTTP waits for a request, so send one and keep only the headers:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/service-identification
# Build the lab and ask port 80 for its response headers only (curl -sI)
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash svc-lab.sh ip netns exec ws curl -sI http://10.20.40.10/'
```

```text
HTTP/1.0 200 OK
Server: SimpleHTTP/0.6 Python/3.12.3
Date: Mon, 09 Nov 2026 15:01:21 GMT
Content-type: text/html
Content-Length: 3
Last-Modified: Mon, 09 Nov 2026 15:01:12 GMT

```


It's HTTP, and the `Server` header names Python's development web server and the Python version, which Python's own documentation says is not for production use. Your two times will differ: they record when you ran it.

**Port 8443.** First try the same plain connection as for port 2525. `; echo nc finished` prints a marker once `nc` gives up, so you can see that the command ended:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/service-identification
# Build the lab and connect to port 8443 the plain way: a TLS server sends nothing first, so nc ends silent
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash svc-lab.sh ip netns exec ws nc -w 2 10.20.40.10 8443 < /dev/null; echo nc finished'
```

```text
nc finished
```

If the only line is `nc finished`, the service sent nothing in two seconds. That suggests a TLS service waiting for the client to start. Test that hypothesis by starting a TLS handshake and printing the certificate, which is what `cert.sh` does. Inside it, `openssl s_client -connect` is OpenSSL's test TLS client. `< /dev/null` gives it nothing to send after the handshake, so it ends instead of waiting for your typing, and `2>/dev/null` hides its progress messages. The pipe hands what it received to `openssl x509`, which prints only the subject (`-subject`), the issuer (`-issuer`) and the alternative names (`-ext subjectAltName`); `-noout` leaves out the encoded certificate itself:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/service-identification
# Build the lab and run cert.sh: identify port 8443 by its certificate
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash svc-lab.sh bash cert.sh'
```

```text
subject=O = Northstar Research, CN = portal.lab.test
issuer=O = Northstar Research, CN = portal.lab.test
X509v3 Subject Alternative Name: 
    DNS:portal.lab.test
```

It's TLS. In the `subject` line, `O` is the organization and `CN`, the common name, is the name the certificate was made for; the `DNS:` entry under Subject Alternative Name lists the names it's valid for. So the certificate claims to be `portal.lab.test`. The subject and issuer are the same, which marks a self-issued certificate. Only checking the signature proves it's self-signed, signed with its own key; here you know it is, because you made it with `openssl req -x509`. Module 9 explains why that matters.

**Port 5432.** Connect and listen:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/service-identification
# Build the lab and connect to port 5432: it sends one word and closes
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash svc-lab.sh ip netns exec ws nc -w 2 10.20.40.10 5432 < /dev/null'
```

```text
hello
```

A PostgreSQL server doesn't greet clients with a word; it waits for the client's startup message. Whatever this is, the evidence says it isn't PostgreSQL, which matches `ss` naming `nc`. This is the listener to escalate.

Put it together as an inventory, with the evidence and the confidence for each row:

| Port | Guess from port | Evidence | Conclusion |
| --- | --- | --- | --- |
| 80 | HTTP | `Server` header naming SimpleHTTP and Python | Python test web server; high confidence |
| 2222 | (none common) | SSH banner, `sshd` process | OpenSSH on a non-default port; high |
| 2525 | (none common) | SMTP 220 greeting | Python test SMTP server; high |
| 5432 | PostgreSQL | Replies "hello"; process is `nc` | Not PostgreSQL; unknown raw-data listener; escalate |
| 8443 | HTTPS alternative | Silent to `nc`; self-signed certificate for portal.lab.test | TLS service; what's behind it is unconfirmed |

Notice the last row. A certificate tells you TLS is running and what name it claims. It doesn't tell you what application is behind it. Saying so is part of the finding.

Fingerprinting tools such as Nmap run probes like these automatically across many ports. Running them against any network needs written permission, which is why you'll learn them in [Reconnaissance and enumeration](../22_Authorized_security_testing/22-02_recon.md) (Lesson 22.2).

### Check your understanding

4. A colleague wants to copy a scan's "port 443 open: HTTPS" straight into Northstar's inventory. Explain what evidence they should collect first.
5. A classmate gets a banner from `nc` on port 2222 and silence on port 8443, and thinks 8443 is broken. Explain what's really going on.
6. The `Server` header says `nginx`, but `ss -tlnp` on the host shows the process is `python3`. Which do you trust more, and why?

## Common mistakes

**Trusting the port number.** "Port 5432 is open, so there's a database" is a guess, not a finding. The worked example's port 5432 wasn't a database at all. Collect evidence for every listener, and write down which evidence you have.

**Treating a banner as proof.** Banners and headers can be edited by whoever runs the service, and some administrators change them on purpose. Combine the banner with other evidence, such as the owning process or the protocol's behavior, and state your confidence.

**Leaving SNMP on its defaults.** Devices often ship with SNMP enabled and the community strings "public" and "private." The 2021 router attacks started there. Turn SNMP off where it isn't needed, change the strings, restrict which hosts may query, and use SNMPv3 with authentication and privacy where the device supports it.

**Forgetting UDP.** `ss -tlnp` shows only TCP. SNMP, DNS, DHCP and NTP mostly use UDP. Run `ss -ulnp` as well, or your inventory misses exactly the management services attackers like.

**Identifying services on systems you don't own.** Connecting to a service to read its banner is a probe. Do it only in your own lab or on systems you're authorized to assess in writing.

## Try it

This exercise takes about 45 minutes. You need your notebook. Parts 1 to 3 use supplied evidence, so you can do them anywhere. Parts 4 and 5 run in your WSL2 Ubuntu terminal or lab guest as an ordinary user, with nothing to install. Part 6 is for the lab guest only. The answers are under "Try it answers" in Check your answers.

**Part 1: decode SNMP object identifiers.**

Purpose: read an OID the way a manager's request names its data, and judge what each answer gives away.

Do: RFC 3418 numbers the objects under `system` (1.3.6.1.2.1.1) like this: 1 `sysDescr` (the description), 2 `sysObjectID` (the vendor's ID for the device type), 3 `sysUpTime` (the time since the management software last restarted, in hundredths of a second), 4 `sysContact` (the contact person), 5 `sysName` (the device's name), 6 `sysLocation` (its physical location) and 7 `sysServices` (the kinds of service it offers). Write what each of these requests asks for: (a) `1.3.6.1.2.1.1.6.0`, (b) `1.3.6.1.2.1.1.3.0`, (c) `1.3.6.1.2.1.1.4.0`. Then say which of the seven objects an attacker would ask for first, and why.

Expected: three single values from the `system` branch, and one choice with a reason.

If it differs: if you named an object outside `system`, go back to the decoding table in the worked example. `1.3.6.1.2.1.1` is always `system`, the next number picks the object, and the final `.0` means its single instance.

**Part 2: judge three SNMP setups.**

Purpose: practice why community strings are weak and what SNMPv3 changes.

Do: for each device, write what an attacker who captures one SNMP request on the network learns, and one fix. Then rank the three from weakest to strongest.

- (a) A switch answers SNMPv2c requests with the community string "public" from anywhere on the office network.
- (b) A router uses SNMPv3 with the security level "no authentication, no privacy".
- (c) The uninterruptible power supply uses SNMPv3 with authentication and privacy, and accepts requests only from the monitoring server.

Expected: one sentence per device on what leaks, one fix for each, and a ranking.

If it differs: if (b) came out much stronger than (a), reread the last sentence of "Community strings and versions".

**Part 3: identify services from supplied evidence.**

Purpose: practice default ports, and identifying a service from evidence instead of its port number.

Do: for each item, write the most likely service, your confidence (high, medium or low), the service's default port and whether this port matches it, and one more piece of evidence you'd want.

1. Port 21: connecting with `nc` returns `220 (vsFTPd 3.0.5)`.
2. Port 8080: `nc` returns nothing; `curl -sI` returns `HTTP/1.0 200 OK` and `Server: SimpleHTTP/0.6 Python/3.12.3`.
3. UDP port 161 on a printer: no banner, but Northstar's monitoring system shows the printer's model name from OID 1.3.6.1.2.1.1.1.0.
4. Port 3389: `nc` gets no greeting, and `ss -tlnp` on the host isn't available because it's a Windows machine.

Expected: four short notes, and at least one of them below high confidence.

If it differs: if every answer is "high", check which items rest on a single piece of evidence. Silence alone never earns high confidence.

**Part 4: find out what's behind port 8443.**

Purpose: close the gap the worked example's inventory left open. The certificate proved TLS, but not which program answers.

Do: run the lab again and, from the workstation, send an HTTP request through TLS. `-k` tells `curl` to accept the lab's self-signed certificate without checking it, which is acceptable only in your own lab. `| head -n 5` keeps the first five lines of the reply:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/service-identification
# Build the lab and fetch the page on 8443 over HTTPS (-k accepts the self-signed certificate); first 5 lines
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash svc-lab.sh ip netns exec ws curl -sk https://10.20.40.10:8443/ | head -n 5'
```

Expected:

```text
<HTML><BODY BGCOLOR="#ffffff">
<pre>

s_server -accept 10.20.40.10:8443 -cert portal.crt -key portal.key -www 
Secure Renegotiation IS supported
```

Read the lines for the name of the program that produced the reply. Then rewrite the 8443 row of the inventory with the new evidence and a new confidence.

If it differs: if nothing prints, run the `cert.sh` line from the worked example. If that prints nothing too, the lab files are missing: run the block that creates them again. If `curl` complains about the certificate, check that you typed `-k`.

**Part 5: your own listener, the defender's view.**

Purpose: see a listener the way `ss` and a client see it, decide who can reach it, and write an inventory row for it.

Do: start a test web server bound only to the loopback address. `> http8000.log 2>&1` keeps its request log out of your terminal, `SRV_PID=$!` saves its process ID so you can stop it later, and `sleep 1` gives it a moment to start:

**Linux**

```bash
# Go to the lab folder
cd ~/m5lab/service-identification
# Start Python's web server on 127.0.0.1 port 8000 in the background, its messages saved to http8000.log
python3 -m http.server 8000 --bind 127.0.0.1 > http8000.log 2>&1 &
# Save its process ID, to stop it later
SRV_PID=$!
# Give it a second to start
sleep 1
```

Then list only the listening socket on port 8000, with its process, and read the server's headers. `'sport = :8000'` is an `ss` filter that keeps only sockets whose local port is 8000, so the rest of your machine's listeners stay out of the output. You don't need `sudo` here: without it, `ss -p` can still name the process for sockets that belong to your own programs, and this one is yours.

**Linux**

```bash
# List only the listening socket whose local port is 8000, with its process
ss -tlnp 'sport = :8000'
# Ask it for response headers only, to read the Server line
curl -sI http://127.0.0.1:8000/
```

Expected (your `pid` number, the dates and perhaps the Python version will differ):

```text
State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
LISTEN 0      5          127.0.0.1:8000      0.0.0.0:*    users:(("python3",pid=1647,fd=3))
HTTP/1.0 200 OK
Server: SimpleHTTP/0.6 Python/3.12.3
Date: Fri, 13 Nov 2026 02:15:03 GMT
Content-type: text/html; charset=utf-8
Content-Length: 531
```

In your notebook: (a) What address is port 8000 bound to, and who could reach it? (b) Copy the `Server` header. Which program does it name, and does it match the process `ss` shows? (c) Write one inventory row for port 8000 in the worked example's format: port, guess from port, evidence, conclusion with confidence.

To see the rest of your machine's listeners, run `ss -tlnp` without the filter. Rows for programs that belong to other accounts show no process without `sudo`. The next command shows them all; it needs `sudo`, so run it on the lab guest only:

**Linux**
```
# List listening TCP ports with the process that owns each one
sudo ss -tlnp
```

On the guest, pick one other listener and write its inventory row too. A WSL2-only learner keeps just the port 8000 row.

When you've answered (a) to (c), stop the server. If you opened a new terminal since starting it, `$SRV_PID` is empty there: type `kill` followed by the number after `pid=` in the `ss` output instead.

**Linux**

```bash
# Stop the server
kill "$SRV_PID"
```

If it differs: if `ss` prints only its header line, the server didn't start; read `http8000.log` with `cat http8000.log`. If the log says the address is already in use, another program has port 8000: use 8001 in every command of this part. If `curl` prints nothing, wait a second and run it again.

**Part 6: grab a real SSH banner (lab guest only).**

Purpose: read a live SSH banner from an Ubuntu 24.04 server and compare it with the banner in the worked example.

Do: on the lab guest, with `openssh-server` installed as in [Remote access: SSH and RDP](05-04_ssh-and-rdp.md) (Lesson 5.4), connect to the guest's own SSH port and send one blank line, as the worked example did:

**Linux**

```bash
# Send an empty line to your own port 22 and print what comes back (an SSH server answers with its version banner)
echo | nc -w 2 127.0.0.1 22
```

Expected:

```text
SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
Invalid SSH identification string.
```

Write down the OpenSSH version and the Ubuntu package suffix from the first line, and compare them with the worked example's port 2222 banner.

If it differs: `Connection refused` or no output means nothing is listening on port 22 on the guest; check the SSH server setup from [Remote access: SSH and RDP](05-04_ssh-and-rdp.md) (Lesson 5.4). A WSL2-only learner does this part on paper, using the worked example's banner.

## Summary

- SNMP lets a manager read and change management data on agents, using a tree of object identifiers organized into MIBs; requests go to UDP 161 and traps to UDP 162.
- SNMPv1 and v2c protect access with community strings sent in clear text, often left at "public" and "private"; SNMPv3 adds named users with authentication, privacy and replay protection.
- Weak SNMP has been abused in real attacks: APT28 used default community strings and an unpatched SNMP flaw against Cisco routers in 2021.
- Defend SNMP by disabling it where unneeded, restricting who can query, retiring v1 and v2c, using SNMPv3 with encryption and patching devices.
- Default ports are hypotheses, not proof; services run wherever someone configures them.
- Identify a service from evidence: the owning process, its banner, its protocol headers, its certificate, and even its silence.
- Record what you observed separately from what you concluded, with a confidence level, and escalate listeners you can't explain.

### Key terms

- **Simple Network Management Protocol (SNMP):** The standard protocol for reading and changing management data on network devices.
- **SNMP agent:** Software on a managed device that answers SNMP requests and sends alerts.
- **SNMP manager:** The monitoring system that sends SNMP requests and collects the answers.
- **Management Information Base (MIB):** The tree of data items an SNMP agent can report.
- **Object identifier (OID):** A dotted sequence of numbers giving an item's path in the MIB tree.
- **Trap:** An unsolicited SNMP message from an agent to a manager reporting an event.
- **Community string:** A shared word that grants SNMPv1 or v2c access, sent in clear text with every request.
- **SNMPv3:** The SNMP version that uses named users instead of community strings.
- **User-based Security Model (USM):** SNMPv3's security model, providing authentication, privacy and timeliness.
- **Default port:** The port a service uses unless it is configured to use another.
- **Banner:** Text a service sends when a client connects, often naming the software and version.
- **Banner grabbing:** Connecting to a service with a plain tool to read its banner.
- **Service fingerprinting:** Identifying services automatically by sending probes and comparing the replies with known responses.

## Check your answers

1. **The device's name.** 1.3.6.1.2.1.1 is the `system` branch, and `.5` is `sysName`, so 1.3.6.1.2.1.1.5.0 asks for the single instance of the device's administratively assigned name.
2. **The v2c packet gives away the community string; the v3 packet gives almost nothing.** One captured v2c request hands the attacker the string, and with it access to the device. An SNMPv3 packet with authentication and privacy encrypts the contents, and the timeliness checks reject a replayed copy once it falls outside the 150-second time window.
3. **Any two of:** turn SNMP off on the printers if nobody monitors them; change the community string from its default; restrict SNMP to the monitoring server's address with an access list on the printer or the network; make sure no write community is enabled; put the printers on a network segment that untrusted hosts can't reach.
4. **Evidence that something really speaks HTTPS.** Start a TLS handshake with `openssl s_client` and record the certificate's subject and names, then send an HTTP request with `curl -sI` and record the response and `Server` header. If you manage the host, record the owning process from `sudo ss -tlnp` as well.
5. **Because the two protocols start differently.** An SSH server sends its banner as soon as the connection opens. A TLS server waits for the client to send the first handshake message, so a client that sends nothing gets nothing back.
6. **The `ss` output.** It comes from the host's own kernel, which knows which process owns the socket. The `Server` header is text the application chooses to send and can be set to anything. A mismatch is itself worth recording: someone may have hidden the real software, or a proxy may sit in front of it.

**Try it answers.**

**Part 1.** (a) **`sysLocation`, the device's physical location.** `1.3.6.1.2.1.1` is `system`, `.6` is `sysLocation` and `.0` is its single instance. (b) **`sysUpTime`, the time since the device's management software last restarted.** A very long uptime hints that the device hasn't been rebooted, and so perhaps not patched, in a long time. (c) **`sysContact`, the person responsible for the device and how to reach them.** **First choice: `sysDescr`.** It usually names the model and software version, which is what an attacker needs to choose an exploit.

**Part 2.** (a) **Weakest.** The captured request shows "public" in clear text, and with it read access to the whole tree from anywhere on the office network. Fix: move to SNMPv3 with authentication and privacy, or at least change the string and accept requests only from the monitoring server. (b) **Little better than (a).** With no authentication and no privacy, the request, the answer and the user name all travel readable, and nothing proves who sent a request. Fix: turn on authentication and privacy. (c) **Strongest.** The contents are encrypted, a forged or altered request fails authentication, a replay is rejected once it's outside the time window, and only the monitoring server may ask at all. The attacker learns little more than the user name and the fact that SNMP traffic exists. Ranking: (a), (b), (c).

**Part 3.**

1. **An FTP server, vsftpd version 3.0.5; high confidence.** FTP's default port is 21, so the port matches. The 220 greeting and the product name match FTP. More evidence: the owning process, or an FTP command such as `HELP` and its reply.
2. **Python's development web server; high confidence.** HTTP's default port is 80, so 8080 is a non-default port, which belongs in the finding. `nc` got nothing because HTTP waits for a request; `curl` got the `Server` header. More evidence: the owning process. It also belongs in the finding that a development server is exposed.
3. **An SNMP agent; high confidence that SNMP is answering.** UDP 161 is SNMP's default port, so it matches. Something answered a `sysDescr` request. More evidence: which SNMP version and community string the monitoring system uses, because if it's v1 or v2c with "public," that's a finding.
4. **Probably Remote Desktop, but low to medium confidence.** 3389 is RDP's default port, so it matches. RDP waits for the client, so silence is consistent with it but doesn't prove it. More evidence: the Windows host's own listener list (for example from `Get-NetTCPConnection`), or a Remote Desktop client's connection attempt in your lab.

**Part 4.** **The program behind 8443 is OpenSSL's test TLS server, `s_server`.** The reply is the HTML status page that `-www` makes it send, and its lines name `s_server`, which matches the `openssl` process `ss` showed in the worked example. A good new row: port 8443; guess from port: HTTPS alternative; evidence: silent to `nc`, self-signed certificate for portal.lab.test, status page from `openssl s_server`; conclusion: OpenSSL test TLS server, not a real web application; high. If your lines show something else, write what they show: the evidence decides.

**Part 5.** (a) **127.0.0.1:8000.** Only programs on the same machine can reach it, because it's bound to the loopback address. On WSL2 that includes Windows programs: by default WSL makes ports bound to localhost inside WSL2 reachable from Windows at `localhost:8000`. Other machines on the network can't reach it. (b) **Something like `SimpleHTTP/0.6 Python/3.12.3`.** It names Python's built-in web server and the Python version, and `ss` names the process `python3`, so the two agree with what you started. Your version number may differ. (c) A good row: port 8000; guess from port: none common; evidence: `Server` header naming SimpleHTTP and Python, process `python3` from `ss`, bound to 127.0.0.1; conclusion: Python test web server reachable only locally; high. A row for another listener on the guest names the port, the address it's bound to, the process from `ss`, any banner or header you collected and your confidence. A desktop Ubuntu guest often shows `systemd-resolve` on 127.0.0.53:53, the local DNS stub resolver, which you can confirm from the process name.

**Part 6.** **A first line that starts `SSH-2.0-OpenSSH_9.6p1`, followed by an Ubuntu package suffix.** OpenSSH 9.6p1 is Ubuntu 24.04's version, the same as the worked example's port 2222 banner from the lab guest. The suffix names the Ubuntu package revision, so it changes as the guest installs security updates, which is why the exact banner tells you how up to date a server is.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- IETF, [RFC 3416: Version 2 of the Protocol Operations for SNMP](https://www.rfc-editor.org/rfc/rfc3416.html) (December 2002): Get, GetNext, GetBulk, Set, Response, Trap and Inform.
- IETF, [RFC 3418: Management Information Base (MIB) for SNMP](https://www.rfc-editor.org/rfc/rfc3418.html) (December 2002): the `system`, `sysDescr` and `sysName` objects.
- IETF, [RFC 3414: User-based Security Model (USM) for SNMPv3](https://www.rfc-editor.org/rfc/rfc3414.html) (December 2002): authentication, privacy and timeliness.
- NCSC, NSA, CISA and FBI, [Jaguar Tooth: APT28 exploitation of Cisco routers](https://ic3.gov/CSA/2023/230418.pdf) (joint advisory, April 18, 2023), and the [NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3366125/ncsc-uk-nsa-and-partners-advise-about-apt28-exploitation-of-cisco-routers/).
- IANA, [Service Name and Transport Protocol Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml): default ports, accessed October 30, 2026.
- Python documentation, [http.server](https://docs.python.org/3/library/http.server.html): the warning that it is not recommended for production.
- OpenSSL documentation, [openssl-s_server](https://docs.openssl.org/3.0/man1/openssl-s_server/): the `-accept`, `-cert`, `-key` and `-www` options of the lab's TLS server.
- Ubuntu manual pages, [nc_openbsd(1) for Ubuntu 24.04](https://manpages.ubuntu.com/manpages/noble/man1/nc_openbsd.1.html): the `-l`, `-N` and `-w` options.
- Ubuntu Packages, [Details of package openssh-server in noble](https://packages.ubuntu.com/noble/openssh-server): Ubuntu 24.04 ships OpenSSH 9.6p1.
- IETF, [RFC 5280: Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile](https://www.rfc-editor.org/rfc/rfc5280.html) (May 2008): self-issued and self-signed certificates.
- Linux manual pages, [ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html): the `-t`, `-l`, `-n` and `-p` options and filters such as `sport = :8000`.
- Microsoft, [Advanced settings configuration in WSL](https://learn.microsoft.com/en-us/windows/wsl/wsl-config): the `localhostForwarding` setting, on by default, makes ports bound to localhost in WSL2 reachable from Windows.
- Further reading: [OpenSSL s_client manual](https://docs.openssl.org/3.0/man1/openssl-s_client/).

---

Previous: [Email protocols](05-06_email-protocols.md) (Lesson 5.6)

[Module 5 overview](00_Module_overview.md)

Next: [Reading protocols and troubleshooting with packets](05-08_packet-troubleshooting.md) (Lesson 5.8)

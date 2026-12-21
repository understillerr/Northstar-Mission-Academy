# Lesson 22.15: SSH forwarding and what a defender sees

Module 22: Authorized security testing · about 90 minutes · status: reviewed · facts checked 2026-12-06

## Why this matters

Administrators reach inside networks through a bastion: one hardened server with a leg in the outside network and a leg in the inside one. [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4) named the tool they use, SSH port forwarding, and the server setting that turns it off. A forward carries a connection through the SSH session, so the bastion opens the last hop for you. That's how an admin reaches a database console from a laptop without opening a firewall rule. It's also how anyone who holds a key to the bastion reaches whatever the bastion can reach, and a tester or an intruder who lands on one host uses the same three options to move to the next. The technique has a name for that use, pivoting, but the commands are the admin's.

In this lesson you build a small three-machine network in your WSL2 with network namespaces, start an SSH server on the bastion for a lab account that can't log in to a shell, and use all three kinds of forward the way an admin would. Then you look at the bastion as its defender: what listens, who is connected, what sshd wrote in its log, what a capture on each cable shows, and what the inside server's own log says. Finally you turn forwarding off, find out what that does and doesn't do to tunnels already open, narrow it to one destination, and prove each setting by running the same three tunnels again. At the end everything is removed, and a list taken at the start matches one taken at the end byte for byte.

## Before you start

- Recall `-L`, jump hosts, `AllowTcpForwarding no`, keys, `known_hosts` and `sshd -T`, from [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4).
- Recall that a tunnel carries traffic inside other traffic, and network namespaces built with `ip netns` and veth cables, from [VPNs and tunnels](../06_Network_defenses/06-03_vpns.md) (Lesson 6.3).
- Recall SOCKS5 and `curl --socks5`, from [Anonymity networks for defenders](../06_Network_defenses/06-07_anonymity-networks.md) (Lesson 6.7).
- Recall that a firewall decides which connections may cross between networks, from [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1).
- Recall `tcpdump -w`, `-r` and filters, from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- Recall `sshd` lines such as "Accepted publickey for...", from [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5), and starting and stopping daemons, from [Processes and services](../03_Linux_fundamentals/03-04_linux-services.md) (Lesson 3.4).
- Recall a lab account that can't log in, planted and removed in one sitting, with a list taken before and after to prove the cleanup, from [Auditing Linux for escalation paths](22-14_auditing-linux-for-escalation-paths.md) (Lesson 22.14), and why every test needs written permission, from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1).

Everything runs in your WSL2 Ubuntu 24.04 terminal; nothing needs the lab VMs. WSL2 Ubuntu has the SSH client but not the server, so install the server first, if you haven't already. The install also starts Ubuntu's own SSH service on port 22, which this lesson never uses, so turn that off in the same sitting. Both lines need sudo and the internet:

**Linux**
```
# Install the OpenSSH server
sudo apt install openssh-server
# Stop the SSH server now and keep it from starting at boot
sudo systemctl disable --now ssh.socket ssh.service
```

The lab never uses that service: it starts its own `sshd`, with its own settings file, inside the bastion's namespace, and stops it at the end. Most blocks use sudo, because making namespaces and starting a server on a namespace's port 22 need root. sudo may ask for your password.

**Work only on a system you administer, and in one sitting.** The blocks add a lab account, `/opt/m22fwd`, `/run/sshd` and three network namespaces. The namespaces have no route to your real network, but the account and the folder are real until the cleanup block, the last one in the third section; if you have to stop in between, run the cleanup block first.

The course ran every block on December 6, 2026, in WSL2 Ubuntu 24.04 from a fresh home folder, with OpenSSH 9.6p1 (Ubuntu package 9.6p1-3ubuntu13.20), iproute2 6.1.0, tcpdump 4.99.4, curl 8.5.0, util-linux 2.39.3 and Python 3.12.3. Process numbers, source ports and packet counts differ on every run; the lesson's outputs hide the first two where they appear.

## What you'll be able to do

- Use local, dynamic and remote forwards through a bastion, and say which machine opens each hop.
- Read a bastion as its defender: listening ports, SSH sessions, the account's processes, sshd's log, a capture on each side and the inside server's log.
- Set `AllowTcpForwarding` and `PermitOpen` for a forwarding account, and explain what a restart of `sshd` does to tunnels already open.
- Prove a forwarding control by running the same tunnels again, and prove the cleanup by comparison.

## Three kinds of forward

### The problem

The inside server runs an app on port 8080 and a console on port 9090. Only the bastion has a cable to it. The admin's laptop has a cable to the bastion and nothing else, so it can't reach the inside server, by design. The admin may log in to the bastion with a key. What can they reach from the laptop now, and how?

### Local, dynamic and remote

`ssh` has three options that each make a port at one end and carry its connections to the other end, through the session:

- A **local forward** (`-L 127.0.0.1:8080:10.66.30.20:8080`) makes `ssh` listen on the laptop's port 8080. Each connection to it travels through the session, and the bastion opens a new connection to 10.66.30.20 port 8080 and joins the two. The destination is fixed when you start the tunnel.
- A **dynamic forward** (`-D 127.0.0.1:1080`) makes `ssh` listen on port 1080 as a SOCKS server. The `ssh(1)` manual says the application protocol then decides where to connect to from the remote machine: each SOCKS request names its own destination, and the bastion connects there. One tunnel reaches every address the bastion can.
- A **remote forward** (`-R 127.0.0.1:9900:127.0.0.1:9000`) runs the other way. The bastion listens on its port 9900, and each connection to it travels back through the session to the laptop, where `ssh` connects to the laptop's own port 9000. The manual says the bastion binds such a port to its loopback address unless the server's `GatewayPorts` setting allows otherwise.

In each case the last hop is an ordinary TCP connection made by the far end. Whatever the destination logs, it logs the machine that made that last hop.

The blocks also use four client options from the `ssh(1)` manual. `-N` runs no remote command, which is all a tunnel needs. `-f` puts `ssh` in the background once it has logged in. `-M` with `-S` keeps a **control socket**, a file `ssh` listens on for later commands about the same connection: `-O check` asks whether it's still up and `-O exit` closes it, with every tunnel it carries. And the settings file turns on `ExitOnForwardFailure`, which makes `ssh` give up if it can't set up a forward it asked for.

![Three SSH forwards: -L makes the laptop listen and the bastion connect to a fixed destination, -D makes a SOCKS listener whose requests name their own destinations, and -R makes the bastion listen and the laptop connect to its own port. The last hop is made by the far end, which is what the destination logs.](assets/22-15-three-forwards.svg)

### Worked example: build the lab

The first block takes a list of what the lab will add (namespaces, the lab account, the two folders, listening ports) before it adds anything, then builds three namespaces and two cables: 10.66.20.0/24 between the laptop and the bastion, 10.66.30.0/24 between the bastion and the inside server. None has a default route, and nothing connects them to your real network.

**Linux**

```bash
# Make this lesson's folder in your lab terminal and work in it
mkdir -p ~/m22lab/forward && cd ~/m22lab/forward
# Record what this lab will add, before it adds anything: network namespaces, the lab account, the lab folder, listening ports
{ ip netns list; getent passwd m22fwd; ls -d /opt/m22fwd /run/sshd; ss -tlnH; } > before.txt 2>/dev/null
# Make three network namespaces: the admin's laptop, the bastion and the inside server
for n in m22-admin m22-bastion m22-inside; do sudo ip netns add $n; sudo ip -n $n link set lo up; done
# Cable 1: admin to bastion, 10.66.20.0/24
sudo ip link add a0 netns m22-admin type veth peer name b0 netns m22-bastion
# Cable 2: bastion to inside, 10.66.30.0/24
sudo ip link add b1 netns m22-bastion type veth peer name i0 netns m22-inside
# Give each end its address and bring it up: the laptop's end of cable 1
sudo ip -n m22-admin addr add 10.66.20.10/24 dev a0 && sudo ip -n m22-admin link set a0 up
# The bastion's end of cable 1
sudo ip -n m22-bastion addr add 10.66.20.1/24 dev b0 && sudo ip -n m22-bastion link set b0 up
# The bastion's end of cable 2
sudo ip -n m22-bastion addr add 10.66.30.1/24 dev b1 && sudo ip -n m22-bastion link set b1 up
# The inside server's end of cable 2
sudo ip -n m22-inside addr add 10.66.30.20/24 dev i0 && sudo ip -n m22-inside link set i0 up
# Give the cables a second to come up
sleep 1
# Show each namespace's IPv4 addresses, one line per interface (-br), leaving out loopback
for n in m22-admin m22-bastion m22-inside; do echo "$n:"; sudo ip -n $n -br -4 addr show | grep -v '^lo'; done
# Show the admin's routes
sudo ip -n m22-admin route
# The admin has no route to the inside network: ask the kernel
sudo ip netns exec m22-admin ip route get 10.66.30.20 2>&1; echo "exit status: $?"
```

```text
m22-admin:
a0@if2           UP             10.66.20.10/24
m22-bastion:
b0@if2           UP             10.66.20.1/24
b1@if2           UP             10.66.30.1/24
m22-inside:
i0@if3           UP             10.66.30.20/24
10.66.20.0/24 dev a0 proto kernel scope link src 10.66.20.10
RTNETLINK answers: Network is unreachable
exit status: 2
```

The laptop, `m22-admin`, knows one network, 10.66.20.0/24, and the kernel refuses the inside address before sending anything: `Network is unreachable`. The bastion holds an address in both networks.

The next block writes three one-line pages into `/opt/m22fwd` and starts three small web servers with Python's `http.server`, each run as the account `nobody` through `runuser`: the app and the console on the inside server, and a notes page on the laptop that only the laptop itself can reach (127.0.0.1). Each server writes one line per request to a log in your lesson folder.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/forward
# Make the lab folder, owned by root, with a web page for each of the inside server's two services and one for the admin's own
sudo install -d -o root -g root -m 0755 /opt/m22fwd /opt/m22fwd/app /opt/m22fwd/console /opt/m22fwd/notes
# The app's page
echo "inside app: build 4127 passed" | sudo tee /opt/m22fwd/app/index.html > /dev/null
# The console's page
echo "inside console: admins only" | sudo tee /opt/m22fwd/console/index.html > /dev/null
# The admin's notes page
echo "admin notes: change window Friday" | sudo tee /opt/m22fwd/notes/index.html > /dev/null
# Start the inside server's app on port 8080 as the account nobody, in the background; its log goes to this folder
sudo ip netns exec m22-inside runuser -u nobody -- python3 -m http.server 8080 --bind 10.66.30.20 --directory /opt/m22fwd/app > app.log 2>&1 &
# Start the inside server's console on port 9090 the same way
sudo ip netns exec m22-inside runuser -u nobody -- python3 -m http.server 9090 --bind 10.66.30.20 --directory /opt/m22fwd/console > console.log 2>&1 &
# Start a page on the admin's laptop, reachable only from the laptop itself (127.0.0.1)
sudo ip netns exec m22-admin runuser -u nobody -- python3 -m http.server 9000 --bind 127.0.0.1 --directory /opt/m22fwd/notes > notes.log 2>&1 &
# Give the three servers a second to start
sleep 1
# From the bastion, ask the app
sudo ip netns exec m22-bastion curl -sS -m 3 http://10.66.30.20:8080/
# From the admin's laptop, ask the app, and print curl's exit status
sudo ip netns exec m22-admin curl -sS -m 3 http://10.66.30.20:8080/ 2>&1; echo "exit status: $?"
```

```text
inside app: build 4127 passed
curl: (7) Failed to connect to 10.66.30.20 port 8080 after 0 ms: Couldn't connect to server
exit status: 7
```

The bastion can reach the app. The laptop can't: curl's exit status 7 means it couldn't connect. That's the segmentation the forwards are about to cross.

The third block makes the bastion's SSH server. The lab account, `m22fwd`, has no home folder, no login shell (`/usr/sbin/nologin`) and a locked password, as in [Auditing Linux for escalation paths](22-14_auditing-linux-for-escalation-paths.md) (Lesson 22.14). Your key is the only way in, and it's installed in `/opt/m22fwd`, which `AuthorizedKeysFile` names. The settings file listens only on the admin side, allows no passwords, lets only `m22fwd` in, and sets `AllowTcpForwarding yes`, which is the default, written out so you can change it later. `UsePAM yes` is Ubuntu's own setting; you'll see one of its effects in the next section. `sshd -t` checks the file before anything starts, and `-E` sends sshd's log to `/opt/m22fwd/sshd.log` instead of the system log.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/forward
# Make the lab account on the bastion: no home folder (-M) and no login shell; useradd gives it no password, so its password is locked
sudo useradd -M -s /usr/sbin/nologin m22fwd
# Make the bastion's host key: Ed25519, no passphrase (-N ""), quietly (-q)
sudo ssh-keygen -q -t ed25519 -N "" -C m22-bastion -f /opt/m22fwd/host_key
# Make your own key pair for the lab account, the same way
ssh-keygen -q -t ed25519 -N "" -C m22fwd-lab -f fwd_key
# Install your public key as the only key the bastion accepts, owned by root and read-only to others
sudo install -o root -g root -m 0644 fwd_key.pub /opt/m22fwd/authorized_keys
# Write the bastion's sshd_config: listen on the admin side only, keys only, one account, forwarding allowed (yes is the default)
cat > sshd_config <<'EOF'
ListenAddress 10.66.20.1:22
HostKey /opt/m22fwd/host_key
PidFile /opt/m22fwd/sshd.pid
AuthorizedKeysFile /opt/m22fwd/authorized_keys
AllowUsers m22fwd
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
PermitTTY no
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding yes
LogLevel INFO
EOF
# Install it in the lab folder, owned by root
sudo install -o root -g root -m 0644 sshd_config /opt/m22fwd/sshd_config
# sshd needs this empty folder for its unprivileged child; the system's SSH service would make it, but this lab never starts that
sudo install -d -o root -g root -m 0755 /run/sshd
# Check the file, then start sshd in the bastion's namespace with its log in the lab folder (-E)
sudo ip netns exec m22-bastion /usr/sbin/sshd -t -f /opt/m22fwd/sshd_config && sudo ip netns exec m22-bastion /usr/sbin/sshd -f /opt/m22fwd/sshd_config -E /opt/m22fwd/sshd.log
# Write known_hosts from the host key's public half, so the first connection is checked, not trusted blindly
echo "10.66.20.1 $(cut -d' ' -f1,2 /opt/m22fwd/host_key.pub)" > known_hosts
# Write the client's settings: the bastion's address, the account, this folder's key and known_hosts, no prompts, and give up if a forward fails
printf 'Host bastion\n  HostName 10.66.20.1\n  User m22fwd\n  IdentityFile %s/fwd_key\n  IdentitiesOnly yes\n  UserKnownHostsFile %s/known_hosts\n  StrictHostKeyChecking yes\n  BatchMode yes\n  ExitOnForwardFailure yes\n' "$PWD" "$PWD" > ssh_config
# Show what listens in the bastion, with the owning program: sshd on the admin side only
sudo ip netns exec m22-bastion ss -tlnpH | awk '{print $4, $6}' | sed -E 's/,pid=[0-9]+,fd=[0-9]+//'
```

```text
10.66.20.1:22 users:(("sshd"))
```

One `sshd` listens on 10.66.20.1 port 22 and nowhere else. The client's settings file names the bastion, the account and this folder's key, and `StrictHostKeyChecking yes` with your own `known_hosts` means the first connection checks the host key instead of trusting it.

### Worked example: the three forwards

Every client command runs in the laptop's namespace. `ip netns exec` needs root, so the block defines a small function, `a`, that enters the namespace as root and then drops back to your own user and group with `setpriv` before running the command. `ssh` then runs as you, as an admin's would.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/forward
# a COMMAND: run COMMAND in the admin's namespace as you, not as root (ip netns exec itself needs root)
a() { sudo ip netns exec m22-admin setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups "$@"; }
# Local forward (-L): the laptop's port 8080 leads through the bastion to the app; -f -N: go to the background, run no command; -M -S: keep a control socket to close it with
a ssh -F ssh_config -f -N -M -S ctl-L -L 127.0.0.1:8080:10.66.30.20:8080 bastion
# Ask the laptop's own port 8080
a curl -sS -m 3 http://127.0.0.1:8080/
# Dynamic forward (-D): a SOCKS proxy on the laptop's port 1080; the bastion connects wherever each request asks
a ssh -F ssh_config -f -N -M -S ctl-D -D 127.0.0.1:1080 bastion
# Ask the app through the proxy
a curl -sS -m 3 --socks5 127.0.0.1:1080 http://10.66.30.20:8080/
# Ask the console through the same proxy
a curl -sS -m 3 --socks5 127.0.0.1:1080 http://10.66.30.20:9090/
# Remote forward (-R): the bastion's port 9900 leads back through the tunnel to the notes page on the laptop
a ssh -F ssh_config -f -N -M -S ctl-R -R 127.0.0.1:9900:127.0.0.1:9000 bastion
# From the bastion, ask its own port 9900
sudo ip netns exec m22-bastion curl -sS -m 3 http://127.0.0.1:9900/
# Check that all three tunnels are up (-O check asks each control socket)
for t in L D R; do a ssh -F ssh_config -S ctl-$t -O check bastion 2>&1; done
```

```text
inside app: build 4127 passed
inside app: build 4127 passed
inside console: admins only
admin notes: change window Friday
Master running (pid=1818)
Master running (pid=1891)
Master running (pid=1969)
```

The laptop's own port 8080 answered with the inside app's page. The proxy on port 1080 reached the app and the console, the second one with no new tunnel. On the bastion, port 9900 answered with the notes page that only the laptop can serve. `-O check` found all three masters running.

### Check your understanding

1. In `-L 127.0.0.1:8080:10.66.30.20:8080`, which machine opens the connection to 10.66.30.20, and which address does the app see?
2. Why could the proxy reach the console without a new `ssh` command, when the local forward couldn't?
3. A remote forward made the laptop's notes page reachable on the bastion. Why does that matter to the bastion's defender?

## What the bastion shows

### The problem

You run the bastion. Three tunnels are open through it right now. Which of them can you see, from where, and what would you miss if you only read one source?

### Worked example: ports, sessions, processes and the log

The next block reads the two machines' listening ports with `ss -tlnp` (`-p` names the owning process; the block cuts the process numbers off), counts the bastion's established SSH sessions by their two ends, lists the programs running as `m22fwd` by name, prints sshd's whole log so far, and reads the inside server's two logs.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/forward
# What listens in the admin's namespace: ssh holds the two forwarded ports; -p shows the owning process
sudo ip netns exec m22-admin ss -tlnpH | awk '{print $4, $6}' | sed -E 's/,pid=[0-9]+,fd=[0-9]+//' | sort
# What listens in the bastion: sshd now holds 9900 as well as 22
sudo ip netns exec m22-bastion ss -tlnpH | awk '{print $4, $6}' | sed -E 's/,pid=[0-9]+,fd=[0-9]+//' | sort
# The bastion's SSH sessions: who is connected, from where
sudo ip netns exec m22-bastion ss -tnH state established '( sport = :22 )' | awk '{print $3, $4}' | sed -E 's/:[0-9]+$/:PORT/' | sort | uniq -c
# The programs running as the lab account, by name: each SSH session, and the user manager that PAM's login started
ps -o comm= -u m22fwd | sort | uniq -c
# Everything sshd logged so far, with the time and process number cut off each line
sudo sed -E 's/^.*sshd\[[0-9]+\]: //; s/port [0-9]+/port PORT/; s/SHA256:[A-Za-z0-9+\/]+/SHA256:KEY/' /opt/m22fwd/sshd.log
# The inside server's logs: the address each request came from, the request and the status
cut -d' ' -f1,6-9 app.log console.log
```

```text
127.0.0.1:1080 users:(("ssh"))
127.0.0.1:8080 users:(("ssh"))
127.0.0.1:9000 users:(("python3"))
10.66.20.1:22 users:(("sshd"))
127.0.0.1:9900 users:(("sshd"))
      3 10.66.20.1:22 10.66.20.10:PORT
      1 (sd-pam)
      3 sshd
      1 systemd
Server listening on 10.66.20.1 port PORT.
Accepted publickey for m22fwd from 10.66.20.10 port PORT ssh2: ED25519 SHA256:KEY
Accepted publickey for m22fwd from 10.66.20.10 port PORT ssh2: ED25519 SHA256:KEY
Accepted publickey for m22fwd from 10.66.20.10 port PORT ssh2: ED25519 SHA256:KEY
10.66.30.1 "GET / HTTP/1.1" 200
10.66.30.1 "GET / HTTP/1.1" 200
10.66.30.1 "GET / HTTP/1.1" 200
10.66.30.1 "GET / HTTP/1.1" 200
```

Read it as the bastion's defender:

- **Listening ports.** On the laptop, `ssh` holds 127.0.0.1 ports 8080 and 1080: the local and dynamic forwards live on the client, where the bastion's defender can't see them. On the bastion, `sshd` holds port 9900 as well as 22. A remote forward is a new listener on your server, owned by `sshd` and bound to loopback, as the manual said. A program on the bastion that you'd never allow to listen, here the laptop's notes server, is reachable on it.
- **Sessions.** Three established connections to port 22, all from 10.66.20.10. Nothing in `ss` says one of them carries a SOCKS proxy.
- **Processes.** Three `sshd` processes run as `m22fwd`, one per connection. The account has no shell, so there's no shell process to find. The `systemd` and `(sd-pam)` lines are the account's user manager, which the login started through PAM (`UsePAM yes`): a session is recorded even when no shell runs.
- **sshd's log.** At the default `LogLevel INFO`, three "Accepted publickey" lines and nothing about forwarding. The forwards that worked left no line. The `sshd_config(5)` manual lists levels up to `DEBUG3` and warns that logging at a DEBUG level violates users' privacy and isn't recommended.
- **The inside server's log.** Every request came from 10.66.30.1, the bastion. The app can't tell the laptop's requests from the bastion's own `curl` in the second block.

### Worked example: a capture on each cable

A capture shows the two halves of a forward. The next block records both of the bastion's cables while one request goes through each tunnel, then reads the files: the admin side by count, the inside side by its new connections and the `Host` header of each request.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/forward
# a COMMAND: run COMMAND in the admin's namespace as you
a() { sudo ip netns exec m22-admin setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups "$@"; }
# Record both of the bastion's cables in the background: b0 faces the admin, b1 faces the inside server; -Z: the files are yours
sudo ip netns exec m22-bastion tcpdump -i b0 -nn -U -Z "$(id -un)" -w admin-side.pcap 2> /dev/null & c0=$!
# The same for b1; c0 and c1 keep the two process numbers
sudo ip netns exec m22-bastion tcpdump -i b1 -nn -U -Z "$(id -un)" -w inside-side.pcap 2> /dev/null & c1=$!
# Give the captures a second to start
sleep 1
# One request through the local forward
a curl -sS -m 3 -o /dev/null http://127.0.0.1:8080/
# One through the proxy, to the console
a curl -sS -m 3 -o /dev/null --socks5 127.0.0.1:1080 http://10.66.30.20:9090/
# One through the remote forward, from the bastion
sudo ip netns exec m22-bastion curl -sS -m 3 -o /dev/null http://127.0.0.1:9900/
# Give the last packets a second, then stop both captures (INT lets tcpdump finish its file)
sleep 1; sudo kill -INT $c0 $c1; wait
# Admin side: count the IPv4 packets (ARP and IPv6 neighbor messages, the cable's own housekeeping, left out)
tcpdump -nn -r admin-side.pcap 'ip' 2> /dev/null | wc -l
# The packets to or from port 22
tcpdump -nn -r admin-side.pcap 'tcp port 22' 2> /dev/null | wc -l
# Inside side: every new connection (SYN set, ACK clear): who called whom
tcpdump -t -nn -r inside-side.pcap 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' 2> /dev/null | awk '{print $2, $3, $4}' | sed -E 's/\.[0-9]+ >/ >/; s/:$//'
# Inside side: the requests are plain HTTP; print the Host line of each (-A shows the payload as text, grep -a reads it as text)
tcpdump -nn -A -r inside-side.pcap 2> /dev/null | grep -a -o -E '^Host: [0-9.:]+'
```

```text
32
32
10.66.30.1 > 10.66.30.20.8080
10.66.30.1 > 10.66.30.20.9090
Host: 127.0.0.1:8080
Host: 10.66.30.20:9090
```

On the admin side every IPv4 packet was part of the SSH connection: the two counts are the same, and the three requests are hidden inside it. On the inside side the bastion opened two connections in the clear, one to the app and one to the console. The `Host` lines tell more than the addresses: the app's request names `127.0.0.1:8080`, the laptop's end of a local forward, while the console's names the real address, which is what a SOCKS client sends. The third request, through the remote forward, never touched either cable outside the session: it went from the bastion's loopback through the SSH connection to the laptop.

So no single source shows a forward whole. The client side shows the ports, the bastion's sockets show the sessions and the remote listener, sshd's log shows logins, and the far side shows connections from the bastion. A defender joins them by time and address.

### Check your understanding

4. sshd's log has three logins and no forwarding lines. What would you need to change to see allowed forwards in it, and what does the manual warn about that?
5. The app's request named `Host: 127.0.0.1:8080`. What does that tell the app's defender, and why didn't the console's request look the same?
6. Which of the three forwards puts a new listening port on the bastion itself, and which command shows it?

## The control and the proof

### The problem

The `m22fwd` account exists for one job: an admin reaching the inside app. It shouldn't carry a proxy into the whole inside network, or open listeners on the bastion. Which settings say that, and how do you prove they hold?

### What sshd can refuse

The `sshd_config(5)` manual gives `AllowTcpForwarding` five values: `yes` or `all`, `no`, `local` (forwards started with `-L` or `-D`, which the server sees as requests to open a connection) and `remote` (`-R` only). It adds a note that decides whether the setting means anything: disabling TCP forwarding doesn't improve security unless users are also denied shell access, because they can always install their own forwarders. `m22fwd` has no shell, which is why the control is worth setting here. **PermitOpen** then lists the destinations a forward may reach; with none listed, all are allowed. `DisableForwarding yes` turns every kind of forwarding off at once.

### Worked example: forwarding off, and the tunnels already open

The next block sets `AllowTcpForwarding no`, checks the file with `sshd -t`, installs it and restarts the listening `sshd`. Before it closes anything it asks the old local forward for the app once more. Then it closes the three tunnels, opens them again under the new setting and tries each path.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/forward
# a COMMAND: run COMMAND in the admin's namespace as you
a() { sudo ip netns exec m22-admin setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups "$@"; }
# The control: turn TCP forwarding off in your copy of the bastion's sshd_config
sed -i 's/^AllowTcpForwarding yes$/AllowTcpForwarding no/' sshd_config
# Check the file; if it passes, install it
sudo ip netns exec m22-bastion /usr/sbin/sshd -t -f sshd_config && sudo install -o root -g root -m 0644 sshd_config /opt/m22fwd/sshd_config
# Restart the listening sshd: stop the one in the pid file, wait a second, start it again with the new file
sudo kill "$(sudo cat /opt/m22fwd/sshd.pid)"; sleep 1; sudo ip netns exec m22-bastion /usr/sbin/sshd -f /opt/m22fwd/sshd_config -E /opt/m22fwd/sshd.log
# The tunnels opened before the change still work: each session keeps the settings it started with
a curl -sS -m 3 http://127.0.0.1:8080/
# Close all three tunnels
for t in L D R; do a ssh -F ssh_config -S ctl-$t -O exit bastion 2>&1; done
# Open them again under the new setting, the local forward first; ExitOnForwardFailure makes ssh quit if the bastion refuses to listen
a ssh -F ssh_config -f -N -M -S ctl-L -L 127.0.0.1:8080:10.66.30.20:8080 bastion
# The dynamic forward
a ssh -F ssh_config -f -N -M -S ctl-D -D 127.0.0.1:1080 bastion
# The remote forward, and its exit status
a ssh -F ssh_config -f -N -M -S ctl-R -R 127.0.0.1:9900:127.0.0.1:9000 bastion 2>&1; echo "-R exit status: $?"
# Try each path: the local forward
a curl -sS -m 3 http://127.0.0.1:8080/ 2>&1
# The proxy
a curl -sS -m 3 --socks5 127.0.0.1:1080 http://10.66.30.20:8080/ 2>&1
# The bastion's port 9900
sudo ip netns exec m22-bastion curl -sS -m 3 http://127.0.0.1:9900/ 2>&1
# What sshd logged about forwarding: refusals are logged
sudo grep -i 'forward\|refused\|denied' /opt/m22fwd/sshd.log | sed -E 's/^.*sshd\[[0-9]+\]: //; s/(originator [0-9.]+|from [0-9.]+) port [0-9]+/\1 port PORT/'
# Close what opened
for t in L D; do a ssh -F ssh_config -S ctl-$t -O exit bastion 2>&1; done
```

```text
inside app: build 4127 passed
Exit request sent.
Exit request sent.
Exit request sent.
Error: remote port forwarding failed for listen port 9900
-R exit status: 255
curl: (56) Recv failure: Connection reset by peer
curl: (97) connection to proxy closed
curl: (7) Failed to connect to 127.0.0.1 port 9900 after 0 ms: Couldn't connect to server
refused local port forward: originator 127.0.0.1 port PORT, target 10.66.30.20 port 8080
refused local port forward: originator 127.0.0.1 port PORT, target 10.66.30.20 port 8080
Exit request sent.
Exit request sent.
```

The first `curl` still reached the app after the restart. Killing the listening `sshd` doesn't touch the sessions already open: each runs in its own processes with the settings it started with. A control isn't in force until the tunnels opened before it are closed, which the block does with `-O exit`; on a real server you'd find and end those sessions.

Under the new setting the three forwards fail in two ways. The remote forward fails at once: the bastion refuses to listen, and `ExitOnForwardFailure` makes `ssh` quit with status 255. The local and dynamic forwards start, because the laptop's end listens before the bastion is asked anything, and fail only when used: `curl` gets a reset through the local forward and a closed proxy through the dynamic one. sshd logged two refused local forwards, the second from the proxy (`-D` asks for local forwarding too). The refused remote forward left no line in this log at `INFO`.

### Worked example: one destination only

Turning forwarding off also stops the admin's own job. The next block allows local forwards only, and only to the app: `AllowTcpForwarding local` and `PermitOpen 10.66.30.20:8080`. `sshd -T` prints the settings the server will really use.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/forward
# a COMMAND: run COMMAND in the admin's namespace as you
a() { sudo ip netns exec m22-admin setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups "$@"; }
# The narrower control: local forwards only, and only to the app (sed turns the one line into two)
sed -i 's/^AllowTcpForwarding no$/AllowTcpForwarding local\nPermitOpen 10.66.30.20:8080/' sshd_config
# Check the file; if it passes, install it
sudo ip netns exec m22-bastion /usr/sbin/sshd -t -f sshd_config && sudo install -o root -g root -m 0644 sshd_config /opt/m22fwd/sshd_config
# Restart the listening sshd with the new file, as before
sudo kill "$(sudo cat /opt/m22fwd/sshd.pid)"; sleep 1; sudo ip netns exec m22-bastion /usr/sbin/sshd -f /opt/m22fwd/sshd_config -E /opt/m22fwd/sshd.log
# Show the forwarding settings sshd will actually use (-T prints the effective configuration)
sudo ip netns exec m22-bastion /usr/sbin/sshd -T -f /opt/m22fwd/sshd_config | grep -E '^(allowtcpforwarding|permitopen|permitlisten|gatewayports|disableforwarding) '
# Open the three tunnels again: the local forward
a ssh -F ssh_config -f -N -M -S ctl-L -L 127.0.0.1:8080:10.66.30.20:8080 bastion
# The dynamic forward
a ssh -F ssh_config -f -N -M -S ctl-D -D 127.0.0.1:1080 bastion
# The remote forward, and its exit status
a ssh -F ssh_config -f -N -M -S ctl-R -R 127.0.0.1:9900:127.0.0.1:9000 bastion 2>&1; echo "-R exit status: $?"
# The app through the local forward
a curl -sS -m 3 http://127.0.0.1:8080/ 2>&1
# The app through the proxy
a curl -sS -m 3 --socks5 127.0.0.1:1080 http://10.66.30.20:8080/ 2>&1
# The console through the proxy
a curl -sS -m 3 --socks5 127.0.0.1:1080 http://10.66.30.20:9090/ 2>&1
# The new lines sshd logged since the last restart
sudo grep -i 'forward\|refused\|denied' /opt/m22fwd/sshd.log | tail -n 2 | sed -E 's/^.*sshd\[[0-9]+\]: //; s/(originator [0-9.]+|from [0-9.]+) port [0-9]+/\1 port PORT/'
# Close the two tunnels that opened
for t in L D; do a ssh -F ssh_config -S ctl-$t -O exit bastion 2>&1; done
```

```text
gatewayports no
allowtcpforwarding local
disableforwarding no
permitopen 10.66.30.20:8080
permitlisten any
Error: remote port forwarding failed for listen port 9900
-R exit status: 255
inside app: build 4127 passed
inside app: build 4127 passed
curl: (97) connection to proxy closed
refused local port forward: originator 127.0.0.1 port PORT, target 10.66.30.20 port 8080
Received request from 10.66.20.10 port PORT to connect to host 10.66.30.20 port 9090, but the request was denied.
Exit request sent.
Exit request sent.
```

`sshd -T` shows `allowtcpforwarding local` and the one `permitopen` destination; `permitlisten any` doesn't matter while remote forwarding is off. The remote forward was refused again. The app answered through both the local forward and the proxy, since both ask for 10.66.30.20 port 8080, and the console through the proxy was refused. sshd logged that one with a different line: "Received request ... to connect to host 10.66.30.20 port 9090, but the request was denied." That's the same finder as before, the same three tunnels and the same requests, and it shows exactly the access the account's job needs.

### Worked example: remove it all and compare

The last block stops every program in the three namespaces, deletes them, waits for the account's user manager to stop by itself, then removes the account, `/opt/m22fwd` and `/run/sshd`. It takes the first block's list again and compares the two.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/forward
# Stop every program still running in the three namespaces: sshd, the web servers
for n in m22-admin m22-bastion m22-inside; do sudo ip netns pids $n | xargs -r sudo kill; done
# Wait until no program is left in any of them
while for n in m22-admin m22-bastion m22-inside; do sudo ip netns pids $n; done | grep -q .; do sleep 1; done
# Delete the three namespaces; their cables go with them
for n in m22-admin m22-bastion m22-inside; do sudo ip netns del $n; done
# The account's user manager stops by itself a few seconds after its last session; wait for it
while pgrep -u m22fwd > /dev/null; do sleep 1; done
# Remove the lab account and its group
sudo userdel m22fwd
# Remove the lab folder and everything in it
sudo rm -r /opt/m22fwd
# Remove sshd's empty folder
sudo rmdir /run/sshd
# Record the same list as before.txt
{ ip netns list; getent passwd m22fwd; ls -d /opt/m22fwd /run/sshd; ss -tlnH; } > after.txt 2>/dev/null
# Compare the two byte for byte
cmp before.txt after.txt && echo "after.txt and before.txt are identical"
```

```text
after.txt and before.txt are identical
```

`cmp` found the two lists identical: no namespace, no account, neither folder, and the same listening ports as before you started. The `openssh-server` package stays installed, with its own service off, as you left it before the first block.

### Check your understanding

7. After `AllowTcpForwarding no` and a restart, the old local forward still reached the app. Why, and what does that mean for putting a control in place?
8. Why did the refused remote forward fail when `ssh` started, while the refused local forward failed only when `curl` used it?
9. Under `PermitOpen 10.66.30.20:8080`, why could the SOCKS proxy still reach the app?

## Common mistakes

**Building tunnels through a host you don't administer.** A forward through someone else's bastion reaches whatever that bastion can reach, which is why testers name pivoting in the rules of engagement before they do it. Build these labs on your own system, and in a real test do only what the written scope allows.

**Turning forwarding off for accounts that keep a shell.** The manual's note is the whole point: an account with a shell can run its own forwarder, so the setting stops only `ssh`'s built-in one. Pair it with no shell, as `m22fwd` had, or a fixed command.

**Restarting sshd and calling the control done.** Sessions opened before the change keep working, as the first `curl` after the restart showed. Find the open sessions and end them, then test.

**Reading sshd's log as a list of forwards.** At `INFO` it records logins and refusals, and not every refusal: the refused remote forward left nothing. Allowed forwards leave a trace in `ss` on both ends and in the far side's logs, not in sshd's.

**Trusting the destination's log for who connected.** Every request in the inside server's logs came from the bastion. To find the person, go back through the bastion's sessions and logins by time.

## Try it

**Part 1: Settings for one account**

Purpose: read effective settings for one account without starting a server.

Do: the block writes a settings file that turns forwarding off for everyone, then allows local forwards to one database port for an account called `deploy` in a `Match` block. `sshd -T -C` applies the `Match` block for the connection you describe. Before you run it, write down the two lines you expect for each command. It needs no sudo and no lab.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/forward
# Write a practice sshd_config: forwarding settings in a Match block for one account
printf 'HostKey %s/fwd_key\nAllowTcpForwarding no\nMatch User deploy\n  AllowTcpForwarding local\n  PermitOpen 10.66.30.20:5432\n' "$PWD" > practice_config
# The settings for any account (-T); then, with -C, for deploy connecting from 10.66.20.10 (it applies the Match block)
/usr/sbin/sshd -T -f practice_config 2> /dev/null | grep -E '^(allowtcpforwarding|permitopen) '
# The same for deploy
/usr/sbin/sshd -T -f practice_config -C user=deploy,host=laptop,addr=10.66.20.10 2> /dev/null | grep -E '^(allowtcpforwarding|permitopen) '
```

```text
allowtcpforwarding no
permitopen any
allowtcpforwarding local
permitopen 10.66.30.20:5432
```

Expected: compare with your prediction. Why would a settings file like this be safer on a bastion than `AllowTcpForwarding local` for everyone?

**Part 2: The key instead of the server**

Purpose: put the same limit on one key instead of on the server.

Do: without a block, write the line of `/opt/m22fwd/authorized_keys` that would limit your key to local forwards to 10.66.30.20 port 8080 with nothing else allowed, using the options in the `sshd(8)` manual's authorized_keys section.

Expected: the options `restrict`, `port-forwarding` and `permitopen`, then the key as before. Compare with the course's answer under Check your answers.

**Part 3: What to watch**

Purpose: turn the lesson into monitoring.

Do: for each of the three forwards, name one thing on the bastion or the inside server that would show it, and which of them you could alert on.

Expected: a list that uses the sources in the second section, says which forward each one shows, and names at least one that a forward the account was allowed to use leaves no trace in.

## Summary

- A local forward fixes one destination; a dynamic forward is a SOCKS proxy to every address the bastion can reach; a remote forward makes the bastion listen and carries connections back to the client.
- The far end of every forward sees a connection from the bastion, not from the admin.
- On the bastion, forwards show in its sockets (remote listeners, sessions), the account's processes and the far side's logs; at `LogLevel INFO`, sshd's log shows logins and some refusals, not allowed forwards.
- `AllowTcpForwarding` matters only for accounts without a shell; `PermitOpen` narrows forwards to named destinations.
- A restart of `sshd` doesn't change sessions already open; close them before you test a control.
- Prove a control by running the same tunnels again, and prove the cleanup by comparing a list taken before with one taken after.

### Key terms

- **Local forward:** An `ssh -L` tunnel: the client listens, and the server connects to one destination fixed when the tunnel starts.
- **Dynamic forward:** An `ssh -D` tunnel: the client runs a SOCKS server, and the server connects wherever each request asks.
- **Remote forward:** An `ssh -R` tunnel: the server listens, and the client connects to the destination on its side.
- **Control socket:** A file an `ssh` master connection listens on, so later commands such as `ssh -O exit` can manage the same connection.
- **PermitOpen:** The `sshd_config` setting that lists the destinations a forward may reach.

## Check your answers

1. **The bastion opens it, so the app sees 10.66.30.1.** The laptop's connection ends at its own `ssh`; the request travels inside the session, and the bastion makes the last hop.
2. **Each SOCKS request names its own destination.** The local forward was fixed to 10.66.30.20 port 8080 when it started; the proxy asks the bastion to connect wherever each client request says.
3. **It puts a listening port on the bastion that serves something from outside it.** Any program on the bastion can reach the laptop's notes server through it, and it shows only as a new `sshd` listener.
4. **A DEBUG `LogLevel`.** The `sshd_config(5)` manual warns that logging at a DEBUG level violates the privacy of users and isn't recommended, so the usual sources are the sockets and the far side's logs.
5. **That the request came through a local forward.** The client sent the name it connected to, the laptop's own port; a SOCKS client connects to the real address, so its `Host` line names the console.
6. **The remote forward.** `ss -tlnp` on the bastion showed `sshd` listening on 127.0.0.1 port 9900.
7. **The session started before the change and kept its settings.** A control is in force only after the sessions opened before it are closed.
8. **A remote forward needs the server to listen, so the bastion refuses at the start and `ExitOnForwardFailure` ends `ssh`.** A local forward listens on the client first and asks the bastion only when a connection arrives, so the refusal comes then.
9. **Both asked for the same destination, 10.66.30.20 port 8080.** `PermitOpen` checks where a forward goes, not whether it came through `-L` or `-D`.

**Try it answers.**

1. The course's run printed `allowtcpforwarding no` and `permitopen any` for any account, and `allowtcpforwarding local` and `permitopen 10.66.30.20:5432` for `deploy` from 10.66.20.10. **Every other account gets no forwarding at all, so a new account, or one whose key leaks, carries no tunnel unless someone adds it to the `Match` block on purpose.**
2. **For example: `restrict,port-forwarding,permitopen="10.66.30.20:8080" ssh-ed25519 AAAA... m22fwd-lab`. `restrict` turns off port, agent and X11 forwarding and terminal allocation, `port-forwarding` turns port forwarding back on, and `permitopen` limits `-L` to that destination, as the `sshd(8)` manual describes.**
3. **For example: the remote forward shows as a new `sshd` listener in `ss -tlnp` on the bastion, which you can alert on; the local and dynamic forwards show as connections from the bastion in the inside server's logs and in a capture on the inside cable; refused forwards show in sshd's log at INFO, except refused remote forwards. An allowed local or dynamic forward leaves nothing in sshd's log at INFO.**

## Sources and further reading

Sources and facts checked as of December 6, 2026.

- WSL2 Ubuntu 24.04, read on December 6, 2026: the manual pages of `ssh(1)` (`-L`, `-D`, `-R`, `-N`, `-f`, `-M`, `-S`, `-O`, `-J`, `-W`), `ssh_config(5)` (`ExitOnForwardFailure`, `ControlMaster`, `ControlPath`, `StrictHostKeyChecking`, `UserKnownHostsFile`, `BatchMode`, `IdentitiesOnly`), `sshd_config(5)` (`AllowTcpForwarding`, `DisableForwarding`, `GatewayPorts`, `PermitOpen`, `PermitListen`, `LogLevel`, `AuthorizedKeysFile`, `HostKey`, `PidFile`, `ListenAddress`, `StrictModes`, `AllowAgentForwarding`, `AllowStreamLocalForwarding`), `sshd(8)` (`-D`, `-E`, `-e`, `-f`, `-t`, `-T`, and the authorized_keys options `restrict`, `port-forwarding`, `no-port-forwarding`, `permitopen`, `permitlisten`), `ip-netns(8)`, `ip-link(8)` (veth), `ss(8)`, `tcpdump(8)` (`-i`, `-n`, `-r`, `-w`, `-U`, `-Z`), `curl(1)` (`--socks5-hostname`, `-m`, `-s`, `-S`), `runuser(1)`, `useradd(8)` (`-M`, `-s`), `ssh-keygen(1)`, `systemctl(1)` (`disable --now`) and `python3 -m http.server --help`.
- The Linux man-pages project, [sshd_config(5)](https://man7.org/linux/man-pages/man5/sshd_config.5.html) (OpenSSH 9.9p2, read December 21, 2026): `AllowTcpForwarding` with its note on shell access, `PermitOpen` and `DisableForwarding`, in the same words as the page installed in WSL2 (OpenSSH 9.6p1).
- The course's own runs, December 6, 2026: which forwards sshd 9.6p1 logs at `INFO` and which it doesn't, and that a session opened before a restart keeps its settings, are what this lesson's blocks showed, not statements from the manuals.
- [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4), [VPNs and tunnels](../06_Network_defenses/06-03_vpns.md) (Lesson 6.3), [Anonymity networks for defenders](../06_Network_defenses/06-07_anonymity-networks.md) (Lesson 6.7) and [Auditing Linux for escalation paths](22-14_auditing-linux-for-escalation-paths.md) (Lesson 22.14) of this course.

---

Previous: [Auditing Linux for escalation paths](22-14_auditing-linux-for-escalation-paths.md) (Lesson 22.14)

[Module 22 overview](00_Module_overview.md)

Next: [Auditing Windows for escalation paths](22-16_auditing-windows-for-escalation-paths.md) (Lesson 22.16)

